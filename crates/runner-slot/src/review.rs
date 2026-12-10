//! A job in review: its PR is open, the slot is free, and a task sends what Tracker needs and
//! watches the PR until it is merged or closed (design §6.8).
//!
//! The task never fails the job on an error of its own: `send_delivery` and `watch_pr` both
//! resume from `delivery.json`, so a failure is logged and the pair runs again a minute later
//! while the claim is held. A merged job is handed on by `watch_pr` itself; the task has
//! nothing to resolve.

use std::sync::Arc;
use std::time::Duration;

use savvagent_run_store::Run;
use savvagent_runner_config::RunnerConfig;
use savvagent_runner_deliver::{WatchEnd, send_delivery, watch_pr};
use savvagent_runner_mcp::{Dispatcher, LostReason, LostSignal};
use time::OffsetDateTime;

use crate::notes::PhaseNotes;
use crate::seams::{RepoTools, Workshop};

/// How long the task waits after an error before it tries again.
pub const RETRY_WAIT: Duration = Duration::from_secs(60);

/// The reason on the note of a PR whose claim was lost.
const LOST_REASON: &str = "claim lost; stopped watching the PR";
const CLOSED_REASON: &str = "PR closed by reviewer";
const UNGATED_REASON: &str = "merged at a commit the full gate did not pass on";

/// What to remove when the review is over: the worktree (and branch) the job's delivery left.
struct Leftover {
    workshop: Arc<dyn Workshop>,
    worktree: std::path::PathBuf,
    branch: String,
}

/// One job in review.
pub struct ReviewTask {
    job: String,
    key: String,
    run: Run,
    config: Arc<RunnerConfig>,
    repo: RepoTools,
    lost: LostSignal,
    notes: PhaseNotes,
    leftover: Option<Leftover>,
}

impl ReviewTask {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        job: &str,
        key: &str,
        run: Run,
        config: Arc<RunnerConfig>,
        repo: RepoTools,
        lost: LostSignal,
        notes: PhaseNotes,
        leftover: Option<(Arc<dyn Workshop>, std::path::PathBuf, String)>,
    ) -> Self {
        Self {
            job: job.to_owned(),
            key: key.to_owned(),
            run,
            config,
            repo,
            lost,
            notes,
            leftover: leftover.map(|(workshop, worktree, branch)| Leftover {
                workshop,
                worktree,
                branch,
            }),
        }
    }

    /// The job being watched.
    pub fn job(&self) -> &str {
        &self.job
    }

    /// Sends the delivery and watches the PR to its end, then removes the worktree. Returns
    /// when the PR is merged or closed, or the claim is lost. Dropping the future (the runner
    /// is stopping) writes nothing.
    pub async fn run(mut self, dispatcher: &Dispatcher) {
        let end = loop {
            let attempt = async {
                send_delivery(dispatcher, &self.job, &self.run, &self.config).await?;
                watch_pr(
                    dispatcher,
                    &self.job,
                    &self.run,
                    &self.config,
                    Arc::clone(&self.repo.forge),
                    self.lost.clone(),
                    OffsetDateTime::now_utc,
                )
                .await
            }
            .await;
            match attempt {
                Ok(end) => break Some(end),
                Err(err) => {
                    let err = self.run.redact_text(&err.to_string());
                    tracing::warn!(job = %self.job, error = %err, "the review failed; trying again");
                    if self.lost.reason().is_some() || dispatcher.claim(&self.job).is_none() {
                        break None;
                    }
                    self.notes
                        .sync(dispatcher.api(), &self.key, &self.run, None)
                        .await;
                    tokio::time::sleep(RETRY_WAIT).await;
                }
            }
        };
        let stopping = matches!(self.lost.reason(), Some(LostReason::KeeperStopped));
        let reason = match end {
            Some(WatchEnd::Merged { .. }) | None => None,
            Some(WatchEnd::Closed) => Some(CLOSED_REASON),
            Some(WatchEnd::Lost) => Some(LOST_REASON),
            Some(WatchEnd::MergedUngated { .. }) => Some(UNGATED_REASON),
        };
        if !stopping {
            self.notes
                .sync(dispatcher.api(), &self.key, &self.run, reason)
                .await;
        }
        self.discard().await;
    }

    async fn discard(self) {
        let Some(Leftover {
            workshop,
            worktree,
            branch,
        }) = self.leftover
        else {
            return;
        };
        let clone = self.repo.clone;
        let job = self.job.clone();
        let run = self.run.clone();
        let result =
            tokio::task::spawn_blocking(move || workshop.discard(&clone, &worktree, &branch)).await;
        match result {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                let err = run.redact_text(&err.to_string());
                tracing::warn!(job, error = %err, "could not remove the worktree");
            }
            Err(err) => tracing::warn!(job, error = %err, "removing the worktree failed"),
        }
    }
}
