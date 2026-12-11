//! A job in review: its PR is open, the slot is free, and a task sends what Tracker needs and
//! watches the PR until it is merged or closed (design §6.8).
//!
//! `send_delivery` and `watch_pr` both resume from `delivery.json`, so an error is logged and the
//! pair runs again a minute later while the claim is held. That is for errors that can pass (the
//! endpoint is unreachable, a forge read failed). One that cannot (the delivery record is
//! unusable), or [`MAX_REVIEW_FAILURES`] in a row, ends the review: the run is failed, a fixed
//! note says so, the job is failed `TOOL_ERROR` and the worktree is removed, so a claim is never
//! renewed for ever with nobody watching. A merged job is handed on by `watch_pr` itself; the
//! task has nothing to resolve.

use std::sync::Arc;
use std::time::Duration;

use savvagent_run_store::Run;
use savvagent_runner_config::RunnerConfig;
use savvagent_runner_deliver::{DeliverError, WatchEnd, send_delivery, watch_pr};
use savvagent_runner_mcp::{Dispatcher, FailureKind, LostReason, LostSignal};
use time::OffsetDateTime;

use crate::job::{fail_run, resolve_failed};
use crate::joblog::JobLog;
use crate::kinds::join_kind;
use crate::notes::PhaseNotes;
use crate::seams::{RepoTools, Workshop};

/// How long the task waits after an error before it tries again.
pub const RETRY_WAIT: Duration = Duration::from_secs(60);

/// How many errors in a row end the review: an hour at [`RETRY_WAIT`].
pub const MAX_REVIEW_FAILURES: u32 = 60;

/// The `fail_job` error of a review that gave up.
const REVIEW_ERROR: &str = "runner error: review";
/// The reason on the note of a review that gave up.
const GAVE_UP_REASON: &str = "runner error: review stopped after errors it could not recover from";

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

/// Whether the review ends after `err`, the `failures`th in a row: an error that cannot pass (the
/// delivery record is unusable or the input is invalid) ends it at once, any other (an endpoint
/// that is unreachable, a forge read) after [`MAX_REVIEW_FAILURES`].
fn gives_up(err: &DeliverError, failures: u32) -> bool {
    matches!(err, DeliverError::Record(_) | DeliverError::Invalid(_))
        || failures >= MAX_REVIEW_FAILURES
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
    log: JobLog,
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
        let log = JobLog::open(&run);
        Self {
            job: job.to_owned(),
            key: key.to_owned(),
            run,
            config,
            repo,
            lost,
            notes,
            log,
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
        let mut failures = 0u32;
        let mut gave_up = false;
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
                    failures += 1;
                    let text = self.run.redact_text(&err.to_string());
                    tracing::warn!(job = %self.job, failures, error = %text, "the review failed");
                    if self.lost.reason().is_some() || dispatcher.claim(&self.job).is_none() {
                        break None;
                    }
                    if gives_up(&err, failures) {
                        gave_up = true;
                        break None;
                    }
                    self.sync(dispatcher, None).await;
                    tokio::time::sleep(RETRY_WAIT).await;
                }
            }
        };
        let stopping = matches!(self.lost.reason(), Some(LostReason::KeeperStopped));
        if gave_up {
            tracing::error!(job = %self.job, "the review gave up; failing the job");
            fail_run(&self.run);
            self.sync(dispatcher, Some(GAVE_UP_REASON)).await;
            resolve_failed(
                dispatcher,
                &self.job,
                Some(&self.run),
                FailureKind::ToolError,
                REVIEW_ERROR,
            )
            .await;
            self.discard().await;
            return;
        }
        let reason = match end {
            Some(WatchEnd::Merged { .. }) | None => None,
            Some(WatchEnd::Closed) => Some(CLOSED_REASON),
            Some(WatchEnd::Lost) => Some(LOST_REASON),
            Some(WatchEnd::MergedUngated { .. }) => Some(UNGATED_REASON),
        };
        if !stopping {
            self.sync(dispatcher, reason).await;
        }
        self.discard().await;
    }

    /// Posts the phase notes, and the job-log entries while the claim is still held (after a
    /// merged PR is handed on, or the job failed by the watch, it is not: those are not sent).
    async fn sync(&mut self, dispatcher: &Dispatcher, reason: Option<&str>) {
        self.notes
            .sync(dispatcher.api(), &self.key, &self.run, reason)
            .await;
        let claim = dispatcher.claim(&self.job);
        self.log
            .sync(dispatcher.api(), claim.as_ref(), &self.run, reason)
            .await;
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
            Err(err) => tracing::warn!(job, kind = join_kind(&err), "removing the worktree failed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_permanent_error_ends_the_review_at_once_and_a_transient_one_after_an_hour() {
        let permanent = [
            DeliverError::Record("no delivery.json".to_owned()),
            DeliverError::Invalid("x".to_owned()),
        ];
        for err in &permanent {
            assert!(gives_up(err, 1), "{err}");
        }
        let transient = [
            DeliverError::Mcp(savvagent_runner_mcp::McpError::Unreachable(
                "down".to_owned(),
            )),
            DeliverError::Sandbox("x".to_owned()),
        ];
        for err in &transient {
            assert!(!gives_up(err, 1), "{err}");
            assert!(!gives_up(err, MAX_REVIEW_FAILURES - 1), "{err}");
            assert!(gives_up(err, MAX_REVIEW_FAILURES), "{err}");
        }
        assert_eq!(RETRY_WAIT * MAX_REVIEW_FAILURES, Duration::from_secs(3600));
    }
}
