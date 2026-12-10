//! The runner: recovery, N slot loops and the review tasks, until told to stop.

use std::future::Future;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use savvagent_run_store::Phase;
use savvagent_runner_config::{MAX_CONFIG_BYTES, RunnerConfig};
use savvagent_runner_deliver::DeliveryRecord;
use savvagent_runner_mcp::{ClaimHandle, Dispatcher, FailureKind, recover};
use savvagent_runner_supervisor::CommitIdentity;
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};
use tokio::task::JoinSet;

use crate::job::{JobEnd, JobEnv, RunnerSettings, resolve_failed, run_job};
use crate::notes::PhaseNotes;
use crate::review::ReviewTask;
use crate::seams::{RepoTools, SlotTools};

/// How long a slot waits after a claim call fails for a reason other than the endpoint being
/// unreachable (which the dispatcher already waits out).
pub const CLAIM_RETRY_WAIT: Duration = Duration::from_secs(60);

/// Why the runner could not start.
#[derive(Debug, thiserror::Error)]
pub enum RunnerError {
    #[error("{slots} slot(s) registered with Tower but {tools} set(s) of slot tools given")]
    SlotMismatch { slots: usize, tools: usize },
}

/// The runner: what to claim work with and what to run it through.
pub struct Runner {
    /// Registered for every slot already (see `Dispatcher::start`).
    pub dispatcher: Arc<Dispatcher>,
    /// The repositories to take work from; each claim runs in the one it was claimed through.
    pub repos: Vec<RepoTools>,
    /// One per slot: `slots[i]` serves slot `i + 1`, so there are as many as the dispatcher
    /// registered.
    pub slots: Vec<SlotTools>,
    /// Who the runner commits as.
    pub identity: CommitIdentity,
    pub settings: RunnerSettings,
}

impl Runner {
    /// Recovers the claims of an earlier run, then runs every slot until `shutdown` completes.
    ///
    /// Recovery fails a job an earlier runner left mid-run (`runner restarted`) and resumes the
    /// watch of one in review. Each slot then loops: claim the next job, run it. On shutdown
    /// the slots and watches are aborted first (an aborted job stops its agent and writes
    /// nothing), then the keeper is stopped; the claims stay in the state file for the next
    /// start's recovery.
    pub async fn run(self, shutdown: impl Future<Output = ()>) -> Result<(), RunnerError> {
        let Self {
            dispatcher,
            repos,
            slots,
            identity,
            settings,
        } = self;
        let registered = dispatcher.identities().len();
        if registered != slots.len() {
            return Err(RunnerError::SlotMismatch {
                slots: registered,
                tools: slots.len(),
            });
        }
        let repos = Arc::new(repos);
        tokio::pin!(shutdown);

        let mut reviews: JoinSet<()> = JoinSet::new();
        let report = tokio::select! {
            report = recover(&dispatcher) => report,
            () = &mut shutdown => {
                finish(dispatcher, JoinSet::new(), reviews).await;
                return Ok(());
            }
        };
        for (job, why) in &report.dropped {
            tracing::warn!(job, why, "a claim was not recovered");
        }
        for (handle, phase) in report.resumed {
            let env = JobEnv {
                dispatcher: Arc::clone(&dispatcher),
                repos: Arc::clone(&repos),
                tools: slots[tools_index(&handle, slots.len())].clone(),
                identity: identity.clone(),
                settings,
            };
            match resume_review(&env, &handle, phase).await {
                Ok(task) => {
                    let dispatcher = Arc::clone(&dispatcher);
                    reviews.spawn(async move { task.run(&dispatcher).await });
                }
                Err(why) => {
                    tracing::error!(job = %handle.job, why, "cannot resume a job in review");
                    resolve_failed(
                        &env,
                        &handle.job,
                        None,
                        FailureKind::ToolError,
                        "runner error: delivery hand-off",
                    )
                    .await;
                }
            }
        }

        let (to_review, mut from_slots) = unbounded_channel::<ReviewTask>();
        let mut slot_tasks: JoinSet<()> = JoinSet::new();
        for (index, tools) in slots.into_iter().enumerate() {
            let slot = u32::try_from(index + 1).unwrap_or(u32::MAX);
            let env = JobEnv {
                dispatcher: Arc::clone(&dispatcher),
                repos: Arc::clone(&repos),
                tools,
                identity: identity.clone(),
                settings,
            };
            slot_tasks.spawn(slot_loop(env, slot, to_review.clone()));
        }
        drop(to_review);

        loop {
            tokio::select! {
                () = &mut shutdown => break,
                Some(task) = from_slots.recv() => {
                    let dispatcher = Arc::clone(&dispatcher);
                    reviews.spawn(async move { task.run(&dispatcher).await });
                }
                Some(done) = slot_tasks.join_next() => {
                    if let Err(err) = done {
                        tracing::error!(error = %err, "a slot task ended");
                    }
                }
                Some(done) = reviews.join_next() => {
                    if let Err(err) = done {
                        tracing::error!(error = %err, "a review task ended abnormally");
                    }
                }
            }
        }
        finish(dispatcher, slot_tasks, reviews).await;
        Ok(())
    }
}

/// Stops everything: slots and watches first, so a claim the keeper then reports lost is seen
/// by nobody, then the keeper.
async fn finish(dispatcher: Arc<Dispatcher>, mut slots: JoinSet<()>, mut reviews: JoinSet<()>) {
    slots.abort_all();
    reviews.abort_all();
    while slots.join_next().await.is_some() {}
    while reviews.join_next().await.is_some() {}
    match Arc::try_unwrap(dispatcher) {
        Ok(dispatcher) => dispatcher.shutdown().await,
        Err(_) => tracing::warn!("the dispatcher is still in use; leaving it running"),
    }
}

/// Index into the slot tools for the slot that took `handle`'s claim (the first when the
/// restarted runner has fewer slots).
fn tools_index(handle: &ClaimHandle, len: usize) -> usize {
    let index = usize::try_from(handle.slot).unwrap_or(0).saturating_sub(1);
    if index < len { index } else { 0 }
}

/// One slot: claim a job, run it, repeat.
async fn slot_loop(env: JobEnv, slot: u32, reviews: UnboundedSender<ReviewTask>) {
    loop {
        match env.dispatcher.next_claim(slot).await {
            Ok(handle) => {
                let job = handle.job.clone();
                let task = AbortOnDrop(tokio::spawn({
                    let env = env.clone();
                    async move { run_job(&env, handle).await }
                }));
                match task.join().await {
                    Ok(JobEnd::InReview(task)) => {
                        // The receiver is gone only while the runner stops.
                        let _ = reviews.send(*task);
                    }
                    Ok(JobEnd::Resolved | JobEnd::Lost) => {}
                    Err(err) => {
                        // A claim nobody works on must not be renewed for ever.
                        tracing::error!(job, error = %err, "a job panicked; letting its claim go");
                        env.dispatcher.keeper().release(&job);
                    }
                }
            }
            Err(err) => {
                tracing::warn!(slot, error = %err, "cannot claim work; waiting");
                tokio::time::sleep(CLAIM_RETRY_WAIT).await;
            }
        }
    }
}

/// A spawned task that is aborted when its owner is dropped (a slot aborted at shutdown takes
/// its job with it).
struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> AbortOnDrop<T> {
    async fn join(mut self) -> Result<T, tokio::task::JoinError> {
        (&mut self.0).await
    }
}

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The watch of a claim recovered in review (or merged and waiting to be handed on): the
/// delivery record names the base commit, whose `runner.toml` the job ran under.
async fn resume_review(
    env: &JobEnv,
    handle: &ClaimHandle,
    phase: Phase,
) -> Result<ReviewTask, String> {
    let repo = env
        .repo(handle.repo.as_deref())
        .cloned()
        .ok_or("the claim's repository is not configured")?;
    let run = env
        .dispatcher
        .store()
        .run(&handle.job)
        .map_err(|err| err.to_string())?;
    let record = DeliveryRecord::load(&run)
        .map_err(|err| err.to_string())?
        .ok_or("the run has no delivery record")?;
    let config = {
        let clone = repo.clone.clone();
        let base = record.base.clone();
        tokio::task::spawn_blocking(move || config_at(&clone, &base))
            .await
            .map_err(|err| err.to_string())??
    };
    tracing::info!(job = %handle.job, %phase, "resuming a job in review");
    let worktree = run.dir().join("wt");
    Ok(ReviewTask::new(
        &handle.job,
        &record.key,
        run.clone(),
        Arc::new(config),
        repo,
        handle.lost.clone(),
        PhaseNotes::open(&run),
        Some((Arc::clone(&env.tools.workshop), worktree, record.branch)),
    ))
}

/// `.savvagent/runner.toml` as it is at commit `base` of the clone, read by git as the runner
/// (no hooks, no system or user configuration), never from a worktree the slot could change.
fn config_at(clone: &Path, base: &str) -> Result<RunnerConfig, String> {
    let full = matches!(base.len(), 40 | 64)
        && base
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !full {
        return Err("the delivery record's base is not a full commit id".to_owned());
    }
    let output = Command::new("git")
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["-c", "core.hooksPath=/dev/null", "-C"])
        .arg(clone)
        .arg("show")
        .arg(format!("{base}:.savvagent/runner.toml"))
        .stdin(Stdio::null())
        .output()
        .map_err(|err| format!("cannot run git: {err}"))?;
    if !output.status.success() {
        return Err("git cannot read runner.toml at the base commit".to_owned());
    }
    if u64::try_from(output.stdout.len()).map_or(true, |len| len > MAX_CONFIG_BYTES) {
        return Err("runner.toml is too large".to_owned());
    }
    let text = String::from_utf8(output.stdout)
        .map_err(|_| "runner.toml is not valid UTF-8".to_owned())?;
    RunnerConfig::from_toml_str(&text).map_err(|err| format!("runner.toml: {err}"))
}
