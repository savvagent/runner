//! One claimed job, start to finish (the async half): the run record, the phase notes, the
//! blocking pipeline, and the call that resolves the claim with Tower.
//!
//! A job always ends in exactly one of: [`Dispatcher::resolve`] with a failure (this module),
//! [`Dispatcher::hand_off`] (inside `watch_pr`, once a merged PR is handed on), or a lost claim,
//! which is not the slot's to resolve. See the crate docs for the rule.

use std::sync::Arc;
use std::time::Duration;

use savvagent_run_store::{Phase, Run, RunStore, StoreError};
use savvagent_runner_mcp::tower::Escalation;
use savvagent_runner_mcp::{
    ClaimHandle, DispatchError, Dispatcher, FailureKind, LostReason, Resolution, TowerApi,
};
use savvagent_runner_supervisor::{CommitIdentity, DEFAULT_DRAIN, StopFlag};
use time::OffsetDateTime;
use tokio::sync::mpsc::unbounded_channel;

use crate::issue::{IssueInfo, parse_issue};
use crate::notes::PhaseNotes;
use crate::pipeline::{Ended, Pipeline, Progress};
use crate::review::ReviewTask;
use crate::seams::{RepoTools, SlotTools};

/// The longest `fail_job` error the runner sends, in characters.
const MAX_ERROR_CHARS: usize = 1000;
/// The reason on the note of a run whose claim was lost.
const LOST_REASON: &str = "claim lost; slot stopped";

/// Timing a runner can change (the e2e tests do).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunnerSettings {
    /// How long a stopped agent gets to exit after SIGTERM before it is killed.
    pub drain: Duration,
}

impl Default for RunnerSettings {
    fn default() -> Self {
        Self {
            drain: DEFAULT_DRAIN,
        }
    }
}

/// What a slot runs its jobs with.
#[derive(Clone)]
pub struct JobEnv {
    pub dispatcher: Arc<Dispatcher>,
    /// Every repository the runner takes work from.
    pub repos: Arc<Vec<RepoTools>>,
    pub tools: SlotTools,
    pub identity: CommitIdentity,
    pub settings: RunnerSettings,
}

impl JobEnv {
    /// The repository `repo` names: the one with that slug, else the only one configured (a
    /// claim recovered from an older state file has no repo).
    pub(crate) fn repo(&self, repo: Option<&str>) -> Option<&RepoTools> {
        match repo {
            Some(slug) => self.repos.iter().find(|r| r.slug == slug),
            None if self.repos.len() == 1 => self.repos.first(),
            None => None,
        }
    }
}

/// How [`run_job`] ended.
pub enum JobEnd {
    /// The job was failed with Tower, or Tower no longer took the resolution: nothing more.
    Resolved,
    /// The claim was lost: the run is failed (unless the runner is stopping) and Tower was told
    /// nothing, because the claim is not this slot's any more.
    Lost,
    /// The PR is open: run the task (the slot is free meanwhile).
    InReview(Box<ReviewTask>),
}

impl std::fmt::Debug for JobEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Resolved => f.write_str("Resolved"),
            Self::Lost => f.write_str("Lost"),
            Self::InReview(task) => write!(f, "InReview({})", task.job()),
        }
    }
}

/// Trips its flag when dropped: a job future that is dropped (the runner is shutting down) stops
/// the agent its blocking thread is supervising.
struct TripOnDrop(StopFlag);

impl Drop for TripOnDrop {
    fn drop(&mut self) {
        self.0.trip();
    }
}

/// The run record's notes for one job: the cursor and the issue key to post them to.
struct Notifier {
    notes: PhaseNotes,
    key: Option<String>,
}

impl Notifier {
    async fn sync(&mut self, api: &TowerApi, run: &Run, reason: Option<&str>) {
        if let Some(key) = &self.key {
            self.notes.sync(api, key, run, reason).await;
        }
    }
}

/// Runs `handle`'s job to the end of the slot's part in it.
pub async fn run_job(env: &JobEnv, handle: ClaimHandle) -> JobEnd {
    let job = handle.job.clone();
    let api = Arc::clone(env.dispatcher.api());
    let store = env.dispatcher.store().clone();

    let Some(repo) = env.repo(handle.repo.as_deref()).cloned() else {
        tracing::error!(job, "the claim's repository is not configured");
        resolve_failed(
            env,
            &job,
            None,
            FailureKind::ToolError,
            "runner error: repository not configured",
        )
        .await;
        return JobEnd::Resolved;
    };

    let repo_slug = repo.slug.clone();
    let parsed = parse_issue(
        handle.context.as_ref(),
        handle.ticket_ref.as_deref(),
        &repo_slug,
    );
    let key = match &parsed {
        Ok(info) => info.key.clone(),
        Err(_) => handle.ticket_ref.clone().unwrap_or_else(|| job.clone()),
    };
    let run = match create_run(&store, &job, &key) {
        Ok(run) => run,
        Err(err) => {
            tracing::error!(job, error = %err, "cannot create the run record");
            resolve_failed(
                env,
                &job,
                None,
                FailureKind::ToolError,
                "runner error: run record",
            )
            .await;
            return JobEnd::Resolved;
        }
    };
    let mut notifier = Notifier {
        notes: PhaseNotes::open(&run),
        key: (handle.ticket_ref.is_some() || parsed.is_ok()).then(|| key.clone()),
    };
    notifier.sync(&api, &run, None).await;

    let info = match parsed {
        Ok(info) => info,
        Err(err) => {
            let text = err.to_string();
            tracing::warn!(job, error = %text, "the claim's context is unusable");
            fail_run(&run);
            notifier.sync(&api, &run, Some(&text)).await;
            resolve_failed(env, &job, Some(&run), FailureKind::ContextMissing, &text).await;
            return JobEnd::Resolved;
        }
    };

    let flag = StopFlag::new();
    let _trip = TripOnDrop(flag.clone());
    let (tx, mut progress) = unbounded_channel::<Progress>();
    let pipeline = Pipeline {
        job: job.clone(),
        run: run.clone(),
        info: info.clone(),
        attempts: handle.attempts,
        repo: repo.clone(),
        tools: env.tools.clone(),
        identity: env.identity.clone(),
        drain: env.settings.drain,
        flag: flag.clone(),
        lost: handle.lost.clone(),
        progress: tx,
    };
    let mut work = tokio::task::spawn_blocking(move || pipeline.execute());
    let mut lost = handle.lost.clone();
    let mut lost_reason: Option<LostReason> = None;
    let joined = loop {
        tokio::select! {
            joined = &mut work => break joined,
            Some(reason) = progress.recv() => {
                notifier.sync(&api, &run, reason.as_deref()).await;
            }
            reason = lost.lost(), if lost_reason.is_none() => {
                // Only logged: a reason never reaches a contract, a resume message or a note.
                tracing::warn!(job, ?reason, "the claim was lost; stopping the slot");
                flag.trip();
                lost_reason = Some(reason);
            }
        }
    };
    while let Ok(reason) = progress.try_recv() {
        notifier.sync(&api, &run, reason.as_deref()).await;
    }

    let ended = match joined {
        Ok(ended) => ended,
        Err(err) => {
            tracing::error!(job, error = %err, "the job's thread failed");
            fail_run(&run);
            Ended::Failed {
                kind: FailureKind::ToolError,
                error: "runner error: internal".to_owned(),
            }
        }
    };
    finish(env, notifier, &run, &info, &handle, lost_reason, ended).await
}

/// What the slot does once the blocking half is over.
async fn finish(
    env: &JobEnv,
    mut notifier: Notifier,
    run: &Run,
    info: &IssueInfo,
    handle: &ClaimHandle,
    lost_reason: Option<LostReason>,
    ended: Ended,
) -> JobEnd {
    let api = Arc::clone(env.dispatcher.api());
    let job = handle.job.as_str();
    match ended {
        Ended::InReview {
            config,
            worktree,
            branch,
        } => {
            notifier.sync(&api, run, None).await;
            let repo = env.repo(handle.repo.as_deref()).cloned();
            match repo {
                Some(repo) => JobEnd::InReview(Box::new(ReviewTask::new(
                    job,
                    &info.key,
                    run.clone(),
                    config,
                    repo,
                    handle.lost.clone(),
                    notifier.notes,
                    Some((Arc::clone(&env.tools.workshop), worktree, branch)),
                ))),
                None => JobEnd::Resolved,
            }
        }
        Ended::Failed { kind, error } => {
            notifier.sync(&api, run, None).await;
            resolve_failed(env, job, Some(run), kind, &error).await;
            JobEnd::Resolved
        }
        Ended::Escalated {
            escalation,
            kind,
            error,
        } => {
            notifier.sync(&api, run, None).await;
            if let Some(escalation) = escalation {
                escalate(&api, job, &escalation).await;
            }
            resolve_failed(env, job, Some(run), kind, &error).await;
            JobEnd::Resolved
        }
        Ended::Lost => {
            // A runner that is stopping writes nothing: its next start fails the job as
            // `runner restarted`. A lost claim ends the run, and tells Tower nothing.
            let reason = lost_reason.or_else(|| handle.lost.reason());
            let stopping = matches!(reason, None | Some(LostReason::KeeperStopped));
            if !stopping {
                fail_run(run);
                notifier.sync(&api, run, Some(LOST_REASON)).await;
            }
            JobEnd::Lost
        }
    }
}

/// Creates the job's run. A run directory left by an earlier claim of the same job (a person
/// re-pended it) is moved aside to `<job>-prev<N>`, so nothing of it is overwritten.
fn create_run(store: &RunStore, job: &str, key: &str) -> Result<Run, StoreError> {
    let now = OffsetDateTime::now_utc();
    match store.create_run(job, key, now) {
        Err(StoreError::AlreadyExists(_)) => {
            let from = store.root().join(job);
            let to = (1..1000)
                .map(|n| store.root().join(format!("{job}-prev{n}")))
                .find(|path| std::fs::symlink_metadata(path).is_err())
                .ok_or_else(|| {
                    StoreError::InvalidValue("too many earlier runs of this job".to_owned())
                })?;
            std::fs::rename(&from, &to).map_err(|source| StoreError::Io { path: from, source })?;
            store.create_run(job, key, OffsetDateTime::now_utc())
        }
        other => other,
    }
}

/// Marks the run failed unless it is over already.
pub(crate) fn fail_run(run: &Run) {
    let result = run.summary().and_then(|summary| {
        if summary.current.is_terminal() {
            Ok(())
        } else {
            run.set_phase(Phase::Failed, OffsetDateTime::now_utc())
                .map(drop)
        }
    });
    if let Err(err) = result {
        tracing::error!(job = run.job(), error = %err, "could not mark the run failed");
    }
}

/// `text` as a `fail_job` error: redacted through the run when there is one, cut to
/// [`MAX_ERROR_CHARS`].
fn bounded(run: Option<&Run>, text: &str) -> String {
    let text = match run {
        Some(run) => run.redact_text(text),
        None => text.to_owned(),
    };
    text.chars().take(MAX_ERROR_CHARS).collect()
}

/// Sends `escalation`; once more if it fails. A failure after that is logged: the job is failed
/// anyway, and its note says why.
async fn escalate(api: &TowerApi, job: &str, escalation: &Escalation) {
    for attempt in 1..=2 {
        match api.escalate_issue(escalation).await {
            Ok(_) => return,
            Err(err) => tracing::warn!(job, attempt, error = %err, "escalate_issue failed"),
        }
    }
}

/// Fails `job` with Tower. A refusal that is not a claim refusal is tried once more; after that
/// the claim is let go locally. A claim refusal means the claim is not ours: `get_job` says
/// whether an earlier attempt of this call got through. A job is never re-pended or retried
/// here.
pub(crate) async fn resolve_failed(
    env: &JobEnv,
    job: &str,
    run: Option<&Run>,
    kind: FailureKind,
    error: &str,
) {
    let error = bounded(run, error);
    for attempt in 1..=2 {
        let resolution = Resolution::Fail {
            kind,
            error: error.clone(),
        };
        match env.dispatcher.resolve(job, resolution).await {
            Ok(()) => return,
            Err(DispatchError::Mcp(err)) if err.is_claim_refusal() => {
                check_resolved(&env.dispatcher, job).await;
                return;
            }
            Err(DispatchError::NotHeld(_)) => {
                tracing::warn!(job, "no claim is held for the job any more");
                return;
            }
            Err(err) => tracing::warn!(job, attempt, error = %err, "could not fail the job"),
        }
    }
    env.dispatcher.keeper().release(job);
    tracing::error!(job, "the job could not be failed; its claim was let go");
}

/// After a claim refusal: was the job already finished by an earlier attempt?
async fn check_resolved(dispatcher: &Dispatcher, job: &str) {
    match dispatcher.api().get_job(job).await {
        Ok(found)
            if matches!(
                found.status.as_deref(),
                Some("failed" | "completed" | "awaiting-deploy")
            ) =>
        {
            tracing::info!(job, status = ?found.status, "the job is already resolved");
        }
        Ok(found) => {
            tracing::warn!(job, status = ?found.status, "the claim is lost and the job is not resolved");
        }
        Err(err) => tracing::warn!(job, error = %err, "cannot read the job after a refusal"),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use time::macros::datetime;

    use super::*;

    #[test]
    fn a_leftover_run_is_moved_aside() {
        let tmp = tempfile::tempdir().unwrap();
        let store = RunStore::open(tmp.path());
        let first = create_run(&store, "job-1", "RUN-1").unwrap();
        std::fs::write(first.dir().join("marker"), "old").unwrap();
        let second = create_run(&store, "job-1", "RUN-1").unwrap();
        assert!(!second.dir().join("marker").exists());
        assert!(tmp.path().join("job-1-prev1/marker").exists());
        let third = create_run(&store, "job-1", "RUN-1").unwrap();
        assert!(tmp.path().join("job-1-prev2").is_dir());
        assert_eq!(third.summary().unwrap().current, Phase::Claimed);
    }

    #[test]
    fn errors_are_redacted_and_cut() {
        let tmp = tempfile::tempdir().unwrap();
        let run = RunStore::open(tmp.path())
            .create_run("job-1", "RUN-1", datetime!(2026-12-10 12:00 UTC))
            .unwrap();
        assert!(run.register_secret("sk-ant-api03-supersecretvalue"));
        let text = bounded(Some(&run), "leaked sk-ant-api03-supersecretvalue here");
        assert!(!text.contains("supersecret"), "{text}");
        assert_eq!(
            bounded(None, &"x".repeat(5000)).chars().count(),
            MAX_ERROR_CHARS
        );
    }
}
