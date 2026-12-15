//! One claimed job, start to finish (the async half): the run record, the phase notes, the
//! blocking pipeline, and the call that resolves the claim with Tower.
//!
//! A job always ends in exactly one of: [`Dispatcher::resolve`] with a failure (this module),
//! [`Dispatcher::hand_off`] (inside `watch_pr`, once a merged PR is handed on), or a lost claim,
//! which is not the slot's to resolve. See the crate docs for the rule.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use savvagent_run_store::{Phase, Run, RunStore, StoreError};
use savvagent_runner_agent::contract::sanitize;
use savvagent_runner_mcp::tower::Escalation;
use savvagent_runner_mcp::{
    ClaimHandle, DispatchError, Dispatcher, FailureKind, LostReason, LostSignal, Resolution,
    TowerApi,
};
use savvagent_runner_supervisor::{CommitIdentity, DEFAULT_DRAIN, StopFlag};
use time::OffsetDateTime;
use tokio::sync::mpsc::unbounded_channel;

use crate::issue::{IssueError, IssueInfo, parse_issue};
use crate::joblog::{JobLog, upload_failure_tail};
use crate::kinds::{dispatch_kind, join_kind, lost_kind, mcp_kind};
use crate::notes::PhaseNotes;
use crate::pipeline::{CANCELLED, CancelGate, Ended, Pipeline, Progress};
use crate::recheck::{RecheckRequest, Rechecker};
use crate::review::ReviewTask;
use crate::seams::{RepoTools, SlotTools, Workshop, find_repo};

/// The longest `fail_job` error the runner sends, in characters.
const MAX_ERROR_CHARS: usize = 1000;
/// The reason on the note of a run whose claim was lost.
const LOST_REASON: &str = "claim lost; slot stopped";
/// The `fail_job` error of a job whose escalation Tower never took.
pub(crate) const ESCALATION_NOT_DELIVERED: &str = "runner error: escalation not delivered";
/// The `fail_job` error of a job whose cancel Tower would not take.
pub(crate) const CANCEL_NOT_TAKEN: &str = "runner error: cancel not taken";
/// The phase note of a job Tower could not build a context for (Tower's words go only to the
/// `fail_job` error).
const NO_CONTEXT_FROM_TOWER: &str = "the claim carried no context bundle; Tower could not build it";
/// The most characters of Tower's `context_error` put in a `fail_job` error.
const MAX_CONTEXT_ERROR_CHARS: usize = 200;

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
    /// The line logged when the model API refuses the credential (see [`Runner`]).
    ///
    /// [`Runner`]: crate::Runner
    pub credential_notice: Arc<str>,
}

impl JobEnv {
    /// The repository `repo` names: the one with that slug, else the only one configured (a
    /// claim recovered from an older state file has no repo).
    pub(crate) fn repo(&self, repo: Option<&str>) -> Option<&RepoTools> {
        find_repo(&self.repos, repo)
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

/// The run record's notes for one job (the cursor and the issue key to post them to), and its
/// job log, sent for the claim the dispatcher holds.
struct Notifier {
    notes: PhaseNotes,
    key: Option<String>,
    log: JobLog,
    dispatcher: Arc<Dispatcher>,
}

impl Notifier {
    /// Posts the notes and job-log entries up to the first `at_len` entries of the timeline
    /// (one progress message).
    async fn sync_to(&mut self, api: &TowerApi, run: &Run, at_len: usize, reason: Option<&str>) {
        if let Some(key) = &self.key {
            self.notes.sync_to(api, key, run, at_len, reason).await;
        }
        let claim = self.dispatcher.claim(run.job());
        self.log
            .sync_to(api, claim.as_ref(), run, at_len, reason)
            .await;
    }

    /// Posts every note not posted yet, with `reason` on the last. For when the pipeline has
    /// ended, so no phase is being written.
    async fn sync(&mut self, api: &TowerApi, run: &Run, reason: Option<&str>) {
        self.sync_to(api, run, usize::MAX, reason).await;
    }
}

/// Watches the claim: the first time it is lost the stop flag trips (the agent gets SIGTERM) and
/// the reason is kept. Cancel safe, so it can sit in any `select!` next to slow work.
struct ClaimWatch {
    job: String,
    signal: LostSignal,
    flag: StopFlag,
    reason: Option<LostReason>,
}

impl ClaimWatch {
    /// Completes when the claim is lost for the first time, after tripping the flag; never
    /// completes again.
    async fn lost(&mut self) {
        if self.reason.is_some() {
            return std::future::pending().await;
        }
        let reason = self.signal.lost().await;
        // Only logged, and only its kind (the message is Tower's): a reason never reaches a
        // contract, a resume message or a note.
        tracing::warn!(job = %self.job, kind = lost_kind(&reason), "the claim was lost; stopping the slot");
        self.flag.trip();
        self.reason = Some(reason);
    }
}

/// Watches for a cancel request a claim renewal shows (RUN-81): the first time one does, and
/// delivery has not started, the stop flag trips, so whatever runs (prepare, the agent, verify, a
/// gate) is stopped and the job is cancelled. Cancel safe, like [`ClaimWatch`].
struct CancelWatch {
    job: String,
    signal: LostSignal,
    flag: StopFlag,
    gate: CancelGate,
    seen: bool,
}

impl CancelWatch {
    /// Completes when a cancel request is first seen, after acting on it; never again.
    async fn cancelled(&mut self) {
        if self.seen {
            return std::future::pending().await;
        }
        self.signal.cancelled().await;
        self.seen = true;
        if self.gate.cancel() {
            tracing::info!(job = %self.job, "a cancel was requested; stopping the slot");
            self.flag.trip();
        } else {
            tracing::info!(
                job = %self.job,
                "a cancel was requested after delivery started; delivery goes on"
            );
        }
    }
}

/// Posts the notes one progress message asks for. The post is a call to Tower and can be slow;
/// a claim lost meanwhile still trips the stop flag at once, not once the post is over.
async fn post_progress(
    notifier: &mut Notifier,
    api: &TowerApi,
    run: &Run,
    watch: &mut ClaimWatch,
    progress: Progress,
) {
    let post = notifier.sync_to(api, run, progress.at_len, progress.reason.as_deref());
    tokio::pin!(post);
    loop {
        tokio::select! {
            () = &mut post => return,
            () = watch.lost() => {}
        }
    }
}

/// Answers one check before delivery. A Tower call can be slow, and the check right before the
/// push may retry an unreachable `get_job` for minutes (RUN-47). A claim lost meanwhile trips
/// the stop flag and drops the answer at once (RUN-54): the request's reply goes unanswered, so
/// the blocking half ends the run as `Lost`, as it does for a loss seen after an answer. Only
/// the watch firing drops it, so a claim that is still held always gets its answer.
async fn answer_recheck(
    rechecker: &mut Rechecker,
    api: &TowerApi,
    watch: &mut ClaimWatch,
    request: RecheckRequest,
) {
    // Once seen, `watch.lost()` never completes again, so the select below could not cut the
    // answer short: a claim already lost gets no answer at all.
    if watch.reason.is_some() {
        return;
    }
    let answer = tokio::select! {
        answer = rechecker.answer(api, request.last) => answer,
        () = watch.lost() => {
            tracing::info!(job = %watch.job, "dropping the check before delivery: the claim was lost");
            return;
        }
    };
    // The receiver is gone only when the job's thread is: nobody waits for the answer.
    let _ = request.reply.send(answer);
}

/// The `fail_job` error and the note's reason for a claim without a usable context: `err`, and
/// in the error only, Tower's own reason (one line, invisible characters replaced, cut short)
/// when the bundle is missing because Tower could not build it.
fn context_failure(err: &IssueError, context_error: Option<&str>) -> (String, String) {
    match (err, context_error) {
        (IssueError::NoContext, Some(why)) => {
            let why: String = sanitize(why)
                .chars()
                .map(|c| if c == '\n' || c == '\t' { ' ' } else { c })
                .take(MAX_CONTEXT_ERROR_CHARS)
                .collect();
            (
                format!("{err}: Tower said: {}", why.trim()),
                NO_CONTEXT_FROM_TOWER.to_owned(),
            )
        }
        _ => (err.to_string(), err.to_string()),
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
            &env.dispatcher,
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
    let created = {
        let (store, job, key) = (store.clone(), job.clone(), key.clone());
        let (workshop, repo) = (Arc::clone(&env.tools.workshop), repo.clone());
        tokio::task::spawn_blocking(move || {
            create_run(&store, &job, &key, |worktree| {
                discard_leftover(&*workshop, &repo, worktree, &job);
            })
        })
        .await
    };
    let run = match created {
        Ok(Ok(run)) => run,
        failed => {
            match failed {
                Ok(Err(err)) => tracing::error!(job, error = %err, "cannot create the run record"),
                Err(err) => tracing::error!(
                    job,
                    kind = join_kind(&err),
                    "creating the run record failed"
                ),
                Ok(Ok(_)) => {}
            }
            resolve_failed(
                &env.dispatcher,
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
        log: JobLog::open(&run),
        dispatcher: Arc::clone(&env.dispatcher),
    };
    notifier.sync(&api, &run, None).await;

    let info = match parsed {
        Ok(info) => info,
        Err(err) => {
            let (error, reason) = context_failure(&err, handle.context_error.as_deref());
            // Tower's words are not logged: only that it sent some.
            tracing::warn!(
                job,
                error = %err,
                tower_reason = handle.context_error.is_some(),
                "the claim's context is unusable"
            );
            fail_run(&run);
            notifier.sync(&api, &run, Some(&reason)).await;
            resolve_failed(
                &env.dispatcher,
                &job,
                Some(&run),
                FailureKind::ContextMissing,
                &error,
            )
            .await;
            return JobEnd::Resolved;
        }
    };

    let flag = StopFlag::new();
    let _trip = TripOnDrop(flag.clone());
    let (tx, mut progress) = unbounded_channel::<Progress>();
    let (recheck_tx, mut rechecks) = unbounded_channel::<RecheckRequest>();
    let gate = CancelGate::default();
    let mut rechecker = Rechecker {
        job: job.clone(),
        key: info.key.clone(),
        repo: repo_slug.clone(),
        seen: handle.ticket_changed_at.clone().map(Some),
    };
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
        cancel: gate.clone(),
        progress: tx,
        rechecks: recheck_tx,
    };
    let mut work = tokio::task::spawn_blocking(move || pipeline.execute());
    let mut watch = ClaimWatch {
        job: job.clone(),
        signal: handle.lost.clone(),
        flag: flag.clone(),
        reason: None,
    };
    let mut cancel = CancelWatch {
        job: job.clone(),
        signal: handle.lost.clone(),
        flag: flag.clone(),
        gate,
        seen: false,
    };
    let joined = loop {
        tokio::select! {
            joined = &mut work => break joined,
            Some(message) = progress.recv() => {
                post_progress(&mut notifier, &api, &run, &mut watch, message).await;
            }
            Some(request) = rechecks.recv() => {
                answer_recheck(&mut rechecker, &api, &mut watch, request).await;
            }
            () = watch.lost() => {}
            () = cancel.cancelled() => {}
        }
    };
    while let Ok(message) = progress.try_recv() {
        notifier
            .sync_to(&api, &run, message.at_len, message.reason.as_deref())
            .await;
    }

    let ended = match joined {
        Ok(ended) => ended,
        Err(err) => {
            // A panic's message is the code's own words, perhaps a path or a value: kind only.
            tracing::error!(job, kind = join_kind(&err), "the job's thread failed");
            fail_run(&run);
            Ended::Failed {
                kind: FailureKind::ToolError,
                error: "runner error: internal".to_owned(),
            }
        }
    };
    finish(
        env,
        notifier,
        &run,
        &info,
        &handle,
        &repo,
        watch.reason,
        ended,
    )
    .await
}

/// What the slot does once the blocking half is over.
#[allow(clippy::too_many_arguments)]
async fn finish(
    env: &JobEnv,
    mut notifier: Notifier,
    run: &Run,
    info: &IssueInfo,
    handle: &ClaimHandle,
    repo: &RepoTools,
    lost_reason: Option<LostReason>,
    ended: Ended,
) -> JobEnd {
    let api = Arc::clone(env.dispatcher.api());
    let dispatcher = &*env.dispatcher;
    let job = handle.job.as_str();
    match ended {
        Ended::InReview {
            config,
            worktree,
            branch,
        } => {
            notifier.sync(&api, run, None).await;
            JobEnd::InReview(Box::new(ReviewTask::new(
                job,
                &info.key,
                run.clone(),
                config,
                repo.clone(),
                handle.lost.clone(),
                notifier.notes,
                notifier.log,
                Some((Arc::clone(&env.tools.workshop), worktree, branch)),
            )))
        }
        Ended::Failed { kind, error } => {
            notifier.sync(&api, run, None).await;
            fail_with_tail(dispatcher, &api, job, run, kind, &error).await;
            JobEnd::Resolved
        }
        Ended::Escalated {
            escalation,
            kind,
            error,
        } => {
            notifier.sync(&api, run, None).await;
            let delivered = match escalation {
                Some(escalation) => escalate(&api, job, &escalation).await,
                None => true,
            };
            if delivered {
                fail_with_tail(dispatcher, &api, job, run, kind, &error).await;
            } else {
                // `BLOCKED_ON_HUMAN` promises a person that a request to decide is waiting. It
                // is not, so the job fails as the runner's own error instead.
                fail_with_tail(
                    dispatcher,
                    &api,
                    job,
                    run,
                    FailureKind::ToolError,
                    ESCALATION_NOT_DELIVERED,
                )
                .await;
            }
            JobEnd::Resolved
        }
        Ended::Cancelled => {
            notifier.sync(&api, run, None).await;
            resolve_cancelled(dispatcher, job, run).await;
            JobEnd::Resolved
        }
        Ended::CredentialRejected => {
            // Before anything that waits on Tower, so no other slot claims a job meanwhile;
            // logged by the first job only.
            if dispatcher.stop_claiming() {
                tracing::error!("{}", env.credential_notice);
            }
            notifier.sync(&api, run, None).await;
            resolve_repended(dispatcher, job, run).await;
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

/// Fails `job` like [`resolve_failed`]; once Tower took that, uploads the failing phase's output
/// tail with the claim it was failed with (Tower takes it for 30 minutes after `fail_job`). The
/// upload runs as a task of its own, so it holds up neither the job's resolution nor the slot;
/// a runner that stops meanwhile drops it.
async fn fail_with_tail(
    dispatcher: &Dispatcher,
    api: &Arc<TowerApi>,
    job: &str,
    run: &Run,
    kind: FailureKind,
    error: &str,
) {
    // Taken first: resolving releases the claim.
    let claim = dispatcher.claim(job);
    let failed = resolve_failed(dispatcher, job, Some(run), kind, error).await;
    if let (true, Some(claim)) = (failed, claim) {
        let (api, run) = (Arc::clone(api), run.clone());
        tokio::spawn(async move { upload_failure_tail(&api, &claim, &run).await });
    }
}

/// Creates the job's run. A run directory left by an earlier claim of the same job (a person
/// re-pended it) is moved aside to `<job>-prev<N>`, so nothing of it is overwritten; first
/// `leftover` is called with the worktree it holds, when it holds one, so the clone's record of
/// that worktree and its branch do not outlive the directory.
fn create_run(
    store: &RunStore,
    job: &str,
    key: &str,
    leftover: impl FnOnce(&Path),
) -> Result<Run, StoreError> {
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
            let worktree = from.join("wt");
            if std::fs::symlink_metadata(&worktree).is_ok() {
                leftover(&worktree);
            }
            std::fs::rename(&from, &to).map_err(|source| StoreError::Io { path: from, source })?;
            store.create_run(job, key, OffsetDateTime::now_utc())
        }
        other => other,
    }
}

/// Best effort: takes back and removes the worktree (and its branch) an earlier claim of `job`
/// left, found through the clone's own record of it. Logged, never fatal: the new run does not
/// depend on it.
fn discard_leftover(workshop: &dyn Workshop, repo: &RepoTools, worktree: &Path, job: &str) {
    let Some(branch) = crate::gitq::worktree_branch(&repo.clone, worktree) else {
        tracing::warn!(
            job,
            "an earlier run's worktree is not registered with the clone; left as it is"
        );
        return;
    };
    match workshop.discard(&repo.clone, worktree, &branch) {
        Ok(()) => tracing::info!(job, "removed the worktree an earlier run left"),
        Err(err) => tracing::warn!(
            job,
            error = %err,
            "could not remove the worktree an earlier run left"
        ),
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

/// Sends `escalation`; once more if it fails. True when Tower took it. A failure after that is
/// logged and reported to the caller, which must not tell Tower a person is waiting.
///
/// A response lost after Tower took the call makes the retry a second escalation: the call
/// cannot be told apart from a refusal and is not idempotent. A duplicate request to decide is
/// accepted as the lesser harm; a missed one would leave the job blocked on nobody.
async fn escalate(api: &TowerApi, job: &str, escalation: &Escalation) -> bool {
    for attempt in 1..=2 {
        match api.escalate_issue(escalation).await {
            Ok(_) => return true,
            Err(err) => {
                tracing::warn!(job, attempt, kind = mcp_kind(&err), "escalate_issue failed");
            }
        }
    }
    false
}

/// Fails `job` with Tower. A refusal that is not a claim refusal is tried once more; after that
/// the claim is let go locally. A claim refusal means the claim is not ours: `get_job` says
/// whether an earlier attempt of this call got through. A job is never re-pended or retried
/// here. True when this runner's `fail_job` was taken (by this call or, after a lost answer, an
/// earlier attempt of it).
pub(crate) async fn resolve_failed(
    dispatcher: &Dispatcher,
    job: &str,
    run: Option<&Run>,
    kind: FailureKind,
    error: &str,
) -> bool {
    let error = bounded(run, error);
    for attempt in 1..=2 {
        let resolution = Resolution::Fail {
            kind,
            error: error.clone(),
        };
        match dispatcher.resolve(job, resolution).await {
            Ok(()) => return true,
            Err(DispatchError::Mcp(err)) if err.is_claim_refusal() => {
                return check_resolved(dispatcher, job).await;
            }
            Err(DispatchError::NotHeld(_)) => {
                tracing::warn!(job, "no claim is held for the job any more");
                return false;
            }
            Err(err) => tracing::warn!(
                job,
                attempt,
                kind = dispatch_kind(&err),
                "could not fail the job"
            ),
        }
    }
    dispatcher.keeper().release(job);
    tracing::error!(job, "the job could not be failed; its claim was let go");
    false
}

/// The `fail_job` error of a job the model API refused that could not be re-pended.
pub(crate) const CREDENTIAL_NOT_REPENDED: &str =
    "runner error: the model API refused the runner's credential";

/// Hands `job` back to the queue (RUN-43): the job did nothing wrong, so it is re-pended, not
/// failed, and needs no person to re-pend it. Tried twice; a claim refusal means the claim is
/// not ours any more. When it cannot be re-pended the job is failed as the runner's own error,
/// so the claim is never left held with nobody working it.
async fn resolve_repended(dispatcher: &Dispatcher, job: &str, run: &Run) {
    for attempt in 1..=2 {
        match dispatcher.resolve(job, Resolution::Repend).await {
            Ok(()) => {
                tracing::info!(job, "the job was handed back to the queue");
                return;
            }
            Err(DispatchError::Mcp(err)) if err.is_claim_refusal() => {
                // An earlier attempt may have got through: the job is then pending (or taken).
                tracing::info!(
                    job,
                    "the claim is no longer ours; the job is not re-pended here"
                );
                return;
            }
            Err(DispatchError::NotHeld(_)) => {
                tracing::warn!(job, "no claim is held for the job any more");
                return;
            }
            Err(err) => tracing::warn!(
                job,
                attempt,
                kind = dispatch_kind(&err),
                "could not re-pend the job"
            ),
        }
    }
    resolve_failed(
        dispatcher,
        job,
        Some(run),
        FailureKind::ToolError,
        CREDENTIAL_NOT_REPENDED,
    )
    .await;
}

/// Cancels `job` with Tower after a cancel request (RUN-24), like [`resolve_repended`]: tried
/// twice; a claim refusal means the claim is not ours any more. When Tower will not take it the
/// job is failed as the runner's own error, so the claim is never left held.
async fn resolve_cancelled(dispatcher: &Dispatcher, job: &str, run: &Run) {
    for attempt in 1..=2 {
        let resolution = Resolution::Cancel {
            note: format!("runner: {CANCELLED}"),
        };
        match dispatcher.resolve(job, resolution).await {
            Ok(()) => {
                tracing::info!(job, "the job was cancelled");
                return;
            }
            Err(DispatchError::Mcp(err)) if err.is_claim_refusal() => {
                tracing::info!(
                    job,
                    "the claim is no longer ours; the job is not cancelled here"
                );
                return;
            }
            Err(DispatchError::NotHeld(_)) => {
                tracing::warn!(job, "no claim is held for the job any more");
                return;
            }
            Err(err) => tracing::warn!(
                job,
                attempt,
                kind = dispatch_kind(&err),
                "could not cancel the job"
            ),
        }
    }
    resolve_failed(
        dispatcher,
        job,
        Some(run),
        FailureKind::ToolError,
        CANCEL_NOT_TAKEN,
    )
    .await;
}

/// After a claim refusal: was the job already finished by an earlier attempt? True when it is
/// failed.
async fn check_resolved(dispatcher: &Dispatcher, job: &str) -> bool {
    match dispatcher.api().get_job(job).await {
        Ok(found)
            if matches!(
                found.status.as_deref(),
                Some("failed" | "completed" | "awaiting-deploy")
            ) =>
        {
            tracing::info!(job, status = ?found.status, "the job is already resolved");
            found.status.as_deref() == Some("failed")
        }
        Ok(found) => {
            tracing::warn!(job, status = ?found.status, "the claim is lost and the job is not resolved");
            false
        }
        Err(err) => {
            tracing::warn!(
                job,
                kind = mcp_kind(&err),
                "cannot read the job after a refusal"
            );
            false
        }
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
        let first = create_run(&store, "job-1", "RUN-1", |_| panic!("no worktree")).unwrap();
        std::fs::write(first.dir().join("marker"), "old").unwrap();
        let second = create_run(&store, "job-1", "RUN-1", |_| panic!("no worktree")).unwrap();
        assert!(!second.dir().join("marker").exists());
        assert!(tmp.path().join("job-1-prev1/marker").exists());
        let third = create_run(&store, "job-1", "RUN-1", |_| panic!("no worktree")).unwrap();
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

    #[test]
    fn a_leftover_worktree_is_handed_over_before_the_run_is_moved_aside() {
        let tmp = tempfile::tempdir().unwrap();
        let store = RunStore::open(tmp.path());
        let first = create_run(&store, "job-1", "RUN-1", |_| {}).unwrap();
        std::fs::create_dir(first.dir().join("wt")).unwrap();
        let mut seen = None;
        create_run(&store, "job-1", "RUN-1", |wt| {
            // Still in place when it is called.
            assert!(wt.is_dir());
            seen = Some(wt.to_path_buf());
        })
        .unwrap();
        assert_eq!(seen, Some(tmp.path().join("job-1/wt")));
        assert!(tmp.path().join("job-1-prev1/wt").is_dir());
    }

    /// A transport that holds every `add_issue_note` until the test lets it through.
    struct SlowNotes {
        inner: Arc<dyn savvagent_runner_mcp::Transport>,
        gate: Arc<tokio::sync::Notify>,
    }

    impl savvagent_runner_mcp::Transport for SlowNotes {
        fn send(
            &self,
            message: serde_json::Value,
        ) -> savvagent_runner_mcp::transport::BoxFuture<
            '_,
            Result<Option<serde_json::Value>, savvagent_runner_mcp::TransportError>,
        > {
            let slow =
                message["method"] == "tools/call" && message["params"]["name"] == "add_issue_note";
            Box::pin(async move {
                if slow {
                    self.gate.notified().await;
                }
                self.inner.send(message).await
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_lost_claim_trips_the_stop_flag_while_a_note_is_still_being_sent() {
        use savvagent_runner_mcp::McpClient;
        use savvagent_runner_mcp::state::StateDir;
        use savvagent_runner_mcp::testkit::FakeTower;

        let fake = FakeTower::new();
        fake.add_job("job-1", "RUN-1", "runner");
        let gate = Arc::new(tokio::sync::Notify::new());
        let transport = Arc::new(SlowNotes {
            inner: fake.transport(),
            gate: Arc::clone(&gate),
        });
        let tmp = tempfile::tempdir().unwrap();
        let store = RunStore::open(tmp.path().join("runs"));
        let dispatcher = Dispatcher::start(
            Arc::new(TowerApi::new(McpClient::new(transport))),
            savvagent_runner_mcp::DispatchConfig {
                repos: vec!["runner".to_owned()],
                slots: 1,
                host: "h".to_owned(),
                name_prefix: "runner".to_owned(),
            },
            StateDir::open(tmp.path().join("state")).unwrap(),
            store.clone(),
        )
        .await
        .unwrap();
        let handle = dispatcher.next_claim(1).await.unwrap();
        let run = store
            .create_run("job-1", "RUN-1", datetime!(2026-12-10 12:00 UTC))
            .unwrap();
        let dispatcher = Arc::new(dispatcher);
        let mut notifier = Notifier {
            notes: PhaseNotes::open(&run),
            key: Some("RUN-1".to_owned()),
            log: JobLog::open(&run),
            dispatcher: Arc::clone(&dispatcher),
        };
        let flag = StopFlag::new();
        let mut watch = ClaimWatch {
            job: "job-1".to_owned(),
            signal: handle.lost.clone(),
            flag: flag.clone(),
            reason: None,
        };
        let api = Arc::clone(dispatcher.api());

        // The note is stuck in flight; the keeper's next renewal (10 minutes) is refused.
        fake.refuse_renewals("job-1", "not_claim_holder");
        {
            let post = post_progress(
                &mut notifier,
                &api,
                &run,
                &mut watch,
                Progress {
                    at_len: 1,
                    reason: None,
                },
            );
            tokio::pin!(post);
            let waited = tokio::time::timeout(Duration::from_secs(11 * 60), &mut post).await;
            assert!(waited.is_err(), "the post is still in flight");
            assert!(
                flag.is_tripped(),
                "the stop flag must not wait for the note to be sent"
            );

            // Once the note goes through, the post ends and keeps the reason.
            gate.notify_one();
            post.as_mut().await;
        }
        assert!(watch.reason.is_some());
        assert_eq!(fake.calls_named("add_issue_note").len(), 1);
        drop(notifier);
        Arc::try_unwrap(dispatcher).unwrap().shutdown().await;
    }

    /// RUN-54: a check asked for after the claim was already seen lost is not answered and
    /// reads nothing, rather than waiting out the retries before the push.
    #[tokio::test(start_paused = true)]
    async fn a_check_after_the_claim_was_lost_is_not_answered() {
        use savvagent_runner_mcp::McpClient;
        use savvagent_runner_mcp::state::StateDir;
        use savvagent_runner_mcp::testkit::FakeTower;

        let fake = FakeTower::new();
        fake.add_job("job-1", "RUN-1", "runner");
        let tmp = tempfile::tempdir().unwrap();
        let dispatcher = Dispatcher::start(
            Arc::new(TowerApi::new(McpClient::new(fake.transport()))),
            savvagent_runner_mcp::DispatchConfig {
                repos: vec!["runner".to_owned()],
                slots: 1,
                host: "h".to_owned(),
                name_prefix: "runner".to_owned(),
            },
            StateDir::open(tmp.path().join("state")).unwrap(),
            RunStore::open(tmp.path().join("runs")),
        )
        .await
        .unwrap();
        let handle = dispatcher.next_claim(1).await.unwrap();
        // Every read of the job would be retried for the whole wait before the push.
        fake.get_job_unreachable_after("job-1", 0, usize::MAX);
        let mut rechecker = Rechecker {
            job: "job-1".to_owned(),
            key: "RUN-1".to_owned(),
            repo: "runner".to_owned(),
            seen: None,
        };
        let mut watch = ClaimWatch {
            job: "job-1".to_owned(),
            signal: handle.lost.clone(),
            flag: StopFlag::new(),
            reason: Some(LostReason::Expired),
        };
        let (reply, answer) = tokio::sync::oneshot::channel();
        let api = Arc::clone(dispatcher.api());

        let checked = tokio::time::timeout(
            Duration::from_secs(1),
            answer_recheck(
                &mut rechecker,
                &api,
                &mut watch,
                RecheckRequest { last: true, reply },
            ),
        )
        .await;
        assert!(checked.is_ok(), "the check waited on a lost claim");
        assert!(
            answer.await.is_err(),
            "a lost claim's check is not answered"
        );
        assert!(fake.attempts_named("get_job").is_empty());
        dispatcher.shutdown().await;
    }
}
