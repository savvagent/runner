//! The runner: recovery, N slot loops and the review tasks, until told to stop.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use savvagent_run_store::{Phase, RunStore};
use savvagent_runner_config::{MAX_CONFIG_BYTES, RunnerConfig};
use savvagent_runner_deliver::DeliveryRecord;
use savvagent_runner_mcp::{ClaimHandle, DispatchError, Dispatcher, FailureKind, recover};
use savvagent_runner_prepare::{
    PrepareError, StaleDiscard, StaleWorktree, config_at as trunk_config, fetch_trunk,
    stale_worktrees,
};
use savvagent_runner_supervisor::CommitIdentity;
use tokio::sync::mpsc::{Sender, UnboundedSender, channel, unbounded_channel};
use tokio::task::JoinSet;

use crate::gitq::{BlobError, blob_at};
use crate::job::{JobEnd, JobEnv, RunnerSettings, fail_run, resolve_failed, run_job};
use crate::joblog::JobLog;
use crate::kinds::{dispatch_kind, join_kind};
use crate::notes::PhaseNotes;
use crate::pause::{PauseCause, RepoPauses, TRUNK_POLL};
use crate::review::ReviewTask;
use crate::seams::{RepoTools, SlotTools, TreeOwner, Workshop, find_repo};

/// How long a slot waits after a claim call fails for a reason other than the endpoint being
/// unreachable (which the dispatcher already waits out).
pub const CLAIM_RETRY_WAIT: Duration = Duration::from_secs(60);
/// How long a slot task that ended on its own (it panicked) waits before it is started again.
pub const SLOT_RESPAWN_WAIT: Duration = Duration::from_secs(5);

/// Why the runner could not start or stop cleanly.
#[derive(Debug, thiserror::Error)]
pub enum RunnerError {
    #[error("{slots} slot(s) registered with Tower but {tools} set(s) of slot tools given")]
    SlotMismatch { slots: usize, tools: usize },
    /// A slot's home could not be emptied: something an earlier job left may still be there, and
    /// the next job must not see it. Fix it by hand, then start again.
    #[error("cannot empty slot {slot}'s home: {detail}")]
    Sweep { slot: usize, detail: String },
    /// A job or watch task still held the dispatcher at shutdown, so the claim keeper could not
    /// be stopped.
    #[error("the dispatcher was still in use at shutdown; its claim keeper was left running")]
    DispatcherInUse,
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
    /// The one line logged when the model API refuses the credential (RUN-43): which credential
    /// it was and how to replace it. The runner then claims no more work; every slot stays idle
    /// until the operator replaces the credential and starts it again. Never holds a secret.
    pub credential_notice: String,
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
            credential_notice,
        } = self;
        let credential_notice: Arc<str> = Arc::from(credential_notice);
        let registered = dispatcher.identities().len();
        if registered != slots.len() {
            return Err(RunnerError::SlotMismatch {
                slots: registered,
                tools: slots.len(),
            });
        }
        let repos = Arc::new(repos);
        tokio::pin!(shutdown);

        // Before any claim, so no job sees what an earlier one left in its slot's home.
        for (index, tools) in slots.iter().enumerate() {
            let workshop = Arc::clone(&tools.workshop);
            let swept = tokio::task::spawn_blocking(move || workshop.sweep_homes()).await;
            let detail = match swept {
                Ok(Ok(())) => continue,
                Ok(Err(err)) => err.to_string(),
                Err(err) => format!("the sweep {}", join_kind(&err)),
            };
            let _ = finish(dispatcher, JoinSet::new(), JoinSet::new(), None).await;
            return Err(RunnerError::Sweep {
                slot: index + 1,
                detail,
            });
        }

        let mut reviews: JoinSet<()> = JoinSet::new();
        let report = tokio::select! {
            report = recover(&dispatcher) => report,
            () = &mut shutdown => {
                return finish_result(finish(dispatcher, JoinSet::new(), reviews, None).await);
            }
        };
        for (job, why) in &report.dropped {
            let why = one_line(&dispatcher.store().redact_text(why));
            tracing::warn!(job, why, "a claim was not recovered");
        }
        for (handle, phase) in report.resumed {
            let workshop = tools_for(&handle, &slots).map(|tools| Arc::clone(&tools.workshop));
            match resume_review(&dispatcher, &repos, workshop.clone(), &handle, phase).await {
                Ok(task) => {
                    let dispatcher = Arc::clone(&dispatcher);
                    reviews.spawn(async move { task.run(&dispatcher).await });
                }
                Err(why) => {
                    tracing::error!(job = %handle.job, why, "cannot resume a job in review");
                    abandon_review(&dispatcher, &repos, workshop, &handle).await;
                }
            }
        }

        // Recovery has resolved every claim it could: a worktree left for any other job is a
        // crashed runner's. Removed before any slot claims work.
        if reap_worktrees(&dispatcher, &repos, &slots, &mut shutdown).await {
            return finish_result(finish(dispatcher, JoinSet::new(), reviews, None).await);
        }

        // Before any claim: a repository whose trunk has no usable runner.toml is reported, and
        // paused, so none of its jobs is claimed only to be handed back.
        let pauses = Arc::new(RepoPauses::default());
        let checked = tokio::select! {
            () = check_trunks(&dispatcher, &repos, &pauses) => true,
            () = &mut shutdown => false,
        };
        if !checked {
            return finish_result(finish(dispatcher, JoinSet::new(), reviews, None).await);
        }
        // Lifts a pause once the repository's trunk moves. Kept with the reviews: aborted and
        // joined with them at shutdown, so it holds the dispatcher no longer than they do.
        reviews.spawn(watch_trunks(
            Arc::clone(&dispatcher),
            Arc::clone(&repos),
            Arc::clone(&pauses),
        ));

        // Every job task holds a sender: once they are all gone (aborted tasks included) the
        // receiver sees the channel close, which is how shutdown knows nothing still holds the
        // dispatcher.
        let (jobs_held, jobs_gone) = channel::<()>(1);
        let (to_review, mut from_slots) = unbounded_channel::<ReviewTask>();
        let mut slot_tasks: JoinSet<()> = JoinSet::new();
        let mut spawner = SlotSpawner {
            envs: HashMap::new(),
            slots_by_task: HashMap::new(),
            to_review,
            jobs_held,
        };
        for (index, tools) in slots.into_iter().enumerate() {
            let slot = u32::try_from(index + 1).unwrap_or(u32::MAX);
            let env = JobEnv {
                dispatcher: Arc::clone(&dispatcher),
                repos: Arc::clone(&repos),
                tools,
                identity: identity.clone(),
                settings,
                credential_notice: Arc::clone(&credential_notice),
                pauses: Arc::clone(&pauses),
            };
            spawner.envs.insert(slot, env);
            spawner.spawn(&mut slot_tasks, slot, Duration::ZERO);
        }

        loop {
            tokio::select! {
                () = &mut shutdown => break,
                Some(task) = from_slots.recv() => {
                    let dispatcher = Arc::clone(&dispatcher);
                    reviews.spawn(async move { task.run(&dispatcher).await });
                }
                Some(done) = slot_tasks.join_next_with_id() => {
                    // A slot loop never ends by itself: this is a panic. Start it again, after
                    // a pause so a loop that panics at once does not spin.
                    let (id, err) = match done {
                        Ok((id, ())) => (id, None),
                        Err(err) => (err.id(), Some(join_kind(&err))),
                    };
                    match spawner.slots_by_task.remove(&id) {
                        Some(slot) => {
                            tracing::error!(slot, kind = err, "a slot task ended; starting it again");
                            spawner.spawn(&mut slot_tasks, slot, SLOT_RESPAWN_WAIT);
                        }
                        None => tracing::error!(kind = err, "an unknown slot task ended"),
                    }
                }
                Some(done) = reviews.join_next() => {
                    if let Err(err) = done {
                        tracing::error!(kind = join_kind(&err), "a review task ended abnormally");
                    }
                }
            }
        }
        // The spawner holds a sender and every slot's env (and so the dispatcher).
        let jobs_gone = Some((spawner, jobs_gone));
        finish_result(finish(dispatcher, slot_tasks, reviews, jobs_gone).await)
    }
}

/// Fetches each repository's trunk and reads its `runner.toml` there, as prepare would, before
/// any slot claims: one that is missing or invalid is logged (naming the repository, the commit
/// and why) and the repository paused, so its jobs stay pending until the file is fixed on
/// trunk. A trunk that cannot be fetched now is only logged: prepare decides that per job.
async fn check_trunks(dispatcher: &Dispatcher, repos: &Arc<Vec<RepoTools>>, pauses: &RepoPauses) {
    for repo in repos.iter() {
        let (clone, remote, trunk) = (
            repo.clone.clone(),
            repo.remote.clone(),
            repo.default_branch.clone(),
        );
        let checked = tokio::task::spawn_blocking(move || {
            let base = fetch_trunk(&clone, &remote, &trunk)?;
            let config = trunk_config(&clone, &base);
            Ok::<_, PrepareError>((base, config))
        })
        .await;
        match checked {
            Ok(Ok((_, Ok(_)))) => {}
            Ok(Ok((base, Err(err)))) => {
                let why = one_line(&dispatcher.store().redact_text(&err.to_string()));
                tracing::error!(
                    repo = %repo.slug,
                    base,
                    why,
                    "runner.toml on trunk is missing or invalid; no job of the repository is \
                     claimed until it is fixed there"
                );
                if let Some(backoff) = pauses.pause(dispatcher, &repo.slug, Some(&base)) {
                    log_pause(&repo.slug, PauseCause::Config, Some(&base), backoff);
                }
            }
            Ok(Err(err)) => {
                let why = one_line(&dispatcher.store().redact_text(&err.to_string()));
                tracing::warn!(repo = %repo.slug, why, "cannot fetch the trunk to check its runner.toml");
            }
            Err(err) => {
                tracing::warn!(repo = %repo.slug, kind = join_kind(&err), "checking the trunk's runner.toml failed");
            }
        }
    }
}

/// The one line a pause is logged with: the repository, the cause and the base commit.
pub(crate) fn log_pause(repo: &str, cause: PauseCause, base: Option<&str>, backoff: Duration) {
    tracing::warn!(
        repo,
        cause = cause.as_str(),
        base = base.unwrap_or("unknown"),
        backoff_minutes = backoff.as_secs() / 60,
        "pausing claims from the repository until its trunk moves or the back-off passes; its \
         jobs stay pending"
    );
}

/// Every [`TRUNK_POLL`], fetches the trunk of each paused repository: one that has moved from the
/// commit its pause is for is claimed from again at once (the next job's prepare decides whether
/// the new commit works). A fetch that fails leaves the pause to its back-off.
async fn watch_trunks(
    dispatcher: Arc<Dispatcher>,
    repos: Arc<Vec<RepoTools>>,
    pauses: Arc<RepoPauses>,
) {
    loop {
        tokio::time::sleep(TRUNK_POLL).await;
        for (slug, _) in pauses.paused() {
            let Some(repo) = repos.iter().find(|r| r.slug == slug) else {
                continue;
            };
            let (clone, remote, trunk) = (
                repo.clone.clone(),
                repo.remote.clone(),
                repo.default_branch.clone(),
            );
            let head =
                tokio::task::spawn_blocking(move || fetch_trunk(&clone, &remote, &trunk)).await;
            match head {
                Ok(Ok(head)) => {
                    if pauses.trunk_at(&dispatcher, &slug, &head) {
                        tracing::info!(repo = %slug, head, "the trunk moved; claiming from the repository again");
                    }
                }
                Ok(Err(err)) => {
                    let why = one_line(&dispatcher.store().redact_text(&err.to_string()));
                    tracing::debug!(repo = %slug, why, "cannot fetch a paused repository's trunk");
                }
                Err(err) => {
                    tracing::warn!(repo = %slug, kind = join_kind(&err), "fetching a paused repository's trunk failed");
                }
            }
        }
    }
}

/// `Ok` when the keeper was stopped.
fn finish_result(stopped: bool) -> Result<(), RunnerError> {
    if stopped {
        Ok(())
    } else {
        Err(RunnerError::DispatcherInUse)
    }
}

/// What starts (and restarts) the slot loops.
struct SlotSpawner {
    envs: HashMap<u32, JobEnv>,
    slots_by_task: HashMap<tokio::task::Id, u32>,
    to_review: UnboundedSender<ReviewTask>,
    jobs_held: Sender<()>,
}

impl SlotSpawner {
    /// Starts slot `slot`'s loop after `wait`.
    fn spawn(&mut self, tasks: &mut JoinSet<()>, slot: u32, wait: Duration) {
        let Some(env) = self.envs.get(&slot).cloned() else {
            return;
        };
        let (reviews, jobs_held) = (self.to_review.clone(), self.jobs_held.clone());
        let handle = tasks.spawn(async move {
            tokio::time::sleep(wait).await;
            slot_loop(env, slot, reviews, jobs_held).await;
        });
        self.slots_by_task.insert(handle.id(), slot);
    }
}

/// Stops everything: slots and watches first, so a claim the keeper then reports lost is seen
/// by nobody, then the keeper. True when the keeper was stopped.
///
/// An aborted task is only dropped once the runtime has run its cancellation, so the dispatcher
/// can still have holders after `abort_all`. Every slot and review task is joined, and every job
/// task (spawned by a slot, so not in either set) is waited for through `jobs_gone`, which
/// closes when the last sender is dropped.
async fn finish(
    dispatcher: Arc<Dispatcher>,
    mut slots: JoinSet<()>,
    mut reviews: JoinSet<()>,
    jobs: Option<(SlotSpawner, tokio::sync::mpsc::Receiver<()>)>,
) -> bool {
    slots.abort_all();
    reviews.abort_all();
    while slots.join_next().await.is_some() {}
    while reviews.join_next().await.is_some() {}
    if let Some((spawner, mut gone)) = jobs {
        drop(spawner);
        while gone.recv().await.is_some() {}
    }
    match Arc::try_unwrap(dispatcher) {
        Ok(dispatcher) => {
            dispatcher.shutdown().await;
            true
        }
        Err(_) => {
            tracing::error!("the dispatcher is still in use; leaving the keeper running");
            false
        }
    }
}

/// Removes, with their branches, the worktrees each clone records under the run store's root
/// for jobs the claims state does not hold: what a runner that crashed (or was stopped mid-job)
/// left. Best effort: failures are logged and the runner starts anyway.
///
/// When `shutdown` completes first, the reap stops after the worktree it is removing (it is
/// never left half-removed), the rest are left for the next start, and true is returned.
async fn reap_worktrees(
    dispatcher: &Dispatcher,
    repos: &Arc<Vec<RepoTools>>,
    slots: &[SlotTools],
    shutdown: impl Future<Output = ()>,
) -> bool {
    let held: HashSet<String> = dispatcher
        .state()
        .records()
        .into_iter()
        .map(|record| record.job)
        .collect();
    let root = dispatcher.store().root().to_path_buf();
    let store = dispatcher.store().clone();
    let clones: Vec<(String, PathBuf)> = repos
        .iter()
        .map(|repo| (repo.slug.clone(), repo.clone.clone()))
        .collect();
    let workshops: Vec<Arc<dyn Workshop>> = slots
        .iter()
        .map(|tools| Arc::clone(&tools.workshop))
        .collect();
    let stop = Arc::new(AtomicBool::new(false));
    let mut reap = tokio::task::spawn_blocking({
        let stop = Arc::clone(&stop);
        move || {
            reap_blocking(&clones, &root, &held, &workshops, &store, &stop);
        }
    });
    tokio::pin!(shutdown);
    let (reaped, stopped) = tokio::select! {
        reaped = &mut reap => (reaped, false),
        () = &mut shutdown => {
            stop.store(true, Ordering::SeqCst);
            tracing::info!("stopping: the remaining stale worktrees are left for the next start");
            (reap.await, true)
        }
    };
    if let Err(err) = reaped {
        tracing::error!(
            kind = join_kind(&err),
            "removing stale worktrees ended abnormally"
        );
    }
    stopped
}

/// The blocking half of [`reap_worktrees`]: every stale worktree of every clone (by slug), until
/// `stop` is set (checked before each one).
fn reap_blocking(
    clones: &[(String, PathBuf)],
    root: &Path,
    held: &HashSet<String>,
    workshops: &[Arc<dyn Workshop>],
    store: &RunStore,
    stop: &AtomicBool,
) {
    for (slug, clone) in clones {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        let stale = match stale_worktrees(clone, root, |job| held.contains(job)) {
            Ok(stale) => stale,
            Err(err) => {
                let err = one_line(&store.redact_text(&err.to_string()));
                tracing::warn!(repo = %slug, error = %err, "cannot list the clone's worktrees");
                continue;
            }
        };
        for left in stale {
            if stop.load(Ordering::SeqCst) {
                return;
            }
            reap_one(clone, &left, workshops, store, stop);
        }
    }
}

/// Removes one stale worktree through the workshop that can take it back: the slot it was
/// handed to, or any slot when everything in it is the runner's already (or it is gone). A tree
/// no workshop here can take back (its slot is not configured any more), or one still partly
/// another's after the reclaim (it held entries of two slots, or a foreign user's), is left
/// whole, with a warning naming it: no git step runs on a tree that is not wholly the runner's.
/// A shutdown (`stop`) ends either ownership walk, leaving the tree whole for the next start.
fn reap_one(
    clone: &Path,
    left: &StaleWorktree,
    workshops: &[Arc<dyn Workshop>],
    store: &RunStore,
    stop: &AtomicBool,
) {
    let stopping = || stop.load(Ordering::SeqCst);
    let job = left.job.as_str();
    let worktree = left.worktree.display().to_string();
    let Some(branch) = &left.branch else {
        tracing::warn!(
            job,
            worktree,
            "a stale worktree has no branch; left as it is"
        );
        return;
    };
    let workshop = match owning_workshop(&left.worktree, workshops, &stopping) {
        Ok(Some(workshop)) => workshop,
        Ok(None) => {
            tracing::warn!(
                job,
                worktree,
                "a stale worktree belongs to a slot this runner does not have; left as it is"
            );
            return;
        }
        Err(_) if stopping() => {
            tracing::info!(job, "stopping: a stale worktree is left for the next start");
            return;
        }
        Err(err) => {
            let err = one_line(&store.redact_text(&err.to_string()));
            tracing::warn!(job, worktree, error = %err, "cannot tell whose a stale worktree is; left as it is");
            return;
        }
    };
    match workshop.discard_stale(clone, &left.worktree, branch, &stopping) {
        Ok(StaleDiscard::Removed) => {
            tracing::info!(job, "removed the worktree a stopped runner left");
        }
        Ok(StaleDiscard::LeftWhole { entry }) => {
            let entry = one_line(&store.redact_text(&entry.display().to_string()));
            tracing::warn!(
                job,
                worktree,
                entry,
                "a stale worktree is still partly another's after it was taken back; left as it is"
            );
        }
        Ok(StaleDiscard::Stopped) => {
            tracing::info!(job, "stopping: a stale worktree is left for the next start");
        }
        Err(err) => {
            let err = one_line(&store.redact_text(&err.to_string()));
            tracing::warn!(job, worktree, error = %err, "could not remove the worktree a stopped runner left");
        }
    }
}

/// The workshop to discard `worktree` through: the one whose slot it is, else (when it is the
/// runner's, or no longer exists) the first. None when it is another slot's, one not here.
fn owning_workshop<'a>(
    worktree: &Path,
    workshops: &'a [Arc<dyn Workshop>],
    stop: &dyn Fn() -> bool,
) -> std::io::Result<Option<&'a Arc<dyn Workshop>>> {
    if std::fs::symlink_metadata(worktree).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    {
        return Ok(workshops.first());
    }
    let mut runners = true;
    for workshop in workshops {
        match workshop.worktree_owner(worktree, stop)? {
            TreeOwner::ThisSlot => return Ok(Some(workshop)),
            TreeOwner::Runner => {}
            TreeOwner::Other => runners = false,
        }
    }
    Ok(if runners { workshops.first() } else { None })
}

/// The slot tools of the slot that took `handle`'s claim: none when the claim names a slot this
/// runner does not have (it was restarted with fewer slots).
fn tools_for<'a>(handle: &ClaimHandle, slots: &'a [SlotTools]) -> Option<&'a SlotTools> {
    let index = usize::try_from(handle.slot).ok()?.checked_sub(1)?;
    slots.get(index)
}

/// `text` as one short line, for a log field.
fn one_line(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(200)
        .collect()
}

/// One slot: claim a job, run it, repeat. Once the dispatcher stops claiming (the model API
/// refused the credential, RUN-43) the slot stays idle until the runner stops.
async fn slot_loop(
    env: JobEnv,
    slot: u32,
    reviews: UnboundedSender<ReviewTask>,
    jobs_held: Sender<()>,
) {
    loop {
        match env.dispatcher.next_claim(slot).await {
            Ok(handle) => {
                let job = handle.job.clone();
                let task = AbortOnDrop(tokio::spawn({
                    let env = env.clone();
                    let held = jobs_held.clone();
                    async move {
                        let _held = held;
                        run_job(&env, handle).await
                    }
                }));
                let joined = task.join().await;
                // The job no longer needs the slot (a review runs without one).
                env.dispatcher.board().vacate(slot);
                match joined {
                    Ok(JobEnd::InReview(task)) => {
                        // The receiver is gone only while the runner stops.
                        let _ = reviews.send(*task);
                    }
                    Ok(JobEnd::Resolved | JobEnd::Lost) => {}
                    Err(err) => {
                        // A panic's message is not logged (see `kinds`).
                        tracing::error!(job, kind = join_kind(&err), "a job panicked; failing it");
                        fail_after_panic(&env.dispatcher, &job).await;
                    }
                }
            }
            Err(DispatchError::ClaimingStopped) => {
                tracing::debug!(slot, "claiming has stopped; the slot stays idle");
                std::future::pending::<()>().await;
            }
            Err(err) => {
                tracing::warn!(
                    slot,
                    kind = dispatch_kind(&err),
                    "cannot claim work; waiting"
                );
                tokio::time::sleep(CLAIM_RETRY_WAIT).await;
            }
        }
    }
}

/// A job whose task panicked is failed like any other runner failure: its run if it has one,
/// then `fail_job` while the claim is still held. A claim nobody works on must neither be
/// renewed for ever nor let go silently.
async fn fail_after_panic(dispatcher: &Dispatcher, job: &str) {
    let run = dispatcher.store().run(job).ok();
    if let Some(run) = &run {
        fail_run(run);
    }
    resolve_failed(
        dispatcher,
        job,
        run.as_ref(),
        FailureKind::ToolError,
        "runner error: internal",
    )
    .await;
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
/// delivery record names the base commit, whose `runner.toml` the job ran under. `workshop` is
/// the claim's slot's, for removing the worktree at the end; without one (the slot is gone) the
/// worktree is left and that is logged.
async fn resume_review(
    dispatcher: &Dispatcher,
    repos: &[RepoTools],
    workshop: Option<Arc<dyn Workshop>>,
    handle: &ClaimHandle,
    phase: Phase,
) -> Result<ReviewTask, String> {
    let repo = find_repo(repos, handle.repo.as_deref())
        .cloned()
        .ok_or("the claim's repository is not configured")?;
    let run = dispatcher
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
            .map_err(|err| format!("reading runner.toml {}", join_kind(&err)))??
    };
    tracing::info!(job = %handle.job, %phase, "resuming a job in review");
    let worktree = run.dir().join("wt");
    if workshop.is_none() {
        tracing::warn!(job = %handle.job, slot = handle.slot, "the claim's slot is not configured; its worktree will be left");
    }
    Ok(ReviewTask::new(
        &handle.job,
        &record.key,
        run.clone(),
        Arc::new(config),
        repo,
        handle.lost.clone(),
        PhaseNotes::open(&run),
        JobLog::open(&run),
        workshop.map(|workshop| (workshop, worktree, record.branch)),
    ))
}

/// A review that cannot be resumed ends: its run (when it can be opened) is failed, its
/// worktree removed (when the record names the branch and the slot is known), and the job
/// failed with Tower while the claim is still held.
async fn abandon_review(
    dispatcher: &Dispatcher,
    repos: &[RepoTools],
    workshop: Option<Arc<dyn Workshop>>,
    handle: &ClaimHandle,
) {
    let job = handle.job.as_str();
    let run = dispatcher.store().run(job).ok();
    if let Some(run) = &run {
        fail_run(run);
        let repo = find_repo(repos, handle.repo.as_deref()).cloned();
        let branch = DeliveryRecord::load(run).ok().flatten().map(|r| r.branch);
        match (workshop, repo, branch) {
            (Some(workshop), Some(repo), Some(branch)) => {
                let worktree = run.dir().join("wt");
                let removed = tokio::task::spawn_blocking(move || {
                    workshop.discard(&repo.clone, &worktree, &branch)
                })
                .await;
                match removed {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => {
                        let err = run.redact_text(&err.to_string());
                        tracing::warn!(job, error = %err, "could not remove the worktree");
                    }
                    Err(err) => {
                        tracing::warn!(job, kind = join_kind(&err), "removing the worktree failed");
                    }
                }
            }
            _ => tracing::warn!(job, "its worktree cannot be found; left as it is"),
        }
    }
    resolve_failed(
        dispatcher,
        job,
        run.as_ref(),
        FailureKind::ToolError,
        "runner error: delivery hand-off",
    )
    .await;
}

/// `.savvagent/runner.toml` as it is at commit `base` of the clone, read by git as the runner
/// (see [`crate::gitq`]), never from a worktree the slot could change.
fn config_at(clone: &std::path::Path, base: &str) -> Result<RunnerConfig, String> {
    let full = matches!(base.len(), 40 | 64)
        && base
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !full {
        return Err("the delivery record's base is not a full commit id".to_owned());
    }
    let blob =
        blob_at(clone, base, ".savvagent/runner.toml", MAX_CONFIG_BYTES).map_err(
            |err| match err {
                BlobError::TooLarge => "runner.toml is too large".to_owned(),
                BlobError::Unreadable(why) => {
                    format!("cannot read runner.toml at the base commit: {why}")
                }
            },
        )?;
    let text = String::from_utf8(blob).map_err(|_| "runner.toml is not valid UTF-8".to_owned())?;
    RunnerConfig::from_toml_str(&text).map_err(|err| format!("runner.toml: {err}"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use savvagent_run_store::{Phase, RunStore};
    use savvagent_runner_mcp::state::StateDir;
    use savvagent_runner_mcp::testkit::FakeTower;
    use savvagent_runner_mcp::{McpClient, TowerApi};
    use time::macros::datetime;

    use super::*;

    #[tokio::test]
    async fn a_panicked_job_is_failed_while_its_claim_is_still_held() {
        let fake = FakeTower::new();
        fake.add_job("job-1", "RUN-1", "runner");
        fake.add_job("job-2", "RUN-2", "runner");
        let tmp = tempfile::tempdir().unwrap();
        let store = RunStore::open(tmp.path().join("runs"));
        let dispatcher = Dispatcher::start(
            Arc::new(TowerApi::new(McpClient::new(fake.transport()))),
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
        let first = dispatcher.next_claim(1).await.unwrap();
        let second = dispatcher.next_claim(1).await.unwrap();
        // The first job got as far as its run record; the second panicked before one existed.
        store
            .create_run(&first.job, "RUN-1", datetime!(2026-12-10 12:00 UTC))
            .unwrap();

        fail_after_panic(&dispatcher, &first.job).await;
        fail_after_panic(&dispatcher, &second.job).await;

        for job in [&first.job, &second.job] {
            assert_eq!(
                fake.failure_of(job),
                Some(("TOOL_ERROR".to_owned(), "runner error: internal".to_owned())),
                "{job}"
            );
        }
        let run = store.run(&first.job).unwrap();
        assert_eq!(run.summary().unwrap().current, Phase::Failed);
        assert!(
            dispatcher.keeper().held().is_empty(),
            "no claim is renewed any more"
        );
        dispatcher.shutdown().await;
    }

    fn git(dir: &Path, args: &[&str]) {
        let out = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
            .args([
                "-c",
                "init.defaultBranch=main",
                "-c",
                "commit.gpgsign=false",
            ])
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
    }

    /// A workshop that removes worktrees with git and asks the runner to stop on its first one.
    /// It reports every tree as `owner`'s; with `left_whole` set, `discard_stale` leaves each
    /// tree whole, naming that entry, instead of removing it.
    struct StoppingWorkshop {
        stop: Arc<AtomicBool>,
        discarded: std::sync::Mutex<Vec<String>>,
        owner: TreeOwner,
        left_whole: Option<PathBuf>,
    }

    impl StoppingWorkshop {
        fn new(stop: &Arc<AtomicBool>) -> Self {
            Self {
                stop: Arc::clone(stop),
                discarded: std::sync::Mutex::new(Vec::new()),
                owner: TreeOwner::Runner,
                left_whole: None,
            }
        }
    }

    impl Workshop for StoppingWorkshop {
        fn prepare(
            &self,
            _: &crate::PrepareInputs<'_>,
        ) -> Result<savvagent_runner_prepare::Prepared, savvagent_runner_prepare::PrepareError>
        {
            unimplemented!()
        }
        fn discard(
            &self,
            repo: &Path,
            worktree: &Path,
            branch: &str,
        ) -> Result<(), savvagent_runner_prepare::PrepareError> {
            git(
                repo,
                &["worktree", "remove", "--force", worktree.to_str().unwrap()],
            );
            git(repo, &["branch", "-D", branch]);
            self.discarded.lock().unwrap().push(branch.to_owned());
            // The shutdown arrives while this one is being removed.
            self.stop.store(true, Ordering::SeqCst);
            Ok(())
        }
        fn discard_stale(
            &self,
            repo: &Path,
            worktree: &Path,
            branch: &str,
            _: &dyn Fn() -> bool,
        ) -> Result<StaleDiscard, savvagent_runner_prepare::PrepareError> {
            if let Some(entry) = &self.left_whole {
                return Ok(StaleDiscard::LeftWhole {
                    entry: entry.clone(),
                });
            }
            self.discard(repo, worktree, branch)
                .map(|()| StaleDiscard::Removed)
        }
        fn worktree_owner(&self, _: &Path, _: &dyn Fn() -> bool) -> std::io::Result<TreeOwner> {
            Ok(self.owner)
        }
        fn handoff(&self) -> Arc<dyn savvagent_runner_supervisor::Handoff> {
            unimplemented!()
        }
        fn gate_sandbox<'a>(
            &'a self,
            _: &'a savvagent_runner_prepare::SandboxCommand,
        ) -> Box<dyn savvagent_runner_verify::GateSandbox + 'a> {
            unimplemented!()
        }
        fn full_gate<'a>(
            &'a self,
            _: &'a savvagent_runner_prepare::SandboxCommand,
        ) -> Box<dyn savvagent_runner_deliver::FullGate + 'a> {
            unimplemented!()
        }
        fn agent_home(
            &self,
            _: &savvagent_run_store::Run,
        ) -> Result<std::path::PathBuf, crate::HomeError> {
            unimplemented!()
        }
        fn job_cache(
            &self,
            _: &savvagent_run_store::Run,
        ) -> Result<std::path::PathBuf, crate::HomeError> {
            unimplemented!()
        }
        fn release_agent_home(&self, _: &Path) -> Result<(), crate::HomeError> {
            unimplemented!()
        }
        fn sweep_homes(&self) -> Result<(), crate::HomeError> {
            unimplemented!()
        }
    }

    /// AC-3: a shutdown asked for while a stale worktree is being removed stops the reap once
    /// that one is done: the rest are left, whole, for the next start.
    #[test]
    fn a_shutdown_during_the_reap_stops_it_between_worktrees() {
        let tmp = tempfile::tempdir().unwrap();
        let clone = tmp.path().join("clone");
        std::fs::create_dir_all(&clone).unwrap();
        git(&clone, &["init", "-q"]);
        git(&clone, &["commit", "-q", "--allow-empty", "-m", "base"]);
        let root = tmp.path().join("runs");
        let mut trees = Vec::new();
        for n in 1..=3 {
            let wt = root.join(format!("job-{n}")).join("wt");
            std::fs::create_dir_all(wt.parent().unwrap()).unwrap();
            let branch = format!("feat/RUN-{n}-left");
            git(
                &clone,
                &["worktree", "add", "-q", "-b", &branch, wt.to_str().unwrap()],
            );
            trees.push(wt);
        }
        let stop = Arc::new(AtomicBool::new(false));
        let workshop = Arc::new(StoppingWorkshop::new(&stop));
        let workshops: Vec<Arc<dyn Workshop>> = vec![workshop.clone()];

        reap_blocking(
            &[("runner".to_owned(), clone)],
            &root,
            &HashSet::new(),
            &workshops,
            &RunStore::open(&root),
            &stop,
        );

        assert_eq!(
            workshop.discarded.lock().unwrap().len(),
            1,
            "one tree removed"
        );
        let left = trees.iter().filter(|wt| wt.is_dir()).count();
        assert_eq!(left, 2, "the remaining trees are left for the next start");
    }

    /// Collects every event logged on this thread while the guard lives.
    fn capture_logs() -> (
        Arc<std::sync::Mutex<Vec<u8>>>,
        tracing::subscriber::DefaultGuard,
    ) {
        #[derive(Clone)]
        struct Sink(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Sink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let logs = Arc::<std::sync::Mutex<Vec<u8>>>::default();
        let sink = Sink(Arc::clone(&logs));
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || sink.clone())
            .finish();
        (logs, tracing::subscriber::set_default(subscriber))
    }

    fn logged(logs: &Arc<std::sync::Mutex<Vec<u8>>>) -> String {
        String::from_utf8(logs.lock().unwrap().clone()).unwrap()
    }

    /// A clone with one stale worktree, `<tmp>/runs/job-1/wt` on `feat/RUN-1-left`: the clone,
    /// the runs root and the worktree.
    fn one_stale_tree(tmp: &Path) -> (PathBuf, PathBuf, PathBuf) {
        let clone = tmp.join("clone");
        std::fs::create_dir_all(&clone).unwrap();
        git(&clone, &["init", "-q"]);
        git(&clone, &["commit", "-q", "--allow-empty", "-m", "base"]);
        let root = tmp.join("runs");
        let wt = root.join("job-1").join("wt");
        std::fs::create_dir_all(wt.parent().unwrap()).unwrap();
        git(
            &clone,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "feat/RUN-1-left",
                wt.to_str().unwrap(),
            ],
        );
        (clone, root, wt)
    }

    /// Reaps `clone` through `workshop` on this thread, capturing what is logged.
    fn reap_logged(clone: PathBuf, root: &Path, workshop: StoppingWorkshop) -> String {
        let (logs, _guard) = capture_logs();
        let workshops: Vec<Arc<dyn Workshop>> = vec![Arc::new(workshop)];
        reap_blocking(
            &[("runner".to_owned(), clone)],
            root,
            &HashSet::new(),
            &workshops,
            &RunStore::open(root),
            &AtomicBool::new(false),
        );
        logged(&logs)
    }

    fn warnings(log: &str) -> Vec<&str> {
        log.lines().filter(|line| line.contains(" WARN ")).collect()
    }

    /// A stale tree handed to a slot this runner does not have is left whole, with one warning
    /// naming the job and the tree.
    #[test]
    fn a_stale_tree_of_a_slot_not_here_is_left_with_a_warning() {
        let tmp = tempfile::tempdir().unwrap();
        let (clone, root, wt) = one_stale_tree(tmp.path());
        let mut workshop = StoppingWorkshop::new(&Arc::new(AtomicBool::new(false)));
        workshop.owner = TreeOwner::Other;

        let log = reap_logged(clone, &root, workshop);

        let warns = warnings(&log);
        assert_eq!(warns.len(), 1, "{log}");
        let warn = warns[0];
        assert!(
            warn.contains(
                "a stale worktree belongs to a slot this runner does not have; left as it is"
            ),
            "{warn}"
        );
        assert!(
            warn.contains("job=\"job-1\"") || warn.contains("job=job-1"),
            "{warn}"
        );
        assert!(warn.contains(&wt.display().to_string()), "{warn}");
        assert!(wt.is_dir(), "the tree is left whole");
    }

    /// A stale tree still partly another's after it was taken back is left whole, with one
    /// warning naming the job, the tree and the entry.
    #[test]
    fn a_stale_tree_left_whole_by_the_workshop_is_warned_about() {
        let tmp = tempfile::tempdir().unwrap();
        let (clone, root, wt) = one_stale_tree(tmp.path());
        let entry = wt.join("src").join("foreign.rs");
        let mut workshop = StoppingWorkshop::new(&Arc::new(AtomicBool::new(false)));
        workshop.left_whole = Some(entry.clone());

        let log = reap_logged(clone, &root, workshop);

        let warns = warnings(&log);
        assert_eq!(warns.len(), 1, "{log}");
        let warn = warns[0];
        assert!(
            warn.contains(
                "a stale worktree is still partly another's after it was taken back; left as it is"
            ),
            "{warn}"
        );
        assert!(
            warn.contains("job=\"job-1\"") || warn.contains("job=job-1"),
            "{warn}"
        );
        assert!(
            warn.contains(&format!("worktree=\"{}\"", wt.display())),
            "{warn}"
        );
        assert!(
            warn.contains(&format!("entry=\"{}\"", entry.display())),
            "{warn}"
        );
        assert!(wt.is_dir(), "the tree is left whole");
    }

    /// A stale tree the workshop removes is logged at INFO, with no warning.
    #[test]
    fn a_removed_stale_tree_is_logged_without_a_warning() {
        let tmp = tempfile::tempdir().unwrap();
        let (clone, root, wt) = one_stale_tree(tmp.path());
        let workshop = StoppingWorkshop::new(&Arc::new(AtomicBool::new(false)));

        let log = reap_logged(clone, &root, workshop);

        assert!(warnings(&log).is_empty(), "{log}");
        assert!(
            log.lines().any(|line| line.contains(" INFO ")
                && line.contains("removed the worktree a stopped runner left")
                && line.contains("job-1")),
            "{log}"
        );
        assert!(!wt.exists(), "the tree is removed");
    }
}
