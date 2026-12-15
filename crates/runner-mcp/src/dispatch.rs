//! The dispatcher (design §6.1): one agent identity per slot, finding and claiming work for a
//! free slot, and resolving each claim exactly once.
//!
//! A claim is written to the state file before anything else is done with it, then held by the
//! [`ClaimKeeper`]. A crash between Tower's answer and that write orphans the claim until its TTL
//! (an hour) passes, which the design accepts.
//!
//! While the endpoint is unreachable, dispatch backs off (5 s doubling to 5 minutes); with no
//! claimable job it polls every minute. A refused `claim_jobs` (someone else took the job, its
//! issue closed, a lost race) moves on to the next ready job. So does one refused `job_held` (a
//! person has not released the job's hold yet, SVC-310): that is no work, not an error, and it is
//! logged once per job, not on every poll. A repository paused with [`Dispatcher::pause_repo`]
//! (its trunk cannot run any job) is skipped until the pause runs out or is lifted.

use std::sync::Arc;
use std::time::Duration;

use savvagent_run_store::RunStore;
use serde_json::Value;
use time::OffsetDateTime;

use crate::backoff::Backoff;
use crate::heartbeat::{
    BEAT_EVERY, Heartbeat, HeartbeatConfig, SlotBoard, claim_label, runner_identity_name,
};
use crate::keeper::{CLAIM_TTL_SECS, ClaimKeeper, LostSignal, claim_ref};
use crate::state::{ClaimRecord, StateDir, StateError};
use crate::tower::{AwaitDeploy, ClaimRef, ClaimedJob, FailureKind, Job, TowerApi};
use crate::{McpError, Secret};

/// How long a slot waits before looking again when no job is claimable.
pub const IDLE_POLL: Duration = Duration::from_secs(60);
const UNREACHABLE_INITIAL: Duration = Duration::from_secs(5);
const UNREACHABLE_MAX: Duration = Duration::from_secs(300);
/// Tower's identity-name limit.
const MAX_NAME_LEN: usize = 64;

/// What the dispatcher needs to know about this runner.
#[derive(Debug, Clone)]
pub struct DispatchConfig {
    /// Registered repo slugs to take work from, in order.
    pub repos: Vec<String>,
    /// How many slots (1-based) to register.
    pub slots: u32,
    /// This machine's name.
    pub host: String,
    /// The identity-name prefix, `runner` by default.
    pub name_prefix: String,
}

/// Why the dispatcher could not do what was asked.
#[derive(Debug, thiserror::Error)]
pub enum DispatchError {
    #[error(transparent)]
    Mcp(#[from] McpError),
    #[error(transparent)]
    State(#[from] StateError),
    #[error("slot {0} is not configured")]
    UnknownSlot(u32),
    #[error("no claim is held for job {0}")]
    NotHeld(String),
    /// [`Dispatcher::stop_claiming`] was called: this runner takes no more work.
    #[error("this runner has stopped claiming work")]
    ClaimingStopped,
}

/// A slot's registered identity.
#[derive(Debug, Clone)]
pub struct SlotIdentity {
    pub slot: u32,
    pub name: String,
    pub agent_token: Secret,
}

/// A claim a slot holds.
#[derive(Debug)]
pub struct ClaimHandle {
    pub job: String,
    pub ticket_ref: Option<String>,
    /// The repo slug it was claimed through (`None` for a claim recovered from an older state
    /// file).
    pub repo: Option<String>,
    pub slot: u32,
    /// The claim generation.
    pub attempts: i32,
    /// The issue's context bundle from `claim_jobs` (untrusted text inside); `None` for a claim
    /// recovered after a restart.
    pub context: Option<Value>,
    /// Why Tower could not build `context`, when it said (Tower's words, untrusted).
    pub context_error: Option<String>,
    /// The issue's `ticketChangedAt` when it was claimed: the context already reflects that
    /// change, so only a later one is read again (RUN-24).
    pub ticket_changed_at: Option<String>,
    /// Fires when the claim is lost: stop the slot at once.
    pub lost: LostSignal,
}

/// How a claim ends.
#[derive(Debug, Clone, PartialEq)]
pub enum Resolution {
    Complete {
        result: String,
    },
    Fail {
        kind: FailureKind,
        error: String,
    },
    /// `repend_job`: hand the job back to the queue unharmed, for a failure that was the host's,
    /// not the job's (RUN-43).
    Repend,
    /// `cancel_job`, after a cancel was requested (RUN-24). `note` is the runner's own text.
    Cancel {
        note: String,
    },
}

/// The identity name for `slot`: `<prefix>@<host>.<slot>`. Tower allows 1 to 64 of
/// `A-Z a-z 0-9 . _ @ -` (so not the design's `runner@<host>/<slot>`); other characters
/// become `-`, and the host is shortened to fit, always keeping `.<slot>` so slots stay distinct.
pub fn identity_name(prefix: &str, host: &str, slot: u32) -> String {
    // Capped so the host and `.<slot>` always fit.
    let prefix: String = sanitize(prefix, "runner").chars().take(32).collect();
    let suffix = format!(".{slot}");
    let room = MAX_NAME_LEN.saturating_sub(prefix.len() + 1 + suffix.len());
    let host: String = sanitize(host, "host").chars().take(room.max(1)).collect();
    let name = format!("{prefix}@{host}{suffix}");
    name.chars().take(MAX_NAME_LEN).collect()
}

/// `value` in the identity alphabet (without `@`), or `fallback` when empty.
pub(crate) fn sanitize(value: &str, fallback: &str) -> String {
    let mapped: String = value
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    if mapped.is_empty() {
        fallback.to_owned()
    } else {
        mapped
    }
}

/// The dispatcher: the slots' identities, the keeper and the state file.
#[derive(Debug)]
pub struct Dispatcher {
    api: Arc<TowerApi>,
    config: DispatchConfig,
    state: Arc<StateDir>,
    store: RunStore,
    keeper: ClaimKeeper,
    slots: Vec<SlotIdentity>,
    /// The runner's own identity name (`<prefix>@<host>`, RUN-44): what the heartbeat beats as
    /// and every claim label starts with.
    runner_name: String,
    /// Each slot's job, for the heartbeat.
    board: Arc<SlotBoard>,
    /// True once [`Dispatcher::stop_claiming`] was called; a slot waiting for work watches it.
    stopped: tokio::sync::watch::Sender<bool>,
    /// Jobs a `claim_jobs` was refused `job_held` for, already logged.
    held_logged: std::sync::Mutex<std::collections::HashSet<String>>,
    /// Repositories no slot claims from until the instant given (or until
    /// [`Dispatcher::resume_repo`]): a prepare failure of the repository's own, not a job's.
    paused: std::sync::Mutex<std::collections::HashMap<String, tokio::time::Instant>>,
}

impl Dispatcher {
    /// Registers `runner@<host>.<slot>` for each slot (resuming it with `takeover`: the state
    /// directory's lock proves no other runner on it is alive) and starts the keeper. Waits out an
    /// unreachable endpoint with backoff.
    pub async fn start(
        api: Arc<TowerApi>,
        config: DispatchConfig,
        state: StateDir,
        store: RunStore,
    ) -> Result<Self, DispatchError> {
        let state = Arc::new(state);
        let host = sanitize(&config.host, "host")
            .chars()
            .take(MAX_NAME_LEN)
            .collect::<String>();
        let mut slots = Vec::new();
        for slot in 1..=config.slots {
            let name = identity_name(&config.name_prefix, &config.host, slot);
            let registration = retry_transient(|| api.register_agent(&name, &host, true)).await?;
            if !store.register_secret(registration.agent_token.expose()) {
                tracing::warn!(slot, "agent token too short to be redacted from run files");
            }
            slots.push(SlotIdentity {
                slot,
                name: registration.name,
                agent_token: registration.agent_token,
            });
        }
        let keeper = ClaimKeeper::spawn(Arc::clone(&api), Arc::clone(&state), store.clone());
        let runner_name = runner_identity_name(&config.name_prefix, &config.host);
        let board = Arc::new(SlotBoard::new(config.slots));
        Ok(Self {
            api,
            config,
            state,
            store,
            keeper,
            slots,
            runner_name,
            board,
            stopped: tokio::sync::watch::Sender::new(false),
            held_logged: std::sync::Mutex::default(),
            paused: std::sync::Mutex::default(),
        })
    }

    /// Stops every slot claiming work, for the life of this dispatcher (RUN-43: the model API
    /// refused the credential, so no job could succeed). A slot waiting in
    /// [`Dispatcher::next_claim`] wakes from its idle or backoff wait at once; one already
    /// asking Tower for a claim finishes that one call (a granted claim is always kept, so it is
    /// resolved like any other), and checks before the next. Every later call returns
    /// [`DispatchError::ClaimingStopped`]. Claims already held are not touched. True the first
    /// time only, so exactly one caller reports it.
    #[must_use]
    pub fn stop_claiming(&self) -> bool {
        !self.stopped.send_replace(true)
    }

    /// Whether [`Dispatcher::stop_claiming`] was called.
    pub fn claiming_stopped(&self) -> bool {
        *self.stopped.borrow()
    }

    /// Stops every slot claiming from `repo` until `until` passes or [`Dispatcher::resume_repo`]
    /// is called: a prepare failure showed the repository (its trunk, or the host's setup for
    /// it) cannot run any job. Other repositories are claimed from as before; claims already
    /// held are not touched. A later call replaces the instant.
    pub fn pause_repo(&self, repo: &str, until: tokio::time::Instant) {
        self.paused
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(repo.to_owned(), until);
    }

    /// Lets slots claim from `repo` again. True when it was paused.
    pub fn resume_repo(&self, repo: &str) -> bool {
        self.paused
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(repo)
            .is_some_and(|until| until > tokio::time::Instant::now())
    }

    /// Whether no slot claims from `repo` now: it was paused and the pause has not run out.
    pub fn repo_paused(&self, repo: &str) -> bool {
        let mut paused = self.paused.lock().unwrap_or_else(|e| e.into_inner());
        match paused.get(repo) {
            Some(until) if *until > tokio::time::Instant::now() => true,
            Some(_) => {
                paused.remove(repo);
                false
            }
            None => false,
        }
    }

    /// Sleeps for `delay`, or less when claiming stops meanwhile.
    async fn pause(&self, delay: Duration) {
        let mut stopped = self.stopped.subscribe();
        tokio::select! {
            () = tokio::time::sleep(delay) => {}
            _ = stopped.wait_for(|stopped| *stopped) => {}
        }
    }

    pub fn identities(&self) -> &[SlotIdentity] {
        &self.slots
    }

    pub fn identity(&self, slot: u32) -> Result<&SlotIdentity, DispatchError> {
        self.slots
            .iter()
            .find(|s| s.slot == slot)
            .ok_or(DispatchError::UnknownSlot(slot))
    }

    pub fn api(&self) -> &Arc<TowerApi> {
        &self.api
    }

    pub fn state(&self) -> &Arc<StateDir> {
        &self.state
    }

    pub fn store(&self) -> &RunStore {
        &self.store
    }

    pub fn keeper(&self) -> &ClaimKeeper {
        &self.keeper
    }

    /// The runner's own identity name, `<prefix>@<host>` (RUN-44).
    pub fn runner_name(&self) -> &str {
        &self.runner_name
    }

    /// Each slot's job. The dispatcher sets a slot's when it claims for it; the slot clears it
    /// with [`SlotBoard::vacate`] when its job no longer needs it.
    pub fn board(&self) -> &Arc<SlotBoard> {
        &self.board
    }

    /// Starts the runner's heartbeat (RUN-44): `runner_heartbeat` as the runner identity every
    /// [`BEAT_EVERY`], with `version` and each slot's job and phase. Best effort: it never
    /// affects a claim. Stop it with [`Heartbeat::shutdown`] (or by dropping it).
    pub fn start_heartbeat(&self, version: &str) -> Heartbeat {
        Heartbeat::spawn(
            Arc::clone(&self.api),
            Arc::clone(&self.board),
            self.store.clone(),
            HeartbeatConfig {
                name: self.runner_name.clone(),
                host: self.config.host.clone(),
                version: version.to_owned(),
                every: BEAT_EVERY,
            },
        )
    }

    /// Stops the keeper and releases the state directory's lock. Claims stay in the state file
    /// for the next start's [`crate::recover`].
    pub async fn shutdown(self) {
        let Self { keeper, state, .. } = self;
        keeper.shutdown().await;
        drop(state);
    }

    /// Waits for and claims the next job for `slot`: `ready` for each repo in order, then
    /// `claim_jobs` on the first job that can be taken, with a TTL of an hour.
    pub async fn next_claim(&self, slot: u32) -> Result<ClaimHandle, DispatchError> {
        let identity = self.identity(slot)?.clone();
        let mut backoff = Backoff::new(UNREACHABLE_INITIAL, UNREACHABLE_MAX);
        loop {
            if self.claiming_stopped() {
                return Err(DispatchError::ClaimingStopped);
            }
            match self.claim_round(&identity).await {
                Ok(Some(handle)) => return Ok(handle),
                Ok(None) => {
                    backoff.reset();
                    self.pause(IDLE_POLL).await;
                }
                Err(DispatchError::Mcp(err)) if err.is_transient() => {
                    let delay = backoff.next_delay();
                    tracing::warn!(slot, error = %err, ?delay, "dispatch backing off");
                    self.pause(delay).await;
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// One pass over the repos: the first job claimed, or `None` when nothing could be.
    async fn claim_round(
        &self,
        identity: &SlotIdentity,
    ) -> Result<Option<ClaimHandle>, DispatchError> {
        for repo in &self.config.repos {
            // A paused repository's jobs stay pending: others are still claimed from.
            if self.repo_paused(repo) {
                continue;
            }
            let jobs = self.api.ready(repo, &identity.agent_token).await?;
            for job in jobs {
                // Checked before each claim: one that Tower granted is always kept (and so
                // resolved), never dropped on the floor.
                if self.claiming_stopped() {
                    return Err(DispatchError::ClaimingStopped);
                }
                // Paused by another slot meanwhile: its next job would fail the same way.
                if self.repo_paused(repo) {
                    break;
                }
                match self.try_claim(identity, repo, &job).await? {
                    Attempt::Claimed(handle) => return Ok(Some(handle)),
                    Attempt::Next => {}
                    // Something is wrong with every claim, not this job: wait for the idle poll
                    // rather than claim (and fail) the whole backlog.
                    Attempt::EndRound => return Ok(None),
                }
            }
        }
        Ok(None)
    }

    async fn try_claim(
        &self,
        identity: &SlotIdentity,
        repo: &str,
        job: &Job,
    ) -> Result<Attempt, DispatchError> {
        let requested = job.id.clone();
        // Labelled `<runner name>/<slot>`, so the console attributes the job to the runner that
        // beats as that name (RUN-44). The claim is still the slot identity's.
        let label = claim_label(&self.runner_name, identity.slot);
        let claimed = match self
            .api
            .claim_jobs(
                &[job.id.as_str()],
                CLAIM_TTL_SECS,
                &label,
                &identity.agent_token,
            )
            .await
        {
            Ok(claimed) => claimed,
            // Held until a person triages it: no work here, not an error. Logged the first time
            // only, as the idle poll asks again every minute.
            Err(err) if err.is_job_held() => {
                let first = self
                    .held_logged
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(job.id.clone());
                if first {
                    tracing::info!(job = %job.id, "job is held; leaving it for a person to release");
                }
                return Ok(Attempt::Next);
            }
            // Someone else got it, or it moved on: try the next job.
            Err(err)
                if err.is_claim_refusal()
                    || matches!(
                        err,
                        McpError::Rpc {
                            retriable: true,
                            ..
                        }
                    ) =>
            {
                tracing::info!(job = %job.id, error = %err, "claim refused; trying the next job");
                return Ok(Attempt::Next);
            }
            // Unreachable, or a refusal of the caller (scope, auth): the caller decides.
            Err(err) => return Err(err.into()),
        };
        let Some(ClaimedJob {
            job,
            context,
            context_error,
            claim_token,
        }) = claimed.into_iter().next()
        else {
            return Ok(Attempt::Next);
        };
        if job.id != requested || !valid_job_id(&job.id) {
            // Not the job asked for, or an id no run directory can have: don't keep it.
            tracing::warn!("claim returned an unexpected job id; failing it");
            if let Some(token) = claim_token {
                let claim = ClaimRef {
                    job: job.id.clone(),
                    attempts: job.attempts,
                    claim_token: token,
                };
                if let Err(err) = self
                    .api
                    .fail_job(
                        &claim,
                        FailureKind::Other,
                        "claim returned an unexpected job id",
                    )
                    .await
                {
                    tracing::warn!(error = %err, "could not fail an unexpected claim");
                }
            }
            return Ok(Attempt::EndRound);
        }
        let Some(claim_token) = claim_token else {
            // A claim the runner can't prove is not one it keeps.
            tracing::warn!(job = %job.id, "claim returned no token; failing it");
            if let Err(err) = self
                .api
                .fail_job_without_token(
                    &job.id,
                    job.attempts,
                    FailureKind::Other,
                    "claim returned no token",
                )
                .await
            {
                // Its claim lapses within the TTL either way; keep dispatching.
                tracing::warn!(job = %job.id, error = %err, "could not fail a tokenless claim");
            }
            return Ok(Attempt::EndRound);
        };
        let record = ClaimRecord {
            job: job.id.clone(),
            ticket_ref: job.ticket_ref.clone(),
            repo: Some(repo.to_owned()),
            slot: identity.slot,
            attempts: job.attempts,
            claim_token,
            claimed_at: OffsetDateTime::now_utc(),
        };
        if let Err(err) = self.state.put(record.clone()) {
            // Without the state file a restart couldn't resolve it: give it back now.
            tracing::error!(job = %job.id, error = %err, "could not persist a claim; failing it");
            let claim = claim_ref(&record);
            if let Err(fail_err) = self
                .api
                .fail_job(
                    &claim,
                    FailureKind::Other,
                    "runner could not persist its claim",
                )
                .await
            {
                tracing::error!(job = %job.id, error = %fail_err, "could not give the claim back");
            }
            return Err(err.into());
        }
        if !self.store.register_secret(record.claim_token.expose()) {
            tracing::warn!(job = %job.id, "claim token too short to be redacted from run files");
        }
        let lost = self
            .keeper
            .hold(record, identity.agent_token.clone(), false);
        self.board.occupy(identity.slot, &job.id);
        Ok(Attempt::Claimed(ClaimHandle {
            job: job.id,
            ticket_ref: job.ticket_ref,
            repo: Some(repo.to_owned()),
            slot: identity.slot,
            attempts: job.attempts,
            context,
            context_error,
            ticket_changed_at: job.ticket_changed_at,
            lost,
        }))
    }

    /// Completes, fails, re-pends or cancels `job`'s claim, retrying while the endpoint is unreachable.
    /// Each attempt holds the claim's gate, so it never races a renewal; between attempts the gate
    /// is free and the keeper keeps renewing. On success the claim is released and its record removed.
    /// A claim refusal does the same and returns the error. Any other refusal (bad arguments, a
    /// bad token) returns the error and leaves the claim held and renewed, so the caller can
    /// retry with a fixed resolution.
    pub async fn resolve(&self, job: &str, resolution: Resolution) -> Result<(), DispatchError> {
        if self.keeper.claim_ref(job).is_none() && self.state.record(job).is_none() {
            return Err(DispatchError::NotHeld(job.to_owned()));
        }
        let outcome = retry_transient(|| async {
            let gate = self.keeper.gate(job);
            let _guard = match &gate {
                Some(gate) => Some(gate.lock().await),
                None => None,
            };
            // Read under the gate: a renewal may have replaced the token.
            let claim: ClaimRef = self
                .keeper
                .claim_ref(job)
                .or_else(|| self.state.record(job).map(|r| claim_ref(&r)))
                .ok_or_else(|| McpError::Protocol(format!("no claim is held for job {job}")))?;
            let result = match &resolution {
                Resolution::Complete { result } => {
                    self.api.complete_job(&claim, result).await.map(drop)
                }
                Resolution::Fail { kind, error } => {
                    self.api.fail_job(&claim, *kind, error).await.map(drop)
                }
                Resolution::Repend => self.api.repend_job(&claim).await,
                Resolution::Cancel { note } => self.api.cancel_job(&claim, note).await,
            };
            if result.is_ok() {
                // Released under the gate, so no renewal follows the final call.
                self.keeper.release(job);
            }
            result
        })
        .await;
        match outcome {
            Ok(_) => {
                self.state.remove(job)?;
                Ok(())
            }
            Err(err) => {
                if err.is_claim_refusal() {
                    self.keeper.release(job);
                    self.state.remove(job)?;
                }
                Err(err.into())
            }
        }
    }
}

/// How a merged job is handed on (design §6.8 step 6): Tower refuses `complete_job` and
/// `fail_job` once a merge is confirmed, so the job ends through one of these instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandOff {
    /// `await_deploy`: whoever ships the deploy closes the issue.
    AwaitDeploy,
    /// `close_issue`, which completes the job (a repository with no deploy step).
    Close,
}

impl Dispatcher {
    /// What a call acting for `job`'s claim needs now (`record_evidence` takes its token), from
    /// the keeper, else the state file.
    pub fn claim(&self, job: &str) -> Option<ClaimRef> {
        self.keeper
            .claim_ref(job)
            .or_else(|| self.state.record(job).map(|r| claim_ref(&r)))
    }

    /// Hands a merged job on for issue `key`, retrying while the endpoint is unreachable, under
    /// the claim's gate like [`Dispatcher::resolve`]. When the server took it (`await_deploy`
    /// moved the job, or `close_issue` closed the issue), or refused because the claim is no
    /// longer ours, the claim is released and its record removed: nothing renews it after this.
    /// `await_deploy` answering anything but moved (or already finished) is returned as a
    /// protocol error, and the claim stays held.
    pub async fn hand_off(&self, job: &str, key: &str, how: HandOff) -> Result<(), DispatchError> {
        if self.claim(job).is_none() {
            return Err(DispatchError::NotHeld(job.to_owned()));
        }
        let outcome = retry_transient(|| async {
            let gate = self.keeper.gate(job);
            let _guard = match &gate {
                Some(gate) => Some(gate.lock().await),
                None => None,
            };
            let claim = self
                .claim(job)
                .ok_or_else(|| McpError::Protocol(format!("no claim is held for job {job}")))?;
            let result = match how {
                HandOff::AwaitDeploy => {
                    match self.api.await_deploy(key, &claim.claim_token).await? {
                        // Already finished: an earlier hand-off (or a close) got there first.
                        AwaitDeploy::Moved | AwaitDeploy::AlreadyFinished(_) => Ok(()),
                        other => Err(McpError::Protocol(format!(
                            "await_deploy did not move job {job}: {other:?}"
                        ))),
                    }
                }
                HandOff::Close => self
                    .api
                    .close_issue(key, &claim.claim_token)
                    .await
                    .map(drop),
            };
            if result.is_ok() {
                self.keeper.release(job);
            }
            result
        })
        .await;
        match outcome {
            Ok(()) => {
                self.state.remove(job)?;
                Ok(())
            }
            Err(err) => {
                if err.is_claim_refusal() {
                    self.keeper.release(job);
                    self.state.remove(job)?;
                }
                Err(err.into())
            }
        }
    }
}

/// What one claim attempt came to.
enum Attempt {
    Claimed(ClaimHandle),
    /// Try the next ready job.
    Next,
    /// Stop this round and wait for the idle poll.
    EndRound,
}

/// Whether `id` is a job id the run store can hold (`[A-Za-z0-9][A-Za-z0-9_-]{0,63}`).
fn valid_job_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Runs `call` until it succeeds or fails with a non-transient error, backing off 5 s doubling
/// to 5 minutes in between.
pub(crate) async fn retry_transient<T, F, Fut>(mut call: F) -> Result<T, McpError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, McpError>>,
{
    let mut backoff = Backoff::new(UNREACHABLE_INITIAL, UNREACHABLE_MAX);
    loop {
        match call().await {
            Err(err) if err.is_transient() => {
                let delay = backoff.next_delay();
                tracing::warn!(error = %err, ?delay, "endpoint unavailable; retrying");
                tokio::time::sleep(delay).await;
            }
            other => return other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::identity_name;

    #[test]
    fn names_use_the_tower_alphabet_and_keep_the_slot() {
        assert_eq!(identity_name("runner", "spad", 1), "runner@spad.1");
        assert_eq!(
            identity_name("runner", "my host/x", 2),
            "runner@my-host-x.2"
        );
        assert_eq!(identity_name("runner", "", 3), "runner@host.3");
        assert!(super::valid_job_id("job-754"));
        for bad in ["", "../x", "-job", "job/1", "job 1", &"j".repeat(65)] {
            assert!(!super::valid_job_id(bad), "{bad}");
        }
        let long_prefix = identity_name(&"p".repeat(100), "spad", 7);
        assert!(
            long_prefix.len() <= 64 && long_prefix.ends_with("@spad.7"),
            "{long_prefix}"
        );
        let long = identity_name("runner", &"h".repeat(200), 12);
        assert_eq!(long.len(), 64);
        assert!(long.ends_with(".12"), "{long}");
        assert_ne!(
            identity_name("runner", &"h".repeat(200), 1),
            identity_name("runner", &"h".repeat(200), 2)
        );
        assert!(
            identity_name("runner", "host-ü", 1)
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._@-".contains(&b))
        );
    }
}
