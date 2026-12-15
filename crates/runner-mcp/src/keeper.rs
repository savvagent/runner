//! The claim keeper (design §6.1): one task that renews every claim the runner holds, every 10
//! minutes, with a TTL of an hour, so an outage of up to about 50 minutes loses nothing.
//!
//! Each claim has its own due time (its claim or last successful renewal, plus
//! [`RENEW_EVERY`]). A renewal that fails because the endpoint is unreachable (or Tower says the
//! error is retriable) is retried on the claim's own backoff, 15 s doubling to 2 minutes, until it
//! succeeds or the claim's TTL since its last success has run out. A claim ends, and its
//! [`LostSignal`] fires so the slot stops at once, when:
//!
//! - Tower refuses the renewal with a claim code ([`McpError::is_claim_refusal`]): the claim is
//!   no longer ours, and its state-file record is removed;
//! - Tower refuses it for another reason (a bad API or agent token, a scope): the record is kept,
//!   so a restart with a fixed token on the same session can still resolve it;
//! - the TTL ran out with no successful renewal: the record is kept, so the slot can still fail
//!   the job with its token (Tower accepts that until someone reclaims it).
//!
//! A renewal that succeeds also carries the job as Tower has it. When it shows a cancel request
//! (`cancelRequestedAt`, Tower's `request_cancel`), the claim's [`LostSignal`] reports it
//! ([`LostSignal::cancel_requested`]): the claim is still ours and still renewed, so the slot ends
//! the job with `cancel_job`. A requested cancel is therefore seen within about one
//! [`RENEW_EVERY`], with no Tower call beyond the renewal itself.
//!
//! Each claim also has a gate, a mutex the dispatcher's `resolve` holds while it completes or
//! fails the job, so a renewal never races the final call.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use savvagent_run_store::RunStore;
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::backoff::Backoff;
use crate::state::{ClaimRecord, StateDir};
use crate::tower::{ClaimRef, TowerApi};
use crate::{McpError, Secret};

/// How often each claim is renewed.
pub const RENEW_EVERY: Duration = Duration::from_secs(600);
/// The TTL asked for on every claim and renewal: Tower's maximum.
pub const CLAIM_TTL_SECS: i64 = 3600;
const CLAIM_TTL: Duration = Duration::from_secs(CLAIM_TTL_SECS.unsigned_abs());
/// The first wait before a transient failure is retried; it doubles up to [`RETRY_MAX`].
pub const RETRY_INITIAL: Duration = Duration::from_secs(15);
/// The longest wait between retries of a transient failure.
pub const RETRY_MAX: Duration = Duration::from_secs(120);
/// How long a renewal waits for a claim whose gate a resolve holds.
const GATE_BUSY_RETRY: Duration = Duration::from_secs(15);

/// Why a held claim ended.
#[derive(Debug, Clone, PartialEq)]
pub enum LostReason {
    /// Tower said the claim is no longer ours (`kind` is its code).
    Refused {
        kind: Option<String>,
        message: String,
    },
    /// Tower refused the renewal for another reason (the token, a scope); the claim may still be
    /// ours.
    Halted { message: String },
    /// No renewal succeeded within the claim's TTL.
    Expired,
    /// The keeper stopped (the runner is shutting down).
    KeeperStopped,
}

/// Fires once when the claim is lost. The slot holding the claim waits on it alongside its work
/// and stops at once when it fires.
///
/// It also carries whether a renewal saw a cancel request ([`LostSignal::cancelled`]). That is
/// not a loss: the claim is still held and renewed.
#[derive(Debug, Clone)]
pub struct LostSignal {
    lost: watch::Receiver<Option<LostReason>>,
    cancel: watch::Receiver<bool>,
}

impl LostSignal {
    /// Waits until the claim is lost.
    pub async fn lost(&mut self) -> LostReason {
        match self.lost.wait_for(Option::is_some).await {
            Ok(reason) => reason.clone().unwrap_or(LostReason::KeeperStopped),
            Err(_) => LostReason::KeeperStopped,
        }
    }

    /// Why the claim was lost, if it has been.
    pub fn reason(&self) -> Option<LostReason> {
        self.lost.borrow().clone()
    }

    /// Waits until a renewal shows a cancel request for the job. Never completes when none
    /// does (also once the claim is released or lost).
    pub async fn cancelled(&mut self) {
        if self.cancel.wait_for(|requested| *requested).await.is_err() {
            std::future::pending::<()>().await;
        }
    }

    /// Whether a renewal has shown a cancel request for the job.
    pub fn cancel_requested(&self) -> bool {
        *self.cancel.borrow()
    }
}

struct Held {
    record: ClaimRecord,
    agent_token: Secret,
    due: Instant,
    deadline: Instant,
    backoff: Backoff,
    lost: watch::Sender<Option<LostReason>>,
    /// Set once a renewal shows `cancelRequestedAt`.
    cancel: watch::Sender<bool>,
    gate: Arc<tokio::sync::Mutex<()>>,
}

struct Shared {
    api: Arc<TowerApi>,
    state: Arc<StateDir>,
    store: RunStore,
    held: Mutex<HashMap<String, Held>>,
    changed: Notify,
}

impl Shared {
    fn held(&self) -> std::sync::MutexGuard<'_, HashMap<String, Held>> {
        self.held.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// The keeper task and the claims it holds. Dropping it aborts the task; [`ClaimKeeper::shutdown`]
/// also waits until the task is gone (and with it the task's hold on the state directory).
pub struct ClaimKeeper {
    shared: Arc<Shared>,
    task: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for ClaimKeeper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClaimKeeper")
            .field("held", &self.held())
            .finish_non_exhaustive()
    }
}

impl Drop for ClaimKeeper {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

impl ClaimKeeper {
    /// Starts the keeper task. A claim token a renewal returns is written to `state` and
    /// registered with `store`'s redactor.
    pub fn spawn(api: Arc<TowerApi>, state: Arc<StateDir>, store: RunStore) -> Self {
        let shared = Arc::new(Shared {
            api,
            state,
            store,
            held: Mutex::new(HashMap::new()),
            changed: Notify::new(),
        });
        let task = tokio::spawn(run(Arc::clone(&shared)));
        Self {
            shared,
            task: Some(task),
        }
    }

    /// Stops renewing and waits for the task to end. Held claims' signals fire
    /// [`LostReason::KeeperStopped`].
    pub async fn shutdown(mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            // An aborted task's JoinError is the expected outcome.
            let _ = task.await;
        }
        for (_, held) in self.shared.held().drain() {
            held.lost.send_replace(Some(LostReason::KeeperStopped));
        }
    }

    /// Starts renewing `record`'s claim: first after [`RENEW_EVERY`], or at once with
    /// `renew_now` (a claim recovered after a restart, whose TTL may be nearly spent). Its expiry
    /// deadline counts from now.
    pub fn hold(&self, record: ClaimRecord, agent_token: Secret, renew_now: bool) -> LostSignal {
        let (tx, rx) = watch::channel(None);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let now = Instant::now();
        let job = record.job.clone();
        let held = Held {
            record,
            agent_token,
            due: if renew_now { now } else { now + RENEW_EVERY },
            deadline: now + CLAIM_TTL,
            backoff: Backoff::new(RETRY_INITIAL, RETRY_MAX),
            lost: tx,
            cancel: cancel_tx,
            gate: Arc::new(tokio::sync::Mutex::new(())),
        };
        self.shared.held().insert(job, held);
        self.shared.changed.notify_one();
        LostSignal {
            lost: rx,
            cancel: cancel_rx,
        }
    }

    /// Stops renewing `job`. Its signal is not sent a reason; a pending [`LostSignal::lost`]
    /// returns [`LostReason::KeeperStopped`] once the sender is gone.
    pub fn release(&self, job: &str) {
        self.shared.held().remove(job);
        self.shared.changed.notify_one();
    }

    /// The jobs held, sorted.
    pub fn held(&self) -> Vec<String> {
        let mut jobs: Vec<String> = self.shared.held().keys().cloned().collect();
        jobs.sort();
        jobs
    }

    /// What a call acting for `job`'s claim needs now (the token may have changed on renewal).
    pub fn claim_ref(&self, job: &str) -> Option<ClaimRef> {
        self.shared.held().get(job).map(|h| claim_ref(&h.record))
    }

    /// `job`'s gate: hold it while completing or failing the job.
    pub fn gate(&self, job: &str) -> Option<Arc<tokio::sync::Mutex<()>>> {
        self.shared.held().get(job).map(|h| Arc::clone(&h.gate))
    }
}

pub(crate) fn claim_ref(record: &ClaimRecord) -> ClaimRef {
    ClaimRef {
        job: record.job.clone(),
        attempts: record.attempts,
        claim_token: record.claim_token.clone(),
    }
}

async fn run(shared: Arc<Shared>) {
    loop {
        let next = shared.held().values().map(|h| h.due.min(h.deadline)).min();
        let changed = shared.changed.notified();
        match next {
            Some(at) => {
                tokio::select! {
                    () = changed => continue,
                    () = tokio::time::sleep_until(at) => {}
                }
            }
            None => {
                changed.await;
                continue;
            }
        }
        let now = Instant::now();
        let mut due: Vec<String> = shared
            .held()
            .iter()
            .filter(|(_, h)| h.due.min(h.deadline) <= now)
            .map(|(job, _)| job.clone())
            .collect();
        due.sort();
        for job in due {
            renew(&shared, &job).await;
        }
    }
}

/// Renews `job` once, if it is still held and due.
async fn renew(shared: &Shared, job: &str) {
    let (claim, agent_token, gate) = {
        let held = shared.held();
        let Some(h) = held.get(job) else { return };
        (
            claim_ref(&h.record),
            h.agent_token.clone(),
            Arc::clone(&h.gate),
        )
    };
    // A resolve in progress owns the claim; look again shortly.
    let Ok(_gate) = gate.try_lock() else {
        if let Some(h) = shared.held().get_mut(job) {
            h.due = Instant::now() + GATE_BUSY_RETRY;
        }
        return;
    };
    // A resolve may have finished and released the claim before the gate was taken.
    let Some(deadline) = shared.held().get(job).map(|h| h.deadline) else {
        return;
    };
    if Instant::now() >= deadline {
        tracing::warn!(
            job,
            "no renewal succeeded within the claim's TTL; the claim is lost"
        );
        end(shared, job, LostReason::Expired, false);
        return;
    }
    let result = shared
        .api
        .renew_claim(&claim, CLAIM_TTL_SECS, &agent_token)
        .await;
    let now = Instant::now();
    match result {
        Ok((renewed, new_token)) => {
            let mut held = shared.held();
            let Some(h) = held.get_mut(job) else { return };
            h.due = now + RENEW_EVERY;
            h.deadline = now + CLAIM_TTL;
            h.backoff.reset();
            // A cancel request is not a lost claim: the claim stays held and renewed, and the
            // slot ends the job with `cancel_job`.
            if renewed.cancel_requested_at.is_some() && !*h.cancel.borrow() {
                tracing::info!(
                    job,
                    "a renewal shows a cancel request; stopping the slot's work"
                );
                h.cancel.send_replace(true);
            }
            if let Some(token) = new_token {
                h.record.claim_token = token;
                let record = h.record.clone();
                drop(held);
                if !shared.store.register_secret(record.claim_token.expose()) {
                    tracing::warn!(job, "claim token too short to be redacted from run files");
                }
                if let Err(err) = shared.state.put(record) {
                    // The state file holds a token Tower no longer accepts, so a restart
                    // couldn't resolve this claim: stop the slot now.
                    tracing::error!(job, error = %err, "could not save a renewed claim token");
                    end(
                        shared,
                        job,
                        LostReason::Halted {
                            message: "could not save the renewed claim token".into(),
                        },
                        false,
                    );
                    return;
                }
            }
            tracing::debug!(job, "claim renewed");
        }
        Err(err) if err.is_transient() => {
            let mut held = shared.held();
            if let Some(h) = held.get_mut(job) {
                h.due = (now + h.backoff.next_delay()).min(h.deadline);
            }
            tracing::warn!(job, error = %err, "renewal failed; retrying");
        }
        Err(err) => {
            let claim_gone = err.is_claim_refusal();
            tracing::warn!(job, error = %err, claim_gone, "renewal refused; stopping the slot");
            end(shared, job, lost_reason(&err), claim_gone);
        }
    }
}

fn lost_reason(err: &McpError) -> LostReason {
    if err.is_claim_refusal() {
        LostReason::Refused {
            kind: err.kind().map(str::to_owned),
            message: err.to_string(),
        }
    } else {
        LostReason::Halted {
            message: err.to_string(),
        }
    }
}

/// Stops holding `job`, fires its signal, and (when the claim is gone for good) removes its
/// state-file record.
fn end(shared: &Shared, job: &str, reason: LostReason, remove_record: bool) {
    let Some(held) = shared.held().remove(job) else {
        return;
    };
    held.lost.send_replace(Some(reason));
    if remove_record && let Err(err) = shared.state.remove(job) {
        tracing::error!(job, error = %err, "could not remove a lost claim from the state file");
    }
}
