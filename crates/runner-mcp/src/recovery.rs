//! Restart recovery (design §6.1): every claim in the state file is resolved or resumed, by the
//! phase its run reached (the run store's `summary.json` `current`, the phase authority).
//!
//! - `in_review` or `done`: resumed. The claim is renewed at once (it may have little TTL left
//!   after the downtime, and a refusal proves it is no longer ours), then held by the keeper. The
//!   handle goes back to the caller with its phase: watching the PR, or the hand-off after a
//!   merge, is the deliver step's. `complete_job` is never called here: after a merge Tower
//!   refuses it.
//! - `failed`: `fail_job` `OTHER`; `escalated`: `fail_job` `BLOCKED_ON_HUMAN`. The run's phase is
//!   already final.
//! - Any other phase, or no run (or a run older than the claim, left by an earlier claim of the
//!   same job): `fail_job` `OTHER` "runner restarted", and a run still in progress is marked
//!   `failed`.
//!
//! A claim Tower refuses is dropped from the state file; one refused for another reason (a bad
//! token) is reported and kept, for a later restart.

use savvagent_run_store::Phase;
use time::OffsetDateTime;

use crate::dispatch::{ClaimHandle, Dispatcher, retry_transient};
use crate::keeper::{CLAIM_TTL_SECS, claim_ref};
use crate::state::ClaimRecord;
use crate::tower::FailureKind;

/// The `error` a mid-run job is failed with after a restart.
pub const RESTARTED: &str = "runner restarted";

/// What recovery did with each claim.
#[derive(Debug, Default)]
pub struct RecoveryReport {
    /// Jobs failed (their claims resolved).
    pub failed: Vec<String>,
    /// Claims still held, with the phase their run is in.
    pub resumed: Vec<(ClaimHandle, Phase)>,
    /// Claims not resolved or resumed, with why.
    pub dropped: Vec<(String, String)>,
}

/// Resolves or resumes every claim in `dispatcher`'s state file. Waits out an unreachable
/// endpoint (nothing else can happen until it answers).
pub async fn recover(dispatcher: &Dispatcher) -> RecoveryReport {
    let mut report = RecoveryReport::default();
    // Resumes first: a fail waits out an outage, and the claims to keep must be held (renewed)
    // meanwhile.
    let mut records = dispatcher.state().records();
    records.sort_by_key(|record| {
        !matches!(
            run_phase(dispatcher, record),
            Some(Phase::InReview | Phase::Done)
        )
    });
    for record in records {
        if !dispatcher
            .store()
            .register_secret(record.claim_token.expose())
        {
            tracing::warn!(job = %record.job, "claim token too short to be redacted from run files");
        }
        match run_phase(dispatcher, &record) {
            Some(phase @ (Phase::InReview | Phase::Done)) => {
                resume(dispatcher, record, phase, &mut report).await;
            }
            Some(Phase::Failed) => {
                fail(
                    dispatcher,
                    &record,
                    FailureKind::Other,
                    "runner restarted after the run failed",
                    &mut report,
                )
                .await;
            }
            Some(Phase::Escalated) => {
                fail(
                    dispatcher,
                    &record,
                    FailureKind::BlockedOnHuman,
                    "runner restarted after the run escalated",
                    &mut report,
                )
                .await;
            }
            phase => {
                if phase.is_some() {
                    mark_failed(dispatcher, &record.job);
                }
                fail(
                    dispatcher,
                    &record,
                    FailureKind::Other,
                    RESTARTED,
                    &mut report,
                )
                .await;
            }
        }
    }
    report
}

/// Marks a run that was still in progress as failed.
fn mark_failed(dispatcher: &Dispatcher, job: &str) {
    let result = dispatcher
        .store()
        .run(job)
        .and_then(|run| run.set_phase(Phase::Failed, OffsetDateTime::now_utc()));
    if let Err(err) = result {
        tracing::warn!(job, error = %err, "could not mark the run failed");
    }
}

/// Removes a claim Tower says is no longer ours from the state file.
fn forget(dispatcher: &Dispatcher, job: &str) {
    if let Err(err) = dispatcher.state().remove(job) {
        tracing::error!(job, error = %err, "could not remove a lost claim");
    }
}

/// The phase of the run this claim started, if there is one.
fn run_phase(dispatcher: &Dispatcher, record: &ClaimRecord) -> Option<Phase> {
    let summary = dispatcher.store().run(&record.job).ok()?.summary().ok()?;
    // A run that started before this claim belongs to an earlier claim of the same job.
    (summary.started_at >= record.claimed_at).then_some(summary.current)
}

/// The agent token of the slot that took the claim, else any slot's: an agent token only labels
/// the call (it grants nothing), and a restart may configure fewer slots.
fn agent_token(dispatcher: &Dispatcher, slot: u32) -> Option<crate::Secret> {
    dispatcher
        .identity(slot)
        .ok()
        .or_else(|| dispatcher.identities().first())
        .map(|identity| identity.agent_token.clone())
}

async fn resume(
    dispatcher: &Dispatcher,
    mut record: ClaimRecord,
    phase: Phase,
    report: &mut RecoveryReport,
) {
    let Some(agent_token) = agent_token(dispatcher, record.slot) else {
        report
            .dropped
            .push((record.job, "no slot identity to renew it with".into()));
        return;
    };
    let claim = claim_ref(&record);
    let renewed = dispatcher
        .api()
        .renew_claim(&claim, CLAIM_TTL_SECS, &agent_token)
        .await;
    let renew_now = match renewed {
        Ok((_, new_token)) => {
            if let Some(token) = new_token {
                record.claim_token = token;
                if !dispatcher
                    .store()
                    .register_secret(record.claim_token.expose())
                {
                    tracing::warn!(job = %record.job, "claim token too short to be redacted");
                }
                if let Err(err) = dispatcher.state().put(record.clone()) {
                    // A restart could not prove this claim: give it back now.
                    tracing::error!(job = %record.job, error = %err, "could not save a renewed token; failing the claim");
                    fail(
                        dispatcher,
                        &record,
                        FailureKind::Other,
                        "runner could not persist its claim",
                        report,
                    )
                    .await;
                    return;
                }
            }
            false
        }
        // The keeper keeps trying from now on.
        Err(err) if err.is_transient() => true,
        Err(err) => {
            if err.is_claim_refusal() {
                forget(dispatcher, &record.job);
            }
            report.dropped.push((record.job, err.to_string()));
            return;
        }
    };
    let handle = ClaimHandle {
        job: record.job.clone(),
        ticket_ref: record.ticket_ref.clone(),
        repo: record.repo.clone(),
        slot: record.slot,
        attempts: record.attempts,
        context: None,
        context_error: None,
        ticket_changed_at: None,
        lost: dispatcher.keeper().hold(record, agent_token, renew_now),
    };
    report.resumed.push((handle, phase));
}

async fn fail(
    dispatcher: &Dispatcher,
    record: &ClaimRecord,
    kind: FailureKind,
    error: &str,
    report: &mut RecoveryReport,
) {
    let claim = claim_ref(record);
    match retry_transient(|| dispatcher.api().fail_job(&claim, kind, error)).await {
        Ok(_) => {
            if let Err(err) = dispatcher.state().remove(&record.job) {
                tracing::error!(job = %record.job, error = %err, "could not remove a failed claim");
            }
            report.failed.push(record.job.clone());
        }
        Err(err) => {
            if err.is_claim_refusal() {
                forget(dispatcher, &record.job);
            }
            report.dropped.push((record.job.clone(), err.to_string()));
        }
    }
}
