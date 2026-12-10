//! The PR watcher (design §6.8 steps 5 and 6): poll the PR every `handoff.poll_minutes` while
//! the claim is held (the keeper renews it), until it is merged or closed.

use std::sync::Arc;
use std::time::Duration;

use savvagent_run_store::{Phase, Run};
use savvagent_runner_config::{AfterMerge, MergeMode, RunnerConfig};
use savvagent_runner_mcp::tower::{Evidence, EvidenceKind};
use savvagent_runner_mcp::{
    DispatchError, Dispatcher, FailureKind, HandOff, LostSignal, Resolution,
};
use savvagent_runner_verify::triage::outbound;
use time::OffsetDateTime;

use crate::DeliverError;
use crate::forge::{Forge, ForgeError, PrState, PrStatus};
use crate::record::DeliveryRecord;

/// After this many failed polls in a row, the watcher notes it on the issue (once).
const UNREADABLE_POLLS: u32 = 6;
/// The `fail_job` error for a PR closed without a merge (AC-4).
pub const CLOSED_UNMERGED: &str = "PR closed by reviewer";

/// How a watch ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchEnd {
    /// Merged: the merge SHA is recorded, phase `done`, and the job handed on as
    /// `handoff.after_merge` says. The claim is released.
    Merged { merge_sha: String },
    /// Closed unmerged: the job failed `OTHER`; phase `failed`.
    Closed,
    /// The claim was lost while in review; phase `failed`. Nothing more is sent for the job.
    Lost,
}

/// Watches `job`'s PR (from `delivery.json`) until it ends. `lost` is the claim's signal from
/// the keeper. `now` gives the time phases are written at.
pub async fn watch_pr(
    dispatcher: &Dispatcher,
    job: &str,
    run: &Run,
    config: &RunnerConfig,
    forge: Arc<dyn Forge>,
    mut lost: LostSignal,
    now: impl Fn() -> OffsetDateTime,
) -> Result<WatchEnd, DeliverError> {
    let mut record = DeliveryRecord::load(run)?
        .ok_or_else(|| DeliverError::Record("no delivery.json".to_owned()))?;
    let (Some(pr), Some(gated)) = (record.pr.clone(), record.gated.clone()) else {
        return Err(DeliverError::Record(
            "delivery.json has no gated PR".to_owned(),
        ));
    };
    // A restart after the merge was seen goes straight to finishing it.
    if let Some(merge_sha) = record.merge_sha.clone() {
        return finish_merge(dispatcher, job, run, config, &mut record, merge_sha, &now).await;
    }
    let api = dispatcher.api();
    let period = Duration::from_secs(u64::from(config.handoff.poll_minutes.max(1)) * 60);
    let mut tick = tokio::time::interval(period);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut failures = 0u32;
    loop {
        tokio::select! {
            biased;
            _ = lost.lost() => return lose(run, &now),
            _ = tick.tick() => {}
        }
        if dispatcher.claim(job).is_none() {
            return lose(run, &now);
        }
        let status = blocking(&forge, move |f| f.pr_status(pr.number)).await;
        let status: PrStatus = match status {
            Ok(status) => {
                failures = 0;
                status
            }
            Err(err) => {
                failures += 1;
                tracing::warn!(job, error = %run.redact_text(&err.to_string()), "cannot read the PR");
                if failures >= UNREADABLE_POLLS && !record.unreadable_noted {
                    api.add_issue_note(
                        &record.key,
                        &format!(
                            "runner: cannot read {} ({failures} checks in a row): {}",
                            pr.url,
                            one_line(&outbound(run, &err.to_string()))
                        ),
                    )
                    .await?;
                    record.unreadable_noted = true;
                    record.save(run)?;
                }
                continue;
            }
        };
        match status.state {
            PrState::Merged { merge_sha } => {
                record.merge_sha = Some(merge_sha.clone());
                record.save(run)?;
                return finish_merge(dispatcher, job, run, config, &mut record, merge_sha, &now)
                    .await;
            }
            PrState::Closed => {
                // Terminal already: a restart after the phase was written, before `fail_job`.
                if !run.summary()?.current.is_terminal() {
                    run.set_phase(Phase::Failed, now())?;
                }
                let failed = dispatcher
                    .resolve(
                        job,
                        Resolution::Fail {
                            kind: FailureKind::Other,
                            error: CLOSED_UNMERGED.to_owned(),
                        },
                    )
                    .await;
                return match failed {
                    Ok(()) => Ok(WatchEnd::Closed),
                    Err(DispatchError::NotHeld(_)) => Ok(WatchEnd::Lost),
                    Err(DispatchError::Mcp(err)) if err.is_claim_refusal() => Ok(WatchEnd::Lost),
                    Err(err) => Err(err.into()),
                };
            }
            PrState::Open => {
                if status.head_sha != gated {
                    if !record.head_moved_noted {
                        api.add_issue_note(
                            &record.key,
                            &format!(
                                "runner: {} moved off the commit the full gate passed on \
                                 ({gated}); the runner will not merge it",
                                pr.url
                            ),
                        )
                        .await?;
                        record.head_moved_noted = true;
                        record.save(run)?;
                    }
                } else if config.handoff.merge == MergeMode::Auto {
                    let head = gated.clone();
                    if let Err(err) = blocking(&forge, move |f| f.merge(pr.number, &head)).await {
                        tracing::warn!(job, error = %run.redact_text(&err.to_string()), "cannot merge the PR");
                        if !record.merge_failed_noted {
                            api.add_issue_note(
                                &record.key,
                                &format!(
                                    "runner: cannot merge {} (merge = auto); it will try again \
                                     each check: {}",
                                    pr.url,
                                    one_line(&outbound(run, &err.to_string()))
                                ),
                            )
                            .await?;
                            record.merge_failed_noted = true;
                            record.save(run)?;
                        }
                    }
                }
            }
        }
    }
}

/// Records the merge SHA on each check, writes `done` and hands the job on.
async fn finish_merge(
    dispatcher: &Dispatcher,
    job: &str,
    run: &Run,
    config: &RunnerConfig,
    record: &mut DeliveryRecord,
    merge_sha: String,
    now: &impl Fn() -> OffsetDateTime,
) -> Result<WatchEnd, DeliverError> {
    let url = record.pr.as_ref().map(|pr| pr.url.clone());
    // One `merge_sha` per acceptance check; an issue with no checks has nothing to prove.
    while record.merge_evidence_sent < record.evidence.len() {
        let claim = dispatcher
            .claim(job)
            .ok_or_else(|| DispatchError::NotHeld(job.to_owned()))?;
        let check = record.evidence[record.merge_evidence_sent].check.clone();
        let piece = Evidence {
            check,
            kind: EvidenceKind::MergeSha,
            sha: Some(merge_sha.clone()),
            text: "savvagent-runner: the PR was merged at this commit.".to_owned(),
            url: url.clone(),
            ci_context: None,
            ci_state: None,
            repo: None,
        };
        dispatcher
            .api()
            .record_evidence(&record.key, &piece, &claim.claim_token)
            .await?;
        record.merge_evidence_sent += 1;
        record.save(run)?;
    }
    if run.summary()?.current == Phase::InReview {
        run.set_phase(Phase::Done, now())?;
    }
    let how = match config.handoff.after_merge {
        AfterMerge::AwaitDeploy => HandOff::AwaitDeploy,
        AfterMerge::Close => HandOff::Close,
    };
    match dispatcher.hand_off(job, &record.key, how).await {
        Ok(()) => {}
        // A restart after the server took the hand-off but before the claim's record was
        // removed: the job is no longer ours to hand on.
        Err(DispatchError::NotHeld(_)) => {}
        Err(DispatchError::Mcp(err)) if err.is_claim_refusal() => {
            tracing::warn!(
                job,
                "the merged job's claim was refused at hand-off; nothing more to do"
            );
        }
        Err(err) => return Err(err.into()),
    }
    Ok(WatchEnd::Merged { merge_sha })
}

fn lose(run: &Run, now: &impl Fn() -> OffsetDateTime) -> Result<WatchEnd, DeliverError> {
    if !run.summary()?.current.is_terminal() {
        run.set_phase(Phase::Failed, now())?;
    }
    Ok(WatchEnd::Lost)
}

/// Runs a blocking forge call off the async runtime.
async fn blocking<T: Send + 'static>(
    forge: &Arc<dyn Forge>,
    call: impl FnOnce(&dyn Forge) -> Result<T, ForgeError> + Send + 'static,
) -> Result<T, ForgeError> {
    let forge = Arc::clone(forge);
    tokio::task::spawn_blocking(move || call(forge.as_ref()))
        .await
        .unwrap_or_else(|err| {
            Err(ForgeError {
                action: "call the forge",
                detail: err.to_string(),
            })
        })
}

fn one_line(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(500)
        .collect()
}
