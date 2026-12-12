//! The PR watcher (design §6.8 steps 5 and 6): poll the PR every `handoff.poll_minutes` while
//! the claim is held (the keeper renews it), until it is merged or closed.
//!
//! With `merge = "human"` it keeps one action escalation open on the issue while the PR waits
//! on a person (RUN-50): the merge ask, raised the first time the PR is seen open at the gated
//! commit, replaced when the PR moves, closes or is merged elsewhere, and recorded in
//! `delivery.json`. An open escalation blocks Tracker's close, so after the merge the watcher
//! waits for the person to record the ask before the issue can close.

use std::sync::Arc;
use std::time::Duration;

use savvagent_run_store::{Phase, Run};
use savvagent_runner_config::{AfterMerge, MergeMode, RunnerConfig};
use savvagent_runner_mcp::tower::{Escalation, Evidence, EvidenceKind, TowerApi, escalation_id};
use savvagent_runner_mcp::{
    DispatchError, Dispatcher, FailureKind, HandOff, LostSignal, McpError, Resolution,
};
use savvagent_runner_verify::triage::{Prefixes, outbound};
use time::OffsetDateTime;

use crate::DeliverError;
use crate::forge::{CheckReport, CheckState, Forge, ForgeError, PrState, PrStatus};
use crate::record::{AskKind, DeliveryRecord, OpenAsk};

/// After this many failed polls in a row, the watcher notes it on the issue (once).
const UNREADABLE_POLLS: u32 = 6;
/// The `fail_job` error for a PR closed without a merge (AC-4).
pub const CLOSED_UNMERGED: &str = "PR closed by reviewer";
/// The most check states a merge ask lists.
const MAX_CHECKS: usize = 30;
/// The longest check name a merge ask shows, in characters.
const MAX_CHECK_NAME: usize = 100;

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
    /// Merged at a commit the full gate never passed on (or into another branch): no evidence
    /// is recorded, a person is asked to check it, and the job fails `BLOCKED_ON_HUMAN`. Phase
    /// `escalated`.
    MergedUngated { merge_sha: String },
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
    let api = dispatcher.api();
    let period = Duration::from_secs(u64::from(config.handoff.poll_minutes.max(1)) * 60);
    let mut tick = tokio::time::interval(period);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut failures = 0u32;
    // Tracker calls a closed PR's or a merged PR's handling waits on, failed in a row.
    let mut close_retries = 0u32;
    let mut list_failures = 0u32;
    loop {
        tokio::select! {
            biased;
            _ = lost.lost() => return lose(run, &now),
            _ = tick.tick() => {}
        }
        if dispatcher.claim(job).is_none() {
            return lose(run, &now);
        }
        // Merged (seen now, or before a restart): finish it, or wait for the person whose ask
        // still blocks the close, trying again each check without reading the PR.
        if record.merge_sha.is_some() {
            let finished = finish_merge(
                dispatcher,
                job,
                run,
                config,
                &mut record,
                &now,
                &mut list_failures,
            )
            .await?;
            match finished {
                Some(end) => return Ok(end),
                None => continue,
            }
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
            PrState::Merged { merge_sha }
                if status.head_sha != gated || !on_trunk(&record, &status) =>
            {
                return merged_ungated(dispatcher, job, run, config, &mut record, merge_sha, &now)
                    .await;
            }
            PrState::Merged { merge_sha } => {
                // The loop's next turn finishes it at once.
                record.merge_sha = Some(merge_sha);
                record.save(run)?;
                tick.reset_immediately();
            }
            PrState::Closed => {
                // A merge ask left open on a closed PR would block the issue's later close: a
                // replacement that may still go through is tried for a few more checks first.
                let settled =
                    supersede_on_close(api, job, run, config, &mut record, &pr.url).await?;
                if !settled && close_retries + 1 < UNREADABLE_POLLS {
                    close_retries += 1;
                    continue;
                }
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
                if status.head_sha != gated || !on_trunk(&record, &status) {
                    if !record.head_moved_noted {
                        api.add_issue_note(
                            &record.key,
                            &format!(
                                "runner: {} moved off the commit the full gate passed on \
                                 ({gated}) or its target branch; the runner will not merge it, \
                                 and records no evidence if it is merged",
                                pr.url
                            ),
                        )
                        .await?;
                        record.head_moved_noted = true;
                        record.save(run)?;
                    }
                    if config.handoff.merge == MergeMode::Human {
                        let ask = Ask {
                            job,
                            run,
                            config,
                            forge: &forge,
                            url: &pr.url,
                            number: pr.number,
                            gated: &gated,
                        };
                        ask.keep(api, &mut record, AskKind::Moved).await?;
                    }
                } else if config.handoff.merge == MergeMode::Human {
                    let ask = Ask {
                        job,
                        run,
                        config,
                        forge: &forge,
                        url: &pr.url,
                        number: pr.number,
                        gated: &gated,
                    };
                    ask.keep(api, &mut record, AskKind::Merge).await?;
                } else {
                    let head = gated.clone();
                    let merge_key = record.key.clone();
                    if let Err(err) =
                        blocking(&forge, move |f| f.merge(pr.number, &head, &merge_key)).await
                    {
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

/// Whether the PR still targets the branch it was delivered to.
fn on_trunk(record: &DeliveryRecord, status: &PrStatus) -> bool {
    record.trunk.is_empty() || status.base == record.trunk
}

/// The PR was merged, but not at the gated commit: nothing proves the merged code, so a person
/// decides.
async fn merged_ungated(
    dispatcher: &Dispatcher,
    job: &str,
    run: &Run,
    config: &RunnerConfig,
    record: &mut DeliveryRecord,
    merge_sha: String,
    now: &impl Fn() -> OffsetDateTime,
) -> Result<WatchEnd, DeliverError> {
    let prefixes = Prefixes::from_config(config);
    let url = record
        .pr
        .as_ref()
        .map(|pr| pr.url.clone())
        .unwrap_or_default();
    let escalation = Escalation::action(
        record.key.clone(),
        format!(
            "{} Check the merged code: {url} was merged at {merge_sha}, not at the commit \
                 the full gate passed on",
            prefixes.action
        ),
        format!(
            "The runner's evidence is for commit {}; the PR was merged after its head or \
                 target branch changed, so the runner recorded no evidence for the merge.",
            record.gated.as_deref().unwrap_or("?")
        ),
        vec![
            "Review what was merged against the issue's acceptance checks".to_owned(),
            "Record evidence and close the issue, or reopen the work".to_owned(),
        ],
        "The issue's evidence matches the merged commit",
        "About fifteen minutes to review the merged change against the acceptance checks",
    );
    let api = dispatcher.api();
    // The open ask (merge, or review the moved PR) is replaced by this one, not left beside it.
    // A crash after the supersede and before the record is saved raises it again on restart
    // (the old id is refused, so `escalate_issue` runs): a repeated ask, never a missing one.
    let superseded = match record.ask.as_ref().and_then(|ask| ask.id.clone()) {
        Some(id) => match api.supersede_escalation(&id, &escalation).await {
            Ok(_) => true,
            Err(err) => {
                log_failed(job, "supersede the open ask after an ungated merge", &err);
                false
            }
        },
        None => false,
    };
    if !superseded {
        api.escalate_issue(&escalation).await?;
    }
    if record.ask.take().is_some() {
        record.save(run)?;
    }
    if !run.summary()?.current.is_terminal() {
        run.set_phase(Phase::Escalated, now())?;
    }
    let failed = dispatcher
        .resolve(
            job,
            Resolution::Fail {
                kind: FailureKind::BlockedOnHuman,
                error: "PR merged at a commit the full gate did not pass on".to_owned(),
            },
        )
        .await;
    match failed {
        Ok(()) | Err(DispatchError::NotHeld(_)) => {}
        // Tower refuses `fail_job` once it has confirmed a merge: the escalation stands, and the
        // claim is released either way.
        Err(DispatchError::Mcp(err)) => {
            tracing::warn!(job, error = %err, "the ungated merge's job could not be failed");
            dispatcher.keeper().release(job);
            dispatcher
                .state()
                .remove(job)
                .map_err(DispatchError::from)?;
        }
        Err(err) => return Err(err.into()),
    }
    Ok(WatchEnd::MergedUngated { merge_sha })
}

/// Records the record's merge SHA on each check, writes `done` and hands the job on. `None` when the
/// close is blocked by the runner's own ask, still open: a person has merged but not yet
/// recorded it, so the watcher tries again at its next check.
async fn finish_merge(
    dispatcher: &Dispatcher,
    job: &str,
    run: &Run,
    config: &RunnerConfig,
    record: &mut DeliveryRecord,
    now: &impl Fn() -> OffsetDateTime,
    list_failures: &mut u32,
) -> Result<Option<WatchEnd>, DeliverError> {
    let Some(merge_sha) = record.merge_sha.clone() else {
        return Err(DeliverError::Record("no merge commit to finish".to_owned()));
    };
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
        Err(DispatchError::Mcp(err))
            if err.kind() == Some("close_blocked")
                && waiting_on_ask(dispatcher.api(), job, record, list_failures).await =>
        {
            if !record.close_wait_noted {
                let noted = dispatcher
                    .api()
                    .add_issue_note(
                        &record.key,
                        &format!(
                            "runner: {} is merged at {merge_sha}; closing the issue waits for \
                             the runner's open action on it to be recorded Done. The runner \
                             tries the close again every {} minute(s).",
                            url.as_deref().unwrap_or("the PR"),
                            config.handoff.poll_minutes
                        ),
                    )
                    .await;
                match noted {
                    Ok(_) => {
                        record.close_wait_noted = true;
                        record.save(run)?;
                    }
                    Err(err) => log_failed(job, "note the close wait", &err),
                }
            }
            return Ok(None);
        }
        Err(err) => return Err(err.into()),
    }
    Ok(Some(WatchEnd::Merged { merge_sha }))
}

/// Whether the runner's ask is what may still block the close: open (any open escalation when
/// its id is unknown), or unknown because the list could not be read. A list that cannot be
/// read for now keeps the watcher waiting; one refused [`UNREADABLE_POLLS`] times in a row
/// stops the wait, so a refusal that never clears does not hold the claim for ever.
async fn waiting_on_ask(
    api: &TowerApi,
    job: &str,
    record: &DeliveryRecord,
    failures: &mut u32,
) -> bool {
    let Some(ask) = &record.ask else {
        return false;
    };
    match api.open_escalation_ids(&record.key).await {
        Ok(open) => {
            *failures = 0;
            match &ask.id {
                Some(id) => open.contains(id),
                None => !open.is_empty(),
            }
        }
        Err(err) => {
            log_failed(job, "list the issue's open escalations", &err);
            if retry_later(&err) {
                return true;
            }
            *failures += 1;
            *failures < UNREADABLE_POLLS
        }
    }
}

/// The PR was closed unmerged: the open ask is replaced by a question for a person, who
/// decides whether the issue is worked again. `false` when the call failed and may succeed at
/// a later check (the ask is kept); a refusal for good is noted on the issue, so nobody acts on
/// the stale ask.
async fn supersede_on_close(
    api: &TowerApi,
    job: &str,
    run: &Run,
    config: &RunnerConfig,
    record: &mut DeliveryRecord,
    url: &str,
) -> Result<bool, DeliverError> {
    let Some(ask) = record.ask.clone() else {
        return Ok(true);
    };
    let Some(id) = ask.id else {
        note_stale_ask(api, job, &record.key, url, "it has no id").await;
        record.ask = None;
        record.save(run)?;
        return Ok(true);
    };
    let prefixes = Prefixes::from_config(config);
    let decision = Escalation::decision(
        record.key.clone(),
        format!(
            "{} {url} for {} was closed without being merged, so the runner failed its job and \
             no merge is wanted any more. Re-pend the job so a runner works {} again?",
            prefixes.decision, record.key, record.key
        ),
        Vec::new(),
    );
    match api.supersede_escalation(&id, &decision).await {
        Ok(_) => {}
        Err(err) if retry_later(&err) => {
            log_failed(job, "supersede the merge ask of a closed PR", &err);
            return Ok(false);
        }
        Err(err) => {
            log_failed(job, "supersede the merge ask of a closed PR", &err);
            if !ask_gone(&err) {
                let why = format!("Tracker refused it: {}", err.kind().unwrap_or("no code"));
                note_stale_ask(api, job, &record.key, url, &why).await;
            }
        }
    }
    record.ask = None;
    record.save(run)?;
    Ok(true)
}

/// Notes on `key` (best effort) that the runner could not replace its open action about the
/// closed PR `url` (`why`), so what that action asks no longer applies.
async fn note_stale_ask(api: &TowerApi, job: &str, key: &str, url: &str, why: &str) {
    let text = format!(
        "runner: {url} was closed without being merged, but the runner could not replace its \
         open action on this issue ({why}). What that action asks, including its merge command, \
         no longer applies."
    );
    if let Err(err) = api.add_issue_note(key, &text).await {
        log_failed(job, "note a stale ask", &err);
    }
}

/// Whether a supersede refusal means the ask is no longer open: a person decided it, or it is
/// gone. Any other refusal leaves it open.
fn ask_gone(err: &McpError) -> bool {
    matches!(
        err.kind(),
        Some("escalation_decided" | "escalation_not_found")
    )
}

/// The ask for a person while the PR waits on them (`merge = human`).
struct Ask<'a> {
    job: &'a str,
    run: &'a Run,
    config: &'a RunnerConfig,
    forge: &'a Arc<dyn Forge>,
    url: &'a str,
    number: u64,
    gated: &'a str,
}

impl Ask<'_> {
    /// Brings the record's open ask to `want`: raises the merge ask when there is none, and
    /// supersedes an ask of the other kind. A failed call is logged and tried again at the next
    /// check; it never fails the watch. As in `send.rs`, a call Tracker took whose answer was
    /// lost (or a crash before the save) is sent again: a repeated ask, never a missing one.
    async fn keep(
        &self,
        api: &TowerApi,
        record: &mut DeliveryRecord,
        want: AskKind,
    ) -> Result<(), DeliverError> {
        let open = record.ask.clone();
        match open {
            Some(ask) if ask.kind == want => {}
            // A PR that moved before anything was asked has its note; nothing to replace.
            None if want == AskKind::Moved => {}
            None => {
                let escalation = self.escalation(&record.key, want).await;
                match api.escalate_issue(&escalation).await {
                    Ok(answer) => {
                        let id = escalation_id(&answer);
                        if id.is_none() {
                            tracing::warn!(
                                job = self.job,
                                "the merge ask carries no id; it cannot be superseded"
                            );
                        }
                        record.ask = Some(OpenAsk { id, kind: want });
                        record.save(self.run)?;
                    }
                    Err(err) => log_failed(self.job, "raise the merge ask", &err),
                }
            }
            Some(OpenAsk { id: None, .. }) => {
                tracing::warn!(
                    job = self.job,
                    "the open ask has no id and cannot be superseded"
                );
                record.ask = Some(OpenAsk {
                    id: None,
                    kind: want,
                });
                record.save(self.run)?;
            }
            Some(OpenAsk { id: Some(id), .. }) => {
                let escalation = self.escalation(&record.key, want).await;
                match api.supersede_escalation(&id, &escalation).await {
                    Ok(answer) => {
                        record.ask = Some(OpenAsk {
                            id: escalation_id(&answer),
                            kind: want,
                        });
                        record.save(self.run)?;
                    }
                    Err(err) if retry_later(&err) => {
                        log_failed(self.job, "supersede the open ask", &err);
                    }
                    // Decided or gone: nothing open to track; a later merge ask is a new one.
                    Err(err) if ask_gone(&err) => {
                        log_failed(self.job, "supersede the open ask", &err);
                        record.ask = None;
                        record.save(self.run)?;
                    }
                    // Still open, but Tracker will not let the runner replace it (too many
                    // supersedes, a relayed decision): it stays tracked, so the close still
                    // waits on it and no second ask is raised beside it, and the issue says its
                    // text is stale.
                    Err(err) => {
                        log_failed(self.job, "supersede the open ask", &err);
                        let why =
                            format!("Tracker refused it: {}", err.kind().unwrap_or("no code"));
                        self.note_unreplaced(api, &record.key, want, &why).await;
                        record.ask = Some(OpenAsk {
                            id: Some(id),
                            kind: want,
                        });
                        record.save(self.run)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Notes on `key` (best effort) what the open action, which Tracker would not let the
    /// runner replace (`why`), should now say: for `want` merge, the merge request itself.
    async fn note_unreplaced(&self, api: &TowerApi, key: &str, want: AskKind, why: &str) {
        let (url, gated) = (self.url, self.gated);
        let text = match want {
            AskKind::Merge => {
                let command = self.forge.merge_command(self.number, gated, key);
                format!(
                    "runner: {url} is back at commit {gated}, where the full gate passed, but the \
                     runner could not replace its open action on this issue ({why}), which still \
                     asks to review a moved PR. Merge it as the runner would with merge = auto: \
                     `{command}`. Then record that action Done, so the issue can close."
                )
            }
            AskKind::Moved => format!(
                "runner: {url} moved off commit {gated}, where the full gate passed, but the \
                 runner could not replace its open action on this issue ({why}). Its merge \
                 request no longer applies: the runner will not merge the PR, and records no \
                 evidence if it is merged."
            ),
        };
        if let Err(err) = api.add_issue_note(key, &text).await {
            log_failed(self.job, "note an ask it could not replace", &err);
        }
    }

    async fn escalation(&self, key: &str, kind: AskKind) -> Escalation {
        let prefixes = Prefixes::from_config(self.config);
        let (url, gated) = (self.url, self.gated);
        let after = match self.config.handoff.after_merge {
            AfterMerge::Close => format!("closes {key}"),
            AfterMerge::AwaitDeploy => format!("hands {key} on to await its deploy"),
        };
        match kind {
            AskKind::Merge => {
                let checks = self.checks().await;
                let command = self.forge.merge_command(self.number, gated, key);
                Escalation::action(
                    key,
                    format!("{} merge {url} ({key})", prefixes.action),
                    format!(
                        "The runner delivered {url} for {key} at commit {gated}, where the \
                         repository's full gate passed. The runner is configured with \
                         `[handoff] merge = \"human\"`, so a person merges it; the code ships \
                         only after the merge. Checks on {gated} as the forge reports them (the \
                         names are the repository's CI configuration, unverified):\n{checks}"
                    ),
                    vec![
                        format!(
                            "Review {url}, and its checks above, against {key}'s acceptance checks"
                        ),
                        format!(
                            "Merge it at {gated}, as the runner would with merge = auto: `{command}`"
                        ),
                        format!(
                            "Record this action Done once it is merged: the runner then records \
                             the merge commit as evidence on each acceptance check and {after}"
                        ),
                    ],
                    format!(
                        "{url} is merged at {gated}, and the runner has recorded the merge commit \
                         as evidence on {key}'s acceptance checks and {after}"
                    ),
                    format!(
                        "No recurring cost. Until it is merged, {key} stays in review and a \
                         runner keeps its claim. A merge at any other commit records no evidence \
                         and asks a person to check the merged code instead."
                    ),
                )
            }
            AskKind::Moved => Escalation::action(
                key,
                format!(
                    "{} check {url} ({key}): it moved off the gated commit",
                    prefixes.action
                ),
                format!(
                    "The runner delivered {url} for {key} at commit {gated}, where the full gate \
                     passed. Its head or target branch has changed since, so the runner will not \
                     merge it, and records no evidence if it is merged."
                ),
                vec![
                    format!("Review what changed on {url} after {gated}"),
                    format!(
                        "Either close the PR and re-pend {key}'s job so a runner delivers it \
                         again, or merge it yourself, then record evidence and close {key} by hand"
                    ),
                ],
                format!(
                    "{url} is closed and {key}'s job is pending again, or {key} is closed with \
                     evidence for the merged commit"
                ),
                format!("No recurring cost. Until this is done, {key} stays in review."),
            ),
        }
    }

    /// The gated commit's checks, one per line, as quoted data: each name redacted, on one
    /// line, clipped and in a code span with its backticks removed (a CI configuration the
    /// agent wrote names them); each state one of GitHub's, or `other`.
    async fn checks(&self) -> String {
        let sha = self.gated.to_owned();
        match blocking(self.forge, move |f| f.checks(&sha)).await {
            Ok(CheckReport { checks, unread }) => {
                let mut lines: Vec<String> = checks
                    .iter()
                    .take(MAX_CHECKS)
                    .map(|CheckState { name, state }| {
                        let name = one_line(&outbound(self.run, name)).replace('`', "'");
                        format!(
                            "- `{}`: {}",
                            clip(&name, MAX_CHECK_NAME),
                            known_state(state)
                        )
                    })
                    .collect();
                if checks.len() > MAX_CHECKS {
                    lines.push(format!("- and {} more", checks.len() - MAX_CHECKS));
                }
                if let Some(what) = unread {
                    lines.push(format!("- the {what} could not be read; see the PR"));
                } else if checks.is_empty() {
                    lines.push("- none reported".to_owned());
                }
                lines.join("\n")
            }
            Err(err) => {
                tracing::warn!(
                    job = self.job,
                    error = %self.run.redact_text(&err.to_string()),
                    "cannot read the PR's checks"
                );
                "- the check states could not be read; see the PR".to_owned()
            }
        }
    }
}

/// A check state as shown to a person: one of GitHub's check-run conclusions, statuses and
/// commit-status states, else `other`, so the forge's text cannot add words of its own.
fn known_state(state: &str) -> &'static str {
    const KNOWN: [&str; 14] = [
        "success",
        "failure",
        "neutral",
        "cancelled",
        "skipped",
        "timed_out",
        "action_required",
        "stale",
        "pending",
        "error",
        "queued",
        "in_progress",
        "completed",
        "waiting",
    ];
    KNOWN
        .iter()
        .find(|known| state.eq_ignore_ascii_case(known))
        .copied()
        .unwrap_or("other")
}

/// Whether a failed call may succeed later: the endpoint was unreachable, refused the token
/// (a refresh may fix it), or Tower said it is retriable.
fn retry_later(err: &McpError) -> bool {
    err.is_transient() || matches!(err, McpError::Unauthorized(_))
}

/// Logs a failed Tracker call by its kind and Tower code, without the server's words.
fn log_failed(job: &str, what: &str, err: &McpError) {
    let kind = match err {
        McpError::Unreachable(_) => "the endpoint is unreachable",
        McpError::Unauthorized(_) => "the endpoint refused the token",
        McpError::Rpc { .. } => "Tower refused the call",
        McpError::Tool { .. } => "the tool failed",
        McpError::Protocol(_) => "unexpected answer",
    };
    tracing::warn!(
        job,
        kind,
        code = err.kind().unwrap_or("none"),
        call = what,
        "a Tracker call failed; the watch goes on"
    );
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

fn clip(text: &str, max: usize) -> String {
    savvagent_runner_mcp::tower::clip_chars(text, max)
}

fn one_line(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(500)
        .collect()
}
