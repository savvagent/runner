//! What Tracker gets once a job is in review (design §6.8 step 4): the evidence per acceptance
//! check, the agent's follow-ups, and a note. Progress is kept in `delivery.json`, so a
//! restarted runner sends each piece once.

use savvagent_run_store::Run;
use savvagent_runner_config::RunnerConfig;
use savvagent_runner_mcp::tower::{Escalation, Hold};
use savvagent_runner_mcp::{DispatchError, Dispatcher};
use savvagent_runner_verify::triage::Prefixes;

use crate::DeliverError;
use crate::record::DeliveryRecord;

/// Sends what [`deliver`](crate::deliver) left in `delivery.json` for `job` (in review):
/// `record_evidence` for each check, `file_issue` for each follow-up (filed held, or without a
/// hold where Tower takes none, and each new one gets a decision escalation, so a person triages
/// it before anyone works on it), then a note that the PR is in review.
pub async fn send_delivery(
    dispatcher: &Dispatcher,
    job: &str,
    run: &Run,
    config: &RunnerConfig,
) -> Result<(), DeliverError> {
    let mut record = DeliveryRecord::load(run)?
        .ok_or_else(|| DeliverError::Record("no delivery.json".to_owned()))?;
    let (Some(pr), Some(gated)) = (record.pr.clone(), record.gated.clone()) else {
        return Err(DeliverError::Record(
            "delivery.json has no gated PR".to_owned(),
        ));
    };
    let api = dispatcher.api();
    let key = record.key.clone();

    // A crash between a call and the save after it sends that one piece again on restart: a
    // repeated evidence note or escalation, never a missing one.
    while record.evidence_sent < record.evidence.len() {
        let claim = dispatcher
            .claim(job)
            .ok_or_else(|| DispatchError::NotHeld(job.to_owned()))?;
        let piece = &record.evidence[record.evidence_sent];
        api.record_evidence(&key, piece, &claim.claim_token).await?;
        record.evidence_sent += 1;
        record.save(run)?;
    }

    let prefixes = Prefixes::from_config(config);
    while record.follow_ups_filed < record.follow_ups.len() {
        // Filed before a crash, the retry is answered "duplicate": still the runner's to hold.
        let resumed = record.follow_up_in_flight;
        record.follow_up_in_flight = true;
        record.save(run)?;
        let number = record.follow_ups_filed + 1;
        // Every follow-up is filed held, so no job on it is claimed before a person triages it
        // (also one a `delivery.json` from before holds recorded without one).
        let mut issue = record.follow_ups[record.follow_ups_filed].clone();
        issue.hold = Some(Hold::untriaged_follow_up());
        let issue = &issue;
        // A Tower without holds (before SVC-310) cannot parse the request at all: file it again
        // without the hold. Its triage decision below still keeps it for a person.
        let mut held = true;
        let answer = match api.file_issue(issue).await {
            Err(err) if err.is_unknown_argument("hold") => {
                held = false;
                tracing::warn!(
                    job,
                    "Tower's file_issue takes no hold; filing follow-up {number} without one"
                );
                let mut bare = issue.clone();
                bare.hold = None;
                api.file_issue(&bare).await
            }
            other => other,
        };
        // Tracker refusing the request itself (`invalid_argument`, or arguments it cannot parse)
        // would refuse every retry: note it and go on, so the review note and the PR watcher are
        // never held up by it.
        match answer {
            Ok(answer) => {
                let filed = &answer["filed"];
                let ours = filed["result"].as_str() == Some("created") || resumed;
                let new_key = filed["issue"]["key"]
                    .as_str()
                    .filter(|k| crate::is_issue_key(k));
                if let (true, Some(new_key)) = (ours, new_key) {
                    match api
                        .escalate_issue(&triage_escalation(new_key, &key, &prefixes))
                        .await
                    {
                        Ok(_) => {}
                        Err(err) if err.is_refusal() => {
                            skipped(
                                api,
                                &key,
                                &format!(
                                    "the triage decision on the follow-up {new_key} (number \
                                     {number} of {}), which stays filed with no decision on \
                                     it{}",
                                    record.follow_ups.len(),
                                    if held {
                                        ""
                                    } else {
                                        " and no hold: its job can be claimed now"
                                    }
                                ),
                            )
                            .await?;
                        }
                        Err(err) => return Err(err.into()),
                    }
                }
            }
            Err(err) if err.is_refusal() => {
                skipped(
                    api,
                    &key,
                    &format!(
                        "follow-up {number} of {} the agent proposed",
                        record.follow_ups.len()
                    ),
                )
                .await?;
            }
            Err(err) => return Err(err.into()),
        }
        record.follow_ups_filed += 1;
        record.follow_up_in_flight = false;
        record.save(run)?;
    }

    if !record.review_noted {
        api.add_issue_note(
            &key,
            &format!(
                "runner: delivered as {} at commit {gated}; the full gate passed there. In \
                 review: the runner checks the PR every {} minute(s).",
                pr.url, config.handoff.poll_minutes
            ),
        )
        .await?;
        record.review_noted = true;
        record.save(run)?;
    }
    Ok(())
}

/// Notes on `key` that Tracker refused `what` (`invalid_argument`, or arguments it could not
/// parse) and the runner skipped it.
/// Tracker's message is left out: it can echo the agent's text.
async fn skipped(
    api: &savvagent_runner_mcp::tower::TowerApi,
    key: &str,
    what: &str,
) -> Result<(), DeliverError> {
    api.add_issue_note(
        key,
        &format!(
            "runner: Tracker refused {what} as an invalid request; the runner skipped it and went on"
        ),
    )
    .await?;
    Ok(())
}

/// The escalation that holds a filed follow-up for triage. Tracker has no "needs triage" state,
/// so an open decision on the issue is what keeps it from being closed unseen.
fn triage_escalation(new_key: &str, from: &str, prefixes: &Prefixes) -> Escalation {
    // A decision carries a reason and options only: the explanation is part of the reason.
    Escalation::decision(
        new_key,
        format!(
            "{} Triage this follow-up the runner filed from {from}'s agent report. The agent \
             proposed it while working on another issue; the runner checked only its shape, and \
             its title and spec are the agent's words, unverified",
            prefixes.decision
        ),
        vec![
            "Keep it: edit the spec and make it ready".to_owned(),
            "Drop it: withdraw the issue".to_owned(),
        ],
    )
}
