//! What Tracker gets once a job is in review (design §6.8 step 4): the evidence per acceptance
//! check, the agent's follow-ups, and a note. Progress is kept in `delivery.json`, so a
//! restarted runner sends each piece once.

use savvagent_run_store::Run;
use savvagent_runner_config::RunnerConfig;
use savvagent_runner_mcp::tower::{Escalation, EscalationKind};
use savvagent_runner_mcp::{DispatchError, Dispatcher};
use savvagent_runner_verify::triage::Prefixes;

use crate::DeliverError;
use crate::record::DeliveryRecord;

/// Sends what [`deliver`](crate::deliver) left in `delivery.json` for `job` (in review):
/// `record_evidence` for each check, `file_issue` for each follow-up (each new one gets a
/// decision escalation, so a person triages it before anyone works on it), then a note that the
/// PR is in review.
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
        let issue = &record.follow_ups[record.follow_ups_filed];
        let answer = api.file_issue(issue).await?;
        let filed = &answer["filed"];
        let ours = filed["result"].as_str() == Some("created") || resumed;
        let new_key = filed["issue"]["key"].as_str().filter(|k| is_issue_key(k));
        if let (true, Some(new_key)) = (ours, new_key) {
            api.escalate_issue(&triage_escalation(new_key, &key, &prefixes))
                .await?;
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

/// The escalation that holds a filed follow-up for triage. Tracker has no "needs triage" state,
/// so an open decision on the issue is what keeps it from being closed unseen.
fn triage_escalation(new_key: &str, from: &str, prefixes: &Prefixes) -> Escalation {
    Escalation {
        key: new_key.to_owned(),
        reason: format!(
            "{} Triage this follow-up the runner filed from {from}'s agent report",
            prefixes.decision
        ),
        kind: EscalationKind::Decision,
        options: vec![
            "Keep it: edit the spec and make it ready".to_owned(),
            "Drop it: withdraw the issue".to_owned(),
        ],
        why: Some(
            "The agent proposed this follow-up while working on another issue. The runner \
             checked only its shape: its title and spec are the agent's words, unverified."
                .to_owned(),
        ),
        steps: None,
        check: None,
        cost: None,
    }
}

fn is_issue_key(key: &str) -> bool {
    key.split_once('-').is_some_and(|(project, number)| {
        (1..=16).contains(&project.len())
            && project
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            && (1..=12).contains(&number.len())
            && number.bytes().all(|b| b.is_ascii_digit())
    })
}
