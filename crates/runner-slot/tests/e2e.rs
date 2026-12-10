//! Every way a slot can end a job, end to end: the fake Tower, a fake agent and workshop, a
//! real git remote, paused time. Each test asserts the job's final state in Tower, that its
//! claim was renewed, the run's final phase, and the phase notes.

#![allow(clippy::unwrap_used)]

mod common;

use std::collections::BTreeSet;
use std::time::Duration;

use common::*;
use savvagent_run_store::Phase;
use serde_json::json;

const DRAIN: Duration = Duration::from_millis(300);

macro_rules! pump {
    ($host:expr, $jobs:expr, $step:expr, $done:expr) => {
        pump_until($step, || $done, || $host.describe(&$jobs)).await
    };
}

fn calls_for(host: &Host, tool: &str, job_key: &str) -> usize {
    host.fake
        .calls_named(tool)
        .iter()
        .filter(|c| c.args["key"] == job_key)
        .count()
}

/// The `(check, kind)` of every `record_evidence` call for issue `key`.
fn evidence_kinds(host: &Host, key: &str) -> Vec<(String, String)> {
    host.fake
        .calls_named("record_evidence")
        .iter()
        .filter(|c| c.args["key"] == key)
        .map(|c| {
            (
                c.args["evidence"]["check"].as_str().unwrap().to_owned(),
                c.args["evidence"]["kind"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn delivered_and_handed_off() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-42");
    host.adapter.script("job-1", [Script::delivers()]);
    let running = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, {
        host.fake.job_status("job-1") == Some("awaiting-deploy")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    running.stop().await;

    let branch = "feat/RUN-42-run-n-slots-end-to-end";
    assert!(
        host.repos.remote_head(branch).is_some(),
        "the branch was pushed"
    );
    assert_eq!(host.forge.opened.lock().unwrap().len(), 1);
    assert_eq!(host.workshop.discarded.lock().unwrap().as_slice(), [branch]);
    assert_eq!(host.phase("job-1"), Phase::Done);
    assert!(host.renewals("job-1") >= 1, "the claim was renewed");
    // Evidence for AC-1 on the PR, then the merge SHA, and the hand-off.
    let evidence = evidence_kinds(&host, "RUN-42");
    assert!(
        evidence
            .iter()
            .any(|(check, kind)| check == "AC-1" && kind != "merge_sha"),
        "{evidence:?}"
    );
    assert!(
        evidence
            .iter()
            .any(|(check, kind)| check == "AC-1" && kind == "merge_sha"),
        "{evidence:?}"
    );
    assert_eq!(calls_for(&host, "await_deploy", "RUN-42"), 1);
    assert!(host.fake.calls_named("fail_job").is_empty());
    host.assert_notes("job-1", "RUN-42");
    let timeline: Vec<String> = host
        .run("job-1")
        .summary()
        .unwrap()
        .timeline
        .iter()
        .map(|e| e.phase.to_string())
        .collect();
    assert_eq!(
        timeline,
        [
            "claimed",
            "preparing",
            "working",
            "verifying",
            "delivering",
            "in_review",
            "done"
        ]
    );
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn gate_failed() {
    let host = Host::new("[policy]\nretries = 0\n");
    host.add_job("job-1", "RUN-43");
    host.adapter.script("job-1", [Script::delivers()]);
    host.workshop.full_exits.lock().unwrap().push_back(1);
    let running = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, {
        host.fake.job_status("job-1") == Some("failed")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    running.stop().await;

    let (kind, error) = host.fake.failure_of("job-1").unwrap();
    assert_eq!(kind, "GATE_FAILED");
    assert!(error.starts_with("runner: the full gate is red"), "{error}");
    assert_eq!(host.phase("job-1"), Phase::Failed);
    assert!(host.renewals("job-1") >= 1);
    assert!(host.fake.calls_named("escalate_issue").is_empty());
    assert!(host.fake.calls_named("await_deploy").is_empty());
    host.assert_notes("job-1", "RUN-43");
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn budget_exceeded_escalates() {
    let host = Host::new("[budget]\nper_job_usd = 1.0\n");
    host.add_job("job-1", "RUN-44");
    host.adapter
        .script("job-1", [Script::delivers().costing(5.0)]);
    let running = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, {
        host.fake.job_status("job-1") == Some("failed")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    running.stop().await;

    let (kind, error) = host.fake.failure_of("job-1").unwrap();
    assert_eq!(kind, "BLOCKED_ON_HUMAN");
    assert!(error.contains("budget exceeded"), "{error}");
    let escalations = host.fake.calls_named("escalate_issue");
    assert_eq!(escalations.len(), 1);
    let sent = &escalations[0].args;
    assert_eq!(sent["key"], "RUN-44");
    assert_eq!(sent["kind"], "decision");
    assert!(sent["reason"].as_str().unwrap().starts_with("DECISION: "));
    assert_eq!(host.phase("job-1"), Phase::Escalated);
    assert!(host.renewals("job-1") >= 1);
    assert!(
        host.repos
            .remote_head("feat/RUN-44-run-n-slots-end-to-end")
            .is_none()
    );
    host.assert_notes("job-1", "RUN-44");
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn escalated_by_the_agent() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-45");
    let escalation = json!({
        "summary": "Stopped to ask.",
        "acceptance": [],
        "follow_ups": [],
        "escalation": {
            "kind": "decision",
            "reason": "product_decision",
            "title": "Pick a reading",
            "why": "The spec reads two ways",
            "options": ["the first", "the second"]
        }
    });
    host.adapter
        .script("job-1", [Script::delivers().reporting(escalation)]);
    let running = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, {
        host.fake.job_status("job-1") == Some("failed")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    running.stop().await;

    let (kind, _) = host.fake.failure_of("job-1").unwrap();
    assert_eq!(kind, "BLOCKED_ON_HUMAN");
    let escalations = host.fake.calls_named("escalate_issue");
    assert_eq!(escalations.len(), 1);
    assert_eq!(escalations[0].args["key"], "RUN-45");
    assert_eq!(host.phase("job-1"), Phase::Escalated);
    assert!(host.renewals("job-1") >= 1);
    assert!(
        host.repos
            .remote_head("feat/RUN-45-run-n-slots-end-to-end")
            .is_none()
    );
    host.assert_notes("job-1", "RUN-45");
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn claim_lost_stops_the_slot_without_resolving() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-46");
    host.adapter
        .script("job-1", [Script::hangs().ignoring_sigterm()]);
    let running = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, host.renewals("job-1") >= 1);
    host.fake.refuse_renewals("job-1", "not_claim_holder");
    let seen = host.renewals("job-1");
    pump!(host, ["job-1"], MINUTE, host.renewals("job-1") > seen);
    let lost_note = "runner: failed: claim lost; slot stopped".to_owned();
    pump!(host, ["job-1"], SECOND, {
        host.notes("RUN-46").contains(&lost_note)
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    running.stop().await;

    // SIGTERM, then (it ignored it) SIGKILL after the drain timeout.
    let log = host.adapter.log("job-1");
    assert_eq!(log.names(), ["terminate", "stop"]);
    let gap = log.at("stop").unwrap() - log.at("terminate").unwrap();
    assert!(gap >= DRAIN && gap < DRAIN * 20, "{gap:?}");
    assert_eq!(host.phase("job-1"), Phase::Failed);
    // Nothing was pushed, opened or recorded, and Tower was told nothing.
    assert_eq!(host.repos.remote_branches(), ["main"]);
    assert!(host.forge.opened.lock().unwrap().is_empty());
    assert!(host.fake.calls_named("record_evidence").is_empty());
    assert!(host.fake.calls_named("fail_job").is_empty());
    assert!(host.fake.calls_named("escalate_issue").is_empty());
    assert_eq!(host.fake.job_status("job-1"), Some("in-progress"));
    host.assert_notes("job-1", "RUN-46");
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn restart_fails_a_job_mid_run_and_resumes_one_in_review() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-47");
    host.add_job("job-2", "RUN-48");
    host.adapter.script("job-1", [Script::hangs()]);
    host.adapter.script("job-2", [Script::delivers()]);
    host.forge.set_mode(PrMode::OpenForever);

    let first = host.start(2, DRAIN).await;
    pump!(host, ["job-1", "job-2"], MINUTE, {
        host.phase_of("job-1") == Some(Phase::Working)
            && host.phase_of("job-2") == Some(Phase::InReview)
            && host
                .notes("RUN-48")
                .iter()
                .any(|n| n.starts_with("runner: delivered"))
    });
    first.stop().await;
    // The aborted job stops its agent; nothing is written for it.
    pump!(
        host,
        ["job-1"],
        SECOND,
        host.adapter.log("job-1").names() == ["terminate"]
    );
    assert_eq!(host.phase("job-1"), Phase::Working);
    assert_eq!(host.fake.job_status("job-1"), Some("in-progress"));
    assert_eq!(host.fake.job_status("job-2"), Some("in-progress"));

    // A new runner on the same state and store: it fails the first and watches the second.
    host.forge.set_mode(PrMode::MergeAfter(0));
    let second = host.start(2, DRAIN).await;
    pump!(host, ["job-1", "job-2"], MINUTE, {
        host.fake.job_status("job-1") == Some("failed")
            && host.fake.job_status("job-2") == Some("awaiting-deploy")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    second.stop().await;

    assert_eq!(
        host.fake.failure_of("job-1"),
        Some(("OTHER".to_owned(), "runner restarted".to_owned()))
    );
    assert_eq!(host.phase("job-1"), Phase::Failed);
    assert_eq!(host.phase("job-2"), Phase::Done);
    assert!(host.renewals("job-2") >= 1);
    // The in-review job's evidence was sent once, by the first runner, and its notes carry on
    // from where the first runner left off.
    let evidence = evidence_kinds(&host, "RUN-48");
    assert_eq!(
        evidence.len(),
        2,
        "one proof and one merge SHA, each sent once: {evidence:?}"
    );
    assert_eq!(calls_for(&host, "await_deploy", "RUN-48"), 1);
    host.assert_notes("job-2", "RUN-48");
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn slots_run_concurrently_and_a_lost_claim_stops_only_its_own() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-49");
    host.add_job("job-2", "RUN-50");
    host.adapter
        .script("job-1", [Script::hangs().ignoring_sigterm()]);
    host.adapter.script("job-2", [Script::delivers()]);
    host.forge.set_mode(PrMode::MergeAfter(1));
    let running = host.start(2, DRAIN).await;

    let jobs = ["job-1", "job-2"];
    pump!(host, jobs, MINUTE, {
        host.phase_of("job-2") == Some(Phase::InReview) && host.renewals("job-1") >= 1
    });
    host.fake.refuse_renewals("job-1", "not_claim_holder");
    let seen = host.renewals("job-1");
    pump!(host, jobs, MINUTE, host.renewals("job-1") > seen);
    pump!(host, jobs, SECOND, {
        host.fake.job_status("job-2") == Some("awaiting-deploy")
            && host
                .notes("RUN-49")
                .contains(&"runner: failed: claim lost; slot stopped".to_owned())
    });
    running.stop().await;

    // Two claims, under two distinct agent identities.
    let claims: Vec<_> = host
        .fake
        .calls_named("claim_jobs")
        .iter()
        .map(|c| {
            (
                c.args["jobs"][0].as_str().unwrap().to_owned(),
                c.args["agent"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    let agents: BTreeSet<&String> = claims.iter().map(|(_, agent)| agent).collect();
    assert_eq!(agents.len(), 2, "{claims:?}");
    assert!(
        agents.iter().all(|a| a.starts_with("runner@host-a.")),
        "{agents:?}"
    );
    assert_eq!(claims.len(), 2, "each job was claimed once: {claims:?}");

    // The lost claim's agent was terminated and then killed; the other slot's was left alone.
    assert_eq!(host.adapter.log("job-1").names(), ["terminate", "stop"]);
    assert!(host.adapter.log("job-2").names().is_empty());
    assert_eq!(host.phase("job-1"), Phase::Failed);
    assert_eq!(host.fake.job_status("job-1"), Some("in-progress"));
    assert!(host.fake.calls_named("fail_job").is_empty());
    assert_eq!(host.phase("job-2"), Phase::Done);
    assert!(host.renewals("job-2") >= 1);
    host.assert_notes("job-1", "RUN-49");
    host.assert_notes("job-2", "RUN-50");
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_bundle_without_checks_fails_context_missing() {
    let host = Host::new("");
    host.fake.add_job("job-1", "RUN-51", REPO);
    host.fake.set_context(
        "job-1",
        json!({
            "issue": {"key": "RUN-51", "title": "No checks", "type": "feature"},
            "spec": {"goal": "x", "acceptance_checks": []}
        }),
    );
    let running = host.start(1, DRAIN).await;
    pump!(
        host,
        ["job-1"],
        MINUTE,
        host.fake.job_status("job-1") == Some("failed")
    );
    running.stop().await;

    let (kind, error) = host.fake.failure_of("job-1").unwrap();
    assert_eq!(kind, "CONTEXT_MISSING");
    assert_eq!(error, "the context bundle has no acceptance checks");
    assert_eq!(host.phase("job-1"), Phase::Failed);
    assert!(host.adapter.starts.lock().unwrap().is_empty());
    assert_eq!(
        host.notes("RUN-51"),
        [
            "runner: claimed",
            "runner: failed: the context bundle has no acceptance checks"
        ]
    );
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_red_full_gate_sends_the_job_back_once_and_the_fix_is_delivered() {
    let host = Host::new("[policy]\nretries = 1\n");
    host.add_job("job-1", "RUN-52");
    let mut fix = Script::delivers();
    fix.files = vec![("src/fix.txt".to_owned(), format!("fix {MARKER}\n"))];
    host.adapter.script("job-1", [Script::delivers(), fix]);
    host.workshop.full_exits.lock().unwrap().extend([1, 0]);
    let running = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, {
        host.fake.job_status("job-1") == Some("awaiting-deploy")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    running.stop().await;

    let timeline: Vec<String> = host
        .run("job-1")
        .summary()
        .unwrap()
        .timeline
        .iter()
        .map(|e| e.phase.to_string())
        .collect();
    assert_eq!(
        timeline,
        [
            "claimed",
            "preparing",
            "working",
            "verifying",
            "delivering",
            "retrying 1",
            "verifying",
            "delivering",
            "in_review",
            "done"
        ]
    );
    assert_eq!(host.adapter.starts.lock().unwrap().len(), 2);
    // One branch, one PR: the fix went to the same PR.
    assert_eq!(host.forge.opened.lock().unwrap().len(), 1);
    assert!(host.renewals("job-1") >= 1);
    host.assert_notes("job-1", "RUN-52");
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_runner_failure_is_tool_error_with_a_fixed_text() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-53");
    // No script: the fake adapter cannot start, with an error that names the job.
    let running = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, {
        host.fake.job_status("job-1") == Some("failed")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    running.stop().await;

    assert_eq!(
        host.fake.failure_of("job-1"),
        Some((
            "TOOL_ERROR".to_owned(),
            "runner error: agent start".to_owned()
        ))
    );
    assert_eq!(host.phase("job-1"), Phase::Failed);
    assert!(host.workshop.homes_released.lock().unwrap().len() == 1);
    host.assert_notes("job-1", "RUN-53");
}
