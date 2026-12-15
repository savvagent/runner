//! Every way a slot can end a job, end to end: the fake Tower, a fake agent and workshop, a
//! real git remote, paused time. Each test asserts the job's final state in Tower, that its
//! claim was renewed, the run's final phase, and the phase notes.

#![allow(clippy::unwrap_used)]

mod common;

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use common::*;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use savvagent_run_store::Phase;
use savvagent_runner_agent::CredentialCheck;
use savvagent_runner_slot::{EnvValue, RepoSandbox};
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

/// RUN-28 AC-1: a repository configured with an egress host, a read-only toolchain and variables
/// gets all of them in its bootstrap and base gate (prepare), its quick gate (verify), its full
/// gate (deliver) and its agent; `{job_cache}` resolves to the job's cache directory in each,
/// which is not the agent's home.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn the_repos_egress_and_toolchain_reach_every_sandbox() {
    let host = Host::new("");
    let rustup = PathBuf::from("/opt/rustup");
    let cargo_bin = PathBuf::from("/opt/cargo/bin");
    *host.sandbox.lock().unwrap() = RepoSandbox {
        egress: vec!["index.crates.io".into(), "static.crates.io".into()],
        expose: vec![rustup.clone(), cargo_bin.clone()],
        path: vec![cargo_bin.clone()],
        env: vec![
            (
                "RUSTUP_HOME".into(),
                EnvValue::Literal("/opt/rustup".into()),
            ),
            ("CARGO_HOME".into(), EnvValue::InJobCache("cargo".into())),
        ],
    };
    host.add_job("job-1", "RUN-42");
    host.adapter.script("job-1", [Script::delivers()]);
    let running = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, {
        host.fake.job_status("job-1") == Some("awaiting-deploy")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    running.stop().await;
    assert_eq!(host.phase("job-1"), Phase::Done);

    let job_cache = host.workshop.home_root().join("job-1.cache");
    let cargo_home = job_cache.join("cargo").display().to_string();
    let commands = host.workshop.commands.lock().unwrap().clone();
    let phases: Vec<&str> = commands.iter().map(|(phase, _)| *phase).collect();
    assert_eq!(phases, ["prepare", "gate", "full"]);
    for (phase, command) in &commands {
        assert!(command.egress.allows("index.crates.io", 443), "{phase}");
        assert!(command.egress.allows("static.crates.io", 443), "{phase}");
        assert!(!command.egress.allows("github.com", 443), "{phase}");
        assert_eq!(
            command.expose_read_only,
            [rustup.clone(), cargo_bin.clone()],
            "{phase}"
        );
        assert!(command.expose.is_empty(), "{phase}: nothing writable");
        let env = format!("{:?}", command.env);
        for name in ["PATH", "RUSTUP_HOME", "CARGO_HOME"] {
            assert!(env.contains(name), "{phase}: {name} in {env}");
        }
    }

    let sandboxes = host.adapter.sandboxes.lock().unwrap().clone();
    assert_eq!(sandboxes.len(), 1);
    let (egress, expose, env) = &sandboxes[0];
    assert_eq!(egress, &["index.crates.io", "static.crates.io"]);
    assert_eq!(expose, &[rustup.clone(), cargo_bin.clone()]);
    let env: Vec<(String, String)> = env
        .iter()
        .map(|(n, v)| (n.clone(), v.to_string_lossy().into_owned()))
        .collect();
    assert_eq!(
        env,
        [
            (
                "PATH".to_owned(),
                format!("/opt/cargo/bin:{}", savvagent_sandbox::DEFAULT_PATH)
            ),
            ("RUSTUP_HOME".to_owned(), "/opt/rustup".to_owned()),
            ("CARGO_HOME".to_owned(), cargo_home),
        ]
    );
    // The cache was made before prepare, so the bootstrap can use it; the agent's home after,
    // so no repository command saw it; both are removed with the job.
    let events = host.workshop.events.lock().unwrap().clone();
    let at = |e: &str| events.iter().position(|x| x == e);
    assert!(
        at("job_cache:job-1").expect("cache made") < at("prepare").expect("prepared"),
        "{events:?}"
    );
    assert!(
        at("prepare").expect("prepared") < at("agent_home:job-1").expect("home made"),
        "{events:?}"
    );
    assert_eq!(*host.workshop.caches_released.lock().unwrap(), [job_cache]);
    assert_eq!(host.workshop.homes_released.lock().unwrap().len(), 1);
}

/// A cargo config the agent plants in the job's cache (`$CARGO_HOME/config.toml`, here with a
/// `rustc-wrapper` that would fake a green build) is gone before the quick gate runs, and so
/// before the full gate: neither sees it, or anything else the agent left in the cache.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_cargo_config_the_agent_plants_in_the_job_cache_reaches_no_gate() {
    let host = Host::new("");
    *host.sandbox.lock().unwrap() = RepoSandbox {
        env: vec![("CARGO_HOME".into(), EnvValue::InJobCache("cargo".into()))],
        ..RepoSandbox::default()
    };
    host.add_job("job-1", "RUN-77");
    let planted = "[build]\nrustc-wrapper = \"/bin/true\"\n";
    host.adapter
        .script("job-1", [Script::delivers().planting_cargo_config(planted)]);
    let running = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, {
        host.fake.job_status("job-1") == Some("awaiting-deploy")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    running.stop().await;
    assert_eq!(host.phase("job-1"), Phase::Done);

    // The agent had the cache's `CARGO_HOME`, so its config landed in the gates' cache path.
    let cargo_home = host.workshop.home_root().join("job-1.cache/cargo");
    let sandboxes = host.adapter.sandboxes.lock().unwrap().clone();
    assert_eq!(sandboxes.len(), 1);
    assert_eq!(
        sandboxes[0].2,
        [("CARGO_HOME".to_owned(), cargo_home.clone().into_os_string())]
    );
    let seen = host.workshop.cache_seen.lock().unwrap().clone();
    let gates: Vec<&str> = seen.iter().map(|(gate, _)| *gate).collect();
    assert_eq!(gates, ["quick", "full"]);
    for (gate, files) in &seen {
        assert!(
            !files.contains(&cargo_home.join("config.toml")),
            "{gate} saw the planted config: {files:?}"
        );
        assert!(files.is_empty(), "{gate} saw the agent's cache: {files:?}");
    }
}

/// RUN-30: the verify gate runs the agent's code (its tests, a `build.rs`) as the slot, with the
/// job's cache as `CARGO_HOME`. What that code writes there does not reach the full gate.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_cargo_config_the_quick_gate_plants_in_the_job_cache_reaches_no_full_gate() {
    let host = Host::new("");
    *host.sandbox.lock().unwrap() = RepoSandbox {
        env: vec![("CARGO_HOME".into(), EnvValue::InJobCache("cargo".into()))],
        ..RepoSandbox::default()
    };
    host.add_job("job-1", "RUN-77");
    *host.workshop.quick_plants.lock().unwrap() =
        Some("[build]\nrustc-wrapper = \"/bin/true\"\n".to_owned());
    host.adapter.script("job-1", [Script::delivers()]);
    let running = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, {
        host.fake.job_status("job-1") == Some("awaiting-deploy")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    running.stop().await;
    assert_eq!(host.phase("job-1"), Phase::Done);

    let seen = host.workshop.cache_seen.lock().unwrap().clone();
    let gates: Vec<&str> = seen.iter().map(|(gate, _)| *gate).collect();
    assert_eq!(gates, ["quick", "full"]);
    let (_, full) = &seen[1];
    assert!(
        full.is_empty(),
        "the full gate saw the quick gate's cache: {full:?}"
    );
}

/// RUN-28: with no sandbox settings (the default), no command gets egress or an exposure.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_repo_without_sandbox_settings_gets_no_egress() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-42");
    host.adapter.script("job-1", [Script::delivers()]);
    let running = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, {
        host.fake.job_status("job-1") == Some("awaiting-deploy")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    running.stop().await;
    for (phase, command) in host.workshop.commands.lock().unwrap().iter() {
        assert!(command.egress.is_empty(), "{phase}");
        assert!(command.expose_read_only.is_empty(), "{phase}");
    }
    let sandboxes = host.adapter.sandboxes.lock().unwrap().clone();
    assert!(
        sandboxes
            .iter()
            .all(|(e, x, v)| e.is_empty() && x.is_empty() && v.is_empty())
    );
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
    host.assert_resolved_once("job-1", "RUN-42");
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
    // The tail goes up after `fail_job`, built on a blocking thread under a 30 s timeout of the
    // paused clock. A minute per round could fire that timeout before a slow build ends (a
    // loaded machine), so the job is pumped a second at a time, and the clock stands still
    // while the tail is awaited.
    pump!(host, ["job-1"], SECOND, {
        host.fake.job_status("job-1") == Some("failed")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    pump!(
        host,
        ["job-1"],
        Duration::ZERO,
        host.fake
            .job_logs("job-1")
            .iter()
            .any(|args| args["tails"].as_array().is_some_and(|t| !t.is_empty()))
    );
    running.stop().await;

    let (kind, error) = host.fake.failure_of("job-1").unwrap();
    assert_eq!(kind, "GATE_FAILED");
    assert!(error.starts_with("runner: the full gate is red"), "{error}");
    assert_eq!(host.phase("job-1"), Phase::Failed);
    assert!(host.renewals("job-1") >= 1);
    assert!(host.fake.calls_named("escalate_issue").is_empty());
    assert!(host.fake.calls_named("await_deploy").is_empty());
    host.assert_resolved_once("job-1", "RUN-43");
    host.assert_notes_are(
        "RUN-43",
        &[
            "runner: claimed",
            "runner: preparing",
            "runner: working",
            "runner: verifying",
            "runner: delivering",
            "runner: failed: delivery failed",
        ],
    );

    // RUN-44: the timeline went to Tower's job log, and the failing phase's output after
    // `fail_job`.
    let logs = host.fake.job_logs("job-1");
    let phases: Vec<String> = logs
        .iter()
        .flat_map(|args| args["entries"].as_array().cloned().unwrap_or_default())
        .map(|entry| entry["phase"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        phases,
        [
            "claimed",
            "preparing",
            "working",
            "verifying",
            "delivering",
            "failed"
        ]
    );
    let tails: Vec<&serde_json::Value> = logs
        .iter()
        .filter(|args| args["tails"].as_array().is_some_and(|t| !t.is_empty()))
        .collect();
    assert_eq!(tails.len(), 1, "{logs:?}");
    assert_eq!(tails[0]["tails"][0]["phase"], "delivering");
    assert!(
        tails[0]["tails"][0]["text"]
            .as_str()
            .unwrap()
            .contains("==> gate-full.log <=="),
        "{tails:?}"
    );
    let calls = host.fake.calls();
    let failed_at = calls.iter().position(|c| c.tool == "fail_job").unwrap();
    let tail_at = calls
        .iter()
        .rposition(|c| c.tool == "append_job_log")
        .unwrap();
    assert!(tail_at > failed_at, "the tail never holds up fail_job");
    // Claims carry `<runner name>/<slot>`, the name the runner's heartbeat beats as.
    assert!(
        host.fake
            .calls_named("claim_jobs")
            .iter()
            .all(|c| c.args["agent"] == "runner@host-a/1")
    );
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
    host.assert_resolved_once("job-1", "RUN-44");
    host.assert_notes_are(
        "RUN-44",
        &[
            "runner: claimed",
            "runner: preparing",
            "runner: working",
            "runner: escalated: budget exceeded: spent $5.00 of $1.00",
        ],
    );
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
    host.assert_resolved_once("job-1", "RUN-45");
    host.assert_notes_are(
        "RUN-45",
        &[
            "runner: claimed",
            "runner: preparing",
            "runner: working",
            "runner: verifying",
            "runner: escalated: the agent asked a person for a reason this repository allows",
        ],
    );
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn claim_lost_stops_the_slot_without_resolving() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-46");
    host.adapter
        .script("job-1", [Script::hangs().ignoring_sigterm()]);
    let running = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, {
        host.agent_started("job-1") && host.renewals("job-1") >= 1
    });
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
    host.assert_not_resolved("job-1", "RUN-46");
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
    first.stop_keeping_claims().await;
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
    host.assert_resolved_once("job-1", "RUN-47");
    host.assert_resolved_once("job-2", "RUN-48");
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
        host.phase_of("job-2") == Some(Phase::InReview)
            && host.agent_started("job-1")
            && host.renewals("job-1") >= 1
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
        agents.iter().all(|a| a.starts_with("runner@host-a/")),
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
    host.assert_not_resolved("job-1", "RUN-49");
    host.assert_resolved_once("job-2", "RUN-50");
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
    host.assert_resolved_once("job-1", "RUN-51");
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
    host.assert_resolved_once("job-1", "RUN-52");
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
    host.assert_resolved_once("job-1", "RUN-53");
    host.assert_notes("job-1", "RUN-53");
}

/// A runner that must fail a delivered job it cannot watch any more: the delivery record of the
/// job (left in review by a first runner) is changed by `edit` before a second runner starts.
async fn restart_with_a_broken_record(
    host: &Host,
    edit: impl FnOnce(&mut serde_json::Value),
) -> Running {
    restart_with_an_edited_record(host, "RUN-60", edit, PrMode::OpenForever).await
}

/// Like [`restart_with_a_broken_record`], with the forge in `second` mode for the second runner.
async fn restart_with_an_edited_record(
    host: &Host,
    key: &str,
    edit: impl FnOnce(&mut serde_json::Value),
    second: PrMode,
) -> Running {
    host.forge.set_mode(PrMode::OpenForever);
    let first = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, {
        host.phase_of("job-1") == Some(Phase::InReview)
            && host
                .notes(key)
                .iter()
                .any(|n| n.starts_with("runner: delivered"))
    });
    first.stop_keeping_claims().await;
    let path = host.run("job-1").dir().join("delivery.json");
    let mut record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    edit(&mut record);
    std::fs::write(&path, serde_json::to_vec_pretty(&record).unwrap()).unwrap();
    host.forge.set_mode(second);
    host.start(1, DRAIN).await
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_review_that_cannot_continue_fails_the_job_and_removes_its_worktree() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-60");
    host.adapter.script("job-1", [Script::delivers()]);
    // The record no longer names the gated commit: no retry can fix that.
    let second = restart_with_a_broken_record(&host, |record| {
        record["gated"] = serde_json::Value::Null;
    })
    .await;
    pump!(host, ["job-1"], MINUTE, {
        host.fake.job_status("job-1") == Some("failed")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    second.stop().await;

    assert_eq!(
        host.fake.failure_of("job-1"),
        Some(("TOOL_ERROR".to_owned(), "runner error: review".to_owned()))
    );
    assert_eq!(host.phase("job-1"), Phase::Failed);
    assert_eq!(
        host.workshop.discarded.lock().unwrap().as_slice(),
        ["feat/RUN-60-run-n-slots-end-to-end"]
    );
    host.assert_resolved_once("job-1", "RUN-60");
    assert_eq!(
        host.notes("RUN-60").last().unwrap(),
        "runner: failed: runner error: review stopped after errors it could not recover from"
    );
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_review_that_cannot_be_resumed_is_failed_and_its_worktree_removed() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-60");
    host.adapter.script("job-1", [Script::delivers()]);
    // A base that is not a commit id: the config cannot be read at it.
    let second = restart_with_a_broken_record(&host, |record| {
        record["base"] = serde_json::Value::String("not-a-commit".to_owned());
    })
    .await;
    pump!(host, ["job-1"], MINUTE, {
        host.fake.job_status("job-1") == Some("failed")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    second.stop().await;

    assert_eq!(
        host.fake.failure_of("job-1"),
        Some((
            "TOOL_ERROR".to_owned(),
            "runner error: delivery hand-off".to_owned()
        ))
    );
    assert_eq!(host.phase("job-1"), Phase::Failed);
    assert_eq!(
        host.workshop.discarded.lock().unwrap().as_slice(),
        ["feat/RUN-60-run-n-slots-end-to-end"]
    );
    host.assert_resolved_once("job-1", "RUN-60");
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn an_escalation_tower_never_took_fails_the_job_instead_of_blocking_it_on_a_person() {
    let host = Host::new("[budget]\nper_job_usd = 1.0\n");
    host.add_job("job-1", "RUN-61");
    host.adapter
        .script("job-1", [Script::delivers().costing(5.0)]);
    host.fake.refuse_tool("escalate_issue", "invalid_argument");
    let running = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, {
        host.fake.job_status("job-1") == Some("failed")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    running.stop().await;

    // Tried, tried once more, and then not BLOCKED_ON_HUMAN: nobody is waiting on a decision.
    assert_eq!(host.fake.calls_named("escalate_issue").len(), 2);
    assert_eq!(
        host.fake.failure_of("job-1"),
        Some((
            "TOOL_ERROR".to_owned(),
            "runner error: escalation not delivered".to_owned()
        ))
    );
    assert_eq!(host.phase("job-1"), Phase::Escalated);
    host.assert_resolved_once("job-1", "RUN-61");
    host.assert_notes("job-1", "RUN-61");
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_panic_in_the_job_thread_fails_the_job_and_still_cleans_up() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-62");
    host.adapter.script("job-1", [Script::panics_on_start()]);
    let running = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, {
        host.fake.job_status("job-1") == Some("failed")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    running.stop().await;

    assert_eq!(
        host.fake.failure_of("job-1"),
        Some(("TOOL_ERROR".to_owned(), "runner error: internal".to_owned()))
    );
    assert_eq!(host.phase("job-1"), Phase::Failed);
    // The drop guard ran during the unwind: the agent's home and the worktree are gone.
    assert_eq!(host.workshop.homes_released.lock().unwrap().len(), 1);
    assert!(!host.workshop.home_root().join("job-1").exists());
    assert_eq!(
        host.workshop.discarded.lock().unwrap().as_slice(),
        ["feat/RUN-62-run-n-slots-end-to-end"]
    );
    host.assert_resolved_once("job-1", "RUN-62");
    host.assert_notes("job-1", "RUN-62");
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn every_slot_home_is_swept_once_before_any_job_starts() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-63");
    host.adapter.script("job-1", [Script::delivers()]);
    // What a crashed runner left behind.
    let stale = host.workshop.home_root().join("stale-job");
    std::fs::create_dir_all(stale.join("nested")).unwrap();
    std::fs::write(stale.join("nested/credentials"), "left over").unwrap();
    std::fs::write(host.workshop.home_root().join("stray-file"), "x").unwrap();
    let running = host.start(2, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, {
        host.fake.job_status("job-1") == Some("awaiting-deploy")
    });
    running.stop().await;

    assert_eq!(host.workshop.sweeps(), 2, "once per slot");
    assert!(!stale.exists());
    assert!(!host.workshop.home_root().join("stray-file").exists());
    let events = host.workshop.events.lock().unwrap().clone();
    assert_eq!(
        events,
        [
            "sweep",
            "sweep",
            "job_cache:job-1",
            "prepare",
            "agent_home:job-1",
            // Fresh again for each gate: nothing the agent, or the code verify ran, left in it
            // reaches the next one.
            "job_cache:job-1",
            "job_cache:job-1"
        ]
    );
    host.assert_resolved_once("job-1", "RUN-63");
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn the_home_of_an_agent_that_could_not_be_stopped_is_left_for_the_next_sweep() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-64");
    host.adapter
        .script("job-1", [Script::hangs().ignoring_sigterm().stop_failing()]);
    let running = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, {
        host.agent_started("job-1") && host.renewals("job-1") >= 1
    });
    host.fake.refuse_renewals("job-1", "not_claim_holder");
    let seen = host.renewals("job-1");
    pump!(host, ["job-1"], MINUTE, host.renewals("job-1") > seen);
    pump!(host, ["job-1"], SECOND, {
        host.notes("RUN-64")
            .contains(&"runner: failed: claim lost; slot stopped".to_owned())
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    running.stop().await;

    // SIGKILL failed, so the process may be running: its home is not removed under it.
    assert_eq!(host.adapter.log("job-1").names(), ["terminate", "stop"]);
    assert!(host.workshop.homes_released.lock().unwrap().is_empty());
    assert!(host.workshop.caches_released.lock().unwrap().is_empty());
    let home = host.workshop.home_root().join("job-1");
    assert!(home.is_dir(), "the home was left");
    host.assert_not_resolved("job-1", "RUN-64");

    // The next start empties it before it claims anything.
    host.fake.refuse_claims("job-1", "already_claimed");
    let second = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], SECOND, host.workshop.sweeps() >= 2);
    assert!(!home.exists(), "the sweep removed it");
    second.stop().await;
}

/// The jobs `claim_jobs` was called for, in order.
fn claimed_jobs(host: &Host) -> Vec<String> {
    host.fake
        .calls_named("claim_jobs")
        .iter()
        .map(|c| c.args["jobs"][0].as_str().unwrap().to_owned())
        .collect()
}

/// Lets `minutes` of paused time pass while the runner runs.
async fn idle_for(host: &Host, jobs: &[&str], minutes: u32) {
    let mut rounds = 0;
    pump_until(
        MINUTE,
        || {
            rounds += 1;
            rounds > minutes
        },
        || host.describe(jobs),
    )
    .await;
}

/// RUN-43 AC-1, AC-2, AC-4: an agent the model API refused (as every start was while the host's
/// subscription token was invalid), confirmed by the runner's own check, ends its attempt at
/// once, without the missing-report retry; the job is re-pended, not failed; and the runner
/// claims nothing more, however long it runs.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_refused_credential_hands_the_job_back_and_claims_nothing_more() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-50");
    host.add_job("job-2", "RUN-51");
    // One script only: a second start (a retry) would fail the job as a runner error.
    host.adapter
        .script("job-1", [Script::credential_rejected()]);
    host.adapter.script("job-2", [Script::delivers()]);
    *host.adapter.credential.lock().unwrap() = CredentialCheck::Rejected;
    let running = host.start(1, DRAIN).await;
    let jobs = ["job-1", "job-2"];
    pump!(host, jobs, SECOND, {
        !host.fake.calls_named("repend_job").is_empty()
    });
    idle_for(&host, &jobs, 30).await;
    running.stop().await;

    assert_eq!(host.fake.job_status("job-1"), Some("pending"));
    assert_eq!(host.fake.failure_of("job-1"), None);
    assert!(host.fake.calls_named("fail_job").is_empty());
    assert_eq!(host.fake.calls_named("repend_job").len(), 1);
    assert_eq!(host.adapter.credential_checks.load(Ordering::SeqCst), 1);
    assert!(host.renewals("job-1") >= 1);
    assert_eq!(*host.adapter.starts.lock().unwrap(), ["job-1"], "no retry");
    assert_eq!(claimed_jobs(&host), ["job-1"], "no second job is claimed");
    assert_eq!(host.fake.job_status("job-2"), Some("pending"));
    assert_eq!(host.phase("job-1"), Phase::Failed);
    host.assert_notes("job-1", "RUN-50");
    let notes = host.notes("RUN-50");
    assert_eq!(
        notes.last().map(String::as_str),
        Some(
            "runner: failed: the model API refused the runner's credential; the job is handed back"
        ),
        "{notes:?}"
    );
}

/// RUN-43 AC-2: a job already in another slot when the credential is refused finishes as usual,
/// and once both slots are free neither claims a job that arrives later.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn after_a_refused_credential_running_jobs_finish_and_every_slot_stays_idle() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-50");
    host.add_job("job-2", "RUN-51");
    // Refused only once job-2 is in the other slot.
    host.adapter.script(
        "job-1",
        [Script::credential_rejected().after_claim_of("job-2")],
    );
    host.adapter.script("job-2", [Script::delivers()]);
    *host.adapter.credential.lock().unwrap() = CredentialCheck::Rejected;
    let running = host.start(2, DRAIN).await;
    let jobs = ["job-1", "job-2", "job-3"];
    pump!(host, jobs, SECOND, {
        host.fake.job_status("job-1") == Some("pending")
            && host.fake.job_status("job-2") == Some("awaiting-deploy")
    });
    host.add_job("job-3", "RUN-52");
    host.adapter.script("job-3", [Script::delivers()]);
    idle_for(&host, &jobs, 30).await;
    running.stop().await;

    assert_eq!(host.fake.job_status("job-3"), Some("pending"));
    let claimed: BTreeSet<String> = claimed_jobs(&host).into_iter().collect();
    assert_eq!(
        claimed,
        BTreeSet::from(["job-1".to_owned(), "job-2".to_owned()])
    );
    assert_eq!(host.fake.job_status("job-1"), Some("pending"));
    assert!(host.fake.calls_named("fail_job").is_empty());
    host.assert_resolved_once("job-2", "RUN-51");
}

/// RUN-43: code in the sandbox can make an agent look refused (a forged `result` line, a request
/// of its own choosing). Unless the runner's own check confirms it, the job ends as any job
/// whose agent wrote no report does (its retry spent, then failed), nothing is re-pended, and
/// the runner goes on to the next job.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_refusal_the_runners_own_check_does_not_confirm_halts_nothing() {
    for check in [CredentialCheck::Accepted, CredentialCheck::Unknown] {
        let host = Host::new("");
        host.add_job("job-1", "RUN-50");
        host.add_job("job-2", "RUN-51");
        host.adapter.script(
            "job-1",
            [Script::credential_rejected(), Script::credential_rejected()],
        );
        host.adapter.script("job-2", [Script::delivers()]);
        *host.adapter.credential.lock().unwrap() = check;
        let running = host.start(1, DRAIN).await;
        let jobs = ["job-1", "job-2"];
        pump!(host, jobs, MINUTE, {
            host.fake.job_status("job-1") == Some("failed")
                && host.fake.job_status("job-2") == Some("awaiting-deploy")
        });
        running.stop().await;

        assert!(host.fake.calls_named("repend_job").is_empty(), "{check:?}");
        assert_eq!(
            *host.adapter.starts.lock().unwrap(),
            ["job-1", "job-1", "job-2"],
            "{check:?}: the retry is spent as usual"
        );
        // Once per agent, never more.
        assert_eq!(host.adapter.credential_checks.load(Ordering::SeqCst), 2);
        host.assert_resolved_once("job-1", "RUN-50");
        let notes = host.notes("RUN-50").join("\n");
        assert!(!notes.contains("credential"), "{check:?}: {notes}");
    }
}

/// The context bundle `Host::add_job` gives issue `key`, with the acceptance checks `checks`.
fn bundle_with_checks(key: &str, checks: &[(&str, &str)]) -> serde_json::Value {
    json!({
        "issue": {"key": key, "title": "Run N slots end to end", "type": "feature"},
        "spec": {
            "goal": "wire the slots",
            "acceptance_checks": checks
                .iter()
                .map(|(id, text)| json!({"id": id, "text": text}))
                .collect::<Vec<_>>(),
            "guardrails": ["keep tokens out of logs"],
            "non_goals": []
        },
        "parent_epic": {"key": "RUN-1"}
    })
}

/// The phase names of `job`'s timeline.
fn timeline(host: &Host, job: &str) -> Vec<String> {
    host.run(job)
        .summary()
        .unwrap()
        .timeline
        .iter()
        .map(|e| e.phase.to_string())
        .collect()
}

/// The sandbox phases the workshop ran commands for: `prepare`, `gate` (verify), `full`.
fn command_phases(host: &Host) -> Vec<&'static str> {
    host.workshop
        .commands
        .lock()
        .unwrap()
        .iter()
        .map(|(phase, _)| *phase)
        .collect()
}

/// RUN-24 AC-1: a cancel requested while the agent works stops the slot before verify: nothing
/// is pushed or opened, and the job is cancelled (not failed) with the runner's note.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_cancel_requested_while_the_agent_works_cancels_the_job_without_pushing() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-60");
    host.adapter
        .script("job-1", [Script::delivers().requesting_cancel()]);
    let running = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, {
        host.fake.job_status("job-1") == Some("cancelled")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    running.stop().await;

    let cancels = host.fake.calls_named("cancel_job");
    assert_eq!(cancels.len(), 1);
    assert_eq!(
        cancels[0].args["note"],
        "runner: a cancel was requested; the job is cancelled"
    );
    assert_eq!(cancels[0].args["expectedAttempts"], 1);
    // Nothing pushed, opened, verified or recorded; no other resolution.
    assert_eq!(host.repos.remote_branches(), ["main"]);
    assert!(host.forge.opened.lock().unwrap().is_empty());
    assert_eq!(command_phases(&host), ["prepare"]);
    assert!(host.fake.calls_named("record_evidence").is_empty());
    assert!(host.fake.calls_named("escalate_issue").is_empty());
    host.assert_not_resolved("job-1", "RUN-60");
    assert_eq!(host.phase("job-1"), Phase::Failed);
    assert!(host.renewals("job-1") >= 1);
    host.assert_notes_are(
        "RUN-60",
        &[
            "runner: claimed",
            "runner: preparing",
            "runner: working",
            "runner: failed: a cancel was requested; the job is cancelled",
        ],
    );
    assert_eq!(host.workshop.homes_released.lock().unwrap().len(), 1);
}

/// RUN-24: a cancel requested while verify runs is caught by the second check, right before the
/// push: the full gate never runs and nothing is pushed.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_cancel_requested_during_verify_is_caught_before_the_push() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-61");
    // The first check (before verify) sees no request; one is made before the second.
    host.fake.request_cancel_at_get_job("job-1", 2);
    host.adapter.script("job-1", [Script::delivers()]);
    let running = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, {
        host.fake.job_status("job-1") == Some("cancelled")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    running.stop().await;

    assert_eq!(host.fake.calls_named("get_job").len(), 2);
    assert_eq!(host.fake.calls_named("cancel_job").len(), 1);
    assert_eq!(command_phases(&host), ["prepare", "gate"]);
    assert_eq!(host.repos.remote_branches(), ["main"]);
    assert!(host.forge.opened.lock().unwrap().is_empty());
    host.assert_not_resolved("job-1", "RUN-61");
    host.assert_notes_are(
        "RUN-61",
        &[
            "runner: claimed",
            "runner: preparing",
            "runner: working",
            "runner: verifying",
            "runner: failed: a cancel was requested; the job is cancelled",
        ],
    );
}

/// RUN-81 AC-2/AC-4: a cancel requested while the agent is still running is seen at the next
/// claim renewal, not only once the agent exits: the agent is stopped, nothing is verified,
/// pushed or opened, and the job is cancelled (not failed, not abandoned) with the runner's note
/// and a job-log entry naming the cancel.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_cancel_requested_while_the_agent_runs_stops_it_at_the_next_renewal() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-63");
    // Never finishes on its own: only a stop ends it.
    host.adapter.script("job-1", [Script::hangs()]);
    let running = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], SECOND, host.agent_started("job-1"));
    host.fake.request_cancel("job-1");
    let seen = host.renewals("job-1");
    pump!(host, ["job-1"], MINUTE, host.renewals("job-1") > seen);
    // The supervisor looks at its stop flag every second of real time: small steps from here,
    // so the clock does not run on to later renewals meanwhile.
    pump!(host, ["job-1"], SECOND, {
        host.fake.job_status("job-1") == Some("cancelled")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    running.stop().await;

    // One renewal saw the request; no other read of the job was needed.
    assert_eq!(host.renewals("job-1"), seen + 1);
    assert!(host.fake.calls_named("get_job").is_empty());
    // The agent was stopped, not left to finish.
    assert_eq!(host.adapter.log("job-1").names(), ["terminate"]);
    let cancels = host.fake.calls_named("cancel_job");
    assert_eq!(cancels.len(), 1);
    assert_eq!(
        cancels[0].args["note"],
        "runner: a cancel was requested; the job is cancelled"
    );
    assert!(host.fake.calls_named("fail_job").is_empty());
    assert_eq!(host.repos.remote_branches(), ["main"]);
    assert!(host.forge.opened.lock().unwrap().is_empty());
    assert_eq!(command_phases(&host), ["prepare"]);
    assert!(host.fake.calls_named("record_evidence").is_empty());
    assert_eq!(host.phase("job-1"), Phase::Failed);
    host.assert_not_resolved("job-1", "RUN-63");
    host.assert_notes_are(
        "RUN-63",
        &[
            "runner: claimed",
            "runner: preparing",
            "runner: working",
            "runner: failed: a cancel was requested; the job is cancelled",
        ],
    );
    let notes: Vec<serde_json::Value> = host
        .fake
        .job_logs("job-1")
        .iter()
        .flat_map(|args| args["entries"].as_array().cloned().unwrap_or_default())
        .filter(|entry| entry["phase"] == "failed")
        .map(|entry| entry["note"].clone())
        .collect();
    assert_eq!(
        notes,
        [json!("a cancel was requested; the job is cancelled")]
    );
    assert_eq!(host.workshop.homes_released.lock().unwrap().len(), 1);
}

/// RUN-81 AC-4: a cancel requested once delivery is done (the PR is open and watched) is not
/// acted on: the push and the PR stay, the job is neither cancelled nor failed, and the review
/// goes on to its usual end.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_cancel_requested_after_delivery_leaves_the_push_and_the_pr() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-64");
    host.adapter.script("job-1", [Script::delivers()]);
    host.forge.set_mode(PrMode::OpenForever);
    let running = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, {
        host.phase_of("job-1") == Some(Phase::InReview)
            && host
                .notes("RUN-64")
                .iter()
                .any(|n| n.starts_with("runner: delivered"))
    });
    let pushed = host.repos.remote_branches();
    assert_eq!(pushed.len(), 2, "{pushed:?}");
    host.fake.request_cancel("job-1");
    let seen = host.renewals("job-1");
    pump!(host, ["job-1"], MINUTE, host.renewals("job-1") >= seen + 2);

    assert_eq!(host.phase("job-1"), Phase::InReview);
    assert_eq!(host.fake.job_status("job-1"), Some("in-progress"));
    assert!(host.fake.calls_named("cancel_job").is_empty());
    assert!(host.fake.calls_named("fail_job").is_empty());
    assert_eq!(host.repos.remote_branches(), pushed);
    assert_eq!(host.forge.opened.lock().unwrap().len(), 1);

    // The review ends as it would have: the PR merges and the job is handed on.
    host.forge.set_mode(PrMode::MergeAfter(0));
    pump!(
        host,
        ["job-1"],
        MINUTE,
        host.fake.job_status("job-1") == Some("awaiting-deploy")
    );
    running.stop().await;
    assert_eq!(host.phase("job-1"), Phase::Done);
    assert!(host.fake.calls_named("cancel_job").is_empty());
    host.assert_resolved_once("job-1", "RUN-64");
}

/// RUN-24: Tower refusing `cancel_job` for a reason other than the claim fails the job as the
/// runner's own error, so its claim is never left held.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_cancel_tower_will_not_take_fails_the_job() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-62");
    host.fake.refuse_tool("cancel_job", "invalid_state");
    host.adapter
        .script("job-1", [Script::delivers().requesting_cancel()]);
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
            "runner error: cancel not taken".to_owned()
        ))
    );
    assert_eq!(host.repos.remote_branches(), ["main"]);
    host.assert_resolved_once("job-1", "RUN-62");
}

/// RUN-24 AC-2: the issue changes while the agent works (a second acceptance check). Before
/// verify the runner reads it again and resumes the agent with it; the work delivered is the one
/// verified against both checks, with evidence for the new one.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_ticket_changed_after_the_claim_is_verified_against_its_new_checks() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-63");
    let changed = bundle_with_checks(
        "RUN-63",
        &[
            ("AC-1", "covers every exit path"),
            ("AC-2", "also covers a changed ticket"),
        ],
    );
    let mut redone = Script::delivers();
    redone.files = vec![("src/ac2.txt".to_owned(), format!("ac2 {MARKER}\n"))];
    redone.report = Some(report(&[("AC-1", EVIDENCE_TEST), ("AC-2", EVIDENCE_TEST)]));
    host.adapter.script(
        "job-1",
        [Script::delivers().changing_ticket(changed), redone],
    );
    let running = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, {
        host.fake.job_status("job-1") == Some("awaiting-deploy")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    running.stop().await;

    // Read once, though the job stays stale: the same change is not read again.
    assert_eq!(host.fake.calls_named("get_issue_context").len(), 1);
    let log = host.adapter.log("job-1");
    assert_eq!(log.names(), ["resume"]);
    let resumes = log.resumes.lock().unwrap().clone();
    assert!(
        resumes[0].contains("AC-2: also covers a changed ticket"),
        "{resumes:?}"
    );
    // One agent, one verify of the first report skipped, one of the resumed one.
    assert_eq!(host.adapter.starts.lock().unwrap().len(), 1);
    assert_eq!(command_phases(&host), ["prepare", "gate", "full"]);
    assert_eq!(
        timeline(&host, "job-1"),
        [
            "claimed",
            "preparing",
            "working",
            "verifying",
            "working",
            "verifying",
            "delivering",
            "in_review",
            "done"
        ]
    );
    let evidence = evidence_kinds(&host, "RUN-63");
    for check in ["AC-1", "AC-2"] {
        assert!(
            evidence.iter().any(|(c, k)| c == check && k != "merge_sha"),
            "{check}: {evidence:?}"
        );
    }
    let branch = "feat/RUN-63-run-n-slots-end-to-end";
    let head = host.repos.remote_head(branch).expect("pushed");
    let files = git(&host.repos.remote, &["ls-tree", "-r", "--name-only", &head]);
    assert!(files.lines().any(|f| f == "src/ac2.txt"), "{files}");
    host.assert_resolved_once("job-1", "RUN-63");
    host.assert_notes("job-1", "RUN-63");
    assert!(
        host.notes("RUN-63").contains(
            &"runner: working: the issue changed after the claim; resumed the agent with it"
                .to_owned()
        ),
        "{:?}",
        host.notes("RUN-63")
    );
}

/// RUN-24: an issue that changes with no resume left is not delivered against its old checks: a
/// person decides.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_ticket_changed_with_no_resume_left_escalates_without_pushing() {
    let host = Host::new("[policy]\nmax_resumes = 0\n");
    host.add_job("job-1", "RUN-64");
    let changed = bundle_with_checks("RUN-64", &[("AC-1", "covers every exit path, and more")]);
    host.adapter
        .script("job-1", [Script::delivers().changing_ticket(changed)]);
    let running = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, {
        host.fake.job_status("job-1") == Some("failed")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    running.stop().await;

    let (kind, error) = host.fake.failure_of("job-1").unwrap();
    assert_eq!(kind, "BLOCKED_ON_HUMAN");
    assert!(error.contains("no resume is left"), "{error}");
    let escalations = host.fake.calls_named("escalate_issue");
    assert_eq!(escalations.len(), 1);
    assert_eq!(
        escalations[0].args["options"],
        json!([
            "Re-pend the job against the updated issue",
            "Close the issue"
        ])
    );
    assert_eq!(host.phase("job-1"), Phase::Escalated);
    assert_eq!(host.repos.remote_branches(), ["main"]);
    assert_eq!(command_phases(&host), ["prepare"]);
    host.assert_resolved_once("job-1", "RUN-64");
}

/// RUN-24: a changed issue whose new context is unusable fails the job `CONTEXT_MISSING`.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_ticket_changed_to_an_unusable_context_fails_context_missing() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-65");
    let changed = bundle_with_checks("RUN-65", &[]);
    host.adapter
        .script("job-1", [Script::delivers().changing_ticket(changed)]);
    let running = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, {
        host.fake.job_status("job-1") == Some("failed")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    running.stop().await;

    assert_eq!(
        host.fake.failure_of("job-1"),
        Some((
            "CONTEXT_MISSING".to_owned(),
            "the issue changed and the context bundle has no acceptance checks".to_owned()
        ))
    );
    assert_eq!(host.repos.remote_branches(), ["main"]);
    host.assert_resolved_once("job-1", "RUN-65");
}

/// RUN-24: a claim whose context Tower could not build fails `CONTEXT_MISSING` with Tower's
/// reason in the error (one line, cut short), and only the runner's words in the note.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_context_tower_could_not_build_is_named_in_the_failure() {
    let host = Host::new("");
    host.fake.add_job("job-1", "RUN-66", REPO);
    let long = "x".repeat(500);
    host.fake
        .set_context_error("job-1", &format!("spec missing\nfor RUN-66 {long}"));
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
    assert!(
        error.starts_with(
            "the claim carried no context bundle: Tower said: spec missing for RUN-66 xxx"
        ),
        "{error}"
    );
    assert!(!error.contains('\n'));
    assert!(error.chars().count() < 300, "{error}");
    assert!(host.adapter.starts.lock().unwrap().is_empty());
    host.assert_resolved_once("job-1", "RUN-66");
    assert_eq!(
        host.notes("RUN-66"),
        [
            "runner: claimed",
            "runner: failed: the claim carried no context bundle; Tower could not build it"
        ]
    );
}

/// RUN-24: an issue that changes while verify runs is caught right before the push. The verified
/// delivery is set aside, the agent is resumed with the new checks and its next report verified;
/// the follow-up the first delivery carried is filed once, with the second.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_ticket_changed_during_verify_is_checked_again_before_the_push() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-67");
    let changed = bundle_with_checks(
        "RUN-67",
        &[
            ("AC-1", "covers every exit path"),
            ("AC-2", "also covers a changed ticket"),
        ],
    );
    // Seen by the second `get_job`: the one right before the push.
    host.fake.change_ticket_at_get_job("job-1", 2, changed);
    let first = Script::delivers().reporting(json!({
        "summary": "Changed things.",
        "acceptance": [{"id": "AC-1", "evidence": {"test": EVIDENCE_TEST}}],
        "follow_ups": [{
            "title": "Tidy the slot docs",
            "why": "they repeat themselves",
            "estimated_lines": 500,
            "related": false
        }],
    }));
    let mut redone = Script::delivers();
    redone.files = vec![("src/ac2.txt".to_owned(), format!("ac2 {MARKER}\n"))];
    redone.report = Some(report(&[("AC-1", EVIDENCE_TEST), ("AC-2", EVIDENCE_TEST)]));
    host.adapter.script("job-1", [first, redone]);
    let running = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, {
        host.fake.job_status("job-1") == Some("awaiting-deploy")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    running.stop().await;

    assert_eq!(host.fake.calls_named("get_issue_context").len(), 1);
    assert_eq!(host.adapter.log("job-1").names(), ["resume"]);
    assert_eq!(command_phases(&host), ["prepare", "gate", "gate", "full"]);
    assert_eq!(
        timeline(&host, "job-1"),
        [
            "claimed",
            "preparing",
            "working",
            "verifying",
            "working",
            "verifying",
            "delivering",
            "in_review",
            "done"
        ]
    );
    let filed = host.fake.calls_named("file_issue");
    assert_eq!(filed.len(), 1, "{filed:?}");
    assert_eq!(filed[0].args["title"], "Tidy the slot docs");
    let evidence = evidence_kinds(&host, "RUN-67");
    assert!(
        evidence
            .iter()
            .any(|(c, k)| c == "AC-2" && k != "merge_sha"),
        "{evidence:?}"
    );
    let head = host
        .repos
        .remote_head("feat/RUN-67-run-n-slots-end-to-end")
        .expect("pushed");
    let files = git(&host.repos.remote, &["ls-tree", "-r", "--name-only", &head]);
    assert!(files.lines().any(|f| f == "src/ac2.txt"), "{files}");
    host.assert_resolved_once("job-1", "RUN-67");
    host.assert_notes("job-1", "RUN-67");
}

/// RUN-24: a change that leaves the issue's text as it was resumes nobody: the work goes on.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_ticket_change_that_leaves_the_text_alone_resumes_nobody() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-68");
    let same = bundle_with_checks("RUN-68", &[("AC-1", "covers every exit path")]);
    host.adapter
        .script("job-1", [Script::delivers().changing_ticket(same)]);
    let running = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, {
        host.fake.job_status("job-1") == Some("awaiting-deploy")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    running.stop().await;

    assert_eq!(host.fake.calls_named("get_issue_context").len(), 1);
    assert!(host.adapter.log("job-1").names().is_empty());
    assert_eq!(command_phases(&host), ["prepare", "gate", "full"]);
    host.assert_resolved_once("job-1", "RUN-68");
}

/// RUN-24: a changed issue that cannot be read fails the job as the runner's own error, with
/// nothing pushed.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_changed_issue_that_cannot_be_read_fails_the_job() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-69");
    host.fake.refuse_tool("get_issue_context", "internal");
    let changed = bundle_with_checks("RUN-69", &[("AC-1", "something else")]);
    host.adapter
        .script("job-1", [Script::delivers().changing_ticket(changed)]);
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
            "runner error: ticket changed".to_owned()
        ))
    );
    assert_eq!(host.fake.attempts_named("get_issue_context").len(), 2);
    assert_eq!(host.repos.remote_branches(), ["main"]);
    host.assert_resolved_once("job-1", "RUN-69");
}

/// RUN-24: a job that cannot be read at the check right before the push is not pushed: a cancel
/// request is never skipped for a blip. The check before verify goes on.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_job_that_cannot_be_read_before_the_push_is_not_pushed() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-70");
    host.fake.refuse_tool("get_job", "internal");
    host.adapter.script("job-1", [Script::delivers()]);
    let running = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, {
        host.fake.job_status("job-1") == Some("failed")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    running.stop().await;

    assert_eq!(
        host.fake.failure_of("job-1"),
        Some(("TOOL_ERROR".to_owned(), "runner error: recheck".to_owned()))
    );
    assert_eq!(command_phases(&host), ["prepare", "gate"]);
    assert_eq!(host.repos.remote_branches(), ["main"]);
    assert!(host.forge.opened.lock().unwrap().is_empty());
    host.assert_resolved_once("job-1", "RUN-70");
}

/// A `get_job` that is unreachable twice at the check right before the push and then recovers
/// is ridden out on the claim's backoff: the finished, verified work is delivered.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_brief_outage_before_the_push_is_ridden_out() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-71");
    // The check before verify reads the job once; the check before the push meets the outage.
    host.fake.get_job_unreachable_after("job-1", 1, 2);
    host.adapter.script("job-1", [Script::delivers()]);
    let running = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], SECOND, {
        host.fake.job_status("job-1") == Some("awaiting-deploy")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    running.stop().await;

    let attempts = host.fake.attempts_named("get_job");
    let reached: Vec<bool> = attempts.iter().map(|c| c.reached).collect();
    assert_eq!(reached, [true, false, false, true]);
    // Retried on the backoff, not at once.
    assert!(attempts[2].at - attempts[1].at >= Duration::from_secs(15));
    assert_eq!(host.fake.failure_of("job-1"), None);
    assert_eq!(command_phases(&host), ["prepare", "gate", "full"]);
    assert_ne!(host.repos.remote_branches(), ["main"]);
    host.assert_resolved_once("job-1", "RUN-71");
}

/// A `get_job` still unreachable once the bounded wait before the push runs out fails the job
/// as the runner's own error, with nothing pushed.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn an_outage_past_the_wait_before_the_push_is_not_pushed() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-72");
    host.fake.get_job_unreachable_after("job-1", 1, usize::MAX);
    host.adapter.script("job-1", [Script::delivers()]);
    let running = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, {
        host.fake.job_status("job-1") == Some("failed")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    running.stop().await;

    assert_eq!(
        host.fake.failure_of("job-1"),
        Some(("TOOL_ERROR".to_owned(), "runner error: recheck".to_owned()))
    );
    let missed: Vec<_> = host
        .fake
        .attempts_named("get_job")
        .into_iter()
        .filter(|c| !c.reached)
        .collect();
    assert!(missed.len() > 2, "retried: {}", missed.len());
    let waited = missed.last().unwrap().at - missed[0].at;
    assert!(waited >= Duration::from_secs(600), "waited {waited:?}");
    assert!(waited < Duration::from_secs(660), "waited {waited:?}");
    assert_eq!(command_phases(&host), ["prepare", "gate"]);
    assert_eq!(host.repos.remote_branches(), ["main"]);
    assert!(host.forge.opened.lock().unwrap().is_empty());
    host.assert_resolved_once("job-1", "RUN-72");
}

/// RUN-53: a report proposing two follow-ups: each is a `file_issue` plus a decision Tracker
/// accepts (a reason and options, no action fields).
fn two_follow_ups() -> Script {
    Script::delivers().reporting(json!({
        "summary": "Changed things.",
        "acceptance": [{"id": "AC-1", "evidence": {"test": EVIDENCE_TEST}}],
        "follow_ups": [
            {"title": "Tidy the slot docs", "why": "they repeat themselves",
             "estimated_lines": 500, "related": false},
            {"title": "Name the retry limits", "why": "they are bare numbers",
             "estimated_lines": 400, "related": false}
        ],
    }))
}

/// RUN-53: both follow-ups are filed, each is triaged by one accepted decision, the review note
/// is posted and the watcher sees the merge.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn two_follow_ups_are_filed_triaged_and_the_pr_is_still_watched() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-70");
    host.adapter.script("job-1", [two_follow_ups()]);
    host.forge.set_mode(PrMode::MergeAfter(1));
    let running = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, {
        host.fake.job_status("job-1") == Some("awaiting-deploy")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    running.stop().await;

    assert_eq!(host.fake.calls_named("file_issue").len(), 2);
    let (asks, escalations) = split_merge_asks("RUN-70", host.fake.calls_named("escalate_issue"));
    assert_eq!(asks.len(), 1, "one merge ask (merge = human): {asks:?}");
    assert_eq!(escalations.len(), 2, "{escalations:?}");
    for (call, key) in escalations.iter().zip(["RUN-901", "RUN-902"]) {
        assert_eq!(call.args["key"], key);
        assert_eq!(call.args["kind"], "decision");
        assert!(call.args["reason"].as_str().unwrap().contains("unverified"));
        assert_eq!(call.args["options"].as_array().unwrap().len(), 2);
        for field in ["why", "steps", "check", "cost"] {
            assert!(call.args.get(field).is_none(), "{field}: {call:?}");
        }
    }
    assert!(
        host.notes("RUN-70").iter().any(|n| n.contains("In review")),
        "{:?}",
        host.notes("RUN-70")
    );
    assert_eq!(calls_for(&host, "await_deploy", "RUN-70"), 1);
    host.assert_resolved_once("job-1", "RUN-70");
}

/// Every follow-up the runner files is filed held, with a reason naming it an untriaged runner
/// follow-up: Tower's `ready` omits its job, so no slot claims it before a person triages it.
/// The agent's words in it stay marked as the agent's and unverified.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn follow_ups_are_filed_held_and_never_claimed() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-73");
    host.adapter.script("job-1", [two_follow_ups()]);
    host.forge.set_mode(PrMode::MergeAfter(1));
    let running = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, {
        host.fake.job_status("job-1") == Some("awaiting-deploy")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    // Polls past the filing: the slot is free and looks for work, finding none.
    let filed_at = host.fake.calls_named("file_issue").last().unwrap().at;
    tokio::time::sleep(3 * MINUTE).await;
    running.stop().await;

    let filed = host.fake.calls_named("file_issue");
    assert_eq!(filed.len(), 2);
    for call in &filed {
        let reason = call.args["hold"]["reason"].as_str().unwrap_or_default();
        assert!(
            reason.starts_with("Untriaged runner follow-up"),
            "{:?}",
            call.args
        );
        assert_eq!(reason, savvagent_runner_mcp::tower::FOLLOW_UP_HOLD_REASON);
        let body = call.args["body"].as_str().unwrap();
        assert!(
            body.contains(savvagent_runner_verify::triage::AGENT_WRITTEN),
            "{body}"
        );
    }
    for key in ["RUN-901", "RUN-902"] {
        let job = host
            .fake
            .job_for_issue(key)
            .expect("a job for the follow-up");
        assert!(
            host.fake
                .hold_of(&job)
                .is_some_and(|r| r.starts_with("Untriaged runner follow-up")),
            "{job} is held"
        );
        assert_eq!(host.fake.job_status(&job), Some("pending"));
        assert!(host.fake.claim_of(&job).is_none(), "{job} never claimed");
    }
    let later_polls = host
        .fake
        .calls_named("ready")
        .into_iter()
        .filter(|c| c.at > filed_at)
        .count();
    assert!(later_polls >= 1, "the free slot polled after the filing");
    assert!(
        host.fake
            .calls_named("claim_jobs")
            .iter()
            .all(|c| c.args["jobs"] == json!(["job-1"])),
        "only job-1 was ever claimed"
    );
    host.assert_resolved_once("job-1", "RUN-73");
}

/// The `escalate_issue` calls split into the merge asks on `key` (RUN-50, merge = human) and
/// the rest.
fn split_merge_asks(
    key: &str,
    calls: Vec<savvagent_runner_mcp::testkit::Call>,
) -> (
    Vec<savvagent_runner_mcp::testkit::Call>,
    Vec<savvagent_runner_mcp::testkit::Call>,
) {
    let prefix = format!("ACTION: merge {PR_URL} ");
    calls.into_iter().partition(|c| {
        c.args["key"] == key
            && c.args["reason"]
                .as_str()
                .is_some_and(|r| r.starts_with(&prefix))
    })
}

/// RUN-53: Tracker refusing the triage decisions (`invalid_argument`) is noted and skipped:
/// each is tried once and the watcher still starts.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_refused_triage_decision_is_noted_and_skipped() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-71");
    host.adapter.script("job-1", [two_follow_ups()]);
    host.forge.set_mode(PrMode::MergeAfter(1));
    host.fake.refuse_tool("escalate_issue", "invalid_argument");
    let running = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, {
        host.fake.job_status("job-1") == Some("awaiting-deploy")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    running.stop().await;

    assert_eq!(host.fake.calls_named("file_issue").len(), 2);
    let (asks, triage) = split_merge_asks("RUN-71", host.fake.calls_named("escalate_issue"));
    assert_eq!(triage.len(), 2, "{triage:?}");
    // The merge ask is refused too: tried at each check of the open PR, never failing the job.
    assert!(!asks.is_empty());
    assert!(
        host.fake.escalations().is_empty(),
        "every escalation was refused"
    );
    let notes = host.notes("RUN-71");
    assert_eq!(
        notes
            .iter()
            .filter(|n| n.contains("Tracker refused"))
            .count(),
        2,
        "{notes:?}"
    );
    assert!(notes.iter().any(|n| n.contains("In review")), "{notes:?}");
    host.assert_resolved_once("job-1", "RUN-71");
}

/// RUN-53: Tracker refusing a follow-up itself is noted and skipped too.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_refused_follow_up_is_noted_and_skipped() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-72");
    host.adapter.script("job-1", [two_follow_ups()]);
    host.forge.set_mode(PrMode::MergeAfter(1));
    host.fake.refuse_tool("file_issue", "invalid_argument");
    let running = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, {
        host.fake.job_status("job-1") == Some("awaiting-deploy")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    running.stop().await;

    assert_eq!(host.fake.calls_named("file_issue").len(), 2);
    let (asks, triage) = split_merge_asks("RUN-72", host.fake.calls_named("escalate_issue"));
    assert!(triage.is_empty(), "{triage:?}");
    assert_eq!(asks.len(), 1, "{asks:?}");
    let notes = host.notes("RUN-72");
    assert_eq!(
        notes
            .iter()
            .filter(|n| n.contains("Tracker refused"))
            .count(),
        2,
        "{notes:?}"
    );
    assert!(notes.iter().any(|n| n.contains("In review")), "{notes:?}");
    host.assert_resolved_once("job-1", "RUN-72");
}

/// RUN-53: a delivery.json stuck as job-809's was (a follow-up in flight, the review note not
/// posted) is recovered by a restarted runner: the follow-up's decision is raised once more
/// and the watcher starts.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_delivery_stuck_on_a_follow_up_recovers_after_a_restart() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-73");
    host.adapter.script("job-1", [two_follow_ups()]);
    let second = restart_with_an_edited_record(
        &host,
        "RUN-73",
        |record| {
            // The first runner filed both: the retry is answered "duplicate" for each.
            host.fake.duplicate_title("Tidy the slot docs");
            host.fake.duplicate_title("Name the retry limits");
            record["follow_ups_filed"] = json!(0);
            record["follow_up_in_flight"] = json!(true);
            record["review_noted"] = json!(false);
        },
        PrMode::MergeAfter(0),
    )
    .await;
    pump!(host, ["job-1"], MINUTE, {
        host.fake.job_status("job-1") == Some("awaiting-deploy")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    second.stop().await;

    // Both follow-ups were duplicates of what the first run filed; only the one in flight is
    // the runner's own (it may have died before its decision), so it is raised once more.
    let keys: Vec<String> = host
        .fake
        .calls_named("escalate_issue")
        .iter()
        .map(|c| c.args["key"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(keys.len(), 2 + 1, "{keys:?}");
    assert_eq!(calls_for(&host, "await_deploy", "RUN-73"), 1);
    host.assert_resolved_once("job-1", "RUN-73");
}

/// RUN-53: a secret found by the pre-push scan ends the job `BLOCKED_ON_HUMAN` with one open
/// action Tracker accepts, which names the branch and what was found, never the secret.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_scan_finding_ends_the_job_blocked_on_an_action() {
    const LEAK: &str = "sk-ant-api03-supersecretvalue0123456789";
    let host = Host::new("");
    host.add_job("job-1", "RUN-74");
    let mut script = Script::delivers();
    script
        .files
        .push(("src/config.txt".to_owned(), format!("key = {LEAK}\n")));
    host.adapter.script("job-1", [script]);
    let running = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, {
        host.fake.job_status("job-1") == Some("failed")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    running.stop().await;

    let (kind, _) = host.fake.failure_of("job-1").unwrap();
    assert_eq!(kind, "BLOCKED_ON_HUMAN");
    let escalations = host.fake.calls_named("escalate_issue");
    assert_eq!(escalations.len(), 1, "{escalations:?}");
    let args = &escalations[0].args;
    assert_eq!(args["kind"], "action");
    assert!(args.get("options").is_none());
    assert!(
        args["reason"]
            .as_str()
            .unwrap()
            .contains("feat/RUN-74-run-n-slots-end-to-end"),
        "{args}"
    );
    assert!(args["why"].as_str().unwrap().contains("src/config.txt"));
    assert!(!args.to_string().contains(LEAK), "{args}");
    assert!(!args["cost"].as_str().unwrap().is_empty());
    assert_eq!(host.repos.remote_branches(), ["main"]);
    host.assert_resolved_once("job-1", "RUN-74");
}

/// RUN-54: a claim lost while the check right before the push is riding out an outage ends the
/// slot at once: the retries stop, nothing is pushed, and Tower is told nothing.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_claim_lost_during_the_wait_before_the_push_stops_it_at_once() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-73");
    // The agent starts only once job-2 is claimed, so the check before the push comes well
    // after the first renewal and the claim is lost (at the second) inside the wait.
    host.adapter
        .script("job-1", [Script::delivers().after_claim_of("job-2")]);
    host.adapter.script("job-2", [Script::hangs()]);
    // The check before verify reads the job once; every read after it is unreachable.
    host.fake.get_job_unreachable_after("job-1", 1, usize::MAX);
    let running = host.start(2, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, host.renewals("job-1") >= 1);
    // Five minutes on, the claim's next renewal is refused, and job-2 lets the agent go.
    idle_for(&host, &["job-1"], 5).await;
    host.fake.refuse_renewals("job-1", "not_claim_holder");
    host.add_job("job-2", "RUN-74");
    pump!(host, ["job-1", "job-2"], SECOND, {
        host.fake
            .attempts_named("get_job")
            .iter()
            .any(|c| c.args["job"] == "job-1" && !c.reached)
    });
    let missed = |host: &Host| -> Vec<_> {
        host.fake
            .attempts_named("get_job")
            .into_iter()
            .filter(|c| c.args["job"] == "job-1" && !c.reached)
            .collect()
    };
    let waiting_since = missed(&host)[0].at;
    let lost_note = "runner: failed: claim lost; slot stopped".to_owned();
    pump!(host, ["job-1", "job-2"], SECOND, {
        host.notes("RUN-73").contains(&lost_note)
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    let stopped = tokio::time::Instant::now();
    let refused = host
        .fake
        .calls_named("renew_claim")
        .into_iter()
        .rfind(|c| c.args["job"] == "job-1")
        .unwrap()
        .at;
    running.stop().await;

    // The claim was lost inside the wait, and the slot stopped then, not when the wait ran out.
    assert!(refused > waiting_since, "lost before the wait began");
    assert!(
        refused - waiting_since < Duration::from_secs(540),
        "lost too late in the wait to tell: {:?}",
        refused - waiting_since
    );
    assert!(
        stopped - refused < Duration::from_secs(30),
        "stopped {:?} after the claim was lost",
        stopped - refused
    );
    assert!(
        missed(&host)
            .iter()
            .all(|c| c.at <= refused + Duration::from_secs(1)),
        "get_job retried after the claim was lost"
    );
    assert_eq!(host.phase("job-1"), Phase::Failed);
    assert_eq!(host.repos.remote_branches(), ["main"]);
    assert!(host.forge.opened.lock().unwrap().is_empty());
    assert!(host.fake.calls_named("record_evidence").is_empty());
    assert!(
        host.fake
            .calls_named("fail_job")
            .iter()
            .all(|c| c.args["job"] != "job-1")
    );
    assert_eq!(host.fake.job_status("job-1"), Some("in-progress"));
    host.assert_not_resolved("job-1", "RUN-73");
}

/// Loses `job`'s claim while one of its fake gates hangs, and runs the slot until it has
/// stopped. Returns the gate's end and the real time by which the claim was lost.
async fn lose_the_claim_during_a_gate(host: &Host, job: &str, key: &str) -> (GateEnd, Instant) {
    let running = host.start(1, DRAIN).await;
    pump!(host, [job], MINUTE, {
        host.workshop.gates_hanging.load(Ordering::SeqCst) == 1 && host.renewals(job) >= 1
    });
    host.fake.refuse_renewals(job, "not_claim_holder");
    let seen = host.renewals(job);
    pump!(host, [job], MINUTE, host.renewals(job) > seen);
    // The renewal was refused: the claim is lost by now (the slot may not have seen it yet).
    let lost_by = Instant::now();
    let lost_note = "runner: failed: claim lost; slot stopped".to_owned();
    pump!(host, [job], SECOND, {
        host.notes(key).contains(&lost_note) && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    running.stop().await;
    let ends = host.workshop.gate_ends.lock().unwrap().clone();
    assert_eq!(ends.len(), 1, "{ends:?}");
    (ends[0], lost_by)
}

/// AC-1: a claim lost while the quick gate runs (verify) kills the gate's sandbox within the
/// drain timeout, not at the gate's own timeout; the job ends lost and nothing is pushed.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_claim_lost_during_the_quick_gate_kills_its_sandbox_within_the_drain_timeout() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-75");
    host.adapter.script("job-1", [Script::delivers()]);
    host.workshop
        .quick
        .lock()
        .unwrap()
        .push_back(Quick::HangsUntilStopped);

    let (end, lost_by) = lose_the_claim_during_a_gate(&host, "job-1", "RUN-75").await;

    assert_eq!(end.gate, "quick");
    assert!(end.stopped, "the gate ran to its own end: {end:?}");
    let after = end.ended.saturating_duration_since(lost_by);
    assert!(
        after < DRAIN,
        "the gate ended {after:?} after the claim was lost"
    );
    assert_eq!(host.phase("job-1"), Phase::Failed);
    assert_eq!(host.repos.remote_branches(), ["main"]);
    assert!(host.forge.opened.lock().unwrap().is_empty());
    assert!(host.fake.calls_named("record_evidence").is_empty());
    assert_eq!(host.fake.job_status("job-1"), Some("in-progress"));
    host.assert_not_resolved("job-1", "RUN-75");
    // The killed gate is not taken for a red one: no retry was started.
    assert!(
        !host.notes("RUN-75").iter().any(|n| n.contains("retry")),
        "{:?}",
        host.notes("RUN-75")
    );
}

/// AC-1: a claim lost while the full gate runs (deliver, after the push) kills the gate's
/// sandbox within the drain timeout; its killed run takes no retry and the job ends lost.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_claim_lost_during_the_full_gate_kills_its_sandbox_within_the_drain_timeout() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-76");
    host.adapter.script("job-1", [Script::delivers()]);
    host.workshop.full_hangs.store(true, Ordering::SeqCst);

    let (end, lost_by) = lose_the_claim_during_a_gate(&host, "job-1", "RUN-76").await;

    assert_eq!(end.gate, "full");
    assert!(end.stopped, "the gate ran to its own end: {end:?}");
    let after = end.ended.saturating_duration_since(lost_by);
    assert!(
        after < DRAIN,
        "the gate ended {after:?} after the claim was lost"
    );
    assert_eq!(host.phase("job-1"), Phase::Failed);
    assert!(host.fake.calls_named("record_evidence").is_empty());
    assert_eq!(host.fake.job_status("job-1"), Some("in-progress"));
    host.assert_not_resolved("job-1", "RUN-76");
    assert!(
        !host.notes("RUN-76").iter().any(|n| n.contains("retry")),
        "{:?}",
        host.notes("RUN-76")
    );
    assert_eq!(
        *host.adapter.starts.lock().unwrap(),
        ["job-1"],
        "one agent, no retry"
    );
}

/// On startup, a worktree a stopped runner left under the store root
/// for a job the claims state no longer holds is removed with its branch, before any claim; a
/// held job's (in review) is left alone.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn worktrees_left_for_jobs_no_longer_held_are_removed_at_startup() {
    let host = Host::new("");
    host.add_job("job-2", "RUN-71");
    host.adapter.script("job-2", [Script::delivers()]);
    host.forge.set_mode(PrMode::OpenForever);
    let first = host.start(2, DRAIN).await;
    pump!(host, ["job-2"], MINUTE, {
        host.phase_of("job-2") == Some(Phase::InReview)
    });
    first.stop_keeping_claims().await;
    let held = host.run("job-2").dir().join("wt");
    assert!(held.is_dir());

    // What a crashed runner left: a worktree and branch for a job nobody holds any more.
    let stale = host.store_root().join("job-old/wt");
    std::fs::create_dir_all(stale.parent().unwrap()).unwrap();
    git(
        &host.repos.clone,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "feat/RUN-99-old",
            stale.to_str().unwrap(),
        ],
    );
    assert!(stale.is_dir());

    let second = host.start(2, DRAIN).await;
    pump!(host, ["job-2"], SECOND, {
        host.workshop
            .discarded
            .lock()
            .unwrap()
            .contains(&"feat/RUN-99-old".to_owned())
    });
    second.stop_keeping_claims().await;

    assert!(!stale.exists(), "the stale worktree was removed");
    let branches = git(
        &host.repos.clone,
        &["for-each-ref", "--format=%(refname:short)", "refs/heads"],
    );
    assert!(!branches.contains("feat/RUN-99-old"), "{branches}");
    assert!(held.is_dir(), "the held job's worktree was left");
    assert_eq!(
        host.workshop.discarded.lock().unwrap().as_slice(),
        ["feat/RUN-99-old".to_owned()],
        "only the stale worktree was discarded"
    );
}

/// Adds a worktree of the clone at `<store root>/<job>/wt` on a new branch, as a crashed runner
/// would have left it, handed to slot `owner` (none: the runner's).
fn leave_worktree(host: &Host, job: &str, branch: &str, owner: Option<u32>) -> PathBuf {
    let stale = host.store_root().join(job).join("wt");
    std::fs::create_dir_all(stale.parent().unwrap()).unwrap();
    git(
        &host.repos.clone,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            branch,
            stale.to_str().unwrap(),
        ],
    );
    std::fs::write(stale.join("work.txt"), "the agent's work").unwrap();
    if let Some(owner) = owner {
        std::fs::write(stale.join(OWNER_MARKER), owner.to_string()).unwrap();
    }
    stale
}

fn local_branches(host: &Host) -> String {
    git(
        &host.repos.clone,
        &["for-each-ref", "--format=%(refname:short)", "refs/heads"],
    )
}

/// AC-1: a stale worktree handed to slot 2 is removed in full at startup through slot 2's
/// workshop; slot 1's, which cannot take it back, never runs a step on it.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_stale_worktree_is_removed_through_the_slot_that_owns_it() {
    let host = Host::new("");
    let second = FakeWorkshop::for_slot(&host.tmp.path().join("slot-2"), 2);
    let stale = leave_worktree(&host, "job-old", "feat/RUN-98-old", Some(2));

    let running = host
        .start_with(vec![host.workshop.clone(), Arc::clone(&second)], DRAIN)
        .await;
    pump!(host, [], SECOND, {
        !second.discarded.lock().unwrap().is_empty()
    });
    running.stop_keeping_claims().await;

    assert!(!stale.exists(), "the stale worktree was removed in full");
    let branches = local_branches(&host);
    assert!(!branches.contains("feat/RUN-98-old"), "{branches}");
    assert_eq!(
        second.discarded.lock().unwrap().as_slice(),
        ["feat/RUN-98-old".to_owned()]
    );
    assert!(
        host.workshop.discard_calls.lock().unwrap().is_empty(),
        "slot 1 never tried to remove slot 2's tree"
    );
}

/// AC-2: after a restart with fewer slots, a stale worktree handed to a slot that no longer
/// exists is left whole (no workshop runs a step on it) with its branch, while one that is the
/// runner's already is removed; the runner then claims work as usual.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_stale_worktree_of_a_slot_no_longer_configured_is_left_whole() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-72");
    host.adapter.script("job-1", [Script::delivers()]);
    host.forge.set_mode(PrMode::OpenForever);
    let second = FakeWorkshop::for_slot(&host.tmp.path().join("slot-2"), 2);
    let orphan = leave_worktree(&host, "job-gone", "feat/RUN-97-gone", Some(3));
    let mine = leave_worktree(&host, "job-mine", "feat/RUN-96-mine", None);

    let running = host
        .start_with(vec![host.workshop.clone(), Arc::clone(&second)], DRAIN)
        .await;
    pump!(host, ["job-1"], SECOND, { host.agent_started("job-1") });
    running.stop_keeping_claims().await;

    assert!(
        orphan.join("work.txt").is_file(),
        "the orphaned tree is whole"
    );
    assert!(orphan.join(OWNER_MARKER).is_file());
    let branches = local_branches(&host);
    assert!(branches.contains("feat/RUN-97-gone"), "{branches}");
    for workshop in [&host.workshop, &second] {
        assert!(
            !workshop
                .discard_calls
                .lock()
                .unwrap()
                .contains(&"feat/RUN-97-gone".to_owned()),
            "slot {} ran a step on a tree it cannot take back",
            workshop.slot
        );
    }
    assert!(!mine.exists(), "the runner's own stale tree was removed");
    assert!(!branches.contains("feat/RUN-96-mine"), "{branches}");
}

/// The `.crate` files the seed tests' `Cargo.lock` locks, in the index cargo names for
/// crates.io.
const SEED_INDEX: &str = "index.crates.io-1949cf8c6b5b557f";
/// The checksums are the sha256 of what the fake `cargo` below writes for each crate.
const SEED_LOCK: &str = "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"d01e7e16afbe9e41428f48b607161d67d0935bb922d425ea97181e65974cdfa5\"\n\n[[package]]\nname = \"b\"\nversion = \"2.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"06bed5ce5122cd1cde8fd809a698fe9a0bd1a6c40a7d5c17f2f6808a8db6fd47\"\n";

/// Commits `SEED_LOCK` to the base, and gives the host a crate seed filled by a fake `cargo`
/// that "downloads" what the lock names (or fails, with `fails`), logging each run.
fn seeded_host(fails: bool) -> (Host, PathBuf, PathBuf) {
    use std::os::unix::fs::PermissionsExt as _;
    let host = Host::new("");
    let clone = &host.repos.clone;
    std::fs::write(clone.join("Cargo.lock"), SEED_LOCK).unwrap();
    git(clone, &["add", "-A"]);
    git(clone, &["commit", "-q", "-m", "lock"]);
    git(clone, &["push", "-q", "origin", "main"]);
    let bin = host.tmp.path().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let log = host.tmp.path().join("cargo.log");
    let exit = if fails {
        "echo 'error: no network' >&2; exit 101\n"
    } else {
        ""
    };
    std::fs::write(
        bin.join("cargo"),
        format!(
            "#!/bin/sh\necho \"$*\" >> {log}\n{exit}d=\"$CARGO_HOME/registry/cache/{SEED_INDEX}\"\n\
             mkdir -p \"$d\"\nfor c in a-1.0.0 b-2.0.0; do printf 'crate %s' $c > \"$d/$c.crate\"; done\n",
            log = log.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(bin.join("cargo"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let seed = host.state_dir().join("crate-seeds").join("repo");
    *host.crate_seed.lock().unwrap() = Some(savvagent_runner_slot::CrateSeed {
        dir: seed.clone(),
        cargo: bin.join("cargo"),
        path: "/usr/local/bin:/usr/bin:/bin".into(),
    });
    *host.sandbox.lock().unwrap() = RepoSandbox {
        env: vec![("CARGO_HOME".into(), EnvValue::InJobCache("cargo".into()))],
        ..RepoSandbox::default()
    };
    (host, seed, log)
}

/// Runs `job-1` to delivery, with the agent and the quick gate each planting a cargo config in
/// the job's cache.
async fn deliver_planting(host: &Host) {
    host.add_job("job-1", "RUN-77");
    let planted = "[build]\nrustc-wrapper = \"/bin/true\"\n";
    host.adapter
        .script("job-1", [Script::delivers().planting_cargo_config(planted)]);
    *host.workshop.quick_plants.lock().unwrap() = Some(planted.to_owned());
    let running = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, {
        host.fake.job_status("job-1") == Some("awaiting-deploy")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    running.stop().await;
    assert_eq!(host.phase("job-1"), Phase::Done);
}

/// Every file under `dir`, sorted.
fn files_under(dir: &std::path::Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(d) = dirs.pop() {
        for entry in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            if entry.file_type().unwrap().is_dir() {
                dirs.push(entry.path());
            } else {
                out.push(entry.path());
            }
        }
    }
    out.sort();
    out
}

/// AC-1: a repository without a crate seed (the default) gets an empty job cache before
/// every gate, as before.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn an_unconfigured_repository_gets_an_empty_job_cache() {
    let host = Host::new("");
    host.add_job("job-1", "RUN-77");
    host.adapter.script("job-1", [Script::delivers()]);
    let running = host.start(1, DRAIN).await;
    pump!(host, ["job-1"], MINUTE, {
        host.fake.job_status("job-1") == Some("awaiting-deploy")
            && !host.workshop.discarded.lock().unwrap().is_empty()
    });
    running.stop().await;
    assert!(!host.state_dir().join("crate-seeds").exists());
    let seen = host.workshop.cache_seen.lock().unwrap().clone();
    let gates: Vec<&str> = seen.iter().map(|(gate, _)| *gate).collect();
    assert_eq!(gates, ["quick", "full"]);
    for (gate, files) in &seen {
        assert!(files.is_empty(), "{gate}: {files:?}");
    }
}

/// AC-2: with a crate seed, the first job cache and each reset before the verify and full
/// gates hold copies of the seed's crates (and only them: what the agent and the quick gate
/// planted is gone), and the seed is unchanged by anything written in the job's cache. AC-3:
/// the seed was filled once, by `cargo fetch --locked`, before prepare.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_seeded_repository_gets_the_seeds_crates_in_every_fresh_job_cache() {
    let (host, seed, log) = seeded_host(false);
    deliver_planting(&host).await;

    assert_eq!(std::fs::read_to_string(&log).unwrap(), "fetch --locked\n");
    let seed_files = files_under(&seed.join("cargo"));
    let crates = |root: &std::path::Path| -> Vec<PathBuf> {
        ["a-1.0.0.crate", "b-2.0.0.crate"]
            .iter()
            .map(|c| root.join("registry/cache").join(SEED_INDEX).join(c))
            .collect()
    };
    assert_eq!(seed_files, crates(&seed.join("cargo")));
    for file in &seed_files {
        let name = file.file_stem().unwrap().to_string_lossy().into_owned();
        assert_eq!(
            std::fs::read_to_string(file).unwrap(),
            format!("crate {name}")
        );
    }
    let events = host.workshop.events.lock().unwrap().clone();
    assert_eq!(
        events.iter().filter(|e| *e == "job_cache:job-1").count(),
        3,
        "{events:?}"
    );
    let cargo_home = host.workshop.home_root().join("job-1.cache/cargo");
    let seen = host.workshop.cache_seen.lock().unwrap().clone();
    let gates: Vec<&str> = seen.iter().map(|(gate, _)| *gate).collect();
    assert_eq!(gates, ["quick", "full"]);
    for (gate, files) in &seen {
        let mut files = files.clone();
        files.sort();
        assert_eq!(files, crates(&cargo_home), "{gate}");
    }
}

/// AC-5: a failed fill is a warning; the job goes on, every gate with an empty job cache.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_failed_seed_fill_leaves_the_job_cache_empty_and_the_job_goes_on() {
    let (host, seed, log) = seeded_host(true);
    deliver_planting(&host).await;
    assert_eq!(std::fs::read_to_string(&log).unwrap(), "fetch --locked\n");
    assert!(files_under(&seed.join("cargo")).is_empty());
    let seen = host.workshop.cache_seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    for (gate, files) in &seen {
        assert!(files.is_empty(), "{gate}: {files:?}");
    }
}
