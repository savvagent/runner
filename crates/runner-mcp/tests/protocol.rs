//! AC-1 and AC-2 against the fake MCP server, in paused (virtual) time: slot identities, ready
//! then claim_jobs with a one-hour TTL, a renewal every 10 minutes carrying the claim's
//! generation and token, a refused renewal stopping the slot at once, and resolution with the
//! claim's guards.

mod common;

use std::os::unix::fs::PermissionsExt as _;
use std::sync::Arc;
use std::time::Duration;

use common::{REPO, dispatcher, minutes};
use savvagent_runner_mcp::keeper::RENEW_EVERY;
use savvagent_runner_mcp::testkit::FakeTower;
use savvagent_runner_mcp::{DispatchError, FailureKind, LostReason, Resolution};
use serde_json::json;
use tokio::time::{Instant, sleep, timeout};

#[tokio::test(start_paused = true)]
async fn slots_register_and_claim_with_a_one_hour_ttl() {
    let fake = FakeTower::new();
    fake.add_job("job-1", "RUN-1", REPO);
    let tmp = tempfile::tempdir().expect("tempdir");
    let d = dispatcher(
        &fake,
        &tmp.path().join("state"),
        &tmp.path().join("runs"),
        2,
    )
    .await;

    let registered: Vec<_> = fake
        .calls_named("register_agent")
        .into_iter()
        .map(|c| c.args)
        .collect();
    assert_eq!(
        registered,
        [
            json!({"name": "runner@host-a.1", "host": "host-a", "takeover": true}),
            json!({"name": "runner@host-a.2", "host": "host-a", "takeover": true}),
        ]
    );

    let handle = d.next_claim(1).await.expect("claims");
    assert_eq!(handle.job, "job-1");
    assert_eq!(handle.attempts, 1);
    assert_eq!(handle.ticket_ref.as_deref(), Some("RUN-1"));
    assert!(handle.context.is_some());
    // The repo it was claimed through, kept for a restart (RUN-11).
    assert_eq!(handle.repo.as_deref(), Some(REPO));
    assert_eq!(
        d.state().record("job-1").and_then(|r| r.repo).as_deref(),
        Some(REPO)
    );

    let tools: Vec<String> = fake.calls().into_iter().map(|c| c.tool).collect();
    assert_eq!(
        tools,
        ["register_agent", "register_agent", "ready", "claim_jobs"]
    );
    let ready = &fake.calls_named("ready")[0].args;
    assert_eq!(ready["repo"], REPO);
    let claim = &fake.calls_named("claim_jobs")[0].args;
    assert_eq!(claim["jobs"], json!(["job-1"]));
    assert_eq!(claim["ttl"], 3600);
    assert_eq!(claim["agent"], "runner@host-a/1");
    assert!(
        claim["agentToken"]
            .as_str()
            .is_some_and(|t| t.starts_with("sav_agt_"))
    );

    // The token is in the 0600 state file, and nowhere in the handle's Debug output.
    let token = fake.claim_of("job-1").expect("claimed").token;
    let record = d.state().record("job-1").expect("recorded");
    assert_eq!(record.claim_token.expose(), token);
    assert_eq!(record.attempts, 1);
    let mode = std::fs::metadata(d.state().file())
        .expect("stat")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    assert!(!format!("{handle:?}").contains(&token));
}

#[tokio::test(start_paused = true)]
async fn claims_are_renewed_every_ten_minutes_with_their_guards() {
    let fake = FakeTower::new();
    fake.add_job("job-1", "RUN-1", REPO);
    let tmp = tempfile::tempdir().expect("tempdir");
    let d = dispatcher(
        &fake,
        &tmp.path().join("state"),
        &tmp.path().join("runs"),
        1,
    )
    .await;
    let handle = d.next_claim(1).await.expect("claims");
    let claimed_at = Instant::now();
    let token = fake.claim_of("job-1").expect("claimed").token;

    sleep(minutes(30) + Duration::from_secs(1)).await;

    let renewals = fake.calls_named("renew_claim");
    assert_eq!(renewals.len(), 3);
    let offsets: Vec<u64> = renewals
        .iter()
        .map(|c| c.at.duration_since(claimed_at).as_secs())
        .collect();
    assert_eq!(offsets, [600, 1200, 1800]);
    for call in &renewals {
        assert_eq!(call.args["job"], "job-1");
        assert_eq!(call.args["expectedAttempts"], 1);
        assert_eq!(call.args["claimToken"], token.as_str());
        assert_eq!(call.args["ttl"], 3600);
        assert!(call.args["agentToken"].is_string());
    }
    // Two hours on, the claim is still alive.
    sleep(minutes(120)).await;
    let claim = fake.claim_of("job-1").expect("still claimed");
    assert!(claim.expires_at > Instant::now() + minutes(45));
    assert!(handle.lost.reason().is_none());
}

#[tokio::test(start_paused = true)]
async fn each_claim_keeps_its_own_ten_minute_schedule() {
    let fake = FakeTower::new();
    fake.add_job("job-1", "RUN-1", REPO);
    fake.add_job("job-2", "RUN-2", REPO);
    let tmp = tempfile::tempdir().expect("tempdir");
    let d = dispatcher(
        &fake,
        &tmp.path().join("state"),
        &tmp.path().join("runs"),
        2,
    )
    .await;
    let start = Instant::now();
    let _first = d.next_claim(1).await.expect("claims job-1");
    sleep(minutes(7)).await;
    let _second = d.next_claim(2).await.expect("claims job-2");

    sleep(minutes(13) + Duration::from_secs(1)).await;

    let at = |job: &str| -> Vec<u64> {
        fake.calls_named("renew_claim")
            .iter()
            .filter(|c| c.args["job"] == job)
            .map(|c| c.at.duration_since(start).as_secs())
            .collect()
    };
    assert_eq!(at("job-1"), [600, 1200]);
    assert_eq!(at("job-2"), [1020]);
}

#[tokio::test(start_paused = true)]
async fn a_refused_renewal_stops_the_slot_at_once_and_forgets_the_claim() {
    let fake = FakeTower::new();
    fake.add_job("job-1", "RUN-1", REPO);
    let tmp = tempfile::tempdir().expect("tempdir");
    let d = dispatcher(
        &fake,
        &tmp.path().join("state"),
        &tmp.path().join("runs"),
        1,
    )
    .await;
    let mut handle = d.next_claim(1).await.expect("claims");
    fake.refuse_renewals("job-1", "not_claim_holder");

    let claimed_at = Instant::now();
    let reason = timeout(RENEW_EVERY + Duration::from_secs(1), handle.lost.lost())
        .await
        .expect("fires at the first refused renewal");
    assert_eq!(claimed_at.elapsed(), RENEW_EVERY);
    assert!(
        matches!(&reason, LostReason::Refused { kind: Some(kind), .. } if kind == "not_claim_holder"),
        "{reason:?}"
    );
    assert!(d.state().record("job-1").is_none());
    assert!(d.keeper().held().is_empty());

    sleep(minutes(30)).await;
    assert_eq!(fake.attempts_named("renew_claim").len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_renewal_refused_for_another_reason_stops_the_slot_but_keeps_the_record() {
    let fake = FakeTower::new();
    fake.add_job("job-1", "RUN-1", REPO);
    let tmp = tempfile::tempdir().expect("tempdir");
    let d = dispatcher(
        &fake,
        &tmp.path().join("state"),
        &tmp.path().join("runs"),
        1,
    )
    .await;
    let mut handle = d.next_claim(1).await.expect("claims");
    fake.refuse_renewals("job-1", "invalid_agent_token");

    let reason = timeout(RENEW_EVERY + Duration::from_secs(1), handle.lost.lost())
        .await
        .expect("fires");
    assert!(matches!(reason, LostReason::Halted { .. }), "{reason:?}");
    assert!(d.state().record("job-1").is_some(), "kept for a restart");
}

#[tokio::test(start_paused = true)]
async fn fail_job_carries_the_generation_token_and_failure_kind() {
    let fake = FakeTower::new();
    fake.add_job("job-1", "RUN-1", REPO);
    let tmp = tempfile::tempdir().expect("tempdir");
    let d = dispatcher(
        &fake,
        &tmp.path().join("state"),
        &tmp.path().join("runs"),
        1,
    )
    .await;
    let handle = d.next_claim(1).await.expect("claims");
    let token = fake.claim_of("job-1").expect("claimed").token;

    d.resolve(
        &handle.job,
        Resolution::Fail {
            kind: FailureKind::GateFailed,
            error: "gate red".into(),
        },
    )
    .await
    .expect("fails the job");

    let call = &fake.calls_named("fail_job")[0].args;
    assert_eq!(
        call,
        &json!({
            "job": "job-1",
            "expectedAttempts": 1,
            "claimToken": token,
            "failureKind": "GATE_FAILED",
            "error": "gate red",
        })
    );
    assert_eq!(fake.job_status("job-1"), Some("failed"));
    assert!(d.state().record("job-1").is_none());
    sleep(minutes(30)).await;
    assert!(
        fake.attempts_named("renew_claim").is_empty(),
        "no renewal after resolving"
    );
}

#[tokio::test(start_paused = true)]
async fn repend_hands_the_job_back_with_only_its_token() {
    let fake = FakeTower::new();
    fake.add_job("job-1", "RUN-1", REPO);
    let tmp = tempfile::tempdir().expect("tempdir");
    let d = dispatcher(
        &fake,
        &tmp.path().join("state"),
        &tmp.path().join("runs"),
        1,
    )
    .await;
    let handle = d.next_claim(1).await.expect("claims");
    let token = fake.claim_of("job-1").expect("claimed").token;

    d.resolve(&handle.job, Resolution::Repend)
        .await
        .expect("re-pends the job");

    let call = &fake.calls_named("repend_job")[0].args;
    assert_eq!(call, &json!({"job": "job-1", "claimToken": token}));
    assert_eq!(fake.job_status("job-1"), Some("pending"));
    assert!(fake.failure_of("job-1").is_none());
    assert!(d.state().record("job-1").is_none());
    sleep(minutes(30)).await;
    assert!(
        fake.attempts_named("renew_claim").is_empty(),
        "no renewal after re-pending"
    );
}

#[tokio::test(start_paused = true)]
async fn a_dispatcher_that_stopped_claiming_claims_nothing_more() {
    let fake = FakeTower::new();
    let tmp = tempfile::tempdir().expect("tempdir");
    let d = Arc::new(
        dispatcher(
            &fake,
            &tmp.path().join("state"),
            &tmp.path().join("runs"),
            1,
        )
        .await,
    );
    // A slot waiting for work, with nothing ready.
    let waiting = tokio::spawn({
        let d = Arc::clone(&d);
        async move { d.next_claim(1).await }
    });
    sleep(Duration::from_secs(5)).await;
    assert!(!d.claiming_stopped());
    assert!(d.stop_claiming(), "the first call");
    assert!(!d.stop_claiming(), "only the first call says so");
    // It wakes from its idle wait at once, not at the next poll.
    let ended = timeout(Duration::from_secs(1), waiting)
        .await
        .expect("wakes")
        .expect("joins");
    assert!(
        matches!(ended, Err(DispatchError::ClaimingStopped)),
        "{ended:?}"
    );

    fake.add_job("job-1", "RUN-1", REPO);
    let again = d.next_claim(1).await;
    assert!(
        matches!(again, Err(DispatchError::ClaimingStopped)),
        "{again:?}"
    );
    assert!(fake.calls_named("claim_jobs").is_empty());
    assert_eq!(fake.job_status("job-1"), Some("pending"));
}

#[tokio::test(start_paused = true)]
async fn complete_job_carries_the_generation_and_token() {
    let fake = FakeTower::new();
    fake.add_job("job-1", "RUN-1", REPO);
    let tmp = tempfile::tempdir().expect("tempdir");
    let d = dispatcher(
        &fake,
        &tmp.path().join("state"),
        &tmp.path().join("runs"),
        1,
    )
    .await;
    let handle = d.next_claim(1).await.expect("claims");
    let token = fake.claim_of("job-1").expect("claimed").token;
    sleep(minutes(11)).await;

    d.resolve(
        &handle.job,
        Resolution::Complete {
            result: "merged".into(),
        },
    )
    .await
    .expect("completes");

    let call = &fake.calls_named("complete_job")[0].args;
    assert_eq!(
        call,
        &json!({"job": "job-1", "expectedAttempts": 1, "claimToken": token, "result": "merged"})
    );
    assert_eq!(fake.job_status("job-1"), Some("completed"));
    assert!(d.state().record("job-1").is_none());
}

#[tokio::test(start_paused = true)]
async fn a_refused_claim_moves_on_to_the_next_ready_job() {
    let fake = FakeTower::new();
    fake.add_job("job-1", "RUN-1", REPO);
    fake.add_job("job-2", "RUN-2", REPO);
    fake.refuse_claims("job-1", "already_claimed");
    let tmp = tempfile::tempdir().expect("tempdir");
    let d = dispatcher(
        &fake,
        &tmp.path().join("state"),
        &tmp.path().join("runs"),
        1,
    )
    .await;
    let handle = d.next_claim(1).await.expect("claims");
    assert_eq!(handle.job, "job-2");
}

/// The log lines a test's dispatcher writes, captured.
#[derive(Clone, Default)]
struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("log lock").extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Captured {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().expect("log lock")).into_owned()
    }
}

/// A `claim_jobs` refused `job_held` (the job was held after `ready` listed it) is no
/// work: the dispatcher logs it once, never fails or backs off for it, polls on at the idle
/// pace and claims the job once a person releases the hold.
#[tokio::test(start_paused = true)]
async fn a_held_job_is_no_work_logged_once_not_an_error() {
    let log = Captured::default();
    let _guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer({
                let log = log.clone();
                move || log.clone()
            })
            .finish(),
    );
    let fake = FakeTower::new();
    fake.add_job("job-1", "RUN-1", REPO);
    fake.refuse_claims("job-1", "job_held");
    let tmp = tempfile::tempdir().expect("tempdir");
    let d = Arc::new(
        dispatcher(
            &fake,
            &tmp.path().join("state"),
            &tmp.path().join("runs"),
            1,
        )
        .await,
    );
    let waiting = tokio::spawn({
        let d = Arc::clone(&d);
        async move { d.next_claim(1).await }
    });
    // Three idle polls' worth: each round asks again, a minute apart (not the 5 s backoff).
    sleep(minutes(3) + Duration::from_secs(1)).await;
    assert!(!waiting.is_finished(), "a held job is not an error");
    let claims = fake.attempts_named("claim_jobs");
    assert_eq!(claims.len(), 4, "one claim per idle poll");
    for pair in claims.windows(2) {
        assert_eq!(pair[1].at - pair[0].at, Duration::from_secs(60));
    }
    let text = log.text();
    assert_eq!(text.matches("job is held").count(), 1, "{text}");
    assert!(!text.contains("backing off"), "{text}");
    assert!(!text.contains("claim refused"), "{text}");

    // Released, it is claimed at the next poll.
    fake.allow_claims("job-1");
    let handle = timeout(minutes(2), waiting)
        .await
        .expect("claims once released")
        .expect("joins")
        .expect("claims");
    assert_eq!(handle.job, "job-1");
}

/// The fake Tower's `ready` omits a held job (SVC-310), and `claim_jobs` refuses it `job_held`,
/// so a held job and a ready one: the ready one is claimed, the held one never asked for.
#[tokio::test(start_paused = true)]
async fn ready_omits_a_held_job() {
    let fake = FakeTower::new();
    fake.add_job("job-1", "RUN-1", REPO);
    fake.add_job("job-2", "RUN-2", REPO);
    fake.hold_job("job-1", "Untriaged runner follow-up");
    let tmp = tempfile::tempdir().expect("tempdir");
    let d = dispatcher(
        &fake,
        &tmp.path().join("state"),
        &tmp.path().join("runs"),
        1,
    )
    .await;
    let handle = d.next_claim(1).await.expect("claims");
    assert_eq!(handle.job, "job-2");
    let claimed: Vec<_> = fake
        .calls_named("claim_jobs")
        .into_iter()
        .map(|c| c.args["jobs"].clone())
        .collect();
    assert_eq!(claimed, [json!(["job-2"])]);
    assert_eq!(fake.job_status("job-1"), Some("pending"));
    assert_eq!(
        fake.hold_of("job-1").as_deref(),
        Some("Untriaged runner follow-up")
    );
}

#[tokio::test(start_paused = true)]
async fn a_claim_without_a_token_is_failed_not_kept() {
    let fake = FakeTower::new();
    fake.add_job("job-1", "RUN-1", REPO);
    fake.add_job("job-2", "RUN-2", REPO);
    fake.omit_claim_token("job-1");
    let tmp = tempfile::tempdir().expect("tempdir");
    let d = dispatcher(
        &fake,
        &tmp.path().join("state"),
        &tmp.path().join("runs"),
        1,
    )
    .await;
    let started = Instant::now();
    let handle = d.next_claim(1).await.expect("claims");
    assert_eq!(handle.job, "job-2");
    assert_eq!(
        fake.failure_of("job-1"),
        Some(("OTHER".into(), "claim returned no token".into()))
    );
    assert!(d.state().record("job-1").is_none());
    // A tokenless claim ends the round: job-2 waits for the next poll, so a server that stops
    // minting tokens can't make the runner claim and fail the whole backlog at once.
    assert!(started.elapsed() >= Duration::from_secs(60));
}

#[tokio::test(start_paused = true)]
async fn a_claim_refused_for_the_caller_is_an_error_not_a_skip() {
    let fake = FakeTower::new();
    fake.add_job("job-1", "RUN-1", REPO);
    fake.add_job("job-2", "RUN-2", REPO);
    fake.refuse_claims("job-1", "insufficient_scope");
    let tmp = tempfile::tempdir().expect("tempdir");
    let d = dispatcher(
        &fake,
        &tmp.path().join("state"),
        &tmp.path().join("runs"),
        1,
    )
    .await;
    let err = timeout(minutes(5), d.next_claim(1))
        .await
        .expect("answers at once")
        .expect_err("a scope refusal is the caller's to fix");
    assert!(err.to_string().contains("insufficient_scope"), "{err}");
    assert_eq!(fake.calls_named("claim_jobs").len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_rotated_claim_token_is_saved_and_used_from_then_on() {
    let fake = FakeTower::new();
    fake.add_job("job-1", "RUN-1", REPO);
    fake.rotate_tokens_on_renew();
    let tmp = tempfile::tempdir().expect("tempdir");
    let d = dispatcher(
        &fake,
        &tmp.path().join("state"),
        &tmp.path().join("runs"),
        1,
    )
    .await;
    let handle = d.next_claim(1).await.expect("claims");
    let first = fake.claim_of("job-1").expect("claimed").token;

    sleep(RENEW_EVERY + Duration::from_secs(1)).await;
    let rotated = fake.claim_of("job-1").expect("claimed").token;
    assert_ne!(rotated, first);
    let record = d.state().record("job-1").expect("still recorded");
    assert_eq!(record.claim_token.expose(), rotated);
    let file = std::fs::read_to_string(d.state().file()).expect("state file");
    assert!(file.contains(&rotated) && !file.contains(&first));

    // The next renewal and the resolution carry the new token (the fake refuses the old one).
    sleep(RENEW_EVERY).await;
    let renewals = fake.calls_named("renew_claim");
    assert_eq!(renewals[1].args["claimToken"], rotated.as_str());
    assert!(handle.lost.reason().is_none());
    d.resolve(
        "job-1",
        Resolution::Complete {
            result: "done".into(),
        },
    )
    .await
    .expect("completes with the rotated token");
    assert_eq!(fake.job_status("job-1"), Some("completed"));
}

#[tokio::test(start_paused = true)]
async fn run_files_never_hold_a_claim_or_agent_token() {
    let fake = FakeTower::new();
    fake.add_job("job-1", "RUN-1", REPO);
    let tmp = tempfile::tempdir().expect("tempdir");
    let d = dispatcher(
        &fake,
        &tmp.path().join("state"),
        &tmp.path().join("runs"),
        1,
    )
    .await;
    let handle = d.next_claim(1).await.expect("claims");
    let claim_token = fake.claim_of("job-1").expect("claimed").token;
    let agent_token = d.identities()[0].agent_token.expose().to_owned();

    let run = d
        .store()
        .create_run(&handle.job, "RUN-1", time::OffsetDateTime::now_utc())
        .expect("run");
    run.append_event(&json!({"text": format!("{claim_token} and {agent_token}")}))
        .expect("event");
    let events = String::from_utf8(run.events().expect("events")).expect("utf-8");
    assert!(!events.contains(&claim_token), "{events}");
    assert!(!events.contains(&agent_token), "{events}");
}

#[tokio::test(start_paused = true)]
async fn resolve_waits_out_an_outage_and_a_refusal_forgets_the_claim() {
    let fake = FakeTower::new();
    fake.add_job("job-1", "RUN-1", REPO);
    fake.add_job("job-2", "RUN-2", REPO);
    let tmp = tempfile::tempdir().expect("tempdir");
    let d = std::sync::Arc::new(
        dispatcher(
            &fake,
            &tmp.path().join("state"),
            &tmp.path().join("runs"),
            1,
        )
        .await,
    );
    let first = d.next_claim(1).await.expect("claims job-1");
    let second = d.next_claim(1).await.expect("claims job-2");

    fake.set_reachable(false);
    let resolving = {
        let d = std::sync::Arc::clone(&d);
        let job = first.job.clone();
        tokio::spawn(async move {
            d.resolve(
                &job,
                Resolution::Fail {
                    kind: FailureKind::Other,
                    error: "x".into(),
                },
            )
            .await
        })
    };
    sleep(minutes(2)).await;
    assert!(!resolving.is_finished());
    fake.set_reachable(true);
    resolving
        .await
        .expect("joins")
        .expect("resolved once reachable");
    assert_eq!(fake.job_status("job-1"), Some("failed"));
    assert!(fake.attempts_named("fail_job").len() > 1);

    // Someone else's now: the refusal is returned, the record dropped, renewals stop.
    fake.refuse_finishes("job-2", "not_claim_holder");
    let err = d
        .resolve(
            &second.job,
            Resolution::Complete {
                result: "done".into(),
            },
        )
        .await
        .expect_err("refused");
    assert!(err.to_string().contains("not_claim_holder"), "{err}");
    assert!(d.state().record("job-2").is_none());
    assert!(d.keeper().held().is_empty());
}

/// RUN-34: `init` reads the token's scopes and resolves the checkout's remote.
#[tokio::test]
async fn whoami_and_resolve_repo_answer_through_the_api() {
    use savvagent_runner_mcp::{McpClient, TowerApi};
    let fake = FakeTower::new();
    let api = TowerApi::new(McpClient::new(fake.transport()));
    let info = api.whoami().await.expect("whoami");
    assert!(
        info.missing(&savvagent_runner_mcp::oauth::SCOPES)
            .is_empty()
    );
    fake.set_scopes(&["jobs:read", "messages"]);
    let info = api.whoami().await.expect("whoami");
    assert_eq!(
        info.missing(&savvagent_runner_mcp::oauth::SCOPES),
        ["jobs:write", "repos:read", "tracker:read", "tracker:write"]
    );

    fake.register_repo("https://github.com/savvagent/runner.git", "runner", "main");
    let repo = api
        .resolve_repo("https://github.com/savvagent/runner.git")
        .await
        .expect("resolves");
    assert_eq!(repo.slug, "runner");
    assert_eq!(repo.default_branch, "main");
    let err = api
        .resolve_repo("https://github.com/savvagent/other.git")
        .await
        .expect_err("unregistered");
    assert_eq!(err.kind(), Some("repo_not_found"), "{err}");
}

/// A paused repository is not claimed from (its jobs stay pending, no `ready` is even asked)
/// while another still is; the pause ends when it runs out or is lifted.
#[tokio::test(start_paused = true)]
async fn a_paused_repository_is_skipped_until_its_pause_ends() {
    let fake = FakeTower::new();
    fake.add_job("job-1", "RUN-1", REPO);
    fake.add_job("job-2", "OTHER-1", "other");
    fake.add_job("job-3", "RUN-2", REPO);
    let tmp = tempfile::tempdir().expect("tempdir");
    let api = Arc::new(savvagent_runner_mcp::TowerApi::new(
        savvagent_runner_mcp::McpClient::new(fake.transport()),
    ));
    let d = savvagent_runner_mcp::Dispatcher::start(
        api,
        savvagent_runner_mcp::DispatchConfig {
            repos: vec![REPO.into(), "other".into()],
            slots: 1,
            host: common::HOST.into(),
            name_prefix: "runner".into(),
        },
        common::open_state(&tmp.path().join("state")),
        savvagent_run_store::RunStore::open(tmp.path().join("runs")),
    )
    .await
    .expect("dispatcher starts");

    d.pause_repo(REPO, Instant::now() + minutes(30));
    assert!(d.repo_paused(REPO));
    assert!(!d.repo_paused("other"));
    let handle = d.next_claim(1).await.expect("claims");
    assert_eq!(handle.job, "job-2", "the other repository is claimed from");
    let readies: Vec<String> = fake
        .calls_named("ready")
        .iter()
        .map(|c| c.args["repo"].as_str().unwrap_or_default().to_owned())
        .collect();
    assert!(!readies.iter().any(|r| r == REPO), "{readies:?}");

    // Nothing else is claimable while it is paused.
    let waiting = timeout(minutes(20), d.next_claim(1)).await;
    assert!(waiting.is_err(), "still paused");
    assert_eq!(fake.job_status("job-1"), Some("pending"));

    // The pause runs out after its 30 minutes.
    let next = timeout(minutes(15), d.next_claim(1))
        .await
        .expect("claims once the pause ran out")
        .expect("claims");
    assert_eq!(next.job, "job-1");
    assert!(!d.repo_paused(REPO));

    // Lifted early.
    d.pause_repo(REPO, Instant::now() + minutes(600));
    assert!(d.resume_repo(REPO));
    assert!(!d.resume_repo(REPO), "only once");
    let last = timeout(minutes(1), d.next_claim(1))
        .await
        .expect("claims at once")
        .expect("claims");
    assert_eq!(last.job, "job-3");
}
