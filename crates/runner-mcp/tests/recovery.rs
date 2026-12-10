//! AC-3 against the fake MCP server: claim tokens survive a restart in the 0600 state file; a
//! restarted runner fails each mid-run job with `OTHER: runner restarted`, fails a finished run's
//! claim with its kind, and resumes an `in_review` (or merged) job for watching.

mod common;

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use common::{REPO, dispatcher, minutes};
use savvagent_run_store::{Phase, RunStore};
use savvagent_runner_mcp::recover;
use savvagent_runner_mcp::testkit::FakeTower;
use time::OffsetDateTime;
use tokio::time::{Instant, sleep};

/// Creates `job`'s run and walks it to `to` along the phases a run takes.
fn run_to(store: &Path, job: &str, ticket: &str, to: Phase) {
    let store = RunStore::open(store);
    let run = store
        .create_run(job, ticket, OffsetDateTime::now_utc())
        .expect("run");
    let path = [
        Phase::Preparing,
        Phase::Working,
        Phase::Verifying,
        Phase::Delivering,
        Phase::InReview,
        Phase::Done,
    ];
    if matches!(to, Phase::Failed | Phase::Escalated) {
        run.set_phase(Phase::Preparing, OffsetDateTime::now_utc())
            .expect("phase");
        run.set_phase(to, OffsetDateTime::now_utc()).expect("phase");
        return;
    }
    for phase in path {
        run.set_phase(phase, OffsetDateTime::now_utc())
            .expect("phase");
        if phase == to {
            return;
        }
    }
}

fn phase_of(store: &Path, job: &str) -> Phase {
    RunStore::open(store)
        .run(job)
        .expect("run")
        .summary()
        .expect("summary")
        .current
}

#[tokio::test(start_paused = true)]
async fn a_restart_fails_mid_run_jobs_and_resumes_in_review_ones() {
    let fake = FakeTower::new();
    for (job, ticket) in [
        ("job-1", "RUN-1"),
        ("job-2", "RUN-2"),
        ("job-3", "RUN-3"),
        ("job-4", "RUN-4"),
        ("job-5", "RUN-5"),
    ] {
        fake.add_job(job, ticket, REPO);
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let state = tmp.path().join("state");
    let runs = tmp.path().join("runs");

    // The first runner claims five jobs and their runs reach different phases.
    let first = dispatcher(&fake, &state, &runs, 2).await;
    let mut tokens = Vec::new();
    for slot in [1, 2, 1, 2, 1] {
        let handle = first.next_claim(slot).await.expect("claims");
        tokens.push(fake.claim_of(&handle.job).expect("claimed").token);
    }
    run_to(&runs, "job-1", "RUN-1", Phase::Working);
    run_to(&runs, "job-2", "RUN-2", Phase::InReview);
    run_to(&runs, "job-3", "RUN-3", Phase::Escalated);
    // job-4 never got a run.
    run_to(&runs, "job-5", "RUN-5", Phase::Done);
    let file = first.state().file();
    assert_eq!(
        std::fs::metadata(&file).expect("stat").permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(first.state().records().len(), 5);
    first.shutdown().await; // the process stops: keeper gone, lock released

    sleep(minutes(30)).await; // 30 minutes of downtime: claims are half-way to expiry

    let second = dispatcher(&fake, &state, &runs, 2).await;
    let restarted_at = Instant::now();
    let report = recover(&second).await;

    let mut failed = report.failed.clone();
    failed.sort();
    assert_eq!(failed, ["job-1", "job-3", "job-4"]);
    assert!(report.dropped.is_empty(), "{:?}", report.dropped);
    assert_eq!(
        fake.failure_of("job-1"),
        Some(("OTHER".into(), "runner restarted".into()))
    );
    assert_eq!(
        fake.failure_of("job-4"),
        Some(("OTHER".into(), "runner restarted".into()))
    );
    assert_eq!(
        fake.failure_of("job-3"),
        Some((
            "BLOCKED_ON_HUMAN".into(),
            "runner restarted after the run escalated".into()
        ))
    );
    // Each fail_job carried the generation and the token persisted before the restart.
    for call in fake.calls_named("fail_job") {
        let job = call.args["job"].as_str().expect("job");
        let index: usize = job["job-".len()..].parse::<usize>().expect("n") - 1;
        assert_eq!(call.args["claimToken"], tokens[index].as_str());
        assert_eq!(call.args["expectedAttempts"], 1);
    }
    assert_eq!(phase_of(&runs, "job-1"), Phase::Failed);

    let mut resumed: Vec<(String, Phase)> = report
        .resumed
        .iter()
        .map(|(handle, phase)| (handle.job.clone(), *phase))
        .collect();
    resumed.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        resumed,
        [
            ("job-2".to_owned(), Phase::InReview),
            ("job-5".to_owned(), Phase::Done)
        ]
    );
    // Recovery never completes a job: after a merge that is the deliver step's hand-off.
    assert!(fake.calls_named("complete_job").is_empty());

    // Resumed claims were renewed at once (with the persisted token), then every 10 minutes.
    let renewals_of = |job: &str| -> Vec<u64> {
        fake.calls_named("renew_claim")
            .iter()
            .filter(|c| c.args["job"] == job && c.at >= restarted_at)
            .map(|c| c.at.duration_since(restarted_at).as_secs())
            .collect()
    };
    assert_eq!(renewals_of("job-2"), [0]);
    sleep(minutes(10) + std::time::Duration::from_secs(1)).await;
    assert_eq!(renewals_of("job-2"), [0, 600]);
    assert_eq!(renewals_of("job-5"), [0, 600]);
    let renewal = fake
        .calls_named("renew_claim")
        .into_iter()
        .find(|c| c.args["job"] == "job-2")
        .expect("renewed");
    assert_eq!(renewal.args["claimToken"], tokens[1].as_str());
    assert!(
        report
            .resumed
            .iter()
            .all(|(h, _)| h.lost.reason().is_none())
    );

    // Only the resumed claims are left in the state file, still 0600.
    let mut left: Vec<String> = second
        .state()
        .records()
        .into_iter()
        .map(|r| r.job)
        .collect();
    left.sort();
    assert_eq!(left, ["job-2", "job-5"]);
    assert_eq!(
        std::fs::metadata(&file).expect("stat").permissions().mode() & 0o777,
        0o600
    );
}

#[tokio::test(start_paused = true)]
async fn a_claim_lost_during_the_downtime_is_dropped() {
    let fake = FakeTower::new();
    fake.add_job("job-1", "RUN-1", REPO);
    let tmp = tempfile::tempdir().expect("tempdir");
    let state = tmp.path().join("state");
    let runs = tmp.path().join("runs");
    let first = dispatcher(&fake, &state, &runs, 1).await;
    first.next_claim(1).await.expect("claims");
    run_to(&runs, "job-1", "RUN-1", Phase::InReview);
    first.shutdown().await;

    fake.refuse_renewals("job-1", "not_claim_holder");
    let second = dispatcher(&fake, &state, &runs, 1).await;
    let report = recover(&second).await;
    assert!(report.resumed.is_empty());
    assert_eq!(report.dropped.len(), 1);
    assert_eq!(report.dropped[0].0, "job-1");
    assert!(second.state().records().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_second_runner_on_the_same_state_is_refused() {
    let fake = FakeTower::new();
    let tmp = tempfile::tempdir().expect("tempdir");
    let state = tmp.path().join("state");
    let _first = dispatcher(&fake, &state, &tmp.path().join("runs"), 1).await;
    assert!(matches!(
        savvagent_runner_mcp::state::StateDir::open(&state),
        Err(savvagent_runner_mcp::state::StateError::Locked(_))
    ));
}
