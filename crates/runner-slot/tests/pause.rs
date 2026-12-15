//! A prepare failure that is the repository's (no or an invalid `runner.toml` on trunk, a red
//! baseline, a failing bootstrap) hands the job back and pauses the repository until its trunk
//! moves or a back-off passes; a job's own prepare failure still fails the job. End to end
//! against the fake Tower, a real git remote and paused time.

#![allow(clippy::unwrap_used)]

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use savvagent_run_store::Phase;
use savvagent_runner_slot::{PAUSE_INITIAL, TRUNK_POLL};

const DRAIN: Duration = Duration::from_millis(300);

macro_rules! pump {
    ($host:expr, $jobs:expr, $step:expr, $done:expr) => {
        pump_until($step, || $done, || $host.describe(&$jobs)).await
    };
}

/// Every event logged on this thread while the guard lives (the tests run the runtime on one
/// thread, so every task's events are seen).
fn capture_logs() -> (Arc<Mutex<Vec<u8>>>, tracing::subscriber::DefaultGuard) {
    #[derive(Clone)]
    struct Sink(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Sink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let logs = Arc::<Mutex<Vec<u8>>>::default();
    let sink = Sink(Arc::clone(&logs));
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .with_writer(move || sink.clone())
        .finish();
    (logs, tracing::subscriber::set_default(subscriber))
}

fn logged(logs: &Arc<Mutex<Vec<u8>>>) -> String {
    String::from_utf8(logs.lock().unwrap().clone()).unwrap()
}

/// The lines that log a pause.
fn pause_lines(log: &str) -> Vec<String> {
    log.lines()
        .filter(|line| line.contains("pausing claims from the repository"))
        .map(str::to_owned)
        .collect()
}

fn claimed_jobs(host: &Host) -> Vec<String> {
    host.fake
        .calls_named("claim_jobs")
        .iter()
        .map(|c| c.args["jobs"][0].as_str().unwrap().to_owned())
        .collect()
}

fn repends(host: &Host) -> usize {
    host.fake.calls_named("repend_job").len()
}

/// Lets `minutes` of paused time pass while the runner runs.
async fn idle_for(host: &Host, jobs: &[&str], minutes: u64) {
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

/// Waits until the runner is past its startup checks: its slots ask Tower for work.
async fn started_polling(host: &Host) {
    pump_until(
        SECOND,
        || !host.fake.calls_named("ready").is_empty(),
        || "the runner never asked for work".to_owned(),
    )
    .await;
}

fn minutes(d: Duration) -> u64 {
    d.as_secs() / 60
}

/// Starts a two-slot runner on a good trunk (so the startup check passes), then breaks the
/// trunk with `toml` (`runner.toml` removed when none) and adds two jobs. The first job claimed
/// is handed back, no job fails, and no slot claims from the repository again (for less than
/// the back-off) until the trunk is fixed, when the jobs are claimed again. One line logs the
/// pause, naming the repository, `cause` and the broken commit.
async fn a_trunk_broken_after_start_pauses_claims(toml: Option<&str>, cause: &str) {
    let (logs, _guard) = capture_logs();
    let host = Host::new("");
    let running = host.start(2, DRAIN).await;
    let jobs = ["job-1", "job-2"];
    started_polling(&host).await;
    let broken = host.repos.change_trunk(toml);
    host.add_job("job-1", "RUN-1");
    host.add_job("job-2", "RUN-2");
    host.adapter.script("job-1", [Script::delivers()]);
    host.adapter.script("job-2", [Script::delivers()]);

    // Both slots may have claimed in the same poll, before either job failed: each is handed
    // back. After that no slot claims from the repository.
    pump!(
        host,
        jobs,
        SECOND,
        repends(&host) >= 1 && repends(&host) == claimed_jobs(&host).len()
    );
    let claimed = claimed_jobs(&host);
    idle_for(&host, &jobs, minutes(PAUSE_INITIAL) - 5).await;

    assert!(host.fake.calls_named("fail_job").is_empty());
    assert_eq!(claimed_jobs(&host), claimed, "nothing more is claimed");
    assert_eq!(
        repends(&host),
        claimed.len(),
        "every claimed job is handed back"
    );
    for job in jobs {
        assert_eq!(host.fake.job_status(job), Some("pending"), "{job}");
        assert_eq!(host.fake.failure_of(job), None);
    }
    for job in &claimed {
        assert_eq!(host.phase(job), Phase::Failed);
        assert!(!host.agent_started(job), "no agent ran");
    }
    let log = logged(&logs);
    let lines = pause_lines(&log);
    assert_eq!(lines.len(), 1, "{log}");
    assert!(lines[0].contains(REPO), "{}", lines[0]);
    assert!(lines[0].contains(cause), "{}", lines[0]);
    assert!(lines[0].contains(&broken), "{}", lines[0]);

    // Fixed on trunk: within a trunk poll the jobs are claimed again.
    host.repos.change_trunk(Some(&runner_toml("")));
    idle_for(&host, &jobs, minutes(TRUNK_POLL) + 1).await;
    pump!(
        host,
        jobs,
        SECOND,
        host.agent_started("job-1") && host.agent_started("job-2")
    );
    running.stop().await;
    for job in &claimed {
        assert!(
            !host
                .fake
                .calls_named("fail_job")
                .iter()
                .any(|c| c.args["job"] == job.as_str()),
            "the handed-back job {job} is not failed"
        );
    }
}

/// AC-1: a trunk with no `.savvagent/runner.toml`.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_trunk_without_runner_toml_hands_the_job_back_and_pauses_the_repository() {
    a_trunk_broken_after_start_pauses_claims(None, "runner.toml missing or invalid").await;
}

/// AC-2: a trunk with an invalid `runner.toml`.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn an_invalid_runner_toml_hands_the_job_back_and_pauses_the_repository() {
    a_trunk_broken_after_start_pauses_claims(
        Some("[gate]\nquick = 3\n"),
        "runner.toml missing or invalid",
    )
    .await;
}

/// AC-2: a red baseline on the base commit. The trunk never moves here, so the pause lasts its
/// back-off: then one job is claimed again and, still red, handed back with a pause twice as
/// long. No job fails and no job is claimed faster than the back-off.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_red_baseline_hands_the_job_back_and_claims_again_only_after_the_back_off() {
    let (logs, _guard) = capture_logs();
    let host = Host::new("");
    host.workshop
        .prepare_faults
        .lock()
        .unwrap()
        .extend([PrepareFault::BaselineRed; 3]);
    host.add_job("job-1", "RUN-1");
    let jobs = ["job-1"];
    let running = host.start(1, DRAIN).await;
    pump!(host, jobs, SECOND, repends(&host) == 1);
    idle_for(&host, &jobs, minutes(PAUSE_INITIAL) - 3).await;
    assert_eq!(claimed_jobs(&host).len(), 1, "not before the back-off");

    idle_for(&host, &jobs, 6).await;
    pump!(host, jobs, SECOND, repends(&host) == 2);
    idle_for(&host, &jobs, minutes(PAUSE_INITIAL * 2) - 3).await;
    assert_eq!(
        claimed_jobs(&host).len(),
        2,
        "the second pause is twice as long"
    );
    running.stop().await;

    assert!(host.fake.calls_named("fail_job").is_empty());
    assert_eq!(host.fake.job_status("job-1"), Some("pending"));
    let log = logged(&logs);
    let lines = pause_lines(&log);
    assert_eq!(lines.len(), 2, "{log}");
    assert!(
        lines
            .iter()
            .all(|l| l.contains("baseline red") && l.contains(&host.repos.base))
    );
    let notes = host.notes("RUN-1");
    assert_eq!(
        notes.last().map(String::as_str),
        Some("runner: failed: main is red; the job is handed back and the repository paused"),
        "{notes:?}"
    );
}

/// A failing bootstrap is the repository's too.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_failing_bootstrap_hands_the_job_back() {
    let host = Host::new("");
    host.workshop
        .prepare_faults
        .lock()
        .unwrap()
        .push_back(PrepareFault::Bootstrap);
    host.add_job("job-1", "RUN-1");
    let jobs = ["job-1"];
    let running = host.start(1, DRAIN).await;
    pump!(host, jobs, SECOND, repends(&host) == 1);
    idle_for(&host, &jobs, 5).await;
    running.stop().await;
    assert!(host.fake.calls_named("fail_job").is_empty());
    assert_eq!(claimed_jobs(&host), ["job-1"]);
    assert_eq!(host.fake.job_status("job-1"), Some("pending"));
}

/// AC-3: a prepare failure that is the job's own (its branch already exists) still fails the
/// job as before, and pauses nothing: the next job is claimed at once.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_jobs_own_prepare_failure_still_fails_it() {
    let host = Host::new("");
    host.workshop
        .prepare_faults
        .lock()
        .unwrap()
        .push_back(PrepareFault::BranchTaken);
    host.add_job("job-1", "RUN-1");
    host.add_job("job-2", "RUN-2");
    host.adapter.script("job-2", [Script::delivers()]);
    let jobs = ["job-1", "job-2"];
    let running = host.start(1, DRAIN).await;
    pump!(host, jobs, SECOND, host.agent_started("job-2"));
    running.stop().await;

    assert_eq!(
        host.fake.failure_of("job-1"),
        Some(("TOOL_ERROR".to_owned(), "runner error: prepare".to_owned()))
    );
    assert_eq!(repends(&host), 0);
    assert_eq!(host.phase("job-1"), Phase::Failed);
    host.assert_resolved_once("job-1", "RUN-1");
    host.assert_notes("job-1", "RUN-1");
}

/// AC-4: with several repositories (`run --all`), one paused does not stop the others' claims.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_paused_repository_does_not_stop_the_others() {
    let host = Host::new("");
    let other = Repos::new(&host.tmp.path().join("other"), &runner_toml(""));
    let running = host.start_all(1, DRAIN, &[("other", &other)]).await;
    let jobs = ["job-1", "job-2", "job-3"];
    started_polling(&host).await;
    host.repos.change_trunk(None);
    // The broken repository's jobs come first in the claim order.
    host.add_job("job-1", "RUN-1");
    host.add_job("job-2", "RUN-2");
    host.add_job_in("other", "job-3", "OTH-1");
    host.adapter.script("job-3", [Script::delivers()]);
    pump!(host, jobs, SECOND, host.agent_started("job-3"));
    idle_for(&host, &jobs, 5).await;
    running.stop().await;

    assert_eq!(repends(&host), 1);
    assert!(host.fake.calls_named("fail_job").is_empty());
    let claimed = claimed_jobs(&host);
    assert_eq!(claimed.len(), 2, "{claimed:?}");
    assert_eq!(claimed[1], "job-3");
    assert_eq!(host.fake.job_status("job-1"), Some("pending"));
    assert_eq!(host.fake.job_status("job-2"), Some("pending"));
}

/// AC-5: a trunk whose `runner.toml` is invalid when the runner starts is reported before any
/// claim, naming the repository and the commit, and none of its jobs is claimed.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn an_invalid_runner_toml_on_trunk_is_reported_at_start_and_nothing_is_claimed() {
    let (logs, _guard) = capture_logs();
    let host = Host::new("");
    let broken = host.repos.change_trunk(Some("[gate]\nquick = 3\n"));
    host.add_job("job-1", "RUN-1");
    let jobs = ["job-1"];
    let running = host.start(1, DRAIN).await;
    pump!(
        host,
        jobs,
        SECOND,
        logged(&logs).contains("runner.toml on trunk is missing or invalid")
    );
    idle_for(&host, &jobs, 10).await;
    running.stop().await;

    assert!(claimed_jobs(&host).is_empty());
    assert_eq!(host.fake.job_status("job-1"), Some("pending"));
    let log = logged(&logs);
    let reported: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("runner.toml on trunk is missing or invalid"))
        .collect();
    assert_eq!(reported.len(), 1, "{log}");
    assert!(
        reported[0].contains(REPO) && reported[0].contains(&broken),
        "{}",
        reported[0]
    );
    let lines = pause_lines(&log);
    assert_eq!(lines.len(), 1, "{log}");
    assert!(lines[0].contains(&broken), "{}", lines[0]);
}
