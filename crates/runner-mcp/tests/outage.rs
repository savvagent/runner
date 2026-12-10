//! AC-4 against the fake MCP server in paused time: while the endpoint is unreachable, dispatch
//! backs off, and renewals retry until it returns; a claim survives an outage shorter than its
//! TTL and is reported lost after a longer one.

mod common;

use std::sync::Arc;

use common::{REPO, dispatcher, gaps, minutes};
use savvagent_runner_mcp::LostReason;
use savvagent_runner_mcp::testkit::FakeTower;
use tokio::time::{Instant, sleep, timeout};

#[tokio::test(start_paused = true)]
async fn dispatch_backs_off_while_the_endpoint_is_unreachable() {
    let fake = FakeTower::new();
    fake.add_job("job-1", "RUN-1", REPO);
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
    fake.set_reachable(false);

    let claiming = {
        let d = Arc::clone(&d);
        tokio::spawn(async move { d.next_claim(1).await })
    };
    sleep(minutes(20)).await;
    assert!(!claiming.is_finished());
    let tries = fake.attempts_named("ready");
    assert!(tries.iter().all(|c| !c.reached));
    assert_eq!(gaps(&tries), [5, 10, 20, 40, 80, 160, 300, 300]);

    fake.set_reachable(true);
    let handle = timeout(minutes(6), claiming)
        .await
        .expect("claims once reachable")
        .expect("joins")
        .expect("claims");
    assert_eq!(handle.job, "job-1");
}

#[tokio::test(start_paused = true)]
async fn renewals_retry_through_an_outage_and_keep_the_claim() {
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
    let start = Instant::now();

    sleep(minutes(9)).await;
    fake.set_reachable(false);
    sleep(minutes(26)).await; // down from minute 9 to minute 35
    let failed: Vec<u64> = fake
        .attempts_named("renew_claim")
        .iter()
        .map(|c| c.at.duration_since(start).as_secs())
        .collect();
    assert_eq!(&failed[..4], [600, 615, 645, 705], "15 s doubling");
    assert!(
        gaps(&fake.attempts_named("renew_claim"))
            .iter()
            .all(|g| *g <= 120)
    );
    fake.set_reachable(true);
    sleep(minutes(3)).await;

    let renewed = fake.calls_named("renew_claim");
    assert_eq!(renewed.len(), 1, "one renewal once it is back");
    let back_at = renewed[0].at.duration_since(start).as_secs();
    assert!((2100..=2220).contains(&back_at), "{back_at}");
    assert!(handle.lost.reason().is_none());
    assert!(fake.claim_of("job-1").expect("claimed").expires_at > Instant::now() + minutes(50));
    assert!(d.state().record("job-1").is_some());

    // Back on the 10-minute schedule from the successful renewal.
    sleep(minutes(10)).await;
    let renewed = fake.calls_named("renew_claim");
    assert_eq!(renewed.len(), 2);
    assert_eq!(renewed[1].at.duration_since(renewed[0].at), minutes(10));
}

#[tokio::test(start_paused = true)]
async fn an_outage_longer_than_the_ttl_loses_the_claim_but_keeps_its_record() {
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
    let start = Instant::now();
    fake.set_reachable(false);

    let reason = timeout(minutes(61), handle.lost.lost())
        .await
        .expect("lost within the TTL");
    assert_eq!(reason, LostReason::Expired);
    assert_eq!(start.elapsed(), minutes(60));
    // Kept: the slot can still fail the job with its token once the endpoint is back.
    assert!(d.state().record("job-1").is_some());
}
