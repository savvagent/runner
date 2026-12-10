//! RUN-10: a merged job is handed on with `await_deploy` or `close_issue` under the claim's
//! token, after which the keeper renews nothing and the state file forgets the claim.

mod common;

use common::{REPO, dispatcher, minutes};
use savvagent_runner_mcp::testkit::FakeTower;
use savvagent_runner_mcp::{DispatchError, HandOff};
use tokio::time::sleep;

#[tokio::test(start_paused = true)]
async fn await_deploy_moves_the_job_and_releases_the_claim() {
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
    let _handle = d.next_claim(1).await.expect("claims");
    let token = fake.claim_of("job-1").expect("claimed").token;
    assert_eq!(d.claim("job-1").expect("held").claim_token.expose(), token);

    d.hand_off("job-1", "RUN-1", HandOff::AwaitDeploy)
        .await
        .expect("handed off");

    let call = &fake.calls_named("await_deploy")[0].args;
    assert_eq!(call["key"], "RUN-1");
    assert_eq!(call["claim_token"], token.as_str());
    assert_eq!(fake.job_status("job-1"), Some("awaiting-deploy"));
    assert!(d.keeper().held().is_empty());
    assert!(d.state().record("job-1").is_none());
    assert!(d.claim("job-1").is_none());

    // Nothing renews the claim afterwards.
    let renewals = fake.calls_named("renew_claim").len();
    sleep(minutes(30)).await;
    assert_eq!(fake.calls_named("renew_claim").len(), renewals);
    // And nothing ever confirms a merge SHA: the forge does.
    assert!(fake.attempts_named("confirm_merge_sha").is_empty());
}

#[tokio::test(start_paused = true)]
async fn close_completes_the_job() {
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
    let _handle = d.next_claim(1).await.expect("claims");

    d.hand_off("job-1", "RUN-1", HandOff::Close)
        .await
        .expect("closed");
    assert_eq!(fake.job_status("job-1"), Some("completed"));
    assert!(d.keeper().held().is_empty());
    assert!(d.state().record("job-1").is_none());
}

#[tokio::test(start_paused = true)]
async fn a_hand_off_without_a_claim_is_refused() {
    let fake = FakeTower::new();
    let tmp = tempfile::tempdir().expect("tempdir");
    let d = dispatcher(
        &fake,
        &tmp.path().join("state"),
        &tmp.path().join("runs"),
        1,
    )
    .await;
    let err = d
        .hand_off("job-9", "RUN-9", HandOff::AwaitDeploy)
        .await
        .expect_err("refused");
    assert!(matches!(err, DispatchError::NotHeld(_)), "{err:?}");
    assert!(fake.calls_named("await_deploy").is_empty());
}
