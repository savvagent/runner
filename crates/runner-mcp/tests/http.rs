//! The client over real HTTP against the fake served on 127.0.0.1: the wire format, the bearer
//! header, JSON and SSE answers, and how transport failures are classified.

use std::sync::Arc;

use savvagent_runner_mcp::testkit::FakeTower;
use savvagent_runner_mcp::{HttpTransport, McpClient, McpError, Secret, TowerApi};

const TOKEN: &str = "sav_api_test-token-0123456789";

fn api(endpoint: &str, token: &str) -> TowerApi {
    let transport = HttpTransport::new(endpoint, Secret::new(token)).expect("endpoint");
    TowerApi::new(McpClient::new(Arc::new(transport)))
}

#[tokio::test]
async fn register_and_claim_over_http() {
    let fake = FakeTower::new();
    fake.add_job("job-1", "RUN-1", "runner");
    let (addr, _server) = fake.serve_http(TOKEN).await.expect("serves");
    let api = api(&format!("http://{addr}/mcp"), TOKEN);

    let agent = api
        .register_agent("runner@host.1", "host", false)
        .await
        .expect("registers");
    assert_eq!(agent.name, "runner@host.1");
    let ready = api
        .ready("runner", &agent.agent_token)
        .await
        .expect("ready");
    assert_eq!(ready.len(), 1);
    let claimed = api
        .claim_jobs(&["job-1"], 3600, "runner@host.1", &agent.agent_token)
        .await
        .expect("claims");
    assert_eq!(claimed[0].job.id, "job-1");
    assert_eq!(claimed[0].job.attempts, 1);
    assert!(claimed[0].claim_token.is_some());
    assert!(claimed[0].context.is_some());
}

#[tokio::test]
async fn sse_answers_decode_like_json_ones() {
    let fake = FakeTower::new();
    fake.answer_as_sse(true);
    let (addr, _server) = fake.serve_http(TOKEN).await.expect("serves");
    let agent = api(&format!("http://{addr}/mcp"), TOKEN)
        .register_agent("runner@host.2", "host", false)
        .await
        .expect("registers over SSE");
    assert_eq!(agent.name, "runner@host.2");
}

#[tokio::test]
async fn a_wrong_token_is_unauthorized_and_says_nothing_of_the_token() {
    let fake = FakeTower::new();
    let (addr, _server) = fake.serve_http(TOKEN).await.expect("serves");
    let wrong = "sav_api_wrong-token-9876543210";
    let err = api(&format!("http://{addr}/mcp"), wrong)
        .register_agent("runner@host.1", "host", false)
        .await
        .expect_err("refused");
    assert_eq!(err, McpError::Unauthorized(401));
    assert!(!err.is_transient());
    assert!(!err.to_string().contains(wrong));
    assert!(!format!("{err:?}").contains(wrong));
}

#[tokio::test]
async fn an_unreachable_endpoint_is_transient_and_names_no_token() {
    // Bind and drop a listener to get a port nothing listens on.
    let port = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("binds")
        .local_addr()
        .expect("addr")
        .port();
    let err = api(&format!("http://127.0.0.1:{port}/mcp"), TOKEN)
        .register_agent("runner@host.1", "host", false)
        .await
        .expect_err("unreachable");
    assert!(err.is_transient(), "{err:?}");
    assert!(!err.to_string().contains(TOKEN));
}

#[tokio::test]
async fn the_fake_down_is_a_transient_503() {
    let fake = FakeTower::new();
    let (addr, _server) = fake.serve_http(TOKEN).await.expect("serves");
    fake.set_reachable(false);
    let err = api(&format!("http://{addr}/mcp"), TOKEN)
        .register_agent("runner@host.1", "host", false)
        .await
        .expect_err("down");
    assert!(err.is_transient(), "{err:?}");
}

#[test]
fn plain_http_off_loopback_is_refused() {
    let err =
        HttpTransport::new("http://mcp.example.com/mcp", Secret::new(TOKEN)).expect_err("refused");
    assert!(!err.to_string().contains(TOKEN));
}
