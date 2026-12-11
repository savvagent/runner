//! The client over real HTTP against the fake served on 127.0.0.1: the wire format, the bearer
//! header, JSON and SSE answers, and how transport failures are classified.

use std::sync::Arc;

use savvagent_runner_mcp::testkit::FakeTower;
use savvagent_runner_mcp::transport::BoxFuture;
use savvagent_runner_mcp::{
    Credentials, HttpTransport, McpClient, McpError, Secret, TowerApi, TransportError,
};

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

/// Credentials that start with `first` and move to `then` when told it was refused, counting
/// the refusals.
struct Rotating {
    current: std::sync::Mutex<String>,
    then: String,
    refusals: std::sync::atomic::AtomicUsize,
}

impl Rotating {
    fn new(first: &str, then: &str) -> Arc<Self> {
        Arc::new(Self {
            current: std::sync::Mutex::new(first.to_owned()),
            then: then.to_owned(),
            refusals: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    fn refusals(&self) -> usize {
        self.refusals.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl Credentials for Rotating {
    fn bearer(&self) -> BoxFuture<'_, Result<Secret, TransportError>> {
        let token = Secret::new(self.current.lock().expect("lock").clone());
        Box::pin(async move { Ok(token) })
    }

    fn rejected<'a>(&'a self, _: &'a Secret) -> BoxFuture<'a, Result<bool, TransportError>> {
        self.refusals
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        *self.current.lock().expect("lock") = self.then.clone();
        Box::pin(async { Ok(true) })
    }
}

#[tokio::test]
async fn a_401_is_retried_once_with_the_new_token() {
    let fake = FakeTower::new();
    let (addr, _server) = fake.serve_http(TOKEN).await.expect("serves");
    let creds = Rotating::new("sav_api_stale-token-0000000000", TOKEN);
    let transport = HttpTransport::with_credentials(&format!("http://{addr}/mcp"), creds.clone())
        .expect("endpoint");
    let api = TowerApi::new(McpClient::new(Arc::new(transport)));
    let agent = api
        .register_agent("runner@host.1", "host", false)
        .await
        .expect("registers after one refresh");
    assert_eq!(agent.name, "runner@host.1");
    assert_eq!(
        creds.refusals(),
        1,
        "refreshed once, then every call succeeds"
    );
}

#[tokio::test]
async fn a_second_401_is_unauthorized_without_another_retry() {
    let fake = FakeTower::new();
    let (addr, _server) = fake.serve_http(TOKEN).await.expect("serves");
    let creds = Rotating::new(
        "sav_api_stale-token-0000000000",
        "sav_api_also-wrong-0000000000",
    );
    let transport = HttpTransport::with_credentials(&format!("http://{addr}/mcp"), creds.clone())
        .expect("endpoint");
    let err = TowerApi::new(McpClient::new(Arc::new(transport)))
        .register_agent("runner@host.1", "host", false)
        .await
        .expect_err("refused");
    assert_eq!(err, McpError::Unauthorized(401));
    assert_eq!(creds.refusals(), 1, "one retry only");
}
