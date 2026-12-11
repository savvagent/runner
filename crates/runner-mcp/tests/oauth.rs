//! The OAuth client against the fake authorization server over real HTTP (RUN-36): discovery,
//! registration, the code grant through the loopback listener, and the session's refreshes,
//! rotation, 401 handling and end.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use savvagent_runner_mcp::oauth::{
    self, LoopbackListener, OAuthError, Pkce, RefreshStore, SecretSink, Session,
};
use savvagent_runner_mcp::testkit::{FakeAuthServer, FakeTower};
use savvagent_runner_mcp::{HttpTransport, McpClient, McpError, Secret, TowerApi};
use serde_json::json;

async fn fake() -> Arc<FakeAuthServer> {
    let (auth, _task) = FakeAuthServer::serve(FakeTower::new())
        .await
        .expect("serves");
    auth
}

/// Every secret handed to the redactor.
#[derive(Default)]
struct Registered(Mutex<Vec<String>>);

impl Registered {
    fn sink(self: &Arc<Self>) -> SecretSink {
        let me = Arc::clone(self);
        Arc::new(move |s: &str| {
            me.0.lock().expect("lock").push(s.to_owned());
            s.len() >= 8
        })
    }

    fn contains(&self, s: &str) -> bool {
        self.0.lock().expect("lock").iter().any(|r| r == s)
    }
}

/// A refresh store in memory that notes, at each save, whether the fake had already seen the
/// newest access token (it must not have).
struct Store {
    auth: Arc<FakeAuthServer>,
    saved: Mutex<Vec<(String, bool)>>,
    fail: bool,
}

impl Store {
    fn new(auth: &Arc<FakeAuthServer>) -> Arc<Self> {
        Arc::new(Self {
            auth: Arc::clone(auth),
            saved: Mutex::new(Vec::new()),
            fail: false,
        })
    }

    fn saved(&self) -> Vec<(String, bool)> {
        self.saved.lock().expect("lock").clone()
    }
}

impl RefreshStore for Store {
    fn save(&self, token: &Secret) -> Result<(), String> {
        if self.fail {
            return Err("the keyring is locked".into());
        }
        let used = self.auth.latest_access_used();
        self.saved
            .lock()
            .expect("lock")
            .push((token.expose().to_owned(), used));
        Ok(())
    }
}

async fn session(
    auth: &Arc<FakeAuthServer>,
    store: Arc<Store>,
    registered: &Arc<Registered>,
) -> Arc<Session> {
    let http = oauth::client().expect("client");
    let meta = oauth::discover(&http, &auth.endpoint())
        .await
        .expect("discovers");
    let refresh = auth.issue_refresh_token("client-a");
    Arc::new(
        Session::new(
            meta,
            "client-a".into(),
            Secret::new(refresh),
            store,
            registered.sink(),
        )
        .expect("session"),
    )
}

fn api(auth: &FakeAuthServer, session: &Arc<Session>) -> TowerApi {
    let transport =
        HttpTransport::with_credentials(&auth.endpoint(), Arc::clone(session) as _).expect("ok");
    TowerApi::new(McpClient::new(Arc::new(transport)))
}

#[tokio::test]
async fn discovery_finds_the_servers_endpoints() {
    let auth = fake().await;
    let meta = oauth::discover(&oauth::client().expect("client"), &auth.endpoint())
        .await
        .expect("discovers");
    assert_eq!(meta.issuer.as_str().trim_end_matches('/'), auth.issuer());
    assert_eq!(meta.resource.as_str(), auth.endpoint());
    assert!(meta.token_endpoint.as_str().ends_with("/oauth/token"));
    assert!(
        meta.authorization_endpoint
            .as_str()
            .ends_with("/oauth/authorize")
    );
    assert!(
        meta.registration_endpoint
            .as_str()
            .ends_with("/oauth/register")
    );
    assert_eq!(meta.scopes_supported.expect("listed").len(), 6);

    // The root document is found when the path-inserted one is not served.
    let root = fake().await;
    root.serve_resource_metadata_at_root_only();
    oauth::discover(&oauth::client().expect("client"), &root.endpoint())
        .await
        .expect("falls back to the root");
}

#[tokio::test]
async fn discovery_refuses_metadata_that_does_not_fit() {
    type Patch = Box<dyn Fn(&FakeAuthServer)>;
    let cases: Vec<(&str, Patch)> = vec![
        (
            "another resource",
            Box::new(|a| a.patch_resource_metadata(json!({"resource": "http://127.0.0.1:1/mcp"}))),
        ),
        (
            "no authorization server",
            Box::new(|a| a.patch_resource_metadata(json!({"authorization_servers": []}))),
        ),
        (
            "issuer",
            Box::new(|a| a.patch_metadata(json!({"issuer": "http://127.0.0.1:1"}))),
        ),
        (
            "PKCE S256",
            Box::new(|a| a.patch_metadata(json!({"code_challenge_methods_supported": ["plain"]}))),
        ),
        (
            "PKCE S256",
            Box::new(|a| a.patch_metadata(json!({"code_challenge_methods_supported": null}))),
        ),
        (
            "include none",
            Box::new(|a| {
                a.patch_metadata(
                    json!({"token_endpoint_auth_methods_supported": ["client_secret_basic"]}),
                )
            }),
        ),
        (
            "include refresh_token",
            Box::new(|a| {
                a.patch_metadata(json!({"grant_types_supported": ["authorization_code"]}))
            }),
        ),
        (
            "not an https URL",
            Box::new(|a| a.patch_metadata(json!({"token_endpoint": "http://example.com/token"}))),
        ),
        (
            "no registration_endpoint",
            Box::new(|a| a.patch_metadata(json!({"registration_endpoint": null}))),
        ),
    ];
    for (expect, patch) in cases {
        let auth = fake().await;
        patch(&auth);
        let err = oauth::discover(&oauth::client().expect("client"), &auth.endpoint())
            .await
            .expect_err(expect);
        assert!(err.to_string().contains(expect), "{expect}: {err}");
    }
    // An absent auth-methods list is not held against the server.
    let auth = fake().await;
    auth.patch_metadata(json!({"token_endpoint_auth_methods_supported": null}));
    oauth::discover(&oauth::client().expect("client"), &auth.endpoint())
        .await
        .expect("absent list is fine");
}

#[tokio::test]
async fn registration_gives_a_public_client_and_refuses_a_secret() {
    let auth = fake().await;
    let http = oauth::client().expect("client");
    let meta = oauth::discover(&http, &auth.endpoint()).await.expect("ok");
    let redirect = reqwest::Url::parse("http://127.0.0.1:5000/callback").expect("url");
    let id = oauth::register_client(&http, &meta, &redirect)
        .await
        .expect("registers");
    assert_eq!(
        auth.clients(),
        [(id, vec!["http://127.0.0.1:5000/callback".to_owned()])]
    );
    auth.issue_client_secrets();
    let err = oauth::register_client(&http, &meta, &redirect)
        .await
        .expect_err("a secret is refused");
    assert!(err.to_string().contains("public client"), "{err}");
}

/// The whole code grant, with a "browser" that follows the server's 302 to the loopback
/// listener.
#[tokio::test]
async fn the_code_grant_completes_through_the_loopback_listener() {
    let auth = fake().await;
    let http = oauth::client().expect("client");
    let meta = oauth::discover(&http, &auth.endpoint()).await.expect("ok");
    let listener = LoopbackListener::bind(0).await.expect("binds");
    let redirect_uri = listener.redirect_uri();
    let client_id = oauth::register_client(&http, &meta, &redirect_uri)
        .await
        .expect("registers");
    let state = oauth::random_secret().expect("state");
    let pkce = Pkce::generate().expect("pkce");
    let url = oauth::authorize_url(&meta, &client_id, &redirect_uri, &state, &pkce);
    // The browser opens the start link, which sends it on to the authorization URL.
    let start = listener.start_url();
    let wait = tokio::spawn(listener.wait(url, state.clone(), Duration::from_secs(10)));
    let browser = reqwest::Client::new();
    let page = browser.get(start).send().await.expect("browser");
    assert!(page.status().is_success());
    let got = wait.await.expect("joins").expect("redirect");
    let code = oauth::parse_redirect(&got, &redirect_uri, &state, &meta).expect("code");
    let tokens = oauth::exchange_code(
        &http,
        &meta,
        &client_id,
        &code,
        pkce.verifier(),
        &redirect_uri,
    )
    .await
    .expect("exchanges");
    assert!(tokens.refresh_token.is_some());
    assert_eq!(auth.grants("authorization_code"), 1);

    // The code is single-use, and a wrong verifier is refused.
    let again = oauth::exchange_code(
        &http,
        &meta,
        &client_id,
        &code,
        pkce.verifier(),
        &redirect_uri,
    )
    .await
    .expect_err("spent");
    assert!(matches!(again, OAuthError::TokenRefused(_)), "{again:?}");
}

#[tokio::test]
async fn a_denied_authorization_comes_back_as_an_error() {
    let auth = fake().await;
    let http = oauth::client().expect("client");
    let meta = oauth::discover(&http, &auth.endpoint()).await.expect("ok");
    let listener = LoopbackListener::bind(0).await.expect("binds");
    let redirect_uri = listener.redirect_uri();
    let client_id = oauth::register_client(&http, &meta, &redirect_uri)
        .await
        .expect("registers");
    auth.deny_next_authorization("access_denied");
    let state = oauth::random_secret().expect("state");
    let pkce = Pkce::generate().expect("pkce");
    let url = oauth::authorize_url(&meta, &client_id, &redirect_uri, &state, &pkce);
    let start = listener.start_url();
    let wait = tokio::spawn(listener.wait(url, state.clone(), Duration::from_secs(10)));
    reqwest::Client::new()
        .get(start)
        .send()
        .await
        .expect("browser");
    let got = wait.await.expect("joins").expect("redirect");
    let err = oauth::parse_redirect(&got, &redirect_uri, &state, &meta).expect_err("denied");
    assert_eq!(err, OAuthError::Denied("access_denied".into()));
}

#[tokio::test]
async fn the_session_issues_an_access_token_and_registers_it() {
    let auth = fake().await;
    let registered = Arc::new(Registered::default());
    let session = session(&auth, Store::new(&auth), &registered).await;
    session.start().await.expect("starts");
    let token = session.access_token().await.expect("token");
    assert!(registered.contains(token.expose()));
    assert_eq!(auth.grants("refresh_token"), 1, "the token is reused");
    let agent = api(&auth, &session)
        .register_agent("runner@host.1", "host", false)
        .await
        .expect("an MCP call with the session's token");
    assert_eq!(agent.name, "runner@host.1");
}

#[tokio::test]
async fn a_rotated_refresh_token_is_saved_before_the_new_access_token_is_used() {
    let auth = fake().await;
    auth.rotate_refresh_tokens(true);
    let registered = Arc::new(Registered::default());
    let store = Store::new(&auth);
    let session = session(&auth, Arc::clone(&store), &registered).await;
    let api = api(&auth, &session);
    api.register_agent("runner@host.1", "host", false)
        .await
        .expect("first call");
    // The server revokes the access token: the next call gets a 401, refreshes once (rotating
    // again) and goes through.
    auth.revoke_access_tokens();
    api.register_agent("runner@host.2", "host", false)
        .await
        .expect("after a 401");
    assert_eq!(auth.mcp_unauthorized(), 1);
    assert_eq!(auth.grants("refresh_token"), 2);
    let saved = store.saved();
    assert_eq!(saved.len(), 2, "each rotation saved");
    assert!(
        saved.iter().all(|(_, used)| !used),
        "saved before use: {saved:?}"
    );
    let current = auth.valid_refresh_tokens();
    assert_eq!(
        current,
        [saved[1].0.clone()],
        "the saved one is the live one"
    );
    assert!(registered.contains(&saved[0].0) && registered.contains(&saved[1].0));
}

#[tokio::test]
async fn an_expiring_token_is_refreshed_before_it_is_refused() {
    let auth = fake().await;
    auth.set_expires_in(Some(1));
    let registered = Arc::new(Registered::default());
    let session = session(&auth, Store::new(&auth), &registered).await;
    let api = api(&auth, &session);
    api.register_agent("runner@host.1", "host", false)
        .await
        .expect("first");
    tokio::time::sleep(Duration::from_millis(1100)).await;
    api.register_agent("runner@host.2", "host", false)
        .await
        .expect("second");
    assert_eq!(auth.grants("refresh_token"), 2, "refreshed ahead of expiry");
    assert_eq!(auth.mcp_unauthorized(), 0, "never sent an expiring token");
}

#[tokio::test]
async fn concurrent_callers_share_one_refresh() {
    let auth = fake().await;
    auth.rotate_refresh_tokens(true);
    auth.delay_token_endpoint(Duration::from_millis(200));
    let registered = Arc::new(Registered::default());
    let session = session(&auth, Store::new(&auth), &registered).await;
    let calls: Vec<_> = (0..8)
        .map(|_| {
            let session = Arc::clone(&session);
            tokio::spawn(async move { session.access_token().await })
        })
        .collect();
    let mut tokens = Vec::new();
    for call in calls {
        tokens.push(call.await.expect("joins").expect("token"));
    }
    assert!(tokens.windows(2).all(|w| w[0] == w[1]), "one token for all");
    assert_eq!(auth.grants("refresh_token"), 1, "single-flight");
    assert!(session.ended().is_none());
}

#[tokio::test]
async fn a_caller_dropped_mid_refresh_does_not_lose_the_rotated_token() {
    let auth = fake().await;
    auth.rotate_refresh_tokens(true);
    auth.delay_token_endpoint(Duration::from_millis(200));
    let registered = Arc::new(Registered::default());
    let store = Store::new(&auth);
    let session = session(&auth, Arc::clone(&store), &registered).await;
    // A request raced against shutdown, say: dropped while the token endpoint is answering.
    let dropped = tokio::time::timeout(Duration::from_millis(50), session.access_token()).await;
    assert!(dropped.is_err(), "dropped mid-refresh");
    tokio::time::sleep(Duration::from_millis(400)).await;
    // The refresh finished anyway: its token is kept, and nothing spent is sent again.
    session.access_token().await.expect("token");
    assert_eq!(auth.grants("refresh_token"), 1);
    let saved = store.saved();
    assert_eq!(saved.len(), 1, "{saved:?}");
    assert_eq!(auth.valid_refresh_tokens(), [saved[0].0.clone()]);
    assert!(session.ended().is_none());
}

#[tokio::test]
async fn an_invalid_refresh_token_ends_the_session_naming_login() {
    let auth = fake().await;
    let registered = Arc::new(Registered::default());
    let session = session(&auth, Store::new(&auth), &registered).await;
    let ended = tokio::spawn(session.login_required());
    auth.revoke_refresh_tokens();
    let err = session.start().await.expect_err("refused");
    assert!(matches!(err, OAuthError::LoginRequired(_)), "{err:?}");
    assert!(err.to_string().contains("savvagent-runner login"), "{err}");
    let reason = tokio::time::timeout(Duration::from_secs(5), ended)
        .await
        .expect("signalled")
        .expect("joins");
    assert!(reason.contains("invalid_grant"), "{reason}");
    // Later calls fail at once, and an MCP call is a refusal.
    let mcp = api(&auth, &session)
        .register_agent("runner@host.1", "host", false)
        .await
        .expect_err("ended");
    assert_eq!(mcp, McpError::Unauthorized(401));
    assert_eq!(auth.grants("refresh_token"), 0);
}

#[tokio::test]
async fn a_rotated_token_that_cannot_be_kept_ends_the_session() {
    let auth = fake().await;
    auth.rotate_refresh_tokens(true);
    let registered = Arc::new(Registered::default());
    let store = Arc::new(Store {
        auth: Arc::clone(&auth),
        saved: Mutex::new(Vec::new()),
        fail: true,
    });
    let session = session(&auth, store, &registered).await;
    let err = session.start().await.expect_err("cannot keep it");
    assert!(err.to_string().contains("could not be kept"), "{err}");
    assert!(session.ended().is_some());
    assert!(
        !auth.latest_access_used(),
        "the new access token was never sent"
    );
}

#[tokio::test]
async fn a_failing_token_endpoint_is_transient_and_keeps_the_session() {
    let auth = fake().await;
    auth.fail_token_endpoint(Some(503));
    let registered = Arc::new(Registered::default());
    let session = session(&auth, Store::new(&auth), &registered).await;
    let err = session.start().await.expect_err("down");
    assert!(err.is_transient(), "{err:?}");
    let mcp = api(&auth, &session)
        .register_agent("runner@host.1", "host", false)
        .await
        .expect_err("down");
    assert!(mcp.is_transient(), "{mcp:?}");
    auth.fail_token_endpoint(None);
    session.start().await.expect("recovers");
    assert!(session.ended().is_none());
}

#[tokio::test]
async fn a_token_too_short_to_redact_ends_the_session() {
    let auth = fake().await;
    let session = {
        let http = oauth::client().expect("client");
        let meta = oauth::discover(&http, &auth.endpoint()).await.expect("ok");
        let refresh = auth.issue_refresh_token("client-a");
        Session::new(
            meta,
            "client-a".into(),
            Secret::new(refresh),
            Store::new(&auth),
            Arc::new(|_: &str| false),
        )
        .expect("session")
    };
    let err = session.start().await.expect_err("unredactable");
    assert!(err.to_string().contains("redacted"), "{err}");
}
