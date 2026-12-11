//! A fake Savvagent authorization server (RUN-36), served on 127.0.0.1 together with a
//! [`FakeTower`] at `/mcp` that accepts the access tokens it issued.
//!
//! It serves the protected-resource metadata (RFC 9728, path-inserted and at the root), the
//! authorization server metadata (RFC 8414), dynamic registration (RFC 7591), an authorize
//! endpoint that approves at once with a 302 to the client's redirect URI, and a token endpoint
//! for the code grant (with PKCE S256) and refreshes (with or without rotation). Knobs make it
//! deny, expire, revoke, fail or lie in its metadata.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use reqwest::Url;
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};

use super::FakeTower;
use crate::oauth::base64url;

struct PendingCode {
    client_id: String,
    redirect_uri: String,
    challenge: String,
}

#[derive(Default)]
struct AuthInner {
    base: String,
    clients: Vec<(String, Vec<String>)>,
    codes: HashMap<String, PendingCode>,
    refresh: HashSet<String>,
    access: HashSet<String>,
    latest_access: Option<String>,
    latest_access_used: bool,
    minted: u64,
    expires_in: Option<u64>,
    rotate: bool,
    deny_next: Option<String>,
    client_secret: bool,
    prm_at_root_only: bool,
    metadata_patch: Map<String, Value>,
    resource_patch: Map<String, Value>,
    token_status: Option<u16>,
    token_delay: Option<Duration>,
    grants: Vec<String>,
    mcp_unauthorized: u32,
}

/// The fake authorization server.
pub struct FakeAuthServer {
    inner: Mutex<AuthInner>,
    tower: Arc<FakeTower>,
}

impl std::fmt::Debug for FakeAuthServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeAuthServer").finish_non_exhaustive()
    }
}

fn text(status: StatusCode, body: &'static str) -> Response {
    (status, body).into_response()
}

fn json_response(status: StatusCode, body: &Value) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(body.to_string()))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn redirect(to: &Url) -> Response {
    Response::builder()
        .status(StatusCode::FOUND)
        .header(header::LOCATION, to.as_str())
        .body(axum::body::Body::empty())
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// `a=1&b=2` as pairs (a query or a form body).
fn pairs(encoded: &str) -> HashMap<String, String> {
    Url::parse(&format!("http://x/?{encoded}"))
        .map(|u| u.query_pairs().into_owned().collect())
        .unwrap_or_default()
}

fn merge(base: &mut Value, patch: &Map<String, Value>) {
    if let Some(object) = base.as_object_mut() {
        for (key, value) in patch {
            if value.is_null() {
                object.remove(key);
            } else {
                object.insert(key.clone(), value.clone());
            }
        }
    }
}

impl FakeAuthServer {
    /// Serves a new fake on 127.0.0.1, with `tower` behind `/mcp`. Access tokens live until
    /// revoked unless [`FakeAuthServer::set_expires_in`]; refresh tokens rotate after
    /// [`FakeAuthServer::rotate_refresh_tokens`].
    pub async fn serve(
        tower: Arc<FakeTower>,
    ) -> std::io::Result<(Arc<Self>, tokio::task::JoinHandle<()>)> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr: SocketAddr = listener.local_addr()?;
        let fake = Arc::new(Self {
            inner: Mutex::new(AuthInner {
                base: format!("http://{addr}"),
                ..AuthInner::default()
            }),
            tower,
        });
        let prm = {
            let fake = Arc::clone(&fake);
            move |uri: Uri| {
                let fake = Arc::clone(&fake);
                async move { fake.resource_metadata(uri.path()) }
            }
        };
        let asm = {
            let fake = Arc::clone(&fake);
            move || {
                let fake = Arc::clone(&fake);
                async move { fake.server_metadata() }
            }
        };
        let register = {
            let fake = Arc::clone(&fake);
            move |body: Bytes| {
                let fake = Arc::clone(&fake);
                async move { fake.register(&body) }
            }
        };
        let authorize = {
            let fake = Arc::clone(&fake);
            move |uri: Uri| {
                let fake = Arc::clone(&fake);
                async move { fake.authorize(uri.query().unwrap_or("")) }
            }
        };
        let token = {
            let fake = Arc::clone(&fake);
            move |body: Bytes| {
                let fake = Arc::clone(&fake);
                async move {
                    let delay = fake.lock().token_delay;
                    if let Some(delay) = delay {
                        tokio::time::sleep(delay).await;
                    }
                    fake.token(&String::from_utf8_lossy(&body))
                }
            }
        };
        let mcp = {
            let fake = Arc::clone(&fake);
            move |headers: HeaderMap, body: Bytes| {
                let fake = Arc::clone(&fake);
                async move { fake.mcp(&headers, &body) }
            }
        };
        use axum::routing::{get, post};
        let app = axum::Router::new()
            .route("/.well-known/oauth-protected-resource", get(prm.clone()))
            .route("/.well-known/oauth-protected-resource/mcp", get(prm))
            .route("/.well-known/oauth-authorization-server", get(asm))
            .route("/oauth/register", post(register))
            .route("/oauth/authorize", get(authorize))
            .route("/oauth/token", post(token))
            .route("/mcp", post(mcp));
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok((fake, task))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, AuthInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The MCP endpoint, `http://127.0.0.1:<port>/mcp`.
    pub fn endpoint(&self) -> String {
        format!("{}/mcp", self.lock().base)
    }

    /// The issuer, `http://127.0.0.1:<port>`.
    pub fn issuer(&self) -> String {
        self.lock().base.clone()
    }

    /// Access tokens issued from now on live `seconds` (`None`: no `expires_in`).
    pub fn set_expires_in(&self, seconds: Option<u64>) {
        self.lock().expires_in = seconds;
    }

    /// Every refresh issues a new refresh token and spends the old one.
    pub fn rotate_refresh_tokens(&self, rotate: bool) {
        self.lock().rotate = rotate;
    }

    /// Every refresh token becomes invalid (`invalid_grant`).
    pub fn revoke_refresh_tokens(&self) {
        self.lock().refresh.clear();
    }

    /// Every access token becomes invalid (a 401 at `/mcp`).
    pub fn revoke_access_tokens(&self) {
        self.lock().access.clear();
    }

    /// The next authorization redirects with `error=<error>`.
    pub fn deny_next_authorization(&self, error: &str) {
        self.lock().deny_next = Some(error.to_owned());
    }

    /// Registration answers with a client secret.
    pub fn issue_client_secrets(&self) {
        self.lock().client_secret = true;
    }

    /// The protected-resource metadata is served only at the root, not path-inserted.
    pub fn serve_resource_metadata_at_root_only(&self) {
        self.lock().prm_at_root_only = true;
    }

    /// Fields to set (or, with `null`, remove) in the authorization server metadata.
    pub fn patch_metadata(&self, patch: Value) {
        if let Value::Object(map) = patch {
            self.lock().metadata_patch.extend(map);
        }
    }

    /// Fields to set (or remove) in the protected-resource metadata.
    pub fn patch_resource_metadata(&self, patch: Value) {
        if let Value::Object(map) = patch {
            self.lock().resource_patch.extend(map);
        }
    }

    /// The token endpoint answers `status` (`None`: normally).
    pub fn fail_token_endpoint(&self, status: Option<u16>) {
        self.lock().token_status = status;
    }

    /// The token endpoint waits `delay` before answering.
    pub fn delay_token_endpoint(&self, delay: Duration) {
        self.lock().token_delay = Some(delay);
    }

    /// Registers a client and gives it a refresh token, as a past login would have.
    pub fn issue_refresh_token(&self, client_id: &str) -> String {
        let mut inner = self.lock();
        inner.clients.push((client_id.to_owned(), Vec::new()));
        let token = mint(&mut inner, "refresh");
        inner.refresh.insert(token.clone());
        token
    }

    /// How many grants of `grant_type` the token endpoint issued.
    pub fn grants(&self, grant_type: &str) -> usize {
        self.lock()
            .grants
            .iter()
            .filter(|g| *g == grant_type)
            .count()
    }

    /// The refresh tokens that are still good.
    pub fn valid_refresh_tokens(&self) -> Vec<String> {
        self.lock().refresh.iter().cloned().collect()
    }

    /// The registered clients and their redirect URIs.
    pub fn clients(&self) -> Vec<(String, Vec<String>)> {
        self.lock().clients.clone()
    }

    /// Whether the newest access token has been presented at `/mcp`.
    pub fn latest_access_used(&self) -> bool {
        self.lock().latest_access_used
    }

    /// How many `/mcp` requests were refused with a 401.
    pub fn mcp_unauthorized(&self) -> u32 {
        self.lock().mcp_unauthorized
    }

    fn resource_metadata(&self, path: &str) -> Response {
        let inner = self.lock();
        if inner.prm_at_root_only && path.ends_with("/mcp") {
            return text(StatusCode::NOT_FOUND, "not found");
        }
        let mut body = json!({
            "resource": format!("{}/mcp", inner.base),
            "authorization_servers": [inner.base],
            "scopes_supported": crate::oauth::SCOPES,
        });
        merge(&mut body, &inner.resource_patch);
        json_response(StatusCode::OK, &body)
    }

    fn server_metadata(&self) -> Response {
        let inner = self.lock();
        let base = &inner.base;
        let mut body = json!({
            "issuer": base,
            "authorization_endpoint": format!("{base}/oauth/authorize"),
            "token_endpoint": format!("{base}/oauth/token"),
            "registration_endpoint": format!("{base}/oauth/register"),
            "revocation_endpoint": format!("{base}/oauth/revoke"),
            "code_challenge_methods_supported": ["S256"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "response_types_supported": ["code"],
            "token_endpoint_auth_methods_supported": ["none"],
            "resource_indicators_supported": true,
        });
        merge(&mut body, &inner.metadata_patch);
        json_response(StatusCode::OK, &body)
    }

    fn register(&self, body: &[u8]) -> Response {
        let Ok(request) = serde_json::from_slice::<Value>(body) else {
            return text(StatusCode::BAD_REQUEST, "not json");
        };
        if request["token_endpoint_auth_method"] != "none" {
            return json_response(
                StatusCode::BAD_REQUEST,
                &json!({"error": "invalid_client_metadata"}),
            );
        }
        let redirects: Vec<String> = request["redirect_uris"]
            .as_array()
            .map(|r| {
                r.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let mut inner = self.lock();
        inner.minted += 1;
        let id = format!("fake-client-{:04}", inner.minted);
        inner.clients.push((id.clone(), redirects));
        let mut answer = json!({"client_id": id, "token_endpoint_auth_method": "none"});
        if inner.client_secret {
            answer["client_secret"] = json!("fake-client-secret-0001");
        }
        json_response(StatusCode::CREATED, &answer)
    }

    fn authorize(&self, query: &str) -> Response {
        let q = pairs(query);
        let get = |k: &str| q.get(k).map(String::as_str).unwrap_or("");
        let mut inner = self.lock();
        let endpoint = format!("{}/mcp", inner.base);
        let known = inner.clients.iter().any(|(id, uris)| {
            id == get("client_id") && uris.iter().any(|u| u == get("redirect_uri"))
        });
        let valid = known
            && get("response_type") == "code"
            && get("code_challenge_method") == "S256"
            && !get("code_challenge").is_empty()
            && get("resource") == endpoint
            && !get("scope").is_empty();
        let Ok(mut to) = Url::parse(get("redirect_uri")) else {
            return text(StatusCode::BAD_REQUEST, "bad redirect_uri");
        };
        if !valid {
            return text(StatusCode::BAD_REQUEST, "bad authorization request");
        }
        if let Some(error) = inner.deny_next.take() {
            to.query_pairs_mut()
                .append_pair("error", &error)
                .append_pair("state", get("state"));
            return redirect(&to);
        }
        let code = mint(&mut inner, "code");
        inner.codes.insert(
            code.clone(),
            PendingCode {
                client_id: get("client_id").to_owned(),
                redirect_uri: get("redirect_uri").to_owned(),
                challenge: get("code_challenge").to_owned(),
            },
        );
        let issuer = inner.base.clone();
        to.query_pairs_mut()
            .append_pair("code", &code)
            .append_pair("state", get("state"))
            .append_pair("iss", &issuer);
        redirect(&to)
    }

    fn token(&self, form: &str) -> Response {
        let f = pairs(form);
        let get = |k: &str| f.get(k).map(String::as_str).unwrap_or("");
        let mut inner = self.lock();
        if let Some(status) = inner.token_status {
            let status = StatusCode::from_u16(status).unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
            return json_response(status, &json!({"error": "temporarily_unavailable"}));
        }
        let invalid =
            |error: &str| json_response(StatusCode::BAD_REQUEST, &json!({"error": error}));
        let endpoint = format!("{}/mcp", inner.base);
        if get("resource") != endpoint {
            return invalid("invalid_target");
        }
        let issue_refresh = match get("grant_type") {
            "authorization_code" => {
                let Some(pending) = inner.codes.remove(get("code")) else {
                    return invalid("invalid_grant");
                };
                let challenge = base64url(&Sha256::digest(get("code_verifier").as_bytes()));
                if pending.client_id != get("client_id")
                    || pending.redirect_uri != get("redirect_uri")
                    || pending.challenge != challenge
                {
                    return invalid("invalid_grant");
                }
                true
            }
            "refresh_token" => {
                let token = get("refresh_token").to_owned();
                if !inner.refresh.contains(&token)
                    || !inner.clients.iter().any(|(id, _)| id == get("client_id"))
                {
                    return invalid("invalid_grant");
                }
                if inner.rotate {
                    inner.refresh.remove(&token);
                }
                inner.rotate
            }
            _ => return invalid("unsupported_grant_type"),
        };
        inner.grants.push(get("grant_type").to_owned());
        let access = mint(&mut inner, "access");
        inner.access.insert(access.clone());
        inner.latest_access = Some(access.clone());
        inner.latest_access_used = false;
        let mut answer = json!({"access_token": access, "token_type": "Bearer"});
        if let Some(seconds) = inner.expires_in {
            answer["expires_in"] = json!(seconds);
        }
        if issue_refresh {
            let refresh = mint(&mut inner, "refresh");
            inner.refresh.insert(refresh.clone());
            answer["refresh_token"] = json!(refresh);
        }
        json_response(StatusCode::OK, &answer)
    }

    fn mcp(&self, headers: &HeaderMap, body: &[u8]) -> Response {
        let bearer = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or("");
        {
            let mut inner = self.lock();
            if !inner.access.contains(bearer) {
                inner.mcp_unauthorized += 1;
                return text(StatusCode::UNAUTHORIZED, "unauthorized");
            }
            if inner.latest_access.as_deref() == Some(bearer) {
                inner.latest_access_used = true;
            }
        }
        self.tower.answer_http(body)
    }
}

fn mint(inner: &mut AuthInner, kind: &str) -> String {
    inner.minted += 1;
    format!("fake-{kind}-token-{:06}", inner.minted)
}
