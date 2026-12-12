//! How a JSON-RPC message reaches the MCP server: the [`Transport`] trait, and
//! [`HttpTransport`], MCP's Streamable HTTP over reqwest.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;

use crate::Secret;

/// A boxed future, so [`Transport`] can be a trait object.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The largest response body read, so a misbehaving server can't make the runner buffer
/// without bound.
pub const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// Why a message got no answer. Messages never include a request body or header.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransportError {
    /// The server could not be reached, timed out, or answered 408, 429 or 5xx.
    #[error("the MCP endpoint is unreachable: {0}")]
    Unreachable(String),
    /// 401 or 403: the token was refused.
    #[error("the MCP endpoint refused the token (HTTP {0})")]
    Unauthorized(u16),
    /// Any other unexpected HTTP status.
    #[error("the MCP endpoint answered HTTP {0}")]
    Status(u16),
    /// The answer was not a JSON-RPC message.
    #[error("the MCP endpoint sent an unreadable answer: {0}")]
    Protocol(String),
    /// The runner's Savvagent session has ended (its refresh token was refused, or a rotated one
    /// could not be kept): nothing works until `savvagent-runner login` is run again.
    #[error("{0}")]
    LoginRequired(String),
}

/// Where a request's bearer token comes from.
pub trait Credentials: Send + Sync {
    /// The token to send now.
    fn bearer(&self) -> BoxFuture<'_, Result<Secret, TransportError>>;

    /// `rejected` was refused with a 401. `Ok(true)` when a different token is now available and
    /// the request may be sent once more; `Ok(false)` when there is none.
    fn rejected<'a>(&'a self, rejected: &'a Secret) -> BoxFuture<'a, Result<bool, TransportError>>;
}

/// A fixed token: never refreshed.
impl Credentials for Secret {
    fn bearer(&self) -> BoxFuture<'_, Result<Secret, TransportError>> {
        Box::pin(std::future::ready(Ok(self.clone())))
    }

    fn rejected<'a>(&'a self, _: &'a Secret) -> BoxFuture<'a, Result<bool, TransportError>> {
        Box::pin(std::future::ready(Ok(false)))
    }
}

/// Carries one JSON-RPC message to the server and returns its answer: `Some(response)` for a
/// request, `None` for a notification (HTTP 202).
pub trait Transport: Send + Sync {
    fn send(&self, message: Value) -> BoxFuture<'_, Result<Option<Value>, TransportError>>;

    /// Called once the `initialize` handshake has picked a protocol version.
    fn set_protocol_version(&self, _version: &str) {}
}

/// MCP Streamable HTTP: each message is a POST with the bearer token; the answer is JSON or an
/// SSE stream carrying it. A 401 is answered once: when the [`Credentials`] have a newer token,
/// the message is sent again with it (a refused request was not acted on).
pub struct HttpTransport {
    client: reqwest::Client,
    endpoint: reqwest::Url,
    credentials: Arc<dyn Credentials>,
    protocol_version: Mutex<Option<String>>,
    session_id: Mutex<Option<String>>,
}

impl std::fmt::Debug for HttpTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpTransport")
            .field("endpoint", &self.endpoint.as_str())
            .finish_non_exhaustive()
    }
}

impl HttpTransport {
    /// A transport to `endpoint` (for example `https://mcp.savvagent.com/mcp`). Plain `http` is
    /// refused except to a loopback address (tests), so the token never crosses a network in
    /// the clear. Redirects are not followed: the token goes to the named endpoint only.
    pub fn new(endpoint: &str, token: Secret) -> Result<Self, TransportError> {
        Self::with_credentials(endpoint, Arc::new(token))
    }

    /// A transport whose bearer token comes from `credentials` (the runner's OAuth session).
    pub fn with_credentials(
        endpoint: &str,
        credentials: Arc<dyn Credentials>,
    ) -> Result<Self, TransportError> {
        let endpoint = check_endpoint(endpoint)?;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(60))
            .user_agent(concat!(
                "savvagent-runner/",
                env!("SAVVAGENT_RUNNER_VERSION")
            ))
            .build()
            .map_err(|err| TransportError::Protocol(format!("http client: {err}")))?;
        Ok(Self {
            client,
            endpoint,
            credentials,
            protocol_version: Mutex::new(None),
            session_id: Mutex::new(None),
        })
    }

    async fn post(&self, message: Value) -> Result<Option<Value>, TransportError> {
        let id = message.get("id").cloned();
        let body = serde_json::to_vec(&message)
            .map_err(|err| TransportError::Protocol(err.to_string()))?;
        let token = self.credentials.bearer().await?;
        let mut response = self.send_once(&body, &token).await?;
        if response.status().as_u16() == 401 && self.credentials.rejected(&token).await? {
            let token = self.credentials.bearer().await?;
            response = self.send_once(&body, &token).await?;
        }
        self.read_answer(response, id).await
    }

    async fn send_once(
        &self,
        body: &[u8],
        token: &Secret,
    ) -> Result<reqwest::Response, TransportError> {
        let mut request = self
            .client
            .post(self.endpoint.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(
                reqwest::header::ACCEPT,
                "application/json, text/event-stream",
            )
            .bearer_auth(token.expose())
            .body(body.to_vec());
        if let Some(version) = lock(&self.protocol_version).clone() {
            request = request.header("MCP-Protocol-Version", version);
        }
        if let Some(session) = lock(&self.session_id).clone() {
            request = request.header("Mcp-Session-Id", session);
        }
        request.send().await.map_err(unreachable)
    }

    async fn read_answer(
        &self,
        mut response: reqwest::Response,
        id: Option<Value>,
    ) -> Result<Option<Value>, TransportError> {
        let status = response.status().as_u16();
        match status {
            200..=299 => {}
            401 | 403 => return Err(TransportError::Unauthorized(status)),
            408 | 429 | 500..=599 => {
                return Err(TransportError::Unreachable(format!("HTTP {status}")));
            }
            _ => return Err(TransportError::Status(status)),
        }
        // A stateless server sends no session id; echo one if a server ever does.
        if let Some(session) = response
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
        {
            *lock(&self.session_id) = Some(session.to_owned());
        }
        if status == 202 || id.is_none() {
            return Ok(None);
        }
        let is_sse = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("text/event-stream"));
        let mut body = Vec::new();
        // SSE: events before `parsed` are read; no event boundary lies before `searched`, past
        // `parsed`. Each byte is scanned about once, however the answer is chunked.
        let (mut parsed, mut searched) = (0_usize, 0_usize);
        while let Some(chunk) = response.chunk().await.map_err(unreachable)? {
            if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(TransportError::Protocol(format!(
                    "the answer is over {MAX_RESPONSE_BYTES} bytes"
                )));
            }
            body.extend_from_slice(&chunk);
            // An SSE stream may stay open after the answer; stop once it is in.
            if is_sse {
                let from = searched.saturating_sub(1).max(parsed);
                searched = body.len();
                if let Some(end) = body[from..]
                    .windows(2)
                    .rposition(|w| w == b"\n\n")
                    .map(|at| from + at + 2)
                {
                    let found = parse_sse_response(&body[parsed..end], id.as_ref())?;
                    parsed = end;
                    if let Some(found) = found {
                        return Ok(Some(found));
                    }
                }
            }
        }
        if is_sse {
            return parse_sse_response(&body[parsed..], id.as_ref())?
                .map(Some)
                .ok_or_else(|| TransportError::Protocol("no answer in the event stream".into()));
        }
        serde_json::from_slice(&body)
            .map(Some)
            .map_err(|err| TransportError::Protocol(err.to_string()))
    }
}

impl Transport for HttpTransport {
    fn send(&self, message: Value) -> BoxFuture<'_, Result<Option<Value>, TransportError>> {
        Box::pin(self.post(message))
    }

    fn set_protocol_version(&self, version: &str) {
        *lock(&self.protocol_version) = Some(version.to_owned());
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    // A poisoned lock only means another thread panicked while holding a plain value.
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

fn unreachable(err: reqwest::Error) -> TransportError {
    // reqwest's Display names the URL, never headers or bodies.
    TransportError::Unreachable(err.without_url().to_string())
}

/// The endpoint as a URL: `https`, or `http` to a loopback host.
pub fn check_endpoint(endpoint: &str) -> Result<reqwest::Url, TransportError> {
    let url = reqwest::Url::parse(endpoint)
        .map_err(|err| TransportError::Protocol(format!("invalid endpoint URL: {err}")))?;
    let loopback = url.host_str().is_some_and(|host| {
        host == "localhost"
            || host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    });
    match url.scheme() {
        "https" => Ok(url),
        "http" if loopback => Ok(url),
        _ => Err(TransportError::Protocol(
            "the endpoint must be https (plain http only to a loopback address)".into(),
        )),
    }
}

/// The JSON-RPC answer in an SSE body: the first `data:` event whose `id` is `id` (or, with no
/// id to match, the first response). `Ok(None)` while it has not arrived.
pub fn parse_sse_response(
    body: &[u8],
    id: Option<&Value>,
) -> Result<Option<Value>, TransportError> {
    let text = String::from_utf8_lossy(body);
    // Events are separated by a blank line; only complete events are read.
    let complete = match text.rfind("\n\n") {
        Some(end) => &text[..end],
        None => return Ok(None),
    };
    for event in complete.split("\n\n") {
        let data: Vec<&str> = event
            .lines()
            .filter_map(|line| line.strip_prefix("data:"))
            .map(|d| d.strip_prefix(' ').unwrap_or(d))
            .collect();
        if data.is_empty() {
            continue;
        }
        let Ok(message) = serde_json::from_str::<Value>(&data.join("\n")) else {
            continue;
        };
        let is_response = message.get("result").is_some() || message.get("error").is_some();
        if is_response && (id.is_none() || message.get("id") == id) {
            return Ok(Some(message));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::{check_endpoint, parse_sse_response};
    use serde_json::json;

    #[test]
    fn only_https_or_loopback_http() {
        assert!(check_endpoint("https://mcp.savvagent.com/mcp").is_ok());
        assert!(check_endpoint("http://127.0.0.1:1/mcp").is_ok());
        assert!(check_endpoint("http://[::1]:1/mcp").is_ok());
        assert!(check_endpoint("http://localhost:1/mcp").is_ok());
        assert!(check_endpoint("http://example.com/mcp").is_err());
        assert!(check_endpoint("ftp://127.0.0.1/").is_err());
    }

    #[test]
    fn sse_picks_the_matching_response() {
        let body = b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n\
                     data: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"ok\":false}}\n\n\
                     data: {\"jsonrpc\":\"2.0\",\"id\":8,\"result\":{\"ok\":true}}\n\n";
        let found = parse_sse_response(body, Some(&json!(8)))
            .expect("parses")
            .expect("found");
        assert_eq!(found["result"]["ok"], true);
    }

    #[test]
    fn sse_waits_for_a_complete_event() {
        let partial = b"data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}";
        assert_eq!(
            parse_sse_response(partial, Some(&json!(1))).expect("ok"),
            None
        );
    }
}
