//! A minimal MCP client: the `initialize` handshake and `tools/call`, over any [`Transport`].

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};
use tokio::sync::OnceCell;

use crate::transport::{Transport, TransportError};

/// The MCP protocol version the client asks for.
pub const PROTOCOL_VERSION: &str = "2025-06-18";

/// Tower's codes meaning "this claim is no longer yours" (savvagent-services
/// `tower-core/src/error.rs`, `Error::code`). On a renewal they end the claim for good; any other
/// refusal (a bad token, a scope) stops the slot but keeps the claim's state for a restart.
pub const CLAIM_REFUSAL_CODES: [&str; 5] = [
    "not_claim_holder",
    "already_claimed",
    "wrong_status",
    "job_not_found",
    "issue_closed",
];

/// Tower's code for a claim of a held job (SVC-310): a person has not released it yet.
pub const JOB_HELD: &str = "job_held";

/// JSON-RPC's "invalid params" error code. The MCP server answers it, with no Tower code, for
/// arguments it cannot parse (an unknown field, a wrong type), before any tool runs.
pub const INVALID_PARAMS: i64 = -32602;

/// How the MCP server's message starts when it could not parse a tool's arguments.
const UNPARSED_ARGUMENTS: &str = "failed to deserialize parameters";

/// Why a tool call failed. Messages come from the server or the transport; none carries a
/// request body or header, so no token.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum McpError {
    /// The endpoint could not be reached (or answered 408, 429 or 5xx).
    #[error("{0}")]
    Unreachable(String),
    /// HTTP 401 or 403.
    #[error("the MCP endpoint refused the token (HTTP {0})")]
    Unauthorized(u16),
    /// A JSON-RPC error. `kind` is Tower's machine-readable code (`data.code`), `retriable` its
    /// `data.retriable`.
    #[error("{message} ({})", kind.as_deref().unwrap_or("no code"))]
    Rpc {
        code: i64,
        kind: Option<String>,
        retriable: bool,
        message: String,
    },
    /// A tool result with `isError: true`.
    #[error("the tool failed: {message}")]
    Tool { message: String },
    /// An answer that isn't what MCP or the tool's schema promises.
    #[error("unexpected answer: {0}")]
    Protocol(String),
}

impl McpError {
    /// Whether the same call may succeed later: the endpoint was unreachable, or Tower said the
    /// error is retriable.
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Unreachable(_) => true,
            Self::Rpc { retriable, .. } => *retriable,
            _ => false,
        }
    }

    /// Whether Tracker refused the request itself: `invalid_argument`, or arguments the server
    /// could not parse at all ([`unparsed_arguments`](Self::unparsed_arguments)). Resending it
    /// unchanged is refused again, so the caller notes it and goes on.
    pub fn is_refusal(&self) -> bool {
        match self {
            Self::Rpc {
                kind: Some(kind),
                retriable: false,
                ..
            } => kind == "invalid_argument",
            _ => self.unparsed_arguments().is_some(),
        }
    }

    /// Whether the server could not parse the arguments because it has no argument `name`
    /// (naming it as an unknown field): a server older than the argument.
    pub fn is_unknown_argument(&self, name: &str) -> bool {
        // The field leads the message, after the prefix: anything later may echo the caller's
        // own values, which must not steer the retry.
        let field = format!("unknown field `{name}`");
        self.unparsed_arguments().is_some_and(|message| {
            message
                .strip_prefix(UNPARSED_ARGUMENTS)
                .map(|rest| rest.trim_start_matches(':').trim_start())
                .unwrap_or(message)
                .starts_with(&field)
        })
    }

    /// The server's message when it could not parse the arguments at all, before any tool ran:
    /// JSON-RPC [`INVALID_PARAMS`] with no Tower code, or (as Tower's MCP server answers it,
    /// RUN-66) a tool error saying it [`UNPARSED_ARGUMENTS`].
    fn unparsed_arguments(&self) -> Option<&str> {
        match self {
            Self::Rpc {
                code: INVALID_PARAMS,
                kind: None,
                retriable: false,
                message,
            } => Some(message),
            Self::Tool { message } if message.starts_with(UNPARSED_ARGUMENTS) => Some(message),
            _ => None,
        }
    }

    /// Whether Tower said the claim is no longer the caller's ([`CLAIM_REFUSAL_CODES`]).
    pub fn is_claim_refusal(&self) -> bool {
        matches!(self, Self::Rpc { kind: Some(kind), retriable: false, .. }
            if CLAIM_REFUSAL_CODES.contains(&kind.as_str()))
    }

    /// Whether Tower refused a claim because the job is held (`job_held`, SVC-310): no work for
    /// now, not an error.
    pub fn is_job_held(&self) -> bool {
        self.kind() == Some(JOB_HELD)
    }

    /// Tower's code, when the server sent one.
    pub fn kind(&self) -> Option<&str> {
        match self {
            Self::Rpc { kind, .. } => kind.as_deref(),
            _ => None,
        }
    }
}

impl From<TransportError> for McpError {
    fn from(err: TransportError) -> Self {
        match err {
            TransportError::Unreachable(_) => Self::Unreachable(err.to_string()),
            TransportError::Unauthorized(status) => Self::Unauthorized(status),
            // The session's own signal carries the reason to `run`; to a caller it is a refusal.
            TransportError::LoginRequired(_) => Self::Unauthorized(401),
            TransportError::Status(_) | TransportError::Protocol(_) => {
                Self::Protocol(err.to_string())
            }
        }
    }
}

/// An MCP client. Cheap to share behind an `Arc`; calls may run concurrently.
pub struct McpClient {
    transport: Arc<dyn Transport>,
    next_id: AtomicU64,
    initialized: OnceCell<()>,
}

impl std::fmt::Debug for McpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpClient").finish_non_exhaustive()
    }
}

impl McpClient {
    pub fn new(transport: Arc<dyn Transport>) -> Self {
        Self {
            transport,
            next_id: AtomicU64::new(1),
            initialized: OnceCell::new(),
        }
    }

    /// Calls tool `name` with `args` and returns its structured result: `structuredContent`,
    /// else the first text content parsed as JSON. Runs the `initialize` handshake first, once
    /// per client (again after a failed attempt).
    pub async fn call_tool(&self, name: &str, args: Value) -> Result<Value, McpError> {
        self.initialized
            .get_or_try_init(|| self.initialize())
            .await?;
        let result = self
            .request("tools/call", json!({ "name": name, "arguments": args }))
            .await?;
        decode_tool_result(result)
    }

    async fn initialize(&self) -> Result<(), McpError> {
        let result = self
            .request(
                "initialize",
                json!({
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {
                        "name": "savvagent-runner",
                        "version": crate::VERSION,
                    },
                }),
            )
            .await?;
        let version = result
            .get("protocolVersion")
            .and_then(Value::as_str)
            .unwrap_or(PROTOCOL_VERSION);
        self.transport.set_protocol_version(version);
        self.transport
            .send(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
            .await?;
        Ok(())
    }

    async fn request(&self, method: &str, params: Value) -> Result<Value, McpError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let message = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
        let response = self
            .transport
            .send(message)
            .await?
            .ok_or_else(|| McpError::Protocol(format!("no answer to {method}")))?;
        if let Some(error) = response.get("error") {
            return Err(rpc_error(error));
        }
        response
            .get("result")
            .cloned()
            .ok_or_else(|| McpError::Protocol(format!("{method}: no result")))
    }
}

fn rpc_error(error: &Value) -> McpError {
    let data = error.get("data");
    McpError::Rpc {
        code: error.get("code").and_then(Value::as_i64).unwrap_or(0),
        kind: data
            .and_then(|d| d.get("code"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        retriable: data
            .and_then(|d| d.get("retriable"))
            .and_then(Value::as_bool)
            .unwrap_or(false),
        message: error
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("JSON-RPC error")
            .to_owned(),
    }
}

/// A `tools/call` result's payload.
fn decode_tool_result(result: Value) -> Result<Value, McpError> {
    let text = result
        .get("content")
        .and_then(Value::as_array)
        .and_then(|content| {
            content
                .iter()
                .find(|c| c.get("type").and_then(Value::as_str) == Some("text"))
        })
        .and_then(|c| c.get("text"))
        .and_then(Value::as_str);
    if result.get("isError").and_then(Value::as_bool) == Some(true) {
        return Err(McpError::Tool {
            message: text.unwrap_or("no message").to_owned(),
        });
    }
    if let Some(structured) = result.get("structuredContent") {
        return Ok(structured.clone());
    }
    let text = text.ok_or_else(|| McpError::Protocol("a tool result with no content".into()))?;
    serde_json::from_str(text)
        .map_err(|err| McpError::Protocol(format!("tool result is not JSON: {err}")))
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use serde_json::{Value, json};

    use super::{McpClient, McpError};
    use crate::transport::{BoxFuture, Transport, TransportError};

    /// Answers `initialize` and then hands out scripted `tools/call` answers.
    struct Scripted {
        sent: Mutex<Vec<Value>>,
        answers: Mutex<Vec<Value>>,
    }

    impl Scripted {
        fn new(answers: Vec<Value>) -> Arc<Self> {
            Arc::new(Self {
                sent: Mutex::new(Vec::new()),
                answers: Mutex::new(answers),
            })
        }

        fn methods(&self) -> Vec<String> {
            self.sent
                .lock()
                .expect("lock")
                .iter()
                .map(|m| m["method"].as_str().unwrap_or_default().to_owned())
                .collect()
        }
    }

    impl Transport for Scripted {
        fn send(&self, message: Value) -> BoxFuture<'_, Result<Option<Value>, TransportError>> {
            Box::pin(async move {
                self.sent.lock().expect("lock").push(message.clone());
                let id = message.get("id").cloned();
                let Some(id) = id else { return Ok(None) };
                if message["method"] == "initialize" {
                    return Ok(Some(json!({"jsonrpc": "2.0", "id": id,
                        "result": {"protocolVersion": "2025-06-18", "capabilities": {}}})));
                }
                let mut answer = self.answers.lock().expect("lock").remove(0);
                answer["id"] = id;
                Ok(Some(answer))
            })
        }
    }

    fn client(answers: Vec<Value>) -> (McpClient, Arc<Scripted>) {
        let transport = Scripted::new(answers);
        (McpClient::new(transport.clone()), transport)
    }

    #[tokio::test]
    async fn structured_content_wins_and_initialize_runs_once() {
        let (client, transport) = client(vec![
            json!({"jsonrpc": "2.0", "result": {"structuredContent": {"a": 1},
                "content": [{"type": "text", "text": "{\"a\":2}"}]}}),
            json!({"jsonrpc": "2.0", "result": {"content": [{"type": "text", "text": "{\"b\":3}"}]}}),
        ]);
        assert_eq!(
            client.call_tool("x", json!({})).await.expect("ok"),
            json!({"a": 1})
        );
        assert_eq!(
            client.call_tool("y", json!({})).await.expect("ok"),
            json!({"b": 3})
        );
        assert_eq!(
            transport.methods(),
            [
                "initialize",
                "notifications/initialized",
                "tools/call",
                "tools/call"
            ]
        );
    }

    #[tokio::test]
    async fn is_error_is_a_tool_error() {
        let (client, _) = client(vec![json!({"jsonrpc": "2.0", "result": {"isError": true,
            "content": [{"type": "text", "text": "boom"}]}})]);
        let err = client
            .call_tool("x", json!({}))
            .await
            .expect_err("tool error");
        assert_eq!(
            err,
            McpError::Tool {
                message: "boom".into()
            }
        );
        assert!(!err.is_transient());
    }

    #[tokio::test]
    async fn rpc_errors_carry_tower_code_and_retriable() {
        let (client, _) = client(vec![
            json!({"jsonrpc": "2.0", "error": {"code": -32602, "message": "not yours",
                "data": {"code": "not_claim_holder", "retriable": false}}}),
            json!({"jsonrpc": "2.0", "error": {"code": -32603, "message": "race",
                "data": {"code": "race_lost", "retriable": true}}}),
            json!({"jsonrpc": "2.0", "error": {"code": -32602, "message": "bad",
                "data": {"code": "invalid_agent_token", "retriable": false}}}),
        ]);
        let refused = client.call_tool("x", json!({})).await.expect_err("refused");
        assert_eq!(refused.kind(), Some("not_claim_holder"));
        assert!(refused.is_claim_refusal() && !refused.is_transient());
        let race = client.call_tool("x", json!({})).await.expect_err("race");
        assert!(race.is_transient() && !race.is_claim_refusal());
        let other = client.call_tool("x", json!({})).await.expect_err("other");
        assert!(!other.is_transient() && !other.is_claim_refusal());
    }

    #[tokio::test]
    async fn arguments_the_server_cannot_parse_are_a_refusal() {
        let (client, _) = client(vec![
            json!({"jsonrpc": "2.0", "error": {"code": -32602, "message":
                "failed to deserialize parameters: unknown field `hold`, expected one of `repo`"}}),
            json!({"jsonrpc": "2.0", "error": {"code": -32602, "message":
                "failed to deserialize parameters: invalid type: integer, expected a string"}}),
            json!({"jsonrpc": "2.0", "error": {"code": -32602, "message": "unknown field `hold`",
                "data": {"code": "not_claim_holder", "retriable": false}}}),
            json!({"jsonrpc": "2.0", "error": {"code": -32603, "message": "unknown field `hold`"}}),
        ]);
        let unknown = client.call_tool("x", json!({})).await.expect_err("unknown");
        assert!(unknown.is_refusal() && !unknown.is_transient());
        assert!(unknown.is_unknown_argument("hold"));
        assert!(!unknown.is_unknown_argument("repo"));
        let mistyped = client
            .call_tool("x", json!({}))
            .await
            .expect_err("mistyped");
        assert!(mistyped.is_refusal() && !mistyped.is_unknown_argument("hold"));
        // Tower's own refusal on the same JSON-RPC code is classed by its Tower code.
        let tower = client.call_tool("x", json!({})).await.expect_err("tower");
        assert!(!tower.is_refusal() && !tower.is_unknown_argument("hold"));
        assert!(tower.is_claim_refusal());
        let internal = client
            .call_tool("x", json!({}))
            .await
            .expect_err("internal");
        assert!(!internal.is_refusal() && !internal.is_unknown_argument("hold"));
    }

    /// RUN-66: Tower's MCP server answers arguments it cannot parse as a tool result with
    /// `isError: true`, not as JSON-RPC invalid params. It is the same refusal.
    #[tokio::test]
    async fn arguments_the_server_cannot_parse_as_a_tool_error_are_a_refusal() {
        let tool_error = |text: &str| {
            json!({"jsonrpc": "2.0", "result": {"isError": true,
                "content": [{"type": "text", "text": text}]}})
        };
        let (client, _) = client(vec![
            tool_error(
                "failed to deserialize parameters: unknown field `hold`, expected one of \
                 `repo`, `remote`, `kind`, `type`, `priority`, `title`, `body`, `spec`, \
                 `parent_epic`, `chore`",
            ),
            tool_error(
                "failed to deserialize parameters: invalid type: integer, expected a string",
            ),
            tool_error("unknown field `hold`: the tool's own failure"),
            tool_error(
                "failed to deserialize parameters: invalid type: string \"unknown field `hold`\", \
                 expected a sequence",
            ),
        ]);
        let unknown = client.call_tool("x", json!({})).await.expect_err("unknown");
        assert!(matches!(unknown, McpError::Tool { .. }), "{unknown:?}");
        assert!(unknown.is_refusal() && !unknown.is_transient());
        assert!(unknown.is_unknown_argument("hold"));
        assert!(!unknown.is_unknown_argument("repo"));
        let mistyped = client
            .call_tool("x", json!({}))
            .await
            .expect_err("mistyped");
        assert!(mistyped.is_refusal() && !mistyped.is_unknown_argument("hold"));
        // Any other tool failure is the tool's own, not a refusal of its arguments.
        let failed = client.call_tool("x", json!({})).await.expect_err("failed");
        assert!(!failed.is_refusal() && !failed.is_unknown_argument("hold"));
        // A value the error echoes does not name the unknown field.
        let echoed = client.call_tool("x", json!({})).await.expect_err("echoed");
        assert!(echoed.is_refusal() && !echoed.is_unknown_argument("hold"));
    }

    #[test]
    fn transport_errors_map_to_their_classes() {
        let unreachable = McpError::from(TransportError::Unreachable("connect refused".into()));
        assert!(unreachable.is_transient());
        assert_eq!(
            McpError::from(TransportError::Unauthorized(401)),
            McpError::Unauthorized(401)
        );
        assert!(!McpError::from(TransportError::Status(404)).is_transient());
    }
}
