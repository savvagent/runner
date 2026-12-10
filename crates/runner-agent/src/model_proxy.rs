//! The runner-side model endpoint (RUN-16): the agent reaches the model API through it, so the
//! real API key never enters the sandbox.
//!
//! The agent's sandbox gets `ANTHROPIC_BASE_URL=http://127.0.0.1:<port>` and, as its API key, a
//! per-run token ([`ModelProxy::token`]). The sandbox bridges that loopback port to this proxy in
//! the runner (a [`LoopbackService`]), which for each connection:
//!
//! 1. reads one HTTP/1.1 request head, within a size cap and one deadline for the whole head;
//! 2. forwards only what Claude Code needs: `POST /v1/messages`, `POST /v1/messages/count_tokens`,
//!    `GET /v1/models` and `GET /v1/models/<id>`, with no query but `beta=true`. The rest of the
//!    API the key opens (files, batches, admin, agents and sessions) is refused, so code in the
//!    sandbox that reads the token can't use the key for anything but model calls;
//! 3. requires the run's token in `x-api-key` or `authorization: Bearer`, compared in constant
//!    time; every such header present must carry it, and a request without one is refused;
//! 4. refuses `transfer-encoding` and more than one `content-length`, and reads exactly
//!    `content-length` body bytes; nothing the client sends after it is read, so a second,
//!    pipelined request can't ride along on the key;
//! 5. checks a `POST` body: it must be a JSON object with no `mcp_servers` or `container`, every
//!    tool must be a client tool (no `type`, or `custom`), and nothing may reference an uploaded
//!    file (`file_id`). Server tools (web fetch and search, code execution) and MCP servers would
//!    have the API reach hosts the sandbox's egress allowlist doesn't name, and files would reach
//!    data other users of the key uploaded;
//! 6. passes on only the `anthropic-beta` flags in [`ALLOWED_BETAS`] (the ones the pinned Claude
//!    Code sends), dropping the others;
//! 7. sends the request to `api.anthropic.com:443` over TLS with the client's auth headers and
//!    hop-by-hop headers removed, the real key in `x-api-key` and `connection: close`;
//! 8. relays the response back until the upstream closes.
//!
//! At most [`MAX_IN_FLIGHT`] requests run at once per proxy; past that the agent gets a 429 and
//! retries. The token is good for nothing but this proxy, which lives as long as the agent run
//! that made it. Errors the proxy writes itself are fixed text; nothing it returns or logs
//! carries the key.
//!
//! Spend is not metered here: `--max-budget-usd` binds Claude Code, not a process in the sandbox
//! that calls the proxy itself, so the key's own spend cap is the hard limit.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use savvagent_sandbox::LoopbackService;

use crate::adapter::{AgentError, ApiKey};

/// The model API host the proxy forwards to, over TLS on port 443.
pub const MODEL_HOST: &str = "api.anthropic.com";
const MODEL_PORT_UPSTREAM: u16 = 443;
/// Every token starts with this, so it is recognizable (and never mistaken for a real key).
pub const TOKEN_PREFIX: &str = "savvagent-run-";
/// The longest request head accepted.
const MAX_HEAD: usize = 64 * 1024;
/// The largest request body accepted: the Messages API's own limit.
const MAX_BODY: u64 = 32 << 20;
/// How long a client has to send its whole request head.
const HEAD_TIMEOUT: Duration = Duration::from_secs(30);
/// The most requests one proxy forwards at once (bodies are held in memory to be checked).
pub const MAX_IN_FLIGHT: usize = 16;
/// The `anthropic-beta` flags passed on: what Claude Code 2.1.341 (the only version the adapter
/// runs) sends. Others are dropped, so a flag that opens files, MCP servers or other server-side
/// reach never reaches the API. Widening the supported Claude Code range means re-checking this.
pub const ALLOWED_BETAS: &[&str] = &[
    "claude-code-20250219",
    "interleaved-thinking-2025-05-14",
    "context-management-2025-06-27",
    "per-turn-control-2026-07-01",
    "mid-conversation-tool-changes-2026-07-01",
    "thinking-token-count-2026-05-13",
    "effort-2025-11-24",
    "thinking-display-updates-2026-08-18",
];
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long either side may stay silent once the request is under way. Long enough for a model
/// stream that pauses while the model thinks; the same as the egress proxy's.
const IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// Request headers never forwarded: the client's credentials (replaced by the key), the host
/// (set to the upstream's), the length (set from the one checked here) and hop-by-hop headers.
const DROPPED_HEADERS: &[&str] = &[
    "authorization",
    "x-api-key",
    "host",
    "content-length",
    // Rebuilt from the allowed flags.
    "anthropic-beta",
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authorization",
    "proxy-authenticate",
    "te",
    "trailer",
    "upgrade",
    // The body is sent without waiting for a 100 Continue.
    "expect",
];

/// Where requests go.
enum Upstream {
    Tls {
        host: &'static str,
        port: u16,
        config: Arc<rustls::ClientConfig>,
    },
    /// Plain TCP to a local fake, for this module's tests only: the key never travels in clear
    /// text outside them.
    #[cfg(test)]
    Plain(std::net::SocketAddr),
}

/// The loopback endpoint one agent run talks to instead of the model API. See the module docs.
pub struct ModelProxy {
    key: ApiKey,
    token: String,
    upstream: Upstream,
    in_flight: Arc<AtomicUsize>,
}

/// One of [`MAX_IN_FLIGHT`], given back on drop.
struct InFlight(Arc<AtomicUsize>);

impl InFlight {
    fn take(n: &Arc<AtomicUsize>) -> Option<Self> {
        let mut v = n.load(Ordering::SeqCst);
        loop {
            if v >= MAX_IN_FLIGHT {
                return None;
            }
            match n.compare_exchange(v, v + 1, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => return Some(Self(Arc::clone(n))),
                Err(now) => v = now,
            }
        }
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl std::fmt::Debug for ModelProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ModelProxy")
            .field("key", &self.key)
            .field("token", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

/// 32 random bytes from `/dev/urandom`, hex, after [`TOKEN_PREFIX`].
fn new_token() -> Result<String, AgentError> {
    let mut b = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .map_err(|source| AgentError::Io {
            what: "read /dev/urandom for the run's model token",
            source,
        })?;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(format!("{TOKEN_PREFIX}{hex}"))
}

impl ModelProxy {
    /// A proxy to [`MODEL_HOST`] that adds `api_key`, with a fresh token.
    pub fn new(api_key: ApiKey) -> Result<Self, AgentError> {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        // The process's crypto provider: rustls picks ring, the only one the workspace enables
        // (it would panic if a build enabled both ring and aws-lc-rs; every test that builds a
        // proxy would show it). `ring::default_provider` itself is deprecated in rustls 0.23.48.
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            key: api_key,
            token: new_token()?,
            upstream: Upstream::Tls {
                host: MODEL_HOST,
                port: MODEL_PORT_UPSTREAM,
                config: Arc::new(config),
            },
            in_flight: Arc::new(AtomicUsize::new(0)),
        })
    }

    #[cfg(test)]
    fn plain(api_key: ApiKey, addr: std::net::SocketAddr) -> Self {
        Self {
            key: api_key,
            token: new_token().expect("token"),
            upstream: Upstream::Plain(addr),
            in_flight: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// The run's token: what the agent sends as its API key. It opens this proxy only.
    pub fn token(&self) -> &str {
        &self.token
    }

    fn host(&self) -> &str {
        match &self.upstream {
            Upstream::Tls { host, .. } => host,
            #[cfg(test)]
            Upstream::Plain(_) => MODEL_HOST,
        }
    }

    fn connect(&self) -> io::Result<Box<dyn ReadWrite>> {
        match &self.upstream {
            Upstream::Tls { host, port, config } => {
                let tcp = dial((*host, *port))?;
                let name = rustls::pki_types::ServerName::try_from(*host)
                    .map_err(|e| io::Error::other(e.to_string()))?;
                let conn = rustls::ClientConnection::new(Arc::clone(config), name)
                    .map_err(io::Error::other)?;
                Ok(Box::new(rustls::StreamOwned::new(conn, tcp)))
            }
            #[cfg(test)]
            Upstream::Plain(addr) => Ok(Box::new(dial(*addr)?)),
        }
    }

    /// Whether the request carries this run's token, and only this run's token.
    fn authorized(&self, headers: &[(String, String)]) -> bool {
        let mut presented = false;
        let mut ok = true;
        for (name, value) in headers {
            let offered = match name.as_str() {
                "x-api-key" => Some(value.as_str()),
                "authorization" => Some(value.strip_prefix("Bearer ").unwrap_or("")),
                _ => None,
            };
            if let Some(offered) = offered {
                presented = true;
                ok &= constant_time_eq(offered.as_bytes(), self.token.as_bytes());
            }
        }
        presented && ok
    }

    fn handle(&self, mut client: UnixStream) -> io::Result<()> {
        client.set_write_timeout(Some(IDLE_TIMEOUT))?;
        let Some((head, early)) = read_head(&mut client, Instant::now() + HEAD_TIMEOUT)? else {
            return refuse(&mut client, Refusal::BadRequest);
        };
        let req = match parse_head(&head) {
            Ok(req) => req,
            Err(refusal) => return refuse(&mut client, refusal),
        };
        if !self.authorized(&req.headers) {
            return refuse(&mut client, Refusal::Unauthorized);
        }
        let Some(_slot) = InFlight::take(&self.in_flight) else {
            return refuse(&mut client, Refusal::Busy);
        };
        // Exactly the body, and not one byte more.
        let len = usize::try_from(req.length).map_err(io::Error::other)?;
        let mut body = early;
        body.truncate(len);
        if body.len() < len {
            client.set_read_timeout(Some(IDLE_TIMEOUT))?;
            let want = (len - body.len()) as u64;
            let got = Read::take(&mut client, want).read_to_end(&mut body)?;
            if (got as u64) < want {
                // The client went away mid-body: nothing is sent on.
                let _ = client.shutdown(Shutdown::Both);
                return Ok(());
            }
        }
        if req.method == "POST"
            && let Err(refusal) = check_body(&body)
        {
            return refuse(&mut client, refusal);
        }
        let mut upstream = match self.connect() {
            Ok(u) => u,
            Err(_) => return refuse(&mut client, Refusal::Unreachable),
        };
        let sent = upstream
            .write_all(&self.upstream_head(&req))
            .and_then(|()| upstream.write_all(&body))
            .and_then(|()| upstream.flush());
        // The API may answer (a 4xx, say) and close before it has read the whole body: relay
        // whatever it said, and only make up a 502 when it said nothing.
        // A TLS peer that closes without close_notify ends the copy with an error; either way the
        // response is over.
        let relayed = relay_response(&mut upstream, &mut client);
        if sent.is_err() && relayed == 0 {
            return refuse(&mut client, Refusal::Unreachable);
        }
        let _ = client.shutdown(Shutdown::Both);
        Ok(())
    }

    /// The head sent upstream: the request line as received, then the kept headers, then the
    /// host, the key, the checked length and `connection: close`.
    fn upstream_head(&self, req: &Request) -> Vec<u8> {
        let mut head = format!(
            "{} {} HTTP/1.1\r\nhost: {}\r\n",
            req.method,
            req.target,
            self.host()
        );
        let mut betas: Vec<&str> = Vec::new();
        for (name, value) in &req.headers {
            if name == "anthropic-beta" {
                for flag in value.split(',').map(str::trim) {
                    if ALLOWED_BETAS.contains(&flag) && !betas.contains(&flag) {
                        betas.push(flag);
                    }
                }
            } else if !DROPPED_HEADERS.contains(&name.as_str()) {
                head.push_str(name);
                head.push_str(": ");
                head.push_str(value);
                head.push_str("\r\n");
            }
        }
        if !betas.is_empty() {
            head.push_str("anthropic-beta: ");
            head.push_str(&betas.join(","));
            head.push_str("\r\n");
        }
        head.push_str("x-api-key: ");
        head.push_str(self.key.expose());
        head.push_str("\r\n");
        if req.method == "POST" || req.length > 0 {
            head.push_str(&format!("content-length: {}\r\n", req.length));
        }
        head.push_str("connection: close\r\n\r\n");
        head.into_bytes()
    }
}

impl LoopbackService for ModelProxy {
    fn serve(&self, conn: UnixStream) {
        let _ = self.handle(conn);
    }
}

/// Copy the upstream's response to the client; returns how many bytes were relayed.
fn relay_response(upstream: &mut dyn ReadWrite, client: &mut UnixStream) -> u64 {
    let mut buf = [0u8; 16 * 1024];
    let mut total = 0u64;
    loop {
        let n = match upstream.read(&mut buf) {
            Ok(0) => return total,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return total,
        };
        if client.write_all(&buf[..n]).is_err() {
            // The client is gone (or the sandbox ended and cut it off): stop reading the answer.
            return total.max(1);
        }
        total += n as u64;
    }
}

/// What a `POST` body may hold; see the module docs.
fn check_body(body: &[u8]) -> Result<(), Refusal> {
    let value: serde_json::Value = serde_json::from_slice(body).map_err(|_| Refusal::BadRequest)?;
    let obj = value.as_object().ok_or(Refusal::BadRequest)?;
    if obj.contains_key("mcp_servers") || obj.contains_key("container") {
        return Err(Refusal::Forbidden);
    }
    if let Some(tools) = obj.get("tools") {
        let tools = tools.as_array().ok_or(Refusal::BadRequest)?;
        for tool in tools {
            let tool = tool.as_object().ok_or(Refusal::BadRequest)?;
            match tool.get("type") {
                None => {}
                Some(serde_json::Value::String(t)) if t == "custom" => {}
                Some(_) => return Err(Refusal::Forbidden),
            }
        }
    }
    if names_a_file(&value) {
        return Err(Refusal::Forbidden);
    }
    Ok(())
}

/// Whether any object in `v` has a `file_id` key (a reference to an uploaded file).
fn names_a_file(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::Object(o) => o.contains_key("file_id") || o.values().any(names_a_file),
        serde_json::Value::Array(a) => a.iter().any(names_a_file),
        _ => false,
    }
}

trait ReadWrite: Read + Write + Send {}
impl<T: Read + Write + Send> ReadWrite for T {}

fn dial(addr: impl ToSocketAddrs) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "no address");
    for a in addr.to_socket_addrs()? {
        match TcpStream::connect_timeout(&a, CONNECT_TIMEOUT) {
            Ok(s) => {
                s.set_read_timeout(Some(IDLE_TIMEOUT))?;
                s.set_write_timeout(Some(IDLE_TIMEOUT))?;
                s.set_nodelay(true)?;
                return Ok(s);
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    // The token's length is no secret (it is fixed); its bytes are.
    if a.len() != b.len() {
        return false;
    }
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

/// A parsed, checked request head.
#[derive(Debug)]
struct Request {
    method: String,
    target: String,
    /// Header names lowercased, values trimmed.
    headers: Vec<(String, String)>,
    /// The body's exact length.
    length: u64,
}

/// Why the proxy answered a request itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refusal {
    BadRequest,
    Unauthorized,
    Forbidden,
    LengthRequired,
    TooLarge,
    Busy,
    Unreachable,
}

impl Refusal {
    fn status(self) -> &'static str {
        match self {
            Self::BadRequest => "400 Bad Request",
            Self::Unauthorized => "401 Unauthorized",
            Self::Forbidden => "403 Forbidden",
            Self::LengthRequired => "411 Length Required",
            Self::TooLarge => "413 Payload Too Large",
            Self::Busy => "429 Too Many Requests",
            Self::Unreachable => "502 Bad Gateway",
        }
    }

    /// Anthropic's error shape, so the agent reports it like any API error.
    fn body(self) -> &'static str {
        match self {
            Self::BadRequest => {
                r#"{"type":"error","error":{"type":"invalid_request_error","message":"the runner's model proxy refused a malformed request"}}"#
            }
            Self::Unauthorized => {
                r#"{"type":"error","error":{"type":"authentication_error","message":"the runner's model proxy needs this run's token"}}"#
            }
            Self::Forbidden => {
                r#"{"type":"error","error":{"type":"permission_error","message":"the runner's model proxy does not forward this request"}}"#
            }
            Self::LengthRequired => {
                r#"{"type":"error","error":{"type":"invalid_request_error","message":"the runner's model proxy needs a content-length and no transfer-encoding"}}"#
            }
            Self::TooLarge => {
                r#"{"type":"error","error":{"type":"request_too_large","message":"the request is larger than the runner's model proxy accepts"}}"#
            }
            Self::Busy => {
                r#"{"type":"error","error":{"type":"rate_limit_error","message":"the runner's model proxy has too many requests in flight"}}"#
            }
            Self::Unreachable => {
                r#"{"type":"error","error":{"type":"api_error","message":"the runner's model proxy could not reach the model API"}}"#
            }
        }
    }
}

fn refuse(conn: &mut UnixStream, refusal: Refusal) -> io::Result<()> {
    let body = refusal.body();
    let res = conn.write_all(
        format!(
            "HTTP/1.1 {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            refusal.status(),
            body.len()
        )
        .as_bytes(),
    );
    let _ = conn.shutdown(Shutdown::Both);
    res
}

/// A stream whose reads can time out.
trait TimedRead: Read {
    fn set_read_timeout(&self, d: Option<Duration>) -> io::Result<()>;
}
impl TimedRead for UnixStream {
    fn set_read_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        UnixStream::set_read_timeout(self, d)
    }
}
impl TimedRead for TcpStream {
    fn set_read_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, d)
    }
}

/// Read the request head by `deadline`; returns it (without the blank line) and the bytes that
/// followed it. A client that dribbles bytes can't stretch the deadline.
fn read_head(
    conn: &mut impl TimedRead,
    deadline: Instant,
) -> io::Result<Option<(Vec<u8>, Vec<u8>)>> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf.split_off(end + 4);
            buf.truncate(end);
            return Ok(Some((buf, rest)));
        }
        if buf.len() > MAX_HEAD {
            return Ok(None);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(None);
        }
        conn.set_read_timeout(Some(left))?;
        let n = match conn.read(&mut chunk) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Ok(None);
            }
            Err(e) => return Err(e),
        };
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// RFC 9110 token characters, for header names.
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// A header value may hold visible ASCII, spaces and tabs: no CR, LF, NUL or other controls, so
/// nothing can start a new line in the head sent upstream.
fn valid_value(v: &str) -> bool {
    v.bytes().all(|b| b == b'\t' || (b' '..=b'~').contains(&b))
}

/// Whether `method target` is one of the requests the proxy forwards (see the module docs).
/// Anything else is refused: the key opens far more of the API than the agent needs.
fn allowed_route(method: &str, target: &str) -> Result<(), Refusal> {
    if !target.bytes().all(|b| (b'!'..=b'~').contains(&b)) {
        return Err(Refusal::BadRequest);
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };
    if !matches!(query, None | Some("beta=true")) {
        return Err(Refusal::Forbidden);
    }
    let ok = match method {
        "POST" => matches!(path, "/v1/messages" | "/v1/messages/count_tokens"),
        "GET" => {
            path == "/v1/models"
                || path.strip_prefix("/v1/models/").is_some_and(|id| {
                    !id.is_empty()
                        && !id.bytes().all(|b| b == b'.')
                        && id
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                })
        }
        _ => false,
    };
    if ok { Ok(()) } else { Err(Refusal::Forbidden) }
}

fn parse_head(head: &[u8]) -> Result<Request, Refusal> {
    let text = std::str::from_utf8(head).map_err(|_| Refusal::BadRequest)?;
    let mut lines = text.split("\r\n");
    let line = lines.next().ok_or(Refusal::BadRequest)?;
    let mut words = line.split(' ');
    let (method, target, version) = match (words.next(), words.next(), words.next(), words.next()) {
        (Some(m), Some(t), Some(v), None) => (m, t, v),
        _ => return Err(Refusal::BadRequest),
    };
    if !matches!(method, "GET" | "POST") || !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return Err(Refusal::BadRequest);
    }
    allowed_route(method, target)?;
    let mut headers = Vec::new();
    let mut length: Option<u64> = None;
    for line in lines {
        // No obs-fold, no stray CR or LF: one header per line, `name: value`.
        let (name, value) = line.split_once(':').ok_or(Refusal::BadRequest)?;
        if name.is_empty() || !name.bytes().all(is_tchar) || !valid_value(value) {
            return Err(Refusal::BadRequest);
        }
        let name = name.to_ascii_lowercase();
        let value = value.trim_matches([' ', '\t']).to_owned();
        match name.as_str() {
            "transfer-encoding" => return Err(Refusal::LengthRequired),
            "content-length" => {
                if length.is_some()
                    || value.is_empty()
                    || !value.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err(Refusal::BadRequest);
                }
                let n: u64 = value.parse().map_err(|_| Refusal::TooLarge)?;
                if n > MAX_BODY {
                    return Err(Refusal::TooLarge);
                }
                length = Some(n);
            }
            _ => {}
        }
        headers.push((name, value));
    }
    let length = length.unwrap_or(0);
    if method == "GET" && length > 0 {
        return Err(Refusal::BadRequest);
    }
    Ok(Request {
        method: method.to_owned(),
        target: target.to_owned(),
        headers,
        length,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;

    const KEY: &str = "sk-ant-api03-real-key-for-tests-only";

    /// A fake model API: records what it received (head and body, by content-length) and answers.
    fn fake_upstream(answer: &'static [u8]) -> (std::net::SocketAddr, mpsc::Receiver<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut s) = conn else { continue };
                let deadline = Instant::now() + Duration::from_secs(10);
                let Ok(Some((head, mut body))) = read_head(&mut s, deadline) else {
                    continue;
                };
                let text = String::from_utf8_lossy(&head).to_ascii_lowercase();
                let len: usize = text
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length: "))
                    .and_then(|v| v.trim().parse().ok())
                    .unwrap_or(0);
                while body.len() < len {
                    let mut b = [0u8; 1024];
                    match s.read(&mut b) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => body.extend_from_slice(&b[..n]),
                    }
                }
                let mut got = head;
                got.extend_from_slice(b"\r\n\r\n");
                got.extend_from_slice(&body);
                let _ = s.write_all(answer);
                let _ = s.shutdown(Shutdown::Both);
                let _ = tx.send(got);
            }
        });
        (addr, rx)
    }

    fn proxy(addr: std::net::SocketAddr) -> Arc<ModelProxy> {
        Arc::new(ModelProxy::plain(ApiKey::new(KEY).expect("key"), addr))
    }

    /// Send `request` through the proxy; returns its whole response.
    fn send(proxy: &Arc<ModelProxy>, request: &[u8]) -> String {
        let (mut client, server) = UnixStream::pair().expect("pair");
        let p = Arc::clone(proxy);
        let t = thread::spawn(move || p.serve(server));
        client.write_all(request).expect("write");
        let _ = client.shutdown(Shutdown::Write);
        let mut out = String::new();
        let _ = client.read_to_string(&mut out);
        t.join().expect("serve");
        out
    }

    fn post(token_header: &str, body: &str) -> Vec<u8> {
        format!(
            "POST /v1/messages?beta=true HTTP/1.1\r\nHost: 127.0.0.1:3129\r\n{token_header}\r\n\
             Content-Type: application/json\r\nConnection: keep-alive\r\nExpect: 100-continue\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    const OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok";

    #[test]
    fn forwards_with_the_key_swapped_in() {
        let (addr, rx) = fake_upstream(OK);
        let p = proxy(addr);
        let out = send(&p, &post(&format!("x-api-key: {}", p.token()), "{\"a\":1}"));
        assert!(out.starts_with("HTTP/1.1 200 OK"), "{out}");
        assert!(out.ends_with("ok"), "{out}");
        let got = String::from_utf8(rx.recv().expect("upstream")).expect("utf8");
        assert!(
            got.starts_with("POST /v1/messages?beta=true HTTP/1.1\r\n"),
            "{got}"
        );
        assert!(got.contains(&format!("x-api-key: {KEY}\r\n")), "{got}");
        assert!(got.contains("host: api.anthropic.com\r\n"), "{got}");
        assert!(got.contains("connection: close\r\n"), "{got}");
        assert!(got.contains("content-type: application/json\r\n"), "{got}");
        assert!(!got.contains(p.token()), "the token went upstream: {got}");
        assert!(
            !got.contains("keep-alive") && !got.contains("100-continue"),
            "{got}"
        );
        assert!(!got.contains("127.0.0.1:3129"), "{got}");
        assert!(got.ends_with("\r\n\r\n{\"a\":1}"), "{got}");
        assert_eq!(got.matches("x-api-key").count(), 1);
    }

    #[test]
    fn a_bearer_token_is_accepted_and_removed() {
        let (addr, rx) = fake_upstream(OK);
        let p = proxy(addr);
        let out = send(
            &p,
            &post(&format!("Authorization: Bearer {}", p.token()), "{}"),
        );
        assert!(out.starts_with("HTTP/1.1 200"), "{out}");
        let got = String::from_utf8(rx.recv().expect("upstream")).expect("utf8");
        assert!(!got.to_ascii_lowercase().contains("authorization"), "{got}");
        assert!(got.contains(&format!("x-api-key: {KEY}\r\n")), "{got}");
    }

    #[test]
    fn a_missing_or_wrong_token_never_reaches_upstream() {
        let (addr, rx) = fake_upstream(OK);
        let p = proxy(addr);
        let wrong = format!("{TOKEN_PREFIX}{}", "0".repeat(64));
        for header in [
            String::from("X-Other: 1"),
            format!("x-api-key: {wrong}"),
            format!("x-api-key: {KEY}"),
            format!("Authorization: Bearer {wrong}"),
            format!("Authorization: {}", p.token()),
            // One right and one wrong: refused.
            format!("x-api-key: {}\r\nAuthorization: Bearer {wrong}", p.token()),
        ] {
            let out = send(&p, &post(&header, "{}"));
            assert!(out.starts_with("HTTP/1.1 401"), "{header}: {out}");
            assert!(out.contains("authentication_error"), "{out}");
            assert!(!out.contains(KEY), "{out}");
        }
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
    }

    #[test]
    fn only_the_model_routes_and_known_methods_pass() {
        let (addr, rx) = fake_upstream(OK);
        let p = proxy(addr);
        let t = p.token().to_owned();
        for (req, status) in [
            (
                format!("POST /admin HTTP/1.1\r\nx-api-key: {t}\r\n\r\n"),
                "403",
            ),
            (
                format!("GET /v1/files HTTP/1.1\r\nx-api-key: {t}\r\n\r\n"),
                "403",
            ),
            (
                format!("GET /v1/files/file_1/content HTTP/1.1\r\nx-api-key: {t}\r\n\r\n"),
                "403",
            ),
            (
                format!(
                    "POST /v1/messages/batches HTTP/1.1\r\nx-api-key: {t}\r\nContent-Length: 2\r\n\r\n{{}}"
                ),
                "403",
            ),
            (
                format!("POST /v1/messages?x=1 HTTP/1.1\r\nx-api-key: {t}\r\n\r\n"),
                "403",
            ),
            (
                format!("GET /v1/messages HTTP/1.1\r\nx-api-key: {t}\r\n\r\n"),
                "403",
            ),
            (
                format!("POST /v1/models HTTP/1.1\r\nx-api-key: {t}\r\n\r\n"),
                "403",
            ),
            (
                format!("GET /v1/models/.. HTTP/1.1\r\nx-api-key: {t}\r\n\r\n"),
                "403",
            ),
            (
                format!("GET /v1/models/a/b HTTP/1.1\r\nx-api-key: {t}\r\n\r\n"),
                "403",
            ),
            (
                format!(
                    "GET /v1/models HTTP/1.1\r\nx-api-key: {t}\r\nContent-Length: 2\r\n\r\n{{}}"
                ),
                "400",
            ),
            (
                format!("POST /v1/../admin HTTP/1.1\r\nx-api-key: {t}\r\n\r\n"),
                "403",
            ),
            (
                format!("POST /v1/%2e%2e/x HTTP/1.1\r\nx-api-key: {t}\r\n\r\n"),
                "403",
            ),
            (
                format!("POST http://evil.example/v1/messages HTTP/1.1\r\nx-api-key: {t}\r\n\r\n"),
                "403",
            ),
            (
                format!("DELETE /v1/messages HTTP/1.1\r\nx-api-key: {t}\r\n\r\n"),
                "400",
            ),
            (
                format!("CONNECT api.anthropic.com:443 HTTP/1.1\r\nx-api-key: {t}\r\n\r\n"),
                "400",
            ),
            (
                format!("POST /v1/messages HTTP/2.0\r\nx-api-key: {t}\r\n\r\n"),
                "400",
            ),
        ] {
            let out = send(&p, req.as_bytes());
            assert!(
                out.starts_with(&format!("HTTP/1.1 {status}")),
                "{req}: {out}"
            );
        }
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
    }

    #[test]
    fn ambiguous_framing_and_header_tricks_are_refused() {
        let (addr, rx) = fake_upstream(OK);
        let p = proxy(addr);
        let t = p.token().to_owned();
        for (req, status) in [
            (
                format!(
                    "POST /v1/messages HTTP/1.1\r\nx-api-key: {t}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
                ),
                "411",
            ),
            (
                format!(
                    "POST /v1/messages HTTP/1.1\r\nx-api-key: {t}\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{{}}"
                ),
                "400",
            ),
            (
                format!(
                    "POST /v1/messages HTTP/1.1\r\nx-api-key: {t}\r\nContent-Length: -1\r\n\r\n"
                ),
                "400",
            ),
            (
                format!(
                    "POST /v1/messages HTTP/1.1\r\nx-api-key: {t}\r\nContent-Length: 999999999999\r\n\r\n"
                ),
                "413",
            ),
            (
                format!("POST /v1/messages HTTP/1.1\r\nx-api-key: {t}\r\nX-A : b\r\n\r\n"),
                "400",
            ),
            (
                format!("POST /v1/messages HTTP/1.1\r\nx-api-key: {t}\r\nX-A: b\0c\r\n\r\n"),
                "400",
            ),
            (
                format!("POST /v1/messages HTTP/1.1\r\nx-api-key: {t}\r\n folded: value\r\n\r\n"),
                "400",
            ),
            (
                format!("POST /v1/messages HTTP/1.1\r\nx-api-key: {t}\r\nX-A: b\rc\r\n\r\n"),
                "400",
            ),
            (
                format!("POST /v1/messages HTTP/1.1\r\nx-api-key: {t}\nX-Injected: 1\r\n\r\n"),
                "400",
            ),
        ] {
            let out = send(&p, req.as_bytes());
            assert!(
                out.starts_with(&format!("HTTP/1.1 {status}")),
                "{req:?}: {out}"
            );
        }
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
    }

    #[test]
    fn a_pipelined_second_request_is_not_forwarded() {
        let (addr, rx) = fake_upstream(OK);
        let p = proxy(addr);
        let t = p.token().to_owned();
        let mut req = post(&format!("x-api-key: {t}"), "{}");
        req.extend_from_slice(b"POST /v1/messages HTTP/1.1\r\nContent-Length: 0\r\n\r\n");
        let out = send(&p, &req);
        assert!(out.starts_with("HTTP/1.1 200"), "{out}");
        let got = String::from_utf8(rx.recv().expect("upstream")).expect("utf8");
        assert!(got.ends_with("\r\n\r\n{}"), "{got}");
        assert_eq!(got.matches("POST ").count(), 1, "{got}");
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
    }

    #[test]
    fn a_large_streamed_body_and_response_pass_whole() {
        static BIG: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
        let answer = BIG.get_or_init(|| {
            let body = "x".repeat(300_000);
            format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: {}\r\n\r\n{body}",
                body.len()
            )
            .into_bytes()
        });
        let (addr, rx) = fake_upstream(answer);
        let p = proxy(addr);
        let body = format!(
            r#"{{"messages":[{{"role":"user","content":"{}"}}]}}"#,
            "y".repeat(500_000)
        );
        let out = send(&p, &post(&format!("x-api-key: {}", p.token()), &body));
        assert_eq!(out.len(), answer.len());
        let got = rx.recv().expect("upstream");
        assert!(got.ends_with(body.as_bytes()));
    }

    #[test]
    fn an_unreachable_upstream_is_a_502_without_the_key() {
        let addr = TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .expect("addr");
        let p = proxy(addr); // nothing listens there any more
        let out = send(&p, &post(&format!("x-api-key: {}", p.token()), "{}"));
        assert!(out.starts_with("HTTP/1.1 502"), "{out}");
        assert!(!out.contains(KEY) && !out.contains(p.token()), "{out}");
    }

    #[test]
    fn the_model_routes_pass() {
        let (addr, rx) = fake_upstream(OK);
        let p = proxy(addr);
        let t = p.token().to_owned();
        for req in [
            format!("GET /v1/models HTTP/1.1\r\nx-api-key: {t}\r\n\r\n"),
            format!("GET /v1/models/claude-opus-5-5 HTTP/1.1\r\nx-api-key: {t}\r\n\r\n"),
            format!(
                "POST /v1/messages/count_tokens?beta=true HTTP/1.1\r\nx-api-key: {t}\r\n\
                 Content-Length: 2\r\n\r\n{{}}"
            ),
        ] {
            let out = send(&p, req.as_bytes());
            assert!(out.starts_with("HTTP/1.1 200"), "{req}: {out}");
            rx.recv().expect("upstream");
        }
    }

    #[test]
    fn bodies_that_reach_beyond_the_model_are_refused() {
        let (addr, rx) = fake_upstream(OK);
        let p = proxy(addr);
        let auth = format!("x-api-key: {}", p.token());
        for (body, status) in [
            (
                r#"{"mcp_servers":[{"type":"url","url":"https://evil.example"}]}"#,
                "403",
            ),
            (r#"{"container":"c1"}"#, "403"),
            (
                r#"{"tools":[{"type":"web_fetch_20250910","name":"web_fetch"}]}"#,
                "403",
            ),
            (
                r#"{"tools":[{"type":"web_search_20250305","name":"web_search"}]}"#,
                "403",
            ),
            (
                r#"{"tools":[{"type":"code_execution_20250825","name":"x"}]}"#,
                "403",
            ),
            (
                r#"{"messages":[{"role":"user","content":[{"type":"document","source":{"type":"file","file_id":"file_1"}}]}]}"#,
                "403",
            ),
            (r#"{"tools":"Bash"}"#, "400"),
            ("[]", "400"),
            ("not json", "400"),
        ] {
            let out = send(&p, &post(&auth, body));
            assert!(
                out.starts_with(&format!("HTTP/1.1 {status}")),
                "{body}: {out}"
            );
        }
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
        // Client tools, as Claude Code sends them, pass, and "file_id" in text is only text.
        let body = r#"{"tools":[{"name":"Bash","input_schema":{}},{"type":"custom","name":"X"}],"messages":[{"role":"user","content":"file_id"}]}"#;
        let out = send(&p, &post(&auth, body));
        assert!(out.starts_with("HTTP/1.1 200"), "{out}");
        rx.recv().expect("upstream");
    }

    #[test]
    fn only_known_beta_flags_are_passed_on() {
        let (addr, rx) = fake_upstream(OK);
        let p = proxy(addr);
        let auth = format!(
            "x-api-key: {}\r\nanthropic-beta: claude-code-20250219, files-api-2025-04-14,\
             effort-2025-11-24\r\nAnthropic-Beta: mcp-client-2025-04-04",
            p.token()
        );
        let out = send(&p, &post(&auth, "{}"));
        assert!(out.starts_with("HTTP/1.1 200"), "{out}");
        let got = String::from_utf8(rx.recv().expect("upstream")).expect("utf8");
        assert!(
            got.contains("anthropic-beta: claude-code-20250219,effort-2025-11-24\r\n"),
            "{got}"
        );
        assert!(
            !got.contains("files-api") && !got.contains("mcp-client"),
            "{got}"
        );
        assert_eq!(
            got.to_ascii_lowercase().matches("anthropic-beta").count(),
            1
        );
    }

    #[test]
    fn past_the_in_flight_cap_the_agent_is_told_to_retry() {
        let (addr, rx) = fake_upstream(OK);
        let p = proxy(addr);
        let held: Vec<_> = (0..MAX_IN_FLIGHT)
            .map(|_| InFlight::take(&p.in_flight).expect("slot"))
            .collect();
        let out = send(&p, &post(&format!("x-api-key: {}", p.token()), "{}"));
        assert!(out.starts_with("HTTP/1.1 429"), "{out}");
        assert!(out.contains("rate_limit_error"), "{out}");
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
        drop(held);
        let out = send(&p, &post(&format!("x-api-key: {}", p.token()), "{}"));
        assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    }

    #[test]
    fn a_dribbled_head_ends_at_the_deadline() {
        let (mut client, mut server) = UnixStream::pair().expect("pair");
        let writer = thread::spawn(move || {
            for _ in 0..40 {
                if client.write_all(b"x").is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
        });
        let started = Instant::now();
        let got = read_head(&mut server, started + Duration::from_millis(200)).expect("read");
        assert!(got.is_none());
        assert!(
            started.elapsed() < Duration::from_millis(600),
            "{:?}",
            started.elapsed()
        );
        drop(server);
        writer.join().expect("writer");
    }

    #[test]
    fn a_client_that_leaves_mid_body_sends_nothing_upstream() {
        let (addr, rx) = fake_upstream(OK);
        let p = proxy(addr);
        let req = format!(
            "POST /v1/messages HTTP/1.1\r\nx-api-key: {}\r\nContent-Length: 100\r\n\r\n{{\"a\":",
            p.token()
        );
        let out = send(&p, req.as_bytes());
        assert!(out.is_empty(), "{out}");
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
    }

    #[test]
    fn an_early_answer_from_the_api_is_relayed() {
        // An upstream that answers 413 after the head alone and closes without reading the body.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let _ = read_head(&mut s, Instant::now() + Duration::from_secs(10));
                let _ = s.write_all(
                    b"HTTP/1.1 413 Payload Too Large\r\ncontent-length: 7\r\n\r\ntoo big",
                );
                let _ = s.shutdown(Shutdown::Write);
                thread::sleep(Duration::from_millis(500));
            }
        });
        let p = proxy(addr);
        let body = format!(r#"{{"messages":"{}"}}"#, "z".repeat(4 << 20));
        let out = send(&p, &post(&format!("x-api-key: {}", p.token()), &body));
        assert!(
            out.starts_with("HTTP/1.1 413"),
            "{}",
            &out[..out.len().min(200)]
        );
    }

    /// The real path: TLS to the model API, with a deliberately invalid key. The API's own
    /// authentication error (not the proxy's) proves the injected key reached it.
    #[test]
    #[ignore = "live: reaches api.anthropic.com; run with --ignored"]
    fn live_tls_upstream_answers_with_its_own_auth_error() {
        let p = Arc::new(
            ModelProxy::new(ApiKey::new("sk-ant-api03-invalid-key-for-a-live-check").expect("key"))
                .expect("proxy"),
        );
        let req = format!(
            "GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\nx-api-key: {}\r\n\
             anthropic-version: 2023-06-01\r\n\r\n",
            p.token()
        );
        let out = send(&p, req.as_bytes());
        eprintln!("{}", out.lines().next().unwrap_or_default());
        assert!(out.starts_with("HTTP/1.1 401"), "{out}");
        assert!(out.contains("authentication_error"), "{out}");
        assert!(
            !out.contains("runner's model proxy"),
            "the proxy answered itself: {out}"
        );
    }

    #[test]
    fn tokens_are_fresh_and_secrets_stay_out_of_debug() {
        let a = ModelProxy::new(ApiKey::new(KEY).expect("key")).expect("proxy");
        let b = ModelProxy::new(ApiKey::new(KEY).expect("key")).expect("proxy");
        assert_ne!(a.token(), b.token());
        assert!(a.token().starts_with(TOKEN_PREFIX));
        assert_eq!(a.token().len(), TOKEN_PREFIX.len() + 64);
        let dbg = format!("{a:?}");
        assert!(!dbg.contains(KEY) && !dbg.contains(a.token()), "{dbg}");
    }
}
