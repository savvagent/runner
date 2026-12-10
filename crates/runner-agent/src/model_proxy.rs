//! The runner-side model endpoint (RUN-16): the agent reaches the model API through it, so the
//! real API key never enters the sandbox.
//!
//! The agent's sandbox gets `ANTHROPIC_BASE_URL=http://127.0.0.1:<port>` and, as its API key, a
//! per-run token ([`ModelProxy::token`]). The sandbox bridges that loopback port to this proxy in
//! the runner (a [`LoopbackService`]), which for each connection:
//!
//! 1. reads one HTTP/1.1 request head (bounded in size and time) and refuses anything but `GET` or
//!    `POST` of an origin-form path under `/v1/`;
//! 2. requires the run's token in `x-api-key` or `authorization: Bearer`, compared in constant
//!    time; every such header present must carry it, and a request without one is refused;
//! 3. refuses `transfer-encoding` and more than one `content-length`, so the body is exactly
//!    `content-length` bytes; nothing the client sends after it is read, so a second, pipelined
//!    request can't ride along on the key;
//! 4. sends the request to `api.anthropic.com:443` over TLS with the client's auth headers and
//!    hop-by-hop headers removed, the real key in `x-api-key` and `connection: close`;
//! 5. relays the response back until the upstream closes.
//!
//! The token is good for nothing but this proxy, which lives as long as the agent run that made
//! it. Errors the proxy writes itself are fixed text; nothing it returns or logs carries the key.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::Duration;

use savvagent_sandbox::LoopbackService;

use crate::adapter::{AgentError, ApiKey};

/// The model API host the proxy forwards to, over TLS on port 443.
pub const MODEL_HOST: &str = "api.anthropic.com";
const MODEL_PORT_UPSTREAM: u16 = 443;
/// Every token starts with this, so it is recognizable (and never mistaken for a real key).
pub const TOKEN_PREFIX: &str = "savvagent-run-";
/// The longest request head accepted.
const MAX_HEAD: usize = 64 * 1024;
/// The largest request body accepted.
const MAX_BODY: u64 = 64 << 20;
/// How long a client has to send its request head.
const HEAD_TIMEOUT: Duration = Duration::from_secs(30);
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
        })
    }

    #[cfg(test)]
    fn plain(api_key: ApiKey, addr: std::net::SocketAddr) -> Self {
        Self {
            key: api_key,
            token: new_token().expect("token"),
            upstream: Upstream::Plain(addr),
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
        client.set_read_timeout(Some(HEAD_TIMEOUT))?;
        client.set_write_timeout(Some(IDLE_TIMEOUT))?;
        let Some((head, early)) = read_head(&mut client)? else {
            return refuse(&mut client, Refusal::BadRequest);
        };
        let req = match parse_head(&head) {
            Ok(req) => req,
            Err(refusal) => return refuse(&mut client, refusal),
        };
        if !self.authorized(&req.headers) {
            return refuse(&mut client, Refusal::Unauthorized);
        }
        let mut upstream = match self.connect() {
            Ok(u) => u,
            Err(_) => return refuse(&mut client, Refusal::Unreachable),
        };
        let out_head = self.upstream_head(&req);
        let early_body = &early[..early.len().min(usize::try_from(req.length).unwrap_or(0))];
        let sent = upstream
            .write_all(&out_head)
            .and_then(|()| upstream.write_all(early_body));
        if sent.is_err() {
            return refuse(&mut client, Refusal::Unreachable);
        }
        // Exactly the rest of the body, and not one byte more.
        let rest = req.length - early_body.len() as u64;
        client.set_read_timeout(Some(IDLE_TIMEOUT))?;
        let copied = io::copy(&mut Read::take(&mut client, rest), &mut upstream)?;
        if copied != rest {
            // The client went away mid-body: don't send a truncated request on.
            let _ = client.shutdown(Shutdown::Both);
            return Ok(());
        }
        upstream.flush()?;
        // A TLS peer that closes without close_notify ends the copy with an error; either way the
        // response is over.
        let _ = io::copy(&mut upstream, &mut client);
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
        for (name, value) in &req.headers {
            if !DROPPED_HEADERS.contains(&name.as_str()) {
                head.push_str(name);
                head.push_str(": ");
                head.push_str(value);
                head.push_str("\r\n");
            }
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
                r#"{"type":"error","error":{"type":"permission_error","message":"the runner's model proxy forwards /v1/ only"}}"#
            }
            Self::LengthRequired => {
                r#"{"type":"error","error":{"type":"invalid_request_error","message":"the runner's model proxy needs a content-length and no transfer-encoding"}}"#
            }
            Self::TooLarge => {
                r#"{"type":"error","error":{"type":"request_too_large","message":"the request is larger than the runner's model proxy accepts"}}"#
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

/// Read the request head; returns it (without the blank line) and the bytes that followed it.
fn read_head(conn: &mut impl Read) -> io::Result<Option<(Vec<u8>, Vec<u8>)>> {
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

/// The request target must be an origin-form path under `/v1/`, with no dot segments or encoded
/// separators that could step out of it.
fn valid_target(t: &str) -> Result<(), Refusal> {
    if !t.bytes().all(|b| (b'!'..=b'~').contains(&b)) {
        return Err(Refusal::BadRequest);
    }
    let lower = t.to_ascii_lowercase();
    let path = lower.split('?').next().unwrap_or("");
    if !path.starts_with("/v1/")
        || path.contains("/../")
        || path.ends_with("/..")
        || path.contains("/./")
        || path.contains("%2e")
        || path.contains("%2f")
        || path.contains("%5c")
        || path.contains('\\')
    {
        return Err(Refusal::Forbidden);
    }
    Ok(())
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
    valid_target(target)?;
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
    Ok(Request {
        method: method.to_owned(),
        target: target.to_owned(),
        headers,
        length: length.unwrap_or(0),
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
                let Ok(Some((head, mut body))) = read_head(&mut s) else {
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
    fn only_v1_paths_and_known_methods_pass() {
        let (addr, rx) = fake_upstream(OK);
        let p = proxy(addr);
        let t = p.token().to_owned();
        for (req, status) in [
            (
                format!("POST /admin HTTP/1.1\r\nx-api-key: {t}\r\n\r\n"),
                "403",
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
        let body = "y".repeat(500_000);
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
