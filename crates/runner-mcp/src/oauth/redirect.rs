//! The authorization request and its redirect: the URL the browser opens, the one-shot loopback
//! listener that receives the redirect, and the checks the redirect must pass.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use reqwest::Url;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;

use super::discovery::same_resource;
use super::{OAuthError, Pkce, SCOPES, ServerMetadata};
use crate::Secret;

/// The redirect path on the loopback listener.
pub const CALLBACK_PATH: &str = "/callback";
/// The most of one request the listener reads.
const MAX_REQUEST: usize = 8 * 1024;
/// How long one connection may take to send its request.
const PER_CONNECTION: Duration = Duration::from_secs(10);
/// The longest authorization code accepted.
const MAX_CODE: usize = 2048;

/// The authorization URL: code grant, PKCE S256, `state`, the runner's scopes, and the endpoint
/// as `resource`. It holds no secret beyond `state` and the challenge.
pub fn authorize_url(
    meta: &ServerMetadata,
    client_id: &str,
    redirect_uri: &Url,
    state: &Secret,
    pkce: &Pkce,
) -> Url {
    let mut url = meta.authorization_endpoint.clone();
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", redirect_uri.as_str())
        .append_pair("scope", &SCOPES.join(" "))
        .append_pair("state", state.expose())
        .append_pair("code_challenge", pkce.challenge())
        .append_pair("code_challenge_method", "S256")
        .append_pair("resource", meta.resource.as_str());
    url
}

/// Constant-time equality, for `state`.
fn same_secret(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

/// The authorization code from `redirect` (the full redirect URL, as the loopback listener got
/// it or as pasted). Refused: a URL other than `redirect_uri`; a repeated parameter; a `state`
/// that is not this login's; an `error`; an `iss` (RFC 9207) other than the issuer, or none when
/// the server says it sends one; no code.
pub fn parse_redirect(
    redirect: &str,
    redirect_uri: &Url,
    state: &Secret,
    meta: &ServerMetadata,
) -> Result<Secret, OAuthError> {
    let url = Url::parse(redirect.trim())
        .map_err(|_| OAuthError::BadRedirect("it is not a URL".into()))?;
    let same_target = url.scheme() == redirect_uri.scheme()
        && url.host_str() == redirect_uri.host_str()
        && url.port_or_known_default() == redirect_uri.port_or_known_default()
        && url.path() == redirect_uri.path();
    if !same_target {
        return Err(OAuthError::BadRedirect(
            "it is not this login's redirect URI".into(),
        ));
    }
    let mut seen: Vec<String> = Vec::new();
    let (mut got_state, mut code, mut error, mut iss) = (None, None, None, None);
    for (key, value) in url.query_pairs() {
        let slot = match key.as_ref() {
            "state" => &mut got_state,
            "code" => &mut code,
            "error" => &mut error,
            "iss" => &mut iss,
            _ => continue,
        };
        if seen.iter().any(|k| k == key.as_ref()) {
            return Err(OAuthError::BadRedirect(format!("{key} appears twice")));
        }
        seen.push(key.clone().into_owned());
        *slot = Some(value.into_owned());
    }
    match got_state {
        Some(got) if same_secret(&got, state.expose()) => {}
        _ => return Err(OAuthError::StateMismatch),
    }
    if let Some(error) = error {
        let code = super::http::error_code(&serde_json::json!({ "error": error }));
        return Err(OAuthError::Denied(code));
    }
    match iss {
        Some(iss) => {
            if !Url::parse(&iss).is_ok_and(|iss| same_resource(&iss, &meta.issuer)) {
                return Err(OAuthError::BadRedirect(
                    "it names another authorization server (iss)".into(),
                ));
            }
        }
        None if meta.iss_required => {
            return Err(OAuthError::BadRedirect(
                "it does not name its authorization server (iss)".into(),
            ));
        }
        None => {}
    }
    match code {
        Some(code) if !code.is_empty() && code.len() <= MAX_CODE => Ok(Secret::new(code)),
        Some(_) => Err(OAuthError::BadRedirect(
            "its code is empty or too long".into(),
        )),
        None => Err(OAuthError::BadRedirect("it carries no code".into())),
    }
}

/// A listener on `127.0.0.1` for the browser's side of a login.
///
/// The browser is not given the authorization URL (it would be in `xdg-open`'s argv, which
/// every local user can read, and with it the login's `state`). It is given
/// [`LoopbackListener::start_url`], `/start/<nonce>`, which answers once with a redirect to the
/// authorization URL; a second visit ends the login, since someone else may have used the link.
/// The redirect back is taken only from a `/callback` carrying this login's `state`; any other
/// request is answered and ignored. Connections are served concurrently (at most
/// [`MAX_CONNECTIONS`] at once), so one that sends nothing holds up nobody.
#[derive(Debug)]
pub struct LoopbackListener {
    listener: TcpListener,
    port: u16,
    nonce: Secret,
}

/// The most connections served at once.
const MAX_CONNECTIONS: usize = 16;

/// What one request told [`LoopbackListener::wait`].
enum Seen {
    /// The redirect back, with this login's state: its request target.
    Callback(String),
    /// The start link was visited a second time.
    StartReused,
}

struct Expect {
    nonce: Secret,
    authorize: Url,
    state: Secret,
    started: std::sync::atomic::AtomicBool,
}

impl LoopbackListener {
    /// Binds `127.0.0.1:port` (`0`: a free port).
    pub async fn bind(port: u16) -> Result<Self, OAuthError> {
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
            .await
            .map_err(|err| {
                OAuthError::Local(format!("cannot listen on 127.0.0.1:{port}: {err}"))
            })?;
        let port = listener
            .local_addr()
            .map_err(|err| OAuthError::Local(err.to_string()))?
            .port();
        Ok(Self {
            listener,
            port,
            nonce: super::random_secret()?,
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// `http://127.0.0.1:<port>/callback`.
    pub fn redirect_uri(&self) -> Url {
        redirect_uri_for(self.port)
    }

    /// The one-time link to open in the browser: `http://127.0.0.1:<port>/start/<nonce>`.
    pub fn start_url(&self) -> Url {
        Url::parse(&format!(
            "http://127.0.0.1:{}{START_PATH}{}",
            self.port,
            self.nonce.expose()
        ))
        .unwrap_or_else(|_| unreachable!("a loopback URL with a base64url nonce parses"))
    }

    /// Sends the first visit of [`LoopbackListener::start_url`] on to `authorize`, then waits
    /// up to `overall` for the redirect back carrying `state`, and returns it as a full URL (for
    /// [`parse_redirect`]).
    pub async fn wait(
        self,
        authorize: Url,
        state: Secret,
        overall: Duration,
    ) -> Result<String, OAuthError> {
        let port = self.port;
        let expect = Arc::new(Expect {
            nonce: self.nonce,
            authorize,
            state,
            started: std::sync::atomic::AtomicBool::new(false),
        });
        let listener = self.listener;
        let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let (tx, mut rx) = mpsc::channel::<Seen>(MAX_CONNECTIONS);
        let mut tasks = JoinSet::new();
        let outcome = tokio::time::timeout(overall, async {
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else {
                            // Out of descriptors, say: don't spin.
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        };
                        while tasks.try_join_next().is_some() {}
                        // All slots busy: wait a moment for one rather than drop the browser.
                        let Ok(Ok(permit)) = tokio::time::timeout(
                            Duration::from_secs(1),
                            Arc::clone(&slots).acquire_owned(),
                        )
                        .await
                        else {
                            continue;
                        };
                        let (expect, tx) = (Arc::clone(&expect), tx.clone());
                        tasks.spawn(async move {
                            let _permit = permit;
                            if let Ok(Some(seen)) =
                                tokio::time::timeout(PER_CONNECTION, serve(stream, &expect)).await
                            {
                                let _ = tx.send(seen).await;
                            }
                        });
                    }
                    Some(seen) = rx.recv() => return seen,
                }
            }
        })
        .await;
        tasks.abort_all();
        match outcome {
            Ok(Seen::Callback(target)) => Ok(format!("http://127.0.0.1:{port}{target}")),
            Ok(Seen::StartReused) => Err(OAuthError::BadRedirect(
                "the sign-in link was opened twice (someone else may have used it)".into(),
            )),
            Err(_) => Err(OAuthError::Timeout(overall.as_secs())),
        }
    }
}

/// `http://127.0.0.1:<port>/callback`.
pub fn redirect_uri_for(port: u16) -> Url {
    // A fixed shape: parsing cannot fail.
    Url::parse(&format!("http://127.0.0.1:{port}{CALLBACK_PATH}"))
        .unwrap_or_else(|_| unreachable!("a loopback URL parses"))
}

/// The start link's path prefix.
const START_PATH: &str = "/start/";

const DONE_PAGE: &str = "<!doctype html><title>savvagent-runner</title>\
    <p>The sign-in is back with savvagent-runner. You can close this window and return to the \
    terminal.</p>";
const OTHER_PAGE: &str = "<!doctype html><title>savvagent-runner</title>\
    <p>This is not the sign-in savvagent-runner is waiting for.</p>";
const REUSED_PAGE: &str = "<!doctype html><title>savvagent-runner</title>\
    <p>This sign-in link was already used, so the sign-in has been stopped. Run \
    <code>savvagent-runner login</code> again.</p>";

/// The `state` parameter of a request target's query, if there is exactly one.
fn state_of(target: &str) -> Option<String> {
    let url = Url::parse(&format!("http://127.0.0.1{target}")).ok()?;
    let mut states = url
        .query_pairs()
        .filter(|(k, _)| k == "state")
        .map(|(_, v)| v.into_owned());
    let state = states.next()?;
    states.next().is_none().then_some(state)
}

/// Reads one request from `stream` and answers it, with a page that repeats nothing from the
/// request. `Some` for what [`LoopbackListener::wait`] acts on.
async fn serve(mut stream: TcpStream, expect: &Expect) -> Option<Seen> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if buf.len() > MAX_REQUEST {
            let _ = respond(&mut stream, "400 Bad Request", "request too large", None).await;
            return None;
        }
    }
    let line = buf.split(|b| *b == b'\n').next()?;
    let line = std::str::from_utf8(line).ok()?.trim_end();
    let mut parts = line.split(' ');
    let (method, target) = (parts.next()?, parts.next()?);
    let path = target.split('?').next().unwrap_or("");
    if method != "GET" {
        let _ = respond(&mut stream, "405 Method Not Allowed", "", None).await;
        return None;
    }
    if let Some(nonce) = path.strip_prefix(START_PATH) {
        if !same_secret(nonce, expect.nonce.expose()) {
            let _ = respond(&mut stream, "404 Not Found", "not found", None).await;
            return None;
        }
        if expect
            .started
            .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            let _ = respond(&mut stream, "410 Gone", REUSED_PAGE, None).await;
            return Some(Seen::StartReused);
        }
        let _ = respond(&mut stream, "302 Found", "", Some(&expect.authorize)).await;
        return None;
    }
    if path == CALLBACK_PATH {
        let ours = state_of(target).is_some_and(|s| same_secret(&s, expect.state.expose()));
        if ours {
            let _ = respond(&mut stream, "200 OK", DONE_PAGE, None).await;
            return Some(Seen::Callback(target.to_owned()));
        }
        let _ = respond(&mut stream, "400 Bad Request", OTHER_PAGE, None).await;
        return None;
    }
    let _ = respond(&mut stream, "404 Not Found", "not found", None).await;
    None
}

async fn respond(
    stream: &mut TcpStream,
    status: &str,
    body: &str,
    location: Option<&Url>,
) -> std::io::Result<()> {
    let location = location.map_or_else(String::new, |l| format!("Location: {l}\r\n"));
    let head = format!(
        "HTTP/1.1 {status}\r\n{location}Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body.as_bytes()).await?;
    stream.shutdown().await
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use reqwest::Url;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::{LoopbackListener, authorize_url, parse_redirect, redirect_uri_for};
    use crate::Secret;
    use crate::oauth::{OAuthError, Pkce, ServerMetadata};

    fn meta() -> ServerMetadata {
        let u = |s: &str| Url::parse(s).expect("url");
        ServerMetadata {
            iss_required: false,
            issuer: u("https://savvagent.com"),
            authorization_endpoint: u("https://savvagent.com/oauth/authorize"),
            token_endpoint: u("https://savvagent.com/oauth/token"),
            registration_endpoint: u("https://savvagent.com/oauth/register"),
            resource: u("https://mcp.savvagent.com/mcp"),
            scopes_supported: None,
        }
    }

    const STATE: &str = "state-0123456789abcdef";

    fn parse(redirect: &str) -> Result<Secret, OAuthError> {
        parse_redirect(
            redirect,
            &redirect_uri_for(5000),
            &Secret::new(STATE),
            &meta(),
        )
    }

    #[test]
    fn the_authorize_url_carries_every_parameter() {
        let pkce = Pkce::from_verifier(Secret::new("v".repeat(43)));
        let url = authorize_url(
            &meta(),
            "client-1",
            &redirect_uri_for(5000),
            &Secret::new(STATE),
            &pkce,
        );
        let pairs: Vec<(String, String)> = url.query_pairs().into_owned().collect();
        let get = |k: &str| {
            pairs
                .iter()
                .find(|(key, _)| key == k)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(get("response_type"), Some("code"));
        assert_eq!(get("client_id"), Some("client-1"));
        assert_eq!(get("redirect_uri"), Some("http://127.0.0.1:5000/callback"));
        assert_eq!(
            get("scope"),
            Some("jobs:read jobs:write repos:read messages tracker:read tracker:write")
        );
        assert_eq!(get("state"), Some(STATE));
        assert_eq!(get("code_challenge"), Some(pkce.challenge()));
        assert_eq!(get("code_challenge_method"), Some("S256"));
        assert_eq!(get("resource"), Some("https://mcp.savvagent.com/mcp"));
        assert!(!url.as_str().contains(&"v".repeat(43)), "no verifier");
    }

    #[test]
    fn a_good_redirect_gives_the_code() {
        let code = parse(&format!(
            "http://127.0.0.1:5000/callback?code=c0de&state={STATE}&iss=https%3A%2F%2Fsavvagent.com"
        ))
        .expect("code");
        assert_eq!(code.expose(), "c0de");
        // Pasted with surrounding whitespace.
        assert!(
            parse(&format!(
                "  http://127.0.0.1:5000/callback?state={STATE}&code=c\n"
            ))
            .is_ok()
        );
    }

    #[test]
    fn bad_redirects_are_refused() {
        let cases = [
            (
                "http://127.0.0.1:5000/callback?code=c&state=other".to_owned(),
                "state",
            ),
            ("http://127.0.0.1:5000/callback?code=c".to_owned(), "state"),
            (
                format!("http://127.0.0.1:5000/callback?state={STATE}&error=access_denied"),
                "access_denied",
            ),
            (
                format!("http://127.0.0.1:5001/callback?code=c&state={STATE}"),
                "redirect URI",
            ),
            (
                format!("http://127.0.0.1:5000/other?code=c&state={STATE}"),
                "redirect URI",
            ),
            (
                format!("http://127.0.0.1:5000/callback?code=c&code=d&state={STATE}"),
                "twice",
            ),
            (
                format!(
                    "http://127.0.0.1:5000/callback?code=c&state={STATE}&iss=https%3A%2F%2Fevil.example"
                ),
                "iss",
            ),
            (
                format!("http://127.0.0.1:5000/callback?state={STATE}"),
                "no code",
            ),
            ("not a url".to_owned(), "not a URL"),
        ];
        for (redirect, expect) in cases {
            let err = parse(&redirect).expect_err(&redirect);
            let message = err.to_string();
            assert!(message.contains(expect), "{redirect}: {message}");
            assert!(message.contains("nothing was stored"), "{message}");
            assert!(!message.contains(STATE), "{message}");
        }
    }

    #[test]
    fn a_server_that_sends_iss_must_send_it() {
        let strict = ServerMetadata {
            iss_required: true,
            ..meta()
        };
        let err = parse_redirect(
            &format!("http://127.0.0.1:5000/callback?code=c&state={STATE}"),
            &redirect_uri_for(5000),
            &Secret::new(STATE),
            &strict,
        )
        .expect_err("no iss");
        assert!(err.to_string().contains("iss"), "{err}");
    }

    async fn get(port: u16, request: &[u8]) -> String {
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connects");
        stream.write_all(request).await.expect("writes");
        let mut answer = String::new();
        let _ = stream.read_to_string(&mut answer).await;
        answer
    }

    fn authorize() -> Url {
        Url::parse("https://savvagent.com/oauth/authorize?state=s").expect("url")
    }

    #[tokio::test]
    async fn the_listener_starts_once_and_takes_only_its_own_callback() {
        let listener = LoopbackListener::bind(0).await.expect("binds");
        let port = listener.port();
        assert_eq!(listener.redirect_uri(), redirect_uri_for(port));
        let start = listener.start_url();
        let start_path = start.path().to_owned();
        assert!(
            start_path.starts_with("/start/") && start_path.len() > 40,
            "{start}"
        );
        let wait =
            tokio::spawn(listener.wait(authorize(), Secret::new(STATE), Duration::from_secs(10)));
        // A connection that never sends anything holds nobody up.
        let _idle = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connects");
        let favicon = get(port, b"GET /favicon.ico HTTP/1.1\r\nHost: x\r\n\r\n").await;
        assert!(favicon.starts_with("HTTP/1.1 404"), "{favicon}");
        let guess = get(port, b"GET /start/guess HTTP/1.1\r\n\r\n").await;
        assert!(guess.starts_with("HTTP/1.1 404"), "{guess}");
        let huge = format!("GET /{} HTTP/1.1\r\n", "a".repeat(9000));
        let refused = get(port, huge.as_bytes()).await;
        assert!(refused.starts_with("HTTP/1.1 400"), "{refused}");
        let started = get(
            port,
            format!("GET {start_path} HTTP/1.1\r\n\r\n").as_bytes(),
        )
        .await;
        assert!(started.starts_with("HTTP/1.1 302"), "{started}");
        assert!(
            started.contains("Location: https://savvagent.com/oauth/authorize?state=s"),
            "{started}"
        );
        // Another state is answered and ignored: the wait goes on.
        let other = get(port, b"GET /callback?code=x&state=other HTTP/1.1\r\n\r\n").await;
        assert!(other.starts_with("HTTP/1.1 400"), "{other}");
        let page = get(
            port,
            format!("GET /callback?code=c&state={STATE} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes(),
        )
        .await;
        assert!(page.starts_with("HTTP/1.1 200"), "{page}");
        assert!(!page.contains("code=c"), "the page repeats nothing: {page}");
        let got = wait.await.expect("joins").expect("redirect");
        assert_eq!(
            got,
            format!("http://127.0.0.1:{port}/callback?code=c&state={STATE}")
        );
    }

    #[tokio::test]
    async fn a_start_link_used_twice_stops_the_login() {
        let listener = LoopbackListener::bind(0).await.expect("binds");
        let port = listener.port();
        let path = listener.start_url().path().to_owned();
        let wait =
            tokio::spawn(listener.wait(authorize(), Secret::new(STATE), Duration::from_secs(10)));
        let request = format!("GET {path} HTTP/1.1\r\n\r\n");
        assert!(
            get(port, request.as_bytes())
                .await
                .starts_with("HTTP/1.1 302")
        );
        assert!(
            get(port, request.as_bytes())
                .await
                .starts_with("HTTP/1.1 410")
        );
        let err = wait.await.expect("joins").expect_err("stopped");
        assert!(err.to_string().contains("opened twice"), "{err}");
    }

    #[tokio::test]
    async fn the_listener_gives_up() {
        let listener = LoopbackListener::bind(0).await.expect("binds");
        let err = listener
            .wait(authorize(), Secret::new(STATE), Duration::from_millis(50))
            .await
            .expect_err("times out");
        assert!(matches!(err, OAuthError::Timeout(_)), "{err:?}");
    }
}
