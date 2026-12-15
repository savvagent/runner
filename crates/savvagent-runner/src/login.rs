//! `savvagent-runner login` (RUN-36): signs the runner in to Savvagent with OAuth, once per host.
//!
//! It discovers the authorization server from the configured endpoint, registers the runner as a
//! public client (or reuses the one registered before, kept in the state directory), and runs the
//! authorization code grant with PKCE: in the browser, with the redirect caught by a one-shot
//! listener on `127.0.0.1`, or with `--no-browser` (or no display) by printing the URL and reading
//! the redirect URL pasted back. The refresh token goes to the keyring through `secret-tool`'s
//! stdin; the access token is dropped (`run` gets its own).
//!
//! The state directory is locked while it runs, so `login` refuses while a runner is running. The
//! state, verifier, code and tokens are registered with the run store's redactor the moment they
//! exist, and the redacting log is installed before the first network call.

use std::io::{self, BufRead as _, Read as _};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use reqwest::Url;
use savvagent_run_store::RunStore;
use savvagent_runner_mcp::Secret;
use savvagent_runner_mcp::auth::{self, KeyringRefreshStore};
use savvagent_runner_mcp::oauth::{
    self, LoopbackListener, OAuthError, Pkce, RefreshStore, SCOPES, SecretSink, same_resource,
};
use savvagent_runner_mcp::state::{OAuthClientRecord, StateDir};
use savvagent_runner_mcp::transport::BoxFuture;

use crate::host_config::{HostConfig, default_path_from_env};
use crate::run::{RunError, ctx};

/// How long the browser has to come back.
const BROWSER_WAIT: Duration = Duration::from_secs(300);
/// The browser opener: a fixed path, not `PATH`.
const XDG_OPEN: &str = "/usr/bin/xdg-open";
/// The only variables of the runner's environment the browser opener gets: what a desktop
/// session needs to show a window, and nothing that could hold a secret.
const BROWSER_ENV_PASSED: [&str; 10] = [
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
    "XDG_CURRENT_DESKTOP",
    "XDG_DATA_DIRS",
    "XDG_CONFIG_DIRS",
    "HOME",
    "LANG",
    "BROWSER",
];
/// The most of a pasted line read.
const MAX_PASTE: u64 = 16 * 1024;

/// Opens the authorization URL (in the browser).
pub type Opener = Box<dyn Fn(&Url) -> Result<(), String> + Send>;
/// Shows the authorization URL and returns the redirect URL the operator pastes.
pub type Paster = Box<dyn FnOnce(&Url) -> BoxFuture<'static, io::Result<String>> + Send>;

/// How the redirect comes back.
pub enum Mode {
    /// Open the URL and catch the redirect on the loopback listener.
    Loopback { open: Opener },
    /// Show the URL and take the redirect URL the operator pastes.
    Paste { read: Paster },
}

/// What a login did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoggedIn {
    pub issuer: String,
    /// Whether the client was registered by this login (rather than reused).
    pub registered: bool,
}

fn oauth_err(err: OAuthError) -> RunError {
    RunError::new(err.to_string())
}

/// Registers `secret` with the redactor, refusing one too short to be redacted.
fn guard(sink: &SecretSink, what: &str, secret: &Secret) -> Result<(), RunError> {
    if sink(secret.expose()) {
        Ok(())
    } else {
        Err(RunError::new(format!(
            "the {what} is too short to be redacted; nothing was stored"
        )))
    }
}

/// Signs in to `endpoint`: on success the refresh token has been given to `keyring` and the
/// client recorded in `state`. On any failure nothing is stored.
pub async fn login(
    endpoint: &str,
    state: &StateDir,
    keyring: Arc<dyn RefreshStore>,
    sink: SecretSink,
    mode: Mode,
) -> Result<LoggedIn, RunError> {
    let http = oauth::client().map_err(oauth_err)?;
    let meta = oauth::discover(&http, endpoint).await.map_err(oauth_err)?;
    if let Some(supported) = &meta.scopes_supported
        && let Some(missing) = SCOPES.iter().find(|s| !supported.iter().any(|x| x == *s))
    {
        return Err(RunError::new(format!(
            "Savvagent does not offer the scope {missing} the runner needs"
        )));
    }

    // The client registered before, if it is for this endpoint and server.
    let record = state.oauth_client().map_err(ctx("state directory"))?;
    let reusable = record.filter(|r| {
        let parsed = |s: &str| Url::parse(s).ok();
        parsed(&r.resource).is_some_and(|u| same_resource(&u, &meta.resource))
            && parsed(&r.issuer).is_some_and(|u| same_resource(&u, &meta.issuer))
            && parsed(&r.redirect_uri).is_some_and(|u| u.host_str() == Some("127.0.0.1"))
    });
    let reused_port = reusable
        .as_ref()
        .and_then(|r| Url::parse(&r.redirect_uri).ok())
        .and_then(|u| u.port());

    // The redirect URI: the reused client's, when its port is free (or not needed: pasted).
    let (listener, redirect_uri) = match &mode {
        Mode::Loopback { .. } => {
            let bound = match reused_port {
                Some(port) => LoopbackListener::bind(port).await.ok(),
                None => None,
            };
            let listener = match bound {
                Some(listener) => listener,
                None => LoopbackListener::bind(0).await.map_err(oauth_err)?,
            };
            let uri = listener.redirect_uri();
            (Some(listener), uri)
        }
        Mode::Paste { .. } => match (&reusable, reused_port) {
            (Some(r), Some(_)) => (
                None,
                Url::parse(&r.redirect_uri).map_err(|_| RunError::new("bad redirect URI"))?,
            ),
            _ => {
                // A free port for the URI; nothing needs to listen on it.
                let probe = LoopbackListener::bind(0).await.map_err(oauth_err)?;
                (None, probe.redirect_uri())
            }
        },
    };
    let (client_id, registered) = match reusable.filter(|r| r.redirect_uri == redirect_uri.as_str())
    {
        Some(r) => (r.client_id, false),
        None => (
            oauth::register_client(&http, &meta, &redirect_uri)
                .await
                .map_err(oauth_err)?,
            true,
        ),
    };

    let state_value = oauth::random_secret().map_err(oauth_err)?;
    let pkce = Pkce::generate().map_err(oauth_err)?;
    guard(&sink, "state", &state_value)?;
    guard(&sink, "PKCE verifier", pkce.verifier())?;
    let url = oauth::authorize_url(&meta, &client_id, &redirect_uri, &state_value, &pkce);

    let redirect = match (mode, listener) {
        (Mode::Loopback { open }, Some(listener)) => {
            // The browser gets a one-time link to the listener, never the authorization URL:
            // that carries the state, and a command line is readable by every local user.
            let start = listener.start_url();
            let wait = tokio::spawn(listener.wait(url, state_value.clone(), BROWSER_WAIT));
            eprintln!(
                "savvagent-runner: opening the browser to sign in. If it does not open, visit \
                 this one-time link on this machine:\n\n  {start}\n"
            );
            if let Err(why) = open(&start) {
                eprintln!(
                    "savvagent-runner: could not open the browser ({why}); use the link above"
                );
            }
            wait.await
                .map_err(|_| RunError::new("the redirect listener stopped"))?
                .map_err(oauth_err)?
        }
        (Mode::Paste { read }, _) => read(&url)
            .await
            .map_err(ctx("cannot read the pasted redirect URL"))?,
        (Mode::Loopback { .. }, None) => {
            return Err(RunError::new("no redirect listener"));
        }
    };

    let code =
        oauth::parse_redirect(&redirect, &redirect_uri, &state_value, &meta).map_err(oauth_err)?;
    guard(&sink, "authorization code", &code)?;
    let tokens = oauth::exchange_code(
        &http,
        &meta,
        &client_id,
        &code,
        pkce.verifier(),
        &redirect_uri,
    )
    .await
    .map_err(oauth_err)?;
    guard(&sink, "access token", &tokens.access_token)?;
    let refresh = tokens
        .refresh_token
        .ok_or_else(|| RunError::new("Savvagent issued no refresh token; nothing was stored"))?;
    guard(&sink, "refresh token", &refresh)?;

    // The refresh token first: a record naming a client the keyring holds no token for would
    // leave `run` failing with no clue why. A reused client's record is already right.
    tokio::task::spawn_blocking(move || keyring.save(&refresh))
        .await
        .map_err(|_| RunError::new("the keyring writer panicked"))?
        .map_err(|why| {
            RunError::new(format!(
                "cannot store the refresh token ({why}); nothing was stored"
            ))
        })?;
    if registered {
        state
            .put_oauth_client(&OAuthClientRecord {
                client_id,
                redirect_uri: redirect_uri.to_string(),
                issuer: meta.issuer.to_string(),
                resource: meta.resource.to_string(),
            })
            .map_err(|err| {
                RunError::new(format!(
                    "the refresh token was stored, but the client record was not ({err}); run \
                     `savvagent-runner login` again"
                ))
            })?;
    }
    Ok(LoggedIn {
        issuer: meta.issuer.to_string(),
        registered,
    })
}

/// Whether a graphical session is there to open a browser in.
fn has_display() -> bool {
    ["DISPLAY", "WAYLAND_DISPLAY"]
        .iter()
        .any(|name| std::env::var_os(name).is_some_and(|v| !v.is_empty()))
}

/// The command that opens `url` in the browser: [`XDG_OPEN`] with the URL as its only argument
/// and an environment built from [`BROWSER_ENV_PASSED`] and a fixed `PATH`.
fn browser_command(program: &str, url: &Url) -> Command {
    let mut command = Command::new(program);
    command
        .arg(url.as_str())
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for name in BROWSER_ENV_PASSED {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command
}

fn open_browser(url: &Url) -> Result<(), String> {
    let mut child = browser_command(XDG_OPEN, url)
        .spawn()
        .map_err(|err| format!("{XDG_OPEN}: {err}"))?;
    // Reaped in the background: xdg-open may outlive the login.
    std::thread::spawn(move || child.wait());
    Ok(())
}

/// Shows `url` and reads one pasted line from stdin.
fn paste_from_stdin(url: &Url) -> BoxFuture<'static, io::Result<String>> {
    eprintln!(
        "savvagent-runner: open this URL in a browser and sign in:\n\n  {url}\n\n\
         The browser then fails to load a 127.0.0.1 page; copy that page's whole URL from the \
         address bar and paste it here:"
    );
    Box::pin(async {
        tokio::task::spawn_blocking(|| {
            let mut line = String::new();
            io::stdin().lock().take(MAX_PASTE).read_line(&mut line)?;
            if line.trim().is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "nothing was pasted",
                ));
            }
            Ok(line)
        })
        .await
        .map_err(io::Error::other)?
    })
}

/// How the redirect comes back on this machine: pasted with `no_browser` or without a display,
/// else caught in the browser. `init` signs in the same way (RUN-34).
pub(crate) fn mode(no_browser: bool) -> Mode {
    if no_browser || !has_display() {
        Mode::Paste {
            read: Box::new(paste_from_stdin),
        }
    } else {
        Mode::Loopback {
            open: Box::new(open_browser),
        }
    }
}

/// `savvagent-runner login`.
pub fn run(
    config: Option<PathBuf>,
    runs_dir: Option<PathBuf>,
    no_browser: bool,
) -> Result<(), RunError> {
    let path = match config {
        Some(path) => path,
        None => default_path_from_env().map_err(|e| RunError::new(e.to_string()))?,
    };
    let config = HostConfig::load(&path).map_err(|e| RunError::new(e.to_string()))?;
    let root = match runs_dir {
        Some(dir) => dir,
        None => RunStore::default_root().map_err(ctx("run store"))?,
    };
    let store = RunStore::open(root);
    crate::log::install(&store)?;
    let state = StateDir::open(StateDir::default_path().map_err(ctx("state directory"))?).map_err(
        ctx("state directory (is the runner running? stop it first)"),
    )?;
    let sink: SecretSink = {
        let store = store.clone();
        Arc::new(move |secret: &str| store.register_secret(secret))
    };
    let mode = mode(no_browser);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(ctx("async runtime"))?;
    let done = runtime.block_on(login(
        &config.endpoint,
        &state,
        Arc::new(KeyringRefreshStore),
        sink,
        mode,
    ))?;
    eprintln!(
        "savvagent-runner: signed in to {}; the refresh token is in the keyring \
         (service savvagent-runner kind {}){}",
        crate::commands::printable(&done.issuer),
        auth::REFRESH_TOKEN_KIND,
        if done.registered {
            " (a new OAuth client was registered)"
        } else {
            ""
        }
    );
    if let Ok(Some(found)) = auth::legacy_token() {
        eprintln!(
            "savvagent-runner: {found} is still set; `run` refuses to start until it is removed"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use savvagent_runner_mcp::testkit::{FakeAuthServer, FakeTower};

    use super::*;

    /// A keyring in memory.
    #[derive(Default)]
    struct Memory(Mutex<Vec<String>>, std::sync::atomic::AtomicBool);

    impl RefreshStore for Memory {
        fn save(&self, token: &Secret) -> Result<(), String> {
            if self.1.load(std::sync::atomic::Ordering::SeqCst) {
                return Err("the keyring is locked".into());
            }
            self.0.lock().expect("lock").push(token.expose().to_owned());
            Ok(())
        }
    }

    impl Memory {
        fn tokens(&self) -> Vec<String> {
            self.0.lock().expect("lock").clone()
        }

        fn fail(&self, fail: bool) {
            self.1.store(fail, std::sync::atomic::Ordering::SeqCst);
        }
    }

    struct Setup {
        auth: Arc<FakeAuthServer>,
        state: StateDir,
        keyring: Arc<Memory>,
        registered: Arc<Mutex<Vec<String>>>,
        _tmp: tempfile::TempDir,
    }

    async fn setup() -> Setup {
        let (auth, _task) = FakeAuthServer::serve(FakeTower::new())
            .await
            .expect("serves");
        let tmp = tempfile::tempdir().expect("tempdir");
        Setup {
            auth,
            state: StateDir::open(tmp.path().join("state")).expect("state"),
            keyring: Arc::new(Memory::default()),
            registered: Arc::new(Mutex::new(Vec::new())),
            _tmp: tmp,
        }
    }

    impl Setup {
        fn sink(&self) -> SecretSink {
            let registered = Arc::clone(&self.registered);
            Arc::new(move |s: &str| {
                registered.lock().expect("lock").push(s.to_owned());
                true
            })
        }

        async fn login(&self, mode: Mode) -> Result<LoggedIn, RunError> {
            login(
                &self.auth.endpoint(),
                &self.state,
                Arc::clone(&self.keyring) as _,
                self.sink(),
                mode,
            )
            .await
        }

        fn registered(&self, s: &str) -> bool {
            self.registered.lock().expect("lock").iter().any(|r| r == s)
        }
    }

    /// A "browser" that follows the server's redirect to the loopback listener.
    fn browser() -> Mode {
        Mode::Loopback {
            open: Box::new(|url: &Url| {
                let url = url.clone();
                tokio::spawn(async move { reqwest::get(url).await });
                Ok(())
            }),
        }
    }

    /// An operator who signs in and pastes the redirect URL, passed through `edit` first.
    fn paste(edit: fn(String) -> String) -> Mode {
        Mode::Paste {
            read: Box::new(move |url: &Url| {
                let url = url.clone();
                Box::pin(async move {
                    let client = reqwest::Client::builder()
                        .redirect(reqwest::redirect::Policy::none())
                        .build()
                        .map_err(io::Error::other)?;
                    let answer = client.get(url).send().await.map_err(io::Error::other)?;
                    let location = answer
                        .headers()
                        .get(reqwest::header::LOCATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_owned();
                    Ok(edit(format!("{location}\n")))
                })
            }),
        }
    }

    #[tokio::test]
    async fn a_browser_login_registers_a_client_and_stores_the_refresh_token() {
        let s = setup().await;
        let done = s.login(browser()).await.expect("signs in");
        assert!(done.registered);
        let stored = s.keyring.tokens();
        assert_eq!(stored.len(), 1);
        assert_eq!(
            s.auth.valid_refresh_tokens(),
            stored,
            "the live refresh token"
        );
        assert!(s.registered(&stored[0]), "registered with the redactor");
        let record = s.state.oauth_client().expect("reads").expect("recorded");
        let clients = s.auth.clients();
        assert_eq!(clients.len(), 1);
        assert_eq!(record.client_id, clients[0].0);
        assert_eq!(clients[0].1, std::slice::from_ref(&record.redirect_uri));
        assert_eq!(record.resource, s.auth.endpoint());
        // State, verifier, code, access and refresh tokens were all registered.
        assert!(s.registered.lock().expect("lock").len() >= 5);

        // A second login whose recorded port is busy (held here, so the outcome does not depend
        // on what else on the host holds loopback ports) registers a new client on another port.
        let _taken = hold(recorded_port(&s));
        let again = s.login(browser()).await.expect("signs in again");
        assert!(again.registered);
        assert_eq!(s.auth.clients().len(), 2);
        assert_eq!(s.keyring.tokens().len(), 2);
        let second = s.state.oauth_client().expect("reads").expect("recorded");
        assert_ne!(second.client_id, record.client_id);
        assert_ne!(second.redirect_uri, record.redirect_uri);
    }

    /// The port of the recorded client's redirect URI.
    fn recorded_port(s: &Setup) -> u16 {
        let record = s.state.oauth_client().expect("reads").expect("recorded");
        Url::parse(&record.redirect_uri)
            .expect("uri")
            .port()
            .expect("port")
    }

    /// Binds `127.0.0.1:port` for the caller. Something else may grab the freed port first
    /// (another test, under load) and let it go again: keep trying until this test holds it
    /// (RUN-37).
    fn hold(port: u16) -> std::net::TcpListener {
        let mut tries = 0;
        loop {
            match std::net::TcpListener::bind(("127.0.0.1", port)) {
                Ok(listener) => return listener,
                Err(err) if err.kind() == std::io::ErrorKind::AddrInUse && tries < 500 => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(err) => panic!("takes the port: {err}"),
            }
        }
    }

    #[tokio::test]
    async fn a_second_login_whose_port_is_free_reuses_the_client() {
        let s = setup().await;
        s.login(browser()).await.expect("signs in");
        // Wait out anything holding the recorded port, then free it just before the login. Should
        // another process grab it in that window, the login registers a new client on another
        // port (as above): try again with that one.
        for attempt in 1.. {
            let before = s.state.oauth_client().expect("reads").expect("recorded");
            let clients = s.auth.clients().len();
            drop(hold(recorded_port(&s)));
            let again = s.login(browser()).await.expect("signs in again");
            if !again.registered {
                assert_eq!(s.auth.clients().len(), clients, "no new registration");
                assert_eq!(s.state.oauth_client().expect("reads"), Some(before));
                assert_eq!(s.keyring.tokens().len(), attempt + 1);
                return;
            }
            assert_eq!(s.auth.clients().len(), clients + 1);
            assert!(
                attempt < 10,
                "the recorded port was never free for the login"
            );
        }
    }

    #[tokio::test]
    async fn a_taken_port_registers_a_new_client_recorded_only_once_its_token_is_kept() {
        let s = setup().await;
        s.login(browser()).await.expect("signs in");
        let first = s.state.oauth_client().expect("reads").expect("recorded");
        let _taken = hold(recorded_port(&s));

        // A new client, but the keyring refuses its token: the record still names the old one.
        s.keyring.fail(true);
        let err = s.login(browser()).await.expect_err("not kept");
        assert!(err.to_string().contains("nothing was stored"), "{err}");
        assert_eq!(s.auth.clients().len(), 2);
        assert_eq!(s.state.oauth_client().expect("reads"), Some(first.clone()));

        s.keyring.fail(false);
        let again = s.login(browser()).await.expect("signs in");
        assert!(again.registered);
        let record = s.state.oauth_client().expect("reads").expect("recorded");
        assert_ne!(record.client_id, first.client_id);
        assert_ne!(record.redirect_uri, first.redirect_uri);
    }

    #[tokio::test]
    async fn a_pasted_redirect_completes_the_login() {
        let s = setup().await;
        s.login(paste(|u| u)).await.expect("signs in");
        assert_eq!(s.keyring.tokens().len(), 1);
        assert!(s.state.oauth_client().expect("reads").is_some());
    }

    #[tokio::test]
    async fn a_redirect_with_another_state_stores_nothing() {
        let s = setup().await;
        let err = s
            .login(paste(|u| u.replace("state=", "state=x")))
            .await
            .expect_err("refused");
        assert!(err.to_string().contains("state does not match"), "{err}");
        assert!(s.keyring.tokens().is_empty());
        assert_eq!(s.state.oauth_client().expect("reads"), None);
        assert_eq!(s.auth.grants("authorization_code"), 0);
    }

    #[tokio::test]
    async fn an_error_redirect_stores_nothing() {
        let s = setup().await;
        s.auth.deny_next_authorization("access_denied");
        let err = s.login(browser()).await.expect_err("denied");
        assert!(err.to_string().contains("access_denied"), "{err}");
        assert!(s.keyring.tokens().is_empty());
        assert_eq!(s.state.oauth_client().expect("reads"), None);
    }

    #[tokio::test]
    async fn a_missing_scope_is_named_before_anything_is_registered() {
        let s = setup().await;
        s.auth
            .patch_resource_metadata(serde_json::json!({"scopes_supported": ["jobs:read"]}));
        let err = s.login(browser()).await.expect_err("refused");
        assert!(err.to_string().contains("jobs:write"), "{err}");
        assert!(s.auth.clients().is_empty());
    }

    #[test]
    fn the_browser_gets_only_the_url_and_a_bare_environment() {
        let url = Url::parse("https://savvagent.com/oauth/authorize?state=s").expect("url");
        let command = browser_command(XDG_OPEN, &url);
        let args: Vec<_> = command.get_args().collect();
        assert_eq!(args, [url.as_str()]);
        for (name, _) in command.get_envs() {
            let name = name.to_string_lossy();
            assert!(
                name == "PATH" || BROWSER_ENV_PASSED.contains(&name.as_ref()),
                "{name} leaked into the browser's environment"
            );
        }
    }
}
