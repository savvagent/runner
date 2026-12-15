//! `savvagent-runner run`: reads the host configuration and the secrets, builds every slot's
//! sandbox and agent and every repository's pusher and forge, and runs the
//! [`Runner`](savvagent_runner_slot::Runner) until SIGINT or SIGTERM.
//!
//! The order matters. The secrets are read first and registered with the run store's redactor
//! before any run exists, and the log (see [`crate::log`]) is installed only then; everything
//! that can be checked on this machine (directories, sandbox host setup, the `claude` version) is
//! built before the first call to Savvagent, so a bad host fails without registering agent
//! identities.

use std::fmt::Display;
use std::fs::{DirBuilder, Permissions};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use savvagent_run_store::RunStore;
use savvagent_runner_agent::claude::{ClaudeCodeAdapter, ClaudeConfig};
use savvagent_runner_agent::{AgentAdapter as _, ApiKey, ModelCredential, OAuthToken};
use savvagent_runner_deliver::{GhCli, GhSettings, GitPusher};
use savvagent_runner_mcp::McpClient;
use savvagent_runner_mcp::auth::{self, KeyringRefreshStore};
use savvagent_runner_mcp::oauth::{self, OAuthError, RefreshStore, SecretSink, Session};
use savvagent_runner_mcp::state::{OAuthClientRecord, StateDir};
use savvagent_runner_mcp::{
    DispatchConfig, Dispatcher, HttpTransport, Secret, TowerApi, Transport,
};
use savvagent_runner_slot::{
    CrateSeed, ExecutorWorkshop, RepoTools, Runner, RunnerSettings, SlotTools,
};
use savvagent_runner_supervisor::{CommitIdentity, DEFAULT_DRAIN};
use savvagent_sandbox::{Executor, SandboxConfig, SubordinateIds};
use tokio::signal::unix::{Signal, SignalKind, signal};

use crate::checkout::Checkout;
use crate::host_config::sandbox::Protected;
use crate::host_config::{HostConfig, RepoConfig, default_path_from_env};

/// The longest runtime directory path: the egress and model sockets inside it must fit in a
/// unix socket address (108 bytes).
const MAX_RUNTIME_DIR_BYTES: usize = 64;

/// Slack on top of the agent drain timeout for the runtime to wind down: an agent gets SIGTERM,
/// [`DEFAULT_DRAIN`] to exit and then SIGKILL, and its job's thread then cleans up.
const SHUTDOWN_MARGIN: Duration = Duration::from_secs(5);
/// How long the runtime waits for blocking work (a job's thread) once the runner has stopped.
const SHUTDOWN_GRACE: Duration =
    Duration::from_secs(DEFAULT_DRAIN.as_secs() + SHUTDOWN_MARGIN.as_secs());
/// The exit code of a runner told twice to stop: 128 + SIGINT.
const EXIT_SECOND_SIGNAL: i32 = 130;

/// Why `run` stopped. The text never holds a secret.
#[derive(Debug)]
pub struct RunError(String);

impl Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RunError {}

impl RunError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

/// An error mapper that says what was being done.
pub(crate) fn ctx<E: Display>(what: impl Display) -> impl FnOnce(E) -> RunError {
    move |err| RunError(format!("{what}: {err}"))
}

/// The model credential and the GitHub token, read first. The Savvagent refresh token is read
/// later ([`refresh_token`]), once the configuration says which endpoint it is for.
pub struct Secrets {
    pub model: ModelSecret,
    pub github: Secret,
}

/// What the model endpoint authenticates with (RUN-35): an Anthropic API key, or, when there is
/// none, a Claude subscription's OAuth token from `claude setup-token`.
pub enum ModelSecret {
    ApiKey(Secret),
    OAuthToken(Secret),
}

impl ModelSecret {
    /// What it is, for messages: never the value.
    pub fn what(&self) -> &'static str {
        match self {
            Self::ApiKey(_) => "Anthropic API key",
            Self::OAuthToken(_) => "Claude subscription OAuth token",
        }
    }

    /// The line `run` logs when the model API refuses this credential (RUN-43): what it is, that
    /// the runner has stopped taking work, and how to replace it. Never the value.
    pub fn rejected_notice(&self) -> String {
        let replace = match self {
            Self::ApiKey(_) => format!(
                "replace the key with `secret-tool store --label=savvagent-runner service \
                 savvagent-runner kind {}` (or set {} where `run` starts)",
                auth::ANTHROPIC_KEY_KIND,
                auth::ANTHROPIC_KEY_ENV,
            ),
            Self::OAuthToken(_) => format!(
                "make a new token with `claude setup-token` and store it with `secret-tool store \
                 --label=savvagent-runner service savvagent-runner kind {}` (or set {} where \
                 `run` starts)",
                auth::CLAUDE_OAUTH_TOKEN_KIND,
                auth::CLAUDE_OAUTH_TOKEN_ENV,
            ),
        };
        format!(
            "savvagent-runner: the model API refused the {what} (401 or 403), so this runner \
             claims no more jobs; jobs already running finish or are handed back. To go on, \
             {replace}, then start `savvagent-runner run` again",
            what = self.what(),
        )
    }

    fn secret(&self) -> &Secret {
        match self {
            Self::ApiKey(secret) | Self::OAuthToken(secret) => secret,
        }
    }

    /// The credential the agents' model endpoints send upstream.
    pub fn credential(&self) -> Result<ModelCredential, RunError> {
        let expose = self.secret().expose();
        match self {
            Self::ApiKey(_) => ApiKey::new(expose).map(ModelCredential::from),
            Self::OAuthToken(_) => OAuthToken::new(expose).map(ModelCredential::from),
        }
        .map_err(ctx(self.what()))
    }
}

/// The model credential: the API key when there is one (it carries a spend cap, a subscription
/// does not), else the OAuth token, which is not looked up at all when a key is found. Neither
/// is an error that names both ways to set one.
pub fn choose_model_secret(
    api_key: impl FnOnce() -> Result<Option<Secret>, auth::AuthError>,
    oauth_token: impl FnOnce() -> Result<Option<Secret>, auth::AuthError>,
) -> Result<ModelSecret, RunError> {
    let failed = |e: auth::AuthError| RunError(e.to_string());
    if let Some(key) = api_key().map_err(failed)? {
        return Ok(ModelSecret::ApiKey(key));
    }
    if let Some(token) = oauth_token().map_err(failed)? {
        return Ok(ModelSecret::OAuthToken(token));
    }
    Err(RunError(format!(
        "no model credential: set {key_env} to an Anthropic API key (or store one with \
         `secret-tool store --label=savvagent-runner service savvagent-runner kind {key_kind}`), \
         or, to use a Claude subscription, set {oauth_env} to a token from `claude setup-token` \
         (or store it with `secret-tool store --label=savvagent-runner service savvagent-runner \
         kind {oauth_kind}`)",
        key_env = auth::ANTHROPIC_KEY_ENV,
        key_kind = auth::ANTHROPIC_KEY_KIND,
        oauth_env = auth::CLAUDE_OAUTH_TOKEN_ENV,
        oauth_kind = auth::CLAUDE_OAUTH_TOKEN_KIND,
    )))
}

/// Refuses a personal Savvagent token still set at `found` (RUN-36): Tracker refuses them, and
/// the runner signs in with OAuth only.
pub fn refuse_legacy_token(found: Option<&str>) -> Result<(), RunError> {
    match found {
        None => Ok(()),
        Some(found) => Err(RunError(format!(
            "{found} is set, but the runner no longer uses a personal Savvagent token: remove it \
             (`secret-tool clear service savvagent-runner kind api-token`, or unset \
             SAVVAGENT_TOKEN) and sign in with `savvagent-runner login`"
        ))),
    }
}

/// The stored refresh token, or the error that says to sign in.
pub fn signed_in(refresh: Option<Secret>) -> Result<Secret, RunError> {
    refresh.ok_or_else(|| {
        RunError(
            "the runner is not signed in to Savvagent: run `savvagent-runner login`".to_owned(),
        )
    })
}

/// The refresh token `savvagent-runner login` stored, registered with `store`'s redactor.
pub fn refresh_token(store: &RunStore) -> Result<Secret, RunError> {
    let refresh = signed_in(auth::refresh_token().map_err(|e| RunError(e.to_string()))?)?;
    if store.register_secret(refresh.expose()) {
        Ok(refresh)
    } else {
        Err(RunError(
            "the stored Savvagent refresh token is too short to be a real one: run \
             `savvagent-runner login`"
                .to_owned(),
        ))
    }
}

impl Secrets {
    /// From the environment, else the keyring, after refusing to go on while a personal
    /// Savvagent token is set (RUN-36). The errors say what to do.
    pub fn read() -> Result<Self, RunError> {
        refuse_legacy_token(auth::legacy_token().map_err(|e| RunError(e.to_string()))?)?;
        Ok(Self {
            model: choose_model_secret(auth::anthropic_api_key, auth::claude_oauth_token)?,
            github: auth::github_token().map_err(|e| RunError(e.to_string()))?,
        })
    }

    /// Registers every secret with the store's redactor. A secret too short to be redacted is
    /// refused: it could not be kept out of a run record.
    pub fn register(&self, store: &RunStore) -> Result<(), RunError> {
        for (what, secret) in [
            (self.model.what(), self.model.secret()),
            ("GitHub token", &self.github),
        ] {
            if !store.register_secret(secret.expose()) {
                return Err(RunError(format!(
                    "the {what} is too short to be a real one (it could not be redacted from run records)"
                )));
            }
        }
        Ok(())
    }
}

/// Where the runner keeps its directories.
#[derive(Debug, Clone)]
pub struct Layout {
    /// `$XDG_STATE_HOME/savvagent-runner`.
    state: PathBuf,
    /// `$XDG_RUNTIME_DIR/savvagent-runner`.
    runtime: PathBuf,
}

impl Layout {
    pub fn new(state: PathBuf, runtime: PathBuf) -> Self {
        Self { state, runtime }
    }

    /// From `XDG_STATE_HOME` (else `~/.local/state`) and `XDG_RUNTIME_DIR`, which must be an
    /// absolute path: there is no fallback to a shared directory such as `/tmp`.
    pub fn from_env() -> Result<Self, RunError> {
        let state = StateDir::default_path().map_err(ctx("state directory"))?;
        let runtime = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .ok_or_else(|| {
                RunError(
                    "XDG_RUNTIME_DIR is not set to an absolute path (the sandbox's sockets live there)"
                        .into(),
                )
            })?;
        Ok(Self::new(state, runtime.join("savvagent-runner")))
    }

    pub fn state(&self) -> &Path {
        &self.state
    }

    /// `$XDG_RUNTIME_DIR/savvagent-runner`.
    pub fn runtime(&self) -> &Path {
        &self.runtime
    }

    /// Slot `n`'s home, `<state>/slots/<n>`.
    pub fn slot_home(&self, n: u32) -> PathBuf {
        self.state.join("slots").join(n.to_string())
    }

    /// Slot `n`'s runtime directory, `<runtime>/<n>`.
    pub fn runtime_dir(&self, n: u32) -> PathBuf {
        self.runtime.join(n.to_string())
    }

    /// The gh configuration directory of repository `slug`.
    pub fn gh_dir(&self, slug: &str) -> PathBuf {
        self.state.join("gh").join(slug)
    }

    /// Repository `slug`'s crate seed, `<state>/crate-seeds/<slug>`: the runner's, outside every
    /// slot's home (`<state>/slots/<n>`), and under the state directory, which no repository may
    /// expose to its sandbox.
    pub fn crate_seed(&self, slug: &str) -> PathBuf {
        self.state.join("crate-seeds").join(slug)
    }

    /// Makes repository `slug`'s crate seed directory (0700, its parent too) and returns it.
    pub fn prepare_crate_seed(&self, slug: &str) -> Result<PathBuf, RunError> {
        private_dir(&self.state.join("crate-seeds"), 0o700)?;
        let dir = self.crate_seed(slug);
        private_dir(&dir, 0o700)?;
        Ok(dir)
    }

    /// Makes slot `n`'s home and runtime directory and returns them.
    ///
    /// The runtime directory is 0700: the sandbox's sockets are in it and the slot must not
    /// reach them. The home is 0711 (owner only may list or write, anyone may pass through): the
    /// runner makes each job's agent home inside it and hands that, 0700, to the slot's uid, so
    /// the slot has to be able to walk through the home to it.
    pub fn prepare_slot(&self, n: u32) -> Result<(PathBuf, PathBuf), RunError> {
        let home = self.slot_home(n);
        let runtime = self.runtime_dir(n);
        if runtime.as_os_str().len() > MAX_RUNTIME_DIR_BYTES {
            return Err(RunError(format!(
                "the runtime directory {} is longer than {MAX_RUNTIME_DIR_BYTES} bytes; the \
                 sandbox's socket paths would not fit (use a shorter XDG_RUNTIME_DIR)",
                runtime.display()
            )));
        }
        if let Some(slots) = home.parent() {
            private_dir(slots, 0o700)?;
        }
        private_dir(&home, 0o711)?;
        private_dir(&self.runtime, 0o700)?;
        private_dir(&runtime, 0o700)?;
        Ok((home, runtime))
    }

    /// Makes repository `slug`'s gh configuration directory (0700) and returns it.
    pub fn prepare_gh(&self, slug: &str) -> Result<PathBuf, RunError> {
        let parent = self.state.join("gh");
        private_dir(&parent, 0o700)?;
        let dir = self.gh_dir(slug);
        private_dir(&dir, 0o700)?;
        Ok(dir)
    }
}

/// Creates `path` (and missing parents, with the same mode) if needed, then insists it is a real
/// directory owned by this user and sets its mode.
fn private_dir(path: &Path, mode: u32) -> Result<(), RunError> {
    let what = || format!("directory {}", path.display());
    DirBuilder::new()
        .recursive(true)
        .mode(mode)
        .create(path)
        .map_err(ctx(what()))?;
    // `symlink_metadata`: a symlink put there by someone else is refused, not followed.
    let meta = std::fs::symlink_metadata(path).map_err(ctx(what()))?;
    if !meta.is_dir() {
        return Err(RunError(format!("{} is not a directory", path.display())));
    }
    if meta.uid() != rustix::process::getuid().as_raw() {
        return Err(RunError(format!(
            "{} is not owned by the runner's user",
            path.display()
        )));
    }
    std::fs::set_permissions(path, Permissions::from_mode(mode)).map_err(ctx(what()))
}

/// One pusher and one forge per configured repository.
pub fn build_repos(
    config: &HostConfig,
    layout: &Layout,
    github: &Secret,
    store: &RunStore,
) -> Result<Vec<RepoTools>, RunError> {
    config
        .repos
        .iter()
        .map(|repo| build_repo(config, repo, layout, github, store))
        .collect()
}

fn build_repo(
    config: &HostConfig,
    repo: &RepoConfig,
    layout: &Layout,
    github: &Secret,
    store: &RunStore,
) -> Result<RepoTools, RunError> {
    let pusher = GitPusher::new(&repo.clone, &repo.remote)
        .map_err(ctx(format!("repository {}", repo.slug)))?;
    let forge = GhCli::new(
        GhSettings {
            program: config.gh.clone(),
            repo: repo.github.clone(),
            host: "github.com".to_owned(),
            token: github.clone(),
            config_dir: layout.prepare_gh(&repo.slug)?,
            merge_author_email: None,
        },
        store,
    )
    .map_err(ctx(format!("repository {}", repo.slug)))?;
    let crate_seed = if repo.crate_seed {
        let dir = layout.prepare_crate_seed(&repo.slug)?;
        let cargo = find_cargo(&repo.sandbox.path, std::env::var_os("PATH").as_deref())
            .ok_or_else(|| {
                RunError(format!(
                    "repository {}: crate_seed is on but no cargo was found in its sandbox path \
                     or the runner's PATH",
                    repo.slug
                ))
            })?;
        let mut path = cargo
            .parent()
            .map(|dir| dir.as_os_str().to_owned())
            .unwrap_or_default();
        path.push(":/usr/local/bin:/usr/bin:/bin");
        Some(CrateSeed { dir, cargo, path })
    } else {
        None
    };
    Ok(RepoTools {
        slug: repo.slug.clone(),
        clone: repo.clone.clone(),
        remote: repo.remote.clone(),
        default_branch: repo.trunk.clone(),
        pusher: Arc::new(pusher),
        forge: Arc::new(forge),
        sandbox: repo.sandbox.clone(),
        crate_seed,
    })
}

/// The `cargo` the runner fills a crate seed with: the first executable `cargo` in the
/// repository's sandbox `path`, else in the runner's `PATH` (absolute entries only).
fn find_cargo(sandbox_path: &[PathBuf], runner_path: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    let runner = runner_path
        .map(|p| std::env::split_paths(p).collect::<Vec<_>>())
        .unwrap_or_default();
    sandbox_path
        .iter()
        .chain(runner.iter())
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join("cargo"))
        .find(|cargo| {
            std::fs::metadata(cargo)
                .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        })
}

/// What no repository may expose to its sandbox: the runner's `homes` (each as a whole: the
/// ones the sandbox hides, [`savvagent_sandbox::runner_homes`]), `/run` (hidden too: it holds
/// the host's sockets), its state, runtime and config directories, the run store, every clone,
/// and the XDG config, data and state homes when set (with the fixed credential locations
/// under each home that [`Protected::new`] adds). `var` reads the environment.
pub fn protected(
    config: &HostConfig,
    config_path: &Path,
    store_root: &Path,
    layout: &Layout,
    homes: Vec<PathBuf>,
    var: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Protected {
    let absolute = |name: &str| var(name).map(PathBuf::from).filter(|p| p.is_absolute());
    let mut paths = vec![
        layout.state().to_path_buf(),
        layout.runtime().to_path_buf(),
        store_root.to_path_buf(),
        PathBuf::from("/run"),
    ];
    paths.extend(layout.runtime().parent().map(Path::to_path_buf));
    paths.extend(config_path.parent().map(Path::to_path_buf));
    paths.extend(config.repos.iter().map(|r| r.clone.clone()));
    paths.extend(
        [
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_STATE_HOME",
            "XDG_RUNTIME_DIR",
        ]
        .iter()
        .filter_map(|name| absolute(name)),
    );
    Protected::new(homes, paths)
}

/// The sandbox and agent of slot `n` (1-based).
pub fn build_slot(
    config: &HostConfig,
    layout: &Layout,
    ids: &SubordinateIds,
    n: u32,
    credential: &ModelCredential,
) -> Result<SlotTools, RunError> {
    let what = format!("slot {n}");
    let (home, runtime) = layout.prepare_slot(n)?;
    let slot = ids.slot(n).map_err(ctx(&what))?;
    let sandbox = SandboxConfig::new(slot, home, config.helper.clone(), runtime);
    let exec = Arc::new(Executor::new(sandbox).map_err(ctx(&what))?);
    let claude = ClaudeConfig::new(&config.claude, credential.clone()).map_err(ctx(&what))?;
    let adapter = ClaudeCodeAdapter::new(claude, exec.clone());
    let info = adapter.preflight().map_err(ctx(&what))?;
    eprintln!(
        "savvagent-runner: slot {n}: {} {}",
        crate::commands::printable(info.id),
        crate::commands::printable(&info.version)
    );
    Ok(SlotTools {
        workshop: Arc::new(ExecutorWorkshop::new(exec)),
        adapter: Arc::new(adapter),
    })
}

/// The line `run` starts with: how many slots run, and the repositories whose Tower jobs
/// it claims (the repos are what the jobs are for, not where they come from).
pub fn startup_line(slots: u32, repos: &[String]) -> String {
    let noun = if repos.len() == 1 { "repo" } else { "repos" };
    format!(
        "savvagent-runner: running {slots} slot(s), claiming Tower jobs for {noun} {}",
        repos.join(", ")
    )
}

/// The message `run` ends with when its Savvagent session ends.
fn session_ended(reason: &str) -> RunError {
    RunError(format!(
        "the Savvagent session has ended ({reason}): run `savvagent-runner login` again"
    ))
}

/// The client `login` recorded, when it is for `endpoint`.
pub fn client_for(
    record: Option<OAuthClientRecord>,
    endpoint: &str,
) -> Result<OAuthClientRecord, RunError> {
    let record = record.ok_or_else(|| {
        RunError(
            "the runner is not signed in to Savvagent: run `savvagent-runner login`".to_owned(),
        )
    })?;
    let same = match (
        reqwest::Url::parse(&record.resource),
        reqwest::Url::parse(endpoint),
    ) {
        (Ok(a), Ok(b)) => oauth::same_resource(&a, &b),
        _ => false,
    };
    if same {
        Ok(record)
    } else {
        Err(RunError(
            "the runner signed in for another endpoint than the configured one: run \
             `savvagent-runner login`"
                .to_owned(),
        ))
    }
}

/// Discovers `client`'s authorization server and gets the first access token from `refresh`.
/// A refused refresh token is the error that names `login`.
pub async fn start_session(
    client: &OAuthClientRecord,
    refresh: Secret,
    keyring: Arc<dyn RefreshStore>,
    sink: SecretSink,
) -> Result<Arc<Session>, RunError> {
    let http = oauth::client().map_err(ctx("Savvagent sign-in"))?;
    let meta = oauth::discover(&http, &client.resource)
        .await
        .map_err(ctx("Savvagent sign-in"))?;
    let issuer_matches = reqwest::Url::parse(&client.issuer)
        .is_ok_and(|issuer| oauth::same_resource(&issuer, &meta.issuer));
    if !issuer_matches {
        return Err(RunError(
            "Savvagent's authorization server is not the one the runner signed in with: run \
             `savvagent-runner login`"
                .to_owned(),
        ));
    }
    let session = Arc::new(
        Session::new(meta, client.client_id.clone(), refresh, keyring, sink)
            .map_err(ctx("Savvagent sign-in"))?,
    );
    match session.start().await {
        Ok(()) => Ok(session),
        Err(OAuthError::LoginRequired(reason)) => Err(session_ended(&reason)),
        Err(err) => Err(RunError(format!("Savvagent sign-in: {err}"))),
    }
}

/// The slugs `run` takes jobs from (RUN-34). With `all`, every configured repository, in order.
/// Otherwise only the one `cwd` belongs to: a checkout whose `origin` is the entry's `github`
/// (`checkout` finds it, and is not called with `all`), or a directory inside the entry's
/// `clone`. Anywhere else `run` refuses, naming `--all` and `init`. Only what is claimed is
/// narrowed: every configured repository's tools are still built, so a job in review for
/// another one, recovered after a restart, is still watched.
pub fn select_repos(
    config: &HostConfig,
    cwd: &Path,
    all: bool,
    checkout: impl FnOnce() -> Result<Checkout, String>,
) -> Result<Vec<String>, RunError> {
    if all {
        return Ok(config.repos.iter().map(|r| r.slug.clone()).collect());
    }
    let canonical = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let cwd = canonical(cwd);
    let in_clone = config
        .repos
        .iter()
        .find(|r| cwd.starts_with(canonical(&r.clone)));
    let mut why = None;
    let found = match in_clone {
        Some(repo) => Some(repo),
        None => match checkout() {
            Ok(here) => {
                let found = config
                    .repos
                    .iter()
                    .find(|r| r.github.eq_ignore_ascii_case(&here.github));
                if found.is_none() {
                    why = Some(format!("its origin is {}", here.github));
                }
                found
            }
            Err(err) => {
                why = Some(err);
                None
            }
        },
    };
    match found {
        Some(repo) => Ok(vec![repo.slug.clone()]),
        None => Err(RunError(format!(
            "{} is not in a checkout of a configured repository ({}): run `savvagent-runner \
             init` there to add it, or `savvagent-runner run --all` to work every configured \
             repository",
            cwd.display(),
            why.unwrap_or_else(|| "no configured repository matches".to_owned())
        ))),
    }
}

/// SIGINT and SIGTERM, registered up front so none is missed while the runner starts.
struct Signals {
    int: Signal,
    term: Signal,
}

impl Signals {
    fn new() -> Result<Self, RunError> {
        Ok(Self {
            int: signal(SignalKind::interrupt()).map_err(ctx("cannot watch SIGINT"))?,
            term: signal(SignalKind::terminate()).map_err(ctx("cannot watch SIGTERM"))?,
        })
    }

    async fn wait(&mut self) {
        tokio::select! {
            _ = self.int.recv() => {}
            _ = self.term.recv() => {}
        }
    }

    /// From now on, a signal exits the process at once with a non-zero code: a stuck shutdown
    /// must not need SIGKILL.
    fn exit_on_next(mut self) {
        tokio::spawn(async move {
            self.wait().await;
            eprintln!("savvagent-runner: signal while stopping; exiting at once");
            std::process::exit(EXIT_SECOND_SIGNAL);
        });
    }
}

/// Runs the runner until it is told to stop. Builds its own multi-thread runtime.
pub fn run(config: Option<PathBuf>, runs_dir: Option<PathBuf>, all: bool) -> Result<(), RunError> {
    // Secrets first, then the store they are registered with, then nothing else is touched.
    let secrets = Secrets::read()?;
    let root = match runs_dir {
        Some(dir) => dir,
        None => RunStore::default_root().map_err(ctx("run store"))?,
    };
    let store = RunStore::open(root);
    secrets.register(&store)?;
    // The log only once every secret is registered: no event before this point is written
    // anywhere, and every one after it is redacted of them (RUN-27).
    crate::log::install(&store)?;
    eprintln!(
        "savvagent-runner: model credential: {}",
        secrets.model.what()
    );

    let path = match config {
        Some(path) => path,
        None => default_path_from_env().map_err(|e| RunError(e.to_string()))?,
    };
    let config = HostConfig::load(&path).map_err(|e| RunError(e.to_string()))?;
    let cwd = std::env::current_dir().map_err(ctx("current directory"))?;
    let claim_from = select_repos(&config, &cwd, all, || Checkout::find(&cwd))?;

    let layout = Layout::from_env()?;
    let homes = savvagent_sandbox::runner_homes();
    let protected = protected(&config, &path, store.root(), &layout, homes, |name| {
        std::env::var_os(name)
    });
    config
        .check_exposures(&protected)
        .map_err(|e| RunError(e.to_string()))?;
    let state = StateDir::open(layout.state()).map_err(ctx("state directory"))?;
    let client = client_for(
        state.oauth_client().map_err(ctx("state directory"))?,
        &config.endpoint,
    )?;
    let refresh = refresh_token(&store)?;
    let repos = build_repos(&config, &layout, &secrets.github, &store)?;
    let credential = secrets.model.credential()?;
    let credential_notice = secrets.model.rejected_notice();
    let ids = SubordinateIds::for_current_user().map_err(ctx("subordinate ids"))?;
    let slots = (1..=config.slots)
        .map(|n| build_slot(&config, &layout, &ids, n, &credential))
        .collect::<Result<Vec<_>, _>>()?;
    let identity =
        CommitIdentity::new(&config.commit_name, &config.commit_email).map_err(ctx("[commit]"))?;
    let sink: SecretSink = {
        let store = store.clone();
        Arc::new(move |secret: &str| store.register_secret(secret))
    };
    let dispatch = DispatchConfig {
        repos: claim_from.clone(),
        slots: config.slots,
        host: config.host.clone(),
        name_prefix: "runner".to_owned(),
    };

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(ctx("async runtime"))?;
    let result = runtime.block_on(async move {
        // RUN-58: is this build behind main? Spawned and never awaited.
        crate::update_check::spawn_startup_check(
            config.update_check,
            crate::update_check::GITHUB_API,
            savvagent_runner_mcp::BUILD_COMMIT,
            crate::update_check::TIMEOUT,
        );
        let mut signals = Signals::new()?;
        let session = tokio::select! {
            session = start_session(
                &client,
                refresh,
                Arc::new(KeyringRefreshStore),
                sink,
            ) => session?,
            () = signals.wait() => return Ok(()),
        };
        let transport: Arc<dyn Transport> = Arc::new(
            HttpTransport::with_credentials(&config.endpoint, Arc::clone(&session) as _)
                .map_err(ctx("endpoint"))?,
        );
        let api = Arc::new(TowerApi::new(McpClient::new(transport)));
        let started = tokio::select! {
            started = Dispatcher::start(api, dispatch, state, store) => started,
            () = signals.wait() => return Ok(()),
            reason = session.login_required() => return Err(session_ended(&reason)),
        };
        let dispatcher = match started {
            Ok(dispatcher) => Arc::new(dispatcher),
            Err(err) => {
                return Err(match session.ended() {
                    Some(reason) => session_ended(&reason),
                    None => ctx("cannot start")(err),
                });
            }
        };
        eprintln!("{}", startup_line(config.slots, &claim_from));
        // RUN-44: best effort beside the slots; it never touches a claim.
        let heartbeat = dispatcher.start_heartbeat(savvagent_runner_mcp::VERSION);
        let ran = Runner {
            dispatcher,
            repos,
            slots,
            identity,
            settings: RunnerSettings::default(),
            credential_notice,
        }
        .run({
            // Stops on a signal, or when the session ends: nothing can reach Savvagent then.
            let ended = session.login_required();
            async move {
                let mut signals = signals;
                tokio::select! {
                    () = signals.wait() => {
                        eprintln!(
                            "savvagent-runner: stopping; send the signal again to exit at once"
                        );
                    }
                    _ = ended => {
                        eprintln!("savvagent-runner: the Savvagent session has ended; stopping");
                    }
                }
                // Either way, a signal during the drain exits at once.
                signals.exit_on_next();
            }
        })
        .await;
        heartbeat.shutdown().await;
        ran.map_err(ctx("runner"))?;
        match session.ended() {
            Some(reason) => Err(session_ended(&reason)),
            None => Ok(()),
        }
    });
    // A plain drop would wait for every blocking thread for ever. A job's thread ends within the
    // agent's drain timeout once its job is dropped; give it that and a margin, then go.
    runtime.shutdown_timeout(SHUTDOWN_GRACE);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_line_names_the_repos_it_claims_tower_jobs_for() {
        assert_eq!(
            startup_line(2, &["acme/widgets".to_string()]),
            "savvagent-runner: running 2 slot(s), claiming Tower jobs for repo acme/widgets"
        );
        assert_eq!(
            startup_line(3, &["acme/widgets".to_string(), "acme/gadgets".to_string()]),
            "savvagent-runner: running 3 slot(s), claiming Tower jobs for repos acme/widgets, acme/gadgets"
        );
    }

    fn layout(root: &Path) -> Layout {
        Layout::new(
            root.join("state/savvagent-runner"),
            root.join("run/savvagent-runner"),
        )
    }

    /// `text` as a run of `store` would record it.
    fn redacted(store: &RunStore, text: &str) -> String {
        store
            .create_run("job-1", "RUN-1", time::OffsetDateTime::UNIX_EPOCH)
            .or_else(|_| store.run("job-1"))
            .expect("run")
            .redact_text(text)
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).expect("stat").permissions().mode() & 0o7777
    }

    #[test]
    fn a_slot_gets_a_home_and_a_private_runtime_dir() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let layout = layout(tmp.path());
        let (home, runtime) = layout.prepare_slot(2).expect("prepare");
        assert_eq!(home, tmp.path().join("state/savvagent-runner/slots/2"));
        assert_eq!(runtime, tmp.path().join("run/savvagent-runner/2"));
        assert_eq!(mode(&home), 0o711);
        assert_eq!(mode(&runtime), 0o700);
        assert_eq!(mode(home.parent().expect("slots")), 0o700);
        assert_eq!(mode(runtime.parent().expect("root")), 0o700);
        // Preparing again is fine, and tightens a directory someone loosened.
        std::fs::set_permissions(&runtime, Permissions::from_mode(0o755)).expect("chmod");
        layout.prepare_slot(2).expect("again");
        assert_eq!(mode(&runtime), 0o700);
    }

    #[test]
    fn gh_dirs_are_private_and_per_repository() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let layout = layout(tmp.path());
        let a = layout.prepare_gh("runner").expect("a");
        let b = layout.prepare_gh("other").expect("b");
        assert_ne!(a, b);
        assert_eq!(mode(&a), 0o700);
        assert_eq!(mode(a.parent().expect("gh")), 0o700);
    }

    #[test]
    fn a_symlinked_directory_is_refused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let layout = layout(tmp.path());
        let slots = layout.state().join("slots");
        std::fs::create_dir_all(&slots).expect("slots");
        let elsewhere = tmp.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).expect("elsewhere");
        std::os::unix::fs::symlink(&elsewhere, slots.join("1")).expect("symlink");
        let err = layout.prepare_slot(1).expect_err("symlink");
        assert!(err.to_string().contains("not a directory"), "{err}");
    }

    #[test]
    fn a_long_runtime_path_is_refused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let long = tmp.path().join("r".repeat(80));
        let layout = Layout::new(tmp.path().join("state"), long);
        let err = layout.prepare_slot(1).expect_err("too long");
        assert!(err.to_string().contains("shorter XDG_RUNTIME_DIR"), "{err}");
        assert!(!tmp.path().join("state/slots").exists(), "nothing was made");
    }

    #[test]
    fn secrets_register_and_a_short_one_is_refused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = RunStore::open(tmp.path().join("runs"));
        let secrets = Secrets {
            model: ModelSecret::ApiKey(Secret::new("fake-anthropic-key-0002")),
            github: Secret::new("fake-github-token-0003"),
        };
        secrets.register(&store).expect("registers");
        for s in ["fake-anthropic-key-0002", "fake-github-token-0003"] {
            assert!(!redacted(&store, s).contains(s), "{s} not redacted");
        }
        let short = Secrets {
            github: Secret::new("short"),
            ..secrets
        };
        let err = short.register(&store).expect_err("short");
        assert!(
            err.to_string().contains("GitHub token is too short"),
            "{err}"
        );
        assert!(!err.to_string().contains("short\""), "{err}");
    }

    /// RUN-35: a subscription's OAuth token is registered like the key, and a short one is
    /// refused by name.
    #[test]
    fn an_oauth_token_registers_and_a_short_one_is_refused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = RunStore::open(tmp.path().join("runs"));
        let secrets = Secrets {
            model: ModelSecret::OAuthToken(Secret::new("sk-ant-oat01-fake-token-0004")),
            github: Secret::new("fake-github-token-0003"),
        };
        secrets.register(&store).expect("registers");
        let s = "sk-ant-oat01-fake-token-0004";
        assert!(!redacted(&store, s).contains(s), "{s} not redacted");
        let credential = secrets.model.credential().expect("credential");
        assert!(matches!(credential, ModelCredential::OAuthToken(_)));
        // The runner's name for each kind is the agent crate's.
        for model in [
            ModelSecret::ApiKey(Secret::new("fake-anthropic-key-0002")),
            ModelSecret::OAuthToken(Secret::new("sk-ant-oat01-fake-token-0004")),
        ] {
            assert_eq!(model.what(), model.credential().expect("credential").kind());
        }
        assert_eq!(credential.expose(), s);
        let short = Secrets {
            model: ModelSecret::OAuthToken(Secret::new("short")),
            ..secrets
        };
        let err = short.register(&store).expect_err("short");
        assert!(
            err.to_string()
                .contains("Claude subscription OAuth token is too short"),
            "{err}"
        );
    }

    /// RUN-43: the line logged when the model API refuses the credential names its kind and the
    /// command that replaces that kind, on one line, without the value.
    #[test]
    fn the_rejected_notice_names_the_kind_and_its_fix_but_no_secret() {
        let key = ModelSecret::ApiKey(Secret::new("fake-anthropic-key-0002"));
        let token = ModelSecret::OAuthToken(Secret::new("sk-ant-oat01-fake-token-0004"));
        for (model, value, fix) in [
            (
                &key,
                "fake-anthropic-key-0002",
                "secret-tool store --label=savvagent-runner service savvagent-runner kind \
                 anthropic-api-key",
            ),
            (
                &token,
                "sk-ant-oat01-fake-token-0004",
                "secret-tool store --label=savvagent-runner service savvagent-runner kind \
                 claude-oauth-token",
            ),
        ] {
            let notice = model.rejected_notice();
            assert!(notice.contains(model.what()), "{notice}");
            assert!(notice.contains(fix), "{notice}");
            assert!(notice.contains("claims no more jobs"), "{notice}");
            assert!(!notice.contains(value), "{notice}");
            assert!(!notice.contains('\n'), "{notice}");
        }
        assert!(token.rejected_notice().contains("claude setup-token"));
        assert!(!key.rejected_notice().contains("claude-oauth-token"));
    }

    /// RUN-35: the API key wins when both are set (and the token is then not looked up), the
    /// OAuth token is used when it is the only one, and neither is an error naming both.
    #[test]
    fn the_api_key_wins_and_neither_names_both_options() {
        let some = |v: &'static str| move || Ok(Some(Secret::new(v)));
        let unconsulted = || -> Result<Option<Secret>, auth::AuthError> {
            Err(auth::AuthError::Keyring("not consulted".into()))
        };
        let both = choose_model_secret(some("fake-anthropic-key-0002"), unconsulted).expect("key");
        assert!(matches!(both, ModelSecret::ApiKey(_)), "{}", both.what());
        assert!(matches!(
            both.credential().expect("credential"),
            ModelCredential::ApiKey(_)
        ));
        let oauth =
            choose_model_secret(|| Ok(None), some("sk-ant-oat01-fake-token-0004")).expect("oauth");
        assert!(
            matches!(oauth, ModelSecret::OAuthToken(_)),
            "{}",
            oauth.what()
        );
        let err = choose_model_secret(|| Ok(None), || Ok(None))
            .err()
            .expect("neither");
        let message = err.to_string();
        for needle in [
            "ANTHROPIC_API_KEY",
            "kind anthropic-api-key",
            "CLAUDE_CODE_OAUTH_TOKEN",
            "claude setup-token",
            "kind claude-oauth-token",
        ] {
            assert!(message.contains(needle), "{needle} missing: {message}");
        }
        // A failing keyring is reported, not taken for a missing credential.
        let err = choose_model_secret(|| Ok(None), unconsulted)
            .err()
            .expect("keyring");
        assert!(err.to_string().contains("not consulted"), "{err}");
    }

    #[test]
    fn a_personal_token_is_refused_naming_login() {
        refuse_legacy_token(None).expect("none set");
        for found in [
            "the SAVVAGENT_TOKEN environment variable",
            "the keyring entry `service savvagent-runner kind api-token`",
        ] {
            let err = refuse_legacy_token(Some(found)).expect_err("refused");
            let message = err.to_string();
            assert!(message.contains(found), "{message}");
            assert!(message.contains("savvagent-runner login"), "{message}");
        }
        let err = signed_in(None).expect_err("not signed in");
        assert!(err.to_string().contains("savvagent-runner login"), "{err}");
    }

    fn record(endpoint: &str, issuer: &str) -> OAuthClientRecord {
        OAuthClientRecord {
            client_id: "client-a".into(),
            redirect_uri: "http://127.0.0.1:5000/callback".into(),
            issuer: issuer.into(),
            resource: endpoint.into(),
        }
    }

    #[test]
    fn the_recorded_client_must_be_for_the_endpoint() {
        let err = client_for(None, "https://mcp.savvagent.com/mcp").expect_err("none");
        assert!(err.to_string().contains("savvagent-runner login"), "{err}");
        client_for(
            Some(record(
                "https://mcp.savvagent.com/mcp/",
                "https://savvagent.com",
            )),
            "https://mcp.savvagent.com/mcp",
        )
        .expect("same endpoint");
        let err = client_for(
            Some(record("https://other.example/mcp", "https://savvagent.com")),
            "https://mcp.savvagent.com/mcp",
        )
        .expect_err("another endpoint");
        assert!(err.to_string().contains("another endpoint"), "{err}");
    }

    /// A refresh store that keeps nothing (the fake does not rotate here).
    struct Nowhere;

    impl RefreshStore for Nowhere {
        fn save(&self, _: &Secret) -> Result<(), String> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_session_starts_and_a_refused_refresh_token_names_login() {
        use savvagent_runner_mcp::testkit::{FakeAuthServer, FakeTower};
        let (auth, _task) = FakeAuthServer::serve(FakeTower::new())
            .await
            .expect("serves");
        let client = record(&auth.endpoint(), &auth.issuer());
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = RunStore::open(tmp.path().join("runs"));
        let sink: SecretSink = {
            let store = store.clone();
            Arc::new(move |s: &str| store.register_secret(s))
        };
        let refresh = auth.issue_refresh_token("client-a");
        let session = start_session(
            &client,
            Secret::new(refresh),
            Arc::new(Nowhere),
            Arc::clone(&sink),
        )
        .await
        .expect("starts");
        let access = session.access_token().await.expect("token");
        assert!(
            !redacted(&store, access.expose()).contains(access.expose()),
            "the access token is redacted from run records"
        );

        auth.revoke_refresh_tokens();
        let err = start_session(
            &client,
            Secret::new("fake-refresh-token-gone01"),
            Arc::new(Nowhere),
            sink.clone(),
        )
        .await
        .expect_err("refused");
        let message = err.to_string();
        assert!(message.contains("savvagent-runner login"), "{message}");
        assert!(message.contains("invalid_grant"), "{message}");

        let err = start_session(
            &record(&auth.endpoint(), "http://127.0.0.1:1"),
            Secret::new("fake-refresh-token-gone01"),
            Arc::new(Nowhere),
            sink,
        )
        .await
        .expect_err("another issuer");
        assert!(err.to_string().contains("not the one"), "{err}");
    }

    fn host_config(root: &Path) -> HostConfig {
        let clone = root.join("clone");
        HostConfig::from_toml_str(
            &format!(
                "slots = 1\nhost = \"h\"\nclaude = \"/bin/true\"\ngh = \"/usr/bin/gh\"\n\
                 helper = \"/bin/true\"\n[commit]\nname = \"n\"\nemail = \"e@example.com\"\n\
                 [[repos]]\nslug = \"runner\"\ngithub = \"savvagent/runner\"\nclone = {:?}\n",
                clone.display().to_string()
            ),
            || "h".into(),
        )
        .expect("config")
    }

    #[test]
    fn repositories_get_tools_and_a_private_gh_dir() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = RunStore::open(tmp.path().join("runs"));
        let layout = layout(tmp.path());
        let config = host_config(tmp.path());
        let repos = build_repos(
            &config,
            &layout,
            &Secret::new("fake-github-token-0003"),
            &store,
        )
        .expect("repos");
        assert_eq!(repos.len(), 1);
        assert_eq!(repos[0].slug, "runner");
        assert_eq!(repos[0].remote, "origin");
        assert_eq!(repos[0].default_branch, "main");
        assert_eq!(mode(&layout.gh_dir("runner")), 0o700);
        // The token was registered by the forge too.
        assert!(!redacted(&store, "fake-github-token-0003").contains("fake-github"));
    }

    /// RUN-28: a repository's `[repos.sandbox]` reaches its tools, and the runner's own
    /// directories are protected from exposure.
    #[test]
    fn a_repos_sandbox_reaches_its_tools_and_the_runners_dirs_are_protected() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(tmp.path()).expect("canonical");
        let home = root.join("home");
        let rustup = home.join(".rustup");
        let cargo_bin = home.join(".cargo/bin");
        std::fs::create_dir_all(&rustup).expect("rustup");
        std::fs::create_dir_all(&cargo_bin).expect("cargo bin");
        let clone = root.join("clone");
        let text = format!(
            "slots = 1\nhost = \"h\"\nclaude = \"/bin/true\"\ngh = \"/usr/bin/gh\"\n\
             helper = \"/bin/true\"\n[commit]\nname = \"n\"\nemail = \"e@example.com\"\n\
             [[repos]]\nslug = \"runner\"\ngithub = \"savvagent/runner\"\nclone = {clone:?}\n\
             [repos.sandbox]\negress = [\"index.crates.io\"]\nexpose = [{rustup:?}, {cargo_bin:?}]\n\
             path = [{cargo_bin:?}]\nenv = {{ CARGO_HOME = \"{{job_cache}}/cargo\" }}\n",
            clone = clone.display().to_string(),
            rustup = rustup.display().to_string(),
            cargo_bin = cargo_bin.display().to_string(),
        );
        let config = HostConfig::from_toml_str(&text, || "h".into()).expect("config");
        let store = RunStore::open(root.join("runs"));
        let layout = Layout::new(
            home.join(".local/state/savvagent-runner"),
            root.join("run/savvagent-runner"),
        );
        let config_path = home.join(".config/savvagent-runner/config.toml");
        let env = |name: &str| match name {
            "XDG_DATA_HOME" => Some(root.join("data").into_os_string()),
            "XDG_CONFIG_HOME" => Some("relative".into()),
            _ => None,
        };
        // `$HOME` and the passwd home may differ: both are hidden, so both are protected.
        let other_home = root.join("srv-home");
        let homes = vec![home.clone(), other_home.clone()];
        let protected = protected(&config, &config_path, store.root(), &layout, homes, env);
        assert_eq!(protected.homes, [home.clone(), other_home.clone()]);
        for path in [
            layout.state().to_path_buf(),
            layout.runtime().to_path_buf(),
            root.join("run"),
            root.join("runs"),
            home.join(".config/savvagent-runner"),
            clone.clone(),
            root.join("data"),
            home.join(".ssh"),
            other_home.join(".ssh"),
            PathBuf::from("/run"),
        ] {
            assert!(protected.paths.contains(&path), "{}", path.display());
        }
        assert!(
            !protected.paths.iter().any(|p| p == Path::new("relative")),
            "a relative XDG variable is ignored"
        );
        config
            .check_exposures(&protected)
            .expect("a toolchain may be exposed");

        let repos = build_repos(
            &config,
            &layout,
            &Secret::new("fake-github-token-0003"),
            &store,
        )
        .expect("repos");
        assert_eq!(repos[0].sandbox, config.repos[0].sandbox);
        assert_eq!(repos[0].sandbox.egress, ["index.crates.io"]);
        assert_eq!(repos[0].sandbox.expose, [rustup.clone(), cargo_bin.clone()]);

        // The run store's directory may not be exposed.
        let runs = root.join("runs");
        std::fs::create_dir_all(&runs).expect("runs");
        let bad = HostConfig::from_toml_str(
            &text.replace(
                &format!("{:?}, ", rustup.display().to_string()),
                &format!("{:?}, ", runs.display().to_string()),
            ),
            || "h".into(),
        )
        .expect("config");
        let err = bad.check_exposures(&protected).expect_err("run store");
        assert!(
            err.to_string().contains("repos[0].sandbox.expose[0]"),
            "{err}"
        );
    }

    /// Crate seed AC-4: a repository's crate seed is the runner's (0700), at
    /// `<state>/crate-seeds/<slug>`, under no slot's home, and neither its sandbox command's
    /// `expose` nor `expose_read_only` reaches it (the state directory is protected, so no
    /// exposure may name it either). The fill's cargo is the sandbox path's.
    #[test]
    fn the_crate_seed_is_the_runners_and_never_exposed_to_a_sandbox() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(tmp.path()).expect("canonical");
        let home = root.join("home");
        let rustup = home.join(".rustup");
        let cargo_bin = home.join(".cargo/bin");
        std::fs::create_dir_all(&rustup).expect("rustup");
        std::fs::create_dir_all(&cargo_bin).expect("cargo bin");
        std::fs::write(cargo_bin.join("cargo"), "#!/bin/sh\n").expect("cargo");
        std::fs::set_permissions(cargo_bin.join("cargo"), Permissions::from_mode(0o755))
            .expect("chmod");
        let clone = root.join("clone");
        let text = format!(
            "slots = 2\nhost = \"h\"\nclaude = \"/bin/true\"\ngh = \"/usr/bin/gh\"\n\
             helper = \"/bin/true\"\n[commit]\nname = \"n\"\nemail = \"e@example.com\"\n\
             [[repos]]\nslug = \"runner\"\ngithub = \"savvagent/runner\"\nclone = {clone:?}\n\
             crate_seed = true\n\
             [repos.sandbox]\negress = [\"index.crates.io\"]\nexpose = [{rustup:?}, {cargo_bin:?}]\n\
             path = [{cargo_bin:?}]\nenv = {{ CARGO_HOME = \"{{job_cache}}/cargo\" }}\n",
            clone = clone.display().to_string(),
            rustup = rustup.display().to_string(),
            cargo_bin = cargo_bin.display().to_string(),
        );
        let config = HostConfig::from_toml_str(&text, || "h".into()).expect("config");
        let store = RunStore::open(root.join("runs"));
        let layout = Layout::new(
            home.join(".local/state/savvagent-runner"),
            root.join("run/savvagent-runner"),
        );
        let repos = build_repos(
            &config,
            &layout,
            &Secret::new("fake-github-token-0003"),
            &store,
        )
        .expect("repos");
        let seed = repos[0].crate_seed.clone().expect("seeded");
        assert_eq!(seed.dir, layout.state().join("crate-seeds/runner"));
        assert_eq!(seed.cargo, cargo_bin.join("cargo"));
        assert_eq!(mode(&seed.dir), 0o700);
        assert_eq!(mode(&layout.state().join("crate-seeds")), 0o700);
        for n in 1..=crate::host_config::MAX_SLOTS {
            assert!(!seed.dir.starts_with(layout.slot_home(n)), "slot {n}");
        }
        let job_cache = layout.slot_home(1).join("job-1.cache");
        let command = repos[0].sandbox.command(&job_cache).expect("command");
        for exposed in command.expose.iter().chain(&command.expose_read_only) {
            assert!(
                !seed.dir.starts_with(exposed) && !exposed.starts_with(&seed.dir),
                "{} reaches the seed",
                exposed.display()
            );
        }
        assert!(command.expose.is_empty());
        let env = format!("{:?}", command.env);
        assert!(!env.contains("crate-seeds"), "{env}");

        // No repository may expose the seed: it is under the protected state directory.
        let protected = protected(
            &config,
            &home.join(".config/savvagent-runner/config.toml"),
            store.root(),
            &layout,
            vec![root.join("elsewhere")],
            |_| None,
        );
        let bad = HostConfig::from_toml_str(
            &text.replace(
                &format!("{:?}, ", rustup.display().to_string()),
                &format!("{:?}, ", seed.dir.display().to_string()),
            ),
            || "h".into(),
        )
        .expect("config");
        assert!(bad.check_exposures(&protected).is_err());

        // Off by default: no seed, no directory.
        let off =
            HostConfig::from_toml_str(&text.replace("crate_seed = true\n", ""), || "h".into())
                .expect("config");
        assert!(!off.repos[0].crate_seed);
    }

    fn two_repos(root: &Path) -> HostConfig {
        HostConfig::from_toml_str(
            &format!(
                "slots = 1\nhost = \"h\"\nclaude = \"/bin/true\"\ngh = \"/usr/bin/gh\"\n\
                 helper = \"/bin/true\"\n[commit]\nname = \"n\"\nemail = \"e@example.com\"\n\
                 [[repos]]\nslug = \"runner\"\ngithub = \"savvagent/runner\"\nclone = {:?}\n\
                 [[repos]]\nslug = \"api\"\ngithub = \"savvagent/API\"\nclone = {:?}\n",
                root.join("clones/runner").display().to_string(),
                root.join("clones/api").display().to_string(),
            ),
            || "h".into(),
        )
        .expect("config")
    }

    fn at(github: &str) -> Result<Checkout, String> {
        Ok(Checkout {
            toplevel: PathBuf::from("/src/x"),
            github: github.to_owned(),
        })
    }

    /// RUN-34 AC-6.
    #[test]
    fn run_takes_jobs_from_the_checkout_it_is_started_in() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let config = two_repos(tmp.path());
        let elsewhere = tmp.path().join("src");
        std::fs::create_dir_all(&elsewhere).expect("src");

        let picked = select_repos(&config, &elsewhere, false, || at("savvagent/api"))
            .expect("the origin matches, case aside");
        assert_eq!(picked, ["api"]);

        let all = select_repos(&config, &elsewhere, true, || {
            panic!("not consulted with --all")
        })
        .expect("all");
        assert_eq!(all, ["runner", "api"]);

        // Inside a configured clone, without asking git.
        let inside = tmp.path().join("clones/runner/crates");
        std::fs::create_dir_all(&inside).expect("clone");
        let picked = select_repos(&config, &inside, false, || panic!("the clone path decides"))
            .expect("in the clone");
        assert_eq!(picked, ["runner"]);

        for here in [at("savvagent/other"), Err("not a checkout".to_owned())] {
            let err = select_repos(&config, &elsewhere, false, || here)
                .expect_err("not configured")
                .to_string();
            assert!(err.contains("run --all"), "{err}");
            assert!(err.contains("savvagent-runner init"), "{err}");
            assert!(
                err.contains("its origin is savvagent/other") || err.contains("not a checkout"),
                "the reason is kept: {err}"
            );
        }
    }

    #[test]
    fn a_too_short_github_token_is_refused_when_building_a_repo() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = RunStore::open(tmp.path().join("runs"));
        let config = host_config(tmp.path());
        let err = build_repos(&config, &layout(tmp.path()), &Secret::new("tiny"), &store)
            .expect_err("short");
        assert!(err.to_string().contains("repository runner"), "{err}");
    }
}
