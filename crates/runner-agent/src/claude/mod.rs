//! The Claude Code adapter: `claude` in print mode with streamed JSON, in the slot's sandbox.
//!
//! What the agent gets is fixed here, not by the repo or the host's Claude configuration:
//!
//! - **Prompt.** The contract (and, on `resume`, the new message) goes on stdin. Nothing from the
//!   job is ever in argv.
//! - **Tools.** `--tools` makes only [`TOOLS`] exist (no web, no sub-agents, no skills) and
//!   `--allowedTools` pre-approves them; `--permission-mode dontAsk` denies anything else instead
//!   of waiting for a person.
//! - **No MCP servers.** `--strict-mcp-config` with an explicit, empty `--mcp-config`, so no
//!   Savvagent Tower or Tracker tool (or any other server) can be configured in. Preflight and
//!   `start` refuse a host with managed Claude Code configuration, which would apply anyway.
//! - **No outside settings.** `--setting-sources ""` loads no user, project or local settings
//!   (their hooks, permissions and MCP servers), and `CLAUDE_CONFIG_DIR` points at the run's own
//!   `agent_home`, so nothing an earlier job left in the slot's home is read.
//! - **Credentials.** The model credential (an API key, or a subscription's OAuth token, RUN-35)
//!   never enters the sandbox (RUN-16). Each run starts a [`ModelProxy`] in the runner, reached
//!   inside the sandbox on `127.0.0.1:`[`MODEL_PORT`]: `ANTHROPIC_BASE_URL` points there and
//!   `ANTHROPIC_API_KEY` holds the run's token, which only that proxy accepts; it adds the real
//!   credential on the runner side. The token travels in the
//!   sandbox environment (on the helper's stdin, never in argv) and is redacted from the
//!   transcript like the key. It is the only credential the sandbox has.
//! - **Egress.** Only the request's extra rules: the model API is reached through the proxy, not
//!   the egress allowlist. The non-essential traffic Claude Code would send elsewhere is switched
//!   off.
//! - **No `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB`.** Checked live on 2.1.341 (RUN-16, AC-4): it does
//!   hide `ANTHROPIC_API_KEY` from the Bash tool's children (and runs each shell under bubblewrap
//!   in its own user and PID namespaces), but it also forces the permission mode to `default`,
//!   leaves about 20 empty placeholder files and directories (`.env*`, `package.json`, lockfiles,
//!   `.gitmodules`, `node_modules/.bin`, ...) in the working directory, which would be committed
//!   into the job's branch, and needs the nested user namespaces this sandbox disables. With the
//!   key kept out, what it would hide is the run's loopback token, which is not worth that.
//!
//! The flags were checked against `claude --help` of the versions [`version`] accepts; preflight
//! refuses any other version (`--bare` was not usable: on 2.1.341 it removes the Glob, Grep and
//! Write tools).

pub mod stream;
pub mod version;

use std::ffi::OsString;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use savvagent_run_store::Run;
use savvagent_sandbox::ExecStatus;
use time::OffsetDateTime;

use crate::adapter::{
    AdapterInfo, AgentAdapter, AgentError, AgentRun, CredentialCheck, ModelCredential, RunRequest,
};
use crate::event::AgentEvent;
use crate::launch::{LaunchSpec, LaunchedProcess, Launcher};
use crate::model_proxy::ModelProxy;

/// The adapter's id.
pub const ID: &str = "claude-code";
/// The built-in tools the agent gets: read, edit, write, search and a shell.
pub const TOOLS: &str = "Read,Edit,Write,Glob,Grep,Bash";
/// The MCP configuration passed with `--strict-mcp-config`: no servers at all.
pub const MCP_CONFIG: &str = r#"{"mcpServers":{}}"#;
/// The loopback port the run's [`ModelProxy`] listens on inside the sandbox; `ANTHROPIC_BASE_URL`
/// points there.
pub const MODEL_PORT: u16 = 3129;
/// Managed (policy) configuration an administrator can install on the host. It applies whatever
/// `--setting-sources` and `--strict-mcp-config` say (MCP servers, hooks, environment, an API key
/// helper), and `/etc` is visible in the sandbox, so the adapter refuses to run while any exists.
pub const MANAGED_PATHS: &[&str] = &[
    "/etc/claude-code/managed-mcp.json",
    "/etc/claude-code/managed-settings.json",
    "/etc/claude-code/managed-settings.d",
];
/// The most transcript a run keeps; past it one marker line is written and the rest dropped.
pub const MAX_TRANSCRIPT_BYTES: u64 = 256 * 1024 * 1024;
/// Longest stream line kept; a longer one (a huge tool result) is skipped and counted.
pub const MAX_LINE_BYTES: usize = 8 * 1024 * 1024;
/// How much of the agent's stderr is kept for the transcript.
const STDERR_TAIL_BYTES: usize = 64 * 1024;
const VERSION_TIMEOUT: Duration = Duration::from_secs(30);
const VERSION_OUTPUT_BYTES: usize = 4096;
const POLL: Duration = Duration::from_millis(50);

/// Environment for every agent process besides the key and the config directory: keep Claude
/// Code from updating itself or sending telemetry, error reports and other non-essential traffic
/// (it would be refused by the egress proxy anyway).
const QUIET_ENV: &[(&str, &str)] = &[
    ("DISABLE_AUTOUPDATER", "1"),
    ("DISABLE_TELEMETRY", "1"),
    ("DISABLE_ERROR_REPORTING", "1"),
    ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1"),
];

/// How to run `claude`.
#[derive(Clone, Debug)]
pub struct ClaudeConfig {
    program: PathBuf,
    credential: ModelCredential,
    model: Option<String>,
}

impl ClaudeConfig {
    /// `program` is the `claude` binary; it is resolved to its real file (the usual
    /// `~/.local/bin/claude` is a symlink into a versions directory), whose directory is made
    /// visible in the sandbox. `credential` is what the run's model endpoint authenticates
    /// upstream with: an [`ApiKey`](crate::ApiKey) or an [`OAuthToken`](crate::OAuthToken).
    pub fn new(
        program: impl AsRef<Path>,
        credential: impl Into<ModelCredential>,
    ) -> Result<Self, AgentError> {
        let program = program.as_ref();
        if !program.is_absolute() {
            return Err(AgentError::Invalid(format!(
                "the claude binary must be an absolute path: {}",
                program.display()
            )));
        }
        let program = std::fs::canonicalize(program).map_err(|source| AgentError::Io {
            what: "resolve the claude binary",
            source,
        })?;
        if !program.is_file() {
            return Err(AgentError::Invalid(format!(
                "{} is not a file",
                program.display()
            )));
        }
        Ok(Self {
            program,
            credential: credential.into(),
            model: None,
        })
    }

    /// The model to ask for (`--model`), instead of Claude Code's default.
    pub fn model(mut self, model: impl Into<String>) -> Result<Self, AgentError> {
        let model = model.into();
        let ok = !model.is_empty()
            && !model.starts_with('-')
            && model
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._-:[]".contains(c));
        if !ok {
            return Err(AgentError::Invalid(format!("invalid model name {model:?}")));
        }
        self.model = Some(model);
        Ok(self)
    }

    /// The resolved `claude` binary.
    pub fn program(&self) -> &Path {
        &self.program
    }
}

/// Runs Claude Code through a [`Launcher`] (in the runner, the slot's sandbox executor).
pub struct ClaudeCodeAdapter {
    config: ClaudeConfig,
    launcher: Arc<dyn Launcher>,
}

impl ClaudeCodeAdapter {
    pub fn new(config: ClaudeConfig, launcher: Arc<dyn Launcher>) -> Self {
        Self { config, launcher }
    }
}

/// Whether a process starts a session or continues one.
#[derive(Clone, Copy)]
enum Session<'a> {
    Start(&'a str),
    Resume(&'a str),
}

/// The pinned argv for one `claude` process. Holds no job text and no credential.
fn args(session: Session<'_>, model: Option<&str>, max_budget_usd: Option<f64>) -> Vec<OsString> {
    let mut args: Vec<String> = [
        "-p",
        "--output-format",
        "stream-json",
        "--verbose",
        "--input-format",
        "text",
        "--strict-mcp-config",
        "--mcp-config",
        MCP_CONFIG,
        "--setting-sources",
        "",
        "--disable-slash-commands",
        "--tools",
        TOOLS,
        "--allowedTools",
        TOOLS,
        "--permission-mode",
        "dontAsk",
    ]
    .map(str::to_owned)
    .to_vec();
    match session {
        Session::Start(id) => args.extend(["--session-id".to_owned(), id.to_owned()]),
        Session::Resume(id) => args.extend(["--resume".to_owned(), id.to_owned()]),
    }
    if let Some(model) = model {
        args.extend(["--model".to_owned(), model.to_owned()]);
    }
    if let Some(usd) = max_budget_usd {
        args.extend(["--max-budget-usd".to_owned(), usd.to_string()]);
    }
    args.into_iter().map(OsString::from).collect()
}

/// A random (version 4) UUID, for `--session-id`.
fn new_session_id() -> Result<String, AgentError> {
    let mut b = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .map_err(|source| AgentError::Io {
            what: "read /dev/urandom for a session id",
            source,
        })?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    ))
}

fn launch_err(what: &'static str) -> impl FnOnce(savvagent_sandbox::Error) -> AgentError {
    move |source| AgentError::Launch { what, source }
}

impl AgentAdapter for ClaudeCodeAdapter {
    fn id(&self) -> &'static str {
        ID
    }

    fn preflight(&self) -> Result<AdapterInfo, AgentError> {
        refuse_managed_config()?;
        if !self.config.program.is_file() {
            return Err(AgentError::Invalid(format!(
                "the claude binary {} is gone (an update may have removed it)",
                self.config.program.display()
            )));
        }
        let spec = LaunchSpec {
            program: self.config.program.clone(),
            args: vec!["--version".into()],
            cwd: self.launcher.default_cwd(),
            timeout: VERSION_TIMEOUT,
            env: QUIET_ENV
                .iter()
                .map(|(k, v)| ((*k).to_owned(), OsString::from(v)))
                .collect(),
            egress: Vec::new(),
            expose: self.install_dir().into_iter().collect(),
            expose_read_only: Vec::new(),
            services: Vec::new(),
        };
        let mut proc = self
            .launcher
            .spawn(&spec)
            .map_err(|err| self.unreachable_or(launch_err("run claude --version")(err)))?;
        drop(proc.take_stdin());
        // Both pipes are drained on their own threads while this one waits, so the timeout
        // applies even to a process that never writes or never closes its output.
        let out = proc
            .take_stdout()
            .map(|s| thread::spawn(move || tail(s, VERSION_OUTPUT_BYTES).0));
        let err = proc
            .take_stderr()
            .map(|s| thread::spawn(move || tail(s, VERSION_OUTPUT_BYTES)));
        let status = wait(proc.as_mut());
        if status.is_err() {
            // Can't watch it: make sure it is gone, so the readers see EOF.
            let _ = proc.kill();
        }
        let out = out.and_then(|t| t.join().ok()).unwrap_or_default();
        drop(err.map(JoinHandle::join));
        let status = status.map_err(launch_err("wait for claude --version"))?;
        let text = String::from_utf8_lossy(&out);
        let found = text.lines().next().unwrap_or("").trim().to_owned();
        let parsed = status
            .success()
            .then(|| version::parse(&found))
            .flatten()
            .filter(|v| version::is_supported(*v));
        match parsed {
            Some(v) => Ok(AdapterInfo {
                id: ID,
                version: v.to_string(),
            }),
            None if status.success() => Err(AgentError::Version {
                agent: ID,
                found: found.chars().take(80).collect(),
                supported: version::supported_range(),
            }),
            // A binary the slot cannot reach fails here too: name the closed directory instead
            // of an unknown version.
            None => Err(self.unreachable_or(AgentError::Version {
                agent: ID,
                found: format!("unknown (claude --version ended with {status:?})"),
                supported: version::supported_range(),
            })),
        }
    }

    fn check_credential(&self) -> CredentialCheck {
        // A proxy of its own: the check shares nothing with any run's.
        ModelProxy::new(self.config.credential.clone())
            .map_or(CredentialCheck::Unknown, |proxy| proxy.check_credential())
    }

    fn start(&self, req: RunRequest) -> Result<Box<dyn AgentRun>, AgentError> {
        refuse_managed_config()?;
        if let Some(usd) = req.max_budget_usd
            && (!usd.is_finite() || usd <= 0.0)
        {
            return Err(AgentError::Invalid(
                "max_budget_usd must be positive".into(),
            ));
        }
        let model = Arc::new(ModelProxy::new(self.config.credential.clone())?);
        if let Some(run) = &req.transcript {
            if !run.register_secret(self.config.credential.expose()) {
                return Err(AgentError::Invalid(format!(
                    "the {} is too short to be redacted from the transcript",
                    self.config.credential.kind()
                )));
            }
            // Long enough by construction; a false return can't happen.
            let _ = run.register_secret(model.token());
        }
        let transcript = req.transcript.map(|run| Arc::new(Transcript::new(run)));
        let session = new_session_id()?;
        let (tx, rx) = mpsc::channel();
        let mut run = ClaudeRun {
            launcher: Arc::clone(&self.launcher),
            config: self.config.clone(),
            install_dir: self.install_dir(),
            worktree: req.worktree,
            agent_home: req.agent_home,
            timeout: req.timeout,
            extra_egress: req.extra_egress,
            extra_expose: req.extra_expose,
            extra_env: req.extra_env,
            max_budget_usd: req.max_budget_usd,
            transcript,
            model,
            session,
            tx,
            rx,
            current: None,
            last: None,
            malformed: Arc::new(AtomicU64::new(0)),
            rejected: Arc::new(AtomicBool::new(false)),
        };
        run.launch(true, req.contract.into_bytes())?;
        Ok(Box::new(run))
    }
}

/// The first directory above `path`, or `path` itself, that a user other than its owner and
/// group (the slot's uid) cannot get through or run: a directory needs search (`o+x`), the file
/// read and execute (`o+rx`). `None` when the slot can run it. Claude Code's default install
/// sits in 0700 directories (RUN-34), which `claude --version` in the sandbox would otherwise
/// only report as an unknown version.
pub fn slot_unreadable(path: &Path) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = |p: &Path| std::fs::metadata(p).map(|m| m.permissions().mode()).ok();
    for dir in path.ancestors().skip(1) {
        if mode(dir).is_none_or(|m| m & 0o001 == 0) {
            return Some(dir.to_path_buf());
        }
    }
    mode(path)
        .is_none_or(|m| m & 0o005 != 0o005)
        .then(|| path.to_path_buf())
}

impl ClaudeCodeAdapter {
    /// The preflight error for a `claude --version` that could not run or failed: the closed
    /// directory when the slot cannot reach the binary, else `otherwise`.
    fn unreachable_or(&self, otherwise: AgentError) -> AgentError {
        match slot_unreadable(&self.config.program) {
            Some(closed) => AgentError::Unreachable {
                agent: ID,
                closed,
                program: self.config.program.clone(),
                cause: otherwise.to_string(),
            },
            None => otherwise,
        }
    }

    fn install_dir(&self) -> Option<PathBuf> {
        self.config.program.parent().map(Path::to_path_buf)
    }
}

fn refuse_managed_config() -> Result<(), AgentError> {
    match MANAGED_PATHS.iter().find(|p| Path::new(p).exists()) {
        Some(path) => Err(AgentError::Invalid(format!(
            "{path} exists: managed Claude Code configuration would apply to the agent \
             (MCP servers, hooks, environment); remove it on runner hosts"
        ))),
        None => Ok(()),
    }
}

fn lock<T: ?Sized>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The run's `transcript.jsonl`, with a size cap and a count of lines it failed to write.
struct Transcript {
    run: Run,
    bytes: AtomicU64,
    capped: AtomicBool,
    errors: AtomicU64,
}

impl Transcript {
    fn new(run: Run) -> Self {
        Self {
            run,
            bytes: AtomicU64::new(0),
            capped: AtomicBool::new(false),
            errors: AtomicU64::new(0),
        }
    }

    fn append(&self, line: &[u8]) {
        let n = line.len() as u64 + 1;
        if self.bytes.fetch_add(n, Ordering::Relaxed) + n > MAX_TRANSCRIPT_BYTES {
            if !self.capped.swap(true, Ordering::Relaxed) {
                let marker = format!(
                    r#"{{"type":"runner_transcript_capped","max_bytes":{MAX_TRANSCRIPT_BYTES}}}"#
                );
                self.write(marker.as_bytes());
            }
            return;
        }
        self.write(line);
    }

    fn write(&self, line: &[u8]) {
        if self.run.append_transcript(line).is_err() {
            self.errors.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Wait for a process to end (its spec's timeout still applies).
fn wait(proc: &mut dyn LaunchedProcess) -> savvagent_sandbox::Result<ExecStatus> {
    loop {
        if let Some(status) = proc.wait_timeout(Duration::from_secs(3600))? {
            return Ok(status);
        }
    }
}

/// One process of a run: the shared handle `stop` kills through, and the thread that reads its
/// output and reports its exit.
struct Current {
    proc: Arc<Mutex<Box<dyn LaunchedProcess>>>,
    monitor: JoinHandle<Result<ExecStatus, savvagent_sandbox::Error>>,
    /// Set just before the monitor sends `Exit`: once a caller has seen the `Exit`, the process
    /// is over, even if the monitor thread hasn't returned yet.
    exited: Arc<std::sync::atomic::AtomicBool>,
}

/// A Claude Code session, across its processes.
pub struct ClaudeRun {
    launcher: Arc<dyn Launcher>,
    config: ClaudeConfig,
    install_dir: Option<PathBuf>,
    worktree: PathBuf,
    agent_home: PathBuf,
    timeout: Duration,
    extra_egress: Vec<String>,
    extra_expose: Vec<PathBuf>,
    extra_env: Vec<(String, OsString)>,
    max_budget_usd: Option<f64>,
    transcript: Option<Arc<Transcript>>,
    /// The run's model endpoint: one token for every process of the run, gone with the run.
    model: Arc<ModelProxy>,
    session: String,
    tx: Sender<AgentEvent>,
    rx: Receiver<AgentEvent>,
    current: Option<Current>,
    last: Option<ExecStatus>,
    malformed: Arc<AtomicU64>,
    /// Set when a process's `result` said the model API refused the credential (a suspicion:
    /// see [`AgentRun::credential_suspected`]).
    rejected: Arc<AtomicBool>,
}

impl std::fmt::Debug for ClaudeRun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClaudeRun")
            .field("session", &self.session)
            .field("worktree", &self.worktree)
            .field("running", &self.current.is_some())
            .field("last", &self.last)
            .finish_non_exhaustive()
    }
}

impl ClaudeRun {
    /// The session id every process of this run uses.
    pub fn session_id(&self) -> &str {
        &self.session
    }

    /// Stream lines that weren't JSON objects, or were too long, and were skipped.
    pub fn malformed_lines(&self) -> u64 {
        self.malformed.load(Ordering::Relaxed)
    }

    /// Transcript lines that could not be written, and whether the transcript hit
    /// [`MAX_TRANSCRIPT_BYTES`] and stopped.
    pub fn transcript_losses(&self) -> (u64, bool) {
        self.transcript.as_ref().map_or((0, false), |t| {
            (
                t.errors.load(Ordering::Relaxed),
                t.capped.load(Ordering::Relaxed),
            )
        })
    }

    fn spec(&self, first: bool) -> LaunchSpec {
        let session = if first {
            Session::Start(&self.session)
        } else {
            Session::Resume(&self.session)
        };
        let mut env: Vec<(String, OsString)> = vec![
            // The run's token, not the key: see the module docs.
            (
                "ANTHROPIC_API_KEY".to_owned(),
                OsString::from(self.model.token()),
            ),
            (
                "ANTHROPIC_BASE_URL".to_owned(),
                OsString::from(format!("http://127.0.0.1:{MODEL_PORT}")),
            ),
            (
                "CLAUDE_CONFIG_DIR".to_owned(),
                self.agent_home.clone().into_os_string(),
            ),
        ];
        env.extend(
            QUIET_ENV
                .iter()
                .map(|(k, v)| ((*k).to_owned(), OsString::from(v))),
        );
        // The repository's variables go first, and never replace one of the adapter's: a
        // `CLAUDE_CONFIG_DIR` or `ANTHROPIC_BASE_URL` from configuration would move the agent's
        // state or its model traffic.
        let repo_env: Vec<(String, OsString)> = self
            .extra_env
            .iter()
            .filter(|(name, _)| !env.iter().any(|(own, _)| own == name))
            .cloned()
            .collect();
        env.splice(0..0, repo_env);
        let model: Arc<dyn savvagent_sandbox::LoopbackService> = self.model.clone();
        LaunchSpec {
            program: self.config.program.clone(),
            args: args(session, self.config.model.as_deref(), self.max_budget_usd),
            cwd: self.worktree.clone(),
            timeout: self.timeout,
            env,
            egress: self.extra_egress.clone(),
            expose: self.install_dir.iter().cloned().collect(),
            expose_read_only: self.extra_expose.clone(),
            services: vec![(MODEL_PORT, model)],
        }
    }

    fn launch(&mut self, first: bool, input: Vec<u8>) -> Result<(), AgentError> {
        let spec = self.spec(first);
        let mut proc = self
            .launcher
            .spawn(&spec)
            .map_err(launch_err("start claude"))?;
        let stdin = proc.take_stdin();
        let stdout = proc.take_stdout();
        let stderr = proc.take_stderr();
        let proc = Arc::new(Mutex::new(proc));

        // The input is written from its own thread: a large contract could fill the pipe before
        // claude starts reading, while this thread must go on to drain stdout.
        let writer = stdin.map(|mut stdin| {
            thread::spawn(move || {
                let _ = stdin.write_all(&input);
            })
        });
        let reader = stdout.map(|stdout| {
            let tx = self.tx.clone();
            let transcript = self.transcript.clone();
            let malformed = Arc::clone(&self.malformed);
            let rejected = Arc::clone(&self.rejected);
            thread::spawn(move || {
                read_stream(stdout, &tx, transcript.as_deref(), &malformed, &rejected);
            })
        });
        let errors = stderr.map(|stderr| thread::spawn(move || tail(stderr, STDERR_TAIL_BYTES)));

        let tx = self.tx.clone();
        let transcript = self.transcript.clone();
        let shared = Arc::clone(&proc);
        let exited = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let exited_flag = Arc::clone(&exited);
        let monitor = thread::spawn(move || {
            // Poll without blocking under the lock, and sleep outside it, so `stop` gets the
            // lock promptly. `wait_timeout` also enforces the spec's timeout.
            let result = loop {
                let polled = lock(&shared).wait_timeout(Duration::ZERO);
                match polled {
                    Ok(Some(status)) => break Ok(status),
                    Ok(None) => thread::sleep(POLL),
                    Err(e) => {
                        // Can't watch it any more: make sure it is gone, so the pipes close.
                        let _ = lock(&shared).kill();
                        break Err(e);
                    }
                }
            };
            // Every stream event comes before the exit.
            for t in [writer, reader].into_iter().flatten() {
                let _ = t.join();
            }
            if let Some((bytes, _)) = errors.and_then(|t| t.join().ok())
                && let (false, Some(t)) = (bytes.is_empty(), transcript.as_ref())
            {
                let line = serde_json::json!({
                    "type": "runner_stderr",
                    "text": String::from_utf8_lossy(&bytes),
                });
                t.append(line.to_string().as_bytes());
            }
            let code = match result {
                Ok(ExecStatus::Exited(code)) => Some(code),
                Ok(ExecStatus::Signaled(_) | ExecStatus::TimedOut) | Err(_) => None,
            };
            // Every process ends with exactly one Exit, even when watching it failed.
            exited_flag.store(true, std::sync::atomic::Ordering::SeqCst);
            let _ = tx.send(AgentEvent::Exit {
                at: OffsetDateTime::now_utc(),
                code,
            });
            result
        });
        self.current = Some(Current {
            proc,
            monitor,
            exited,
        });
        Ok(())
    }

    /// Wait for the current process's monitor and remember how the process ended.
    fn finish(&mut self) -> Result<Option<ExecStatus>, AgentError> {
        let Some(current) = self.current.take() else {
            return Ok(self.last);
        };
        let status = current
            .monitor
            .join()
            .map_err(|_| AgentError::Io {
                what: "watch claude",
                source: io::Error::other("the monitor thread panicked"),
            })?
            .map_err(launch_err("wait for claude"))?;
        self.last = Some(status);
        Ok(Some(status))
    }
}

impl AgentRun for ClaudeRun {
    fn events(&self) -> &Receiver<AgentEvent> {
        &self.rx
    }

    fn credential_suspected(&self) -> bool {
        self.model.credential_rejected() || self.rejected.load(Ordering::SeqCst)
    }

    fn resume(&mut self, message: &str) -> Result<(), AgentError> {
        if self
            .current
            .as_ref()
            .is_some_and(|c| !c.exited.load(std::sync::atomic::Ordering::SeqCst))
        {
            return Err(AgentError::Busy);
        }
        self.finish()?;
        self.launch(false, message.as_bytes().to_vec())
    }

    fn terminate(&mut self) -> Result<(), AgentError> {
        if let Some(current) = &self.current {
            lock(&current.proc)
                .terminate()
                .map_err(launch_err("terminate claude"))?;
        }
        Ok(())
    }

    fn stop(&mut self) -> Result<ExecStatus, AgentError> {
        if let Some(current) = &self.current {
            lock(&current.proc)
                .kill()
                .map_err(launch_err("stop claude"))?;
        }
        self.finish()?
            .ok_or(AgentError::Invalid("the run has no agent process".into()))
    }
}

impl Drop for ClaudeRun {
    fn drop(&mut self) {
        if let Some(current) = &self.current {
            let _ = lock(&current.proc).kill();
        }
        let _ = self.finish();
    }
}

/// Read stream lines until EOF: tee each to the transcript, map it and send its events. A
/// `result` saying the model API refused the credential sets `rejected` before its events are
/// sent, so it is set before the process's `Exit` (sent once this returns).
fn read_stream(
    stdout: Box<dyn Read + Send>,
    tx: &Sender<AgentEvent>,
    transcript: Option<&Transcript>,
    malformed: &AtomicU64,
    rejected: &AtomicBool,
) {
    let mut reader = BufReader::new(stdout);
    let mut line = Vec::new();
    loop {
        line.clear();
        match read_line(&mut reader, &mut line, MAX_LINE_BYTES) {
            Ok(None) => break,
            Ok(Some(false)) => {
                malformed.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            Ok(Some(true)) => {}
            Err(_) => break,
        }
        let text = String::from_utf8_lossy(&line);
        let text = text.trim_end();
        if text.is_empty() {
            continue;
        }
        if let Some(t) = transcript {
            t.append(text.as_bytes());
        }
        // Only a line naming the field is parsed a second time.
        if text.contains("\"api_error_") && stream::rejects_credential(text) {
            rejected.store(true, Ordering::SeqCst);
        }
        match stream::map_line(text, OffsetDateTime::now_utc()) {
            Some(events) => {
                for event in events {
                    let _ = tx.send(event);
                }
            }
            None => {
                malformed.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// Read one line into `buf`. `Ok(None)` at EOF; `Ok(Some(false))` when the line was longer than
/// `max` (it is consumed and dropped); `Ok(Some(true))` otherwise.
fn read_line(r: &mut impl BufRead, buf: &mut Vec<u8>, max: usize) -> io::Result<Option<bool>> {
    let mut too_long = false;
    let mut any = false;
    loop {
        let chunk = match r.fill_buf() {
            Ok(c) => c,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if chunk.is_empty() {
            return Ok(any.then_some(!too_long));
        }
        any = true;
        let (part, done) = match chunk.iter().position(|&b| b == b'\n') {
            Some(i) => (&chunk[..=i], true),
            None => (chunk, false),
        };
        if !too_long {
            if buf.len() + part.len() > max {
                too_long = true;
                buf.clear();
            } else {
                buf.extend_from_slice(part);
            }
        }
        let n = part.len();
        r.consume(n);
        if done {
            return Ok(Some(!too_long));
        }
    }
}

/// The last `max` bytes of a stream, and whether anything was cut. When something was, the
/// partial first line is dropped too, so a secret cut in half (and so no longer recognizable to
/// the redactor) isn't kept.
fn tail(mut r: Box<dyn Read + Send>, max: usize) -> (Vec<u8>, bool) {
    let mut kept = Vec::new();
    let mut cut = false;
    let mut buf = [0u8; 8192];
    loop {
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                kept.extend_from_slice(&buf[..n]);
                if kept.len() > max {
                    kept.drain(..kept.len() - max);
                    cut = true;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    if cut {
        let start = kept
            .iter()
            .position(|&b| b == b'\n')
            .map_or(kept.len(), |i| i + 1);
        kept.drain(..start);
    }
    (kept, cut)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_ids_are_v4_uuids() {
        let id = new_session_id().unwrap_or_default();
        assert_eq!(id.len(), 36);
        assert_eq!(&id[14..15], "4");
        assert!("89ab".contains(&id[19..20]));
        assert_ne!(id, new_session_id().unwrap_or_default());
    }

    #[test]
    fn long_lines_are_dropped_whole() {
        let mut r = BufReader::with_capacity(4, &b"short\nthis one is too long\nok\n"[..]);
        let mut buf = Vec::new();
        let mut got = Vec::new();
        while let Some(ok) = read_line(&mut r, &mut buf, 8).unwrap_or(None) {
            got.push((ok, String::from_utf8_lossy(&buf).into_owned()));
            buf.clear();
        }
        assert_eq!(
            got,
            [
                (true, "short\n".to_owned()),
                (false, String::new()),
                (true, "ok\n".to_owned())
            ]
        );
    }

    #[test]
    fn a_cut_tail_drops_its_partial_first_line() {
        let (kept, cut) = tail(Box::new(&b"sk-ant-secret-part\nline two\n"[..]), 12);
        assert!(cut);
        assert_eq!(kept, b"line two\n");
        let (kept, cut) = tail(Box::new(&b"short\n"[..]), 12);
        assert!(!cut);
        assert_eq!(kept, b"short\n");
    }

    #[test]
    fn a_final_line_without_newline_is_read() {
        let mut r = BufReader::new(&b"last"[..]);
        let mut buf = Vec::new();
        assert_eq!(read_line(&mut r, &mut buf, 8).ok(), Some(Some(true)));
        assert_eq!(buf, b"last");
        buf.clear();
        assert_eq!(read_line(&mut r, &mut buf, 8).ok(), Some(None));
    }
}
