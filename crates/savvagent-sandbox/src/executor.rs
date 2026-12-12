//! The runner-side API: configure a slot's sandbox once, then run commands through it.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::egress::EgressAllowlist;
use crate::env::{EnvPolicy, NO_PROXY_VALUE, build_env, encode_block, process_env};
use crate::error::{Error, Result};
use crate::helper::{HELPER_FAILED, TRUSTED_PATH};
use crate::limits::ResourceLimits;
use crate::proxy::EgressProxy;
use crate::service::LoopbackService;
use crate::subid::{SlotIds, SubordinateIds};

/// The loopback port the egress bridge listens on inside the sandbox's own network namespace.
pub const PROXY_PORT: u16 = 3128;
/// How often [`Executor::run`] looks at a request's stop flag ([`ExecRequest::stop_on`]).
pub const STOP_POLL: Duration = Duration::from_millis(100);
/// Per-stream output kept by [`Executor::run`] unless configured otherwise.
pub const DEFAULT_MAX_OUTPUT: usize = 16 * 1024 * 1024;

/// One slot's sandbox settings. Build it with [`SandboxConfig::new`], then adjust fields.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct SandboxConfig {
    /// The slot's host uid and gid: subordinate ids of the runner's user.
    pub slot: SlotIds,
    /// The slot's home directory (`HOME` in the sandbox), handed over with
    /// [`Executor::prepare_home`].
    pub slot_home: PathBuf,
    /// The `savvagent-sandbox-helper` binary.
    pub helper: PathBuf,
    /// A directory only the runner can enter, for per-command proxy sockets
    /// (`$XDG_RUNTIME_DIR` is the usual choice).
    pub runtime_dir: PathBuf,
    /// Covered with an empty tmpfs inside the sandbox. Defaults to the runner's home (from
    /// `/etc/passwd`, and `$HOME` if different) and `/run` (which holds the host resolver and bus
    /// sockets, a side channel around the egress proxy). Filesystem unix sockets elsewhere (under
    /// `/var/lib`, say) are reachable if their permissions allow: add their directories here.
    pub hide: Vec<PathBuf>,
    /// Given a fresh, private tmpfs (mode 1777, at most 1 GiB each). Defaults to `/tmp`, `/var/tmp`
    /// and `/dev/shm`.
    pub private: Vec<PathBuf>,
    /// Output kept per stream by [`Executor::run`].
    pub max_output: usize,
    /// Memory, task and CPU limits for every command (see [`ResourceLimits`]). Defaults to
    /// [`ResourceLimits::default`].
    pub limits: ResourceLimits,
}

impl SandboxConfig {
    pub fn new(slot: SlotIds, slot_home: PathBuf, helper: PathBuf, runtime_dir: PathBuf) -> Self {
        let mut hide = vec![PathBuf::from("/run")];
        for home in runner_homes() {
            if !hide.contains(&home) {
                hide.insert(0, home);
            }
        }
        Self {
            slot,
            slot_home,
            helper,
            runtime_dir,
            hide,
            private: ["/tmp", "/var/tmp", "/dev/shm"]
                .iter()
                .map(PathBuf::from)
                .collect(),
            max_output: DEFAULT_MAX_OUTPUT,
            limits: ResourceLimits::default(),
        }
    }
}

/// One command to run in the sandbox.
///
/// Its `Debug` output leaves out environment values (see [`EnvPolicy`]), the parent environment
/// and stdin, which may carry credentials or the agent's contract.
#[derive(Clone)]
pub struct ExecRequest {
    program: OsString,
    args: Vec<OsString>,
    cwd: PathBuf,
    timeout: Duration,
    env: EnvPolicy,
    egress: EgressAllowlist,
    expose: Vec<PathBuf>,
    expose_read_only: Vec<PathBuf>,
    stdin: Option<Vec<u8>>,
    parent_env: Option<HashMap<String, OsString>>,
    services: Vec<(u16, Arc<dyn LoopbackService>)>,
    stop: Option<Arc<AtomicBool>>,
}

impl ExecRequest {
    /// `program` is looked up on the sandbox's `PATH`; `cwd` is mounted into the sandbox at the
    /// same path and must be an absolute path to a directory.
    pub fn new(program: impl Into<OsString>, cwd: impl Into<PathBuf>, timeout: Duration) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            cwd: cwd.into(),
            timeout,
            env: EnvPolicy::new(),
            egress: EgressAllowlist::new(),
            expose: Vec::new(),
            expose_read_only: Vec::new(),
            stdin: None,
            parent_env: None,
            services: Vec::new(),
            stop: None,
        }
    }

    pub fn arg(mut self, arg: impl Into<OsString>) -> Self {
        self.args.push(arg.into());
        self
    }

    pub fn args<I: IntoIterator<Item = S>, S: Into<OsString>>(mut self, args: I) -> Self {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    pub fn env(mut self, env: EnvPolicy) -> Self {
        self.env = env;
        self
    }

    pub fn egress(mut self, egress: EgressAllowlist) -> Self {
        self.egress = egress;
        self
    }

    /// Make a directory visible in the sandbox at the same path even when it sits under a hidden
    /// path (a toolchain under the runner's home, say). Unix permissions still apply.
    pub fn expose(mut self, dir: impl Into<PathBuf>) -> Self {
        self.expose.push(dir.into());
        self
    }

    /// Make a directory visible in the sandbox at the same path, read-only (a toolchain under the
    /// runner's home, say): mounted read-only, nosuid and nodev, without any mount nested inside
    /// it. Every component must be a real directory (no symlink), as for [`ExecRequest::expose`].
    pub fn expose_read_only(mut self, dir: impl Into<PathBuf>) -> Self {
        self.expose_read_only.push(dir.into());
        self
    }

    /// Bytes written to the command's stdin by [`Executor::run`], which then closes it.
    pub fn stdin(mut self, bytes: impl Into<Vec<u8>>) -> Self {
        self.stdin = Some(bytes.into());
        self
    }

    /// Serve `127.0.0.1:<port>` inside the sandbox with `service`, which runs in the runner: each
    /// connection the command opens there is handed to [`LoopbackService::serve`]. The port must
    /// not be 0 or [`PROXY_PORT`], and each port may be named once.
    pub fn service(mut self, port: u16, service: Arc<dyn LoopbackService>) -> Self {
        self.services.push((port, service));
        self
    }

    /// Kill the whole sandbox, from [`Executor::run`], within [`STOP_POLL`] of `stop` becoming
    /// true (a slot whose claim was lost), instead of letting the command run to its timeout.
    /// The status is then [`ExecStatus::Signaled`] with `SIGKILL`.
    pub fn stop_on(mut self, stop: Arc<AtomicBool>) -> Self {
        self.stop = Some(stop);
        self
    }

    /// Resolve [`EnvPolicy::inherit`] names from this map instead of the runner's process
    /// environment.
    pub fn parent_env(mut self, vars: HashMap<String, OsString>) -> Self {
        self.parent_env = Some(vars);
        self
    }
}

impl std::fmt::Debug for ExecRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExecRequest")
            .field("program", &self.program)
            .field("args", &self.args)
            .field("cwd", &self.cwd)
            .field("timeout", &self.timeout)
            .field("env", &self.env)
            .field("egress", &self.egress)
            .field("expose", &self.expose)
            .field("expose_read_only", &self.expose_read_only)
            .field("stdin_bytes", &self.stdin.as_ref().map(Vec::len))
            .field(
                "service_ports",
                &self.services.iter().map(|(p, _)| *p).collect::<Vec<_>>(),
            )
            .field(
                "parent_env_vars",
                &self.parent_env.as_ref().map(HashMap::len),
            )
            .field("stop", &self.stop.is_some())
            .finish()
    }
}

/// How a sandboxed command ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecStatus {
    /// The command exited with this code. A command killed by a signal inside the sandbox reports
    /// `128 + signal`; 125 means the sandbox itself failed to start (see stderr).
    Exited(i32),
    /// The sandbox's outer process was killed by this signal from outside.
    Signaled(i32),
    /// The timeout passed and the whole sandbox was killed.
    TimedOut,
}

impl ExecStatus {
    pub fn success(&self) -> bool {
        *self == ExecStatus::Exited(0)
    }
}

/// What [`Executor::run`] returns.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ExecOutput {
    pub status: ExecStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// Whether either stream went past [`SandboxConfig::max_output`] and was cut.
    pub truncated: bool,
    /// CONNECT targets the egress proxy refused (at most the last 100).
    pub egress_denied: Vec<String>,
}

/// Runs commands as one slot's user, in fresh user, network, mount, PID, IPC and UTS namespaces.
#[derive(Debug)]
pub struct Executor {
    config: SandboxConfig,
    runner: (u32, u32),
    unshare: PathBuf,
    ip: PathBuf,
}

fn find_tool(name: &str) -> Result<PathBuf> {
    ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]
        .iter()
        .map(|d| Path::new(d).join(name))
        .find(|p| p.is_file())
        .ok_or_else(|| {
            Error::HostSetup(format!(
                "{name} is not installed in /usr/bin, /bin, /usr/sbin or /sbin"
            ))
        })
}

/// The runner's homes, which [`SandboxConfig::new`] hides: the one in `/etc/passwd` and `$HOME`
/// when it differs, each absolute and not `/`. The passwd entry first: `$HOME` may be unset or
/// point elsewhere, and a home left visible must not depend on the runner's environment. A
/// check of what may be exposed must cover every one of them.
pub fn runner_homes() -> Vec<PathBuf> {
    let uid = rustix::process::getuid().as_raw();
    let mut homes = Vec::new();
    for home in [passwd_home(uid), process_env("HOME").map(PathBuf::from)]
        .into_iter()
        .flatten()
    {
        if home.is_absolute() && home != Path::new("/") && !homes.contains(&home) {
            homes.push(home);
        }
    }
    homes
}

/// An absolute path to a directory with no symlink anywhere in it. The helper checks again right
/// before mounting; this is the early, readable error.
fn absolute_dir(what: &str, path: &Path) -> Result<()> {
    if !path.is_absolute() {
        return Err(Error::not_absolute(what, path));
    }
    let canonical = std::fs::canonicalize(path).map_err(|e| Error::path_io(what, path, e))?;
    if canonical != path || !canonical.is_dir() {
        return Err(Error::Invalid(format!(
            "{what} must be a canonical path to a directory, with no symlinks: {}",
            path.display()
        )));
    }
    Ok(())
}

/// The home directory of `uid`: from `/etc/passwd`, else from `getent passwd`, which also asks
/// NSS sources such as LDAP or sssd. `getent` runs with a cleared environment and the fixed trusted
/// `PATH`, by absolute path.
fn passwd_home(uid: u32) -> Option<PathBuf> {
    let from_file = std::fs::read_to_string("/etc/passwd")
        .ok()
        .and_then(|passwd| passwd.lines().find_map(|l| home_from_passwd_line(l, uid)));
    from_file.or_else(|| getent_home(uid))
}

/// `getent passwd <uid>`, given at most [`GETENT_TIMEOUT`]: a stalled NSS backend must not hang
/// the runner. `None` on any failure; the caller then fails closed if no home is known.
fn getent_home(uid: u32) -> Option<PathBuf> {
    let mut child = Command::new("/usr/bin/getent")
        .args(["passwd", &uid.to_string()])
        .env_clear()
        .env("PATH", TRUSTED_PATH)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() < GETENT_TIMEOUT => {
                thread::sleep(Duration::from_millis(20));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    if !status.success() {
        return None;
    }
    // One passwd line: it fits in the pipe, so reading after the exit can't block.
    let mut out = String::new();
    child.stdout.take()?.read_to_string(&mut out).ok()?;
    out.lines().find_map(|l| home_from_passwd_line(l, uid))
}

const GETENT_TIMEOUT: Duration = Duration::from_secs(5);

/// The home field of a passwd-format line, if the line is `uid`'s.
fn home_from_passwd_line(line: &str, uid: u32) -> Option<PathBuf> {
    let fields: Vec<&str> = line.split(':').collect();
    (fields.len() >= 6 && fields[2].parse() == Ok(uid)).then(|| PathBuf::from(fields[5]))
}

/// A sysctl the sandbox's safety depends on must hold the expected value.
fn require_sysctl(path: &str, expected: &str) -> Result<()> {
    let value = std::fs::read_to_string(path)
        .map_err(|e| Error::HostSetup(format!("cannot read {path}: {e}")))?;
    if value.trim() != expected {
        return Err(Error::HostSetup(format!(
            "{path} is {}, the sandbox needs {expected}",
            value.trim()
        )));
    }
    Ok(())
}

impl Executor {
    /// Check the host and the configuration, without starting anything.
    pub fn new(config: SandboxConfig) -> Result<Self> {
        let runner = (
            rustix::process::getuid().as_raw(),
            rustix::process::getgid().as_raw(),
        );
        if config.slot.uid == runner.0 || config.slot.uid == 0 || config.slot.gid == 0 {
            return Err(Error::Invalid(
                "the slot's uid and gid must differ from the runner's and from root".into(),
            ));
        }
        let ids = SubordinateIds::for_current_user()?;
        if !ids.contains(config.slot) {
            return Err(Error::HostSetup(format!(
                "slot uid {} / gid {} is not in the runner's subordinate ranges",
                config.slot.uid, config.slot.gid
            )));
        }
        find_tool("newuidmap")?;
        find_tool("newgidmap")?;
        let unshare = find_tool("unshare")?;
        let ip = find_tool("ip")?;
        if !config.helper.is_absolute() || !config.helper.is_file() {
            return Err(Error::HostSetup(format!(
                "the sandbox helper {} is not an absolute path to a file",
                config.helper.display()
            )));
        }
        absolute_dir("runtime_dir", &config.runtime_dir)?;
        // The proxy sockets live here; the slot must not be able to reach or replace them.
        let rt = std::fs::metadata(&config.runtime_dir)
            .map_err(|e| Error::path_io("runtime_dir", &config.runtime_dir, e))?;
        if std::os::unix::fs::MetadataExt::uid(&rt) != runner.0
            || rt.permissions().mode() & 0o077 != 0
        {
            return Err(Error::Invalid(format!(
                "runtime_dir {} must be owned by the runner and closed to group and others (0700)",
                config.runtime_dir.display()
            )));
        }
        // The ownership walk relies on these: a slot must not hard-link runner files into its
        // tree, nor plant symlinks the runner follows in shared sticky directories.
        require_sysctl("/proc/sys/fs/protected_hardlinks", "1")?;
        require_sysctl("/proc/sys/fs/protected_symlinks", "1")?;
        // Fail closed: the runner's home must be found and hidden.
        let homes: Vec<PathBuf> = [
            passwd_home(runner.0),
            process_env("HOME").map(PathBuf::from),
        ]
        .into_iter()
        .flatten()
        .filter(|h| h.is_absolute() && h != Path::new("/"))
        .collect();
        if homes.is_empty() {
            return Err(Error::HostSetup(
                "cannot find the runner's home (no /etc/passwd entry and no $HOME) to hide it"
                    .into(),
            ));
        }
        for home in &homes {
            if !config.hide.iter().any(|h| home.starts_with(h)) {
                return Err(Error::Invalid(format!(
                    "the runner's home {} is not on the hide list",
                    home.display()
                )));
            }
        }
        for p in config.hide.iter().chain(&config.private) {
            if !p.is_absolute() {
                return Err(Error::not_absolute("hidden path", p));
            }
        }
        config.limits.validate()?;
        Ok(Self {
            config,
            runner,
            unshare,
            ip,
        })
    }

    pub fn config(&self) -> &SandboxConfig {
        &self.config
    }

    fn userns_args(&self) -> Vec<String> {
        let (ruid, rgid) = self.runner;
        let SlotIds { uid, gid } = self.config.slot;
        vec![
            "--user".into(),
            format!("--map-users=0:{ruid}:1"),
            format!("--map-users={uid}:{uid}:1"),
            format!("--map-groups=0:{rgid}:1"),
            format!("--map-groups={gid}:{gid}:1"),
        ]
    }

    fn base_command(&self) -> Command {
        let mut cmd = Command::new(&self.unshare);
        cmd.env_clear()
            .env("PATH", TRUSTED_PATH)
            .args(self.userns_args());
        cmd
    }

    /// Start a command. Its stdin, stdout and stderr are pipes; take them from the
    /// [`SandboxedChild`]. The timeout runs from now; dropping the child kills the sandbox.
    pub fn spawn(&self, req: &ExecRequest) -> Result<SandboxedChild> {
        absolute_dir("cwd", &req.cwd)?;
        for dir in req.expose.iter().chain(&req.expose_read_only) {
            absolute_dir("exposed path", dir)?;
        }
        // Mounting it back would undo the hiding of everything under a hidden directory.
        if let Some(dir) = req.expose_read_only.iter().find(|dir| {
            self.config
                .hide
                .iter()
                .any(|hidden| hidden.starts_with(dir))
        }) {
            return Err(Error::Invalid(format!(
                "a read-only exposure must not contain a hidden directory: {}",
                dir.display()
            )));
        }
        absolute_dir("slot_home", &self.config.slot_home)?;
        if req.program.is_empty() {
            return Err(Error::Invalid("empty program".into()));
        }
        for (i, (port, _)) in req.services.iter().enumerate() {
            if *port == 0 || *port == PROXY_PORT || req.services[..i].iter().any(|(p, _)| p == port)
            {
                return Err(Error::Invalid(format!(
                    "loopback service port {port} is 0, the egress proxy's or named twice"
                )));
            }
        }
        let proxy_url = format!("http://127.0.0.1:{PROXY_PORT}");
        let mut env = match &req.parent_env {
            Some(vars) => build_env(
                &req.env,
                |n| vars.get(n).cloned(),
                &self.config.slot_home,
                &proxy_url,
            )?,
            None => build_env(&req.env, process_env, &self.config.slot_home, &proxy_url)?,
        };
        if !req.services.is_empty() {
            for name in ["NO_PROXY", "no_proxy"] {
                env.push((name.into(), NO_PROXY_VALUE.into()));
            }
        }
        let block = encode_block(&env)?;
        let deadline = Instant::now()
            .checked_add(req.timeout)
            .ok_or_else(|| Error::Invalid(format!("timeout {:?} is too large", req.timeout)))?;
        let proxy =
            EgressProxy::start(&self.config.runtime_dir, req.egress.clone(), &req.services)?;

        let mut cmd = self.base_command();
        cmd.args([
            "--net",
            "--mount",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "--ipc",
            "--uts",
            "--",
        ]);
        cmd.arg(&self.config.helper).arg("init");
        let SlotIds { uid, gid } = self.config.slot;
        cmd.args(["--uid", &uid.to_string(), "--gid", &gid.to_string()]);
        cmd.args(self.config.limits.helper_args());
        cmd.arg("--socket-dir").arg(proxy.dir());
        cmd.args(["--port", &PROXY_PORT.to_string()]);
        for (port, _) in &req.services {
            cmd.args(["--service", &port.to_string()]);
        }
        cmd.arg("--ip").arg(&self.ip);
        for p in &self.config.hide {
            cmd.arg("--hide").arg(p);
        }
        for p in &self.config.private {
            cmd.arg("--private").arg(p);
        }
        let mut exposed: Vec<&Path> = vec![&req.cwd, &self.config.slot_home];
        exposed.extend(req.expose.iter().map(PathBuf::as_path));
        exposed.dedup();
        for p in &exposed {
            cmd.arg("--expose").arg(p);
        }
        // A path exposed writable as well (the cwd, the slot's home) stays writable.
        for p in &req.expose_read_only {
            if !exposed.contains(&p.as_path()) {
                cmd.arg("--expose-ro").arg(p);
            }
        }
        cmd.arg("--cwd").arg(&req.cwd);
        cmd.arg("--").arg(&req.program).args(&req.args);
        cmd.process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .map_err(|e| Error::path_io("start", &self.unshare, e))?;
        let mut sandboxed = SandboxedChild {
            pgid: child.id(),
            stdin: child.stdin.take(),
            child,
            deadline,
            proxy,
            done: None,
        };
        // The environment travels on stdin, ahead of the command's own input. Written into the
        // empty pipe, it doesn't wait for the sandbox as long as the pipe holds all of it: the
        // default 64 KiB does (`MAX_BLOCK_BYTES`), but the kernel hands out one-page pipes to a
        // user over `fs.pipe-user-pages-soft`, and a blocked write here would ignore the timeout.
        // So the pipe is grown first, and refused if it can't be. If the sandbox died before
        // reading the block, the write fails; the status says why.
        if let Some(stdin) = sandboxed.stdin.as_mut() {
            ensure_pipe_holds(&*stdin, block.len())?;
            if let Err(e) = stdin.write_all(&block)
                && e.kind() != io::ErrorKind::BrokenPipe
            {
                return Err(Error::io("send the environment to the sandbox", e));
            }
        }
        Ok(sandboxed)
    }

    /// Run a command to completion (or its timeout, or its stop flag), collecting its output.
    pub fn run(&self, req: &ExecRequest) -> Result<ExecOutput> {
        let mut child = self.spawn(req)?;
        let max = self.config.max_output;
        let out = child.take_stdout().map(|s| collect(s, max));
        let err = child.take_stderr().map(|s| collect(s, max));
        let input = child.take_stdin().map(|mut stdin| {
            let bytes = req.stdin.clone().unwrap_or_default();
            thread::spawn(move || {
                let _ = stdin.write_all(&bytes);
            })
        });
        let status = match &req.stop {
            Some(stop) => child.wait_or_stop(stop)?,
            None => child.wait()?,
        };
        let egress_denied = child.egress_denials();
        drop(child);
        if let Some(t) = input {
            let _ = t.join();
        }
        let join = |t: Option<JoinHandle<(Vec<u8>, bool)>>| {
            t.and_then(|t| t.join().ok()).unwrap_or_default()
        };
        let (stdout, cut_out) = join(out);
        let (stderr, cut_err) = join(err);
        Ok(ExecOutput {
            status,
            stdout,
            stderr,
            truncated: cut_out || cut_err,
            egress_denied,
        })
    }

    fn run_chown(
        &self,
        path: &Path,
        from: (u32, u32),
        to: (u32, u32),
        extra: &[&str],
    ) -> Result<()> {
        absolute_dir("workspace", path)?;
        let mut cmd = self.base_command();
        cmd.arg("--").arg(&self.config.helper).arg("chown");
        cmd.args(["--from", &format!("{}:{}", from.0, from.1)]);
        cmd.args(["--to", &format!("{}:{}", to.0, to.1)]);
        cmd.args(extra).arg("--").arg(path);
        let out = cmd
            .stdin(Stdio::null())
            .output()
            .map_err(|e| Error::path_io("start", &self.unshare, e))?;
        if !out.status.success() {
            return Err(Error::io(
                format!("change ownership of {}", path.display()),
                io::Error::other(String::from_utf8_lossy(&out.stderr).trim().to_string()),
            ));
        }
        Ok(())
    }

    fn slot_ns(&self) -> (u32, u32) {
        (self.config.slot.uid, self.config.slot.gid)
    }

    fn set_mode(path: &Path, mode: u32) -> Result<()> {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .map_err(|e| Error::path_io("chmod", path, e))
    }

    /// Hand a worktree to the slot before running commands in it.
    ///
    /// Everything under `path` except the top-level `.git` becomes the slot's. The root stays the
    /// runner's, with the slot's group and mode `1770`: the slot can create and remove its own
    /// top-level entries, other users can't enter, and the sticky bit stops the slot renaming or
    /// deleting `.git`. `.git` itself stays runner-owned, so the slot can at most read it. Call
    /// only while no sandboxed command is running for this tree.
    pub fn prepare_workspace(&self, path: &Path) -> Result<()> {
        let gid = self.config.slot.gid.to_string();
        self.run_chown(
            path,
            (0, 0),
            self.slot_ns(),
            &[
                "--skip",
                ".git",
                "--refuse-hard-links",
                "--root-group",
                &gid,
            ],
        )?;
        Self::set_mode(path, 0o1770)
    }

    /// Take a worktree back from the slot (to stage, commit or remove it): every slot-owned entry
    /// becomes the runner's again and the root returns to the runner's group and `0755`. Call
    /// only while no sandboxed command is running for this tree.
    pub fn reclaim_workspace(&self, path: &Path) -> Result<()> {
        self.run_chown(path, self.slot_ns(), (0, 0), &["--root-group", "0"])?;
        Self::set_mode(path, 0o755)
    }

    /// Hand the slot its home directory: mode `0700`, and the directory and everything in it
    /// become the slot's.
    pub fn prepare_home(&self, path: &Path) -> Result<()> {
        absolute_dir("slot home", path)?;
        Self::set_mode(path, 0o700)?;
        self.run_chown(
            path,
            (0, 0),
            self.slot_ns(),
            &["--include-root", "--refuse-hard-links"],
        )
    }

    /// Take the slot's home back (to remove it): the directory and everything in it become the
    /// runner's again, mode `0700`. [`Executor::reclaim_workspace`] can't do this: it leaves the
    /// root's owner alone, and [`Executor::prepare_home`] gave the root itself to the slot. Call
    /// only while no sandboxed command is running.
    pub fn reclaim_home(&self, path: &Path) -> Result<()> {
        self.run_chown(path, self.slot_ns(), (0, 0), &["--include-root"])?;
        Self::set_mode(path, 0o700)
    }
}

/// Make sure the empty pipe `fd` can take `len` bytes without a reader.
fn ensure_pipe_holds(fd: impl std::os::fd::AsFd, len: usize) -> Result<()> {
    let size = rustix::pipe::fcntl_getpipe_size(&fd)
        .map_err(|e| Error::io("read the sandbox's stdin pipe size", e.into()))?;
    if size >= len {
        return Ok(());
    }
    match rustix::pipe::fcntl_setpipe_size(&fd, len) {
        Ok(grown) if grown >= len => Ok(()),
        Ok(grown) => Err(Error::Invalid(format!(
            "the sandbox's stdin pipe holds only {grown} bytes, the environment needs {len}"
        ))),
        Err(e) => Err(Error::io(
            format!("grow the sandbox's stdin pipe to {len} bytes for the environment"),
            e.into(),
        )),
    }
}

fn collect(mut stream: impl Read + Send + 'static, max: usize) -> JoinHandle<(Vec<u8>, bool)> {
    thread::spawn(move || {
        let mut kept = Vec::new();
        let mut cut = false;
        let mut buf = [0u8; 8192];
        loop {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let room = max.saturating_sub(kept.len());
                    kept.extend_from_slice(&buf[..n.min(room)]);
                    cut |= n > room;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        (kept, cut)
    })
}

/// A running sandboxed command.
pub struct SandboxedChild {
    child: Child,
    pgid: u32,
    stdin: Option<ChildStdin>,
    deadline: Instant,
    proxy: EgressProxy,
    done: Option<ExecStatus>,
}

impl std::fmt::Debug for SandboxedChild {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SandboxedChild")
            .field("pgid", &self.pgid)
            .field("deadline", &self.deadline)
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

impl SandboxedChild {
    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.stdin.take()
    }

    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.child.stdout.take()
    }

    pub fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.child.stderr.take()
    }

    /// CONNECT targets the egress proxy has refused so far.
    pub fn egress_denials(&self) -> Vec<String> {
        self.proxy.denials()
    }

    /// Kill the whole sandbox now. The outer process's group gets SIGKILL; `--kill-child` and the
    /// PID namespace take every process inside down with it, including ones that left the group.
    pub fn kill(&mut self) -> Result<()> {
        if self.done.is_some() {
            return Ok(());
        }
        if let Some(pid) = rustix::process::Pid::from_raw(self.pgid as i32) {
            match rustix::process::kill_process_group(pid, rustix::process::Signal::KILL) {
                Ok(()) | Err(rustix::io::Errno::SRCH) => {}
                Err(e) => return Err(Error::io("kill the sandbox", e.into())),
            }
        }
        Ok(())
    }

    /// Ask the command to stop: SIGTERM to the outer process's group, which holds `unshare`, the
    /// sandbox's init and every process inside that stayed in the group. A process that handles
    /// SIGTERM can end cleanly; the caller waits a grace period and then [`kill`](Self::kill)s.
    pub fn terminate(&mut self) -> Result<()> {
        if self.done.is_some() {
            return Ok(());
        }
        if let Some(pid) = rustix::process::Pid::from_raw(self.pgid as i32) {
            match rustix::process::kill_process_group(pid, rustix::process::Signal::TERM) {
                Ok(()) | Err(rustix::io::Errno::SRCH) => {}
                Err(e) => return Err(Error::io("terminate the sandbox", e.into())),
            }
        }
        Ok(())
    }

    /// Poll without blocking.
    pub fn try_wait(&mut self) -> Result<Option<ExecStatus>> {
        if let Some(done) = self.done {
            return Ok(Some(done));
        }
        let status = self
            .child
            .try_wait()
            .map_err(|e| Error::io("wait for the sandbox", e))?;
        Ok(status.map(|s| {
            let st = match (s.code(), s.signal()) {
                (Some(code), _) => ExecStatus::Exited(code),
                (None, Some(sig)) => ExecStatus::Signaled(sig),
                (None, None) => ExecStatus::Exited(HELPER_FAILED),
            };
            self.done = Some(st);
            st
        }))
    }

    /// When the request's timeout kills the sandbox.
    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    /// Wait for the command, killing the sandbox when the request's timeout passes.
    pub fn wait(&mut self) -> Result<ExecStatus> {
        loop {
            if let Some(st) = self.wait_timeout(Duration::from_secs(3600))? {
                return Ok(st);
            }
        }
    }

    /// Wait for the command like [`wait`](Self::wait), but kill the sandbox within
    /// [`STOP_POLL`] of `stop` becoming true.
    pub fn wait_or_stop(&mut self, stop: &AtomicBool) -> Result<ExecStatus> {
        loop {
            if stop.load(Ordering::SeqCst) {
                self.kill()?;
                // Dead (or done on its own just before the kill): this returns at once.
                return self.wait();
            }
            if let Some(st) = self.wait_timeout(STOP_POLL)? {
                return Ok(st);
            }
        }
    }

    /// Wait at most `max` for the command; `None` if it is still running. The request's timeout
    /// is enforced here too: past the deadline the sandbox is killed and `TimedOut` returned.
    pub fn wait_timeout(&mut self, max: Duration) -> Result<Option<ExecStatus>> {
        let until = Instant::now().checked_add(max).unwrap_or(self.deadline);
        loop {
            if let Some(st) = self.try_wait()? {
                return Ok(Some(st));
            }
            let now = Instant::now();
            if now >= self.deadline {
                self.kill()?;
                let status = self
                    .child
                    .wait()
                    .map_err(|e| Error::io("wait for the killed sandbox", e))?;
                // It may have finished on its own between the last poll and the kill.
                let st = match status.code() {
                    Some(code) => ExecStatus::Exited(code),
                    None => ExecStatus::TimedOut,
                };
                self.done = Some(st);
                return Ok(Some(st));
            }
            if now >= until {
                return Ok(None);
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for SandboxedChild {
    fn drop(&mut self) {
        if self.done.is_none() {
            let _ = self.kill();
            let _ = self.child.wait();
        }
    }
}

/// The helper binary installed next to the running executable, the usual layout.
pub fn default_helper_path() -> Result<PathBuf> {
    let exe = std::env::current_exe().map_err(|e| Error::io("find the current executable", e))?;
    let dir = exe.parent().unwrap_or(Path::new("/"));
    Ok(dir.join(OsStr::new("savvagent-sandbox-helper")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_home_comes_from_the_matching_passwd_line() {
        let line = "runner:x:1000:1000:Runner:/home/runner:/bin/bash";
        assert_eq!(
            home_from_passwd_line(line, 1000),
            Some(PathBuf::from("/home/runner"))
        );
        assert_eq!(home_from_passwd_line(line, 1001), None);
        assert_eq!(home_from_passwd_line("short:x:1000", 1000), None);
        assert_eq!(home_from_passwd_line("", 1000), None);
    }

    /// A child like [`Executor::spawn`]'s (its own process group), running `sleep` without a
    /// sandbox: what [`SandboxedChild::wait_or_stop`] does needs no sandbox host.
    fn sleeping_child(dir: &Path, timeout: Duration) -> SandboxedChild {
        let mut child = Command::new("sleep")
            .arg("60")
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("sleep starts");
        SandboxedChild {
            pgid: child.id(),
            stdin: child.stdin.take(),
            child,
            deadline: Instant::now() + timeout,
            proxy: EgressProxy::start(dir, EgressAllowlist::new(), &[]).expect("proxy"),
            done: None,
        }
    }

    #[test]
    fn a_tripped_stop_kills_the_sandbox_long_before_its_timeout() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut child = sleeping_child(dir.path(), Duration::from_secs(600));
        let stop = Arc::new(AtomicBool::new(false));
        let tripper = {
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(300));
                stop.store(true, Ordering::SeqCst);
            })
        };
        let started = Instant::now();
        let status = child.wait_or_stop(&stop).expect("wait");
        tripper.join().expect("tripper");
        assert_eq!(status, ExecStatus::Signaled(9));
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "stopped after {:?}",
            started.elapsed()
        );
        assert_eq!(
            child.try_wait().expect("done"),
            Some(ExecStatus::Signaled(9))
        );
    }

    #[test]
    fn an_untripped_stop_still_keeps_the_timeout() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut child = sleeping_child(dir.path(), Duration::from_millis(300));
        let stop = AtomicBool::new(false);
        assert_eq!(
            child.wait_or_stop(&stop).expect("wait"),
            ExecStatus::TimedOut
        );
    }

    #[test]
    fn a_pipe_is_grown_to_hold_the_environment() {
        let (_read, write) = rustix::pipe::pipe().expect("pipe");
        rustix::pipe::fcntl_setpipe_size(&write, 4096).expect("shrink");
        ensure_pipe_holds(&write, 60 * 1024).expect("grow");
        assert!(rustix::pipe::fcntl_getpipe_size(&write).expect("size") >= 60 * 1024);
    }
}
