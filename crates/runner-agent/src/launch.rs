//! The seam between an adapter and the sandbox.
//!
//! Adapters describe the process they want as a [`LaunchSpec`] and start it through a
//! [`Launcher`]. In the runner that is the slot's [`Executor`]: the agent runs as the slot's uid
//! in fresh namespaces, with an environment built only from the spec and an egress allowlist.
//! Tests use a launcher that runs a local process, so an adapter's argv, stdin, environment and
//! event mapping can be checked without a sandbox host.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use savvagent_sandbox::{
    EgressAllowlist, EnvPolicy, ExecRequest, ExecStatus, Executor, LoopbackService, Result,
    SandboxedChild,
};

/// One process an adapter wants started.
#[derive(Clone)]
pub struct LaunchSpec {
    /// An absolute path to the program.
    pub program: PathBuf,
    pub args: Vec<OsString>,
    /// The working directory: an absolute path to a directory the slot can use.
    pub cwd: PathBuf,
    /// The process is killed when this passes.
    pub timeout: Duration,
    /// Variables set in the process's environment, beyond the sandbox's fixed base. Values may be
    /// credentials: `Debug` names them without values.
    pub env: Vec<(String, OsString)>,
    /// Egress rules, in [`EgressAllowlist`] syntax. Empty means no egress.
    pub egress: Vec<String>,
    /// Directories to make visible at the same path (the agent's install, say).
    pub expose: Vec<PathBuf>,
    /// Directories to make visible at the same path, read-only (a toolchain the repository's
    /// commands use).
    pub expose_read_only: Vec<PathBuf>,
    /// Runner-side services the process reaches on these loopback ports (the model endpoint,
    /// say); see [`LoopbackService`].
    pub services: Vec<(u16, Arc<dyn LoopbackService>)>,
}

impl std::fmt::Debug for LaunchSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let env: Vec<String> = self
            .env
            .iter()
            .map(|(name, _)| format!("{name}=<redacted>"))
            .collect();
        f.debug_struct("LaunchSpec")
            .field("program", &self.program)
            .field("args", &self.args)
            .field("cwd", &self.cwd)
            .field("timeout", &self.timeout)
            .field("env", &env)
            .field("egress", &self.egress)
            .field("expose", &self.expose)
            .field("expose_read_only", &self.expose_read_only)
            .field(
                "service_ports",
                &self.services.iter().map(|(p, _)| *p).collect::<Vec<_>>(),
            )
            .finish()
    }
}

/// A started process. Its stdin, stdout and stderr are pipes, taken once each.
///
/// Once `wait_timeout` has returned a status, or `kill` has been followed by one, nothing the
/// process started may still hold its stdout or stderr: adapters read those pipes to EOF before
/// reporting the exit. The sandbox guarantees it (the command is PID 1 of its own PID namespace,
/// so its descendants die with it).
pub trait LaunchedProcess: Send {
    fn take_stdin(&mut self) -> Option<Box<dyn Write + Send>>;
    fn take_stdout(&mut self) -> Option<Box<dyn Read + Send>>;
    fn take_stderr(&mut self) -> Option<Box<dyn Read + Send>>;
    /// Wait at most `max`; `None` if still running. Past the spec's timeout the process is killed
    /// here and [`ExecStatus::TimedOut`] returned.
    fn wait_timeout(&mut self, max: Duration) -> Result<Option<ExecStatus>>;
    /// Kill the process and everything it started.
    fn kill(&mut self) -> Result<()>;
    /// Ask the process to stop (SIGTERM) without waiting. The default does nothing: the caller
    /// kills after its grace period.
    fn terminate(&mut self) -> Result<()> {
        Ok(())
    }
}

/// Starts processes for an adapter.
pub trait Launcher: Send + Sync {
    fn spawn(&self, spec: &LaunchSpec) -> Result<Box<dyn LaunchedProcess>>;
    /// A working directory for commands that need none in particular (`--version`, say).
    fn default_cwd(&self) -> PathBuf;
}

impl Launcher for Executor {
    fn spawn(&self, spec: &LaunchSpec) -> Result<Box<dyn LaunchedProcess>> {
        let mut env = EnvPolicy::new();
        for (name, value) in &spec.env {
            env = env.set(name.clone(), value.clone());
        }
        let mut egress = EgressAllowlist::new();
        for rule in &spec.egress {
            egress = egress.allow(rule)?;
        }
        let mut req = ExecRequest::new(spec.program.clone(), spec.cwd.clone(), spec.timeout)
            .args(spec.args.iter().cloned())
            .env(env)
            .egress(egress);
        for dir in &spec.expose {
            req = req.expose(dir.clone());
        }
        for dir in &spec.expose_read_only {
            req = req.expose_read_only(dir.clone());
        }
        for (port, service) in &spec.services {
            req = req.service(*port, Arc::clone(service));
        }
        Ok(Box::new(Executor::spawn(self, &req)?))
    }

    fn default_cwd(&self) -> PathBuf {
        self.config().slot_home.clone()
    }
}

impl LaunchedProcess for SandboxedChild {
    fn take_stdin(&mut self) -> Option<Box<dyn Write + Send>> {
        SandboxedChild::take_stdin(self).map(|s| Box::new(s) as Box<dyn Write + Send>)
    }

    fn take_stdout(&mut self) -> Option<Box<dyn Read + Send>> {
        SandboxedChild::take_stdout(self).map(|s| Box::new(s) as Box<dyn Read + Send>)
    }

    fn take_stderr(&mut self) -> Option<Box<dyn Read + Send>> {
        SandboxedChild::take_stderr(self).map(|s| Box::new(s) as Box<dyn Read + Send>)
    }

    fn wait_timeout(&mut self, max: Duration) -> Result<Option<ExecStatus>> {
        SandboxedChild::wait_timeout(self, max)
    }

    fn kill(&mut self) -> Result<()> {
        SandboxedChild::kill(self)
    }

    fn terminate(&mut self) -> Result<()> {
        SandboxedChild::terminate(self)
    }
}
