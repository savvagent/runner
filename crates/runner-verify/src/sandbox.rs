//! Running repository code for verify: the quick gate and named evidence commands, through the
//! slot's sandbox. The trait lets the verifier be tested without a sandbox host.

use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::Duration;

use savvagent_run_store::Run;
use savvagent_runner_config::RunnerConfig;
use savvagent_runner_prepare::{
    Failure, GateRun, MAX_STORED_OUTPUT, PrepareError, SandboxCommand, run_bootstrap,
    run_quick_gate,
};
use savvagent_sandbox::{ExecStatus, Executor};

use crate::error::VerifyError;

/// The exit status the sandbox reports when it failed to start a command: a broken host, never a
/// failed check.
pub const SANDBOX_FAILED: i32 = 125;

/// How one evidence command ended, with its stored log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandRun {
    pub status: ExecStatus,
    pub log: Vec<u8>,
}

/// Runs repository code for verify. The tree is handed to the slot before either call.
pub trait GateSandbox {
    /// `config.bootstrap` in `root`, again: verify removes ignored files (where installs
    /// usually live) before the gate. `Ok(Some(why))` when a bootstrap command failed, which is
    /// the agent's change to answer for; its output is stored under `log_prefix`.
    fn bootstrap(
        &mut self,
        root: &Path,
        config: &RunnerConfig,
        run: &Run,
        log_prefix: &str,
    ) -> Result<Option<String>, VerifyError>;
    /// `gate.quick` in `root`, with its JUnit results.
    fn quick_gate(&mut self, root: &Path, config: &RunnerConfig) -> Result<GateRun, VerifyError>;
    /// The configured `command` of the `[evidence.commands]` entry `name`, in `root`. `command`
    /// always comes from `runner.toml`, never from a report.
    fn evidence_command(
        &mut self,
        root: &Path,
        name: &str,
        command: &str,
        timeout: Duration,
    ) -> Result<CommandRun, VerifyError>;
}

/// The real [`GateSandbox`]: the slot's [`Executor`]. A command running when the command's
/// stop flag trips is killed, and the call fails [`VerifyError::Stopped`].
pub struct ExecutorSandbox<'a> {
    pub exec: &'a Executor,
    pub command: &'a SandboxCommand,
}

impl ExecutorSandbox<'_> {
    /// `Err(Stopped)` once the stop flag has tripped: a killed command's result is not used.
    fn unless_stopped<T>(&self, result: Result<T, VerifyError>) -> Result<T, VerifyError> {
        match &self.command.stop {
            Some(stop) if stop.load(Ordering::SeqCst) => Err(VerifyError::Stopped),
            _ => result,
        }
    }
}

impl GateSandbox for ExecutorSandbox<'_> {
    fn bootstrap(
        &mut self,
        root: &Path,
        config: &RunnerConfig,
        run: &Run,
        log_prefix: &str,
    ) -> Result<Option<String>, VerifyError> {
        let ran = match run_bootstrap(self.exec, root, config, self.command, run, log_prefix) {
            Ok(()) => Ok(None),
            Err(PrepareError::Bootstrap { index, status }) => Ok(Some(format!(
                "bootstrap[{index}] did not succeed: {status}"
            ))),
            Err(other) => Err(other.into()),
        };
        self.unless_stopped(ran)
    }

    fn quick_gate(&mut self, root: &Path, config: &RunnerConfig) -> Result<GateRun, VerifyError> {
        let ran = match run_quick_gate(self.exec, root, config, self.command) {
            Ok(gate) => Ok(gate),
            // The agent's code wrote (or removed) the JUnit file: a red gate, not a runner
            // failure, so it costs the agent a retry instead of failing the job TOOL_ERROR.
            Err(PrepareError::Junit { reason, .. }) => Ok(GateRun {
                status: ExecStatus::Exited(0),
                results: None,
                failures: [Failure::GateExit].into(),
                log: format!("The gate exited 0, but its JUnit file could not be used: {reason}\n")
                    .into_bytes(),
            }),
            Err(other) => Err(other.into()),
        };
        self.unless_stopped(ran)
    }

    fn evidence_command(
        &mut self,
        root: &Path,
        _name: &str,
        command: &str,
        timeout: Duration,
    ) -> Result<CommandRun, VerifyError> {
        let out = self.unless_stopped(
            self.exec
                .run(&self.command.shell(root, timeout, command, &[]))
                .map_err(VerifyError::from),
        )?;
        if out.status == ExecStatus::Exited(SANDBOX_FAILED) {
            return Err(VerifyError::SandboxStart);
        }
        Ok(CommandRun {
            status: out.status,
            log: command_log(out.status, &out.stdout, &out.stderr),
        })
    }
}

/// A command's stored log: its status, then the end of each stream.
pub fn command_log(status: ExecStatus, stdout: &[u8], stderr: &[u8]) -> Vec<u8> {
    let tail = |b: &[u8]| b[b.len().saturating_sub(MAX_STORED_OUTPUT)..].to_vec();
    let mut log = format!("status: {}\n--- stdout ---\n", status_text(status)).into_bytes();
    log.extend(tail(stdout));
    log.extend(b"\n--- stderr ---\n");
    log.extend(tail(stderr));
    log
}

/// A status in words.
pub fn status_text(status: ExecStatus) -> String {
    match status {
        ExecStatus::Exited(code) => format!("exited {code}"),
        ExecStatus::Signaled(sig) => format!("killed by signal {sig}"),
        ExecStatus::TimedOut => "timed out".to_owned(),
    }
}
