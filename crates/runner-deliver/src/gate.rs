//! `gate.full` on the delivered commit, in the slot's sandbox.

use std::path::Path;
use std::time::Duration;

use savvagent_runner_config::RunnerConfig;
use savvagent_runner_prepare::SandboxCommand;
use savvagent_runner_verify::sandbox::{SANDBOX_FAILED, command_log, status_text};
use savvagent_sandbox::{ExecStatus, Executor};

use crate::DeliverError;

/// How one full-gate run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FullGateRun {
    pub status: ExecStatus,
    /// The stored log: status, then the end of each stream.
    pub log: Vec<u8>,
}

impl FullGateRun {
    /// Green when the gate exited 0; anything else (a failure, a signal, a timeout) is red.
    pub fn is_green(&self) -> bool {
        self.status == ExecStatus::Exited(0)
    }

    pub fn describe(&self) -> String {
        status_text(self.status)
    }
}

/// Runs `gate.full`. The tree has been handed to the slot.
pub trait FullGate: Send {
    fn run(&mut self, root: &Path, config: &RunnerConfig) -> Result<FullGateRun, DeliverError>;
}

/// The real [`FullGate`]: the slot's [`Executor`], with the gate's own timeout.
pub struct ExecutorFullGate<'a> {
    pub exec: &'a Executor,
    pub command: &'a SandboxCommand,
}

impl FullGate for ExecutorFullGate<'_> {
    fn run(&mut self, root: &Path, config: &RunnerConfig) -> Result<FullGateRun, DeliverError> {
        let timeout = Duration::from_secs(u64::from(config.gate.full_timeout_minutes) * 60);
        let out = self
            .exec
            .run(&self.command.shell(root, timeout, &config.gate.full, &[]))
            .map_err(|err| DeliverError::Sandbox(err.to_string()))?;
        if out.status == ExecStatus::Exited(SANDBOX_FAILED) {
            return Err(DeliverError::Sandbox(
                "the sandbox failed to start the full gate".to_owned(),
            ));
        }
        Ok(FullGateRun {
            status: out.status,
            log: command_log(out.status, &out.stdout, &out.stderr),
        })
    }
}
