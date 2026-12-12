//! What verify can fail at. These are the runner's own failures (git, the sandbox, the run
//! store): RUN-11 fails the job `TOOL_ERROR`. Anything the agent did wrong is a
//! [`Verdict`](crate::Verdict), never an error.

use savvagent_runner_mcp::FailureKind;

#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    #[error("run store: {0}")]
    Store(#[from] savvagent_run_store::StoreError),
    #[error("worktree: {0}")]
    Worktree(#[from] savvagent_runner_supervisor::WorktreeError),
    #[error("{0}")]
    Handoff(#[from] savvagent_runner_supervisor::HandoffError),
    #[error("supervisor: {0}")]
    Supervisor(#[from] savvagent_runner_supervisor::SupervisorError),
    #[error("gate: {0}")]
    Gate(#[from] savvagent_runner_prepare::PrepareError),
    #[error("sandbox: {0}")]
    Sandbox(#[from] savvagent_sandbox::Error),
    #[error("the sandbox failed to start an evidence command (exit 125); see its log")]
    SandboxStart,
    #[error("cannot {action}: {source}")]
    Io {
        action: &'static str,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid input: {0}")]
    Invalid(String),
    /// The slot's stop flag tripped (its claim was lost) and the sandbox was killed: what ran
    /// says nothing about the change.
    #[error("stopped: the slot's claim was lost")]
    Stopped,
}

impl VerifyError {
    /// The `failureKind` RUN-11 passes to `fail_job`.
    pub fn failure_kind(&self) -> FailureKind {
        FailureKind::ToolError
    }
}
