//! The runner's boundary to coding agents (design §6.2 and §6.4).
//!
//! - [`contract`]: the job's `contract.md`, the only prompt an agent gets. Everything that came
//!   from the issue is fenced and marked as data; the fixed rules are the runner's own text.
//! - [`AgentAdapter`] and [`AgentRun`]: how the runner starts, resumes and stops an agent, and the
//!   [`AgentEvent`]s it reads back. The traits are synchronous: the workspace has no async
//!   runtime, and the sandbox executor they run through is blocking.
//! - [`claude`]: the Claude Code adapter, which runs `claude` in print mode with streamed JSON in
//!   the slot's sandbox.
//! - [`model_proxy`]: the runner-side endpoint the agent reaches the model API through, which adds
//!   the API key, so the key never enters the sandbox (RUN-16).
//! - [`launch`]: the seam between an adapter and the sandbox, so adapters can be tested without
//!   one.

mod adapter;
pub mod claude;
pub mod contract;
mod event;
pub mod launch;
pub mod model_proxy;

pub use adapter::{
    AdapterInfo, AgentAdapter, AgentError, AgentRun, ApiKey, CredentialCheck, ModelCredential,
    OAuthToken, RunRequest,
};
pub use event::AgentEvent;
pub use savvagent_sandbox::ExecStatus;
