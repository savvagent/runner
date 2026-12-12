//! Runs repo code (bootstrap, gates, evidence commands, the agent) as a slot's own user, never as
//! the runner's.
//!
//! Each command gets fresh Linux user, network, mount, PID, IPC and UTS namespaces:
//!
//! - **User.** It runs as the slot's uid and gid, subordinate ids of the runner's user
//!   ([`SubordinateIds`]), so it can't read the runner's 0600 state or touch its processes.
//! - **Network.** Only loopback exists. A bridge on `127.0.0.1:3128` forwards to an HTTP CONNECT
//!   proxy in the runner that dials only the request's [`EgressAllowlist`]; the proxy variables
//!   point there, and `NO_PROXY` exempts loopback. A request may also name runner-side
//!   [`LoopbackService`]s, each reached on its own loopback port through the same kind of bridge.
//!   Nothing else, DNS included, can leave.
//! - **Mount.** The runner's home and `/run` are covered with empty tmpfs, `/tmp`, `/var/tmp` and
//!   `/dev/shm` are private, and only the working directory, the slot's home and explicitly
//!   exposed directories are mounted back.
//! - **PID.** When the command exits, or its timeout kills the sandbox, everything it started dies
//!   with it.
//! - **Environment.** Built from an allowlist ([`EnvPolicy`]); runner secrets are refused, and the
//!   environment is never placed in argv or in any runner-uid process's environment.
//! - **Limits.** Per-process memory, task and CPU rlimits ([`ResourceLimits`]), set before `exec`.
//! - **Lifetime.** The sandbox dies with the runner process, even one killed with SIGKILL.
//! - **Descriptors.** Only stdin, stdout and stderr cross into the sandbox.
//!
//! [`Executor::prepare_workspace`] hands a worktree to the slot with `.git` left read-only.
//! The README's "Sandbox" section lists the host setup this needs.

mod egress;
mod env;
mod error;
mod executor;
#[doc(hidden)]
pub mod helper;
mod limits;
mod proxy;
mod relay;
mod service;
mod subid;
mod workspace;

pub use egress::EgressAllowlist;
pub use env::{DEFAULT_PATH, EnvPolicy};
pub use error::{Error, Result};
pub use executor::{
    DEFAULT_MAX_OUTPUT, ExecOutput, ExecRequest, ExecStatus, Executor, PROXY_PORT, STOP_POLL,
    SandboxConfig, SandboxedChild, default_helper_path, runner_homes,
};
pub use limits::{DEFAULT_MEMORY_BYTES, DEFAULT_TASKS, ResourceLimits};
pub use service::LoopbackService;
pub use subid::{IdRange, SlotIds, SubordinateIds};
