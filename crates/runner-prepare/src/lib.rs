//! Prepare a job (design §6.3): a worktree on the job's branch from fresh `origin/<default>`,
//! the repo's bootstrap, and the quick gate on the base commit, whose failures become the
//! job's `baseline_failures`. Later gate runs blame the job only for failures not in that
//! baseline ([`attribute`]), so an agent is never asked to fix, or blamed for, a test that was
//! already red on trunk (failure mode 4).
//!
//! Every command from the repository (bootstrap, gate) runs through the sandbox
//! [`Executor`](savvagent_sandbox::Executor) as the slot's user; git runs as the runner, with
//! hooks and fsmonitor disabled. `runner.toml` is read from the base commit's tree in git, never
//! from a file the slot can touch. A baseline red beyond `gate.baseline_red_limit` returns
//! [`PrepareError::BaselineRed`], which RUN-11 turns into `fail_job` (`GATE_FAILED`, "main is
//! red") before any agent starts.
//!
//! [`scan_push`] is the pre-push secret scan the deliver step runs before it pushes a job's
//! branch (RUN-16); its module docs say how to call it.

mod branch;
mod error;
mod gate;
mod git;
mod junit;
mod lock;
mod prepare;
mod scan;
mod seed;

pub use branch::{
    BranchInputs, IssueType, MAX_BRANCH_BYTES, MAX_SLUG_BYTES, render_branch, validate_branch_name,
};
pub use error::{FailureKind, MAIN_IS_RED, PrepareError};
pub use gate::{
    Blame, Failure, GateRun, MAX_STORED_OUTPUT, SandboxCommand, attribute, run_quick_gate,
};
pub use junit::{
    JunitError, MAX_JUNIT_BYTES, MAX_TEST_CASES, MAX_TEST_ID_BYTES, Outcome, TestResults,
    parse_junit, read_junit,
};
pub use prepare::{
    PrepareRequest, Prepared, StaleDiscard, StaleWorktree, TreeOwners, discard, discard_stale,
    prepare, run_bootstrap, stale_worktrees, tree_owners,
};
pub use scan::{
    MAX_SCAN_OBJECT_BYTES, MAX_SCAN_OBJECTS, MAX_SCAN_TOTAL_BYTES, ObjectKind, SCAN_DEADLINE,
    SecretFinding, scan_push,
};
pub use seed::{
    FILL_TIMEOUT, Filled, REGISTRY_CACHE, SeedError, SeedFill, copy_crate_seed, fill_command,
    fill_crate_seed,
};
