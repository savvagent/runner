//! Delivery (design §6.8): push the verified commit, open the PR, run `gate.full` on what was
//! pushed, record the evidence, then watch the PR until it is merged or closed.
//!
//! - [`deliver`] runs once per verified attempt, synchronously, while the job holds its slot.
//!   It ends `in_review` (the slot is free), or sends the job back to the agent when the full
//!   gate is red (the fix lands on the same branch and PR), or fails or escalates.
//! - [`send_delivery`] sends what Tracker needs once the job is in review: the evidence per
//!   acceptance check, the follow-ups the agent filed, and a note. It resumes from
//!   `delivery.json` after a restart.
//! - [`watch_pr`] polls the PR every `handoff.poll_minutes` until it is merged (merge SHA as
//!   evidence, then `await_deploy` or `close_issue`), or closed unmerged (`OTHER`, "PR closed
//!   by reviewer"). With `merge = "human"` it keeps one action escalation on the issue asking a
//!   person to merge the PR (with the merge command and the check states), replaced when the
//!   PR moves or closes, and waits for it to be recorded before the issue's close.
//!
//! The runner never calls `confirm_merge_sha`: Tower confirms recorded merge SHAs itself.

pub mod body;
mod deliver;
pub mod forge;
pub mod gate;
pub mod git;
mod proc;
pub mod record;
mod send;
mod watch;

pub use deliver::{DeliverContext, DeliverStep, deliver};
pub use forge::{
    CheckReport, CheckState, Forge, ForgeError, GhCli, GhSettings, NewPr, PrRef, PrState, PrStatus,
};
pub use gate::{ExecutorFullGate, FullGate, FullGateRun};
pub use git::{GitPusher, PushError, PushRequest, Pusher, bare_git, clone_with_helper, git_output};
pub use record::{AskKind, DeliveryRecord, OpenAsk};
pub use send::send_delivery;
pub use watch::{WatchEnd, watch_pr};

/// Whether `key` is an issue key, `PROJECT-123`.
pub(crate) fn is_issue_key(key: &str) -> bool {
    key.split_once('-').is_some_and(|(project, number)| {
        (1..=16).contains(&project.len())
            && project.starts_with(|c: char| c.is_ascii_uppercase())
            && project
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            && (1..=12).contains(&number.len())
            && number.bytes().all(|b| b.is_ascii_digit())
    })
}

/// The runner's own failures while delivering (RUN-11 fails the job `TOOL_ERROR`). What the
/// agent's change caused (a red gate, a secret, a refused push) is a [`DeliverStep`], not an
/// error.
#[derive(Debug, thiserror::Error)]
pub enum DeliverError {
    #[error("run store: {0}")]
    Store(#[from] savvagent_run_store::StoreError),
    #[error("worktree: {0}")]
    Worktree(#[from] savvagent_runner_supervisor::WorktreeError),
    #[error("{0}")]
    Handoff(#[from] savvagent_runner_supervisor::HandoffError),
    #[error(transparent)]
    Push(#[from] PushError),
    #[error(transparent)]
    Forge(#[from] ForgeError),
    #[error("sandbox: {0}")]
    Sandbox(String),
    #[error("tower: {0}")]
    Mcp(#[from] savvagent_runner_mcp::McpError),
    #[error(transparent)]
    Dispatch(#[from] savvagent_runner_mcp::DispatchError),
    #[error("delivery record: {0}")]
    Record(String),
    #[error("invalid input: {0}")]
    Invalid(String),
}
