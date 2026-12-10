//! The supervisor of design §6.5: it reads a running agent's event stream, appends every event
//! to the run's `events.jsonl`, and stops, reverts, resumes, retries or escalates on four
//! detectors:
//!
//! | Detector | Signal | Action |
//! |---|---|---|
//! | Stall | no tool call and no worktree change for `policy.stall_minutes` | stop, retry |
//! | Loop | the same tool and input digest 3 times in the last 20 calls | stop, retry |
//! | Scope | a change outside `scope.allow`, inside `scope.deny`, or to a `scope.immutable` file that exists at the base | revert, resume with the rule; a second offence ends the run |
//! | Budget | cost above `budget.per_job_usd`, or wall clock above `policy.max_job_minutes` | stop, escalate |
//!
//! Retries and resumes are counted separately ([`Ledger`]) against `policy.retries` and
//! `policy.max_resumes`; asking for one past its cap ends the run `escalated`.
//! The full scope check (every path, ignored files and nested repositories included) also runs
//! after each stall or loop retry, and on demand through [`Supervisor::enforce_scope`], which
//! verify calls before it reads the agent's report.
//!
//! - [`detect`]: the detectors, pure state with no I/O.
//! - [`Supervisor`]: the loop that feeds them and acts, under an injected [`Clock`] and
//!   [`EventSource`], so tests run on virtual time.
//! - [`Worktree`] / [`GitWorktree`]: the tree's fingerprint, its diff against the base commit
//!   and the symlink-safe revert; [`Handoff`] moves the tree between slot and runner.
//!   [`GitWorktree`] also makes the runner's commits and resets for verify.
//! - [`TrackerNote`]: the only text the supervisor offers for Tracker, built from the runner's
//!   own words and numbers, never the agent's.

mod clock;
pub mod detect;
mod git;
mod ledger;
mod note;
mod path;
mod safefs;
mod source;
mod supervisor;
mod worktree;

pub use clock::{Clock, ManualClock, SystemClock};
pub use git::{CommitIdentity, DiffStat, GitWorktree};
pub use ledger::{Counter, Exhausted, Ledger};
pub use note::{Detector, EscalationReason, TrackerNote};
pub use path::{PathError, RepoPath};
pub use source::{ChannelSource, EventSource, Next, ScriptedSource, Step};
pub use supervisor::{
    DEFAULT_DRAIN, DEFAULT_POLL, MAX_POLL_FAILURES, Outcome, STOP_POLL, ScopeCheck, StopFlag,
    Supervisor, SupervisorError, SupervisorParts, SupervisorSettings,
};
pub use worktree::{Handoff, HandoffError, NoHandoff, Worktree, WorktreeError};
