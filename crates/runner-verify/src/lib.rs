//! Verify and triage (design §6.6 and §6.7): after the agent exits, the runner decides whether
//! the job is done. The agent's account of its work is never taken on trust.
//!
//! One [`Verifier::verify`] pass:
//!
//! 1. the authoritative scope check (forbidden and immutable paths), through the supervisor;
//! 2. `report.json`, read as hostile input ([`report`]), kept in the run record and removed from
//!    the tree; a missing or invalid one takes one retry, a second fails the job `OTHER`;
//! 3. ignored files removed, the tree committed as the runner;
//! 4. a follow-up being done on the branch measured: past twice `fix_allowance_lines`, the branch
//!    is reset to before it and the follow-up filed instead;
//! 5. an escalation triaged ([`triage`]): an allowed one becomes an `escalate_issue` request and
//!    `BLOCKED_ON_HUMAN`; a disallowed one a resume, and a second one fails the job `OTHER`;
//! 6. the quick gate in the slot's sandbox: failures not on the base commit retry the job with
//!    the gate's output, and feed the supervisor's loop detector;
//! 7. the diff-size guardrail (`policy.max_diff_lines`);
//! 8. evidence for every acceptance check ([`evidence`]): a passed test, a named
//!    `[evidence.commands]` entry the runner runs, or a symbol on a line the diff adds; a check
//!    without it sends the agent back once, then becomes a `SPEC_AMBIGUOUS` escalation;
//! 9. follow-ups: a small related one is done now on the branch, the rest become `file_issue`
//!    requests.
//!
//! Verify calls no Tower tool: it returns a [`Verdict`] carrying typed requests, and RUN-10/11
//! send them. Every retry and resume is taken from the supervisor's ledger, so one count covers
//! detector stops and verify's send-backs.

mod error;
pub mod evidence;
pub mod report;
pub mod sandbox;
pub mod tree;
pub mod triage;
mod verify;

pub use error::VerifyError;
pub use sandbox::{CommandRun, ExecutorSandbox, GateSandbox, SANDBOX_FAILED};
pub use tree::{Diff, FileDiff, VerifyTree};
pub use verify::{Delivery, IssueRef, Verdict, Verifier, VerifyContext, VerifyNote};
