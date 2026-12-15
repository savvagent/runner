//! Slots (design §6.1, §6.9): each claimed job run end to end, and always resolved.
//!
//! A [`Runner`] registers one agent identity per slot, recovers the claims an earlier run left
//! (a job mid-run is failed `runner restarted`; one in review is watched again), then runs one
//! loop per slot: claim the next job ([`Dispatcher::next_claim`](savvagent_runner_mcp::Dispatcher)),
//! run it ([`run_job`]), repeat. A slot is busy only while the job needs it: once the PR is open
//! the slot is free and a [`ReviewTask`] watches the PR.
//!
//! Before any slot claims, and after the stale worktrees are removed, each repository's trunk is
//! fetched and its `runner.toml` read there: one that is missing or invalid is logged and the
//! repository starts paused ([`pause`]).
//!
//! Before it claims anything the runner empties every slot's home (`Workshop::sweep_homes`), so no
//! job sees what an earlier one left. An agent that could not be stopped keeps its home until
//! the next start's sweep. Once recovery is done, and still before any claim, the worktrees an
//! earlier runner left in a clone (`<store root>/<job>/wt`) for jobs the claims state no longer
//! holds are removed with their branches (`savvagent_runner_prepare::stale_worktrees`), each
//! through the workshop of the slot it was handed to (`Workshop::worktree_owner`); one whose
//! slot this runner no longer has is left whole, with a warning. A shutdown stops the reap
//! between worktrees.
//!
//! # A job's life
//!
//! 1. The run record is created (a leftover run of the same job id is moved aside to
//!    `<job>-prev<N>`) and the claim's context bundle is parsed ([`issue`]). A bundle without a
//!    key, title or acceptance checks fails the job `CONTEXT_MISSING`, with Tower's
//!    `context_error` in the error when Tower could not build the bundle.
//! 2. The blocking half (the `pipeline` module) runs on one blocking thread: prepare the worktree
//!    and baseline, then attempts of the agent under the supervisor, verify and triage after
//!    each, and deliver (push, PR, `gate.full`). It writes the run's phases and never calls
//!    Tower.
//! 3. Meanwhile the async half posts a phase note for every phase change ([`notes`]), sends the
//!    same change to Tower's job log ([`joblog`], RUN-44), and watches the claim: when the keeper
//!    reports it lost, the supervisor's stop flag trips and the agent gets SIGTERM, then SIGKILL
//!    after the drain timeout (10 s).
//! 4. Before it delivers, the blocking half asks the async half to read the job again (RUN-24,
//!    the `recheck` module): once after the agent exits (before verify) and once more right
//!    before the push. A cancel request ends the run and cancels the job; an issue changed since
//!    the claim is read again, and when its text differs the agent is resumed with it, so the
//!    work is verified against the new acceptance checks (no resume left: a person decides). A
//!    cancel requested after the last check, once the push has started, is not seen. A claim
//!    lost while a check is still being answered (the one before the push may retry an
//!    unreachable Tower for minutes) ends the check at once, and the run with it (RUN-54).
//! 5. The job's end decides what Tower is told. A job failed or escalated then uploads its failing
//!    phase's redacted output tail ([`joblog::upload_failure_tail`]), best effort.
//!
//! While a job holds its slot, the dispatcher's slot board names it, and the runner's heartbeat
//! (`Dispatcher::start_heartbeat`, started by the binary) reports it with its phase.
//!
//! # The resolution rule
//!
//! Every job ends in exactly one of these. A job is never retried by the runner, and re-pended
//! only when it did nothing wrong and nothing was pushed: a refused credential, or a paused
//! repository (only before any agent ran for the job):
//!
//! | End | Tower |
//! |---|---|
//! | Prepare failed for a cause that is the repository's or the host's (no or an invalid `runner.toml` on trunk, a failing bootstrap, a red baseline, the sandbox or toolchain setup, a trunk that cannot be fetched) | `repend_job`, and the repository is paused ([`pause`]) until its trunk moves or a back-off passes; Tower refusing it: `fail_job` as in the rows below (`GATE_FAILED` for a red baseline, else `TOOL_ERROR` `runner error: prepare`) |
//! | The model API refused the runner's credential (RUN-43) | `repend_job`, and the runner claims nothing more; Tower refusing it: `fail_job` `TOOL_ERROR` |
//! | The agent's work was delivered and the PR is merged | `await_deploy` or `close_issue`, by `watch_pr` |
//! | The PR was closed unmerged | `fail_job` `OTHER`, by `watch_pr` |
//! | A budget, scope or retry limit escalated the run | `escalate_issue`, then `fail_job` `BLOCKED_ON_HUMAN` |
//! | The agent escalated for a reason the repository allows | `escalate_issue`, then `fail_job` `BLOCKED_ON_HUMAN` |
//! | The gate failed, delivery failed | `fail_job` with the kind and a runner-built note |
//! | The runner itself failed (a prepare failure that is the job's own, such as its branch already existing; agent start, verify, deliver, a panic) | `fail_job` `TOOL_ERROR`, a fixed text |
//! | An escalation was due but Tower never took `escalate_issue` | `fail_job` `TOOL_ERROR` `runner error: escalation not delivered` (no person is waiting, so not `BLOCKED_ON_HUMAN`) |
//! | The review cannot continue (an unusable delivery record, or an hour of errors) | `fail_job` `TOOL_ERROR` `runner error: review`, the worktree removed |
//! | A review cannot be resumed after a restart | `fail_job` `TOOL_ERROR` `runner error: delivery hand-off`, the worktree removed |
//! | A cancel was requested before delivery | `cancel_job`, nothing pushed, the run marked `failed` (Tower refusing it: `fail_job` `TOOL_ERROR` `runner error: cancel not taken`) |
//! | The job could not be read at the check right before the push (refused, or unreachable for a whole claim renewal interval of retries) | `fail_job` `TOOL_ERROR` `runner error: recheck`, nothing pushed |
//! | The issue changed after the claim and no resume is left, or its text is too long to send the agent | `escalate_issue`, then `fail_job` `BLOCKED_ON_HUMAN` |
//! | The issue changed after the claim and its new context is unusable | `fail_job` `CONTEXT_MISSING` |
//! | The issue changed after the claim and its new context cannot be read | `fail_job` `TOOL_ERROR` `runner error: ticket changed` |
//! | The claim was lost | nothing: the claim is not this slot's, the run is marked `failed` |
//! | The runner is shutting down | nothing: the next start's recovery fails the job |
//!
//! Text that reaches Tower is the runner's own: a `TrackerNote`, a `VerifyNote`, a fixed string
//! of this crate, or (for `fail_job` errors of a failed delivery) deliver's redacted note. One
//! exception: a claim Tower could not build a context for fails with Tower's own `context_error`
//! in its `fail_job` error (one line, invisible characters replaced, cut to 200 characters,
//! redacted); its note keeps the runner's words. The agent's report, its transcript and the
//! detail of a tool's error stay in the run record.
//!
//! # Seams
//!
//! Repository code runs through a [`Workshop`] (the sandbox side) and the agent through an
//! `AgentAdapter`, so the end-to-end tests need no sandbox host, network or model.

mod gitq;
pub mod issue;
mod job;
pub mod joblog;
mod kinds;
pub mod notes;
pub mod pause;
mod pipeline;
mod recheck;
mod review;
mod runner;
pub mod sandbox;
pub mod seams;

pub use job::{JobEnd, JobEnv, RunnerSettings, run_job};
pub use pause::{PAUSE_INITIAL, PAUSE_MAX, PauseCause, TRUNK_POLL};
pub use review::{MAX_REVIEW_FAILURES, RETRY_WAIT, ReviewTask};
pub use runner::{CLAIM_RETRY_WAIT, Runner, RunnerError};
pub use sandbox::{EnvValue, RepoSandbox};
pub use seams::{
    ExecutorWorkshop, HomeError, PrepareInputs, RepoTools, SlotTools, TreeOwner, Workshop,
};
