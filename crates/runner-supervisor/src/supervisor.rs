//! The supervisor loop: one agent attempt, watched until it exits or a detector acts.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use savvagent_run_store::{Phase, Run, StoreError};
use savvagent_runner_agent::contract::{REPORT_FILE, RetryContext, RetryReason, resume_message};
use savvagent_runner_agent::{AgentEvent, AgentRun};
use savvagent_runner_config::RunnerConfig;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::clock::{Clock, since};
use crate::detect::{
    BudgetDetector, BudgetHit, LoopDetector, LoopHit, ScopeError, ScopePolicy, StallDetector,
    Violation,
};
use crate::ledger::Ledger;
use crate::note::{Detector, EscalationReason, TrackerNote};
use crate::source::{EventSource, Next};
use crate::worktree::{Handoff, Worktree, WorktreeError};

/// How often the worktree is polled (design §6.5: every 30 s).
pub const DEFAULT_POLL: Duration = Duration::from_secs(30);
/// How long to wait for a stopped agent's last events.
pub const DEFAULT_DRAIN: Duration = Duration::from_secs(10);

/// Timing that isn't in `runner.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupervisorSettings {
    /// The worktree poll interval (fingerprint and scope).
    pub poll: Duration,
    /// `policy.stall_minutes`.
    pub stall: Duration,
    /// How long to wait, after stopping the agent, for its process's `Exit`.
    pub drain_timeout: Duration,
}

impl SupervisorSettings {
    pub fn from_config(config: &RunnerConfig) -> Self {
        Self {
            poll: DEFAULT_POLL,
            stall: Duration::from_secs(u64::from(config.policy.stall_minutes) * 60),
            drain_timeout: DEFAULT_DRAIN,
        }
    }
}

/// How often a supervisor with a [`StopFlag`] looks at it while it waits for events.
pub const STOP_POLL: Duration = Duration::from_secs(1);

/// Asks a running attempt to stop from another thread (the slot, when its claim is lost). Cheap
/// to clone; every clone is the same flag.
#[derive(Debug, Clone, Default)]
pub struct StopFlag(Arc<AtomicBool>);

impl StopFlag {
    pub fn new() -> Self {
        Self::default()
    }

    /// Asks the attempt to stop. It stops within [`STOP_POLL`] of this.
    pub fn trip(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn is_tripped(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    /// The flag itself, for what watches it without this crate: a sandboxed command's
    /// `ExecRequest::stop_on`, which kills the sandbox once it is true.
    pub fn shared(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.0)
    }
}

/// How an attempt ended.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    /// The agent exited on its own with no scope violation left: go to verify. The worktree is
    /// left reclaimed (the runner's), ready to be staged.
    Exited { code: Option<i32> },
    /// A detector stopped the agent and a retry was taken: the run is in `retrying <n>`; start
    /// a fresh agent with `context` in its contract.
    Retry {
        context: RetryContext,
        note: TrackerNote,
    },
    /// The run is over and in `escalated`.
    Escalated { note: TrackerNote },
    /// The [`StopFlag`] tripped: the agent was asked to stop (SIGTERM), given
    /// `drain_timeout` (10 s) to exit, and killed (`killed`) if it hadn't. The phase is left as
    /// it was; the caller ends the run.
    Stopped { killed: bool },
}

/// What [`Supervisor::enforce_scope`] found: the authoritative scope check outside an attempt.
#[derive(Debug, Clone, PartialEq)]
pub enum ScopeCheck {
    /// No out-of-scope change.
    Clean,
    /// A first offence: every violating path was reverted.
    Reverted {
        /// The broken rules, in the runner's words.
        rules: Vec<&'static str>,
        /// The reverted paths: the agent's names, for a data block, never for Tracker.
        paths: Vec<String>,
        note: TrackerNote,
    },
    /// A second offence, or a tree that could not be checked or reverted: the run is in
    /// `escalated`.
    Escalated { note: TrackerNote },
}

/// What a sweep did: nothing, a first offence reverted (rules, paths), or an escalation.
enum Sweep {
    Clean,
    Reverted(Vec<&'static str>, Vec<String>),
    Escalate(Escalation),
}

/// The supervisor could not keep its record. Detector decisions never surface as errors.
#[derive(Debug, thiserror::Error)]
pub enum SupervisorError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Scope(#[from] ScopeError),
}

/// Watches one job's agent attempts (design §6.5).
///
/// Every event read is appended to the run's `events.jsonl` as it arrives, followed by a
/// `{"kind": "supervisor", ...}` record whenever the supervisor acts. Detector hits, cost and the
/// `retrying` / `escalated` phases go to `summary.json`. What it returns for Tracker is a
/// [`TrackerNote`], which can't carry the agent's text.
pub struct Supervisor {
    run: Run,
    settings: SupervisorSettings,
    scope: ScopePolicy,
    budget: BudgetDetector,
    loops: LoopDetector,
    ledger: Ledger,
    worktree: Box<dyn Worktree>,
    root: PathBuf,
    handoff: Arc<dyn Handoff>,
    clock: Arc<dyn Clock>,
    retry_context_bytes: usize,
    stop: Option<StopFlag>,
    stop_failed: Arc<AtomicBool>,
}

/// What the supervisor watches and acts through, besides the run and the config.
pub struct SupervisorParts {
    /// The agent's worktree.
    pub worktree: Box<dyn Worktree>,
    /// The worktree's root, for [`Handoff`].
    pub root: PathBuf,
    /// Moves the tree between the slot and the runner.
    pub handoff: Arc<dyn Handoff>,
    /// The only source of time.
    pub clock: Arc<dyn Clock>,
}

/// How many polls in a row may fail to read the worktree before the run is escalated: an agent
/// must not be able to switch the mid-run checks off by making its tree unreadable.
pub const MAX_POLL_FAILURES: u32 = 10;

/// How a stop went.
enum Drain {
    /// The stopped process's `Exit` was read.
    Exited,
    /// No `Exit` within the drain timeout: a late one could be mistaken for a resumed process's.
    Incomplete,
    /// `AgentRun::stop` failed.
    StopFailed(String),
}

/// State of one attempt.
struct Attempt {
    stall: StallDetector,
    next_poll: OffsetDateTime,
    /// Whether an agent process is running (one is when the attempt starts).
    running: bool,
    /// The last tool call, for the stall message: (tool, paths).
    last_call: Option<(String, Vec<String>)>,
    /// Polls in a row that couldn't read the worktree.
    poll_failures: u32,
}

/// Why an escalation was decided, with any detail for the local record.
type Escalation = (EscalationReason, String);

impl Supervisor {
    /// A supervisor for `run`, for a job that started working at `started` (the start of its
    /// wall clock). The ledger is built from the run's summary, so its retry count and spend
    /// agree with the store even when the supervisor is rebuilt mid-job.
    pub fn new(
        run: Run,
        config: &RunnerConfig,
        settings: SupervisorSettings,
        started: OffsetDateTime,
        parts: SupervisorParts,
    ) -> Result<Self, SupervisorError> {
        let summary = run.summary()?;
        let mut ledger = Ledger::new(&config.policy, &config.budget, started, summary.retries);
        if !ledger.add_cost(summary.cost_usd) {
            return Err(StoreError::InvalidValue(
                "the run's recorded cost is not a valid amount".to_owned(),
            )
            .into());
        }
        let SupervisorParts {
            worktree,
            root,
            handoff,
            clock,
        } = parts;
        Ok(Self {
            run,
            settings,
            scope: ScopePolicy::new(&config.scope)?,
            budget: BudgetDetector::new(
                config.budget.per_job_usd,
                Duration::from_secs(u64::from(config.policy.max_job_minutes) * 60),
            ),
            loops: LoopDetector::new(),
            ledger,
            worktree,
            root,
            handoff,
            clock,
            retry_context_bytes: config.budget.retry_context_bytes as usize,
            stop: None,
            stop_failed: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Stops every later attempt when `flag` trips: the agent gets SIGTERM
    /// ([`AgentRun::terminate`]), then `drain_timeout` to exit, then SIGKILL
    /// ([`AgentRun::stop`]), and the attempt returns [`Outcome::Stopped`]. While a flag is set the
    /// supervisor waits for events at most [`STOP_POLL`] at a time.
    pub fn stop_on(&mut self, flag: StopFlag) {
        self.stop = Some(flag);
    }

    /// Set once an [`AgentRun::stop`] this supervisor asked for failed: the agent process may
    /// still be running, so what it can reach (its home) must not be removed under it. The flag
    /// is shared, so a caller can keep it past the supervisor.
    pub fn stop_failed(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop_failed)
    }

    /// The job's counters.
    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    /// The job's counters, for verify and triage to take their retries and resumes from.
    pub fn ledger_mut(&mut self) -> &mut Ledger {
        &mut self.ledger
    }

    /// The loop detector's gate hook (design §6.5's second loop signal), for verify to feed with
    /// each gate run's failing test ids.
    pub fn observe_gate_failures(&mut self, failing: &[String]) -> Option<LoopHit> {
        self.loops.observe_gate_failures(failing)
    }

    /// The authoritative scope check (design §6.5) while no agent runs: for verify, and after a
    /// detector stop. It reclaims the tree, reverts every violating path and counts the offence;
    /// a second offence in the job ends the run escalated. The tree is left reclaimed (the
    /// runner's): hand it back before an agent runs on it again.
    pub fn enforce_scope(&mut self) -> Result<ScopeCheck, SupervisorError> {
        match self.sweep_scope()? {
            Sweep::Clean => Ok(ScopeCheck::Clean),
            Sweep::Reverted(rules, paths) => Ok(ScopeCheck::Reverted {
                note: TrackerNote::scope_reverted(paths.len()),
                rules,
                paths,
            }),
            Sweep::Escalate(escalation) => Ok(ScopeCheck::Escalated {
                note: self.end_escalated(escalation)?,
            }),
        }
    }

    /// Reclaims the tree, then finds and reverts every out-of-scope change, counting an offence.
    fn sweep_scope(&mut self) -> Result<Sweep, SupervisorError> {
        if let Err(err) = self.handoff.reclaim(&self.root) {
            return Ok(Sweep::Escalate((
                EscalationReason::WorktreeUnreadable,
                err.to_string(),
            )));
        }
        let found = match self.all_violations(Vec::new()) {
            Ok(found) => found,
            Err(err) => {
                return Ok(Sweep::Escalate((
                    EscalationReason::WorktreeUnreadable,
                    err.to_string(),
                )));
            }
        };
        if found.is_empty() {
            return Ok(Sweep::Clean);
        }
        let offence = self.ledger.scope_offence();
        let listing: Vec<String> = found
            .iter()
            .map(|v| format!("{} ({})", v.path, v.rule.name()))
            .collect();
        self.run.record_detector_hit(
            Detector::Scope.name(),
            &format!("offence {offence}: {}", listing.join(", ")),
            self.clock.now(),
        )?;
        for violation in &found {
            if let Err(err) = self.worktree.revert(&violation.path) {
                return Ok(Sweep::Escalate((
                    EscalationReason::RevertFailed,
                    format!("{}: {err}", violation.path),
                )));
            }
        }
        self.record_action("revert", Some(Detector::Scope), &listing.join(", "))?;
        if offence >= 2 {
            return Ok(Sweep::Escalate((
                EscalationReason::ScopeSecondOffence { files: found.len() },
                listing.join(", "),
            )));
        }
        let mut rules: Vec<&'static str> = found.iter().map(|v| v.rule.describe()).collect();
        rules.sort_unstable();
        rules.dedup();
        let paths = found.iter().map(|v| v.path.to_string()).collect();
        Ok(Sweep::Reverted(rules, paths))
    }

    /// Records an escalation decided while no agent runs, and ends the run escalated.
    fn end_escalated(
        &mut self,
        (reason, detail): Escalation,
    ) -> Result<TrackerNote, SupervisorError> {
        self.record_action("escalate", None, &detail)?;
        self.run.set_phase(Phase::Escalated, self.clock.now())?;
        Ok(TrackerNote::escalated(reason))
    }

    /// Watches the agent `agent` just started (or resumed) until it exits with nothing left to
    /// act on, a detector retries the job, or the run ends escalated. A scope violation is
    /// reverted and the agent resumed inside this call.
    pub fn run_attempt(
        &mut self,
        agent: &mut dyn AgentRun,
        source: &mut dyn EventSource,
    ) -> Result<Outcome, SupervisorError> {
        let now = self.clock.now();
        self.loops.clear_calls();
        let mut attempt = Attempt {
            stall: StallDetector::new(self.settings.stall, now),
            next_poll: now + self.settings.poll,
            running: true,
            last_call: None,
            poll_failures: 0,
        };
        loop {
            if self.stop.as_ref().is_some_and(StopFlag::is_tripped) {
                return self.stop_requested(agent, source, &mut attempt);
            }
            if let Some(outcome) = self.due_checks(agent, source, &mut attempt)? {
                return Ok(outcome);
            }
            let now = self.clock.now();
            let wake = attempt
                .next_poll
                .min(attempt.stall.deadline())
                .min(self.budget.deadline(self.ledger.started()));
            let mut wait = since(wake, now).max(Duration::from_millis(1));
            if self.stop.is_some() {
                wait = wait.min(STOP_POLL);
            }
            match source.next(agent, wait) {
                Next::Timeout => {}
                Next::Closed => {
                    if let Some(outcome) = self.on_exit(agent, source, &mut attempt, None)? {
                        return Ok(outcome);
                    }
                }
                Next::Event(event) => {
                    self.record_event(&event)?;
                    match &event {
                        AgentEvent::ToolCall {
                            tool,
                            input_digest,
                            paths,
                            command,
                            ..
                        } => {
                            attempt.stall.progress(self.clock.now());
                            attempt.last_call = Some((
                                tool.clone(),
                                paths.iter().map(|p| p.display().to_string()).collect(),
                            ));
                            if let Some(LoopHit::RepeatedCall { tool, count }) =
                                self.loops.observe_call(tool, *input_digest)
                            {
                                let mut details = format!(
                                    "You called the tool `{tool}` with the same input {count} \
                                     times in your last {} calls.",
                                    crate::detect::LOOP_WINDOW
                                );
                                if let Some(command) = command {
                                    details.push_str(&format!("\nThe command: {command}"));
                                }
                                return self.retry(
                                    agent,
                                    source,
                                    &mut attempt,
                                    Detector::Loop,
                                    "you repeated the same tool call",
                                    details,
                                );
                            }
                        }
                        AgentEvent::Usage { .. } => {}
                        AgentEvent::Exit { code, .. } => {
                            let code = *code;
                            if let Some(outcome) =
                                self.on_exit(agent, source, &mut attempt, code)?
                            {
                                return Ok(outcome);
                            }
                        }
                        AgentEvent::Text { .. } | AgentEvent::ToolResult { .. } => {}
                    }
                }
            }
        }
    }

    /// Runs whatever is due by the clock: budget, stall, then the worktree poll.
    fn due_checks(
        &mut self,
        agent: &mut dyn AgentRun,
        source: &mut dyn EventSource,
        attempt: &mut Attempt,
    ) -> Result<Option<Outcome>, SupervisorError> {
        let now = self.clock.now();
        if let Some(hit) = self
            .budget
            .check(self.ledger.cost_usd(), self.ledger.started(), now)
        {
            let detail = match hit {
                BudgetHit::Cost { spent_usd, cap_usd } => {
                    format!("spent ${spent_usd:.2} of ${cap_usd:.2}")
                }
                BudgetHit::WallClock { elapsed, cap } => {
                    format!("ran {}s of {}s", elapsed.as_secs(), cap.as_secs())
                }
            };
            self.run
                .record_detector_hit(Detector::Budget.name(), &detail, now)?;
            return self
                .escalate(
                    agent,
                    source,
                    attempt,
                    (EscalationReason::Budget(hit), detail),
                )
                .map(Some);
        }
        if let Some(idle) = attempt.stall.check(now) {
            let last = match &attempt.last_call {
                Some((tool, paths)) if paths.is_empty() => format!("a call to `{tool}`"),
                Some((tool, paths)) => format!("a call to `{tool}` on {}", paths.join(", ")),
                None => "the start of the run".to_owned(),
            };
            let details = format!(
                "No tool call and no change to the worktree for {} minutes. Your last step was \
                 {last}.",
                idle.as_secs() / 60
            );
            return self
                .retry(
                    agent,
                    source,
                    attempt,
                    Detector::Stall,
                    "you stalled",
                    details,
                )
                .map(Some);
        }
        if now >= attempt.next_poll {
            attempt.next_poll = now + self.settings.poll;
            let mut failed = false;
            match self.worktree.fingerprint() {
                Ok(fingerprint) => {
                    if attempt.stall.observe_fingerprint(fingerprint, now) {
                        self.loops.observe_edit();
                    }
                }
                Err(err) => {
                    failed = true;
                    self.record_action("poll_failed", None, &err.to_string())?;
                }
            }
            // Best effort while the agent runs: the slot owns the tree and may hide parts of it;
            // the check on exit is the authoritative one.
            match self.listed_violations() {
                Ok(found) if !found.is_empty() => {
                    return self.handle_scope(agent, source, attempt, found);
                }
                Ok(_) => {}
                Err(err) => {
                    failed = true;
                    self.record_action("scope_check_failed", None, &err.to_string())?;
                }
            }
            attempt.poll_failures = if failed { attempt.poll_failures + 1 } else { 0 };
            if attempt.poll_failures >= MAX_POLL_FAILURES {
                let detail =
                    format!("{MAX_POLL_FAILURES} polls in a row could not read the worktree");
                return self
                    .escalate(
                        agent,
                        source,
                        attempt,
                        (EscalationReason::WorktreeUnreadable, detail),
                    )
                    .map(Some);
            }
        }
        Ok(None)
    }

    /// The process exited (or the stream closed): the authoritative scope check, then verify.
    /// `None` when a scope violation was reverted and the agent resumed.
    fn on_exit(
        &mut self,
        agent: &mut dyn AgentRun,
        source: &mut dyn EventSource,
        attempt: &mut Attempt,
        code: Option<i32>,
    ) -> Result<Option<Outcome>, SupervisorError> {
        attempt.running = false;
        if let Err(err) = self.handoff.reclaim(&self.root) {
            let detail = err.to_string();
            return self
                .escalate(
                    agent,
                    source,
                    attempt,
                    (EscalationReason::WorktreeUnreadable, detail),
                )
                .map(Some);
        }
        match self.all_violations(Vec::new()) {
            Ok(found) if found.is_empty() => Ok(Some(Outcome::Exited { code })),
            Ok(found) => self.handle_scope(agent, source, attempt, found),
            Err(err) => {
                let detail = err.to_string();
                self.escalate(
                    agent,
                    source,
                    attempt,
                    (EscalationReason::WorktreeUnreadable, detail),
                )
                .map(Some)
            }
        }
    }

    /// Scope paths from git's listing only (cheap; used on polls).
    fn listed_violations(&mut self) -> Result<Vec<Violation>, WorktreeError> {
        let paths = self.worktree.changed_paths()?;
        self.classify(paths)
    }

    /// Scope paths from git's listing and the `.git` walk, plus `extra` (authoritative).
    fn all_violations(&mut self, extra: Vec<Violation>) -> Result<Vec<Violation>, WorktreeError> {
        let mut paths = self.worktree.changed_paths()?;
        paths.extend(self.worktree.nested_git_entries()?);
        let mut found = self.classify(paths)?;
        for path in self.worktree.ignored_paths()? {
            if let Some(rule) = self.scope.check_ignored(&path) {
                found.push(Violation { rule, path });
            }
        }
        found.extend(extra);
        // Nested repositories first: removing one brings back base files under it.
        found.sort();
        found.dedup_by(|a, b| a.path == b.path);
        Ok(found)
    }

    fn classify(
        &mut self,
        paths: Vec<crate::path::RepoPath>,
    ) -> Result<Vec<Violation>, WorktreeError> {
        let mut found = Vec::new();
        for path in paths {
            let worktree = &mut self.worktree;
            if let Some(rule) = self.scope.check(&path, || worktree.exists_at_base(&path))? {
                found.push(Violation { rule, path });
            }
        }
        Ok(found)
    }

    /// A scope offence: stop the agent if it runs, revert every violating path, then resume
    /// with the rules (first offence; returns `None`: keep watching) or end the run (second).
    fn handle_scope(
        &mut self,
        agent: &mut dyn AgentRun,
        source: &mut dyn EventSource,
        attempt: &mut Attempt,
        found: Vec<Violation>,
    ) -> Result<Option<Outcome>, SupervisorError> {
        if attempt.running {
            attempt.running = false;
            let detail = match self.stop_and_drain(agent, source)? {
                Drain::Exited => None,
                Drain::StopFailed(detail) => Some(detail),
                // The agent is about to be resumed: a late Exit from the stopped process would
                // read as the resumed one ending, so don't resume.
                Drain::Incomplete => Some("the stopped agent's exit was not seen".to_owned()),
            };
            if let Some(detail) = detail {
                return self
                    .escalate(
                        agent,
                        source,
                        attempt,
                        (EscalationReason::AgentControlFailed, detail),
                    )
                    .map(Some);
            }
            if let Err(err) = self.handoff.reclaim(&self.root) {
                let detail = err.to_string();
                return self
                    .escalate(
                        agent,
                        source,
                        attempt,
                        (EscalationReason::WorktreeUnreadable, detail),
                    )
                    .map(Some);
            }
        }
        // What the agent wrote between the poll and the stop belongs to the same offence.
        let found = match self.all_violations(found) {
            Ok(found) => found,
            Err(err) => {
                let detail = err.to_string();
                return self
                    .escalate(
                        agent,
                        source,
                        attempt,
                        (EscalationReason::WorktreeUnreadable, detail),
                    )
                    .map(Some);
            }
        };
        let now = self.clock.now();
        let offence = self.ledger.scope_offence();
        let listing: Vec<String> = found
            .iter()
            .map(|v| format!("{} ({})", v.path, v.rule.name()))
            .collect();
        self.run.record_detector_hit(
            Detector::Scope.name(),
            &format!("offence {offence}: {}", listing.join(", ")),
            now,
        )?;
        for violation in &found {
            if let Err(err) = self.worktree.revert(&violation.path) {
                let detail = format!("{}: {err}", violation.path);
                return self
                    .escalate(
                        agent,
                        source,
                        attempt,
                        (EscalationReason::RevertFailed, detail),
                    )
                    .map(Some);
            }
        }
        self.record_action("revert", Some(Detector::Scope), &listing.join(", "))?;
        if offence >= 2 {
            return self
                .escalate(
                    agent,
                    source,
                    attempt,
                    (
                        EscalationReason::ScopeSecondOffence { files: found.len() },
                        listing.join(", "),
                    ),
                )
                .map(Some);
        }
        if let Err(exhausted) = self.ledger.take_resume() {
            return self
                .escalate(
                    agent,
                    source,
                    attempt,
                    (EscalationReason::Exhausted(exhausted), String::new()),
                )
                .map(Some);
        }
        if let Err(err) = self.handoff.hand_over(&self.root) {
            let detail = err.to_string();
            return self
                .escalate(
                    agent,
                    source,
                    attempt,
                    (EscalationReason::AgentControlFailed, detail),
                )
                .map(Some);
        }
        let mut rules: Vec<&'static str> = found.iter().map(|v| v.rule.describe()).collect();
        rules.sort_unstable();
        rules.dedup();
        let instruction = format!(
            "The runner reverted your changes to the files listed below, because they broke \
             this repository's scope rules:\n\n- {}\n\nDon't change those files again: a second \
             out-of-scope change ends the run. Carry on with the task within scope.",
            rules.join("\n- ")
        );
        let details = found
            .iter()
            .map(|v| v.path.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        let message = resume_message(&instruction, &details, self.retry_context_bytes);
        if let Err(err) = agent.resume(&message) {
            let detail = err.to_string();
            return self
                .escalate(
                    agent,
                    source,
                    attempt,
                    (EscalationReason::AgentControlFailed, detail),
                )
                .map(Some);
        }
        self.record_action("resume", Some(Detector::Scope), "")?;
        let now = self.clock.now();
        attempt.running = true;
        attempt.stall.progress(now);
        attempt.next_poll = now + self.settings.poll;
        Ok(None)
    }

    /// Stop, and retry with `details` if a retry is left; else escalate.
    fn retry(
        &mut self,
        agent: &mut dyn AgentRun,
        source: &mut dyn EventSource,
        attempt: &mut Attempt,
        detector: Detector,
        what: &str,
        details: String,
    ) -> Result<Outcome, SupervisorError> {
        let now = self.clock.now();
        self.run
            .record_detector_hit(detector.name(), &details, now)?;
        if attempt.running {
            attempt.running = false;
            // An incomplete drain is recorded and is no reason to escalate here: a retry starts
            // a fresh agent run, which a late event of this one can't reach.
            if let Drain::StopFailed(detail) = self.stop_and_drain(agent, source)? {
                return self.escalate(
                    agent,
                    source,
                    attempt,
                    (EscalationReason::AgentControlFailed, detail),
                );
            }
        }
        // The stopped attempt's tree gets the authoritative scope check before the next attempt
        // starts on it: the polls while it ran were best effort.
        let mut details = details;
        match self.sweep_scope()? {
            Sweep::Clean => {}
            Sweep::Reverted(rules, paths) => {
                details.push_str(&format!(
                    "\nThe runner also reverted your out-of-scope changes ({}):\n{}",
                    rules.join("; "),
                    paths.join("\n")
                ));
            }
            Sweep::Escalate(escalation) => {
                return self.escalate(agent, source, attempt, escalation);
            }
        }
        // A report the stopped attempt left must not be read as the next attempt's. The tree is
        // the runner's here (the sweep reclaimed it), and unlinking never follows a symlink.
        match std::fs::remove_file(self.root.join(REPORT_FILE)) {
            Ok(()) => {}
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::IsADirectory
                ) => {}
            Err(err) => {
                return self.escalate(
                    agent,
                    source,
                    attempt,
                    (
                        EscalationReason::AgentControlFailed,
                        format!("cannot remove the stopped attempt's report.json: {err}"),
                    ),
                );
            }
        }
        if let Err(err) = self.handoff.hand_over(&self.root) {
            return self.escalate(
                agent,
                source,
                attempt,
                (EscalationReason::AgentControlFailed, err.to_string()),
            );
        }
        let n = match self.ledger.take_retry() {
            Ok(n) => n,
            Err(exhausted) => {
                return self.escalate(
                    agent,
                    source,
                    attempt,
                    (EscalationReason::Exhausted(exhausted), details),
                );
            }
        };
        self.run
            .set_phase(Phase::Retrying { attempt: n }, self.clock.now())?;
        self.record_action("retry", Some(detector), what)?;
        Ok(Outcome::Retry {
            context: RetryContext {
                attempt: n + 1,
                reason: RetryReason::DetectorStop,
                details: format!("The runner stopped you because {what}.\n{details}"),
            },
            note: TrackerNote::retry(detector, n),
        })
    }

    /// Stops the agent if it runs, and ends the run escalated.
    fn escalate(
        &mut self,
        agent: &mut dyn AgentRun,
        source: &mut dyn EventSource,
        attempt: &mut Attempt,
        (reason, detail): Escalation,
    ) -> Result<Outcome, SupervisorError> {
        if attempt.running {
            attempt.running = false;
            if let Drain::StopFailed(stop) = self.stop_and_drain(agent, source)? {
                self.record_action("stop_failed", None, &stop)?;
            }
        }
        Ok(Outcome::Escalated {
            note: self.end_escalated((reason, detail))?,
        })
    }

    /// The stop flag tripped: SIGTERM, up to `drain_timeout` for the `Exit`, then SIGKILL.
    fn stop_requested(
        &mut self,
        agent: &mut dyn AgentRun,
        source: &mut dyn EventSource,
        attempt: &mut Attempt,
    ) -> Result<Outcome, SupervisorError> {
        if !attempt.running {
            return Ok(Outcome::Stopped { killed: false });
        }
        attempt.running = false;
        let asked = agent.terminate();
        self.record_action("terminate", None, "")?;
        if let Err(err) = asked {
            self.record_action("terminate_failed", None, &err.to_string())?;
        } else if self.drain(agent, source)? {
            return Ok(Outcome::Stopped { killed: false });
        }
        if let Drain::StopFailed(detail) = self.stop_and_drain(agent, source)? {
            self.record_action("stop_failed", None, &detail)?;
        }
        Ok(Outcome::Stopped { killed: true })
    }

    /// Reads events for up to `drain_timeout`; true once the process's `Exit` (or the end of the
    /// stream) is read.
    fn drain(
        &mut self,
        agent: &mut dyn AgentRun,
        source: &mut dyn EventSource,
    ) -> Result<bool, SupervisorError> {
        let deadline = self.clock.now() + self.settings.drain_timeout;
        loop {
            let left = since(deadline, self.clock.now());
            if left.is_zero() {
                return Ok(false);
            }
            match source.next(agent, left) {
                Next::Event(event) => {
                    self.record_event(&event)?;
                    if matches!(event, AgentEvent::Exit { .. }) {
                        return Ok(true);
                    }
                }
                Next::Timeout => {}
                Next::Closed => return Ok(true),
            }
        }
    }

    /// Kills the agent's process and reads its remaining events, up to its `Exit`.
    fn stop_and_drain(
        &mut self,
        agent: &mut dyn AgentRun,
        source: &mut dyn EventSource,
    ) -> Result<Drain, SupervisorError> {
        let stopped = agent.stop();
        self.record_action("stop", None, "")?;
        if let Err(err) = stopped {
            self.stop_failed.store(true, Ordering::SeqCst);
            return Ok(Drain::StopFailed(err.to_string()));
        }
        let deadline = self.clock.now() + self.settings.drain_timeout;
        loop {
            let left = since(deadline, self.clock.now());
            if left.is_zero() {
                // AgentRun::stop is expected to return only once the process's Exit is queued.
                self.record_action("drain_incomplete", None, "")?;
                return Ok(Drain::Incomplete);
            }
            match source.next(agent, left) {
                Next::Event(event) => {
                    self.record_event(&event)?;
                    if matches!(event, AgentEvent::Exit { .. }) {
                        return Ok(Drain::Exited);
                    }
                }
                Next::Timeout => {}
                Next::Closed => return Ok(Drain::Exited),
            }
        }
    }

    /// Appends an agent event to events.jsonl and charges its cost.
    fn record_event(&mut self, event: &AgentEvent) -> Result<(), SupervisorError> {
        let value =
            serde_json::to_value(event).map_err(|err| StoreError::InvalidValue(err.to_string()))?;
        self.run.append_event(&value)?;
        if let AgentEvent::Usage {
            cost_usd: Some(usd),
            ..
        } = event
        {
            if self.ledger.add_cost(*usd) {
                self.run.add_cost(*usd, self.clock.now())?;
            } else {
                self.record_action("cost_ignored", None, "not a finite, non-negative number")?;
            }
        }
        Ok(())
    }

    /// Appends a supervisor record to events.jsonl.
    fn record_action(
        &mut self,
        action: &str,
        detector: Option<Detector>,
        detail: &str,
    ) -> Result<(), SupervisorError> {
        let at = self
            .clock
            .now()
            .format(&Rfc3339)
            .map_err(|err| StoreError::InvalidValue(err.to_string()))?;
        let mut record = serde_json::json!({
            "kind": "supervisor",
            "at": at,
            "action": action,
        });
        if let Some(detector) = detector {
            record["detector"] = detector.name().into();
        }
        if !detail.is_empty() {
            record["detail"] = detail.into();
        }
        self.run.append_event(&record)?;
        Ok(())
    }
}
