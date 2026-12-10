//! Text that may leave the machine for Tracker (issue notes, escalation reasons).
//!
//! A [`TrackerNote`] can only be built from the runner's own words and numbers: never from a
//! tool name, command, path, test id or any other text the agent or the repository produced.
//! That text stays in the private run record (events.jsonl, detector hits) and, fenced as data,
//! in what the agent is told.

use std::fmt;

use crate::detect::BudgetHit;
use crate::ledger::{Counter, Exhausted};

/// Which detector acted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Detector {
    Stall,
    Loop,
    Scope,
    Budget,
}

impl Detector {
    /// The lowercase name the run store records hits under.
    pub fn name(self) -> &'static str {
        match self {
            Detector::Stall => "stall",
            Detector::Loop => "loop",
            Detector::Scope => "scope",
            Detector::Budget => "budget",
        }
    }
}

/// Why a run ended escalated.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum EscalationReason {
    /// A retry or resume past its cap.
    Exhausted(Exhausted),
    /// The budget ran out.
    Budget(BudgetHit),
    /// A second scope offence in the job; `files` is how many paths it touched.
    ScopeSecondOffence { files: usize },
    /// A scope violation could not be reverted safely.
    RevertFailed,
    /// The worktree could not be read for the authoritative scope check.
    WorktreeUnreadable,
    /// The agent could not be stopped or resumed.
    AgentControlFailed,
}

/// A one-line note fit for Tracker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackerNote(String);

impl TrackerNote {
    /// The note's text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// A detector stopped the agent and the job is being retried.
    pub fn retry(detector: Detector, attempt: u32) -> Self {
        Self(format!(
            "runner: the {} detector stopped the agent; retrying (attempt {attempt})",
            detector.name()
        ))
    }

    /// A scope violation was reverted and the agent resumed.
    pub fn scope_reverted(files: usize) -> Self {
        Self(format!(
            "runner: reverted {files} out-of-scope change(s) and resumed the agent with the rule"
        ))
    }

    /// The run ended escalated.
    pub fn escalated(reason: EscalationReason) -> Self {
        let why = match reason {
            EscalationReason::Exhausted(Exhausted {
                kind: Counter::Retries,
                cap,
            }) => format!("retries exhausted ({cap} allowed)"),
            EscalationReason::Exhausted(Exhausted {
                kind: Counter::Resumes,
                cap,
            }) => format!("resumes exhausted ({cap} allowed)"),
            EscalationReason::Budget(BudgetHit::Cost { spent_usd, cap_usd }) => {
                format!("budget exceeded: spent ${spent_usd:.2} of ${cap_usd:.2}")
            }
            EscalationReason::Budget(BudgetHit::WallClock { elapsed, cap }) => format!(
                "wall clock exceeded: {} of {} minutes",
                elapsed.as_secs() / 60,
                cap.as_secs() / 60
            ),
            EscalationReason::ScopeSecondOffence { files } => {
                format!("second out-of-scope change ({files} file(s) reverted)")
            }
            EscalationReason::RevertFailed => {
                "an out-of-scope change could not be reverted safely".to_owned()
            }
            EscalationReason::WorktreeUnreadable => {
                "the worktree could not be checked for out-of-scope changes".to_owned()
            }
            EscalationReason::AgentControlFailed => {
                "the agent could not be stopped or resumed".to_owned()
            }
        };
        Self(format!("runner: escalated: {why}"))
    }
}

impl fmt::Display for TrackerNote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
