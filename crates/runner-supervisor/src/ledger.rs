//! Per-job counters: retries, resumes, spend and the job's start (design §6.5 and §6.7).

use std::time::Duration;

use savvagent_runner_config::{BudgetConfig, PolicyConfig};
use time::OffsetDateTime;

/// Which cap ran out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Counter {
    /// `policy.retries`: a fresh attempt after a detector stop, a red gate or a rejected report.
    Retries,
    /// `policy.max_resumes`: the same session continued with a new message.
    Resumes,
}

/// A retry or resume was asked for past its cap: the run ends escalated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{kind:?} exhausted (cap {cap})")]
pub struct Exhausted {
    pub kind: Counter,
    pub cap: u32,
}

/// The job's counters. Retries and resumes are counted separately, each against its own cap
/// (a resume never uses a retry). It is the one retry counter for every retry kind: verify and
/// triage take theirs from the same ledger, so `Retrying { attempt }` always follows the store's
/// count by one.
///
/// Resumes and scope offences count from zero for each ledger, so build one supervisor per job,
/// not per attempt.
#[derive(Debug, Clone)]
pub struct Ledger {
    retries_cap: u32,
    resumes_cap: u32,
    retries_used: u32,
    resumes_used: u32,
    scope_offences: u32,
    cost_usd: f64,
    cap_usd: Option<f64>,
    started: OffsetDateTime,
    max: Duration,
}

impl Ledger {
    /// A ledger for a job that started working at `started` and has used `retries_so_far`
    /// retries (the run summary's `retries`, so a ledger rebuilt mid-job agrees with the store).
    pub fn new(
        policy: &PolicyConfig,
        budget: &BudgetConfig,
        started: OffsetDateTime,
        retries_so_far: u32,
    ) -> Self {
        Self {
            retries_cap: policy.retries,
            resumes_cap: policy.max_resumes,
            retries_used: retries_so_far,
            resumes_used: 0,
            scope_offences: 0,
            cost_usd: 0.0,
            cap_usd: budget.per_job_usd,
            started,
            max: Duration::from_secs(u64::from(policy.max_job_minutes) * 60),
        }
    }

    /// Takes one retry: the attempt number it starts (1-based), or [`Exhausted`] past
    /// `policy.retries`.
    pub fn take_retry(&mut self) -> Result<u32, Exhausted> {
        if self.retries_used >= self.retries_cap {
            return Err(Exhausted {
                kind: Counter::Retries,
                cap: self.retries_cap,
            });
        }
        self.retries_used += 1;
        Ok(self.retries_used)
    }

    /// Takes one resume: how many have been used with it, or [`Exhausted`] past
    /// `policy.max_resumes`.
    pub fn take_resume(&mut self) -> Result<u32, Exhausted> {
        if self.resumes_used >= self.resumes_cap {
            return Err(Exhausted {
                kind: Counter::Resumes,
                cap: self.resumes_cap,
            });
        }
        self.resumes_used += 1;
        Ok(self.resumes_used)
    }

    /// Counts one scope offence and returns how many there have been in this job.
    pub fn scope_offence(&mut self) -> u32 {
        self.scope_offences += 1;
        self.scope_offences
    }

    /// Adds spend reported by the agent. Anything not a finite, non-negative number is ignored
    /// (returns false).
    pub fn add_cost(&mut self, usd: f64) -> bool {
        if usd.is_finite() && usd >= 0.0 {
            self.cost_usd += usd;
            true
        } else {
            false
        }
    }

    pub fn retries_used(&self) -> u32 {
        self.retries_used
    }

    pub fn resumes_used(&self) -> u32 {
        self.resumes_used
    }

    pub fn cost_usd(&self) -> f64 {
        self.cost_usd
    }

    /// When the job started working: the start of its wall clock.
    pub fn started(&self) -> OffsetDateTime {
        self.started
    }

    /// Wall clock left for the job, for the next process's timeout.
    pub fn remaining_time(&self, now: OffsetDateTime) -> Duration {
        self.max
            .saturating_sub(crate::clock::since(now, self.started))
    }

    /// Spend left for the job, for the agent's own cap; `None` when there is no cap.
    pub fn remaining_usd(&self) -> Option<f64> {
        self.cap_usd.map(|cap| (cap - self.cost_usd).max(0.0))
    }
}
