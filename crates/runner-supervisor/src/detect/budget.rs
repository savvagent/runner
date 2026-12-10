use std::time::Duration;

use time::OffsetDateTime;

/// What the budget detector found.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum BudgetHit {
    /// The job's spend passed `budget.per_job_usd`.
    Cost { spent_usd: f64, cap_usd: f64 },
    /// The job has run longer than `policy.max_job_minutes`, across every process, resume and
    /// retry.
    WallClock { elapsed: Duration, cap: Duration },
}

/// Budget: the job's total cost and total wall clock (design §6.5). Both are per job, not per
/// process: the clock starts when the job starts working and keeps running through resumes and
/// retries (the "total deadline across resumes" RUN-7 left here).
///
/// Cost is only known when an agent process ends (its `Usage` event), so a process that overruns
/// is caught at its end; the wall clock bounds it meanwhile, and the orchestrator can pass
/// [`Ledger::remaining_usd`](crate::Ledger::remaining_usd) to the agent's own cap.
#[derive(Debug, Clone, Copy)]
pub struct BudgetDetector {
    cap_usd: Option<f64>,
    max: Duration,
}

impl BudgetDetector {
    pub fn new(cap_usd: Option<f64>, max: Duration) -> Self {
        Self { cap_usd, max }
    }

    /// When the wall clock runs out for a job started at `started`.
    pub fn deadline(&self, started: OffsetDateTime) -> OffsetDateTime {
        started + self.max
    }

    /// Cost first (it is the harder limit), then the wall clock. Spending exactly the cap is
    /// within it; the clock is out once it reaches the limit.
    pub fn check(
        &self,
        spent_usd: f64,
        started: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Option<BudgetHit> {
        if let Some(cap_usd) = self.cap_usd {
            if spent_usd > cap_usd {
                return Some(BudgetHit::Cost { spent_usd, cap_usd });
            }
        }
        let elapsed = crate::clock::since(now, started);
        (elapsed >= self.max).then_some(BudgetHit::WallClock {
            elapsed,
            cap: self.max,
        })
    }
}
