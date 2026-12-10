use std::time::Duration;

use time::OffsetDateTime;

/// Stall: no tool call and no change to the worktree for `limit` (`policy.stall_minutes`).
///
/// Text alone is not progress: an agent that only talks is stalled. The worktree is compared by a
/// fingerprint the supervisor computes on each poll (git status plus the contents of the files it
/// lists, so build output, which is ignored, doesn't count).
#[derive(Debug, Clone)]
pub struct StallDetector {
    limit: Duration,
    last_progress: OffsetDateTime,
    fingerprint: Option<[u8; 32]>,
}

impl StallDetector {
    pub fn new(limit: Duration, now: OffsetDateTime) -> Self {
        Self {
            limit,
            last_progress: now,
            fingerprint: None,
        }
    }

    /// A tool call, or a fresh agent process: the clock restarts.
    pub fn progress(&mut self, now: OffsetDateTime) {
        self.last_progress = now;
    }

    /// A worktree fingerprint from a poll. A different one from the last is progress (returns
    /// true); the first is the reference and is not.
    pub fn observe_fingerprint(&mut self, fingerprint: [u8; 32], now: OffsetDateTime) -> bool {
        let changed = self.fingerprint.is_some_and(|last| last != fingerprint);
        if changed {
            self.last_progress = now;
        }
        self.fingerprint = Some(fingerprint);
        changed
    }

    /// When the agent stalls if nothing happens.
    pub fn deadline(&self) -> OffsetDateTime {
        self.last_progress + self.limit
    }

    /// `Some(idle time)` once the agent has gone `limit` without progress.
    pub fn check(&self, now: OffsetDateTime) -> Option<Duration> {
        let idle = crate::clock::since(now, self.last_progress);
        (idle >= self.limit).then_some(idle)
    }
}
