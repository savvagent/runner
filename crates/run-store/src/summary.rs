//! `summary.json`: a run's phase timeline, cost and detector hits.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::Phase;

/// The `schema` value this version writes.
pub const SUMMARY_SCHEMA: u32 = 1;

/// The contents of a run's `summary.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Summary {
    pub schema: u32,
    pub job: String,
    pub issue: String,
    /// The phase the run is in now (the last timeline entry's).
    pub current: Phase,
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
    /// The highest retry attempt so far.
    pub retries: u32,
    pub cost_usd: f64,
    pub timeline: Vec<TimelineEntry>,
    pub detector_hits: Vec<DetectorHit>,
}

impl Summary {
    /// When the run ended, for a run in a terminal phase.
    pub fn ended_at(&self) -> Option<OffsetDateTime> {
        if self.current.is_terminal() {
            self.timeline.last().map(|entry| entry.at)
        } else {
            None
        }
    }
}

/// One phase change.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimelineEntry {
    #[serde(flatten)]
    pub phase: Phase,
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
}

/// A supervisor detector firing (stall, loop, scope, budget).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DetectorHit {
    pub detector: String,
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    pub detail: String,
}
