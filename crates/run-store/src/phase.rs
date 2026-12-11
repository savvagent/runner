//! A run's phases and the order they may follow each other in.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Where a run is. Serialized internally tagged, so a timeline entry reads
/// `{"phase": "retrying", "attempt": 2, "at": "..."}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum Phase {
    /// The job's claim was taken; always the first phase.
    Claimed,
    /// Worktree, bootstrap and baseline.
    Preparing,
    /// The agent's first pass, or a triage resume of the same session.
    Working,
    /// The harness runs the gates and checks the report.
    Verifying,
    /// A retry after a detector stop or a red gate: the agent's rework for attempt `attempt`
    /// (1-based). It is followed by `verifying`, never by `working`.
    Retrying {
        attempt: u32,
    },
    /// Push, PR and the full gate.
    Delivering,
    /// The PR is open and waiting for a merge.
    InReview,
    Done,
    Failed,
    Escalated,
}

impl Phase {
    /// Whether the run is over.
    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Done | Self::Failed | Self::Escalated)
    }

    /// The phase as one token for Tower (`runner_heartbeat`'s slot phase, `append_job_log`'s
    /// entry phase): the [`Display`](fmt::Display) name, with `retrying N` spelled `retrying:N`
    /// because both refuse a space. Always 1 to 32 of `a-z 0-9 _ :`, starting with a letter.
    pub fn label(&self) -> String {
        match self {
            Self::Retrying { attempt } => format!("retrying:{attempt}"),
            other => other.to_string(),
        }
    }

    /// Whether `self` may follow `prev`, given the highest retry attempt so far.
    ///
    /// The order is the design's `claimed → preparing → working → verifying → (retrying n) →
    /// delivering → in_review → done | failed | escalated`, plus the loops a run really takes:
    /// verifying goes back to working for a triage resume, and a red check while working,
    /// verifying, retrying or delivering starts the next retry. Retry attempts count up by one,
    /// so the timeline can't skip or repeat one. A refused transition is a runner bug, so the
    /// store refuses it rather than recording a timeline that never happened.
    pub fn can_follow(&self, prev: &Phase, retries_so_far: u32) -> bool {
        use Phase::*;
        if prev.is_terminal() {
            return false;
        }
        match (prev, self) {
            (_, Failed | Escalated) => true,
            (Working | Verifying | Retrying { .. } | Delivering, Retrying { attempt }) => {
                retries_so_far.checked_add(1) == Some(*attempt)
            }
            (Claimed, Preparing)
            | (Preparing, Working)
            | (Working, Verifying)
            | (Verifying, Working | Delivering)
            | (Retrying { .. }, Verifying)
            | (Delivering, InReview)
            | (InReview, Done) => true,
            _ => false,
        }
    }
}

impl fmt::Display for Phase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Claimed => "claimed",
            Self::Preparing => "preparing",
            Self::Working => "working",
            Self::Verifying => "verifying",
            Self::Retrying { attempt } => return write!(f, "retrying {attempt}"),
            Self::Delivering => "delivering",
            Self::InReview => "in_review",
            Self::Done => "done",
            Self::Failed => "failed",
            Self::Escalated => "escalated",
        };
        f.write_str(name)
    }
}

#[cfg(test)]
mod tests {
    use super::Phase::{self, *};

    const ALL: [Phase; 10] = [
        Claimed,
        Preparing,
        Working,
        Verifying,
        Retrying { attempt: 1 },
        Delivering,
        InReview,
        Done,
        Failed,
        Escalated,
    ];

    /// Every (prev, next) pair with `retries_so_far` 0, against the allowed list.
    #[test]
    fn transition_table() {
        let allowed = [
            (Claimed, Preparing),
            (Preparing, Working),
            (Working, Verifying),
            (Working, Retrying { attempt: 1 }),
            (Verifying, Working),
            (Verifying, Retrying { attempt: 1 }),
            (Verifying, Delivering),
            (Retrying { attempt: 1 }, Verifying),
            (Retrying { attempt: 1 }, Retrying { attempt: 1 }),
            (Delivering, InReview),
            (Delivering, Retrying { attempt: 1 }),
            (InReview, Done),
        ];
        for prev in ALL {
            for next in ALL {
                let expected = allowed.contains(&(prev, next))
                    || (!prev.is_terminal() && matches!(next, Failed | Escalated));
                assert_eq!(next.can_follow(&prev, 0), expected, "{prev} -> {next}");
            }
        }
    }

    #[test]
    fn retry_attempts_count_up_by_one() {
        let prev = Retrying { attempt: 2 };
        assert!(Retrying { attempt: 3 }.can_follow(&prev, 2));
        assert!(!Retrying { attempt: 2 }.can_follow(&prev, 2));
        assert!(!Retrying { attempt: 4 }.can_follow(&prev, 2));
        assert!(!Retrying { attempt: 0 }.can_follow(&Working, u32::MAX));
    }

    #[test]
    fn display() {
        assert_eq!(InReview.to_string(), "in_review");
        assert_eq!(Retrying { attempt: 2 }.to_string(), "retrying 2");
    }

    #[test]
    fn labels_are_single_tower_tokens() {
        assert_eq!(Retrying { attempt: 2 }.label(), "retrying:2");
        assert_eq!(InReview.label(), "in_review");
        for phase in ALL.into_iter().chain([Retrying { attempt: u32::MAX }]) {
            let label = phase.label();
            assert!((1..=32).contains(&label.len()), "{label}");
            assert!(
                label.starts_with(|c: char| c.is_ascii_lowercase()),
                "{label}"
            );
            assert!(
                label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_:".contains(&b)),
                "{label}"
            );
        }
    }

    #[test]
    fn serde_shape() {
        assert_eq!(
            serde_json::to_value(Retrying { attempt: 2 }).expect("serializes"),
            serde_json::json!({"phase": "retrying", "attempt": 2})
        );
        assert_eq!(
            serde_json::to_value(InReview).expect("serializes"),
            serde_json::json!({"phase": "in_review"})
        );
    }
}
