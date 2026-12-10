//! What preparing a job can refuse or fail at, and how each maps to Tower's `FailureKind`.

use std::collections::BTreeSet;
use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::gate::Failure;

/// Why a job failed, as Tower's closed taxonomy (`fail_job`'s `failureKind`). Serialized as
/// `SCREAMING_SNAKE_CASE`, Tower's spelling. Kept here until a protocol crate (RUN-11) owns it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FailureKind {
    ContextMissing,
    ToolError,
    HallucinatedApi,
    InfiniteLoop,
    SpecAmbiguous,
    GateFailed,
    BlockedOnHuman,
    Other,
}

impl FailureKind {
    /// The wire spelling, as `fail_job` takes it.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ContextMissing => "CONTEXT_MISSING",
            Self::ToolError => "TOOL_ERROR",
            Self::HallucinatedApi => "HALLUCINATED_API",
            Self::InfiniteLoop => "INFINITE_LOOP",
            Self::SpecAmbiguous => "SPEC_AMBIGUOUS",
            Self::GateFailed => "GATE_FAILED",
            Self::BlockedOnHuman => "BLOCKED_ON_HUMAN",
            Self::Other => "OTHER",
        }
    }
}

impl fmt::Display for FailureKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The reason a red baseline gives, as design §6.3 words it.
pub const MAIN_IS_RED: &str = "main is red";

/// Why `prepare` stopped. Every variant maps to a [`FailureKind`] and a one-line reason, which
/// RUN-11 passes to `fail_job`. Messages carry names, paths, exit statuses and git's trimmed
/// stderr; never environment values or tokens (none are inputs here).
#[derive(Debug, thiserror::Error)]
pub enum PrepareError {
    /// The base commit's quick gate has more failures than `gate.baseline_red_limit`. The job
    /// must not start (design §6.3): failed `GATE_FAILED`, "main is red".
    #[error("{MAIN_IS_RED}: {} baseline failure(s) on {base} exceed gate.baseline_red_limit {limit}", failures.len())]
    BaselineRed {
        base: String,
        limit: u32,
        failures: BTreeSet<Failure>,
    },
    /// The repository's `.savvagent/runner.toml` at the base commit is missing or invalid.
    #[error("runner.toml: {0}")]
    Config(String),
    /// A bootstrap command did not succeed.
    #[error("bootstrap[{index}] did not succeed: {status}")]
    Bootstrap { index: usize, status: String },
    /// A name the caller passed (issue, slug, remote, branch) or the rendered branch is invalid.
    #[error("invalid {what}: {reason}")]
    InvalidInput { what: &'static str, reason: String },
    /// A git command failed.
    #[error("git {action} failed: {detail}")]
    Git {
        action: &'static str,
        detail: String,
    },
    /// The sandbox refused or failed to run a command.
    #[error("sandbox: {0}")]
    Sandbox(#[from] savvagent_sandbox::Error),
    /// A repo command exited 125: the sandbox itself failed to start it (its log says why). A
    /// broken host must not read as a red gate.
    #[error("the sandbox failed to start a command (exit 125); see the command's log")]
    SandboxStart,
    /// The gate's JUnit file is missing when it must exist, unsafe to read, too large or invalid.
    #[error("gate.junit {}: {reason}", path.display())]
    Junit { path: PathBuf, reason: String },
    /// Writing the run record failed.
    #[error("run store: {0}")]
    Store(#[from] savvagent_run_store::StoreError),
    /// `prepare` failed after creating the worktree, and removing it again failed too. The
    /// failure kind and reason are the original error's; the worktree and branch named here are
    /// left for [`crate::discard`].
    #[error("{error} (and cleanup failed: {cleanup}; left {} on branch {branch})", worktree.display())]
    CleanupFailed {
        error: Box<PrepareError>,
        cleanup: Box<PrepareError>,
        worktree: PathBuf,
        branch: String,
    },
    /// Another filesystem operation failed.
    #[error("{context}: {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },
}

impl PrepareError {
    /// The `failureKind` RUN-11 passes to `fail_job`.
    pub fn failure_kind(&self) -> FailureKind {
        match self {
            Self::CleanupFailed { error, .. } => error.failure_kind(),
            Self::BaselineRed { .. } => FailureKind::GateFailed,
            Self::InvalidInput { .. } => FailureKind::Other,
            Self::Bootstrap { .. }
            | Self::Config(_)
            | Self::Git { .. }
            | Self::Sandbox(_)
            | Self::SandboxStart
            | Self::Junit { .. }
            | Self::Store(_)
            | Self::Io { .. } => FailureKind::ToolError,
        }
    }

    /// The reason RUN-11 passes to `fail_job`: exactly "main is red" for a red baseline, else
    /// the error's message.
    pub fn reason(&self) -> String {
        match self {
            Self::CleanupFailed { error, .. } => error.reason(),
            Self::BaselineRed { .. } => MAIN_IS_RED.to_owned(),
            other => other.to_string(),
        }
    }

    pub(crate) fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }

    pub(crate) fn invalid(what: &'static str, reason: impl Into<String>) -> Self {
        Self::InvalidInput {
            what,
            reason: reason.into(),
        }
    }
}

/// Text from outside the runner (git's stderr, a parser's message about repo content) made fit
/// for an error message that reaches `fail_job` and logs: control characters become spaces,
/// credentials in a URL (`scheme://user:secret@host`) are masked, and the result is trimmed
/// and cut to `max` bytes.
pub(crate) fn clean_detail(text: &str, max: usize) -> String {
    let mut out: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let mut from = 0;
    while let Some(found) = out[from..].find("://") {
        let start = from + found + 3;
        let rest = &out[start..];
        let end = rest
            .find(|c: char| c == '/' || c.is_whitespace())
            .unwrap_or(rest.len());
        match rest[..end].rfind('@') {
            Some(at) => {
                out.replace_range(start..start + at, "***");
                from = start + 3 + 1;
            }
            None => from = start,
        }
    }
    let mut out = out.trim().to_owned();
    if out.len() > max {
        let mut cut = max;
        while !out.is_char_boundary(cut) {
            cut -= 1;
        }
        out.truncate(cut);
        out.push_str("...");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failure_kinds_use_towers_spelling() {
        let all = [
            (FailureKind::ContextMissing, "CONTEXT_MISSING"),
            (FailureKind::ToolError, "TOOL_ERROR"),
            (FailureKind::HallucinatedApi, "HALLUCINATED_API"),
            (FailureKind::InfiniteLoop, "INFINITE_LOOP"),
            (FailureKind::SpecAmbiguous, "SPEC_AMBIGUOUS"),
            (FailureKind::GateFailed, "GATE_FAILED"),
            (FailureKind::BlockedOnHuman, "BLOCKED_ON_HUMAN"),
            (FailureKind::Other, "OTHER"),
        ];
        for (kind, wire) in all {
            assert_eq!(kind.as_str(), wire);
            assert_eq!(
                serde_json::to_string(&kind).expect("serialize"),
                format!("\"{wire}\"")
            );
            let back: FailureKind =
                serde_json::from_str(&format!("\"{wire}\"")).expect("deserialize");
            assert_eq!(back, kind);
        }
    }

    #[test]
    fn a_red_baseline_is_gate_failed_main_is_red() {
        let err = PrepareError::BaselineRed {
            base: "abc".to_owned(),
            limit: 0,
            failures: [Failure::Test("t".to_owned())].into_iter().collect(),
        };
        assert_eq!(err.failure_kind(), FailureKind::GateFailed);
        assert_eq!(err.reason(), "main is red");
    }

    #[test]
    fn details_lose_control_characters_and_url_credentials() {
        let text = "fatal: unable to access 'https://x-access-token:ghs_secret@github.com/o/r.git/':\n\x1b[31mred\x07";
        let clean = clean_detail(text, 1000);
        assert!(!clean.contains("ghs_secret"), "{clean}");
        assert!(clean.contains("https://***@github.com/o/r.git/"), "{clean}");
        assert!(!clean.chars().any(char::is_control), "{clean}");
        assert_eq!(
            clean_detail("plain https://host/path", 1000),
            "plain https://host/path"
        );
        assert_eq!(clean_detail(&"é".repeat(10), 5), "éé...");
    }

    #[test]
    fn a_cleanup_failure_keeps_the_original_kind_and_reason() {
        let err = PrepareError::CleanupFailed {
            error: Box::new(PrepareError::BaselineRed {
                base: "abc".to_owned(),
                limit: 0,
                failures: [Failure::GateExit].into_iter().collect(),
            }),
            cleanup: Box::new(PrepareError::invalid("x", "y")),
            worktree: PathBuf::from("/w"),
            branch: "b".to_owned(),
        };
        assert_eq!(err.failure_kind(), FailureKind::GateFailed);
        assert_eq!(err.reason(), "main is red");
    }

    #[test]
    fn other_errors_are_tool_errors_or_other() {
        let git = PrepareError::Git {
            action: "fetch",
            detail: "x".to_owned(),
        };
        assert_eq!(git.failure_kind(), FailureKind::ToolError);
        assert_eq!(git.reason(), "git fetch failed: x");
        assert_eq!(
            PrepareError::invalid("slug", "bad").failure_kind(),
            FailureKind::Other
        );
    }
}
