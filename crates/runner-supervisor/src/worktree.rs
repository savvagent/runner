//! The supervisor's view of the agent's worktree, and who owns it while the supervisor writes.

use std::path::Path;

use crate::path::{PathError, RepoPath};

/// Why the worktree could not be read or changed. Messages never quote a path or git output:
/// both are the agent's.
#[derive(Debug, thiserror::Error)]
pub enum WorktreeError {
    /// git failed or misbehaved.
    #[error("git {action} failed: {detail}")]
    Git {
        action: &'static str,
        detail: String,
    },
    /// A filesystem operation failed (a symlink or non-directory where a directory was expected
    /// is one of these: it is never followed).
    #[error("cannot {action}: {source}")]
    Io {
        action: &'static str,
        #[source]
        source: std::io::Error,
    },
    /// git printed a path the supervisor won't act on.
    #[error(transparent)]
    Path(#[from] PathError),
    /// The change can't be reverted by the supervisor (a submodule, an oversized blob).
    #[error("cannot revert: {0}")]
    Unsupported(&'static str),
}

/// What the supervisor needs from a worktree. [`GitWorktree`](crate::GitWorktree) is the real
/// one; tests script their own.
pub trait Worktree {
    /// A digest of the tree's visible state (git status plus the contents of the files it lists),
    /// for the stall detector. Equal digests mean no visible change.
    fn fingerprint(&mut self) -> Result<[u8; 32], WorktreeError>;
    /// Every path that differs from the base commit, tracked or untracked (not ignored). A nested
    /// repository is listed as a directory entry (`sub/`).
    fn changed_paths(&mut self) -> Result<Vec<RepoPath>, WorktreeError>;
    /// Every file git ignores (`.gitignore`, which the agent controls), one path each. Scope
    /// holds them to its deny and built-in rules only: build output is ignored too, and must not
    /// count as outside `scope.allow`. Only the check on exit asks. The default lists nothing.
    fn ignored_paths(&mut self) -> Result<Vec<RepoPath>, WorktreeError> {
        Ok(Vec::new())
    }
    /// Every entry named `.git` below the root (the root's own `.git` excluded). git never lists
    /// these inside a tracked directory, so the authoritative check walks the tree for them.
    fn nested_git_entries(&mut self) -> Result<Vec<RepoPath>, WorktreeError>;
    /// Whether `path` exists in the base commit.
    fn exists_at_base(&mut self, path: &RepoPath) -> Result<bool, WorktreeError>;
    /// Puts `path` back to its state in the base commit: removed if it wasn't there, else
    /// rewritten with the base contents and mode.
    fn revert(&mut self, path: &RepoPath) -> Result<(), WorktreeError>;
}

/// A hand-off failed.
#[derive(Debug, thiserror::Error)]
#[error("cannot {action} the worktree: {detail}")]
pub struct HandoffError {
    pub action: &'static str,
    pub detail: String,
}

/// Moves the worktree between the slot and the runner. While the agent works the slot owns the
/// tree; the supervisor takes it back before an authoritative scope check or a revert, and gives
/// it back before resuming the agent.
pub trait Handoff: Send + Sync {
    fn reclaim(&self, root: &Path) -> Result<(), HandoffError>;
    fn hand_over(&self, root: &Path) -> Result<(), HandoffError>;
}

/// For a tree the runner owns throughout (tests, or an agent run without a slot user).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoHandoff;

impl Handoff for NoHandoff {
    fn reclaim(&self, _root: &Path) -> Result<(), HandoffError> {
        Ok(())
    }

    fn hand_over(&self, _root: &Path) -> Result<(), HandoffError> {
        Ok(())
    }
}

impl Handoff for savvagent_sandbox::Executor {
    fn reclaim(&self, root: &Path) -> Result<(), HandoffError> {
        self.reclaim_workspace(root).map_err(|err| HandoffError {
            action: "reclaim",
            detail: err.to_string(),
        })
    }

    fn hand_over(&self, root: &Path) -> Result<(), HandoffError> {
        self.prepare_workspace(root).map_err(|err| HandoffError {
            action: "hand over",
            detail: err.to_string(),
        })
    }
}
