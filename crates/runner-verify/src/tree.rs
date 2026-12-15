//! The worktree operations verify needs, behind a trait so the verifier can be tested without git.

use std::collections::BTreeMap;

use savvagent_runner_supervisor::{CommitIdentity, GitWorktree, RepoPath, WorktreeError};

/// One file's change between two commits.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileDiff {
    /// Added plus removed lines (a binary file counts as one).
    pub lines: u64,
}

/// The files that differ between two commits.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Diff {
    pub files: BTreeMap<RepoPath, FileDiff>,
}

impl Diff {
    /// Every changed line, across files.
    pub fn lines(&self) -> u64 {
        self.files
            .values()
            .map(|f| f.lines)
            .fold(0, u64::saturating_add)
    }
}

/// What verify does to the agent's worktree, as the runner. The tree must be reclaimed from the
/// slot first. Revisions are full commit ids.
pub trait VerifyTree {
    /// The commit the job's branch started from.
    fn base(&self) -> &str;
    /// Removes every ignored file.
    fn clean_ignored(&mut self) -> Result<(), WorktreeError>;
    /// Removes every cargo configuration git does not track (ignored or not), so only one that
    /// is in the diff can steer a gate. Called right before the tree goes to a gate.
    fn remove_untracked_cargo_config(&mut self) -> Result<(), WorktreeError>;
    /// The cargo configuration entries `commit` tracks that are not plain (a `.cargo` that is
    /// not a directory, a `.cargo/config*` that is not a regular file): through a symlink a gate
    /// would read a configuration from outside the tree.
    fn tracked_non_regular_cargo_config(
        &mut self,
        commit: &str,
    ) -> Result<Vec<RepoPath>, WorktreeError>;
    /// Commits everything as `identity`; the new commit id.
    fn commit(&mut self, identity: &CommitIdentity, message: &str)
    -> Result<String, WorktreeError>;
    /// Puts the tree back to `commit`, dropping untracked files that aren't ignored.
    fn reset_to(&mut self, commit: &str) -> Result<(), WorktreeError>;
    /// The files that differ between `from` and `to`.
    fn diff(&mut self, from: &str, to: &str) -> Result<Diff, WorktreeError>;
    /// The lines `to` adds to `path` relative to `from`.
    fn added_lines(
        &mut self,
        from: &str,
        to: &str,
        path: &RepoPath,
    ) -> Result<Vec<String>, WorktreeError>;
}

impl VerifyTree for GitWorktree {
    fn base(&self) -> &str {
        GitWorktree::base(self)
    }

    fn clean_ignored(&mut self) -> Result<(), WorktreeError> {
        GitWorktree::clean_ignored(self)
    }

    fn remove_untracked_cargo_config(&mut self) -> Result<(), WorktreeError> {
        GitWorktree::remove_untracked_cargo_config(self).map(drop)
    }

    fn tracked_non_regular_cargo_config(
        &mut self,
        commit: &str,
    ) -> Result<Vec<RepoPath>, WorktreeError> {
        GitWorktree::tracked_non_regular_cargo_config(self, commit)
    }

    fn commit(
        &mut self,
        identity: &CommitIdentity,
        message: &str,
    ) -> Result<String, WorktreeError> {
        self.commit_all(identity, message)
    }

    fn reset_to(&mut self, commit: &str) -> Result<(), WorktreeError> {
        GitWorktree::reset_to(self, commit)
    }

    fn diff(&mut self, from: &str, to: &str) -> Result<Diff, WorktreeError> {
        let files = self
            .diff_stat(from, to)?
            .into_iter()
            .map(|s| (s.path, FileDiff { lines: s.lines }))
            .collect();
        Ok(Diff { files })
    }

    fn added_lines(
        &mut self,
        from: &str,
        to: &str,
        path: &RepoPath,
    ) -> Result<Vec<String>, WorktreeError> {
        GitWorktree::added_lines(self, from, to, path)
    }
}
