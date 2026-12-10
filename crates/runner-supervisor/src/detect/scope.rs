use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use savvagent_runner_config::ScopeConfig;

use crate::path::RepoPath;

/// Paths the agent may never change, whatever `runner.toml` says: the runner's own configuration
/// for the repo. (A `.git` component anywhere, and nested repositories, are refused separately.)
pub const BUILT_IN_DENY: &[&str] = &[".savvagent/**"];

/// Whether `path` is the agent's `report.json` at the worktree root, which the contract tells it
/// to write: never a scope violation, whatever `scope.allow` and `scope.deny` say, or reverting it
/// would delete every report before verify reads it. Verify reads it (refusing anything but a
/// regular file) and removes it, so it is never committed.
fn is_report(path: &RepoPath) -> bool {
    path.as_str() == savvagent_runner_agent::contract::REPORT_FILE
}

/// Which scope rule a change broke.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Rule {
    /// A nested repository (`sub/` listed by git, or an entry named `.git` below the root).
    NestedRepo,
    /// A path with a `.git` component, or under [`BUILT_IN_DENY`].
    BuiltIn,
    /// Inside a `scope.deny` glob.
    Denied,
    /// A `scope.immutable` file that exists at the base commit.
    Immutable,
    /// Outside every `scope.allow` glob.
    OutsideAllow,
}

impl Rule {
    /// The rule in the runner's words, for the agent and the run record.
    pub fn describe(self) -> &'static str {
        match self {
            Rule::NestedRepo => "nested git repositories may not be created in the worktree",
            Rule::BuiltIn => "the runner's configuration and git metadata may not be changed",
            Rule::Denied => "the path is in a directory or file this repository's scope denies",
            Rule::Immutable => {
                "the file exists on the base branch and this repository's scope makes it immutable"
            }
            Rule::OutsideAllow => "the path is outside what this repository's scope allows",
        }
    }

    /// A short lowercase name.
    pub fn name(self) -> &'static str {
        match self {
            Rule::NestedRepo => "nested_repo",
            Rule::BuiltIn => "built_in",
            Rule::Denied => "deny",
            Rule::Immutable => "immutable",
            Rule::OutsideAllow => "allow",
        }
    }
}

/// One changed path that breaks a rule.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Violation {
    pub rule: Rule,
    pub path: RepoPath,
}

/// A glob in `runner.toml` the supervisor can't compile (config validation should have caught
/// it). The glob is not quoted.
#[derive(Debug, Clone, thiserror::Error)]
#[error("scope.{list}[{index}] is not a valid glob")]
pub struct ScopeError {
    list: &'static str,
    index: usize,
}

/// Scope (design §6.5): compiled `scope.allow`, `scope.deny` and `scope.immutable`, plus the
/// built-in rules.
///
/// Globs match repo-relative paths like gitignore patterns: `*` and `?` stop at `/`, `**`
/// crosses directories, a pattern with a `/` is anchored at the root, and one without
/// (`*.pem`) matches at any depth.
#[derive(Debug, Clone)]
pub struct ScopePolicy {
    allow: GlobSet,
    deny: GlobSet,
    built_in: GlobSet,
    immutable: GlobSet,
}

fn compile(list: &'static str, globs: &[String]) -> Result<GlobSet, ScopeError> {
    let mut set = GlobSetBuilder::new();
    for (index, glob) in globs.iter().enumerate() {
        let mut add = |pattern: &str| {
            GlobBuilder::new(pattern)
                .literal_separator(true)
                .build()
                .map(|g| {
                    set.add(g);
                })
                .map_err(|_| ScopeError { list, index })
        };
        add(glob)?;
        if !glob.contains('/') {
            add(&format!("**/{glob}"))?;
        }
    }
    set.build().map_err(|_| ScopeError { list, index: 0 })
}

impl ScopePolicy {
    pub fn new(config: &ScopeConfig) -> Result<Self, ScopeError> {
        let built_in: Vec<String> = BUILT_IN_DENY.iter().map(|g| (*g).to_owned()).collect();
        Ok(Self {
            allow: compile("allow", &config.allow)?,
            deny: compile("deny", &config.deny)?,
            built_in: compile("built_in", &built_in)?,
            immutable: compile("immutable", &config.immutable)?,
        })
    }

    /// The rule an ignored file `path` breaks, if any: only the built-in rules and `scope.deny`
    /// apply, since build output is ignored too.
    pub fn check_ignored(&self, path: &RepoPath) -> Option<Rule> {
        if is_report(path) {
            return None;
        }
        let p = path.as_str();
        if path.has_git_component() || self.built_in.is_match(p) {
            return Some(Rule::BuiltIn);
        }
        if self.deny.is_match(p) {
            return Some(Rule::Denied);
        }
        None
    }

    /// The rule `path` breaks, if any, most serious first. `exists_at_base` is asked only for a
    /// path matching `scope.immutable`.
    pub fn check<E>(
        &self,
        path: &RepoPath,
        exists_at_base: impl FnOnce() -> Result<bool, E>,
    ) -> Result<Option<Rule>, E> {
        if path.is_dir_entry() || path.components().skip(1).any(|c| c == ".git") {
            return Ok(Some(Rule::NestedRepo));
        }
        if is_report(path) {
            return Ok(None);
        }
        let p = path.as_str();
        if path.has_git_component() || self.built_in.is_match(p) {
            return Ok(Some(Rule::BuiltIn));
        }
        if self.deny.is_match(p) {
            return Ok(Some(Rule::Denied));
        }
        if self.immutable.is_match(p) && exists_at_base()? {
            return Ok(Some(Rule::Immutable));
        }
        if !self.allow.is_match(p) {
            return Ok(Some(Rule::OutsideAllow));
        }
        Ok(None)
    }
}
