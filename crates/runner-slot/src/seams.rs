//! What a slot runs a job's repository code through, so the pipeline can be tested without a
//! sandbox host, and what a slot needs per repository.
//!
//! A [`Workshop`] is the sandbox side: prepare and discard a worktree, the gates, the tree
//! hand-off and the agent's home. [`ExecutorWorkshop`] is the real one, over the slot's
//! [`Executor`]. [`RepoTools`] is what is specific to one repository (its clone, remote, pusher
//! and forge); [`SlotTools`] what is specific to one slot (its workshop and agent adapter).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use savvagent_run_store::Run;
use savvagent_runner_agent::AgentAdapter;
use savvagent_runner_deliver::{ExecutorFullGate, Forge, FullGate, Pusher};
use savvagent_runner_prepare::{
    BranchInputs, PrepareError, PrepareRequest, Prepared, SandboxCommand, StaleDiscard,
};
use savvagent_runner_supervisor::Handoff;
use savvagent_runner_verify::{ExecutorSandbox, GateSandbox};
use savvagent_sandbox::Executor;

use crate::crate_seed::{CacheSeed, CrateSeed};
use crate::sandbox::RepoSandbox;

/// What [`Workshop::prepare`] is asked: [`PrepareRequest`], with the job's own sandbox command
/// (the workshop owns only the executor).
#[derive(Debug, Clone, Copy)]
pub struct PrepareInputs<'a> {
    /// The runner's clone of the repository.
    pub repo: &'a Path,
    pub remote: &'a str,
    pub default_branch: &'a str,
    /// Where to create the worktree: absolute, not yet existing, in an existing directory.
    pub worktree: &'a Path,
    pub branch: BranchInputs<'a>,
    /// The environment, egress and read-only directories of the bootstrap and the gate: the
    /// repository's, from [`RepoSandbox::command`](crate::RepoSandbox::command).
    pub command: &'a SandboxCommand,
    /// The job's run record.
    pub run: &'a Run,
}

/// Why a job's agent home could not be made or removed.
#[derive(Debug, thiserror::Error)]
pub enum HomeError {
    #[error("agent home: {0}")]
    Io(#[from] std::io::Error),
    #[error("agent home: {0}")]
    Sandbox(#[from] savvagent_sandbox::Error),
}

/// Whose a worktree is, to one slot (see [`Workshop::worktree_owner`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeOwner {
    /// Handed to this slot: only this slot's workshop can take it back.
    ThisSlot,
    /// Everything in it is the runner's already: nothing to take back.
    Runner,
    /// Something in it is neither this slot's nor the runner's.
    Other,
}

/// The sandbox side of a slot. Calls block: the pipeline runs on a blocking thread.
pub trait Workshop: Send + Sync {
    /// A worktree on a new branch from fresh `origin/<default>`, bootstrapped, with the quick
    /// gate run on the base commit (design §6.3).
    fn prepare(&self, req: &PrepareInputs<'_>) -> Result<Prepared, PrepareError>;
    /// Removes what [`Workshop::prepare`] made, at the end of the job. The tree is taken back
    /// from the slot first; when that fails no git step runs, so the tree is left whole.
    fn discard(&self, repo: &Path, worktree: &Path, branch: &str) -> Result<(), PrepareError>;
    /// Removes a tree an earlier runner left, through this slot: the tree is taken back, then
    /// walked, and the git steps run only when every entry in it is the runner's. A tree that is
    /// still partly another's (another slot's or a foreign user's) is left whole, as is one whose
    /// walk `stop` ended (a shutdown was asked for).
    fn discard_stale(
        &self,
        repo: &Path,
        worktree: &Path,
        branch: &str,
        stop: &dyn Fn() -> bool,
    ) -> Result<StaleDiscard, PrepareError>;
    /// Whose `worktree` (an existing tree an earlier runner left) is: this slot's when its root
    /// carries the slot's group or anything in it is the slot's uid, the runner's when
    /// everything in it is the runner's, else someone else's (another slot's). Symlinks are
    /// never followed. Only this slot's [`Workshop::discard`] can take back a tree of its own.
    /// `stop` is asked during the walk: when it says so the walk ends with an
    /// [`std::io::ErrorKind::Interrupted`] error.
    fn worktree_owner(
        &self,
        worktree: &Path,
        stop: &dyn Fn() -> bool,
    ) -> std::io::Result<TreeOwner>;
    /// Moves the worktree between the slot and the runner.
    fn handoff(&self) -> Arc<dyn Handoff>;
    /// The quick gate and evidence commands, for verify, run with `command`.
    fn gate_sandbox<'a>(&'a self, command: &'a SandboxCommand) -> Box<dyn GateSandbox + 'a>;
    /// `gate.full`, for deliver, run with `command`.
    fn full_gate<'a>(&'a self, command: &'a SandboxCommand) -> Box<dyn FullGate + 'a>;
    /// A fresh, empty agent home for `run`'s job, owned by the slot: where the agent keeps its
    /// configuration and sessions. Any leftover of an earlier job of the same id is replaced.
    fn agent_home(&self, run: &Run) -> Result<PathBuf, HomeError>;
    /// A fresh, empty directory for `run`'s job, owned by the slot, for the repository's tool
    /// caches (a `{job_cache}` variable of the host configuration). Made before the bootstrap,
    /// so it is not the agent home: the repository's commands must not seed the agent's
    /// configuration. Removed with [`Workshop::release_agent_home`]. Any leftover is replaced,
    /// at the same path: the pipeline calls it again before each gate (verify, then the full
    /// gate), so no gate reads what the agent, or the code an earlier gate ran, wrote there.
    ///
    /// With `seed` (the repository's crate seed, filled), the fresh directory gets copies of
    /// the seed's `.crate` files before the slot is handed it, so the slot owns the copies and
    /// nothing it does to them reaches the seed. A failed copy leaves it empty.
    fn job_cache(&self, run: &Run, seed: Option<&CacheSeed>) -> Result<PathBuf, HomeError>;
    /// Removes `home` (made by [`Workshop::agent_home`]) at the end of the job.
    fn release_agent_home(&self, home: &Path) -> Result<(), HomeError>;
    /// Takes back and removes everything under the slot's home: what an earlier runner (or a
    /// job whose agent could not be stopped) left. Called once per slot when the runner starts,
    /// before any claim, so no job ever sees another job's leftovers.
    fn sweep_homes(&self) -> Result<(), HomeError>;
}

/// The real [`Workshop`]: the slot's sandbox [`Executor`].
pub struct ExecutorWorkshop {
    exec: Arc<Executor>,
}

impl ExecutorWorkshop {
    /// What each repo command gets besides the executor comes with the call: it is the job's
    /// repository's.
    pub fn new(exec: Arc<Executor>) -> Self {
        Self { exec }
    }

    pub fn executor(&self) -> &Arc<Executor> {
        &self.exec
    }

    /// `name` under the slot's home, owned by the slot; any leftover is replaced. Empty, or
    /// holding copies of `seed`'s crates, made by the runner before the directory and all in it
    /// are handed to the slot.
    fn fresh_slot_dir(&self, name: &str, seed: Option<&CacheSeed>) -> Result<PathBuf, HomeError> {
        let dir = self.exec.config().slot_home.join(name);
        if std::fs::symlink_metadata(&dir).is_ok() {
            self.release_agent_home(&dir)?;
        }
        std::fs::create_dir_all(&dir)?;
        if let Some(seed) = seed {
            seed.fill(&dir);
        }
        self.exec.prepare_home(&dir)?;
        Ok(dir)
    }
}

impl Workshop for ExecutorWorkshop {
    fn prepare(&self, req: &PrepareInputs<'_>) -> Result<Prepared, PrepareError> {
        savvagent_runner_prepare::prepare(
            &self.exec,
            &PrepareRequest {
                repo: req.repo,
                remote: req.remote,
                default_branch: req.default_branch,
                worktree: req.worktree,
                branch: req.branch,
                command: req.command,
                run: req.run,
            },
        )
    }

    fn discard(&self, repo: &Path, worktree: &Path, branch: &str) -> Result<(), PrepareError> {
        savvagent_runner_prepare::discard(&self.exec, repo, worktree, branch)
    }

    fn discard_stale(
        &self,
        repo: &Path,
        worktree: &Path,
        branch: &str,
        stop: &dyn Fn() -> bool,
    ) -> Result<StaleDiscard, PrepareError> {
        savvagent_runner_prepare::discard_stale(&self.exec, repo, worktree, branch, stop)
    }

    /// The root's owner and group, then every entry below it (directories the runner owns are
    /// entered; symlinks and other users' directories are not). The first entry of the slot's
    /// uid settles it.
    fn worktree_owner(
        &self,
        worktree: &Path,
        stop: &dyn Fn() -> bool,
    ) -> std::io::Result<TreeOwner> {
        use std::os::unix::fs::MetadataExt;
        let slot = self.exec.config().slot;
        let runner = rustix::process::getuid().as_raw();
        let root = std::fs::symlink_metadata(worktree)?;
        if root.uid() == slot.uid || root.gid() == slot.gid {
            return Ok(TreeOwner::ThisSlot);
        }
        if root.uid() != runner || !root.is_dir() {
            return Ok(TreeOwner::Other);
        }
        let mut other = false;
        let mut dirs = vec![worktree.to_path_buf()];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir)? {
                if stop() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "a shutdown ended the ownership walk",
                    ));
                }
                let entry = entry?;
                // A `DirEntry`'s metadata does not follow a symlink.
                let meta = entry.metadata()?;
                if meta.uid() == slot.uid {
                    return Ok(TreeOwner::ThisSlot);
                }
                if meta.uid() != runner {
                    other = true;
                } else if meta.is_dir() {
                    dirs.push(entry.path());
                }
            }
        }
        Ok(if other {
            TreeOwner::Other
        } else {
            TreeOwner::Runner
        })
    }

    fn handoff(&self) -> Arc<dyn Handoff> {
        self.exec.clone()
    }

    fn gate_sandbox<'a>(&'a self, command: &'a SandboxCommand) -> Box<dyn GateSandbox + 'a> {
        Box::new(ExecutorSandbox {
            exec: &self.exec,
            command,
        })
    }

    fn full_gate<'a>(&'a self, command: &'a SandboxCommand) -> Box<dyn FullGate + 'a> {
        Box::new(ExecutorFullGate {
            exec: &self.exec,
            command,
        })
    }

    /// `<slot home>/<job>`, handed to the slot: under the slot's home, so the sandbox sees it.
    fn agent_home(&self, run: &Run) -> Result<PathBuf, HomeError> {
        self.fresh_slot_dir(run.job(), None)
    }

    /// `<job>.cache`: a job id is `[A-Za-z0-9][A-Za-z0-9_-]*`, so it never names an agent home.
    fn job_cache(&self, run: &Run, seed: Option<&CacheSeed>) -> Result<PathBuf, HomeError> {
        self.fresh_slot_dir(&format!("{}.cache", run.job()), seed)
    }

    fn release_agent_home(&self, home: &Path) -> Result<(), HomeError> {
        if std::fs::symlink_metadata(home).is_err() {
            return Ok(());
        }
        self.exec.reclaim_home(home)?;
        std::fs::remove_dir_all(home)?;
        Ok(())
    }

    /// Every entry of the slot's home goes: a directory is reclaimed from the slot's uid first,
    /// anything else (a stray file or symlink, never followed) is unlinked. Every entry is
    /// tried; the first failure is returned after the rest.
    fn sweep_homes(&self) -> Result<(), HomeError> {
        let entries = match std::fs::read_dir(&self.exec.config().slot_home) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(err.into()),
        };
        let mut first: Option<HomeError> = None;
        for entry in entries {
            let swept = entry.map_err(HomeError::from).and_then(|entry| {
                let path = entry.path();
                if entry.file_type()?.is_dir() {
                    self.release_agent_home(&path)
                } else {
                    std::fs::remove_file(&path).map_err(HomeError::from)
                }
            });
            if let Err(err) = swept {
                first.get_or_insert(err);
            }
        }
        first.map_or(Ok(()), Err)
    }
}

/// The repository `slug` names among `repos`: the one with that slug, else the only one
/// configured (a claim recovered from an older state file has no slug).
pub(crate) fn find_repo<'a>(repos: &'a [RepoTools], slug: Option<&str>) -> Option<&'a RepoTools> {
    match slug {
        Some(slug) => repos.iter().find(|r| r.slug == slug),
        None if repos.len() == 1 => repos.first(),
        None => None,
    }
}

/// What is specific to one repository the runner takes work from.
#[derive(Clone)]
pub struct RepoTools {
    /// The slug the repository is registered under in Tower.
    pub slug: String,
    /// The runner's own clone.
    pub clone: PathBuf,
    /// The remote of the clone to fetch from and push to, usually `origin`.
    pub remote: String,
    /// The trunk, usually `main`.
    pub default_branch: String,
    pub pusher: Arc<dyn Pusher>,
    pub forge: Arc<dyn Forge>,
    /// Egress, read-only directories and variables for every command of this repository's jobs
    /// (bootstrap, gates, evidence and the agent), from the operator's host configuration.
    pub sandbox: RepoSandbox,
    /// The repository's crate seed, when the host configuration opts it in (off by default).
    pub crate_seed: Option<CrateSeed>,
}

impl std::fmt::Debug for RepoTools {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RepoTools")
            .field("slug", &self.slug)
            .field("clone", &self.clone)
            .field("remote", &self.remote)
            .field("default_branch", &self.default_branch)
            .field("sandbox", &self.sandbox)
            .field("crate_seed", &self.crate_seed)
            .finish_non_exhaustive()
    }
}

/// What is specific to one slot: its sandbox and its agent.
#[derive(Clone)]
pub struct SlotTools {
    pub workshop: Arc<dyn Workshop>,
    pub adapter: Arc<dyn AgentAdapter>,
}

impl std::fmt::Debug for SlotTools {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlotTools")
            .field("adapter", &self.adapter.id())
            .finish_non_exhaustive()
    }
}
