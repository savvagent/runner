//! `prepare` (design §6.3) and its cleanup, `discard`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use savvagent_run_store::Run;
use savvagent_runner_config::{MAX_CONFIG_BYTES, RunnerConfig};
use savvagent_sandbox::{ExecStatus, Executor};

use crate::branch::{BranchInputs, render_branch, validate_branch_name};
use crate::error::{PrepareError, clean_detail};
use crate::gate::{
    Failure, GateRun, SANDBOX_FAILED, SandboxCommand, output_log, run_quick_gate, status_text,
};
use crate::git::{Git, validate_remote};
use crate::lock::CloneLock;

/// Where `runner.toml` lives in a repository.
const CONFIG_PATH: &str = ".savvagent/runner.toml";

/// What [`prepare`] needs.
#[derive(Debug, Clone, Copy)]
pub struct PrepareRequest<'a> {
    /// The runner's own clone of the repository, with `remote` configured.
    pub repo: &'a Path,
    /// The remote to fetch, usually `origin`.
    pub remote: &'a str,
    /// The repository's default branch, usually `main`.
    pub default_branch: &'a str,
    /// Where to create the worktree (RUN-11: `<run dir>/wt`): an absolute path that doesn't
    /// exist yet, in an existing directory. The sandbox mounts it back at the same path, so the
    /// slot must be able to reach it there: a store root under the runner's home (hidden in the
    /// sandbox, its parents recreated traversable) is.
    pub worktree: &'a Path,
    /// The parts of the branch name.
    pub branch: BranchInputs<'a>,
    /// Environment, egress and exposed directories for bootstrap and the gate.
    pub command: &'a SandboxCommand,
    /// The job's run record: gate logs and `baseline.json` are written there.
    pub run: &'a Run,
}

/// A prepared job: its worktree (handed to the slot), branch, base commit, the repository's
/// `runner.toml` at that commit, and the baseline gate run.
#[derive(Debug, Clone)]
pub struct Prepared {
    pub worktree: PathBuf,
    pub branch: String,
    /// The full SHA of the base commit, fresh `<remote>/<default>`.
    pub base: String,
    pub config: RunnerConfig,
    pub baseline: GateRun,
}

impl Prepared {
    /// The quick gate's failures on the base commit: later runs aren't blamed for these.
    pub fn baseline_failures(&self) -> &BTreeSet<Failure> {
        &self.baseline.failures
    }
}

/// Prepares a job, as the crate docs describe:
///
/// 1. fetch `<remote>/<default>` and resolve the base commit;
/// 2. read `runner.toml` from the base commit's tree in git (never from a file the slot could
///    have changed);
/// 3. render and validate the branch name, and add the worktree on it at the base commit;
/// 4. hand the worktree to the slot ([`Executor::prepare_workspace`]);
/// 5. run each bootstrap command through the sandbox;
/// 6. run the quick gate on the base commit and record it as the baseline (`baseline.json`,
///    `gate-baseline-quick.log`);
/// 7. refuse with [`PrepareError::BaselineRed`] when the baseline has a [`Failure::GateExit`] or
///    more failures than `gate.baseline_red_limit`.
///
/// An error after the worktree exists removes the worktree and branch again ([`discard`]); the
/// logs and `baseline.json` stay in the run record. If that cleanup fails too, the error is
/// [`PrepareError::CleanupFailed`], naming what was left.
pub fn prepare(exec: &Executor, req: &PrepareRequest<'_>) -> Result<Prepared, PrepareError> {
    validate_remote(req.remote)?;
    validate_branch_name(req.default_branch)?;
    check_worktree_path(req.worktree)?;
    check_parent_exists(req.worktree)?;
    if std::fs::symlink_metadata(req.worktree).is_ok() {
        return Err(PrepareError::invalid("worktree path", "already exists"));
    }
    let Checkout {
        base,
        config,
        branch,
        added,
    } = checkout(&Git::new(req.repo), req)?;
    if let Err(error) = added {
        // A checkout killed partway can leave the new branch and a partial directory; the
        // branch was just shown not to exist, so both are this call's to remove. The clone's
        // lock was released first: `discard` takes it again.
        return Err(cleanup_after(exec, req, &branch, error));
    }

    // From here on the worktree and branch exist: a failure removes them again, so a caller
    // never has to know a branch name it didn't render. The run record keeps the logs.
    match prepare_worktree(exec, req, &config, &base, &branch) {
        Ok(baseline) => Ok(Prepared {
            worktree: req.worktree.to_path_buf(),
            branch,
            base,
            config,
            baseline,
        }),
        Err(error) => Err(cleanup_after(exec, req, &branch, error)),
    }
}

/// What [`checkout`] did: the base commit, its `runner.toml`, the branch it rendered and
/// whether `git worktree add` succeeded.
struct Checkout {
    base: String,
    config: RunnerConfig,
    branch: String,
    added: Result<(), PrepareError>,
}

/// Steps 1 to 3 of [`prepare`], the ones that change the clone, under its [`CloneLock`]: no
/// other slot's fetch, worktree or branch step runs on the clone meanwhile. An error before
/// `git worktree add` left nothing to undo; that step's own result is in
/// [`Checkout::added`].
fn checkout(git: &Git, req: &PrepareRequest<'_>) -> Result<Checkout, PrepareError> {
    let _lock = CloneLock::acquire(git)?;
    let base = fetch_base(git, req.remote, req.default_branch)?;
    let config = read_config(git, &base)?;

    let branch = render_branch(&config, &req.branch)?;
    git.check_branch_name(&branch)?;
    if git.has_branch(&branch)? {
        return Err(PrepareError::invalid(
            "branch name",
            format!("{branch} already exists in the runner's clone"),
        ));
    }
    let added = git.worktree_add(req.worktree, &branch, &base);
    Ok(Checkout {
        base,
        config,
        branch,
        added,
    })
}

/// Fetches `<remote>/<default_branch>` and returns the commit it is at. The caller holds the
/// clone's lock.
fn fetch_base(git: &Git, remote: &str, default_branch: &str) -> Result<String, PrepareError> {
    git.fetch(remote, default_branch)?;
    git.commit_sha(&format!("refs/remotes/{remote}/{default_branch}"))
}

/// `runner.toml` from commit `base`'s tree: [`PrepareError::Config`] when it is missing or
/// invalid.
fn read_config(git: &Git, base: &str) -> Result<RunnerConfig, PrepareError> {
    let config_bytes = git
        .read_blob(base, CONFIG_PATH, MAX_CONFIG_BYTES)?
        .ok_or_else(|| PrepareError::Config(format!("{CONFIG_PATH} is missing at {base}")))?;
    let config_text = String::from_utf8(config_bytes)
        .map_err(|_| PrepareError::Config(format!("{CONFIG_PATH} is not valid UTF-8")))?;
    // The parser's message can quote the file, which is repo text.
    RunnerConfig::from_toml_str(&config_text).map_err(|e| {
        PrepareError::Config(format!(
            "{CONFIG_PATH}: {}",
            clean_detail(&e.to_string(), 500)
        ))
    })
}

/// Fetches the trunk (`<remote>/<default_branch>`) into the runner's clone `repo`, as
/// [`prepare`]'s first step does and under the same lock, and returns the commit it is at. The
/// runner asks it to see whether a paused repository's trunk has moved.
pub fn fetch_trunk(
    repo: &Path,
    remote: &str,
    default_branch: &str,
) -> Result<String, PrepareError> {
    validate_remote(remote)?;
    validate_branch_name(default_branch)?;
    let git = Git::new(repo);
    let _lock = CloneLock::acquire(&git)?;
    fetch_base(&git, remote, default_branch)
}

/// `runner.toml` as it is at commit `base` of the clone `repo`, read and validated as
/// [`prepare`] reads it: [`PrepareError::Config`] when it is missing or invalid.
/// `base` must be a full commit id.
pub fn config_at(repo: &Path, base: &str) -> Result<RunnerConfig, PrepareError> {
    let full = matches!(base.len(), 40 | 64) && base.bytes().all(|b| b.is_ascii_hexdigit());
    if !full {
        return Err(PrepareError::invalid("base commit", "not a full commit id"));
    }
    read_config(&Git::new(repo), base)
}

/// Removes the worktree and branch `prepare` made, returning `error`, or
/// [`PrepareError::CleanupFailed`] when the removal fails too.
fn cleanup_after(
    exec: &Executor,
    req: &PrepareRequest<'_>,
    branch: &str,
    error: PrepareError,
) -> PrepareError {
    match discard(exec, req.repo, req.worktree, branch) {
        Ok(()) => error,
        Err(cleanup) => PrepareError::CleanupFailed {
            error: Box::new(error),
            cleanup: Box::new(cleanup),
            worktree: req.worktree.to_path_buf(),
            branch: branch.to_owned(),
        },
    }
}

/// Steps 4 to 7 of [`prepare`], on a worktree that exists: hand it over, bootstrap, baseline.
fn prepare_worktree(
    exec: &Executor,
    req: &PrepareRequest<'_>,
    config: &RunnerConfig,
    base: &str,
    branch: &str,
) -> Result<GateRun, PrepareError> {
    exec.prepare_workspace(req.worktree)?;

    run_bootstrap(
        exec,
        req.worktree,
        config,
        req.command,
        req.run,
        "bootstrap",
    )?;

    let baseline = run_quick_gate(exec, req.worktree, config, req.command)?;
    req.run.write_gate_output("baseline-quick", &baseline.log)?;
    let record = serde_json::to_vec_pretty(&baseline.record(base, branch))
        .map_err(|e| PrepareError::io("serialize the baseline", std::io::Error::other(e)))?;
    req.run.write_baseline(&record)?;

    let limit = config.gate.baseline_red_limit;
    let too_many = u32::try_from(baseline.failures.len()).map_or(true, |n| n > limit);
    if too_many || baseline.failures.contains(&Failure::GateExit) {
        return Err(PrepareError::BaselineRed {
            base: base.to_owned(),
            limit,
            failures: baseline.failures,
        });
    }
    Ok(baseline)
}

/// Runs `config.bootstrap` in `worktree` through the sandbox, in order, stopping at the first
/// command that fails. The tree must already be the slot's. Each command's output is stored as
/// `<log_prefix>-<index>`. All of bootstrap shares one budget, `gate.quick_timeout_minutes`, so a
/// long command list can't hold the slot for `len` times the gate timeout.
pub fn run_bootstrap(
    exec: &Executor,
    worktree: &Path,
    config: &RunnerConfig,
    command: &SandboxCommand,
    run: &Run,
    log_prefix: &str,
) -> Result<(), PrepareError> {
    let budget = Duration::from_secs(u64::from(config.gate.quick_timeout_minutes) * 60);
    let deadline = Instant::now() + budget;
    for (index, line) in config.bootstrap.iter().enumerate() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(PrepareError::Bootstrap {
                index,
                status: format!(
                    "not started: bootstrap used its {} minute budget",
                    config.gate.quick_timeout_minutes
                ),
            });
        }
        let out = exec.run(&command.shell(worktree, left, line, &[]))?;
        run.write_gate_output(&format!("{log_prefix}-{index}"), &output_log(&out))?;
        if out.status == ExecStatus::Exited(SANDBOX_FAILED) {
            return Err(PrepareError::SandboxStart);
        }
        if !out.status.success() {
            return Err(PrepareError::Bootstrap {
                index,
                status: status_text(out.status),
            });
        }
    }
    Ok(())
}

/// An absolute path with no `..`.
fn check_worktree_path(path: &Path) -> Result<(), PrepareError> {
    let clean = path.is_absolute()
        && path
            .components()
            .all(|c| !matches!(c, std::path::Component::ParentDir));
    if clean {
        Ok(())
    } else {
        Err(PrepareError::invalid(
            "worktree path",
            "must be absolute, with no `..`",
        ))
    }
}

/// The path's parent is an existing directory.
fn check_parent_exists(path: &Path) -> Result<(), PrepareError> {
    match path.parent().map(std::fs::symlink_metadata) {
        Some(Ok(meta)) if meta.is_dir() => Ok(()),
        _ => Err(PrepareError::invalid(
            "worktree path",
            "its parent must be an existing directory",
        )),
    }
}

/// Removes what [`prepare`] made: takes the worktree back from the slot (the runner can't
/// otherwise delete slot-owned files), removes it, prunes stale worktree records, and deletes
/// the local branch. `prepare` calls it itself when it fails; a caller calls it with
/// [`Prepared::worktree`] and [`Prepared::branch`] when the job ends. When the tree cannot be
/// taken back nothing else runs and that error is returned; otherwise each git step that has
/// something to undo runs and the first error is returned.
pub fn discard(
    exec: &Executor,
    repo: &Path,
    worktree: &Path,
    branch: &str,
) -> Result<(), PrepareError> {
    check_worktree_path(worktree)?;
    validate_branch_name(branch)?;
    let exists = std::fs::symlink_metadata(worktree).is_ok();
    // Taking the tree back is the sandbox's, not git's: it runs before the clone is locked.
    // A tree that could not be taken back is left whole: git would remove what the runner can
    // and stop at what it cannot, leaving half a tree.
    if exists {
        exec.reclaim_workspace(worktree)?;
    }
    remove_checkout(&Git::new(repo), worktree, exists, branch)
}

/// What [`discard_stale`] did with a tree an earlier runner left.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StaleDiscard {
    /// The tree (when it was still there), its worktree record and its branch are gone.
    Removed,
    /// After the reclaim `entry` was still not the runner's (another slot's, or a foreign
    /// user's): no git step ran, the tree is left whole.
    LeftWhole { entry: PathBuf },
    /// A shutdown was asked for during the ownership walk: no git step ran, the tree is left
    /// whole for the next start.
    Stopped,
}

/// What [`tree_owners`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TreeOwners {
    /// The root (a directory) and every entry below it are the user's.
    Wholly,
    /// This entry (the first one found) is not the user's.
    Foreign(PathBuf),
    /// `stop` asked the walk to end before it finished.
    Stopped,
}

/// Whether `root` and everything below it are `uid`'s. Symlinks are never followed; `stop` is
/// asked before each entry, so a walk of a large tree ends soon after a shutdown is asked for.
pub fn tree_owners(root: &Path, uid: u32, stop: &dyn Fn() -> bool) -> std::io::Result<TreeOwners> {
    use std::os::unix::fs::MetadataExt;
    walk_owners(root, &|_, meta| meta.uid() == uid, stop)
}

/// [`tree_owners`], with `owns` telling whether an entry is the user's.
fn walk_owners(
    root: &Path,
    owns: &dyn Fn(&Path, &std::fs::Metadata) -> bool,
    stop: &dyn Fn() -> bool,
) -> std::io::Result<TreeOwners> {
    let meta = std::fs::symlink_metadata(root)?;
    if !meta.is_dir() || !owns(root, &meta) {
        return Ok(TreeOwners::Foreign(root.to_path_buf()));
    }
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir)? {
            if stop() {
                return Ok(TreeOwners::Stopped);
            }
            let entry = entry?;
            let path = entry.path();
            // A `DirEntry`'s metadata does not follow a symlink.
            let meta = entry.metadata()?;
            if !owns(&path, &meta) {
                return Ok(TreeOwners::Foreign(path));
            }
            if meta.is_dir() {
                dirs.push(path);
            }
        }
    }
    Ok(TreeOwners::Wholly)
}

/// [`discard`] for a tree an earlier runner left, which may hold entries of more than one slot
/// (or of a foreign user): after the slot's executor takes it back, the tree is walked, and only
/// when every entry in it is the runner's do the git steps run. Otherwise (or when `stop` ends
/// the walk) nothing else runs and the tree is left whole: git would remove what the runner can
/// and stop at what it cannot, leaving half a tree.
pub fn discard_stale(
    exec: &Executor,
    repo: &Path,
    worktree: &Path,
    branch: &str,
    stop: &dyn Fn() -> bool,
) -> Result<StaleDiscard, PrepareError> {
    let runner = rustix::process::getuid().as_raw();
    discard_owned(
        repo,
        worktree,
        branch,
        |tree| Ok(exec.reclaim_workspace(tree)?),
        |tree| tree_owners(tree, runner, stop),
    )
}

/// [`discard_stale`] with the reclaim and the ownership walk given.
fn discard_owned(
    repo: &Path,
    worktree: &Path,
    branch: &str,
    reclaim: impl FnOnce(&Path) -> Result<(), PrepareError>,
    owners: impl FnOnce(&Path) -> std::io::Result<TreeOwners>,
) -> Result<StaleDiscard, PrepareError> {
    check_worktree_path(worktree)?;
    validate_branch_name(branch)?;
    let exists = std::fs::symlink_metadata(worktree).is_ok();
    if exists {
        reclaim(worktree)?;
        let found = owners(worktree).map_err(|source| PrepareError::Io {
            context: format!("read who owns what is in {}", worktree.display()),
            source,
        })?;
        match found {
            TreeOwners::Wholly => {}
            TreeOwners::Foreign(entry) => return Ok(StaleDiscard::LeftWhole { entry }),
            TreeOwners::Stopped => return Ok(StaleDiscard::Stopped),
        }
    }
    remove_checkout(&Git::new(repo), worktree, exists, branch)?;
    Ok(StaleDiscard::Removed)
}

/// The git half of [`discard`], under the clone's [`CloneLock`]: removes the worktree (when
/// `exists`), prunes stale worktree records and deletes the local branch. Each step that has
/// something to undo runs; the first error is returned.
fn remove_checkout(
    git: &Git,
    worktree: &Path,
    exists: bool,
    branch: &str,
) -> Result<(), PrepareError> {
    let _lock = CloneLock::acquire(git)?;
    let mut first: Option<PrepareError> = None;
    let mut note = |result: Result<(), PrepareError>| {
        if let Err(e) = result {
            first.get_or_insert(e);
        }
    };
    if exists {
        note(git.worktree_remove(worktree));
    }
    note(git.worktree_prune());
    match git.has_branch(branch) {
        Ok(true) => note(git.delete_branch(branch)),
        Ok(false) => {}
        Err(e) => note(Err(e)),
    }
    match first {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// A worktree a runner left in its clone: `<root>/<job>/wt`, on `branch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleWorktree {
    /// The worktree's path, as the clone records it. It may no longer exist.
    pub worktree: PathBuf,
    /// The job whose run directory holds it.
    pub job: String,
    /// The local branch checked out in it; none when it is detached (`prepare` never makes
    /// one).
    pub branch: Option<String>,
}

/// The worktrees `repo` records at `<root>/<job>/wt` (where a slot puts a job's worktree) for a
/// job `held` says the runner no longer holds: what a runner that crashed left. Read under the
/// clone's [`CloneLock`], so no other step is halfway through adding or removing one. Remove
/// each with [`discard`] (with the executor of a slot that can take the tree back).
pub fn stale_worktrees(
    repo: &Path,
    root: &Path,
    held: impl Fn(&str) -> bool,
) -> Result<Vec<StaleWorktree>, PrepareError> {
    let git = Git::new(repo);
    let listed = {
        let _lock = CloneLock::acquire(&git)?;
        git.worktree_list()?
    };
    let roots: Vec<PathBuf> = [Some(root.to_path_buf()), root.canonicalize().ok()]
        .into_iter()
        .flatten()
        .collect();
    let mut stale = Vec::new();
    for (worktree, branch) in listed {
        if worktree.file_name() != Some(std::ffi::OsStr::new("wt")) {
            continue;
        }
        let Some(run_dir) = worktree.parent() else {
            continue;
        };
        let under_root = run_dir
            .parent()
            .is_some_and(|parent| roots.iter().any(|r| r == parent));
        let Some(job) = run_dir.file_name().and_then(|j| j.to_str()) else {
            continue;
        };
        if !under_root || held(job) {
            continue;
        }
        stale.push(StaleWorktree {
            job: job.to_owned(),
            worktree,
            branch,
        });
    }
    Ok(stale)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Barrier};

    use super::*;
    use crate::git::tests::{origin_and_clone, sh_git};

    const TOML: &str = "[gate]\nquick = \"true\"\nfull = \"true\"\n";

    fn request<'a>(
        repo: &'a Path,
        worktree: &'a Path,
        issue: &'a str,
        command: &'a SandboxCommand,
        run: &'a Run,
    ) -> PrepareRequest<'a> {
        PrepareRequest {
            repo,
            remote: "origin",
            default_branch: "main",
            worktree,
            branch: BranchInputs {
                issue_type: crate::IssueType::Feature,
                issue,
                slug: "concurrent-prepare",
            },
            command,
            run,
        }
    }

    /// The trunk is fetched to its newest commit, and `runner.toml` at it is read as `prepare`
    /// reads it: a missing or invalid file is a `Config` error naming the cause.
    #[test]
    fn the_trunk_is_fetched_and_its_runner_toml_checked() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (seed, clone) = origin_and_clone(tmp.path(), &[(CONFIG_PATH, TOML)]);
        let origin = tmp.path().join("origin.git");
        let push = |seed: &Path| {
            sh_git(
                seed,
                &["push", "--quiet", origin.to_str().expect("utf8"), "main"],
            );
        };
        let first = fetch_trunk(&clone, "origin", "main").expect("fetch");
        assert!(config_at(&clone, &first).is_ok());

        std::fs::write(seed.join(CONFIG_PATH), "[gate]\nquick = 3\n").expect("write");
        sh_git(&seed, &["commit", "--quiet", "-am", "invalid"]);
        push(&seed);
        let invalid = fetch_trunk(&clone, "origin", "main").expect("fetch");
        assert_ne!(invalid, first, "the trunk moved");
        let err = config_at(&clone, &invalid).expect_err("invalid");
        assert!(matches!(err, PrepareError::Config(_)), "{err}");

        sh_git(&seed, &["rm", "--quiet", CONFIG_PATH]);
        sh_git(&seed, &["commit", "--quiet", "-m", "gone"]);
        push(&seed);
        let gone = fetch_trunk(&clone, "origin", "main").expect("fetch");
        let err = config_at(&clone, &gone).expect_err("missing");
        assert!(
            matches!(&err, PrepareError::Config(why) if why.contains("is missing at")),
            "{err}"
        );

        assert!(config_at(&clone, "--output=/tmp/x").is_err());
        assert!(fetch_trunk(&clone, "-oops", "main").is_err());
    }

    /// AC-1: slots on one clone, each looping over prepare's and discard's git steps (the
    /// fetch, the worktree add, the worktree remove, prune and `branch -D`) while `origin/main`
    /// keeps moving, so every fetch updates the same ref, never fail on one of git's lock
    /// files: the clone's lock serialises them.
    #[test]
    fn concurrent_prepare_and_discard_on_one_clone_never_fail_on_a_git_lock() {
        const SLOTS: usize = 4;
        const ROUNDS: usize = 10;
        let tmp = tempfile::tempdir().expect("tmp");
        let root = tmp.path().canonicalize().expect("canonical");
        let (seed, clone) = origin_and_clone(&root, &[(CONFIG_PATH, TOML)]);
        let origin = root.join("origin.git");
        let store = savvagent_run_store::RunStore::open(root.join("runs"));
        let barrier = Arc::new(Barrier::new(SLOTS + 1));
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        // Moves origin's `main` on and on, as other people's merges do.
        let pusher = {
            let (barrier, done) = (Arc::clone(&barrier), Arc::clone(&done));
            std::thread::spawn(move || {
                barrier.wait();
                let mut n = 0;
                while !done.load(std::sync::atomic::Ordering::Relaxed) {
                    n += 1;
                    std::fs::write(seed.join("counter"), n.to_string()).expect("write");
                    sh_git(&seed, &["add", "counter"]);
                    sh_git(&seed, &["commit", "--quiet", "-m", "next"]);
                    sh_git(
                        &seed,
                        &["push", "--quiet", origin.to_str().expect("utf8"), "main"],
                    );
                }
            })
        };
        let slots: Vec<_> = (0..SLOTS)
            .map(|slot| {
                let (clone, store, barrier) = (clone.clone(), store.clone(), Arc::clone(&barrier));
                std::thread::spawn(move || -> Result<(), String> {
                    let command = SandboxCommand::new();
                    let git = Git::new(&clone);
                    barrier.wait();
                    for round in 0..ROUNDS {
                        let job = format!("job-{slot}-{round}");
                        let issue = format!("RUN-{}", slot * 100 + round + 1);
                        let run = store
                            .create_run(&job, &issue, time::OffsetDateTime::now_utc())
                            .expect("run");
                        let worktree = run.dir().join("wt");
                        let req = request(&clone, &worktree, &issue, &command, &run);
                        let made = checkout(&git, &req).map_err(|e| e.to_string())?;
                        made.added.map_err(|e| e.to_string())?;
                        assert!(worktree.join(CONFIG_PATH).is_file());
                        remove_checkout(&git, &worktree, true, &made.branch)
                            .map_err(|e| e.to_string())?;
                        assert!(!worktree.exists());
                        assert!(!git.has_branch(&made.branch).expect("has_branch"));
                    }
                    Ok(())
                })
            })
            .collect();
        let results: Vec<_> = slots
            .into_iter()
            .map(|slot| slot.join().expect("a slot panicked"))
            .collect();
        done.store(true, std::sync::atomic::Ordering::Relaxed);
        pusher.join().expect("pusher");
        for result in results {
            result.expect("a slot failed on the shared clone");
        }
        assert!(Git::new(&clone).worktree_list().expect("list").is_empty());
    }

    /// AC-2: the worktrees under the root for jobs no longer held are found with their
    /// branches; a held job's, and one outside the root, are not.
    #[test]
    fn stale_worktrees_are_the_unheld_jobs_under_the_root() {
        let tmp = tempfile::tempdir().expect("tmp");
        let root = tmp.path().canonicalize().expect("canonical");
        let (_seed, clone) = origin_and_clone(&root, &[("a", "1")]);
        let runs = root.join("runs");
        for (dir, branch) in [
            (runs.join("job-held/wt"), "feat/RUN-1-held"),
            (runs.join("job-gone/wt"), "feat/RUN-2-gone"),
            (root.join("elsewhere/job-x/wt"), "feat/RUN-3-elsewhere"),
            (runs.join("job-odd/tree"), "feat/RUN-4-odd"),
        ] {
            std::fs::create_dir_all(dir.parent().expect("parent")).expect("dirs");
            sh_git(
                &clone,
                &[
                    "worktree",
                    "add",
                    "-q",
                    "-b",
                    branch,
                    dir.to_str().expect("utf8"),
                ],
            );
        }
        let stale = stale_worktrees(&clone, &runs, |job| job == "job-held").expect("stale");
        assert_eq!(
            stale,
            [StaleWorktree {
                worktree: runs.join("job-gone/wt"),
                job: "job-gone".to_owned(),
                branch: Some("feat/RUN-2-gone".to_owned()),
            }]
        );
        // `discard`'s git half removes it with its branch.
        let git = Git::new(&clone);
        remove_checkout(&git, &stale[0].worktree, true, "feat/RUN-2-gone").expect("remove");
        assert!(!runs.join("job-gone/wt").exists());
        assert!(!git.has_branch("feat/RUN-2-gone").expect("has_branch"));
        assert!(
            stale_worktrees(&clone, &runs, |job| job == "job-held")
                .expect("stale")
                .is_empty()
        );
    }

    /// A stale worktree at `<root>/runs/job-left/wt` of a fresh clone, on `branch`, with a few
    /// files in nested directories.
    fn left_tree(root: &Path, branch: &str) -> (PathBuf, PathBuf) {
        let (_seed, clone) = origin_and_clone(root, &[("a", "1")]);
        let wt = root.join("runs/job-left/wt");
        std::fs::create_dir_all(wt.parent().expect("parent")).expect("dirs");
        sh_git(
            &clone,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                branch,
                wt.to_str().expect("utf8"),
            ],
        );
        std::fs::create_dir_all(wt.join("one/two")).expect("dirs");
        std::fs::write(wt.join("one/slot-1.txt"), "slot 1's").expect("write");
        std::fs::write(wt.join("one/two/slot-2.txt"), "slot 2's").expect("write");
        (clone, wt)
    }

    /// The tree is whole and still checked out on its branch: no git step ran on it.
    fn assert_whole(clone: &Path, wt: &Path, branch: &str) {
        assert!(wt.join("a").is_file(), "the checkout is whole");
        assert!(wt.join("one/slot-1.txt").is_file());
        assert!(wt.join("one/two/slot-2.txt").is_file());
        let git = Git::new(clone);
        assert!(
            git.has_branch(branch).expect("has_branch"),
            "the branch is kept"
        );
        let listed = git.worktree_list().expect("list");
        assert!(
            listed.iter().any(|(path, _)| path.ends_with("job-left/wt")),
            "the worktree is still recorded: {listed:?}"
        );
    }

    /// AC-1: a tree holding entries of two slots' uids, taken back by one slot, is left whole
    /// (no git step runs) and named; once the other slot's entries are the runner's too, the
    /// same discard removes it. A foreign user's entry is never taken back: left whole too.
    #[test]
    fn a_stale_tree_of_two_owners_is_left_whole_until_wholly_the_runners() {
        use std::cell::RefCell;
        use std::collections::HashMap;

        let tmp = tempfile::tempdir().expect("tmp");
        let root = tmp.path().canonicalize().expect("canonical");
        let branch = "feat/RUN-5-two-owners";
        let (clone, wt) = left_tree(&root, branch);
        // Who owns what, by path: slot 1 (uid 1001) and slot 2 (uid 1002); all else the
        // runner's.
        let owners: RefCell<HashMap<PathBuf, u32>> = RefCell::new(HashMap::from([
            (wt.join("one/slot-1.txt"), 1001),
            (wt.join("one/two/slot-2.txt"), 1002),
        ]));
        let reclaim_as = |slot: u32| {
            let owners = &owners;
            move |_: &Path| {
                owners.borrow_mut().retain(|_, uid| *uid != slot);
                Ok(())
            }
        };
        let walk = |tree: &Path| {
            walk_owners(
                tree,
                &|path, _| !owners.borrow().contains_key(path),
                &|| false,
            )
        };

        let first = discard_owned(&clone, &wt, branch, reclaim_as(1001), walk).expect("discard");
        assert_eq!(
            first,
            StaleDiscard::LeftWhole {
                entry: wt.join("one/two/slot-2.txt")
            }
        );
        assert_whole(&clone, &wt, branch);

        // A foreign user's entry: no slot's reclaim takes it back.
        owners.borrow_mut().insert(wt.join("one/slot-1.txt"), 4242);
        let foreign = discard_owned(&clone, &wt, branch, reclaim_as(1002), walk).expect("discard");
        assert_eq!(
            foreign,
            StaleDiscard::LeftWhole {
                entry: wt.join("one/slot-1.txt")
            }
        );
        assert_whole(&clone, &wt, branch);

        owners.borrow_mut().clear();
        let last = discard_owned(&clone, &wt, branch, reclaim_as(1002), walk).expect("discard");
        assert_eq!(last, StaleDiscard::Removed);
        assert!(!wt.exists(), "removed once wholly the runner's");
        assert!(!Git::new(&clone).has_branch(branch).expect("has_branch"));
    }

    /// The real walk: a tree of the test's own uid is wholly its; to any other uid its root is
    /// foreign.
    #[test]
    fn tree_owners_reads_the_uids_without_following_symlinks() {
        let tmp = tempfile::tempdir().expect("tmp");
        let root = tmp.path().join("tree");
        std::fs::create_dir_all(root.join("d/e")).expect("dirs");
        std::fs::write(root.join("d/e/f"), "x").expect("write");
        std::os::unix::fs::symlink("/", root.join("d/up")).expect("symlink");
        let me = rustix::process::getuid().as_raw();
        assert_eq!(
            tree_owners(&root, me, &|| false).expect("walk"),
            TreeOwners::Wholly
        );
        assert_eq!(
            tree_owners(&root, me.wrapping_add(1), &|| false).expect("walk"),
            TreeOwners::Foreign(root.clone())
        );
    }

    /// AC-2: a shutdown asked for during the ownership walk of a large tree ends the walk
    /// before it finishes; no git step runs and the tree is left whole.
    #[test]
    fn a_shutdown_during_the_ownership_walk_ends_it_and_leaves_the_tree_whole() {
        use std::cell::Cell;

        const DIRS: usize = 40;
        const FILES: usize = 50;
        let tmp = tempfile::tempdir().expect("tmp");
        let root = tmp.path().canonicalize().expect("canonical");
        let branch = "feat/RUN-6-large";
        let (clone, wt) = left_tree(&root, branch);
        for d in 0..DIRS {
            let dir = wt.join(format!("big/{d}"));
            std::fs::create_dir_all(&dir).expect("dirs");
            for f in 0..FILES {
                std::fs::write(dir.join(f.to_string()), "x").expect("write");
            }
        }
        let me = rustix::process::getuid().as_raw();
        let asked = Cell::new(0usize);
        // The shutdown is asked for once the walk is 100 entries in.
        let stop = || {
            asked.set(asked.get() + 1);
            asked.get() > 100
        };

        let out = discard_owned(
            &clone,
            &wt,
            branch,
            |_| Ok(()),
            |tree| tree_owners(tree, me, &stop),
        )
        .expect("discard");

        assert_eq!(out, StaleDiscard::Stopped);
        assert_eq!(
            asked.get(),
            101,
            "the walk ended at the first check after the ask"
        );
        assert!(asked.get() < DIRS * FILES, "before the walk finished");
        assert_whole(&clone, &wt, branch);
        assert!(wt.join(format!("big/{}/{}", DIRS - 1, FILES - 1)).is_file());
    }
}
