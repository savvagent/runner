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
    let git = Git::new(req.repo);

    git.fetch(req.remote, req.default_branch)?;
    let base = git.commit_sha(&format!(
        "refs/remotes/{}/{}",
        req.remote, req.default_branch
    ))?;

    let config_bytes = git
        .read_blob(&base, CONFIG_PATH, MAX_CONFIG_BYTES)?
        .ok_or_else(|| PrepareError::Config(format!("{CONFIG_PATH} is missing at {base}")))?;
    let config_text = String::from_utf8(config_bytes)
        .map_err(|_| PrepareError::Config(format!("{CONFIG_PATH} is not valid UTF-8")))?;
    // The parser's message can quote the file, which is repo text.
    let config = RunnerConfig::from_toml_str(&config_text).map_err(|e| {
        PrepareError::Config(format!(
            "{CONFIG_PATH}: {}",
            clean_detail(&e.to_string(), 500)
        ))
    })?;

    let branch = render_branch(&config, &req.branch)?;
    git.check_branch_name(&branch)?;
    if git.has_branch(&branch)? {
        return Err(PrepareError::invalid(
            "branch name",
            format!("{branch} already exists in the runner's clone"),
        ));
    }
    if let Err(error) = git.worktree_add(req.worktree, &branch, &base) {
        // A checkout killed partway can leave the new branch and a partial directory; the
        // branch was just shown not to exist, so both are this call's to remove.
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
/// [`Prepared::worktree`] and [`Prepared::branch`] when the job ends. Each step that has
/// something to undo runs; the first error is returned.
pub fn discard(
    exec: &Executor,
    repo: &Path,
    worktree: &Path,
    branch: &str,
) -> Result<(), PrepareError> {
    check_worktree_path(worktree)?;
    validate_branch_name(branch)?;
    let git = Git::new(repo);
    let mut first: Option<PrepareError> = None;
    let mut note = |result: Result<(), PrepareError>| {
        if let Err(e) = result {
            first.get_or_insert(e);
        }
    };
    if std::fs::symlink_metadata(worktree).is_ok() {
        note(exec.reclaim_workspace(worktree).map_err(PrepareError::from));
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
