//! A repository's crate seed (the host configuration's `crate_seed = true`): `.crate` files the
//! runner fills from the base commit's `Cargo.lock`, outside the sandbox, and copies into every
//! fresh job cache (the first and each reset before a gate), so gates do not download every
//! crate again. The seed is the runner's alone: it lives outside every slot's home, is never
//! exposed to a sandboxed command, and nothing is ever copied from a job cache or a worktree
//! into it ([`savvagent_runner_prepare::fill_crate_seed`],
//! [`savvagent_runner_prepare::copy_crate_seed`]).

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use savvagent_runner_prepare::{Filled, SeedFill, copy_crate_seed, fill_crate_seed};

/// A repository's seed and the `cargo` that fills it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrateSeed {
    /// The seed directory, the runner's (`<state>/crate-seeds/<slug>`).
    pub dir: PathBuf,
    /// The `cargo` the runner runs to fill it.
    pub cargo: PathBuf,
    /// `PATH` for that cargo.
    pub path: OsString,
}

/// What a fresh job cache is pre-filled from: a filled seed, and where the job's `CARGO_HOME`
/// is inside the job cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheSeed {
    /// The seed directory.
    pub seed: PathBuf,
    /// The job's `CARGO_HOME`, relative to the job cache.
    pub cargo_home: PathBuf,
}

impl CacheSeed {
    /// Copies the seed's `.crate` files into `job_cache`, a directory the runner has just made
    /// and not yet handed to the slot (which then owns the copies). A failed copy is a warning:
    /// whatever it copied goes, and the job goes on with an empty cache.
    pub fn fill(&self, job_cache: &Path) {
        match copy_crate_seed(&self.seed, &job_cache.join(&self.cargo_home)) {
            Ok(copied) => {
                tracing::debug!(copied, cache = %job_cache.display(), "seeded the job's cache");
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "could not copy the crate seed; the job's cache starts empty"
                );
                if let Err(err) = empty_dir(job_cache) {
                    tracing::warn!(error = %err, "could not empty the job's cache");
                }
            }
        }
    }
}

/// Removes everything in `dir`, never following a symlink.
fn empty_dir(dir: &Path) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            std::fs::remove_dir_all(entry.path())?;
        } else {
            std::fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

/// Fills `seed` for a job of the repository whose clone is `repo` (its `remote` and
/// `default_branch` name the base commit), when the base commit's `Cargo.lock` changed since the
/// last fill. What the job's caches are seeded from, or `None` (a warning logged) when the
/// fill failed, the base has no `Cargo.lock`, or the job's `CARGO_HOME` is not in its cache.
pub fn refill(
    seed: &CrateSeed,
    repo: &Path,
    remote: &str,
    default_branch: &str,
    cargo_home: Option<PathBuf>,
    job: &str,
) -> Option<CacheSeed> {
    let Some(cargo_home) = cargo_home else {
        tracing::warn!(
            job,
            "CARGO_HOME is not in the job's cache; the crate seed is not used"
        );
        return None;
    };
    let filled = fill_crate_seed(&SeedFill {
        repo,
        remote,
        default_branch,
        seed: &seed.dir,
        cargo: &seed.cargo,
        path: &seed.path,
    });
    match filled {
        Ok(Filled::Refreshed { base }) => {
            tracing::info!(job, %base, "filled the crate seed");
        }
        Ok(Filled::UpToDate { base }) => {
            tracing::debug!(job, %base, "the crate seed is up to date");
        }
        Ok(Filled::NoLockfile { base }) => {
            tracing::debug!(job, %base, "no Cargo.lock at the base commit; nothing to seed");
            return None;
        }
        Err(err) => {
            tracing::warn!(job, error = %err, "could not fill the crate seed; the job's cache starts empty");
            return None;
        }
    }
    Some(CacheSeed {
        seed: seed.dir.clone(),
        cargo_home,
    })
}
