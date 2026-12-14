//! The per-clone lock: one runner step at a time changes a clone's refs and worktree records.
//!
//! Slots working jobs of the same repository share the runner's clone. `git fetch`, `git
//! worktree add`, `git worktree remove`, `git worktree prune` and `git branch -D` each take
//! git's own lock files (`<ref>.lock`, `packed-refs.lock`, `config.lock`), and git does not
//! wait for one held by another process: it fails ("cannot lock ref", "Unable to create
//! '...lock': File exists"). [`CloneLock`] serialises those steps across slots.
//!
//! It is an exclusive `flock(2)` on `savvagent-runner.lock` in the clone's git directory (the
//! common one, shared by every worktree). Each acquire opens the file anew, so two threads of
//! one runner exclude each other as two runner processes do, and the kernel drops the lock with
//! the descriptor: a runner that crashed holds nothing. Only short git steps run under it, never
//! bootstrap or a gate, and a holder is bounded by git's own timeouts, so a waiter gives up
//! after [`LOCK_TIMEOUT`] instead of hanging the slot for ever.

use std::fs::{File, OpenOptions};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::fs::{FlockOperation, flock};
use rustix::io::Errno;

use crate::error::PrepareError;
use crate::git::Git;

/// The lock file's name, in the clone's git directory.
const LOCK_FILE: &str = "savvagent-runner.lock";
/// How long an acquire waits: longer than the longest a holder's git steps can take (a fetch
/// and a checkout at their timeouts, and the short steps around them).
pub(crate) const LOCK_TIMEOUT: Duration = Duration::from_secs(25 * 60);
/// How often a waiter tries again.
const LOCK_POLL: Duration = Duration::from_millis(25);

/// The held lock on one clone; released when dropped.
#[derive(Debug)]
pub(crate) struct CloneLock {
    _file: File,
}

impl CloneLock {
    /// Waits up to [`LOCK_TIMEOUT`] for the lock on `git`'s clone.
    pub(crate) fn acquire(git: &Git) -> Result<Self, PrepareError> {
        Self::acquire_within(git, LOCK_TIMEOUT)
    }

    pub(crate) fn acquire_within(git: &Git, timeout: Duration) -> Result<Self, PrepareError> {
        let path = lock_path(git)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&path)
            .map_err(|e| PrepareError::io("open the clone's lock", e))?;
        let deadline = Instant::now() + timeout;
        loop {
            match flock(&file, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => return Ok(Self { _file: file }),
                Err(Errno::WOULDBLOCK | Errno::INTR) if Instant::now() < deadline => {
                    std::thread::sleep(LOCK_POLL);
                }
                Err(Errno::WOULDBLOCK) => {
                    return Err(PrepareError::Git {
                        action: "lock the clone",
                        detail: format!(
                            "another step held it for more than {} s",
                            timeout.as_secs()
                        ),
                    });
                }
                Err(e) => {
                    return Err(PrepareError::io("lock the clone", std::io::Error::from(e)));
                }
            }
        }
    }
}

/// `<git common dir>/savvagent-runner.lock`: the same file for the clone and every worktree.
fn lock_path(git: &Git) -> Result<PathBuf, PrepareError> {
    let out = git.run("rev-parse", ["rev-parse", "--git-common-dir"])?;
    let dir = String::from_utf8(out)
        .ok()
        .map(|s| s.trim_end_matches(['\n', '\r']).to_owned())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| PrepareError::Git {
            action: "rev-parse",
            detail: "no git directory".to_owned(),
        })?;
    let dir = Path::new(&dir);
    let dir = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        git.repo().join(dir)
    };
    Ok(dir.join(LOCK_FILE))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::tests::origin_and_clone;

    #[test]
    fn the_lock_excludes_a_second_holder_until_it_is_dropped() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (_seed, clone) = origin_and_clone(tmp.path(), &[("a", "1")]);
        let git = Git::new(&clone);
        let held = CloneLock::acquire(&git).expect("first");
        let err = CloneLock::acquire_within(&git, Duration::from_millis(100))
            .expect_err("second while the first is held");
        assert!(err.to_string().contains("held it"), "{err}");
        drop(held);
        CloneLock::acquire_within(&git, Duration::from_millis(100)).expect("after the drop");
        assert!(clone.join(".git").join(LOCK_FILE).is_file());
    }
}
