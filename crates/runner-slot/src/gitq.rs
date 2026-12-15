//! Read-only questions the runner asks git about its own clone, as the runner: a bare
//! environment (no system or user configuration, no hooks, no replace refs or grafts, which a
//! clone's own files could otherwise use to change what a commit contains) and never a worktree
//! the slot could have changed.

use std::path::Path;
use std::process::{Command, Stdio};

/// `git -C <clone>` with the environment built from nothing.
fn git(clone: &Path) -> Command {
    let mut command = Command::new("git");
    command
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_GRAFT_FILE", "/dev/null")
        .args(["-c", "core.hooksPath=/dev/null", "-C"])
        .arg(clone)
        .stdin(Stdio::null());
    command
}

/// Why a blob could not be read.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BlobError {
    /// git could not be run, or does not have the object.
    Unreadable(&'static str),
    TooLarge,
}

/// The blob at `path` of commit `commit` in `clone`, at most `max` bytes (`git cat-file blob
/// <commit>:<path>`; the size is asked first so a huge blob is never read into memory).
pub(crate) fn blob_at(
    clone: &Path,
    commit: &str,
    path: &str,
    max: u64,
) -> Result<Vec<u8>, BlobError> {
    let spec = format!("{commit}:{path}");
    let size = git(clone)
        .args(["cat-file", "-s"])
        .arg(&spec)
        .output()
        .map_err(|_| BlobError::Unreadable("cannot run git"))?;
    if !size.status.success() {
        return Err(BlobError::Unreadable("git cannot find the file"));
    }
    let size: u64 = String::from_utf8_lossy(&size.stdout)
        .trim()
        .parse()
        .map_err(|_| BlobError::Unreadable("git answered with no size"))?;
    if size > max {
        return Err(BlobError::TooLarge);
    }
    let blob = git(clone)
        .args(["cat-file", "blob"])
        .arg(&spec)
        .output()
        .map_err(|_| BlobError::Unreadable("cannot run git"))?;
    if !blob.status.success() {
        return Err(BlobError::Unreadable("git cannot read the file"));
    }
    Ok(blob.stdout)
}

/// The commit the clone's `refs/remotes/<remote>/<branch>` is at: the trunk as last fetched.
/// None when git cannot say.
pub(crate) fn trunk_commit(clone: &Path, remote: &str, branch: &str) -> Option<String> {
    let output = git(clone)
        .args(["rev-parse", "--verify", "--quiet", "--end-of-options"])
        .arg(format!("refs/remotes/{remote}/{branch}^{{commit}}"))
        .output()
        .ok()?;
    let sha = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let full = matches!(sha.len(), 40 | 64) && sha.bytes().all(|b| b.is_ascii_hexdigit());
    (output.status.success() && full).then_some(sha)
}

/// The branch checked out in `worktree`, as `clone` records it (`git worktree list
/// --porcelain`): none when the worktree is not registered or has no branch.
pub(crate) fn worktree_branch(clone: &Path, worktree: &Path) -> Option<String> {
    let output = git(clone)
        .args(["worktree", "list", "--porcelain"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let wanted = [Some(worktree.to_path_buf()), worktree.canonicalize().ok()];
    let mut here = false;
    for line in text.lines() {
        if let Some(path) = line.strip_prefix("worktree ") {
            here = wanted.iter().flatten().any(|w| w == Path::new(path));
        } else if here && let Some(branch) = line.strip_prefix("branch refs/heads/") {
            return Some(branch.to_owned());
        }
    }
    None
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn run_git(dir: &Path, args: &[&str]) {
        let status = Command::new("git")
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.com",
                "-c",
                "init.defaultBranch=main",
                "-c",
                "commit.gpgsign=false",
            ])
            .arg("-C")
            .arg(dir)
            .args(args)
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?}");
    }

    fn repo(dir: &Path) -> String {
        std::fs::create_dir_all(dir.join(".savvagent")).unwrap();
        run_git(dir, &["init", "-q"]);
        std::fs::write(dir.join(".savvagent/runner.toml"), "abc\n").unwrap();
        run_git(dir, &["add", "-A"]);
        run_git(dir, &["commit", "-q", "-m", "base"]);
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    #[test]
    fn a_blob_is_read_at_a_commit_and_its_size_is_capped() {
        let tmp = tempfile::tempdir().unwrap();
        let base = repo(tmp.path());
        let blob = blob_at(tmp.path(), &base, ".savvagent/runner.toml", 100).unwrap();
        assert_eq!(blob, b"abc\n");
        assert_eq!(
            blob_at(tmp.path(), &base, ".savvagent/runner.toml", 3),
            Err(BlobError::TooLarge)
        );
        assert!(matches!(
            blob_at(tmp.path(), &base, "nope", 100),
            Err(BlobError::Unreadable(_))
        ));
    }

    #[test]
    fn a_worktrees_branch_is_found_in_the_clone() {
        let tmp = tempfile::tempdir().unwrap();
        let clone = tmp.path().join("clone");
        std::fs::create_dir_all(&clone).unwrap();
        repo(&clone);
        let wt = tmp.path().join("wt");
        run_git(
            &clone,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "feat/x-1",
                wt.to_str().unwrap(),
            ],
        );
        assert_eq!(worktree_branch(&clone, &wt).as_deref(), Some("feat/x-1"));
        assert_eq!(worktree_branch(&clone, &tmp.path().join("other")), None);
    }
}
