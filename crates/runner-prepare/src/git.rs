//! git, run as the runner on its own clone.
//!
//! The worktree's contents come from an untrusted repository, so every invocation disables
//! hooks (`core.hooksPath=/dev/null`; `git worktree add` would otherwise run `post-checkout`)
//! and fsmonitor, never prompts, and starts from an environment with every `GIT_*` variable
//! removed, so nothing in the runner's environment can redirect it to another repository.
//! Arguments are validated names and absolute paths only; no token is ever on the command line.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::PrepareError;

/// The longest git stderr kept in an error, in bytes.
const MAX_GIT_DETAIL: usize = 2000;

/// One repository: the runner's clone.
#[derive(Debug, Clone)]
pub(crate) struct Git {
    repo: PathBuf,
}

impl Git {
    pub(crate) fn new(repo: &Path) -> Self {
        Self {
            repo: repo.to_path_buf(),
        }
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new("git");
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("GIT_") {
                cmd.env_remove(&name);
            }
        }
        cmd.env("GIT_TERMINAL_PROMPT", "0")
            .args([
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "core.fsmonitor=false",
            ])
            .arg("-C")
            .arg(&self.repo)
            .stdin(std::process::Stdio::null());
        cmd
    }

    /// Runs git with `args`; its stdout on success, else an error carrying its trimmed stderr.
    fn run<I, S>(&self, action: &'static str, args: I) -> Result<Vec<u8>, PrepareError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let out = self
            .command()
            .args(args)
            .output()
            .map_err(|e| PrepareError::io(format!("start git {action}"), e))?;
        if out.status.success() {
            return Ok(out.stdout);
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        let mut detail = stderr.trim().to_owned();
        if detail.len() > MAX_GIT_DETAIL {
            let mut cut = MAX_GIT_DETAIL;
            while !detail.is_char_boundary(cut) {
                cut -= 1;
            }
            detail.truncate(cut);
            detail.push_str("...");
        }
        if detail.is_empty() {
            detail = format!("{}", out.status);
        }
        Err(PrepareError::Git { action, detail })
    }

    fn text(&self, action: &'static str, args: &[&OsStr]) -> Result<String, PrepareError> {
        let out = self.run(action, args)?;
        String::from_utf8(out)
            .map(|s| s.trim().to_owned())
            .map_err(|_| PrepareError::Git {
                action,
                detail: "output is not UTF-8".to_owned(),
            })
    }

    /// Fetches `branch` from `remote` into `refs/remotes/<remote>/<branch>`, forced.
    pub(crate) fn fetch(&self, remote: &str, branch: &str) -> Result<(), PrepareError> {
        let refspec = format!("+refs/heads/{branch}:refs/remotes/{remote}/{branch}");
        self.run("fetch", ["fetch", "--no-tags", "--quiet", remote, &refspec])
            .map(drop)
    }

    /// The full SHA of the commit `rev` names.
    pub(crate) fn commit_sha(&self, rev: &str) -> Result<String, PrepareError> {
        let spec = format!("{rev}^{{commit}}");
        let sha = self.text(
            "rev-parse",
            &[
                OsStr::new("rev-parse"),
                OsStr::new("--verify"),
                OsStr::new("--quiet"),
                OsStr::new("--end-of-options"),
                OsStr::new(&spec),
            ],
        )?;
        if sha.len() < 40 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(PrepareError::Git {
                action: "rev-parse",
                detail: "did not return a commit SHA".to_owned(),
            });
        }
        Ok(sha)
    }

    /// Reads the regular file `path` from `commit`'s tree, at most `max` bytes. A symlink, a
    /// submodule or a path through a symlinked directory is not a regular file and is refused;
    /// `Ok(None)` when the path doesn't exist in the tree.
    pub(crate) fn read_blob(
        &self,
        commit: &str,
        path: &str,
        max: u64,
    ) -> Result<Option<Vec<u8>>, PrepareError> {
        let listing = self.run(
            "ls-tree",
            [
                OsStr::new("ls-tree"),
                OsStr::new("-z"),
                OsStr::new("--full-tree"),
                OsStr::new(commit),
                OsStr::new("--"),
                OsStr::new(path),
            ],
        )?;
        // "<mode> <type> <oid>\t<path>\0"
        let Some(entry) = listing.split(|b| *b == 0).find(|e| !e.is_empty()) else {
            return Ok(None);
        };
        let entry = String::from_utf8_lossy(entry);
        let (meta, listed) = entry.split_once('\t').unwrap_or((&entry, ""));
        let mut fields = meta.split(' ');
        let (mode, kind, oid) = (fields.next(), fields.next(), fields.next());
        let regular = matches!(mode, Some("100644" | "100755")) && kind == Some("blob");
        if listed != path {
            return Ok(None);
        }
        let Some(oid) = oid.filter(|_| regular) else {
            return Err(PrepareError::Git {
                action: "ls-tree",
                detail: format!("{path} is not a regular file at {commit}"),
            });
        };
        let size: u64 = self
            .text(
                "cat-file",
                &[OsStr::new("cat-file"), OsStr::new("-s"), OsStr::new(oid)],
            )?
            .parse()
            .map_err(|_| PrepareError::Git {
                action: "cat-file",
                detail: "unexpected size output".to_owned(),
            })?;
        if size > max {
            return Err(PrepareError::Git {
                action: "cat-file",
                detail: format!("{path} is larger than {max} bytes"),
            });
        }
        self.run("cat-file", ["cat-file", "blob", oid]).map(Some)
    }

    /// git's own verdict on a branch name, after [`crate::validate_branch_name`].
    pub(crate) fn check_branch_name(&self, name: &str) -> Result<(), PrepareError> {
        self.run("check-ref-format", ["check-ref-format", "--branch", name])
            .map(drop)
            .map_err(|_| PrepareError::invalid("branch name", "git check-ref-format refused it"))
    }

    /// Creates `path` as a worktree on the new branch `branch` at `base`.
    pub(crate) fn worktree_add(
        &self,
        path: &Path,
        branch: &str,
        base: &str,
    ) -> Result<(), PrepareError> {
        self.run(
            "worktree add",
            [
                OsStr::new("worktree"),
                OsStr::new("add"),
                OsStr::new("--quiet"),
                OsStr::new("--no-track"),
                OsStr::new("-b"),
                OsStr::new(branch),
                path.as_os_str(),
                OsStr::new(base),
            ],
        )
        .map(drop)
    }

    /// Removes the worktree at `path`, untracked files and all.
    pub(crate) fn worktree_remove(&self, path: &Path) -> Result<(), PrepareError> {
        self.run(
            "worktree remove",
            [
                OsStr::new("worktree"),
                OsStr::new("remove"),
                OsStr::new("--force"),
                OsStr::new("--force"),
                path.as_os_str(),
            ],
        )
        .map(drop)
    }

    /// Deletes the local branch `branch`.
    pub(crate) fn delete_branch(&self, branch: &str) -> Result<(), PrepareError> {
        self.run("branch -D", ["branch", "-D", "--quiet", branch])
            .map(drop)
    }

    /// Whether the local branch exists.
    pub(crate) fn has_branch(&self, branch: &str) -> bool {
        let refname = format!("refs/heads/{branch}");
        self.run("show-ref", ["show-ref", "--verify", "--quiet", &refname])
            .is_ok()
    }
}

/// A remote name: `[A-Za-z0-9][A-Za-z0-9._-]*`, at most 64 bytes, no `..`.
pub(crate) fn validate_remote(remote: &str) -> Result<(), PrepareError> {
    let bytes = remote.as_bytes();
    let valid = (1..=64).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(b))
        && !remote.contains("..")
        && !remote.ends_with(".lock");
    if valid {
        Ok(())
    } else {
        Err(PrepareError::invalid(
            "remote",
            "must be letters, digits, `.`, `_` and `-`, starting with a letter or digit",
        ))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    /// Runs a plain git command for test setup (identity set, hooks off).
    pub(crate) fn sh_git(dir: &Path, args: &[&str]) {
        let status = Command::new("git")
            .args([
                "-c",
                "user.name=fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "init.defaultBranch=main",
                "-C",
            ])
            .arg(dir)
            .args(args)
            .status()
            .expect("git");
        assert!(status.success(), "git {args:?}");
    }

    /// A bare `origin` with one commit on `main` (holding `files`), and a clone of it.
    pub(crate) fn origin_and_clone(root: &Path, files: &[(&str, &str)]) -> (PathBuf, PathBuf) {
        let origin = root.join("origin.git");
        let seed = root.join("seed");
        let clone = root.join("clone");
        fs::create_dir_all(&seed).expect("seed");
        sh_git(
            root,
            &["init", "--quiet", "--bare", "-b", "main", "origin.git"],
        );
        sh_git(&seed, &["init", "--quiet", "-b", "main"]);
        for (path, text) in files {
            let p = seed.join(path);
            fs::create_dir_all(p.parent().expect("parent")).expect("dirs");
            fs::write(&p, text).expect("write");
        }
        sh_git(&seed, &["add", "-A"]);
        sh_git(&seed, &["commit", "--quiet", "-m", "base"]);
        sh_git(
            &seed,
            &["push", "--quiet", origin.to_str().expect("utf8"), "main"],
        );
        sh_git(root, &["clone", "--quiet", "origin.git", "clone"]);
        (seed, clone)
    }

    #[test]
    fn fetch_and_resolve_the_remote_default_branch() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (seed, clone) = origin_and_clone(tmp.path(), &[("a", "1")]);
        // A new commit lands on origin after the clone: fetch must see it.
        fs::write(seed.join("a"), "2").expect("write");
        sh_git(&seed, &["commit", "--quiet", "-am", "next"]);
        sh_git(
            &seed,
            &[
                "push",
                "--quiet",
                tmp.path().join("origin.git").to_str().expect("utf8"),
                "main",
            ],
        );
        let git = Git::new(&clone);
        git.fetch("origin", "main").expect("fetch");
        let fetched = git.commit_sha("refs/remotes/origin/main").expect("sha");
        let head = Git::new(&seed).commit_sha("HEAD").expect("seed head");
        assert_eq!(fetched, head);
        assert!(git.commit_sha("refs/remotes/origin/nope").is_err());
    }

    #[test]
    fn worktree_add_never_runs_hooks_from_the_repository_or_config() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (_seed, clone) = origin_and_clone(tmp.path(), &[("a", "1")]);
        let marker = tmp.path().join("hook-ran");
        let hook = clone.join(".git/hooks/post-checkout");
        fs::write(&hook, format!("#!/bin/sh\ntouch '{}'\n", marker.display())).expect("hook");
        fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).expect("chmod");
        let git = Git::new(&clone);
        let base = git.commit_sha("HEAD").expect("sha");
        let wt = tmp.path().join("wt");
        git.worktree_add(&wt, "feat/X-1-a", &base)
            .expect("worktree add");
        assert!(wt.join("a").is_file());
        assert!(!marker.exists(), "post-checkout hook ran");
        assert!(git.has_branch("feat/X-1-a"));
        git.worktree_remove(&wt).expect("remove");
        git.delete_branch("feat/X-1-a").expect("delete");
        assert!(!wt.exists());
        assert!(!git.has_branch("feat/X-1-a"));
    }

    #[test]
    fn read_blob_reads_regular_files_only() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (seed, clone) = origin_and_clone(tmp.path(), &[(".savvagent/runner.toml", "x = 1\n")]);
        std::os::unix::fs::symlink("runner.toml", seed.join(".savvagent/link.toml")).expect("link");
        std::os::unix::fs::symlink(".savvagent", seed.join("dirlink")).expect("dirlink");
        sh_git(&seed, &["add", "-A"]);
        sh_git(&seed, &["commit", "--quiet", "-m", "links"]);
        sh_git(
            &seed,
            &[
                "push",
                "--quiet",
                tmp.path().join("origin.git").to_str().expect("utf8"),
                "main",
            ],
        );
        let git = Git::new(&clone);
        git.fetch("origin", "main").expect("fetch");
        let base = git.commit_sha("refs/remotes/origin/main").expect("sha");
        assert_eq!(
            git.read_blob(&base, ".savvagent/runner.toml", 100)
                .expect("read"),
            Some(b"x = 1\n".to_vec())
        );
        assert!(git.read_blob(&base, ".savvagent/link.toml", 100).is_err());
        // Through a symlinked directory the path doesn't exist in the tree.
        assert_eq!(
            git.read_blob(&base, "dirlink/runner.toml", 100)
                .expect("read"),
            None
        );
        assert_eq!(
            git.read_blob(&base, "missing.toml", 100).expect("read"),
            None
        );
        assert!(git.read_blob(&base, ".savvagent/runner.toml", 3).is_err());
    }

    #[test]
    fn the_runners_git_environment_cannot_redirect_it() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (_seed, clone) = origin_and_clone(tmp.path(), &[("a", "1")]);
        let cmd = Git::new(&clone).command();
        // Every GIT_* variable of the process environment is removed from the child's.
        let names: Vec<String> = cmd
            .get_envs()
            .filter(|(_, v)| v.is_none())
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("GIT_") {
                assert!(names.contains(&name.to_string_lossy().into_owned()));
            }
        }
        let args: Vec<_> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(args.contains(&"core.hooksPath=/dev/null".to_owned()));
        assert!(args.contains(&"core.fsmonitor=false".to_owned()));
    }

    #[test]
    fn check_branch_name_and_remote_validation() {
        let tmp = tempfile::tempdir().expect("tmp");
        let git = Git::new(tmp.path());
        git.check_branch_name("feat/RUN-6-x").expect("valid");
        assert!(git.check_branch_name("a..b").is_err());
        validate_remote("origin").expect("origin");
        for bad in ["", "-x", "a/b", "a..b", "x.lock", "a b"] {
            assert!(validate_remote(bad).is_err(), "{bad}");
        }
    }
}
