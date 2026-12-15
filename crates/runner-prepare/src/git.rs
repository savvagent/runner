//! git, run as the runner on its own clone.
//!
//! The worktree's contents come from an untrusted repository, so every invocation disables
//! hooks (`core.hooksPath=/dev/null`; `git worktree add` would otherwise run `post-checkout`)
//! and fsmonitor, never prompts, and starts from an environment with every `GIT_*` variable
//! removed, so nothing in the runner's environment can redirect it to another repository.
//! Arguments are validated names and absolute paths only; no token is ever on the command line.

use std::ffi::OsStr;
use std::io::Read;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::error::{PrepareError, clean_detail};

/// The longest git stderr kept in an error, in bytes.
const MAX_GIT_DETAIL: usize = 2000;
/// How long a local git command may run.
const GIT_TIMEOUT: Duration = Duration::from_secs(120);
/// The most of git's stdout kept (blobs are size-checked before they are read).
const MAX_GIT_STDOUT: u64 = 16 << 20;
/// The most of git's stderr kept.
const MAX_GIT_STDERR: u64 = 64 << 10;
/// How long git's output streams may take to finish once it has exited.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a fetch or a checkout may run.
const GIT_NETWORK_TIMEOUT: Duration = Duration::from_secs(600);

/// One repository: the runner's clone.
#[derive(Debug, Clone)]
pub(crate) struct Git {
    repo: PathBuf,
    /// `GIT_INDEX_FILE`, for [`Git::export_tree`]: an index of the runner's own, never the
    /// clone's.
    index: Option<PathBuf>,
}

impl Git {
    pub(crate) fn new(repo: &Path) -> Self {
        Self {
            repo: repo.to_path_buf(),
            index: None,
        }
    }

    /// The clone's path, as given.
    pub(crate) fn repo(&self) -> &Path {
        &self.repo
    }

    /// A git command on the clone with a clean environment and configuration.
    ///
    /// The environment is cleared and rebuilt from an allowlist, so no `GIT_*` variable of the
    /// runner's can redirect git. System and global configuration are ignored
    /// (`GIT_CONFIG_NOSYSTEM`, `GIT_CONFIG_GLOBAL=/dev/null`): a host's `filter.*` drivers (git-lfs
    /// with `required = true`, say), `url.*.insteadOf` or `include` would otherwise apply to a
    /// checkout of untrusted content, and a `.gitattributes` in the repository can name a filter
    /// that then runs, and reaches the network, as the runner. Only the clone's own
    /// `.git/config`, which the runner controls, applies: a credential helper for `fetch` goes
    /// there, never a token in the remote URL. ssh never prompts (`BatchMode`), and a stalled
    /// HTTP transfer is dropped after a minute below 1 kB/s.
    fn command(&self) -> Command {
        let mut cmd = Command::new("git");
        cmd.env_clear();
        for name in [
            "PATH",
            "HOME",
            "LANG",
            "LC_ALL",
            "LC_CTYPE",
            "TZ",
            "SSH_AUTH_SOCK",
        ] {
            if let Some(value) = std::env::var_os(name) {
                cmd.env(name, value);
            }
        }
        cmd.env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_LFS_SKIP_SMUDGE", "1")
            .env("GIT_SSH_COMMAND", "ssh -o BatchMode=yes")
            // Objects are what they are: a replace ref or a grafts file must not make git show
            // the runner (the pre-push scan, say) a different object than a push sends.
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_GRAFT_FILE", "/dev/null");
        if let Some(index) = &self.index {
            cmd.env("GIT_INDEX_FILE", index);
        }
        cmd.args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "http.lowSpeedLimit=1000",
            "-c",
            "http.lowSpeedTime=60",
        ])
        .arg("-C")
        .arg(&self.repo)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        cmd
    }

    /// Runs git with `args` and [`GIT_TIMEOUT`].
    pub(crate) fn run<I, S>(&self, action: &'static str, args: I) -> Result<Vec<u8>, PrepareError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.run_for(action, args, GIT_TIMEOUT)
    }

    /// Runs git with `args`, killing it after `timeout`; its stdout on success, else an error
    /// carrying its stderr, cleaned for a log line ([`clean_detail`]).
    fn run_for<I, S>(
        &self,
        action: &'static str,
        args: I,
        timeout: Duration,
    ) -> Result<Vec<u8>, PrepareError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.run_input(action, args, timeout, None)
    }

    /// Runs git with `args` within `timeout`, writing `input` (if any) to its stdin.
    pub(crate) fn run_input<I, S>(
        &self,
        action: &'static str,
        args: I,
        timeout: Duration,
        input: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, PrepareError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let (status, stdout, stderr) = self.exec_for(action, args, timeout, input)?;
        if status.success() {
            return Ok(stdout);
        }
        Err(git_failure(action, status, &stderr))
    }

    /// Runs git to completion or `timeout`. git runs in its own process group, and on timeout
    /// the whole group is killed, helpers (`git-remote-https`, ssh) included. Output is read
    /// up to [`MAX_GIT_STDOUT`] (more is an error, never a silently cut-off result) and
    /// [`MAX_GIT_STDERR`] (cut off); once git has exited, its streams get
    /// [`DRAIN_TIMEOUT`] to finish, so a helper that kept a pipe open can't block the runner.
    fn exec_for<I, S>(
        &self,
        action: &'static str,
        args: I,
        timeout: Duration,
        input: Option<Vec<u8>>,
    ) -> Result<(ExitStatus, Vec<u8>, Vec<u8>), PrepareError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let mut cmd = self.command();
        if input.is_some() {
            cmd.stdin(Stdio::piped());
        }
        let mut child = cmd
            .args(args)
            .process_group(0)
            .spawn()
            .map_err(|e| PrepareError::io(format!("start git {action}"), e))?;
        // Written from its own thread, so a large input can't block on a git that is busy
        // writing output nobody reads yet; dropping the pipe at the end gives git its EOF.
        if let (Some(input), Some(mut stdin)) = (input, child.stdin.take()) {
            std::thread::spawn(move || {
                let _ = std::io::Write::write_all(&mut stdin, &input);
            });
        }
        fn drain(stream: Option<impl Read + Send + 'static>, max: u64) -> mpsc::Receiver<Vec<u8>> {
            let (tx, rx) = mpsc::channel();
            std::thread::spawn(move || {
                let mut bytes = Vec::new();
                if let Some(stream) = stream {
                    let _ = stream.take(max).read_to_end(&mut bytes);
                }
                let _ = tx.send(bytes);
            });
            rx
        }
        // One byte past the cap tells a full read from a cut-off one.
        let stdout = drain(child.stdout.take(), MAX_GIT_STDOUT + 1);
        let stderr = drain(child.stderr.take(), MAX_GIT_STDERR);
        let deadline = Instant::now() + timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() >= deadline => {
                    kill_group(&child);
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(PrepareError::Git {
                        action,
                        detail: format!("timed out after {} s", timeout.as_secs()),
                    });
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(20)),
                Err(e) => {
                    kill_group(&child);
                    return Err(PrepareError::io(format!("wait for git {action}"), e));
                }
            }
        };
        let stdout = stdout.recv_timeout(DRAIN_TIMEOUT);
        let stderr = stderr.recv_timeout(DRAIN_TIMEOUT).unwrap_or_default();
        // Anything git left running in its group goes now.
        kill_group(&child);
        let stdout = stdout.map_err(|_| PrepareError::Git {
            action,
            detail: "its output did not finish after it exited".to_owned(),
        })?;
        // Output cut off at the cap must never pass for the whole of it.
        if stdout.len() as u64 > MAX_GIT_STDOUT {
            return Err(PrepareError::Git {
                action,
                detail: format!("its output is larger than {MAX_GIT_STDOUT} bytes"),
            });
        }
        Ok((status, stdout, stderr))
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
        self.run_for(
            "fetch",
            ["fetch", "--no-tags", "--quiet", remote, &refspec],
            GIT_NETWORK_TIMEOUT,
        )
        .map(drop)
    }

    /// Writes `commit`'s tree into the empty directory `dest`, through a throwaway index at
    /// `index` (`read-tree`, then `checkout-index --prefix`): the clone's own index, HEAD and
    /// worktrees are untouched.
    pub(crate) fn export_tree(
        &self,
        commit: &str,
        index: &Path,
        dest: &Path,
    ) -> Result<(), PrepareError> {
        let git = Self {
            repo: self.repo.clone(),
            index: Some(index.to_path_buf()),
        };
        git.run("read-tree", ["read-tree", commit])?;
        let mut prefix = dest.as_os_str().to_owned();
        prefix.push("/");
        let mut arg = std::ffi::OsString::from("--prefix=");
        arg.push(prefix);
        git.run_for(
            "checkout-index",
            [OsStr::new("checkout-index"), OsStr::new("-a"), &arg],
            GIT_NETWORK_TIMEOUT,
        )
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
        self.run_for(
            "worktree add",
            [
                OsStr::new("worktree"),
                OsStr::new("add"),
                OsStr::new("--quiet"),
                OsStr::new("--no-track"),
                OsStr::new("-b"),
                OsStr::new(branch),
                OsStr::new("--"),
                path.as_os_str(),
                OsStr::new(base),
            ],
            GIT_NETWORK_TIMEOUT,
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
                OsStr::new("--"),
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

    /// Whether the local branch exists. A git failure is an error, not "no".
    pub(crate) fn has_branch(&self, branch: &str) -> Result<bool, PrepareError> {
        let refname = format!("refs/heads/{branch}");
        let (status, _, stderr) = self.exec_for(
            "rev-parse",
            [
                "rev-parse",
                "--verify",
                "--quiet",
                "--end-of-options",
                &refname,
            ],
            GIT_TIMEOUT,
            None,
        )?;
        match status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => Err(git_failure("rev-parse", status, &stderr)),
        }
    }

    /// Forgets worktrees whose directories are gone, so their branches can be deleted.
    pub(crate) fn worktree_prune(&self) -> Result<(), PrepareError> {
        self.run("worktree prune", ["worktree", "prune"]).map(drop)
    }

    /// Every linked worktree the clone records (`git worktree list --porcelain -z`), with the
    /// local branch checked out in it, if any. The main worktree (or a bare clone) is left out.
    pub(crate) fn worktree_list(&self) -> Result<Vec<(PathBuf, Option<String>)>, PrepareError> {
        use std::os::unix::ffi::OsStrExt as _;
        let out = self.run("worktree list", ["worktree", "list", "--porcelain", "-z"])?;
        let mut found = Vec::new();
        // Records are attribute lines, each ended by NUL, with an empty one between records.
        for record in out
            .split(|b| *b == 0)
            .collect::<Vec<_>>()
            .split(|l| l.is_empty())
        {
            let mut path = None;
            let mut branch = None;
            for line in record {
                if let Some(p) = line.strip_prefix(b"worktree ") {
                    path = Some(PathBuf::from(OsStr::from_bytes(p)));
                } else if let Some(b) = line.strip_prefix(b"branch refs/heads/") {
                    branch = String::from_utf8(b.to_vec()).ok();
                }
            }
            if let Some(path) = path {
                found.push((path, branch));
            }
        }
        // The first record is always the main worktree (or the bare repository itself).
        if !found.is_empty() {
            found.remove(0);
        }
        Ok(found)
    }
}

/// The error for a git command that exited unsuccessfully.
fn git_failure(action: &'static str, status: ExitStatus, stderr: &[u8]) -> PrepareError {
    let mut detail = clean_detail(&String::from_utf8_lossy(stderr), MAX_GIT_DETAIL);
    if detail.is_empty() {
        detail = status.to_string();
    }
    PrepareError::Git { action, detail }
}

/// SIGKILL to the process group git leads (it was started with `process_group(0)`).
pub(crate) fn kill_group(child: &Child) {
    if let Some(pid) = rustix::process::Pid::from_raw(child.id() as i32) {
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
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
        savvagent_test_support::write_script(
            &hook,
            &format!("#!/bin/sh\ntouch '{}'\n", marker.display()),
        );
        let git = Git::new(&clone);
        let base = git.commit_sha("HEAD").expect("sha");
        let wt = tmp.path().join("wt");
        git.worktree_add(&wt, "feat/X-1-a", &base)
            .expect("worktree add");
        assert!(wt.join("a").is_file());
        assert!(!marker.exists(), "post-checkout hook ran");
        assert!(git.has_branch("feat/X-1-a").expect("has_branch"));
        git.worktree_remove(&wt).expect("remove");
        git.delete_branch("feat/X-1-a").expect("delete");
        assert!(!wt.exists());
        assert!(!git.has_branch("feat/X-1-a").expect("has_branch"));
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
    fn host_git_configuration_never_applies_to_a_checkout() {
        let tmp = tempfile::tempdir().expect("tmp");
        // The repository asks for a filter on every file.
        let (_seed, clone) = origin_and_clone(
            tmp.path(),
            &[("a", "1"), (".gitattributes", "* filter=x\n")],
        );
        // A host whose global config defines that filter (as git-lfs does), and a GIT_DIR that
        // would point git elsewhere.
        let home = tmp.path().join("home");
        fs::create_dir(&home).expect("home");
        let marker = tmp.path().join("filter-ran");
        fs::write(
            home.join(".gitconfig"),
            format!(
                "[filter \"x\"]\n\tsmudge = touch '{}' && cat\n\trequired = true\n",
                marker.display()
            ),
        )
        .expect("gitconfig");
        let git = Git::new(&clone);
        let base = git.commit_sha("HEAD").expect("sha");
        let wt = tmp.path().join("wt");
        let out = git
            .command()
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &home)
            .args(["worktree", "add", "--quiet", "-b", "t", "--"])
            .arg(&wt)
            .arg(&base)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(wt.join("a").is_file());
        assert!(
            !marker.exists(),
            "the host's filter ran on untrusted content"
        );

        // The same config, read the normal way, would have run it: the test is not vacuous.
        let control = tmp.path().join("control");
        let status = Command::new("git")
            .env("HOME", &home)
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("GIT_CONFIG_GLOBAL")
            .args(["-c", "core.hooksPath=/dev/null", "-C"])
            .arg(&clone)
            .args(["worktree", "add", "--quiet", "-b", "control", "--"])
            .arg(&control)
            .arg(&base)
            .status()
            .expect("git");
        assert!(status.success());
        assert!(
            marker.exists(),
            "control: the filter should run without the isolation"
        );
    }

    #[test]
    fn output_past_the_cap_is_an_error_not_a_cut_off_result() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (seed, _) = origin_and_clone(tmp.path(), &[("a.txt", "1")]);
        let big = vec![b'x'; usize::try_from(MAX_GIT_STDOUT).expect("size") + 10];
        fs::write(seed.join("big"), &big).expect("write");
        let git = Git::new(&seed);
        let sha = git
            .text(
                "hash-object",
                &[
                    OsStr::new("hash-object"),
                    OsStr::new("-w"),
                    OsStr::new("big"),
                ],
            )
            .expect("hash");
        let res = git.run("cat-file", ["cat-file", "blob", sha.as_str()]);
        assert!(
            matches!(&res, Err(PrepareError::Git { detail, .. }) if detail.contains("larger")),
            "{:?}",
            res.map(|v| v.len())
        );
    }

    #[test]
    fn git_runs_with_a_cleared_environment_and_bounded_network_settings() {
        let tmp = tempfile::tempdir().expect("tmp");
        let cmd = Git::new(tmp.path()).command();
        let envs: Vec<(String, Option<String>)> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();
        for (name, value) in [
            ("GIT_CONFIG_NOSYSTEM", "1"),
            ("GIT_CONFIG_GLOBAL", "/dev/null"),
            ("GIT_TERMINAL_PROMPT", "0"),
            ("GIT_LFS_SKIP_SMUDGE", "1"),
            ("GIT_SSH_COMMAND", "ssh -o BatchMode=yes"),
            ("GIT_NO_REPLACE_OBJECTS", "1"),
            ("GIT_GRAFT_FILE", "/dev/null"),
        ] {
            assert!(
                envs.contains(&(name.to_owned(), Some(value.to_owned()))),
                "{name}"
            );
        }
        // Nothing else named GIT_* is passed: the environment starts empty.
        let allowed = [
            "GIT_CONFIG_NOSYSTEM",
            "GIT_CONFIG_GLOBAL",
            "GIT_TERMINAL_PROMPT",
            "GIT_LFS_SKIP_SMUDGE",
            "GIT_SSH_COMMAND",
            "GIT_NO_REPLACE_OBJECTS",
            "GIT_GRAFT_FILE",
        ];
        assert!(
            envs.iter()
                .all(|(k, _)| !k.starts_with("GIT_") || allowed.contains(&k.as_str()))
        );
        let args: Vec<_> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        for arg in [
            "core.hooksPath=/dev/null",
            "core.fsmonitor=false",
            "http.lowSpeedLimit=1000",
            "http.lowSpeedTime=60",
        ] {
            assert!(args.contains(&arg.to_owned()), "{arg}");
        }
    }

    #[test]
    fn a_git_command_that_hangs_is_killed_at_its_timeout() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (_seed, clone) = origin_and_clone(tmp.path(), &[("a", "1")]);
        let git = Git::new(&clone);
        // `git -c alias...` runs a shell alias: a stand-in for a stalled remote.
        let start = Instant::now();
        let err = git
            .run_for(
                "hang",
                ["-c", "alias.hang=!sleep 30", "hang"],
                Duration::from_millis(300),
            )
            .expect_err("timed out");
        assert!(err.to_string().contains("timed out"), "{err}");
        // The alias's shell and its `sleep` were killed with git's group, so nothing holds the
        // pipes and the call returned promptly.
        assert!(start.elapsed() < Duration::from_secs(10));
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
