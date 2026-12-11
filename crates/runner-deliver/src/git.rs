//! Pushing the delivered commit, from the runner's own clone.
//!
//! The push runs on the runner's clone of the repository (the one runner-prepare fetches into
//! and adds the job's worktree to), never through the worktree: the slot can reach the worktree,
//! but not the clone's git directory, whose configuration (remote, credential helper) the runner
//! controls. A worktree's commits live in the clone's object store, so the clone has the commit
//! to push. Auth is whatever the clone's own configuration gives `fetch` (a credential helper):
//! the runner puts no token on git's command line or in its environment.
//!
//! git runs with a cleared environment, no system or global configuration, hooks off (so neither
//! a `pre-push` hook from the repository nor one from the host runs: repository code runs only in
//! the sandbox), fsmonitor off, the `ext::` transport refused and no prompts.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::proc::{self, Output, printable_tail};

/// The `PATH` git and gh run with: system directories only, never the runner's own `PATH`.
pub(crate) const SAFE_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

/// How long a push may take.
const PUSH_TIMEOUT: Duration = Duration::from_secs(600);
/// How long a local git command may take.
const LOCAL_TIMEOUT: Duration = Duration::from_secs(120);
/// The most of git's output a rejection keeps, in characters.
const MAX_REJECTION: usize = 4000;

/// What one push sends: exactly `sha` to `refs/heads/<branch>`, if the remote's branch is still
/// at `expect` (`None`: if the branch does not exist yet).
#[derive(Debug, Clone, Copy)]
pub struct PushRequest<'a> {
    pub sha: &'a str,
    pub branch: &'a str,
    pub expect: Option<&'a str>,
}

/// Why a push did not happen.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PushError {
    /// The remote refused it: a hook, branch protection, or the branch moved (the lease). The
    /// text is git's output, printable and trimmed; redact it before it leaves the machine.
    #[error("the push was rejected: {0}")]
    Rejected(String),
    /// The runner could not run git, or was given something invalid.
    #[error("git: {0}")]
    Git(String),
}

/// The git operations delivery needs, behind a trait so deliver can be tested without a forge.
pub trait Pusher: Send + Sync {
    /// Pushes as [`PushRequest`] says. A refused push whose remote branch already holds `sha`
    /// (an earlier push the runner did not get to record) counts as pushed.
    fn push(&self, req: &PushRequest<'_>) -> Result<(), PushError>;
    /// The (author email, committer email) of every commit in `base..head`, newest first.
    fn committers(&self, base: &str, head: &str) -> Result<Vec<(String, String)>, PushError>;
}

/// git in delivery's bare environment, with no `-C` yet: a cleared environment (a fixed `PATH`,
/// `HOME`, the locale, `TZ` and `SSH_AUTH_SOCK` only), no system or global configuration, hooks
/// off, fsmonitor off, the `ext::` transport refused and no prompts. Every git command delivery
/// runs starts here, and so do `init`'s clone and push check (RUN-34), so what `init` proves is
/// what delivery gets.
pub fn bare_git() -> Command {
    let mut cmd = Command::new("git");
    cmd.env_clear();
    cmd.env("PATH", SAFE_PATH);
    for name in ["HOME", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "SSH_AUTH_SOCK"] {
        if let Some(value) = std::env::var_os(name) {
            cmd.env(name, value);
        }
    }
    // Replace refs and grafts would make `git log` (the committer check) read history other
    // than what is pushed; `scan_push` turns them off the same way.
    cmd.env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_GRAFT_FILE", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_SSH_COMMAND", "ssh -o BatchMode=yes")
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "protocol.ext.allow=never",
        ]);
    cmd
}

/// The branch [`GitPusher::check_push`] names in its dry run. Nothing is ever pushed to it.
pub const PUSH_CHECK_BRANCH: &str = "savvagent-runner-push-check";

/// Clones `url` into `dest` (which must not exist) in delivery's bare environment, with
/// `credential.helper` set to `credential_helper` in the new clone's own configuration (and
/// used for the clone itself). `init` makes the runner's clone this way (RUN-34).
pub fn clone_with_helper(url: &str, dest: &Path, credential_helper: &str) -> Result<(), PushError> {
    if url.starts_with('-') || credential_helper.contains('\n') {
        return Err(PushError::Git(
            "invalid clone source or credential helper".to_owned(),
        ));
    }
    let mut cmd = bare_git();
    let helper = format!("credential.helper={credential_helper}");
    cmd.args(["clone", "--quiet", "--config", &helper, "--", url])
        .arg(dest);
    let out = proc::run(cmd, None, PUSH_TIMEOUT).map_err(|err| PushError::Git(err.to_string()))?;
    if out.success() {
        Ok(())
    } else {
        Err(PushError::Git(printable_tail(&out.stderr, MAX_REJECTION)))
    }
}

/// Runs `git -C <dir> <args>` in delivery's bare environment and returns its stdout, trimmed;
/// a failure carries git's stderr tail.
pub fn git_output(dir: &Path, args: &[&str]) -> Result<String, PushError> {
    let mut cmd = bare_git();
    cmd.arg("-C").arg(dir).args(args);
    let out = proc::run(cmd, None, LOCAL_TIMEOUT).map_err(|err| PushError::Git(err.to_string()))?;
    if out.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    } else {
        Err(PushError::Git(printable_tail(&out.stderr, MAX_REJECTION)))
    }
}

/// The real [`Pusher`]: git on the runner's clone, pushing to one of its configured remotes.
#[derive(Debug, Clone)]
pub struct GitPusher {
    repo: PathBuf,
    remote: String,
}

impl GitPusher {
    /// `repo` is the runner's clone; `remote` the name of a remote configured there (`origin`).
    pub fn new(repo: impl Into<PathBuf>, remote: &str) -> Result<Self, PushError> {
        let bytes = remote.as_bytes();
        let valid = (1..=64).contains(&bytes.len())
            && bytes[0].is_ascii_alphanumeric()
            && bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(b))
            && !remote.contains("..");
        if !valid {
            return Err(PushError::Git(
                "a remote is a name of letters, digits, `.`, `_` and `-`".to_owned(),
            ));
        }
        Ok(Self {
            repo: repo.into(),
            remote: remote.to_owned(),
        })
    }

    /// The clone.
    pub fn repo(&self) -> &Path {
        &self.repo
    }

    fn command(&self) -> Command {
        let mut cmd = bare_git();
        cmd.arg("-C").arg(&self.repo);
        cmd
    }

    fn git(&self, args: &[&str], timeout: Duration) -> Result<Output, PushError> {
        let mut cmd = self.command();
        cmd.args(args);
        proc::run(cmd, None, timeout).map_err(|err| PushError::Git(err.to_string()))
    }

    /// The SHA the remote's `refs/heads/<branch>` is at, if it exists.
    fn remote_head(&self, branch: &str) -> Result<Option<String>, PushError> {
        let refname = format!("refs/heads/{branch}");
        let out = self.git(&["ls-remote", "--", &self.remote, &refname], PUSH_TIMEOUT)?;
        if !out.success() {
            return Err(PushError::Git(printable_tail(&out.stderr, MAX_REJECTION)));
        }
        Ok(String::from_utf8_lossy(&out.stdout)
            .lines()
            .find_map(|line| {
                let (sha, name) = line.split_once('\t')?;
                (name == refname).then(|| sha.to_owned())
            }))
    }
}

impl GitPusher {
    /// Proves the clone can push to its remote without pushing anything: a `git push --dry-run`
    /// of the remote's `trunk` (as last fetched) to [`PUSH_CHECK_BRANCH`], which the remote
    /// authorizes like a real push. `init` runs it (RUN-34); a refusal carries git's output.
    pub fn check_push(&self, trunk: &str) -> Result<(), PushError> {
        savvagent_runner_prepare::validate_branch_name(trunk)
            .map_err(|err| PushError::Git(err.to_string()))?;
        let refspec = format!(
            "refs/remotes/{}/{trunk}:refs/heads/{PUSH_CHECK_BRANCH}",
            self.remote
        );
        let out = self.git(
            &[
                "push",
                "--dry-run",
                "--porcelain",
                "--no-verify",
                "--",
                &self.remote,
                &refspec,
            ],
            PUSH_TIMEOUT,
        )?;
        if out.success() {
            return Ok(());
        }
        let mut text = printable_tail(&out.stderr, MAX_REJECTION);
        let stdout = printable_tail(&out.stdout, MAX_REJECTION);
        if !stdout.is_empty() {
            text = format!("{text}\n{stdout}");
        }
        Err(PushError::Rejected(text))
    }
}

impl Pusher for GitPusher {
    fn push(&self, req: &PushRequest<'_>) -> Result<(), PushError> {
        full_sha(req.sha)?;
        if let Some(expect) = req.expect {
            full_sha(expect)?;
        }
        savvagent_runner_prepare::validate_branch_name(req.branch)
            .map_err(|err| PushError::Git(err.to_string()))?;
        let lease = format!(
            "--force-with-lease=refs/heads/{}:{}",
            req.branch,
            req.expect.unwrap_or("")
        );
        let refspec = format!("{}:refs/heads/{}", req.sha, req.branch);
        let out = self.git(
            &[
                "push",
                "--porcelain",
                "--no-verify",
                &lease,
                "--",
                &self.remote,
                &refspec,
            ],
            PUSH_TIMEOUT,
        )?;
        if out.success() {
            return Ok(());
        }
        if self.remote_head(req.branch)?.as_deref() == Some(req.sha) {
            return Ok(());
        }
        let mut text = printable_tail(&out.stderr, MAX_REJECTION);
        let stdout = printable_tail(&out.stdout, MAX_REJECTION);
        if !stdout.is_empty() {
            text = format!("{text}\n{stdout}");
        }
        Err(PushError::Rejected(text))
    }

    fn committers(&self, base: &str, head: &str) -> Result<Vec<(String, String)>, PushError> {
        full_sha(base)?;
        full_sha(head)?;
        let range = format!("{base}..{head}");
        let out = self.git(&["log", "--format=%ae%x00%ce", &range, "--"], LOCAL_TIMEOUT)?;
        if !out.success() {
            return Err(PushError::Git(printable_tail(&out.stderr, MAX_REJECTION)));
        }
        Ok(String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|line| {
                line.split_once('\0')
                    .map(|(a, c)| (a.to_owned(), c.to_owned()))
            })
            .collect())
    }
}

/// Whether `rev` is a full commit id (40 or 64 lowercase hex digits).
pub(crate) fn is_full_sha(rev: &str) -> bool {
    matches!(rev.len(), 40 | 64) && rev.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn full_sha(rev: &str) -> Result<(), PushError> {
    if is_full_sha(rev) {
        Ok(())
    } else {
        Err(PushError::Git(
            "a revision must be a full commit id".to_owned(),
        ))
    }
}
