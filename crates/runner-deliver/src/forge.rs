//! The forge: opening a PR, reading its state, merging it. [`GhCli`] does it with `gh`.
//!
//! gh is run with argv only, never through a shell, and every argument on its command line is
//! the runner's own validated text (the repository slug, a branch name, a PR number, a SHA, an
//! email). A PR's title and body, which carry the issue's and the agent's words, go to `gh api`
//! as a JSON request on stdin (`--input -`), never as arguments. The GitHub token reaches gh only
//! as `GH_TOKEN` in an environment built from nothing; gh's configuration directory is the
//! runner's own, so no host login or alias applies.

use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use savvagent_run_store::RunStore;
use savvagent_runner_mcp::Secret;
use serde::Deserialize;

use crate::git::is_full_sha;
use crate::proc::{self, printable_tail};

/// How long one gh call may take.
const GH_TIMEOUT: Duration = Duration::from_secs(120);
/// The most of gh's error output kept, in characters.
const MAX_DETAIL: usize = 2000;

/// A PR to open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewPr {
    pub title: String,
    pub body: String,
    /// The branch with the change.
    pub head: String,
    /// The branch to merge into.
    pub base: String,
}

/// An open PR.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, Deserialize)]
pub struct PrRef {
    pub number: u64,
    pub url: String,
}

/// Where a PR stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrState {
    Open,
    Merged {
        merge_sha: String,
    },
    /// Closed without being merged.
    Closed,
}

/// A PR's state and the commit its head branch is at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrStatus {
    pub state: PrState,
    pub head_sha: String,
    /// The branch it merges (or merged) into.
    pub base: String,
}

/// One check on a commit: a check run or a commit status, by name, with its state (a check
/// run's conclusion once completed, else its status; a commit status's state). Both are the
/// forge's text, which the repository's CI configuration names: redact and defang them before
/// they leave the machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckState {
    pub name: String,
    pub state: String,
}

/// The checks on a commit, as far as they could be read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CheckReport {
    pub checks: Vec<CheckState>,
    /// What could not be read (`"check runs"` or `"commit statuses"`), when one of the two
    /// reads failed: `checks` then holds only the other.
    pub unread: Option<&'static str>,
}

/// A forge call that failed. `detail` is the tool's output, printable and trimmed; redact it
/// before it leaves the machine.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{action}: {detail}")]
pub struct ForgeError {
    pub action: &'static str,
    pub detail: String,
}

fn forge_error(action: &'static str, detail: impl Into<String>) -> ForgeError {
    ForgeError {
        action,
        detail: detail.into(),
    }
}

/// The forge operations delivery and the watcher need. Calls block; the watcher runs them on a
/// blocking thread.
pub trait Forge: Send + Sync {
    /// The open PR from `head` (a branch of the same repository) into `base`, if there is one.
    fn find_pr(&self, head: &str, base: &str) -> Result<Option<PrRef>, ForgeError>;
    fn open_pr(&self, pr: &NewPr) -> Result<PrRef, ForgeError>;
    /// Replaces an open PR's body (after a retry, the evidence changed).
    fn update_body(&self, number: u64, body: &str) -> Result<(), ForgeError>;
    fn pr_status(&self, number: u64) -> Result<PrStatus, ForgeError>;
    /// Merges the PR (`merge = auto`) for issue `key`, only if its head is still `head_sha`. The
    /// squash commit's message is the runner's own (`<key>: ...`, `Refs <key>`), never the PR's
    /// title or body, so no agent text reaches the trunk's history.
    fn merge(&self, number: u64, head_sha: &str, key: &str) -> Result<(), ForgeError>;
    /// The checks on commit `sha`: its check runs and commit statuses, whichever of the two can
    /// be read (the report names the one that could not); an error only when neither can.
    fn checks(&self, sha: &str) -> Result<CheckReport, ForgeError>;
    /// The command [`Forge::merge`] runs for these arguments, for a person to run instead
    /// (`merge = human`). It never carries a credential.
    fn merge_command(&self, number: u64, head_sha: &str, key: &str) -> String;
}

/// The real [`Forge`]: the `gh` CLI.
pub struct GhCli {
    program: PathBuf,
    repo: String,
    host: String,
    token: Secret,
    config_dir: PathBuf,
    merge_author_email: Option<String>,
}

impl std::fmt::Debug for GhCli {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GhCli")
            .field("program", &self.program)
            .field("repo", &self.repo)
            .field("host", &self.host)
            .finish_non_exhaustive()
    }
}

/// What [`GhCli`] needs.
#[derive(Debug, Clone)]
pub struct GhSettings {
    /// The gh executable (an absolute path, so `PATH` can't substitute another).
    pub program: PathBuf,
    /// `owner/name`.
    pub repo: String,
    /// The forge host, `github.com` by default.
    pub host: String,
    /// The token gh acts with; passed only as `GH_TOKEN`, and registered with the run store's
    /// redactor by [`GhCli::new`].
    pub token: Secret,
    /// A directory only the runner can read, used as gh's configuration directory.
    pub config_dir: PathBuf,
    /// The email a `merge = auto` squash merge is authored with, when the repository wants one.
    pub merge_author_email: Option<String>,
}

impl GhCli {
    /// Registers the token with `store`'s redactor (every run's record is redacted of it), then
    /// checks the settings.
    pub fn new(settings: GhSettings, store: &RunStore) -> Result<Self, ForgeError> {
        if !store.register_secret(settings.token.expose()) {
            return Err(forge_error(
                "gh settings",
                "the token is too short to be one",
            ));
        }
        let name_ok = |s: &str| {
            !s.is_empty()
                && s.len() <= 100
                && !s.starts_with(['-', '.'])
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        };
        let repo_ok = settings
            .repo
            .split_once('/')
            .is_some_and(|(owner, name)| name_ok(owner) && name_ok(name));
        if !repo_ok {
            return Err(forge_error(
                "gh settings",
                "the repository must be owner/name",
            ));
        }
        let host_ok = name_ok(&settings.host)
            && settings
                .host
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-".contains(&b));
        if !host_ok {
            return Err(forge_error("gh settings", "the host must be a host name"));
        }
        if !settings.program.is_absolute() || !settings.config_dir.is_absolute() {
            return Err(forge_error(
                "gh settings",
                "gh and its configuration directory must be absolute paths",
            ));
        }
        if let Some(email) = &settings.merge_author_email {
            let ok = !email.is_empty()
                && email.len() <= 254
                && email.contains('@')
                && !email.starts_with('-')
                && email
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"@._+-".contains(&b));
            if !ok {
                return Err(forge_error(
                    "gh settings",
                    "the merge author email is not plain",
                ));
            }
        }
        Ok(Self {
            program: settings.program,
            repo: settings.repo,
            host: settings.host,
            token: settings.token,
            config_dir: settings.config_dir,
            merge_author_email: settings.merge_author_email,
        })
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(&self.program);
        // Not in any repository: `gh pr merge --delete-branch` would otherwise act on a local
        // checkout it found in the working directory.
        cmd.current_dir(&self.config_dir).env_clear();
        for name in ["LANG", "LC_ALL", "TZ"] {
            if let Some(value) = std::env::var_os(name) {
                cmd.env(name, value);
            }
        }
        // A fixed PATH: gh runs git itself, with the token in its environment.
        cmd.env("PATH", crate::git::SAFE_PATH)
            .env("GH_TOKEN", self.token.expose())
            .env("GH_HOST", &self.host)
            .env("GH_CONFIG_DIR", &self.config_dir)
            .env("GH_PROMPT_DISABLED", "1")
            .env("GH_NO_UPDATE_NOTIFIER", "1")
            .env("GH_SPINNER_DISABLED", "1")
            .env("NO_COLOR", "1");
        cmd
    }

    /// Runs gh with `args` (and `stdin`); its stdout on success.
    fn gh(
        &self,
        action: &'static str,
        args: &[&str],
        stdin: Option<&[u8]>,
    ) -> Result<Vec<u8>, ForgeError> {
        let mut cmd = self.command();
        cmd.args(args);
        let out = proc::run(cmd, stdin, GH_TIMEOUT)
            .map_err(|err| forge_error(action, err.to_string()))?;
        if !out.success() {
            let mut detail = printable_tail(&out.stderr, MAX_DETAIL);
            if detail.is_empty() {
                detail = printable_tail(&out.stdout, MAX_DETAIL);
            }
            return Err(forge_error(action, detail));
        }
        Ok(out.stdout)
    }

    fn api_json<T: for<'de> Deserialize<'de>>(
        &self,
        action: &'static str,
        args: &[&str],
        stdin: Option<&[u8]>,
    ) -> Result<T, ForgeError> {
        let out = self.gh(action, args, stdin)?;
        serde_json::from_slice(&out)
            .map_err(|err| forge_error(action, format!("unexpected answer: {err}")))
    }
}

#[derive(Deserialize)]
struct PullOut {
    number: u64,
    html_url: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    merged: bool,
    #[serde(default)]
    merge_commit_sha: Option<String>,
    head: HeadOut,
    base: BaseOut,
}

#[derive(Deserialize)]
struct HeadOut {
    sha: String,
    #[serde(default)]
    repo: Option<RepoOut>,
}

#[derive(Deserialize)]
struct BaseOut {
    #[serde(rename = "ref")]
    name: String,
}

#[derive(Deserialize)]
struct RepoOut {
    full_name: String,
}

fn pr_ref(action: &'static str, pull: &PullOut) -> Result<PrRef, ForgeError> {
    let printable = pull
        .html_url
        .chars()
        .all(|c| !c.is_control() && !c.is_whitespace());
    if !pull.html_url.starts_with("https://") || !printable || pull.html_url.len() > 300 {
        return Err(forge_error(action, "the PR's URL is not an https URL"));
    }
    Ok(PrRef {
        number: pull.number,
        url: pull.html_url.clone(),
    })
}

impl GhCli {
    /// Whether the PR's head branch is in this repository (a fork's PR never is the runner's).
    fn same_repo(&self, pull: &PullOut) -> bool {
        pull.head
            .repo
            .as_ref()
            .is_some_and(|r| r.full_name.eq_ignore_ascii_case(&self.repo))
    }
}

impl GhCli {
    /// `gh`'s arguments for [`Forge::merge`]: the runner's own validated text only.
    fn merge_args(
        &self,
        number: u64,
        head_sha: &str,
        key: &str,
    ) -> Result<Vec<String>, ForgeError> {
        if !is_full_sha(head_sha) {
            return Err(forge_error(
                "merge the PR",
                "the head must be a full commit id",
            ));
        }
        if !crate::is_issue_key(key) {
            return Err(forge_error(
                "merge the PR",
                "the issue key is not PROJECT-123",
            ));
        }
        let mut args: Vec<String> = [
            "pr",
            "merge",
            &number.to_string(),
            "--repo",
            &self.repo,
            "--squash",
            "--delete-branch",
            "--match-head-commit",
            head_sha,
            "--subject",
            &format!("{key}: merge the runner's delivery (PR {number})"),
            "--body",
            &format!("Refs {key}"),
        ]
        .map(str::to_owned)
        .into();
        if let Some(email) = &self.merge_author_email {
            args.extend(["--author-email".to_owned(), email.clone()]);
        }
        Ok(args)
    }
}

/// `arg` as one shell word: bare when it is plain, else single-quoted (a leading `=` too, which
/// zsh expands).
fn shell_quote(arg: &str) -> String {
    let plain = !arg.is_empty()
        && !arg.starts_with('=')
        && arg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./:@+=,".contains(&b));
    if plain {
        arg.to_owned()
    } else {
        format!("'{}'", arg.replace('\'', r"'\''"))
    }
}

#[derive(Deserialize)]
struct CheckRunsOut {
    #[serde(default)]
    check_runs: Vec<CheckRunOut>,
}

#[derive(Deserialize)]
struct CheckRunOut {
    name: String,
    status: String,
    #[serde(default)]
    conclusion: Option<String>,
}

#[derive(Deserialize)]
struct StatusOut {
    #[serde(default)]
    statuses: Vec<StatusEntryOut>,
}

#[derive(Deserialize)]
struct StatusEntryOut {
    context: String,
    state: String,
}

impl Forge for GhCli {
    fn find_pr(&self, head: &str, base: &str) -> Result<Option<PrRef>, ForgeError> {
        savvagent_runner_prepare::validate_branch_name(head)
            .and_then(|()| savvagent_runner_prepare::validate_branch_name(base))
            .map_err(|err| forge_error("find the PR", err.to_string()))?;
        let owner = self.repo.split_once('/').map_or("", |(o, _)| o);
        let path = format!("repos/{}/pulls", self.repo);
        let head_q = format!("head={owner}:{head}");
        let pulls: Vec<PullOut> = self.api_json(
            "find the PR",
            &[
                "api",
                "--method",
                "GET",
                &path,
                "-f",
                &head_q,
                "-f",
                "state=open",
            ],
            None,
        )?;
        // Only a PR from this repository's branch into `base` is the runner's to adopt.
        pulls
            .iter()
            .find(|p| p.base.name == base && self.same_repo(p))
            .map(|p| pr_ref("find the PR", p))
            .transpose()
    }

    fn open_pr(&self, pr: &NewPr) -> Result<PrRef, ForgeError> {
        let path = format!("repos/{}/pulls", self.repo);
        let request = serde_json::json!({
            "title": pr.title,
            "body": pr.body,
            "head": pr.head,
            "base": pr.base,
        });
        let pull: PullOut = self.api_json(
            "open the PR",
            &["api", "--method", "POST", &path, "--input", "-"],
            Some(request.to_string().as_bytes()),
        )?;
        pr_ref("open the PR", &pull)
    }

    fn update_body(&self, number: u64, body: &str) -> Result<(), ForgeError> {
        let path = format!("repos/{}/pulls/{number}", self.repo);
        let request = serde_json::json!({ "body": body });
        self.gh(
            "update the PR",
            &["api", "--method", "PATCH", &path, "--input", "-"],
            Some(request.to_string().as_bytes()),
        )
        .map(drop)
    }

    fn pr_status(&self, number: u64) -> Result<PrStatus, ForgeError> {
        let path = format!("repos/{}/pulls/{number}", self.repo);
        let pull: PullOut = self.api_json("read the PR", &["api", &path], None)?;
        if !is_full_sha(&pull.head.sha) {
            return Err(forge_error(
                "read the PR",
                "the PR's head is not a commit id",
            ));
        }
        if !self.same_repo(&pull) {
            return Err(forge_error(
                "read the PR",
                "the PR's head is in another repository",
            ));
        }
        let state = match (pull.state.as_str(), pull.merged) {
            (_, true) => {
                let sha = pull.merge_commit_sha.unwrap_or_default();
                if !is_full_sha(&sha) {
                    return Err(forge_error(
                        "read the PR",
                        "merged without a merge commit id",
                    ));
                }
                PrState::Merged { merge_sha: sha }
            }
            ("open", false) => PrState::Open,
            ("closed", false) => PrState::Closed,
            _ => return Err(forge_error("read the PR", "unknown PR state")),
        };
        Ok(PrStatus {
            state,
            head_sha: pull.head.sha,
            base: pull.base.name,
        })
    }

    fn merge(&self, number: u64, head_sha: &str, key: &str) -> Result<(), ForgeError> {
        let args = self.merge_args(number, head_sha, key)?;
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        self.gh("merge the PR", &args, None).map(drop)
    }

    fn checks(&self, sha: &str) -> Result<CheckReport, ForgeError> {
        if !is_full_sha(sha) {
            return Err(forge_error(
                "read the checks",
                "the commit must be a full commit id",
            ));
        }
        // Each read stands alone: a token that may read one of them still shows what it can.
        let runs_path = format!("repos/{}/commits/{sha}/check-runs?per_page=100", self.repo);
        let runs = self.api_json::<CheckRunsOut>("read the checks", &["api", &runs_path], None);
        let status_path = format!("repos/{}/commits/{sha}/status?per_page=100", self.repo);
        let statuses = self.api_json::<StatusOut>("read the checks", &["api", &status_path], None);
        let unread = match (&runs, &statuses) {
            (Err(err), Err(_)) => return Err(err.clone()),
            (Err(_), Ok(_)) => Some("check runs"),
            (Ok(_), Err(_)) => Some("commit statuses"),
            (Ok(_), Ok(_)) => None,
        };
        let mut checks: Vec<CheckState> = runs
            .map(|runs| runs.check_runs)
            .unwrap_or_default()
            .into_iter()
            .map(|run| CheckState {
                name: run.name,
                state: run.conclusion.unwrap_or(run.status),
            })
            .collect();
        checks.extend(
            statuses
                .map(|out| out.statuses)
                .unwrap_or_default()
                .into_iter()
                .map(|status| CheckState {
                    name: status.context,
                    state: status.state,
                }),
        );
        Ok(CheckReport { checks, unread })
    }

    fn merge_command(&self, number: u64, head_sha: &str, key: &str) -> String {
        match self.merge_args(number, head_sha, key) {
            Ok(args) => std::iter::once("gh".to_owned())
                .chain(args.iter().map(|arg| shell_quote(arg)))
                .collect::<Vec<_>>()
                .join(" "),
            Err(err) => format!("(no merge command: {err})"),
        }
    }
}
