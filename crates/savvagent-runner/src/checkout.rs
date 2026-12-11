//! The git checkout a command is started in (RUN-34): `init` sets up the repository it belongs
//! to, and `run` works only that repository's jobs.
//!
//! git runs in delivery's bare environment ([`savvagent_runner_deliver::bare_git`]): no global
//! or system configuration, hooks and fsmonitor off, so a checkout's own configuration cannot
//! make the runner run anything. Only the `origin` remote's GitHub `owner/name` is kept; the URL
//! itself (which may carry a credential) is never printed or sent anywhere.

use std::path::{Path, PathBuf};

use savvagent_runner_deliver::git_output;

use crate::host_config::github_ok;

/// A checkout of a GitHub repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkout {
    /// Its top directory.
    pub toplevel: PathBuf,
    /// `owner/name` of its `origin` remote on github.com.
    pub github: String,
}

impl Checkout {
    /// The checkout `dir` is in. The error says what is missing; it never quotes the remote URL.
    pub fn find(dir: &Path) -> Result<Self, String> {
        let toplevel = git_output(dir, &["rev-parse", "--show-toplevel"])
            .map_err(|_| format!("{} is not inside a git checkout", dir.display()))?;
        let url = git_output(dir, &["remote", "get-url", "origin"])
            .map_err(|_| "the checkout has no `origin` remote".to_owned())?;
        let github = parse_github_remote(&url).ok_or_else(|| {
            "the checkout's `origin` is not a github.com repository (https://github.com/<owner>/<name>, \
             git@github.com:<owner>/<name> or ssh://git@github.com/<owner>/<name>)"
                .to_owned()
        })?;
        Ok(Self {
            toplevel: PathBuf::from(toplevel),
            github,
        })
    }

    /// The URL the runner clones from and names the repository by: `https://github.com/<github>.git`.
    pub fn https_url(&self) -> String {
        https_url(&self.github)
    }
}

/// `https://github.com/<owner/name>.git`.
pub fn https_url(github: &str) -> String {
    format!("https://github.com/{github}.git")
}

/// `owner/name` of a github.com remote URL: `https://[user@]github.com/o/n[.git][/]`,
/// `git@github.com:o/n[.git]` or `ssh://git@github.com[:port]/o/n[.git]`. Anything else, or an
/// owner or name the host configuration would refuse, is `None`.
pub fn parse_github_remote(url: &str) -> Option<String> {
    let url = url.trim();
    let path = if let Some(rest) = url.strip_prefix("https://") {
        let (authority, path) = rest.split_once('/')?;
        let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        (host.eq_ignore_ascii_case("github.com")).then_some(path)?
    } else if let Some(rest) = url.strip_prefix("ssh://") {
        let (authority, path) = rest.split_once('/')?;
        let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        let host = host.split_once(':').map_or(host, |(h, _)| h);
        (host.eq_ignore_ascii_case("github.com")).then_some(path)?
    } else {
        let (authority, path) = url.split_once(':')?;
        let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        (host.eq_ignore_ascii_case("github.com") && !path.starts_with('/')).then_some(path)?
    };
    let path = path.strip_suffix('/').unwrap_or(path);
    let path = path.strip_suffix(".git").unwrap_or(path);
    github_ok(path).then(|| path.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn github_remotes_in_every_usual_form_parse() {
        for url in [
            "https://github.com/savvagent/runner.git",
            "https://github.com/savvagent/runner",
            "https://github.com/savvagent/runner/",
            "https://x-access-token:fake-not-a-secret@github.com/savvagent/runner.git",
            "git@github.com:savvagent/runner.git",
            "git@github.com:savvagent/runner",
            "ssh://git@github.com/savvagent/runner.git",
            "ssh://git@github.com:22/savvagent/runner.git",
            "https://GitHub.com/savvagent/runner.git\n",
        ] {
            assert_eq!(
                parse_github_remote(url).as_deref(),
                Some("savvagent/runner"),
                "{url}"
            );
        }
    }

    #[test]
    fn other_hosts_and_odd_paths_are_refused() {
        for url in [
            "https://gitlab.com/savvagent/runner.git",
            "https://github.com.evil.example/savvagent/runner.git",
            "https://github.com/savvagent/runner/extra",
            "https://github.com/savvagent",
            "git@github.com:/savvagent/runner.git",
            "file:///srv/runner.git",
            "/srv/runner.git",
            "github.com/savvagent/runner",
            "https://github.com/-x/runner.git",
            "",
        ] {
            assert_eq!(parse_github_remote(url), None, "{url}");
        }
    }

    fn git(dir: &Path, args: &[&str]) {
        let status = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .arg("-C")
            .arg(dir)
            .args(args)
            .status()
            .expect("git runs");
        assert!(status.success(), "git {args:?}");
    }

    #[test]
    fn a_checkout_is_found_from_a_subdirectory() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(tmp.path()).expect("canonical");
        git(&root, &["init", "-q"]);
        git(
            &root,
            &[
                "remote",
                "add",
                "origin",
                "git@github.com:savvagent/runner.git",
            ],
        );
        let sub = root.join("crates/x");
        std::fs::create_dir_all(&sub).expect("sub");
        let found = Checkout::find(&sub).expect("found");
        assert_eq!(found.toplevel, root);
        assert_eq!(found.github, "savvagent/runner");
        assert_eq!(found.https_url(), "https://github.com/savvagent/runner.git");
    }

    #[test]
    fn no_checkout_or_no_github_origin_is_an_error_that_never_quotes_the_url() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let err = Checkout::find(tmp.path()).expect_err("not a checkout");
        assert!(err.contains("not inside a git checkout"), "{err}");
        git(tmp.path(), &["init", "-q"]);
        let err = Checkout::find(tmp.path()).expect_err("no origin");
        assert!(err.contains("no `origin`"), "{err}");
        git(
            tmp.path(),
            &[
                "remote",
                "add",
                "origin",
                "https://user:fake-secret-value@gitlab.example/a/b.git",
            ],
        );
        let err = Checkout::find(tmp.path()).expect_err("not github");
        assert!(err.contains("not a github.com repository"), "{err}");
        assert!(!err.contains("fake-secret-value"), "{err}");
    }
}
