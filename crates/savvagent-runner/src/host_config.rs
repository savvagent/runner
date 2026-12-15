//! The host configuration of `savvagent-runner run`: `$XDG_CONFIG_HOME/savvagent-runner/config.toml`.
//!
//! It names paths and repositories, never a secret: there is no field a token could go in, and
//! unknown fields are refused, so a pasted `token = "..."` is an error rather than a silent
//! plaintext secret on disk. The secrets come from the environment or the keyring
//! (`savvagent_runner_mcp::auth`).
//!
//! ```toml
//! slots = 2
//! claude = "/home/runner/.local/bin/claude"
//! gh = "/usr/bin/gh"
//! helper = "/usr/local/libexec/savvagent-sandbox-helper"
//! update_check = true   # ask GitHub at startup whether this build is behind main (RUN-58)
//!
//! [commit]
//! name = "savvagent-runner"
//! email = "runner@example.com"
//!
//! [[repos]]
//! slug = "runner"
//! github = "savvagent/runner"
//! clone = "/srv/savvagent-runner/clones/runner"
//! crate_seed = true     # pre-fill each job cache with the base commit's crates (off by default)
//!
//! [repos.sandbox]
//! egress = ["index.crates.io", "static.crates.io"]
//! expose = ["/home/runner/.rustup", "/home/runner/.cargo/bin"]
//! path = ["/home/runner/.cargo/bin"]
//! env = { RUSTUP_HOME = "/home/runner/.rustup", CARGO_HOME = "{job_cache}/cargo" }
//! ```
//!
//! A repository's `[repos.sandbox]` table ([`sandbox`]) is the only grant of egress and exposed
//! directories its jobs get.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use savvagent_runner_config::is_slug;
use savvagent_runner_slot::RepoSandbox;
use savvagent_runner_supervisor::CommitIdentity;
use serde::Deserialize;

pub mod sandbox;

/// The endpoint used when the file names none.
pub const DEFAULT_ENDPOINT: &str = "https://mcp.savvagent.com/mcp";
/// The most slots one runner may run.
pub const MAX_SLOTS: u32 = 16;
/// The largest config file read.
const MAX_BYTES: u64 = 64 * 1024;

/// Why the host configuration could not be used.
#[derive(Debug, thiserror::Error)]
pub enum HostConfigError {
    #[error(
        "cannot find the config directory: set XDG_CONFIG_HOME or HOME, or pass --config <file>"
    )]
    NoConfigDir,
    #[error("cannot read {}: {source}", path.display())]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{} is larger than {MAX_BYTES} bytes", path.display())]
    TooLarge { path: PathBuf },
    #[error("{0}")]
    Parse(String),
    #[error("{0}")]
    Invalid(String),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    slots: u32,
    host: Option<String>,
    endpoint: Option<String>,
    claude: PathBuf,
    gh: PathBuf,
    helper: PathBuf,
    commit: RawCommit,
    #[serde(default = "default_update_check")]
    update_check: bool,
    #[serde(default)]
    repos: Vec<RawRepo>,
}

/// `update_check` is on unless the file turns it off.
fn default_update_check() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCommit {
    name: String,
    email: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRepo {
    slug: String,
    github: String,
    clone: PathBuf,
    remote: Option<String>,
    trunk: Option<String>,
    #[serde(default)]
    crate_seed: bool,
    #[serde(default)]
    sandbox: sandbox::RawSandbox,
}

/// One repository the runner takes work from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoConfig {
    /// The slug the repository is registered under in Savvagent.
    pub slug: String,
    /// `owner/name` on GitHub.
    pub github: String,
    /// The runner's own clone.
    pub clone: PathBuf,
    /// The clone's remote to fetch from and push to.
    pub remote: String,
    /// The trunk.
    pub trunk: String,
    /// Egress, read-only directories and variables for every sandboxed command of its jobs.
    /// Checked against the filesystem by [`HostConfig::check_exposures`] at startup.
    pub sandbox: RepoSandbox,
    /// Whether the runner keeps a crate seed for this repository (`crate_seed = true`, off by
    /// default): `.crate` files it fills from the base commit's `Cargo.lock`, outside the
    /// sandbox, and copies into each fresh job cache. Needs `CARGO_HOME` in the job cache.
    pub crate_seed: bool,
}

/// The validated host configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostConfig {
    /// Agents run at once, 1 to [`MAX_SLOTS`].
    pub slots: u32,
    /// This machine's name in the agent identities.
    pub host: String,
    /// The Savvagent MCP endpoint.
    pub endpoint: String,
    pub claude: PathBuf,
    pub gh: PathBuf,
    pub helper: PathBuf,
    pub commit_name: String,
    pub commit_email: String,
    /// Whether `run` asks GitHub at startup if this build is behind savvagent/runner `main`
    /// (RUN-58). Default true; `update_check = false` for a host that cannot or must not reach
    /// api.github.com.
    pub update_check: bool,
    /// At least one, slugs unique.
    pub repos: Vec<RepoConfig>,
}

/// `$XDG_CONFIG_HOME/savvagent-runner/config.toml` when `XDG_CONFIG_HOME` is absolute (the XDG
/// spec says to ignore a relative one), else `$HOME/.config/savvagent-runner/config.toml`.
pub fn default_path(
    xdg_config_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Result<PathBuf, HostConfigError> {
    let absolute = |v: Option<&OsStr>| v.map(PathBuf::from).filter(|p| p.is_absolute());
    let base = absolute(xdg_config_home)
        .or_else(|| absolute(home).map(|h| h.join(".config")))
        .ok_or(HostConfigError::NoConfigDir)?;
    Ok(base.join("savvagent-runner").join("config.toml"))
}

/// The default path from the process environment.
pub fn default_path_from_env() -> Result<PathBuf, HostConfigError> {
    default_path(
        std::env::var_os("XDG_CONFIG_HOME").as_deref(),
        std::env::var_os("HOME").as_deref(),
    )
}

impl HostConfig {
    /// Reads and validates the file at `path`.
    pub fn load(path: &Path) -> Result<Self, HostConfigError> {
        let read = |source| HostConfigError::Read {
            path: path.to_owned(),
            source,
        };
        let mut text = String::new();
        let file = std::fs::File::open(path).map_err(read)?;
        file.take(MAX_BYTES + 1)
            .read_to_string(&mut text)
            .map_err(read)?;
        if u64::try_from(text.len()).map_or(true, |len| len > MAX_BYTES) {
            return Err(HostConfigError::TooLarge {
                path: path.to_owned(),
            });
        }
        Self::from_toml_str(&text, hostname)
    }

    /// Parses and validates `text`. `default_host` names the machine when the file does not.
    pub fn from_toml_str(
        text: &str,
        default_host: impl FnOnce() -> String,
    ) -> Result<Self, HostConfigError> {
        let raw: Raw = toml::from_str(text).map_err(|err| parse_error(text, &err))?;
        let invalid = |msg: String| Err(HostConfigError::Invalid(msg));

        if !(1..=MAX_SLOTS).contains(&raw.slots) {
            return invalid(format!("slots must be 1 to {MAX_SLOTS}"));
        }
        let host = match raw.host {
            Some(host) => host,
            None => default_host(),
        };
        if host.is_empty() || host.len() > 64 || host.chars().any(char::is_control) {
            return invalid("host must be 1 to 64 characters, without control characters".into());
        }
        let endpoint = raw.endpoint.unwrap_or_else(|| DEFAULT_ENDPOINT.to_owned());
        if !endpoint_ok(&endpoint) {
            return invalid(
                "endpoint must be an https:// URL (plain http only to 127.0.0.1 or localhost)"
                    .into(),
            );
        }
        for (key, path) in [
            ("claude", &raw.claude),
            ("gh", &raw.gh),
            ("helper", &raw.helper),
        ] {
            if !path.is_absolute() {
                return invalid(format!("{key} must be an absolute path"));
            }
        }
        if CommitIdentity::new(&raw.commit.name, &raw.commit.email).is_err() {
            return invalid(
                "[commit] name and email must be non-empty, at most 256 characters, with no \
                 control characters, `<` or `>`"
                    .into(),
            );
        }
        if raw.repos.is_empty() {
            return invalid("at least one [[repos]] entry is required".into());
        }
        let mut seen = HashSet::new();
        let mut repos = Vec::with_capacity(raw.repos.len());
        for (index, repo) in raw.repos.into_iter().enumerate() {
            if !is_slug(&repo.slug, '-') {
                return invalid(format!(
                    "repos[{index}]: slug must be lowercase letters and digits joined by `-`"
                ));
            }
            if !seen.insert(repo.slug.clone()) {
                return invalid(format!("repos[{index}]: slug appears twice"));
            }
            if !github_ok(&repo.github) {
                return invalid(format!("repos[{index}]: github must be owner/name"));
            }
            if !repo.clone.is_absolute() {
                return invalid(format!("repos[{index}]: clone must be an absolute path"));
            }
            let remote = repo.remote.unwrap_or_else(|| "origin".to_owned());
            if !word_ok(&remote, false) {
                return invalid(format!(
                    "repos[{index}]: remote must be letters, digits, `.`, `_` and `-`"
                ));
            }
            let trunk = repo.trunk.unwrap_or_else(|| "main".to_owned());
            if !word_ok(&trunk, true) {
                return invalid(format!("repos[{index}]: trunk must be a plain branch name"));
            }
            let sandbox = sandbox::parse(&format!("repos[{index}].sandbox"), repo.sandbox)
                .map_err(HostConfigError::Invalid)?;
            if repo.crate_seed && sandbox.cargo_home_in_job_cache().is_none() {
                return invalid(format!(
                    "repos[{index}]: crate_seed needs CARGO_HOME in the job cache                      (`{{job_cache}}/...`, or unset)"
                ));
            }
            repos.push(RepoConfig {
                slug: repo.slug,
                github: repo.github,
                clone: repo.clone,
                remote,
                trunk,
                sandbox,
                crate_seed: repo.crate_seed,
            });
        }
        Ok(Self {
            slots: raw.slots,
            host,
            endpoint,
            claude: raw.claude,
            gh: raw.gh,
            helper: raw.helper,
            commit_name: raw.commit.name,
            commit_email: raw.commit.email,
            update_check: raw.update_check,
            repos,
        })
    }
}

impl HostConfig {
    /// Checks every repository's exposed directories against the filesystem and `protected`
    /// (see [`sandbox::check_exposures`]). `run` calls it once its own directories are known.
    pub fn check_exposures(&self, protected: &sandbox::Protected) -> Result<(), HostConfigError> {
        for (index, repo) in self.repos.iter().enumerate() {
            sandbox::check_exposures(&format!("repos[{index}].sandbox"), &repo.sandbox, protected)
                .map_err(HostConfigError::Invalid)?;
        }
        Ok(())
    }
}

/// A parse error without the offending source line: `toml`'s own display quotes it, and a
/// config someone pasted a token into must not echo the token back. Only the messages that name
/// a key (never a value) are kept; any other (a wrong type quotes the value) is reduced to its
/// line.
fn parse_error(text: &str, err: &toml::de::Error) -> HostConfigError {
    let line = err.span().map_or(0, |span| {
        text[..span.start.min(text.len())].matches('\n').count() + 1
    });
    let message = err.message();
    let keyed = ["unknown field", "missing field", "duplicate key"]
        .iter()
        .any(|prefix| message.starts_with(prefix));
    let reason = if keyed {
        message
    } else {
        "invalid syntax or a value of the wrong type"
    };
    HostConfigError::Parse(if line > 0 {
        format!("config line {line}: {reason}")
    } else {
        format!("config: {reason}")
    })
}

/// This machine's node name.
pub fn hostname() -> String {
    rustix::system::uname()
        .nodename()
        .to_string_lossy()
        .into_owned()
}

/// `https://...`, or `http://` to 127.0.0.1 or localhost (the host followed by end, `:` or `/`).
fn endpoint_ok(endpoint: &str) -> bool {
    if endpoint
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    if let Some(rest) = endpoint.strip_prefix("https://") {
        return !rest.is_empty() && !rest.starts_with(['/', ':', '?', '#', '@']);
    }
    let Some(rest) = endpoint.strip_prefix("http://") else {
        return false;
    };
    ["127.0.0.1", "localhost"].iter().any(|host| {
        rest.strip_prefix(host)
            .is_some_and(|tail| tail.is_empty() || tail.starts_with([':', '/']))
    })
}

/// `owner/name`, each part letters, digits, `.`, `_` and `-`, not starting with `-` or `.`.
pub(crate) fn github_ok(value: &str) -> bool {
    value.split_once('/').is_some_and(|(owner, name)| {
        [owner, name].iter().all(|part| {
            !part.is_empty()
                && part.len() <= 100
                && !part.starts_with(['-', '.'])
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
    })
}

/// A remote or branch name: letters, digits, `.`, `_`, `-` (and `/` for a branch), 1 to 64 bytes,
/// starting with a letter or digit, with no `..`.
fn word_ok(value: &str, slash: bool) -> bool {
    (1..=64).contains(&value.len())
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && !value.contains("..")
        && !value.ends_with(['/', '.'])
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b) || (slash && b == b'/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FULL: &str = r#"
slots = 2
host = "build-1"
endpoint = "https://mcp.example.com/mcp"
claude = "/opt/claude"
gh = "/usr/bin/gh"
helper = "/opt/helper"

[commit]
name = "savvagent-runner"
email = "runner@example.com"

[[repos]]
slug = "runner"
github = "savvagent/runner"
clone = "/srv/clones/runner"
remote = "upstream"
trunk = "develop"

[[repos]]
slug = "other-repo"
github = "savvagent/other"
clone = "/srv/clones/other"
"#;

    fn parse(text: &str) -> Result<HostConfig, HostConfigError> {
        HostConfig::from_toml_str(text, || "detected".to_owned())
    }

    fn refusal(text: &str) -> String {
        parse(text).expect_err("must be refused").to_string()
    }

    /// `FULL` with `from` replaced by `to`.
    fn with(from: &str, to: &str) -> String {
        assert!(FULL.contains(from), "{from} is not in the fixture");
        FULL.replacen(from, to, 1)
    }

    #[test]
    fn parses_a_full_file() {
        let config = parse(FULL).expect("parses");
        assert_eq!(config.slots, 2);
        assert_eq!(config.host, "build-1");
        assert_eq!(config.endpoint, "https://mcp.example.com/mcp");
        assert_eq!(config.claude, PathBuf::from("/opt/claude"));
        assert_eq!(config.commit_email, "runner@example.com");
        assert_eq!(config.repos.len(), 2);
        assert_eq!(config.repos[0].remote, "upstream");
        assert_eq!(config.repos[0].trunk, "develop");
    }

    #[test]
    fn optional_keys_have_defaults() {
        let text = FULL
            .replace("host = \"build-1\"\n", "")
            .replace("endpoint = \"https://mcp.example.com/mcp\"\n", "");
        let config = parse(&text).expect("parses");
        assert_eq!(config.host, "detected");
        assert_eq!(config.endpoint, DEFAULT_ENDPOINT);
        assert_eq!(config.repos[1].remote, "origin");
        assert_eq!(config.repos[1].trunk, "main");
    }

    #[test]
    fn the_update_check_is_on_unless_turned_off() {
        assert!(parse(FULL).expect("parses").update_check);
        let off = with("slots = 2\n", "slots = 2\nupdate_check = false\n");
        assert!(!parse(&off).expect("parses").update_check);
        let on = with("slots = 2\n", "slots = 2\nupdate_check = true\n");
        assert!(parse(&on).expect("parses").update_check);
        for bad in ["\"no\"", "0"] {
            let text = with("slots = 2\n", &format!("slots = 2\nupdate_check = {bad}\n"));
            assert!(
                matches!(parse(&text), Err(HostConfigError::Parse(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn the_default_host_is_the_machines_name() {
        assert!(!hostname().is_empty());
    }

    #[test]
    fn slots_must_be_one_to_sixteen() {
        for bad in ["0", "17", "100"] {
            let err = refusal(&with("slots = 2", &format!("slots = {bad}")));
            assert!(err.contains("slots must be 1 to 16"), "{err}");
        }
        for good in ["1", "16"] {
            parse(&with("slots = 2", &format!("slots = {good}"))).expect("in range");
        }
        assert!(matches!(
            parse(&with("slots = 2", "slots = -1")),
            Err(HostConfigError::Parse(_))
        ));
    }

    #[test]
    fn a_missing_required_key_is_refused() {
        for key in [
            "slots = 2\n",
            "claude = \"/opt/claude\"\n",
            "gh = \"/usr/bin/gh\"\n",
        ] {
            assert!(
                matches!(
                    parse(&FULL.replace(key, "")),
                    Err(HostConfigError::Parse(_))
                ),
                "{key}"
            );
        }
        let no_commit = FULL.replace(
            "[commit]\nname = \"savvagent-runner\"\nemail = \"runner@example.com\"\n",
            "",
        );
        assert!(matches!(parse(&no_commit), Err(HostConfigError::Parse(_))));
    }

    #[test]
    fn unknown_fields_are_refused_so_a_secret_has_nowhere_to_go() {
        for extra in [
            "token = \"fake-not-a-secret\"\n",
            "anthropic_api_key = \"fake-not-a-secret\"\n",
        ] {
            let err = refusal(&format!("{extra}{FULL}"));
            assert!(err.contains("unknown field"), "{err}");
            assert!(!err.contains("fake-not-a-secret"), "{err}");
        }
        // A wrong type quotes the value in `toml`'s message: the line number is all that stays.
        let err = refusal(&with("slots = 2", "slots = \"fake-not-a-secret\""));
        assert!(err.contains("config line"), "{err}");
        assert!(!err.contains("fake-not-a-secret"), "{err}");
        let err = refusal(&with(
            "slug = \"runner\"",
            "slug = \"runner\"\ntoken = \"x\"",
        ));
        assert!(err.contains("unknown field"), "{err}");
        let err = refusal(&with(
            "name = \"savvagent-runner\"",
            "name = \"a\"\npassword = \"x\"",
        ));
        assert!(err.contains("unknown field"), "{err}");
    }

    #[test]
    fn endpoints_must_be_https_or_loopback_http() {
        for good in [
            "https://mcp.savvagent.com/mcp",
            "http://127.0.0.1:8080/mcp",
            "http://localhost/mcp",
            "http://localhost:3000",
        ] {
            parse(&with("https://mcp.example.com/mcp", good))
                .unwrap_or_else(|e| panic!("{good}: {e}"));
        }
        for bad in [
            "http://mcp.example.com/mcp",
            "http://127.0.0.1.evil.example/mcp",
            "http://localhost.evil.example/mcp",
            "ftp://mcp.example.com",
            "mcp.example.com",
            "https://",
            "https:///mcp",
            "https://mcp.example.com/a b",
        ] {
            let err = refusal(&with("https://mcp.example.com/mcp", bad));
            assert!(err.contains("endpoint must be"), "{bad}: {err}");
        }
    }

    #[test]
    fn program_and_clone_paths_must_be_absolute() {
        for (from, to, key) in [
            ("\"/opt/claude\"", "\"claude\"", "claude"),
            ("\"/usr/bin/gh\"", "\"gh\"", "gh"),
            ("\"/opt/helper\"", "\"./helper\"", "helper"),
        ] {
            let err = refusal(&with(from, to));
            assert!(
                err.contains(&format!("{key} must be an absolute path")),
                "{err}"
            );
        }
        let err = refusal(&with("\"/srv/clones/runner\"", "\"clones/runner\""));
        assert!(err.contains("clone must be an absolute path"), "{err}");
    }

    #[test]
    fn at_least_one_repo_with_a_unique_slug_is_required() {
        let head = &FULL[..FULL.find("[[repos]]").expect("repos")];
        let err = refusal(head);
        assert!(err.contains("at least one [[repos]]"), "{err}");
        let err = refusal(&with("slug = \"other-repo\"", "slug = \"runner\""));
        assert!(err.contains("appears twice"), "{err}");
    }

    #[test]
    fn slugs_and_github_names_are_checked() {
        for bad in ["Runner", "run_ner", "-runner", "run--ner", ""] {
            let err = refusal(&with("slug = \"runner\"", &format!("slug = \"{bad}\"")));
            assert!(err.contains("slug must be"), "{bad}: {err}");
        }
        for bad in [
            "runner",
            "a/b/c",
            "/runner",
            "savvagent/",
            "-x/runner",
            "sav vagent/runner",
            "a/..",
        ] {
            let err = refusal(&with(
                "github = \"savvagent/runner\"",
                &format!("github = \"{bad}\""),
            ));
            assert!(err.contains("github must be owner/name"), "{bad}: {err}");
        }
    }

    #[test]
    fn validation_errors_name_the_field_and_never_echo_the_value() {
        const TOKEN: &str = "ghp_FAKEtokenValue0123456789abcdef";
        let cases = [
            (
                "slug = \"runner\"",
                format!("slug = \"{TOKEN}\""),
                "repos[0]: slug",
            ),
            (
                "github = \"savvagent/runner\"",
                format!("github = \"{TOKEN}\""),
                "repos[0]: github",
            ),
            (
                "remote = \"upstream\"",
                format!("remote = \"{TOKEN} x\""),
                "repos[0]: remote",
            ),
            (
                "trunk = \"develop\"",
                format!("trunk = \"{TOKEN} x\""),
                "repos[0]: trunk",
            ),
            ("slots = 2", "slots = 999".to_owned(), "slots must be"),
        ];
        for (from, to, field) in cases {
            let err = refusal(&with(from, &to));
            assert!(err.contains(field), "{field}: {err}");
            assert!(!err.contains(TOKEN), "the value was echoed: {err}");
            assert!(!err.contains("999"), "the value was echoed: {err}");
        }
        // A later repository is named by its index.
        let twice = format!(
            "{FULL}\n[[repos]]\nslug = \"{TOKEN}\"\ngithub = \"a/b\"\nclone = \"/srv/b\"\n"
        );
        let err = refusal(&twice);
        assert!(err.contains("repos[2]: slug"), "{err}");
        assert!(!err.contains(TOKEN), "{err}");
    }

    /// RUN-28: `[repos.sandbox]` is optional, parsed per repository, and its errors name the
    /// repository.
    #[test]
    fn a_repos_sandbox_table_is_parsed_and_checked() {
        let config = parse(FULL).expect("parses");
        assert_eq!(config.repos[0].sandbox, RepoSandbox::default());
        let text = format!(
            "{FULL}[repos.sandbox]\negress = [\"index.crates.io\"]\n\
             expose = [\"/opt/rustup\"]\nenv = {{ RUSTUP_HOME = \"/opt/rustup\" }}\n"
        );
        let config = parse(&text).expect("parses");
        assert_eq!(config.repos[1].sandbox.egress, ["index.crates.io"]);
        assert_eq!(
            config.repos[1].sandbox.expose,
            [PathBuf::from("/opt/rustup")]
        );
        assert_eq!(config.repos[0].sandbox, RepoSandbox::default());

        let err = refusal(&format!(
            "{FULL}[repos.sandbox]\negress = [\"127.0.0.1:22\"]\n"
        ));
        assert!(err.starts_with("repos[1].sandbox.egress[0]:"), "{err}");
        let err = refusal(&format!("{FULL}[repos.sandbox]\nwritable = [\"/x\"]\n"));
        assert!(err.contains("unknown field"), "{err}");
    }

    /// The README documents the crate seed: the setting, where it lives, when it is refilled,
    /// and why only the runner writes it.
    #[test]
    fn the_readme_documents_the_crate_seed() {
        let readme = include_str!("../../../README.md");
        let start = readme
            .find("#### A repository's crate seed")
            .expect("crate seed section");
        let section = &readme[start..];
        for needle in [
            "`crate_seed = true`",
            "**Where it lives.**",
            "<state>/crate-seeds/<slug>",
            "**When it is filled.**",
            "cargo fetch --locked",
            "**Why only the runner writes it.**",
        ] {
            assert!(section.contains(needle), "README lacks {needle}");
        }
    }

    /// A repository's crate seed is off unless `crate_seed = true`, and needs the job's
    /// `CARGO_HOME` in its job cache.
    #[test]
    fn the_crate_seed_is_off_by_default_and_needs_cargo_home_in_the_job_cache() {
        let config = parse(FULL).expect("parses");
        assert!(config.repos.iter().all(|r| !r.crate_seed));
        let on = format!("{FULL}crate_seed = true\n");
        let config = parse(&on).expect("parses");
        assert!(!config.repos[0].crate_seed);
        assert!(config.repos[1].crate_seed);
        let cached = format!("{on}[repos.sandbox]\nenv = {{ CARGO_HOME = \"{{job_cache}}/c\" }}\n");
        assert!(parse(&cached).expect("parses").repos[1].crate_seed);
        let fixed = format!("{on}[repos.sandbox]\nenv = {{ CARGO_HOME = \"/opt/cargo\" }}\n");
        let err = refusal(&fixed);
        assert!(
            err.contains("repos[1]: crate_seed needs CARGO_HOME"),
            "{err}"
        );
    }

    #[test]
    fn remote_and_trunk_are_plain_names() {
        for bad in ["-x", "a b", "a..b", "a/b", ""] {
            let err = refusal(&with(
                "remote = \"upstream\"",
                &format!("remote = \"{bad}\""),
            ));
            assert!(err.contains("remote must be"), "{bad}: {err}");
        }
        for bad in ["-x", "a b", "a..b", "a/", "--upload-pack=x"] {
            let err = refusal(&with("trunk = \"develop\"", &format!("trunk = \"{bad}\"")));
            assert!(err.contains("trunk must be"), "{bad}: {err}");
        }
        parse(&with("trunk = \"develop\"", "trunk = \"release/1.x\"")).expect("a slash is fine");
    }

    #[test]
    fn the_commit_identity_is_checked() {
        for (from, to) in [
            ("email = \"runner@example.com\"", "email = \"\""),
            (
                "email = \"runner@example.com\"",
                "email = \"a<b@example.com\"",
            ),
            ("name = \"savvagent-runner\"", "name = \"  \""),
        ] {
            let err = refusal(&with(from, to));
            assert!(err.contains("[commit] name and email"), "{err}");
        }
    }

    #[test]
    fn host_must_be_plain() {
        for bad in ["", "a\\nb"] {
            let err = refusal(&with("host = \"build-1\"", &format!("host = \"{bad}\"")));
            assert!(err.contains("host must be"), "{err}");
        }
        let long = "h".repeat(65);
        assert!(refusal(&with("build-1", &long)).contains("host must be"));
    }

    #[test]
    fn the_default_path_follows_xdg() {
        let path =
            default_path(Some(OsStr::new("/xdg")), Some(OsStr::new("/home/u"))).expect("path");
        assert_eq!(path, PathBuf::from("/xdg/savvagent-runner/config.toml"));
        let path = default_path(None, Some(OsStr::new("/home/u"))).expect("path");
        assert_eq!(
            path,
            PathBuf::from("/home/u/.config/savvagent-runner/config.toml")
        );
        // A relative XDG_CONFIG_HOME is ignored.
        let path =
            default_path(Some(OsStr::new("rel")), Some(OsStr::new("/home/u"))).expect("path");
        assert_eq!(
            path,
            PathBuf::from("/home/u/.config/savvagent-runner/config.toml")
        );
        assert!(matches!(
            default_path(Some(OsStr::new("rel")), None),
            Err(HostConfigError::NoConfigDir)
        ));
    }

    #[test]
    fn load_reads_a_file_and_refuses_a_large_or_missing_one() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        std::fs::write(&path, FULL).expect("write");
        assert_eq!(HostConfig::load(&path).expect("loads").slots, 2);

        std::fs::write(
            &path,
            " ".repeat(usize::try_from(MAX_BYTES).expect("small") + 1),
        )
        .expect("write");
        assert!(matches!(
            HostConfig::load(&path),
            Err(HostConfigError::TooLarge { .. })
        ));
        assert!(matches!(
            HostConfig::load(&dir.path().join("absent.toml")),
            Err(HostConfigError::Read { .. })
        ));
    }
}
