//! Writing the host configuration (RUN-34): a new file, or one more `[[repos]]` entry appended
//! to an existing one with its text (comments included) kept. Every text is checked with
//! [`HostConfig::from_toml_str`] before it is written, so `init` only ever writes what `run`
//! accepts, and the write is atomic (a temporary file in the same directory, then a rename).

use std::fs::{DirBuilder, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::{Path, PathBuf};

use crate::host_config::{DEFAULT_ENDPOINT, HostConfig, RepoConfig};

/// The registries a Rust repository's jobs reach (the sparse index and the crate downloads).
const CRATES_IO: [&str; 2] = ["index.crates.io", "static.crates.io"];

/// The machine-wide part of a new configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewHost {
    pub endpoint: String,
    pub claude: PathBuf,
    pub gh: PathBuf,
    pub helper: PathBuf,
    pub commit_name: String,
    pub commit_email: String,
}

/// One `[[repos]]` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewRepo {
    pub slug: String,
    pub github: String,
    pub clone: PathBuf,
    pub trunk: String,
    /// The runner's home, when the repository gets the Rust toolchain grant.
    pub rust_home: Option<PathBuf>,
}

/// A TOML basic string holding `value`.
fn quoted(value: &str) -> String {
    toml::Value::String(value.to_owned()).to_string()
}

fn path_str<'a>(what: &str, path: &'a Path) -> Result<&'a str, String> {
    path.to_str()
        .ok_or_else(|| format!("{what} {} is not valid UTF-8", path.display()))
}

/// Whether `toplevel` is a Rust repository (`rust-toolchain.toml`, `rust-toolchain` or
/// `Cargo.toml` at its top) and `home` has rustup's toolchains and cargo's binaries to expose:
/// then its jobs get the README's grant ("What a Rust repository needs").
pub fn wants_rust_grant(toplevel: &Path, home: &Path) -> bool {
    let rust = ["rust-toolchain.toml", "rust-toolchain", "Cargo.toml"]
        .iter()
        .any(|f| toplevel.join(f).is_file());
    rust && home.join(".rustup").is_dir() && home.join(".cargo/bin").is_dir()
}

/// The `[[repos]]` block for `repo`.
pub fn render_repo(repo: &NewRepo) -> Result<String, String> {
    let mut text = format!(
        "[[repos]]\nslug = {}\ngithub = {}\nclone = {}\n",
        quoted(&repo.slug),
        quoted(&repo.github),
        quoted(path_str("the clone path", &repo.clone)?),
    );
    if repo.trunk != "main" {
        text.push_str(&format!("trunk = {}\n", quoted(&repo.trunk)));
    }
    if let Some(home) = &repo.rust_home {
        let rustup = path_str("the home", &home.join(".rustup"))?.to_owned();
        let cargo_bin = path_str("the home", &home.join(".cargo/bin"))?.to_owned();
        let egress: Vec<String> = CRATES_IO.iter().map(|h| quoted(h)).collect();
        text.push_str(&format!(
            "\n[repos.sandbox]\negress = [{}]\nexpose = [{}, {}]\npath = [{}]\n\
             env = {{ RUSTUP_HOME = {}, CARGO_HOME = {} }}\n",
            egress.join(", "),
            quoted(&rustup),
            quoted(&cargo_bin),
            quoted(&cargo_bin),
            quoted(&rustup),
            quoted("{job_cache}/cargo"),
        ));
    }
    Ok(text)
}

/// A whole new configuration: `slots = 1`, the host's paths and identity, and `repo`.
pub fn render_new(host: &NewHost, repo: &NewRepo) -> Result<String, String> {
    let mut text = String::from("slots = 1\n");
    if host.endpoint != DEFAULT_ENDPOINT {
        text.push_str(&format!("endpoint = {}\n", quoted(&host.endpoint)));
    }
    text.push_str(&format!(
        "claude = {}\ngh = {}\nhelper = {}\n\n[commit]\nname = {}\nemail = {}\n\n",
        quoted(path_str("claude", &host.claude)?),
        quoted(path_str("gh", &host.gh)?),
        quoted(path_str("helper", &host.helper)?),
        quoted(&host.commit_name),
        quoted(&host.commit_email),
    ));
    text.push_str(&render_repo(repo)?);
    Ok(text)
}

/// `existing` with `repo`'s block appended.
pub fn append_repo(existing: &str, repo: &NewRepo) -> Result<String, String> {
    let mut text = existing.to_owned();
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push('\n');
    text.push_str(&render_repo(repo)?);
    Ok(text)
}

/// `existing` with its top-level `claude = ...` line replaced by `claude`, every other line (and
/// comment) kept. An error when there is no such line before the first table.
pub fn set_claude(existing: &str, claude: &Path) -> Result<String, String> {
    let line = format!("claude = {}", quoted(path_str("claude", claude)?));
    let mut done = false;
    let mut in_table = false;
    let mut out = Vec::new();
    for current in existing.split_inclusive('\n') {
        let trimmed = current.trim_start();
        in_table |= trimmed.starts_with('[');
        let is_claude = trimmed
            .strip_prefix("claude")
            .is_some_and(|rest| rest.trim_start().starts_with('='));
        if !done && !in_table && is_claude {
            out.push(line.clone());
            out.push(if current.ends_with('\n') { "\n" } else { "" }.to_owned());
            done = true;
        } else {
            out.push(current.to_owned());
        }
    }
    if done {
        Ok(out.concat())
    } else {
        Err("the configuration has no top-level `claude = ...` line to update".to_owned())
    }
}

/// The configured entry for the GitHub repository `github`, if any. An entry that holds `slug`
/// for another repository is an error naming the conflict.
pub fn configured<'a>(
    config: &'a HostConfig,
    slug: &str,
    github: &str,
) -> Result<Option<&'a RepoConfig>, String> {
    if let Some(entry) = config
        .repos
        .iter()
        .find(|r| r.github.eq_ignore_ascii_case(github))
    {
        return Ok(Some(entry));
    }
    match config.repos.iter().find(|r| r.slug == slug) {
        Some(other) => Err(format!(
            "the configuration already has the slug `{slug}` for {}, not {github}: fix that \
             entry by hand",
            other.github
        )),
        None => Ok(None),
    }
}

/// Checks `text` as `run` would, then writes it to `path` atomically: its directory is made
/// (0700) when missing; a new file is 0600, an existing one keeps its mode, whatever the umask.
/// A symlink at `path` is refused rather than replaced.
pub fn write(path: &Path, text: &str) -> Result<HostConfig, String> {
    let config = HostConfig::from_toml_str(text, crate::host_config::hostname).map_err(|err| {
        format!("the configuration init built is invalid ({err}); nothing was written")
    })?;
    let dir = path
        .parent()
        .ok_or_else(|| format!("{} has no directory", path.display()))?;
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|err| format!("cannot make {}: {err}", dir.display()))?;
    let mode = match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!(
                "{} is a symlink; init does not replace it: add the entry by hand",
                path.display()
            ));
        }
        // The file names programs the runner executes: one others may write is refused.
        Ok(meta)
            if meta.permissions().mode() & 0o022 != 0
                || meta.uid() != rustix::process::getuid().as_raw() =>
        {
            return Err(format!(
                "{} is writable by others or not owned by the runner's user: fix that \
                 (`chmod go-w`) and run init again",
                path.display()
            ));
        }
        Ok(meta) => meta.permissions().mode() & 0o777,
        Err(_) => 0o600,
    };
    let tmp = dir.join(format!(".config.toml.init-{}", std::process::id()));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?;
        // Set on the open file too: the creation mode is masked by the umask, so a kept 0644
        // would otherwise come back 0600 under a umask of 077.
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)?;
        std::fs::File::open(dir)?.sync_all()
    })();
    if let Err(err) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("cannot write {}: {err}", path.display()));
    }
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host() -> NewHost {
        NewHost {
            endpoint: DEFAULT_ENDPOINT.to_owned(),
            claude: PathBuf::from("/opt/claude/2.1.341/claude"),
            gh: PathBuf::from("/usr/bin/gh"),
            helper: PathBuf::from("/usr/local/libexec/savvagent-sandbox-helper"),
            commit_name: "Rob \"R\" Hicks".to_owned(),
            commit_email: "rob@example.com".to_owned(),
        }
    }

    fn repo(slug: &str, github: &str) -> NewRepo {
        NewRepo {
            slug: slug.to_owned(),
            github: github.to_owned(),
            clone: PathBuf::from(format!(
                "/home/u/.local/share/savvagent-runner/clones/{slug}"
            )),
            trunk: "main".to_owned(),
            rust_home: None,
        }
    }

    /// AC-1: `claude` is pointed at the copy; every other line, comments included, is kept.
    #[test]
    fn claude_is_set_to_the_copy_and_the_rest_is_kept() {
        let text = format!(
            "# my runner\n{}",
            render_new(&host(), &repo("runner", "savvagent/runner")).expect("renders")
        );
        let copy = Path::new("/opt/savvagent-runner/claude/2.1.341/claude");
        let updated = set_claude(&text, copy).expect("set");
        assert_eq!(parse(&updated).claude, copy);
        assert!(
            updated.starts_with("# my runner\nslots = 1\nclaude = "),
            "{updated}"
        );
        assert_eq!(
            updated.replace(
                "\"/opt/savvagent-runner/claude/2.1.341/claude\"",
                "\"/opt/claude/2.1.341/claude\""
            ),
            text
        );
        // Only the top-level key: a `claude` inside a table is not it.
        assert!(set_claude("slots = 1\n[x]\nclaude = \"/a\"\n", copy).is_err());
        assert!(set_claude("claude_x = 1\n", copy).is_err());
    }

    fn parse(text: &str) -> HostConfig {
        HostConfig::from_toml_str(text, || "h".into()).unwrap_or_else(|e| panic!("{e}\n{text}"))
    }

    /// RUN-34 AC-1: what init writes is a configuration `run` accepts.
    #[test]
    fn a_new_configuration_is_valid_with_one_slot_and_the_repo() {
        let text = render_new(&host(), &repo("runner", "savvagent/runner")).expect("renders");
        let config = parse(&text);
        assert_eq!(config.slots, 1);
        assert_eq!(config.endpoint, DEFAULT_ENDPOINT);
        assert_eq!(config.claude, PathBuf::from("/opt/claude/2.1.341/claude"));
        assert_eq!(config.gh, PathBuf::from("/usr/bin/gh"));
        assert_eq!(config.commit_name, "Rob \"R\" Hicks");
        assert_eq!(config.commit_email, "rob@example.com");
        assert_eq!(config.repos.len(), 1);
        assert_eq!(config.repos[0].slug, "runner");
        assert_eq!(config.repos[0].github, "savvagent/runner");
        assert_eq!(config.repos[0].trunk, "main");
        assert!(!text.contains("endpoint"), "{text}");

        let mut other = host();
        other.endpoint = "http://127.0.0.1:8080/mcp".to_owned();
        let mut develop = repo("runner", "savvagent/runner");
        develop.trunk = "develop".to_owned();
        let config = parse(&render_new(&other, &develop).expect("renders"));
        assert_eq!(config.endpoint, "http://127.0.0.1:8080/mcp");
        assert_eq!(config.repos[0].trunk, "develop");
    }

    /// RUN-34 AC-5: a second repository is appended, the existing text kept.
    #[test]
    fn a_second_repo_is_appended_and_the_first_kept() {
        let first = format!(
            "# my runner\n{}",
            render_new(&host(), &repo("runner", "savvagent/runner")).expect("renders")
        );
        let text = append_repo(first.trim_end(), &repo("api", "savvagent/api")).expect("appends");
        assert!(text.starts_with("# my runner\n"), "{text}");
        let config = parse(&text);
        assert_eq!(
            config
                .repos
                .iter()
                .map(|r| r.slug.as_str())
                .collect::<Vec<_>>(),
            ["runner", "api"]
        );
        assert_eq!(
            configured(&config, "api", "savvagent/api")
                .expect("ok")
                .map(|r| r.slug.as_str()),
            Some("api")
        );
        assert!(
            configured(&config, "other", "SAVVAGENT/Runner")
                .expect("ok")
                .is_some()
        );
        assert!(
            configured(&config, "other", "savvagent/other")
                .expect("ok")
                .is_none()
        );
        let err = configured(&config, "api", "savvagent/elsewhere").expect_err("slug taken");
        assert!(
            err.contains("already has the slug `api` for savvagent/api"),
            "{err}"
        );
    }

    #[test]
    fn a_rust_repo_gets_the_toolchain_grant() {
        let mut r = repo("runner", "savvagent/runner");
        r.rust_home = Some(PathBuf::from("/home/u"));
        let config = parse(&render_new(&host(), &r).expect("renders"));
        let sandbox = &config.repos[0].sandbox;
        assert_eq!(sandbox.egress, ["index.crates.io", "static.crates.io"]);
        assert_eq!(
            sandbox.expose,
            [
                PathBuf::from("/home/u/.rustup"),
                PathBuf::from("/home/u/.cargo/bin")
            ]
        );
        // A later entry after a sandbox table still parses as its own repository.
        let text = append_repo(
            &render_new(&host(), &r).expect("renders"),
            &repo("api", "a/b"),
        )
        .expect("appends");
        let config = parse(&text);
        assert_eq!(config.repos[1].slug, "api");
        assert!(config.repos[1].sandbox.egress.is_empty());

        let tmp = tempfile::tempdir().expect("tempdir");
        let (top, home) = (tmp.path().join("top"), tmp.path().join("home"));
        std::fs::create_dir_all(&top).expect("top");
        std::fs::create_dir_all(home.join(".rustup")).expect("rustup");
        std::fs::create_dir_all(home.join(".cargo/bin")).expect("cargo");
        assert!(!wants_rust_grant(&top, &home));
        std::fs::write(top.join("Cargo.toml"), "").expect("cargo toml");
        assert!(wants_rust_grant(&top, &home));
        std::fs::remove_dir_all(home.join(".rustup")).expect("rm");
        assert!(!wants_rust_grant(&top, &home));
    }

    #[test]
    fn writing_is_atomic_private_and_refuses_what_run_would_refuse() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("cfg/savvagent-runner/config.toml");
        let text = render_new(&host(), &repo("runner", "savvagent/runner")).expect("renders");
        write(&path, &text).expect("writes");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), text);
        let mode = |p: &Path| std::fs::metadata(p).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(path.parent().expect("dir")), 0o700);

        // An existing file keeps its mode.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let more = append_repo(&text, &repo("api", "savvagent/api")).expect("appends");
        write(&path, &more).expect("writes");
        assert_eq!(mode(&path), 0o644);

        // Invalid text is never written.
        let err = write(&path, &more.replace("slots = 1", "slots = 0")).expect_err("invalid");
        assert!(err.contains("nothing was written"), "{err}");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), more);

        // No temporary file is left behind.
        let left: Vec<_> = std::fs::read_dir(path.parent().expect("dir"))
            .expect("ls")
            .filter_map(Result::ok)
            .map(|e| e.file_name())
            .collect();
        assert_eq!(left, [std::ffi::OsString::from("config.toml")]);

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).expect("chmod");
        let err = write(&path, &more).expect_err("group-writable");
        assert!(err.contains("writable by others"), "{err}");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");

        let link = tmp.path().join("link.toml");
        std::os::unix::fs::symlink(&path, &link).expect("symlink");
        let err = write(&link, &text).expect_err("symlink");
        assert!(err.contains("symlink"), "{err}");
    }
}
