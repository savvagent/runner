//! What `init` finds on the operator's machine (RUN-34): `claude`, `gh` and the sandbox helper
//! as absolute paths, and the git commit identity.

use std::ffi::OsStr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use savvagent_runner_agent::claude::version::{self, MIN_SUPPORTED, Version};

use super::Problem;

/// How long `claude --version` may take.
const VERSION_TIMEOUT: Duration = Duration::from_secs(30);

/// The first executable file `name` in an absolute directory of `path_var` (`PATH`). Relative
/// entries are skipped: they would make the answer depend on where `init` was started.
pub fn find_on_path(name: &str, path_var: Option<&OsStr>) -> Option<PathBuf> {
    std::env::split_paths(path_var?)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(name))
        .find(|candidate| {
            std::fs::metadata(candidate)
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
}

/// The version `claude --version` reports, run with an environment built from nothing but
/// `HOME` and a fixed `PATH` (nothing of the runner's own, which may hold its keys).
pub fn claude_version(program: &Path) -> Option<Version> {
    let mut command = Command::new(program);
    command
        .arg("--version")
        .env_clear()
        .env("PATH", "/usr/bin:/bin");
    if let Some(home) = std::env::var_os("HOME") {
        command.env("HOME", home);
    }
    let (status, out) = super::run_capped(command, VERSION_TIMEOUT, 4096).ok()?;
    if !status.success() {
        return None;
    }
    version::parse(out.lines().next()?.trim())
}

/// The `claude` to run: the one on `PATH` (its symlinks resolved: `~/.local/bin/claude` usually
/// points into `~/.local/share/claude/versions/`) when it is a supported version, else the
/// supported version's own file under `home`, when installed. `version_of` reads a version.
pub fn find_claude(
    path_var: Option<&OsStr>,
    home: Option<&Path>,
    version_of: impl Fn(&Path) -> Option<Version>,
) -> Result<PathBuf, Problem> {
    let on_path = find_on_path("claude", path_var).and_then(|p| std::fs::canonicalize(p).ok());
    let installed = home
        .map(|h| {
            h.join(".local/share/claude/versions")
                .join(MIN_SUPPORTED.to_string())
        })
        .filter(|p| p.is_file())
        .and_then(|p| std::fs::canonicalize(p).ok());
    let mut seen = None;
    for candidate in on_path.iter().chain(installed.iter()) {
        match version_of(candidate) {
            Some(v) if version::is_supported(v) => return Ok(candidate.clone()),
            found => {
                seen.get_or_insert((candidate.clone(), found));
            }
        }
    }
    let what = match seen {
        None => "claude is not on PATH".to_owned(),
        Some((path, Some(v))) => format!(
            "{} is claude {v}, which the runner does not support ({})",
            path.display(),
            version::supported_range()
        ),
        Some((path, None)) => format!("{} does not report a claude version", path.display()),
    };
    Err(Problem {
        what,
        fix: format!(
            "install Claude Code {MIN_SUPPORTED} (it lands in ~/.local/share/claude/versions/{MIN_SUPPORTED}), \
             then run `savvagent-runner init` again"
        ),
    })
}

/// The first directory above `path`, or `path` itself, that a user other than its owner and
/// group (the slot's uid) cannot get through or run: a directory needs search (`o+x`), the file
/// read and execute (`o+rx`). `None` when the slot can run it. The note on RUN-34: Claude Code's
/// default install sits in 0700 directories, which `run`'s preflight then reports only as an
/// unknown version.
pub fn slot_unreadable(path: &Path) -> Option<PathBuf> {
    let mode = |p: &Path| std::fs::metadata(p).map(|m| m.permissions().mode()).ok();
    for dir in path.ancestors().skip(1) {
        if mode(dir).is_none_or(|m| m & 0o001 == 0) {
            return Some(dir.to_path_buf());
        }
    }
    mode(path)
        .is_none_or(|m| m & 0o005 != 0o005)
        .then(|| path.to_path_buf())
}

/// Whether `path` can be written into a git `credential.helper` shell snippet as it is: letters,
/// digits, `/`, `.`, `_`, `+` and `-` only (no space, quote or shell metacharacter).
pub fn shell_safe(path: &Path) -> bool {
    path.to_str().is_some_and(|s| {
        s.starts_with('/')
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._+-".contains(&b))
    })
}

/// `gh` on `PATH`, symlinks resolved, usable in the clone's credential helper.
pub fn find_gh(path_var: Option<&OsStr>) -> Result<PathBuf, Problem> {
    let gh = find_on_path("gh", path_var)
        .and_then(|p| std::fs::canonicalize(p).ok())
        .ok_or_else(|| Problem {
            what: "gh is not on PATH".to_owned(),
            fix: "install the GitHub CLI and sign in with `gh auth login`".to_owned(),
        })?;
    if shell_safe(&gh) {
        Ok(gh)
    } else {
        Err(Problem {
            what: format!(
                "{} has characters a credential helper cannot hold",
                gh.display()
            ),
            fix: "install gh at a plain path, such as /usr/bin/gh".to_owned(),
        })
    }
}

/// `savvagent-sandbox-helper` next to `exe` (the running binary), symlinks resolved. The second
/// value is a warning when it lives under a cargo `target/` directory, which `cargo clean`
/// empties.
pub fn find_helper(exe: &Path) -> Result<(PathBuf, Option<String>), Problem> {
    let beside = exe
        .parent()
        .unwrap_or(Path::new("/"))
        .join("savvagent-sandbox-helper");
    let helper = std::fs::canonicalize(&beside)
        .ok()
        .filter(|p| p.is_file())
        .ok_or_else(|| Problem {
            what: format!("{} does not exist", beside.display()),
            fix: "build it with the runner (`cargo build --release` builds both binaries) and \
                  keep it next to savvagent-runner"
                .to_owned(),
        })?;
    let warning = helper
        .components()
        .any(|c| c.as_os_str() == "target")
        .then(|| {
            format!(
                "the sandbox helper {} is inside a cargo target directory; `cargo clean` \
                 removes it: install both binaries elsewhere (for example \
                 /usr/local/libexec) and update `helper` in the configuration",
                helper.display()
            )
        });
    Ok((helper, warning))
}

/// `git config --get <key>` in `dir`, as the operator's git sees it (their global config
/// included), with fsmonitor off. `None` when unset or empty. Deliberately not
/// [`savvagent_runner_deliver::bare_git`]: the identity lives in the operator's global
/// configuration, which the bare environment ignores; reading a value runs nothing.
pub fn git_config(dir: &Path, key: &str) -> Option<String> {
    let mut command = Command::new("git");
    // The operator's global configuration is needed (HOME, XDG_CONFIG_HOME); nothing else of
    // init's environment (a key, a `GIT_*` override) is passed.
    command
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin");
    for name in ["HOME", "XDG_CONFIG_HOME", "LANG", "LC_ALL"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command
        .args(["-c", "core.fsmonitor=false", "-C"])
        .arg(dir)
        .args(["config", "--get", key]);
    let (status, out) = super::run_capped(command, VERSION_TIMEOUT, 4096).ok()?;
    let value = out.trim().to_owned();
    (status.success() && !value.is_empty()).then_some(value)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn executable(path: &Path) {
        fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        fs::write(path, "#!/bin/sh\n").expect("write");
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    #[test]
    fn path_lookup_takes_the_first_executable_in_an_absolute_entry() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let a = tmp.path().join("a");
        let b = tmp.path().join("b");
        fs::create_dir_all(&a).expect("a");
        fs::write(a.join("gh"), "not executable").expect("write");
        executable(&b.join("gh"));
        let path = std::env::join_paths([
            "relative",
            a.to_str().expect("utf-8"),
            b.to_str().expect("utf-8"),
        ])
        .expect("join");
        assert_eq!(find_on_path("gh", Some(&path)), Some(b.join("gh")));
        assert_eq!(find_on_path("claude", Some(&path)), None);
        assert_eq!(find_on_path("gh", None), None);
    }

    #[test]
    fn claude_is_the_supported_one_on_path_else_the_installed_supported_version() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = fs::canonicalize(tmp.path()).expect("canonical");
        let home = root.join("home");
        let versions = home.join(".local/share/claude/versions");
        let supported = versions.join(MIN_SUPPORTED.to_string());
        let newer = versions.join("9.9.9");
        executable(&supported);
        executable(&newer);
        let bin = home.join(".local/bin");
        fs::create_dir_all(&bin).expect("bin");
        std::os::unix::fs::symlink(&newer, bin.join("claude")).expect("symlink");
        let path = bin.clone().into_os_string();
        let version_of = |p: &Path| {
            Some(if p.ends_with("9.9.9") {
                Version(9, 9, 9)
            } else {
                MIN_SUPPORTED
            })
        };

        // PATH's claude is unsupported: the installed supported version is chosen.
        let found = find_claude(Some(&path), Some(&home), version_of).expect("found");
        assert_eq!(found, supported);

        // PATH's claude is supported: its resolved path is chosen.
        fs::remove_file(bin.join("claude")).expect("rm");
        std::os::unix::fs::symlink(&supported, bin.join("claude")).expect("symlink");
        let found = find_claude(Some(&path), None, version_of).expect("found");
        assert_eq!(found, supported);

        // Only an unsupported one: named, with the version to install.
        fs::remove_file(bin.join("claude")).expect("rm");
        std::os::unix::fs::symlink(&newer, bin.join("claude")).expect("symlink");
        let err = find_claude(Some(&path), None, version_of).expect_err("unsupported");
        assert!(err.what.contains("claude 9.9.9"), "{}", err.what);
        assert!(err.fix.contains(&MIN_SUPPORTED.to_string()), "{}", err.fix);

        let err = find_claude(None, None, version_of).expect_err("none");
        assert!(err.what.contains("not on PATH"), "{}", err.what);
    }

    #[test]
    fn a_claude_in_a_private_directory_is_named() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = fs::canonicalize(tmp.path()).expect("canonical");
        // The temp dir itself may be private; open the path down to `root` for the test.
        let open = root.join("open");
        let private = open.join("private");
        let claude = private.join("claude");
        executable(&claude);
        fs::set_permissions(&open, fs::Permissions::from_mode(0o755)).expect("chmod");
        fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).expect("chmod");
        let first = slot_unreadable(&claude).expect("unreadable");
        // Whatever is closed above the temp dir comes first; `private` is closed in any case.
        assert!(
            first == private || private.starts_with(&first),
            "{}",
            first.display()
        );
        if slot_unreadable(&open.join("x")).is_none_or(|p| p == open.join("x")) {
            // The path down to `open` is searchable: then `private` is exactly what is named.
            assert_eq!(first, private);
            fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).expect("chmod");
            assert_eq!(slot_unreadable(&claude), None);
            fs::set_permissions(&claude, fs::Permissions::from_mode(0o700)).expect("chmod");
            assert_eq!(slot_unreadable(&claude), Some(claude.clone()));
        }
    }

    #[test]
    fn only_plain_paths_go_in_a_credential_helper() {
        for good in ["/usr/bin/gh", "/home/u/.local/bin/gh-2.40_1+x"] {
            assert!(shell_safe(Path::new(good)), "{good}");
        }
        for bad in [
            "gh",
            "/opt/my gh/gh",
            "/x;rm -rf ~/gh",
            "/x/$(id)",
            "/x/`id`",
            "/x'/gh",
        ] {
            assert!(!shell_safe(Path::new(bad)), "{bad}");
        }
    }

    #[test]
    fn the_helper_is_found_beside_the_binary_and_a_target_dir_is_warned_about() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = fs::canonicalize(tmp.path()).expect("canonical");
        let installed = root.join("libexec");
        executable(&installed.join("savvagent-sandbox-helper"));
        let (helper, warning) = find_helper(&installed.join("savvagent-runner")).expect("found");
        assert_eq!(helper, installed.join("savvagent-sandbox-helper"));
        assert!(warning.is_none());

        let built = root.join("target/release");
        executable(&built.join("savvagent-sandbox-helper"));
        let (_, warning) = find_helper(&built.join("savvagent-runner")).expect("found");
        assert!(warning.expect("warned").contains("cargo clean"));

        let err = find_helper(&root.join("nowhere/savvagent-runner")).expect_err("missing");
        assert!(err.what.contains("does not exist"), "{}", err.what);
    }
}
