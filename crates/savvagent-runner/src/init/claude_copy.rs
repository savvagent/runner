//! `init --claude-dir`: a copy of the supported `claude` the slot's uid can run. Claude Code's own
//! install sits in directories only its owner can enter (RUN-34), so `init` can copy the binary
//! to `<dir>/<version>/claude`, mode 0755, in directories every user can get through. The
//! original install is only ever read.

use std::fs::{DirBuilder, OpenOptions};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use savvagent_runner_agent::claude::version::{self, Version};

use super::Problem;
use super::discover::slot_unreadable;

/// Where `--claude-dir` without a directory puts the copy. Make it once, owned by the runner's
/// user: `sudo install -d -o "$USER" -m 0755 /opt/savvagent-runner/claude`.
pub const DEFAULT_DIR: &str = "/opt/savvagent-runner/claude";

/// The mode of the copy and of every directory made for it.
const OPEN: u32 = 0o755;

fn problem(what: String, fix: impl Into<String>) -> Problem {
    Problem {
        what,
        fix: fix.into(),
    }
}

/// Makes `dir` and its missing parents, each 0755 whatever the umask; an existing directory is
/// left as it is.
fn open_dirs(dir: &Path) -> Result<(), Problem> {
    let missing: Vec<&Path> = dir.ancestors().take_while(|p| !p.exists()).collect();
    for path in missing.into_iter().rev() {
        DirBuilder::new()
            .mode(OPEN)
            .create(path)
            .and_then(|()| std::fs::set_permissions(path, std::fs::Permissions::from_mode(OPEN)))
            .map_err(|err| {
                problem(
                    format!("cannot make {}: {err}", path.display()),
                    format!(
                        "make it once, owned by the runner's user (`sudo install -d -o \"$USER\" \
                         -m 0755 {}`), or pass `--claude-dir` a directory you can write",
                        path.display()
                    ),
                )
            })?;
    }
    Ok(())
}

/// Refuses a directory that is a symlink, not owned by this user or root, or writable by others:
/// the runner executes what is in it.
fn trusted_dir(dir: &Path) -> Result<(), Problem> {
    let meta = std::fs::symlink_metadata(dir).map_err(|err| {
        problem(
            format!("{}: {err}", dir.display()),
            "pick another --claude-dir",
        )
    })?;
    let uid = rustix::process::getuid().as_raw();
    if !meta.is_dir() || (meta.uid() != uid && meta.uid() != 0) || meta.mode() & 0o022 != 0 {
        return Err(problem(
            format!(
                "{} is not a directory owned by the runner's user (or root) and closed to \
                 writes by others",
                dir.display()
            ),
            format!(
                "fix it (`chmod go-w {}`) or pick another --claude-dir",
                dir.display()
            ),
        ));
    }
    Ok(())
}

/// Copies `source`, which `version_of` must report as a supported version, to
/// `<dir>/<version>/claude` (mode 0755; the directories made for it 0755) and returns the copy.
/// The copy is written beside its final name and renamed into place, so a running slot never
/// sees half a binary. It is an error when the slot's uid still cannot reach the copy, naming
/// the closed directory.
pub fn copy(
    source: &Path,
    dir: &Path,
    version_of: impl Fn(&Path) -> Option<Version>,
) -> Result<PathBuf, Problem> {
    if !dir.is_absolute() {
        return Err(problem(
            format!("--claude-dir {} is not an absolute path", dir.display()),
            format!("pass an absolute directory, for example {DEFAULT_DIR}"),
        ));
    }
    let found = version_of(source).filter(|v| version::is_supported(*v));
    let Some(found) = found else {
        return Err(problem(
            format!(
                "{} is not a supported claude ({}), so init does not copy it",
                source.display(),
                version::supported_range()
            ),
            format!(
                "install Claude Code {} and run `savvagent-runner init` again",
                version::MIN_SUPPORTED
            ),
        ));
    };
    let target_dir = dir.join(found.to_string());
    open_dirs(dir)?;
    trusted_dir(dir)?;
    open_dirs(&target_dir)?;
    trusted_dir(&target_dir)?;
    std::fs::set_permissions(&target_dir, std::fs::Permissions::from_mode(OPEN)).map_err(
        |err| {
            problem(
                format!("{}: {err}", target_dir.display()),
                "pick another --claude-dir",
            )
        },
    )?;
    let target = target_dir.join("claude");
    let tmp = target_dir.join(format!(".claude.init-{}", std::process::id()));
    let result = (|| {
        let mut from = std::fs::File::open(source)?;
        let mut to = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(OPEN)
            .open(&tmp)?;
        std::io::copy(&mut from, &mut to)?;
        // The creation mode is masked by the umask: set it on the open file too.
        to.set_permissions(std::fs::Permissions::from_mode(OPEN))?;
        to.sync_all()?;
        std::fs::rename(&tmp, &target)?;
        std::fs::File::open(&target_dir)?.sync_all()
    })();
    if let Err(err) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(problem(
            format!(
                "cannot copy {} to {}: {err}",
                source.display(),
                target.display()
            ),
            "pick another --claude-dir",
        ));
    }
    if let Some(closed) = slot_unreadable(&target) {
        return Err(problem(
            format!(
                "claude was copied to {}, but the slot user cannot read {}",
                target.display(),
                closed.display()
            ),
            format!(
                "open it to other users (`chmod o+x {}`) or pass `--claude-dir` a directory every \
                 user can reach, such as {DEFAULT_DIR}",
                closed.display()
            ),
        ));
    }
    Ok(target)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use savvagent_runner_agent::claude::version::MIN_SUPPORTED;

    use super::*;

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).expect("metadata").permissions().mode() & 0o777
    }

    fn supported(_: &Path) -> Option<Version> {
        Some(MIN_SUPPORTED)
    }

    /// AC-1, AC-3: a claude in a private install directory is copied, 0755, to
    /// `<dir>/<version>/claude` in directories every user can get through; the original (its
    /// bytes, its mode and its directory's mode) is unchanged.
    #[test]
    fn a_private_install_is_copied_open_and_the_original_is_untouched() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = fs::canonicalize(tmp.path()).expect("canonical");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).expect("chmod");
        let private = root.join("home/.local/share/claude/versions");
        fs::create_dir_all(&private).expect("dir");
        let source = private.join(MIN_SUPPORTED.to_string());
        fs::write(&source, b"#!/bin/sh\necho 2.1.341\n").expect("write");
        fs::set_permissions(&source, fs::Permissions::from_mode(0o700)).expect("chmod");
        fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).expect("chmod");
        assert!(slot_unreadable(&source).is_some());

        let dir = root.join("opt/savvagent-runner/claude");
        let copy = copy(&source, &dir, supported);
        // The temp directory's own parents may be closed to others: then the copy is made but
        // refused, naming them; otherwise it is returned.
        let target = dir.join(MIN_SUPPORTED.to_string()).join("claude");
        match slot_unreadable(&root.join("x")) {
            Some(closed) if closed != root.join("x") => {
                let err = copy.expect_err("closed above the temp dir");
                assert!(
                    err.what
                        .contains(&format!("the slot user cannot read {}", closed.display())),
                    "{}",
                    err.what
                );
            }
            _ => {
                assert_eq!(copy.expect("copied"), target);
                assert_eq!(slot_unreadable(&target), None);
            }
        }
        assert_eq!(
            fs::read(&target).expect("copy"),
            fs::read(&source).expect("src")
        );
        assert_eq!(mode(&target), 0o755);
        for made in [
            root.join("opt"),
            dir.clone(),
            target.parent().expect("p").into(),
        ] {
            assert_eq!(mode(&made), 0o755, "{}", made.display());
        }
        // The original install is as it was.
        assert_eq!(mode(&source), 0o700);
        assert_eq!(mode(&private), 0o700);
        assert_eq!(
            fs::read(&source).expect("src"),
            b"#!/bin/sh\necho 2.1.341\n"
        );
        // No temporary file is left beside the copy.
        let left: Vec<_> = fs::read_dir(target.parent().expect("p"))
            .expect("read_dir")
            .map(|e| e.expect("entry").file_name())
            .collect();
        assert_eq!(left, ["claude"]);

        // Running it again replaces the copy in place.
        fs::write(&source, b"#!/bin/sh\necho newer build\n").expect("write");
        let _ = super::copy(&source, &dir, supported);
        assert_eq!(
            fs::read(&target).expect("copy"),
            fs::read(&source).expect("src")
        );
    }

    #[test]
    fn an_unsupported_claude_or_a_relative_dir_is_not_copied() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = fs::canonicalize(tmp.path()).expect("canonical");
        let source = root.join("claude");
        fs::write(&source, b"x").expect("write");
        let err = copy(&source, &root.join("out"), |_| Some(Version(9, 9, 9))).expect_err("9.9.9");
        assert!(err.what.contains("not a supported claude"), "{}", err.what);
        let err = copy(&source, &root.join("out"), |_| None).expect_err("none");
        assert!(err.what.contains("not a supported claude"), "{}", err.what);
        assert!(
            !root.join("out").exists(),
            "nothing is made for a refused copy"
        );
        let err = copy(&source, Path::new("rel"), supported).expect_err("relative");
        assert!(err.what.contains("not an absolute path"), "{}", err.what);
    }

    #[test]
    fn a_directory_others_can_write_is_refused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = fs::canonicalize(tmp.path()).expect("canonical");
        let source = root.join("claude");
        fs::write(&source, b"x").expect("write");
        let dir = root.join("shared");
        fs::create_dir(&dir).expect("dir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).expect("chmod");
        let err = copy(&source, &dir, supported).expect_err("shared");
        assert!(
            err.what.contains("closed to writes by others"),
            "{}",
            err.what
        );
        assert!(!dir.join(MIN_SUPPORTED.to_string()).join("claude").exists());
    }
}
