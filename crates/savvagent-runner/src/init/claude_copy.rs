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

/// Opens `path` as a directory without following a symlink at its last component.
fn open_dir_nofollow(path: &Path) -> std::io::Result<std::fs::File> {
    let flags = rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::NOFOLLOW;
    OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits().cast_signed())
        .open(path)
}

/// Sets `path` (a directory, not a symlink) to 0755 through its open descriptor.
fn open_up(path: &Path) -> std::io::Result<()> {
    open_dir_nofollow(path)?.set_permissions(std::fs::Permissions::from_mode(OPEN))
}

fn exists_nofollow(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// Makes `dir` and its missing parents, each 0755 whatever the umask; an existing directory is
/// left as it is.
fn open_dirs(dir: &Path) -> Result<(), Problem> {
    let missing: Vec<&Path> = dir
        .ancestors()
        .take_while(|p| !exists_nofollow(p))
        .collect();
    for path in missing.into_iter().rev() {
        let made = match DirBuilder::new().mode(OPEN).create(path) {
            Ok(()) => open_up(path),
            // Someone else made it meanwhile: the trust check judges what is there.
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(err) => Err(err),
        };
        made.map_err(|err| {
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

/// Refuses `path` when it, or any directory above it, is a symlink, is not owned by this user or
/// root, or is writable by its group or others (unless it has the sticky bit, like `/tmp`): the
/// runner executes what is in it, and whoever can rename or replace an entry on the way can
/// substitute the binary. Only the part of `path` that exists is checked, from `from` (`/` in
/// production; a test's own temporary directory, so the test does not depend on who owns the
/// directories above it, which in a user namespace is the overflow uid) down.
fn trusted_path(from: &Path, path: &Path) -> Result<(), Problem> {
    // A path outside `from` would leave nothing to check: refuse it rather than trust it.
    if !path.starts_with(from) {
        return Err(problem(
            format!("{} is not under {}", path.display(), from.display()),
            "pick another --claude-dir",
        ));
    }
    let uid = rustix::process::getuid().as_raw();
    let mut chain: Vec<&Path> = path
        .ancestors()
        .take_while(|p| p.starts_with(from))
        .collect();
    chain.reverse();
    for dir in chain {
        let meta = match std::fs::symlink_metadata(dir) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => {
                return Err(problem(
                    format!("{}: {err}", dir.display()),
                    "pick another --claude-dir",
                ));
            }
        };
        let why = if meta.file_type().is_symlink() {
            Some("a symlink (pass the real path)")
        } else if !meta.is_dir() {
            Some("not a directory")
        } else if meta.uid() != uid && meta.uid() != 0 {
            Some("owned by neither the runner's user nor root")
        } else if meta.mode() & 0o022 != 0 && meta.mode() & STICKY == 0 {
            Some("writable by its group or others without the sticky bit")
        } else {
            None
        };
        if let Some(why) = why {
            return Err(problem(
                format!(
                    "{} (on the way to {}) is {why}, so the runner would execute a binary \
                     others could replace",
                    dir.display(),
                    path.display()
                ),
                format!(
                    "fix it (for example `chmod go-w {}`) or pick another --claude-dir",
                    dir.display()
                ),
            ));
        }
    }
    Ok(())
}

/// The sticky bit: in a directory that is otherwise group- or world-writable (`/tmp`), only an
/// entry's owner can rename or remove it.
const STICKY: u32 = 0o1000;

/// Copies `source`, which `version_of` must report as a supported version, to
/// `<dir>/<version>/claude` (mode 0755; the directories made for it 0755) and returns the copy.
/// The copy is written beside its final name and renamed into place, so a running slot never
/// sees half a binary. It is an error when the slot's uid still cannot reach the copy, naming
/// the closed directory. Every directory from `from` down to the copy must be trusted
/// (`trusted_path`): init passes `/`.
pub fn copy(
    from: &Path,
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
    // Judge what exists before making anything under it, then everything once it is made.
    trusted_path(from, dir)?;
    open_dirs(&target_dir)?;
    trusted_path(from, &target_dir)?;
    open_up(&target_dir).map_err(|err| {
        problem(
            format!("{}: {err}", target_dir.display()),
            "pick another --claude-dir",
        )
    })?;
    let target = target_dir.join("claude");
    let tmp = target_dir.join(format!(".claude.init-{}", std::process::id()));
    let fail = |what: String| problem(what, "pick another --claude-dir");
    let written = (|| {
        let mut from = std::fs::File::open(source)?;
        let mut to = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(OPEN)
            .open(&tmp)?;
        std::io::copy(&mut from, &mut to)?;
        // The creation mode is masked by the umask: set it on the open file too.
        to.set_permissions(std::fs::Permissions::from_mode(OPEN))?;
        to.sync_all()
        // `to` is closed here: a file open for writing cannot be executed.
    })();
    if let Err(err) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(fail(format!(
            "cannot copy {} to {}: {err}",
            source.display(),
            target.display()
        )));
    }
    // `source` may have changed since its version was read: the bytes now in the copy must be
    // the version whose directory they go into.
    let copied = version_of(&tmp);
    if copied != Some(found) {
        let _ = std::fs::remove_file(&tmp);
        return Err(fail(format!(
            "{} changed while it was copied (read as claude {found}, the copy is {}), so nothing \
             was installed",
            source.display(),
            copied.map_or_else(|| "not a claude".to_owned(), |v| format!("claude {v}"))
        )));
    }
    let placed =
        std::fs::rename(&tmp, &target).and_then(|()| std::fs::File::open(&target_dir)?.sync_all());
    if let Err(err) = placed {
        let _ = std::fs::remove_file(&tmp);
        return Err(fail(format!(
            "cannot copy {} to {}: {err}",
            source.display(),
            target.display()
        )));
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

    /// `copy`, trusting the test's own temporary directory `root` as `/`: above it, ownership
    /// depends on where the test runs (in the runner's sandbox `/` is the overflow uid's).
    fn copy_in(
        root: &Path,
        source: &Path,
        dir: &Path,
        version_of: impl Fn(&Path) -> Option<Version>,
    ) -> Result<PathBuf, Problem> {
        super::copy(root, source, dir, version_of)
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
        let copy = copy_in(&root, &source, &dir, supported);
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
        let again = copy_in(&root, &source, &dir, supported);
        assert_eq!(again.expect("copied again"), target);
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
        let err = copy_in(&root, &source, &root.join("out"), |_| {
            Some(Version(9, 9, 9))
        })
        .expect_err("9.9.9");
        assert!(err.what.contains("not a supported claude"), "{}", err.what);
        let err = copy_in(&root, &source, &root.join("out"), |_| None).expect_err("none");
        assert!(err.what.contains("not a supported claude"), "{}", err.what);
        assert!(
            !root.join("out").exists(),
            "nothing is made for a refused copy"
        );
        let err = copy_in(&root, &source, Path::new("rel"), supported).expect_err("relative");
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
        let err = copy_in(&root, &source, &dir, supported).expect_err("shared");
        assert!(
            err.what.contains("writable by its group or others"),
            "{}",
            err.what
        );
        assert!(!dir.join(MIN_SUPPORTED.to_string()).join("claude").exists());
    }

    /// A directory above the target that others can swap entries in, or a symlink on the way,
    /// is refused before anything is made under it; the sticky bit (as on `/tmp`) is enough.
    #[test]
    fn every_ancestor_is_checked() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = fs::canonicalize(tmp.path()).expect("canonical");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).expect("chmod");
        let source = root.join("claude");
        fs::write(&source, b"x").expect("write");

        for (mode, ok) in [
            (0o770, false),
            (0o757, false),
            (0o1777, true),
            (0o1770, true),
        ] {
            let above = root.join(format!("above-{mode:o}"));
            fs::create_dir(&above).expect("dir");
            fs::set_permissions(&above, fs::Permissions::from_mode(mode)).expect("chmod");
            let dir = above.join("deep/claude");
            let got = copy_in(&root, &source, &dir, supported);
            if ok {
                // Group/other bits may close the way for the slot, which is reported later.
                assert!(got.is_ok() || slot_unreadable(&dir).is_some(), "{mode:o}");
            } else {
                let err = got.expect_err("writable ancestor");
                assert!(
                    err.what
                        .contains(&format!("{} (on the way to", above.display())),
                    "{}",
                    err.what
                );
                assert!(!above.join("deep").exists(), "nothing made under {mode:o}");
            }
        }

        let real = root.join("real");
        fs::create_dir(&real).expect("dir");
        fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).expect("chmod");
        let link = root.join("link");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        let err = copy_in(&root, &source, &link.join("claude"), supported)
            .expect_err("symlinked ancestor");
        assert!(err.what.contains("a symlink"), "{}", err.what);
        assert!(
            err.what.contains(&link.display().to_string()),
            "{}",
            err.what
        );
        assert!(!real.join("claude").exists());
    }

    /// Checked from `/`, as init does, a symlinked directory is refused wherever the test runs
    /// (on a host for the symlink; in a user namespace, where `/` is the overflow uid's, already
    /// at `/`), and nothing is made through it.
    #[test]
    fn checked_from_the_root_a_symlinked_directory_is_refused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = fs::canonicalize(tmp.path()).expect("canonical");
        let source = root.join("claude");
        fs::write(&source, b"x").expect("write");
        let real = root.join("real");
        fs::create_dir(&real).expect("dir");
        let link = root.join("link");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        let err = copy(Path::new("/"), &source, &link.join("claude"), supported)
            .expect_err("refused from /");
        assert!(err.what.contains("(on the way to"), "{}", err.what);
        // Where everything above the temp directory is trusted (a host), it is the symlink.
        if super::trusted_path(Path::new("/"), &root).is_ok() {
            assert!(err.what.contains("a symlink"), "{}", err.what);
            assert!(
                err.what.contains(&link.display().to_string()),
                "{}",
                err.what
            );
        }
        assert!(!real.join("claude").exists());
    }

    #[test]
    fn a_path_outside_the_trusted_root_is_refused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = fs::canonicalize(tmp.path()).expect("canonical");
        let elsewhere = tempfile::tempdir().expect("tempdir");
        let elsewhere = fs::canonicalize(elsewhere.path()).expect("canonical");
        let source = root.join("claude");
        fs::write(&source, b"x").expect("write");
        let err = copy(&root, &source, &elsewhere.join("claude"), supported)
            .expect_err("outside the root");
        assert!(err.what.contains("is not under"), "{}", err.what);
        assert!(!elsewhere.join("claude").exists());
    }

    /// A source that changes between its version being read and the copy is not installed.
    #[test]
    fn a_source_replaced_during_the_copy_is_not_installed() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = fs::canonicalize(tmp.path()).expect("canonical");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).expect("chmod");
        let source = root.join("claude");
        fs::write(&source, b"x").expect("write");
        let dir = root.join("out");
        let racy = |p: &Path| {
            let is_temp = p
                .file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with(".claude.init-"));
            Some(if is_temp {
                Version(2, 1, 999)
            } else {
                MIN_SUPPORTED
            })
        };
        let err = copy_in(&root, &source, &dir, racy).expect_err("mismatch");
        assert!(
            err.what.contains("changed while it was copied"),
            "{}",
            err.what
        );
        let version_dir = dir.join(MIN_SUPPORTED.to_string());
        assert!(!version_dir.join("claude").exists());
        let left: Vec<_> = fs::read_dir(&version_dir).expect("read_dir").collect();
        assert!(left.is_empty(), "the temporary copy is removed: {left:?}");
    }
}
