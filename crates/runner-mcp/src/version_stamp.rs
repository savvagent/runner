//! How the build stamps the runner's version with the commit it was built from (RUN-58).
//!
//! `build.rs` includes this file by path and the crate compiles it as a module, so the rule the
//! build applies is the rule the tests check. Nothing here runs in the runner itself.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The digits of a commit the version carries: a fixed width, unlike `git rev-parse --short`.
pub const SHORT: usize = 12;

/// Whether `text` is a full commit id: 40 (SHA-1) or 64 (SHA-256) lowercase hex digits.
pub fn is_commit(text: &str) -> bool {
    matches!(text.len(), 40 | 64) && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The commit `git rev-parse HEAD` printed: a full commit id and a newline. Anything else is no
/// commit.
pub fn parse_commit(stdout: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(stdout).ok()?.trim_end_matches('\n');
    is_commit(text).then(|| text.to_owned())
}

/// The runner's version: `package`, with `+g` and the commit's first [`SHORT`] digits (semver
/// build metadata) when the commit is known.
pub fn version(package: &str, commit: Option<&str>) -> String {
    match commit.and_then(|c| c.get(..SHORT)) {
        Some(short) => format!("{package}+g{short}"),
        None => package.to_owned(),
    }
}

/// `<git> -C <dir> <args>`'s stdout, when it ran and succeeded. The repository is found from
/// `dir` alone: variables an outer git process sets (a hook running the build) are not inherited.
pub fn git(git: &OsStr, dir: &Path, args: &[&str]) -> Option<Vec<u8>> {
    let output = Command::new(git)
        .arg("-C")
        .arg(dir)
        .args(args)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_COMMON_DIR")
        .output()
        .ok()?;
    output.status.success().then_some(output.stdout)
}

/// The commit `crate_dir` is built from: the HEAD of the repository git finds from it, when
/// `crate_dir/Cargo.toml` is tracked there. None when `git` cannot run, there is no repository,
/// git refuses it, HEAD has no commit yet, or the crate is not tracked (a copy dropped into
/// another project's checkout).
pub fn find_commit(git_program: &OsStr, crate_dir: &Path) -> Option<String> {
    git(
        git_program,
        crate_dir,
        &["ls-files", "--error-unmatch", "--", "Cargo.toml"],
    )?;
    parse_commit(&git(git_program, crate_dir, &["rev-parse", "HEAD"])?)
}

/// An absolute path git printed for `args`.
fn git_path(git_program: &OsStr, dir: &Path, args: &[&str]) -> Option<PathBuf> {
    let stdout = git(git_program, dir, args)?;
    let path = PathBuf::from(String::from_utf8(stdout).ok()?.trim_end_matches('\n'));
    path.is_absolute().then_some(path)
}

/// The files whose change means HEAD may have moved, for `cargo:rerun-if-changed`:
/// `<git dir>/HEAD` (a checkout, or a commit on a detached HEAD); the branch HEAD names, as
/// `<common dir>/<ref>` when it is a loose file, else the whole `<common dir>/refs/heads` (a
/// packed ref becomes a loose file on the next commit); and `packed-refs`. A worktree's git dir
/// holds its HEAD and the common dir its refs, so both are asked for. Only paths that exist are
/// returned: Cargo reruns a script on every build for a missing one. A reftable repository keeps
/// none of these, so its builds are not rerun when HEAD moves.
pub fn watched_paths(git_program: &OsStr, dir: &Path) -> Vec<PathBuf> {
    let git_dir = git_path(git_program, dir, &["rev-parse", "--absolute-git-dir"]);
    let common_dir = git_path(
        git_program,
        dir,
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
    );
    let branch = git(git_program, dir, &["symbolic-ref", "-q", "HEAD"])
        .and_then(|out| String::from_utf8(out).ok())
        .map(|name| name.trim_end_matches('\n').to_owned())
        .filter(|name| {
            name.starts_with("refs/heads/")
                && Path::new(name)
                    .components()
                    .all(|c| matches!(c, std::path::Component::Normal(_)))
        });
    let branch_file = match (&common_dir, branch) {
        (Some(common), Some(name)) => {
            let loose = common.join(&name);
            Some(if loose.is_file() {
                loose
            } else {
                common.join("refs").join("heads")
            })
        }
        _ => None,
    };
    [
        git_dir.map(|d| d.join("HEAD")),
        branch_file,
        common_dir.map(|d| d.join("packed-refs")),
    ]
    .into_iter()
    .flatten()
    .filter(|p| p.exists())
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA1: &str = "54a6570d1c8375a38377019e82be5c74f5c76920";

    #[test]
    fn parses_what_rev_parse_prints() {
        assert_eq!(
            parse_commit(format!("{SHA1}\n").as_bytes()).as_deref(),
            Some(SHA1)
        );
        let sha256 = "a".repeat(64);
        assert_eq!(
            parse_commit(sha256.as_bytes()).as_deref(),
            Some(sha256.as_str())
        );
    }

    #[test]
    fn anything_else_is_no_commit() {
        for bad in [
            &b""[..],
            b"\n",
            b"HEAD\n",
            b"54a6570\n",
            b"54A6570D1C8375A38377019E82BE5C74F5C76920\n",
            b"54a6570d1c8375a38377019e82be5c74f5c7692g\n",
            b" 54a6570d1c8375a38377019e82be5c74f5c76920\n",
            b"54a6570d1c8375a38377019e82be5c74f5c76920\n54a6570d1c8375a38377019e82be5c74f5c76920\n",
            b"\xff\xfe",
        ] {
            assert_eq!(parse_commit(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn version_carries_twelve_digits_of_the_commit() {
        assert_eq!(version("0.1.0", Some(SHA1)), "0.1.0+g54a6570d1c83");
    }

    #[test]
    fn version_without_a_commit_is_the_package_version() {
        assert_eq!(version("0.1.0", None), "0.1.0");
    }

    fn git_program() -> &'static OsStr {
        OsStr::new("git")
    }

    fn git_available() -> bool {
        Command::new("git").arg("--version").output().is_ok()
    }

    /// Runs git in `dir` with a throwaway identity, asserting it succeeds.
    fn git_ok(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
            .args([
                "-c",
                "commit.gpgsign=false",
                "-c",
                "init.defaultBranch=main",
            ])
            .args(args)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .output()
            .expect("git runs");
        assert!(out.status.success(), "git {args:?}: {out:?}");
    }

    #[test]
    fn no_git_program_means_no_commit() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert_eq!(
            find_commit(OsStr::new("/nonexistent/git"), dir.path()),
            None
        );
    }

    #[test]
    fn no_repository_means_no_commit() {
        if !git_available() {
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("Cargo.toml"), "").expect("write");
        assert_eq!(find_commit(git_program(), dir.path()), None);
        assert!(watched_paths(git_program(), dir.path()).is_empty());
    }

    #[test]
    fn a_crate_untracked_in_the_repository_found_has_no_commit() {
        if !git_available() {
            return;
        }
        let repo = tempfile::tempdir().expect("tempdir");
        git_ok(repo.path(), &["init", "-q"]);
        std::fs::write(repo.path().join("README"), "x").expect("write");
        git_ok(repo.path(), &["add", "README"]);
        git_ok(repo.path(), &["commit", "-q", "-m", "x"]);
        let vendored = repo.path().join("vendor/runner-mcp");
        std::fs::create_dir_all(&vendored).expect("mkdir");
        std::fs::write(vendored.join("Cargo.toml"), "").expect("write");
        assert_eq!(find_commit(git_program(), &vendored), None);
    }

    #[test]
    fn a_tracked_crate_has_the_head_commit_and_watches_its_branch() {
        if !git_available() {
            return;
        }
        let repo = tempfile::tempdir().expect("tempdir");
        git_ok(repo.path(), &["init", "-q"]);
        std::fs::write(repo.path().join("Cargo.toml"), "").expect("write");
        git_ok(repo.path(), &["add", "Cargo.toml"]);
        git_ok(repo.path(), &["commit", "-q", "-m", "x"]);
        let head = parse_commit(
            &git(git_program(), repo.path(), &["rev-parse", "HEAD"]).expect("rev-parse"),
        )
        .expect("a commit");
        assert_eq!(find_commit(git_program(), repo.path()), Some(head));

        let git_dir = repo.path().join(".git").canonicalize().expect("git dir");
        let watched: Vec<PathBuf> = watched_paths(git_program(), repo.path())
            .into_iter()
            .map(|p| p.canonicalize().expect("exists"))
            .collect();
        assert_eq!(
            watched,
            vec![git_dir.join("HEAD"), git_dir.join("refs/heads/main")]
        );

        // Packed, the branch has no loose file: the directory stands in for it.
        git_ok(repo.path(), &["pack-refs", "--all"]);
        let watched: Vec<PathBuf> = watched_paths(git_program(), repo.path())
            .into_iter()
            .map(|p| p.canonicalize().expect("exists"))
            .collect();
        assert_eq!(
            watched,
            vec![
                git_dir.join("HEAD"),
                git_dir.join("refs/heads"),
                git_dir.join("packed-refs")
            ]
        );
    }
}
