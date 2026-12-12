//! Stamps the runner's version with the commit it is built from (RUN-58).
//!
//! Sets `SAVVAGENT_RUNNER_BUILD_COMMIT` (the full commit, or empty) and `SAVVAGENT_RUNNER_VERSION`
//! (`<package version>+g<12 digits>`, or the package version alone) for `crate::VERSION` and
//! `crate::BUILD_COMMIT`. There is no commit, and the version is the package version, when git or
//! a repository is missing, when git refuses the checkout, or when this crate is not tracked in
//! the repository git finds (a copy vendored into another project's checkout).

use std::path::{Path, PathBuf};
use std::process::Command;

#[path = "src/version_stamp.rs"]
mod version_stamp;

/// `git -C <dir> <args>`'s stdout, when it ran and succeeded. The repository is found from `dir`
/// alone: variables an outer git process sets (a hook running the build) are not inherited.
fn git(dir: &Path, args: &[&str]) -> Option<Vec<u8>> {
    let output = Command::new("git")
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

/// An absolute path git printed for `args`.
fn git_path(dir: &Path, args: &[&str]) -> Option<PathBuf> {
    let stdout = git(dir, args)?;
    let path = PathBuf::from(String::from_utf8(stdout).ok()?.trim_end_matches('\n'));
    path.is_absolute().then_some(path)
}

/// Reruns this script when the checkout's HEAD moves: a checkout or a detached HEAD changes
/// `<git dir>/HEAD`; a commit, reset or pull on a branch changes its file under
/// `<common dir>/refs/heads`, or `packed-refs`. The directory is watched rather than the one
/// branch's file because that file may not exist yet (a packed ref) and appear later; the cost is
/// a rerun when another branch moves. A worktree's git dir holds its HEAD and the common dir its
/// refs, so both are asked for. A path that does not exist is not named: Cargo would rerun the
/// script on every build.
fn watch_checkout(dir: &Path) {
    let git_dir = git_path(dir, &["rev-parse", "--absolute-git-dir"]);
    let common_dir = git_path(
        dir,
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
    );
    let watched = [
        git_dir.map(|d| d.join("HEAD")),
        common_dir.as_ref().map(|d| d.join("refs").join("heads")),
        common_dir.map(|d| d.join("packed-refs")),
    ];
    for path in watched.into_iter().flatten().filter(|p| p.exists()) {
        println!("cargo:rerun-if-changed={}", path.display());
    }
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/version_stamp.rs");
    let manifest_dir = PathBuf::from(
        std::env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR"),
    );
    let package = std::env::var("CARGO_PKG_VERSION").expect("cargo sets CARGO_PKG_VERSION");

    let tracked = git(
        &manifest_dir,
        &["ls-files", "--error-unmatch", "--", "Cargo.toml"],
    )
    .is_some();
    let commit = tracked
        .then(|| git(&manifest_dir, &["rev-parse", "HEAD"]))
        .flatten()
        .and_then(|stdout| version_stamp::parse_commit(&stdout));
    if commit.is_some() {
        watch_checkout(&manifest_dir);
    }
    println!(
        "cargo:rustc-env=SAVVAGENT_RUNNER_BUILD_COMMIT={}",
        commit.as_deref().unwrap_or("")
    );
    println!(
        "cargo:rustc-env=SAVVAGENT_RUNNER_VERSION={}",
        version_stamp::version(&package, commit.as_deref())
    );
}
