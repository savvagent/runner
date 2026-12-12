//! Stamps the runner's version with the commit it is built from (RUN-58).
//!
//! Sets `SAVVAGENT_RUNNER_BUILD_COMMIT` (the full commit, or empty) and `SAVVAGENT_RUNNER_VERSION`
//! (`<package version>+g<12 digits>`, or the package version alone) for `crate::VERSION` and
//! `crate::BUILD_COMMIT`. When the commit cannot be found ([`version_stamp::find_commit`]: no
//! git, no repository, or this crate not tracked in it) the version is the package version.

use std::ffi::OsStr;
use std::path::PathBuf;

#[path = "src/version_stamp.rs"]
mod version_stamp;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/version_stamp.rs");
    let crate_dir = PathBuf::from(
        std::env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR"),
    );
    let package = std::env::var("CARGO_PKG_VERSION").expect("cargo sets CARGO_PKG_VERSION");
    let git = OsStr::new("git");

    let commit = version_stamp::find_commit(git, &crate_dir);
    if commit.is_some() {
        for path in version_stamp::watched_paths(git, &crate_dir) {
            println!("cargo:rerun-if-changed={}", path.display());
        }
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
