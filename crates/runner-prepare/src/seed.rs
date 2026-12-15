//! A repository's crate seed: `.crate` files the runner downloads once, outside the sandbox,
//! and copies into each fresh job cache, so a gate after a cache reset (RUN-30, RUN-69) does not
//! download every crate again.
//!
//! Only the runner writes the seed. [`fill_crate_seed`] fetches the default branch into the
//! runner's clone, exports the base commit's tree from git into a directory of the seed's own
//! (never a job's worktree or job cache), and runs `cargo fetch --locked` there as the runner,
//! with the seed's own `CARGO_HOME` and an environment built from nothing. It does so only when
//! the base commit's `Cargo.lock` differs from the one the seed was last filled from.
//! [`copy_crate_seed`] copies (never links) the seed's `.crate` files into a job cache the
//! runner has just made, before the cache is handed to the slot; nothing is ever copied the
//! other way.
//!
//! Layout of a seed directory (0700, the runner's):
//!
//! - `seed.lock`: the lock a fill holds exclusively and a copy shares, so no copy sees a half
//!   written `.crate` file;
//! - `Cargo.lock`: the lockfile the seed was last filled from, written only after a fill
//!   succeeded;
//! - `cargo/`: the fill's `CARGO_HOME`, whose `registry/cache/<index>/*.crate` is the seed;
//! - `checkout/`, `checkout.index`: the base commit's tree during a fill, removed after.

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io::Read as _;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use rustix::fs::{FlockOperation, flock};
use rustix::io::Errno;
use serde::Deserialize;

use crate::error::clean_detail;
use crate::git::{Git, kill_group, validate_remote};
use crate::lock::CloneLock;

/// The seed's lock file.
const LOCK_FILE: &str = "seed.lock";
/// The lockfile the seed was last filled from.
const STAMP: &str = "Cargo.lock";
/// The fill's `CARGO_HOME`, in the seed.
const CARGO_HOME: &str = "cargo";
/// Where cargo keeps downloaded `.crate` files, under a `CARGO_HOME`.
pub const REGISTRY_CACHE: &str = "registry/cache";
/// The base commit's tree during a fill.
const CHECKOUT: &str = "checkout";
/// The throwaway git index the checkout is exported through.
const CHECKOUT_INDEX: &str = "checkout.index";
/// The largest `Cargo.lock` read.
const MAX_LOCKFILE_BYTES: u64 = 8 << 20;
/// How long `cargo fetch` may run.
pub const FILL_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// How long a fill or a copy waits for the seed's lock: longer than a fill can hold it.
const SEED_LOCK_TIMEOUT: Duration = Duration::from_secs(20 * 60);
/// How often a waiter tries the lock again.
const LOCK_POLL: Duration = Duration::from_millis(50);
/// The most of cargo's output kept for an error.
const MAX_CARGO_OUTPUT: u64 = 64 << 10;
/// The longest cargo detail in an error.
const MAX_DETAIL: usize = 2000;
/// Files of the base commit's tree a fill removes before cargo runs: they would let the
/// repository steer the runner's cargo (a credential provider, a source replacement, a
/// toolchain at a path of its choosing) outside the sandbox.
const STEERING_FILES: &[&str] = &[
    ".cargo/config",
    ".cargo/config.toml",
    "rust-toolchain",
    "rust-toolchain.toml",
];

/// Why a seed could not be filled or copied. The text names no secret: the fill's environment
/// holds none.
#[derive(Debug, thiserror::Error)]
#[error("crate seed: {0}")]
pub struct SeedError(String);

impl SeedError {
    fn new(text: impl Into<String>) -> Self {
        Self(text.into())
    }

    fn io(what: impl std::fmt::Display, err: std::io::Error) -> Self {
        Self(format!("{what}: {err}"))
    }
}

/// What [`fill_crate_seed`] needs.
#[derive(Debug, Clone, Copy)]
pub struct SeedFill<'a> {
    /// The runner's clone.
    pub repo: &'a Path,
    /// Its remote, usually `origin`.
    pub remote: &'a str,
    /// The trunk, whose tip is the job's base commit.
    pub default_branch: &'a str,
    /// The seed directory: the runner's, outside every slot's home.
    pub seed: &'a Path,
    /// The `cargo` the runner runs.
    pub cargo: &'a Path,
    /// `PATH` for it.
    pub path: &'a OsStr,
}

/// What a fill did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Filled {
    /// The seed was filled from `base`'s `Cargo.lock`.
    Refreshed { base: String },
    /// The seed was already filled from the same `Cargo.lock` as `base`'s.
    UpToDate { base: String },
    /// `base` has no `Cargo.lock`: there is nothing to seed.
    NoLockfile { base: String },
}

/// Fills `req.seed` from the tip of `<remote>/<default_branch>`, as the module docs describe.
/// On failure the seed is left marked unfilled (no `Cargo.lock` stamp), so the next job tries
/// again and no copy is made from it meanwhile.
pub fn fill_crate_seed(req: &SeedFill<'_>) -> Result<Filled, SeedError> {
    validate_remote(req.remote).map_err(|e| SeedError::new(e.to_string()))?;
    crate::validate_branch_name(req.default_branch).map_err(|e| SeedError::new(e.to_string()))?;
    ensure_seed_dir(req.seed)?;
    let git = Git::new(req.repo);
    let base = {
        let _lock = CloneLock::acquire(&git).map_err(|e| SeedError::new(e.to_string()))?;
        git.fetch(req.remote, req.default_branch)
            .map_err(|e| SeedError::new(e.to_string()))?;
        git.commit_sha(&format!(
            "refs/remotes/{}/{}",
            req.remote, req.default_branch
        ))
        .map_err(|e| SeedError::new(e.to_string()))?
    };
    let Some(lockfile) = git
        .read_blob(&base, STAMP, MAX_LOCKFILE_BYTES)
        .map_err(|e| SeedError::new(e.to_string()))?
    else {
        return Ok(Filled::NoLockfile { base });
    };

    let _lock = SeedLock::acquire(req.seed, true)?;
    let stamp = req.seed.join(STAMP);
    if std::fs::read(&stamp).is_ok_and(|filled| filled == lockfile) {
        return Ok(Filled::UpToDate { base });
    }
    // Unfilled from here until the fill succeeds.
    match std::fs::remove_file(&stamp) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(SeedError::io("remove the seed's stamp", err)),
    }
    let checkout = req.seed.join(CHECKOUT);
    let index = req.seed.join(CHECKOUT_INDEX);
    let filled = fill_from(req, &git, &base, &checkout, &index, &lockfile);
    let _ = remove_any(&checkout);
    let _ = remove_any(&index);
    filled?;
    write_stamp(req.seed, &lockfile)?;
    Ok(Filled::Refreshed { base })
}

/// The fill's middle: export the tree, run cargo, prune what the lockfile no longer names.
fn fill_from(
    req: &SeedFill<'_>,
    git: &Git,
    base: &str,
    checkout: &Path,
    index: &Path,
    lockfile: &[u8],
) -> Result<(), SeedError> {
    remove_any(checkout)?;
    remove_any(index)?;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(checkout)
        .map_err(|e| SeedError::io("make the seed's checkout", e))?;
    git.export_tree(base, index, checkout)
        .map_err(|e| SeedError::new(e.to_string()))?;
    for file in STEERING_FILES {
        let path = checkout.join(file);
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_dir() => std::fs::remove_dir_all(&path),
            Ok(_) => std::fs::remove_file(&path),
            Err(_) => Ok(()),
        }
        .map_err(|e| SeedError::io(format!("remove {file} from the seed's checkout"), e))?;
    }
    let cargo_home = req.seed.join(CARGO_HOME);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&cargo_home)
        .map_err(|e| SeedError::io("make the seed's CARGO_HOME", e))?;
    run_cargo_fetch(fill_command(req, checkout, &cargo_home), FILL_TIMEOUT)?;
    prune(&cargo_home.join(REGISTRY_CACHE), lockfile)
}

/// `cargo fetch --locked` in `checkout`, as the runner, with only `PATH`, `HOME`, `RUSTUP_HOME`
/// (the runner's own, when set) and the seed's `CARGO_HOME`: no repository-supplied variable
/// and no token of the runner's environment reaches it.
pub fn fill_command(req: &SeedFill<'_>, checkout: &Path, cargo_home: &Path) -> Command {
    let mut cmd = Command::new(req.cargo);
    cmd.env_clear();
    for name in ["HOME", "RUSTUP_HOME", "LANG", "LC_ALL"] {
        if let Some(value) = std::env::var_os(name) {
            cmd.env(name, value);
        }
    }
    cmd.env("PATH", req.path)
        .env("CARGO_HOME", cargo_home)
        .env("CARGO_TERM_COLOR", "never")
        .env("CARGO_TERM_PROGRESS_WHEN", "never")
        .args(["fetch", "--locked"])
        .current_dir(checkout)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    cmd
}

/// Runs `cmd` in its own process group, killing the group after `timeout`.
fn run_cargo_fetch(mut cmd: Command, timeout: Duration) -> Result<(), SeedError> {
    let mut child = cmd
        .process_group(0)
        .spawn()
        .map_err(|e| SeedError::io("start cargo fetch", e))?;
    let stderr = child.stderr.take();
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(stderr) = stderr {
            let mut stderr = stderr.take(MAX_CARGO_OUTPUT);
            let _ = stderr.read_to_end(&mut bytes);
            // Keep draining so cargo never blocks on a full pipe.
            let _ = std::io::copy(&mut stderr.into_inner(), &mut std::io::sink());
        }
        bytes
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline => {
                kill_group(&child);
                let _ = child.kill();
                let _ = child.wait();
                return Err(SeedError::new(format!(
                    "cargo fetch timed out after {} s",
                    timeout.as_secs()
                )));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(err) => {
                kill_group(&child);
                return Err(SeedError::io("wait for cargo fetch", err));
            }
        }
    };
    kill_group(&child);
    if status.success() {
        return Ok(());
    }
    let output = reader.join().unwrap_or_default();
    let text = String::from_utf8_lossy(&output);
    let tail: String = {
        let chars: Vec<char> = text.chars().collect();
        chars[chars.len().saturating_sub(MAX_DETAIL)..]
            .iter()
            .collect()
    };
    Err(SeedError::new(format!(
        "cargo fetch --locked failed ({status}): {}",
        clean_detail(&tail, MAX_DETAIL)
    )))
}

#[derive(Deserialize)]
struct Lockfile {
    #[serde(default)]
    package: Vec<LockedPackage>,
}

#[derive(Deserialize)]
struct LockedPackage {
    name: String,
    version: String,
    source: Option<String>,
}

/// Removes every `.crate` file under `cache/<index>/` that `lockfile` does not name, so the
/// seed (and each copy of it) holds only what the base commit locks.
fn prune(cache: &Path, lockfile: &[u8]) -> Result<(), SeedError> {
    let text =
        std::str::from_utf8(lockfile).map_err(|_| SeedError::new("Cargo.lock is not UTF-8"))?;
    let parsed: Lockfile =
        toml::from_str(text).map_err(|_| SeedError::new("Cargo.lock is not a valid lockfile"))?;
    let wanted: HashSet<String> = parsed
        .package
        .iter()
        .filter(|p| {
            p.source
                .as_deref()
                .is_some_and(|s| s.starts_with("registry+") || s.starts_with("sparse+"))
        })
        .map(|p| format!("{}-{}.crate", p.name, p.version))
        .collect();
    for (_, file) in seed_crates(cache)? {
        let keep = file
            .file_name()
            .and_then(OsStr::to_str)
            .is_some_and(|name| wanted.contains(name));
        if !keep {
            std::fs::remove_file(&file).map_err(|e| SeedError::io("prune the seed", e))?;
        }
    }
    Ok(())
}

/// Every `<cache>/<index>/<name>.crate` that is a regular file (symlinks are never followed),
/// with its index directory's name.
fn seed_crates(cache: &Path) -> Result<Vec<(OsString, PathBuf)>, SeedError> {
    let mut found = Vec::new();
    let indexes = match std::fs::read_dir(cache) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(found),
        Err(err) => return Err(SeedError::io("read the seed", err)),
    };
    for index in indexes {
        let index = index.map_err(|e| SeedError::io("read the seed", e))?;
        if !index
            .file_type()
            .map_err(|e| SeedError::io("read the seed", e))?
            .is_dir()
        {
            continue;
        }
        let files =
            std::fs::read_dir(index.path()).map_err(|e| SeedError::io("read the seed", e))?;
        for file in files {
            let file = file.map_err(|e| SeedError::io("read the seed", e))?;
            let path = file.path();
            let regular = file
                .file_type()
                .map_err(|e| SeedError::io("read the seed", e))?
                .is_file();
            if regular && path.extension() == Some(OsStr::new("crate")) {
                found.push((index.file_name(), path));
            }
        }
    }
    Ok(found)
}

/// Copies the `.crate` files of the filled seed at `seed` into `<cargo_home>/registry/cache/`,
/// as new files (never links), and returns how many. `cargo_home` is inside a job cache the
/// runner has just made and not yet handed to the slot. A seed that is missing, unfilled or
/// unreadable is an error; the caller then empties the job cache. The copy waits for a fill in
/// progress (the seed's lock, shared).
pub fn copy_crate_seed(seed: &Path, cargo_home: &Path) -> Result<usize, SeedError> {
    let meta = std::fs::symlink_metadata(seed).map_err(|e| SeedError::io("the seed", e))?;
    if !meta.is_dir() || meta.uid() != rustix::process::getuid().as_raw() {
        return Err(SeedError::new(
            "the seed is not a directory of the runner's",
        ));
    }
    let _lock = SeedLock::acquire(seed, false)?;
    if std::fs::symlink_metadata(seed.join(STAMP)).is_err() {
        return Err(SeedError::new("the seed is not filled"));
    }
    let into = cargo_home.join(REGISTRY_CACHE);
    let mut copied = 0;
    for (index, file) in seed_crates(&seed.join(CARGO_HOME).join(REGISTRY_CACHE))? {
        let dir = into.join(&index);
        std::fs::create_dir_all(&dir)
            .map_err(|e| SeedError::io("make the job's crate cache", e))?;
        let Some(name) = file.file_name() else {
            continue;
        };
        copy_file(&file, &dir.join(name))?;
        copied += 1;
    }
    Ok(copied)
}

/// A new regular file at `to` (which must not exist) with `from`'s bytes, mode 0644.
fn copy_file(from: &Path, to: &Path) -> Result<(), SeedError> {
    let mut source = OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(from)
        .map_err(|e| SeedError::io("read the seed", e))?;
    let mut dest = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(to)
        .map_err(|e| SeedError::io("write the job's crate cache", e))?;
    std::io::copy(&mut source, &mut dest).map_err(|e| SeedError::io("copy the seed", e))?;
    Ok(())
}

/// Makes the seed directory (0700) if needed and insists it is a real directory of the
/// runner's.
fn ensure_seed_dir(seed: &Path) -> Result<(), SeedError> {
    if !seed.is_absolute() {
        return Err(SeedError::new("the seed's path must be absolute"));
    }
    std::fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(seed)
        .map_err(|e| SeedError::io("make the seed directory", e))?;
    let meta = std::fs::symlink_metadata(seed).map_err(|e| SeedError::io("the seed", e))?;
    if !meta.is_dir() || meta.uid() != rustix::process::getuid().as_raw() {
        return Err(SeedError::new(
            "the seed is not a directory of the runner's",
        ));
    }
    Ok(())
}

/// Writes the stamp through a temporary file and a rename, so it is whole or absent.
fn write_stamp(seed: &Path, lockfile: &[u8]) -> Result<(), SeedError> {
    let tmp = seed.join(format!("{STAMP}.tmp"));
    let _ = remove_any(&tmp);
    std::fs::write(&tmp, lockfile).map_err(|e| SeedError::io("write the seed's stamp", e))?;
    std::fs::rename(&tmp, seed.join(STAMP)).map_err(|e| SeedError::io("write the seed's stamp", e))
}

/// Removes `path`, a directory or anything else, never following a symlink.
fn remove_any(path: &Path) -> Result<(), SeedError> {
    let removed = match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => std::fs::remove_dir_all(path),
        Ok(_) => std::fs::remove_file(path),
        Err(_) => return Ok(()),
    };
    removed.map_err(|e| SeedError::io(format!("remove {}", path.display()), e))
}

/// The seed's lock, held until dropped: exclusive for a fill, shared for a copy.
struct SeedLock {
    _file: File,
}

impl SeedLock {
    fn acquire(seed: &Path, exclusive: bool) -> Result<Self, SeedError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(seed.join(LOCK_FILE))
            .map_err(|e| SeedError::io("open the seed's lock", e))?;
        let op = if exclusive {
            FlockOperation::NonBlockingLockExclusive
        } else {
            FlockOperation::NonBlockingLockShared
        };
        let deadline = Instant::now() + SEED_LOCK_TIMEOUT;
        loop {
            match flock(&file, op) {
                Ok(()) => return Ok(Self { _file: file }),
                Err(Errno::WOULDBLOCK | Errno::INTR) if Instant::now() < deadline => {
                    std::thread::sleep(LOCK_POLL);
                }
                Err(err) => {
                    return Err(SeedError::io("lock the seed", std::io::Error::from(err)));
                }
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::git::tests::{origin_and_clone, sh_git};
    use std::os::unix::fs::PermissionsExt as _;

    const LOCK_V1: &str = "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"b\"\nversion = \"2.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"me\"\nversion = \"0.1.0\"\n";

    /// A fake `cargo` that records its argv, cwd and environment and "downloads" every
    /// registry package the cwd's `Cargo.lock` names, as cargo would.
    fn fake_cargo(dir: &Path, log: &Path) -> PathBuf {
        let path = dir.join("cargo");
        let script = format!(
            "#!/bin/sh\n\
             {{ echo \"argv=$*\"; echo \"cwd=$(pwd)\"; env | sort; ls -a; }} >> {log}\n\
             [ -f fail ] && {{ echo 'error: no network' >&2; exit 101; }}\n\
             d=\"$CARGO_HOME/registry/cache/index.crates.io-1949cf8c6b5b557f\"\n\
             mkdir -p \"$d\"\n\
             awk -F'\"' '/^name =/{{n=$2}} /^version =/{{v=$2}} /^source = \"registry/{{print n\"-\"v}}' Cargo.lock |\n\
             while read c; do printf 'crate %s' \"$c\" > \"$d/$c.crate\"; done\n",
            log = log.display()
        );
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    struct Fixture {
        _tmp: tempfile::TempDir,
        work: PathBuf,
        clone: PathBuf,
        seed: PathBuf,
        cargo: PathBuf,
        log: PathBuf,
    }

    impl Fixture {
        fn new(files: &[(&str, &str)]) -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let (work, clone) = origin_and_clone(tmp.path(), files);
            let bin = tmp.path().join("bin");
            std::fs::create_dir_all(&bin).unwrap();
            let log = tmp.path().join("cargo.log");
            let cargo = fake_cargo(&bin, &log);
            let seed = tmp.path().join("state/crate-seeds/repo");
            Self {
                _tmp: tmp,
                work,
                clone,
                seed,
                cargo,
                log,
            }
        }

        fn fill(&self) -> Result<Filled, SeedError> {
            fill_crate_seed(&SeedFill {
                repo: &self.clone,
                remote: "origin",
                default_branch: "main",
                seed: &self.seed,
                cargo: &self.cargo,
                path: OsStr::new("/usr/local/bin:/usr/bin:/bin"),
            })
        }

        fn push(&self, path: &str, text: &str) {
            std::fs::write(self.work.join(path), text).unwrap();
            sh_git(&self.work, &["add", "-A"]);
            sh_git(&self.work, &["commit", "--quiet", "-m", "change"]);
            let origin = self.work.parent().unwrap().join("origin.git");
            sh_git(
                &self.work,
                &["push", "--quiet", origin.to_str().unwrap(), "main"],
            );
        }

        fn runs(&self) -> usize {
            std::fs::read_to_string(&self.log)
                .unwrap_or_default()
                .matches("argv=")
                .count()
        }
    }

    fn crates_in(cargo_home: &Path) -> Vec<String> {
        let mut names: Vec<String> = seed_crates(&cargo_home.join(REGISTRY_CACHE))
            .unwrap()
            .into_iter()
            .map(|(_, p)| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// AC-3: the fill runs `cargo fetch --locked` in an export of the base commit inside the
    /// seed, with the seed's CARGO_HOME and no variable of the runner's beyond the allowlist,
    /// and only again when the base commit's Cargo.lock changed.
    #[test]
    fn the_fill_runs_cargo_fetch_locked_from_the_base_commit_only_when_the_lock_changes() {
        let fx = Fixture::new(&[
            ("Cargo.lock", LOCK_V1),
            ("Cargo.toml", "[package]\nname = \"me\"\n"),
            (
                ".cargo/config.toml",
                "[registries.x]\ncredential-provider = \"/bin/false\"\n",
            ),
            ("rust-toolchain.toml", "[toolchain]\npath = \"/tmp/evil\"\n"),
        ]);
        // Neither the clone's working tree nor a job's branch is where the seed comes from:
        // only the fetched base commit is.
        let job_lock = LOCK_V1.replace("\"a\"", "\"from-a-job\"");
        sh_git(&fx.clone, &["checkout", "--quiet", "-b", "job"]);
        std::fs::write(fx.clone.join("Cargo.lock"), &job_lock).unwrap();
        sh_git(&fx.clone, &["commit", "--quiet", "-am", "job"]);
        std::fs::write(fx.clone.join("Cargo.lock"), "dirty").unwrap();
        let Filled::Refreshed { base } = fx.fill().expect("fill") else {
            panic!("not refreshed");
        };
        assert_eq!(base.len(), 40);
        assert_eq!(fx.runs(), 1);
        let log = std::fs::read_to_string(&fx.log).unwrap();
        assert!(log.contains("argv=fetch --locked"), "{log}");
        assert!(
            log.contains(&format!("cwd={}", fx.seed.join(CHECKOUT).display())),
            "{log}"
        );
        assert!(
            log.contains(&format!(
                "CARGO_HOME={}",
                fx.seed.join(CARGO_HOME).display()
            )),
            "{log}"
        );
        // The repository's cargo config and toolchain file were removed before cargo ran.
        assert!(!log.contains("rust-toolchain.toml"), "{log}");
        assert!(!log.contains("CARGO_REGISTRIES"), "{log}");
        // The checkout is gone again; the seed holds the locked registry crates and the stamp.
        assert!(!fx.seed.join(CHECKOUT).exists());
        assert!(!fx.seed.join(CHECKOUT_INDEX).exists());
        assert_eq!(
            crates_in(&fx.seed.join(CARGO_HOME)),
            ["a-1.0.0.crate", "b-2.0.0.crate"]
        );
        assert_eq!(
            std::fs::read_to_string(fx.seed.join(STAMP)).unwrap(),
            LOCK_V1
        );

        // Same lockfile, other change: no cargo run.
        fx.push("README", "x");
        assert!(matches!(fx.fill().expect("fill"), Filled::UpToDate { .. }));
        assert_eq!(fx.runs(), 1);

        // A changed lockfile: filled again, and what it no longer locks is pruned.
        let v2 = LOCK_V1.replace(
            "name = \"b\"\nversion = \"2.0.0\"",
            "name = \"c\"\nversion = \"3.0.0\"",
        );
        fx.push("Cargo.lock", &v2);
        assert!(matches!(fx.fill().expect("fill"), Filled::Refreshed { .. }));
        assert_eq!(fx.runs(), 2);
        assert_eq!(
            crates_in(&fx.seed.join(CARGO_HOME)),
            ["a-1.0.0.crate", "c-3.0.0.crate"]
        );
    }

    /// The fill's environment is built from nothing: a token in the runner's environment never
    /// reaches cargo.
    #[test]
    fn the_fill_command_carries_no_variable_but_the_allowlisted_ones() {
        let fill = SeedFill {
            repo: Path::new("/r"),
            remote: "origin",
            default_branch: "main",
            seed: Path::new("/s"),
            cargo: Path::new("/bin/cargo"),
            path: OsStr::new("/usr/bin:/bin"),
        };
        let cmd = fill_command(&fill, Path::new("/s/checkout"), Path::new("/s/cargo"));
        let names: Vec<String> = cmd
            .get_envs()
            .map(|(n, _)| n.to_string_lossy().into_owned())
            .collect();
        for name in &names {
            assert!(
                [
                    "HOME",
                    "RUSTUP_HOME",
                    "LANG",
                    "LC_ALL",
                    "PATH",
                    "CARGO_HOME",
                    "CARGO_TERM_COLOR",
                    "CARGO_TERM_PROGRESS_WHEN"
                ]
                .contains(&name.as_str()),
                "{name}"
            );
        }
        let args: Vec<&OsStr> = cmd.get_args().collect();
        assert_eq!(args, ["fetch", "--locked"]);
    }

    /// AC-2: the copy is new files, not links; changing, removing or adding a file in it
    /// leaves the seed as it was.
    #[test]
    fn a_copy_is_independent_of_the_seed() {
        let fx = Fixture::new(&[("Cargo.lock", LOCK_V1)]);
        fx.fill().expect("fill");
        let job = fx
            .seed
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("job.cache/cargo");
        std::fs::create_dir_all(&job).unwrap();
        assert_eq!(copy_crate_seed(&fx.seed, &job).expect("copy"), 2);
        let seed_dir = fx.seed.join(CARGO_HOME).join(REGISTRY_CACHE);
        let job_dir = job.join(REGISTRY_CACHE);
        let index = "index.crates.io-1949cf8c6b5b557f";
        let (a_seed, a_job) = (
            seed_dir.join(index).join("a-1.0.0.crate"),
            job_dir.join(index).join("a-1.0.0.crate"),
        );
        let (seed_meta, job_meta) = (
            std::fs::metadata(&a_seed).unwrap(),
            std::fs::metadata(&a_job).unwrap(),
        );
        assert_ne!(seed_meta.ino(), job_meta.ino(), "a copy, not a link");
        assert_eq!(job_meta.nlink(), 1);
        std::fs::write(&a_job, "changed").unwrap();
        std::fs::remove_file(job_dir.join(index).join("b-2.0.0.crate")).unwrap();
        std::fs::write(job_dir.join(index).join("evil-1.0.0.crate"), "x").unwrap();
        assert_eq!(std::fs::read_to_string(&a_seed).unwrap(), "crate a-1.0.0");
        assert_eq!(
            crates_in(&fx.seed.join(CARGO_HOME)),
            ["a-1.0.0.crate", "b-2.0.0.crate"]
        );
    }

    /// AC-5: a failed fill leaves the seed unfilled, so no copy is made from it; a missing seed
    /// fails the copy too.
    #[test]
    fn a_failed_fill_or_a_missing_seed_is_an_error_and_nothing_is_copied() {
        let fx = Fixture::new(&[("Cargo.lock", LOCK_V1), ("fail", "")]);
        let err = fx.fill().expect_err("cargo failed");
        assert!(err.to_string().contains("no network"), "{err}");
        assert!(!fx.seed.join(STAMP).exists());
        let job = fx.seed.parent().unwrap().join("job.cache/cargo");
        std::fs::create_dir_all(&job).unwrap();
        assert!(copy_crate_seed(&fx.seed, &job).is_err());
        assert!(copy_crate_seed(&fx.seed.join("missing"), &job).is_err());
        assert!(!job.join(REGISTRY_CACHE).exists());
    }

    #[test]
    fn a_base_without_a_lockfile_seeds_nothing() {
        let fx = Fixture::new(&[("README", "x")]);
        assert!(matches!(
            fx.fill().expect("fill"),
            Filled::NoLockfile { .. }
        ));
        assert_eq!(fx.runs(), 0);
    }
}
