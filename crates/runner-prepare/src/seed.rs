//! A repository's crate seed: `.crate` files the runner downloads once, outside the sandbox,
//! and copies into each fresh job cache, so a gate after a cache reset (RUN-30, RUN-69) does not
//! download every crate again.
//!
//! Only the runner writes the seed. [`fill_crate_seed`] fetches the default branch into the
//! runner's clone, exports the base commit's tree from git into a directory of the seed's own
//! (never a job's worktree or job cache), removes every symlink and the repository's cargo
//! config and toolchain files from it, and runs `cargo fetch --locked` there as the runner, with
//! the seed's own `CARGO_HOME`, an empty `HOME` and an environment built from nothing. It does
//! so only when the base commit's `Cargo.lock` differs from the one the seed was last filled
//! from, the lockfile locks nothing but crates.io packages, each with a checksum, no manifest
//! names a git or registry dependency, a patch or a path outside the tree, and cargo has not
//! failed to fill from the same lockfile in the last [`RETRY_AFTER`].
//! Every `.crate` kept in the seed matches the sha256 its `Cargo.lock` locks.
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
//! - `Cargo.lock.failed`: the lockfile cargo last failed to fill from, not tried again for
//!   [`RETRY_AFTER`] (remove it to try at once);
//! - `cargo/`: the fill's `CARGO_HOME`, whose `registry/cache/<index>/*.crate` is the seed;
//! - `checkout/`, `checkout.index`, `home/`: the base commit's tree and the fill's empty `HOME`
//!   during a fill, removed after.

use std::collections::HashMap;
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
/// The fill's `HOME`: empty, so none of the operator's git, ssh or netrc configuration applies.
const HOME: &str = "home";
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
/// What a fill removes from the base commit's tree before cargo runs (after every symlink in it
/// is gone, so none of these can lead outside the checkout): they would let the repository steer
/// the runner's cargo (a credential provider, a source replacement, a toolchain at a path of its
/// choosing) outside the sandbox. `.cargo` goes whole, file or directory.
const STEERING_PATHS: &[&str] = &[".cargo", "rust-toolchain", "rust-toolchain.toml"];
/// The only sources a seeded lockfile may lock packages from: crates.io, by git index or sparse.
/// A git source would make the runner's cargo reach any host with the runner's git and ssh
/// configuration, and no other registry is configured for the fill.
const CRATES_IO_SOURCES: &[&str] = &[
    "registry+https://github.com/rust-lang/crates.io-index",
    "sparse+https://index.crates.io/",
];
/// The lockfile of the last failed fill, so the same lockfile is not tried again for a while.
const FAILED_STAMP: &str = "Cargo.lock.failed";
/// How long after cargo failed a fill the same lockfile is not tried again.
const RETRY_AFTER: Duration = Duration::from_secs(15 * 60);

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
    {
        let _lock = CloneLock::acquire(&git).map_err(|e| SeedError::new(e.to_string()))?;
        git.fetch(req.remote, req.default_branch)
            .map_err(|e| SeedError::new(e.to_string()))?;
    }
    // The base is read under the seed's lock, after the fetch: a fill that fetched an older
    // trunk than another but takes the lock after it still reads the newest fetched tip, so the
    // seed never goes back to an older lockfile. (The fetch itself stays outside the lock, so a
    // slow fetch never holds up a copy.)
    let _lock = SeedLock::acquire(req.seed, true)?;
    let base = git
        .commit_sha(&format!(
            "refs/remotes/{}/{}",
            req.remote, req.default_branch
        ))
        .map_err(|e| SeedError::new(e.to_string()))?;
    let Some(lockfile) = git
        .read_blob(&base, STAMP, MAX_LOCKFILE_BYTES)
        .map_err(|e| SeedError::new(e.to_string()))?
    else {
        return Ok(Filled::NoLockfile { base });
    };

    let stamp = req.seed.join(STAMP);
    if std::fs::read(&stamp).is_ok_and(|filled| filled == lockfile) {
        return Ok(Filled::UpToDate { base });
    }
    let failed = req.seed.join(FAILED_STAMP);
    if let Some(ago) = failed_recently(&failed, &lockfile) {
        return Err(SeedError::new(format!(
            "a fill from this Cargo.lock failed {} s ago; it is tried again {} s after that",
            ago.as_secs(),
            RETRY_AFTER.as_secs()
        )));
    }
    let locked = locked_crates(&lockfile)?;
    // Unfilled from here until the fill succeeds.
    match std::fs::remove_file(&stamp) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(SeedError::io("remove the seed's stamp", err)),
    }
    let scratch = Scratch {
        checkout: req.seed.join(CHECKOUT),
        index: req.seed.join(CHECKOUT_INDEX),
        home: req.seed.join(HOME),
    };
    let filled = fill_from(req, &git, &base, &scratch, &locked);
    for path in [&scratch.checkout, &scratch.index, &scratch.home] {
        let _ = remove_any(path);
    }
    match filled {
        Ok(()) => {}
        // Only cargo's own failure holds this lockfile back: one of the runner's (no cargo, a
        // full disk) is tried again by the next job, once the operator has fixed it.
        Err(FillFailure::Cargo(err)) => {
            let _ = write_atomically(req.seed, FAILED_STAMP, &lockfile);
            return Err(err);
        }
        Err(FillFailure::Setup(err)) => return Err(err),
    }
    let _ = remove_any(&failed);
    write_atomically(req.seed, STAMP, &lockfile)?;
    Ok(Filled::Refreshed { base })
}

/// How long ago a fill from `lockfile` failed, if that was less than [`RETRY_AFTER`] ago.
fn failed_recently(failed: &Path, lockfile: &[u8]) -> Option<Duration> {
    let meta = std::fs::symlink_metadata(failed).ok()?;
    if !meta.is_file() || std::fs::read(failed).ok()? != lockfile {
        return None;
    }
    let ago = meta.modified().ok()?.elapsed().unwrap_or_default();
    (ago < RETRY_AFTER).then_some(ago)
}

/// The fill's scratch directories in the seed, removed after every fill.
struct Scratch {
    checkout: PathBuf,
    index: PathBuf,
    home: PathBuf,
}

/// Why a fill failed: before cargo ran (the runner's side, or a tree or lockfile the fill
/// refuses), or cargo's own failure, which [`RETRY_AFTER`] holds back.
enum FillFailure {
    Setup(SeedError),
    Cargo(SeedError),
}

impl From<SeedError> for FillFailure {
    fn from(err: SeedError) -> Self {
        Self::Setup(err)
    }
}

/// The fill's middle: export the tree, check it, run cargo, keep only what the lockfile locks.
fn fill_from(
    req: &SeedFill<'_>,
    git: &Git,
    base: &str,
    scratch: &Scratch,
    locked: &HashMap<String, String>,
) -> Result<(), FillFailure> {
    let checkout = scratch.checkout.as_path();
    for dir in [checkout, scratch.home.as_path()] {
        remove_any(dir)?;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .map_err(|e| SeedError::io("make the seed's scratch directories", e))?;
    }
    remove_any(&scratch.index)?;
    git.export_tree(base, &scratch.index, checkout)
        .map_err(|e| SeedError::new(e.to_string()))?;
    // First every symlink, so neither the removals below nor cargo's reads can leave the
    // checkout through one (a committed `.cargo -> /elsewhere`, a `Cargo.toml` link).
    let manifests = remove_symlinks(checkout)?;
    for name in STEERING_PATHS {
        remove_any(&checkout.join(name))?;
    }
    for manifest in manifests.iter().filter(|m| m.exists()) {
        check_manifest(checkout, manifest)?;
    }
    let cargo_home = req.seed.join(CARGO_HOME);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&cargo_home)
        .map_err(|e| SeedError::io("make the seed's CARGO_HOME", e))?;
    let cache = cargo_home.join(REGISTRY_CACHE);
    // What a killed or failed earlier fill left that does not match its checksum goes first:
    // cargo trusts a `.crate` already in its cache and would not download it again.
    keep_only_locked(&cache, locked)?;
    run_cargo_fetch(
        fill_command(req, checkout, &cargo_home, &scratch.home),
        FILL_TIMEOUT,
    )?;
    let mismatched = keep_only_locked(&cache, locked)?;
    if mismatched > 0 {
        return Err(FillFailure::Cargo(SeedError::new(format!(
            "{mismatched} downloaded .crate file(s) did not match the checksum in Cargo.lock"
        ))));
    }
    Ok(())
}

/// Removes every symlink under `dir`, never following one, and returns every regular file named
/// `Cargo.toml` it found. Iterative, so a deep tree cannot exhaust the stack.
fn remove_symlinks(dir: &Path) -> Result<Vec<PathBuf>, SeedError> {
    let mut manifests = Vec::new();
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        let entries =
            std::fs::read_dir(&dir).map_err(|e| SeedError::io("read the seed's checkout", e))?;
        for entry in entries {
            let entry = entry.map_err(|e| SeedError::io("read the seed's checkout", e))?;
            let kind = entry
                .file_type()
                .map_err(|e| SeedError::io("read the seed's checkout", e))?;
            if kind.is_symlink() {
                std::fs::remove_file(entry.path())
                    .map_err(|e| SeedError::io("remove a symlink from the seed's checkout", e))?;
            } else if kind.is_dir() {
                dirs.push(entry.path());
            } else if kind.is_file() && entry.file_name() == "Cargo.toml" {
                manifests.push(entry.path());
            }
        }
    }
    Ok(manifests)
}

/// The dependency tables of a manifest (or of its `[workspace]`), as cargo spells them.
const DEPENDENCY_TABLES: &[&str] = &[
    "dependencies",
    "dev-dependencies",
    "dev_dependencies",
    "build-dependencies",
    "build_dependencies",
];

/// Refuses a manifest that would send the runner's cargo anywhere but crates.io (a `git` or
/// `registry` dependency, `[patch]`, `[replace]`) or make it read a manifest outside the checkout
/// (a `path`, `package.workspace` or workspace member that climbs out of it). The lockfile check
/// alone is not enough: `cargo fetch --locked` contacts a git source a manifest names before it
/// notices the lockfile does not lock it.
fn check_manifest(checkout: &Path, manifest: &Path) -> Result<(), SeedError> {
    let dir = manifest
        .parent()
        .and_then(|d| d.strip_prefix(checkout).ok())
        .unwrap_or(Path::new(""));
    let label = clean_detail(&dir.join("Cargo.toml").to_string_lossy(), 300);
    let refuse = |why: &str| SeedError::new(format!("{label} {why}; the seed is not filled"));
    let mut text = String::new();
    File::open(manifest)
        .and_then(|f| f.take(MAX_LOCKFILE_BYTES + 1).read_to_string(&mut text))
        .map_err(|e| SeedError::io(format!("read {label}"), e))?;
    if text.len() as u64 > MAX_LOCKFILE_BYTES {
        return Err(refuse("is too large"));
    }
    let table: toml::Table = toml::from_str(&text).map_err(|_| refuse("is not valid TOML"))?;
    if table.contains_key("patch") || table.contains_key("replace") {
        return Err(refuse("has [patch] or [replace]"));
    }
    let workspace = table.get("workspace").and_then(toml::Value::as_table);
    let mut deps: Vec<&toml::Table> = Vec::new();
    for root in std::iter::once(&table).chain(workspace) {
        deps.extend(
            DEPENDENCY_TABLES
                .iter()
                .filter_map(|k| root.get(*k).and_then(toml::Value::as_table)),
        );
    }
    if let Some(targets) = table.get("target").and_then(toml::Value::as_table) {
        for target in targets.values().filter_map(toml::Value::as_table) {
            deps.extend(
                DEPENDENCY_TABLES
                    .iter()
                    .filter_map(|k| target.get(*k).and_then(toml::Value::as_table)),
            );
        }
    }
    let mut paths: Vec<&str> = Vec::new();
    for dep in deps.iter().flat_map(|t| t.values()) {
        let Some(dep) = dep.as_table() else {
            continue; // `name = "1.0"`: crates.io.
        };
        if ["git", "registry", "registry-index"]
            .iter()
            .any(|k| dep.contains_key(*k))
        {
            return Err(refuse("names a git or registry dependency"));
        }
        paths.extend(dep.get("path").and_then(toml::Value::as_str));
    }
    if let Some(package) = table.get("package").and_then(toml::Value::as_table) {
        for key in ["workspace", "build", "readme", "license-file"] {
            paths.extend(package.get(key).and_then(toml::Value::as_str));
        }
    }
    let lib = table.get("lib").into_iter();
    let lists = ["bin", "example", "test", "bench"]
        .iter()
        .filter_map(|k| table.get(*k).and_then(toml::Value::as_array))
        .flatten();
    for target in lib.chain(lists).filter_map(toml::Value::as_table) {
        paths.extend(target.get("path").and_then(toml::Value::as_str));
    }
    for key in ["members", "exclude", "default-members"] {
        let list = workspace
            .and_then(|w| w.get(key))
            .and_then(toml::Value::as_array);
        paths.extend(list.into_iter().flatten().filter_map(toml::Value::as_str));
    }
    if paths.iter().any(|p| !stays_inside(dir, Path::new(p))) {
        return Err(refuse("names a path outside the repository"));
    }
    Ok(())
}

/// Whether `path`, relative to `dir` (itself relative to the checkout), stays in the checkout.
/// Lexical, which is exact here: the checkout holds no symlink by the time this runs.
fn stays_inside(dir: &Path, path: &Path) -> bool {
    use std::path::Component;
    let mut depth = dir.components().count();
    for part in path.components() {
        match part {
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            Component::ParentDir => match depth.checked_sub(1) {
                Some(up) => depth = up,
                None => return false,
            },
            Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    true
}

/// `cargo fetch --locked` in `checkout`, as the runner, with only `PATH`, `LANG`, `LC_ALL`,
/// the runner's `RUSTUP_HOME` (where its toolchains are), the seed's `CARGO_HOME` and an empty
/// `HOME` of the seed's own: no repository-supplied variable, no token of the runner's
/// environment and none of the operator's git, ssh or netrc configuration reaches it.
pub fn fill_command(
    req: &SeedFill<'_>,
    checkout: &Path,
    cargo_home: &Path,
    home: &Path,
) -> Command {
    let mut cmd = Command::new(req.cargo);
    cmd.env_clear();
    for name in ["LANG", "LC_ALL"] {
        if let Some(value) = std::env::var_os(name) {
            cmd.env(name, value);
        }
    }
    let rustup_home = std::env::var_os("RUSTUP_HOME")
        .or_else(|| std::env::var_os("HOME").map(|h| Path::new(&h).join(".rustup").into()));
    if let Some(rustup_home) = rustup_home {
        cmd.env("RUSTUP_HOME", rustup_home);
    }
    cmd.env("PATH", req.path)
        .env("HOME", home)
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
fn run_cargo_fetch(mut cmd: Command, timeout: Duration) -> Result<(), FillFailure> {
    let mut child = cmd
        .process_group(0)
        .spawn()
        .map_err(|e| SeedError::io("start cargo fetch", e))?;
    run_spawned(&mut child, timeout).map_err(FillFailure::Cargo)
}

/// Waits for `child` (in its own process group), killing the group after `timeout`.
fn run_spawned(child: &mut std::process::Child, timeout: Duration) -> Result<(), SeedError> {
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
                kill_group(child);
                let _ = child.kill();
                let _ = child.wait();
                return Err(SeedError::new(format!(
                    "cargo fetch timed out after {} s",
                    timeout.as_secs()
                )));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(err) => {
                kill_group(child);
                let _ = child.kill();
                let _ = child.wait();
                return Err(SeedError::io("wait for cargo fetch", err));
            }
        }
    };
    kill_group(child);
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
    checksum: Option<String>,
}

/// The `.crate` files `lockfile` locks, by file name, each with its sha256 (lowercase hex).
/// A package from any source but crates.io, or one without a checksum, refuses the fill: the
/// first would send the runner's cargo to a host the repository names, the second leaves
/// nothing to check a seeded file against.
fn locked_crates(lockfile: &[u8]) -> Result<HashMap<String, String>, SeedError> {
    let text =
        std::str::from_utf8(lockfile).map_err(|_| SeedError::new("Cargo.lock is not UTF-8"))?;
    let parsed: Lockfile =
        toml::from_str(text).map_err(|_| SeedError::new("Cargo.lock is not a valid lockfile"))?;
    let mut locked = HashMap::new();
    for package in parsed.package {
        let Some(source) = package.source.as_deref() else {
            continue; // A path package of the workspace: nothing to download.
        };
        let label = clean_detail(&format!("{} {}", package.name, package.version), 200);
        if !CRATES_IO_SOURCES.contains(&source) {
            return Err(SeedError::new(format!(
                "Cargo.lock locks {label} from a source other than crates.io; \
                 the seed is filled only from crates.io"
            )));
        }
        let Some(checksum) = package
            .checksum
            .filter(|c| c.len() == 64 && c.bytes().all(|b| b.is_ascii_hexdigit()))
        else {
            return Err(SeedError::new(format!(
                "Cargo.lock has no checksum for {label}"
            )));
        };
        locked.insert(
            format!("{}-{}.crate", package.name, package.version),
            checksum.to_ascii_lowercase(),
        );
    }
    Ok(locked)
}

/// Removes every `.crate` file under `cache/<index>/` that `locked` does not name or whose
/// sha256 is not the one it locks, so the seed (and each copy of it) holds only what the base
/// commit locks, byte for byte. Returns how many were removed for a wrong checksum.
fn keep_only_locked(cache: &Path, locked: &HashMap<String, String>) -> Result<usize, SeedError> {
    let mut mismatched = 0;
    for (_, file) in seed_crates(cache)? {
        let want = file
            .file_name()
            .and_then(OsStr::to_str)
            .and_then(|name| locked.get(name));
        let keep = match want {
            None => false,
            Some(want) => {
                let ok = sha256_hex(&file)? == *want;
                mismatched += usize::from(!ok);
                ok
            }
        };
        if !keep {
            std::fs::remove_file(&file).map_err(|e| SeedError::io("prune the seed", e))?;
        }
    }
    Ok(mismatched)
}

/// The sha256 of the regular file at `path` (never through a symlink), lowercase hex.
fn sha256_hex(path: &Path) -> Result<String, SeedError> {
    use sha2::Digest as _;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)
        .map_err(|e| SeedError::io("read the seed", e))?;
    let mut hasher = sha2::Sha256::new();
    std::io::copy(&mut file, &mut hasher).map_err(|e| SeedError::io("read the seed", e))?;
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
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

/// Writes `seed/<name>` through a temporary file and a rename, so it is whole or absent.
fn write_atomically(seed: &Path, name: &str, lockfile: &[u8]) -> Result<(), SeedError> {
    let tmp = seed.join(format!("{name}.tmp"));
    let _ = remove_any(&tmp);
    std::fs::write(&tmp, lockfile).map_err(|e| SeedError::io("write the seed's stamp", e))?;
    std::fs::rename(&tmp, seed.join(name)).map_err(|e| SeedError::io("write the seed's stamp", e))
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

    const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

    /// The sha256 of what the fake cargo downloads for `name`-`version`.
    fn fake_checksum(name: &str, version: &str) -> String {
        use sha2::Digest as _;
        sha2::Sha256::digest(format!("crate {name}-{version}"))
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// A lockfile locking `packages` from crates.io, with the fake cargo's checksums, and the
    /// workspace's own path package.
    fn lock(packages: &[(&str, &str)]) -> String {
        let mut text = String::from("version = 4\n");
        for (name, version) in packages {
            text.push_str(&format!(
                "\n[[package]]\nname = \"{name}\"\nversion = \"{version}\"\nsource = \"{CRATES_IO}\"\nchecksum = \"{}\"\n",
                fake_checksum(name, version)
            ));
        }
        text.push_str("\n[[package]]\nname = \"me\"\nversion = \"0.1.0\"\n");
        text
    }

    fn lock_v1() -> String {
        lock(&[("a", "1.0.0"), ("b", "2.0.0")])
    }

    /// A fake `cargo` that records its argv, cwd and environment and "downloads" every
    /// registry package the cwd's `Cargo.lock` names, as cargo would.
    fn fake_cargo(dir: &Path, log: &Path) -> PathBuf {
        let path = dir.join("cargo");
        let script = format!(
            "#!/bin/sh\n\
             {{ echo \"argv=$*\"; echo \"cwd=$(pwd)\"; env | sort; ls -a; find . -type l | sed 's/^/link=/'; }} >> {log}\n\
             [ -f fail ] && {{ echo 'error: no network' >&2; exit 101; }}\n\
             d=\"$CARGO_HOME/registry/cache/index.crates.io-1949cf8c6b5b557f\"\n\
             mkdir -p \"$d\"\n\
             awk -F'\"' '/^name =/{{n=$2}} /^version =/{{v=$2}} /^source = \"registry/{{print n\"-\"v}}' Cargo.lock |\n\
             while read c; do [ -s \"$d/$c.crate\" ] || printf 'crate %s' \"$c\" > \"$d/$c.crate\"; done\n",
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
            self.push_all();
        }

        /// Commits a symlink at `path` to `target` on the trunk.
        fn push_symlink(&self, path: &str, target: &Path) {
            let at = self.work.join(path);
            if let Some(parent) = at.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::os::unix::fs::symlink(target, &at).unwrap();
            self.push_all();
        }

        fn push_all(&self) {
            sh_git(&self.work, &["add", "-A"]);
            sh_git(&self.work, &["commit", "--quiet", "-m", "change"]);
            let origin = self.work.parent().unwrap().join("origin.git");
            sh_git(
                &self.work,
                &["push", "--quiet", origin.to_str().unwrap(), "main"],
            );
        }

        fn seed_crate(&self, name: &str) -> PathBuf {
            self.seed
                .join(CARGO_HOME)
                .join(REGISTRY_CACHE)
                .join("index.crates.io-1949cf8c6b5b557f")
                .join(name)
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
            ("Cargo.lock", lock_v1().as_str()),
            ("Cargo.toml", "[package]\nname = \"me\"\n"),
            (
                ".cargo/config.toml",
                "[registries.x]\ncredential-provider = \"/bin/false\"\n",
            ),
            ("rust-toolchain.toml", "[toolchain]\npath = \"/tmp/evil\"\n"),
        ]);
        // Neither the clone's working tree nor a job's branch is where the seed comes from:
        // only the fetched base commit is.
        let job_lock = lock_v1().replace("\"a\"", "\"from-a-job\"");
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
        assert!(!log.lines().any(|l| l == ".cargo"), "{log}");
        // The checkout is gone again; the seed holds the locked registry crates and the stamp.
        assert!(!fx.seed.join(CHECKOUT).exists());
        assert!(!fx.seed.join(CHECKOUT_INDEX).exists());
        assert_eq!(
            crates_in(&fx.seed.join(CARGO_HOME)),
            ["a-1.0.0.crate", "b-2.0.0.crate"]
        );
        assert_eq!(
            std::fs::read_to_string(fx.seed.join(STAMP)).unwrap(),
            lock_v1()
        );

        // Same lockfile, other change: no cargo run.
        fx.push("README", "x");
        assert!(matches!(fx.fill().expect("fill"), Filled::UpToDate { .. }));
        assert_eq!(fx.runs(), 1);

        // A changed lockfile: filled again, and what it no longer locks is pruned.
        let v2 = lock(&[("a", "1.0.0"), ("c", "3.0.0")]);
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
        let cmd = fill_command(
            &fill,
            Path::new("/s/checkout"),
            Path::new("/s/cargo"),
            Path::new("/s/home"),
        );
        assert_eq!(
            cmd.get_envs()
                .find(|(n, _)| *n == "HOME")
                .and_then(|(_, v)| v),
            Some(OsStr::new("/s/home")),
            "the operator's HOME never reaches the fill"
        );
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
        let fx = Fixture::new(&[("Cargo.lock", lock_v1().as_str())]);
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
        let fx = Fixture::new(&[("Cargo.lock", lock_v1().as_str()), ("fail", "")]);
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

    /// A committed `.cargo` symlink is never followed: the config in its target is left alone,
    /// cargo runs with no `.cargo` in its checkout, and every other symlink of the tree (here a
    /// manifest pointing outside it) is gone before cargo reads anything.
    #[test]
    fn the_fill_follows_no_symlink_of_the_base_tree() {
        let fx = Fixture::new(&[
            ("Cargo.lock", lock_v1().as_str()),
            ("Cargo.toml", "[package]\nname = \"me\"\n"),
        ]);
        let outside = fx.seed.parent().unwrap().parent().unwrap().join("outside");
        std::fs::create_dir_all(outside.join(".cargo")).unwrap();
        let config = outside.join(".cargo/config.toml");
        std::fs::write(&config, "[build]\nrustc-wrapper = \"/bin/evil\"\n").unwrap();
        fx.push_symlink(".cargo", &outside.join(".cargo"));
        fx.push_symlink("member/Cargo.toml", &outside.join("secret"));
        fx.push_symlink("rust-toolchain", &outside.join("toolchain"));
        assert!(matches!(fx.fill().expect("fill"), Filled::Refreshed { .. }));
        assert_eq!(
            std::fs::read_to_string(&config).unwrap(),
            "[build]\nrustc-wrapper = \"/bin/evil\"\n",
            "the symlink's target was touched"
        );
        let log = std::fs::read_to_string(&fx.log).unwrap();
        assert!(!log.lines().any(|l| l == ".cargo"), "{log}");
        assert!(!log.lines().any(|l| l == "rust-toolchain"), "{log}");
        assert!(log.lines().any(|l| l == "member"), "{log}");
        assert!(!log.contains("link="), "cargo saw a symlink: {log}");
        assert!(outside.join(".cargo/config.toml").exists());
    }

    /// A lockfile with a git source, or one without checksums, is refused before cargo runs.
    #[test]
    fn a_lockfile_with_a_source_other_than_crates_io_or_no_checksum_is_refused() {
        let git = format!(
            "{}\n[[package]]\nname = \"g\"\nversion = \"0.1.0\"\nsource = \"git+ssh://git@example.com/g.git#0123\"\n",
            lock_v1()
        );
        let fx = Fixture::new(&[("Cargo.lock", git.as_str())]);
        let err = fx.fill().expect_err("a git source");
        assert!(err.to_string().contains("other than crates.io"), "{err}");
        assert!(!err.to_string().contains("example.com"), "{err}");
        assert_eq!(fx.runs(), 0);

        let other = lock_v1().replace(CRATES_IO, "sparse+https://registry.example.com/");
        let fx = Fixture::new(&[("Cargo.lock", other.as_str())]);
        assert!(fx.fill().is_err());
        assert_eq!(fx.runs(), 0);

        let bare = format!(
            "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"{CRATES_IO}\"\n"
        );
        let fx = Fixture::new(&[("Cargo.lock", bare.as_str())]);
        let err = fx.fill().expect_err("no checksum");
        assert!(err.to_string().contains("no checksum"), "{err}");
        assert_eq!(fx.runs(), 0);
    }

    /// A `.crate` a killed fill left half written is removed before cargo runs (cargo would
    /// trust it), so the seed ends up with the whole file; a download that still does not match
    /// its checksum fails the fill and is not kept.
    #[test]
    fn a_crate_that_does_not_match_its_checksum_is_never_seeded() {
        let fx = Fixture::new(&[("Cargo.lock", lock_v1().as_str())]);
        let a = fx.seed_crate("a-1.0.0.crate");
        std::fs::create_dir_all(a.parent().unwrap()).unwrap();
        std::fs::write(&a, "cra").unwrap();
        assert!(matches!(fx.fill().expect("fill"), Filled::Refreshed { .. }));
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "crate a-1.0.0");

        // A lockfile whose checksum for b the download cannot match.
        let wrong = lock(&[("a", "1.0.0"), ("b", "2.0.1")])
            .replace(&fake_checksum("b", "2.0.1"), &fake_checksum("b", "9.9.9"));
        fx.push("Cargo.lock", &wrong);
        let err = fx.fill().expect_err("mismatch");
        assert!(err.to_string().contains("did not match"), "{err}");
        assert!(!fx.seed_crate("b-2.0.1.crate").exists());
        assert!(!fx.seed.join(STAMP).exists());
    }

    /// A failed fill is not tried again from the same lockfile until RETRY_AFTER has passed;
    /// a changed lockfile is tried at once.
    #[test]
    fn a_failed_fill_is_not_retried_from_the_same_lockfile_for_a_while() {
        let fx = Fixture::new(&[("Cargo.lock", lock_v1().as_str()), ("fail", "")]);
        fx.fill().expect_err("cargo failed");
        assert_eq!(fx.runs(), 1);
        let err = fx.fill().expect_err("backing off");
        assert!(err.to_string().contains("tried again"), "{err}");
        assert_eq!(fx.runs(), 1);

        let failed = File::options()
            .write(true)
            .open(fx.seed.join(FAILED_STAMP))
            .unwrap();
        failed
            .set_modified(std::time::SystemTime::now() - RETRY_AFTER - Duration::from_secs(1))
            .unwrap();
        fx.fill().expect_err("cargo failed again");
        assert_eq!(fx.runs(), 2);

        fx.push("Cargo.lock", &lock(&[("a", "1.0.0")]));
        fx.fill().expect_err("cargo still fails");
        assert_eq!(fx.runs(), 3);
    }

    /// A manifest that names a git or registry dependency, a patch, or a path outside the tree
    /// refuses the fill before cargo runs (cargo would contact a git source a manifest names
    /// even when the lockfile does not lock it); a path that stays inside does not.
    #[test]
    fn a_manifest_reaching_beyond_crates_io_or_the_tree_is_refused() {
        let refused = [
            (
                "Cargo.toml",
                "[dependencies]\ng = { git = \"https://127.0.0.1:9/g.git\" }\n",
            ),
            (
                "m/Cargo.toml",
                "[dev-dependencies]\nr = { version = \"1\", registry = \"x\" }\n",
            ),
            (
                "Cargo.toml",
                "[workspace.dependencies]\ng = { git = \"ssh://h/g\" }\n",
            ),
            (
                "Cargo.toml",
                "[target.'cfg(unix)'.build-dependencies]\nr = { registry-index = \"x\" }\n",
            ),
            ("Cargo.toml", "[patch.crates-io]\na = { path = \"a\" }\n"),
            ("Cargo.toml", "[replace]\n\"a:1.0.0\" = { path = \"a\" }\n"),
            (
                "m/Cargo.toml",
                "[dependencies]\nx = { path = \"../../x\" }\n",
            ),
            ("Cargo.toml", "[dependencies]\nx = { path = \"/etc\" }\n"),
            (
                "m/Cargo.toml",
                "[package]\nname = \"m\"\nworkspace = \"../..\"\n",
            ),
            ("Cargo.toml", "[workspace]\nmembers = [\"../*\"]\n"),
            ("Cargo.toml", "not = = toml"),
            ("Cargo.toml", "dependencies.g.git = \"https://h/g\"\n"),
            ("m/Cargo.toml", "[lib]\npath = \"../../../etc/x.rs\"\n"),
            (
                "Cargo.toml",
                "[[bin]]\nname = \"b\"\npath = \"/etc/x.rs\"\n",
            ),
            (
                "Cargo.toml",
                "[package]\nname = \"me\"\nreadme = \"../README\"\n",
            ),
        ];
        for (path, manifest) in refused {
            let fx = Fixture::new(&[("Cargo.lock", lock_v1().as_str()), (path, manifest)]);
            let err = fx.fill().expect_err(manifest);
            assert!(err.to_string().contains(path), "{manifest}: {err}");
            assert_eq!(fx.runs(), 0, "{manifest}");
            assert!(
                !fx.seed.join(FAILED_STAMP).exists(),
                "a refusal is not backed off"
            );
        }
        let fx = Fixture::new(&[
            ("Cargo.lock", lock_v1().as_str()),
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"crates/*\"]\n[workspace.dependencies]\na = \"1\"\n",
            ),
            (
                "crates/m/Cargo.toml",
                "[package]\nname = \"m\"\n[dependencies]\nn = { path = \"../n\" }\nb = { version = \"2\" }\n",
            ),
        ]);
        assert!(matches!(fx.fill().expect("fill"), Filled::Refreshed { .. }));
    }

    #[test]
    fn stays_inside_is_lexical_and_never_climbs_out() {
        assert!(stays_inside(Path::new("a/b"), Path::new("../../c")));
        assert!(stays_inside(Path::new(""), Path::new("./x/../y")));
        assert!(!stays_inside(Path::new("a/b"), Path::new("../../../c")));
        assert!(!stays_inside(Path::new(""), Path::new("x/../../y")));
        assert!(!stays_inside(Path::new("a"), Path::new("/a")));
    }

    /// A failure on the runner's side (here: no cargo at the configured path) is not backed off:
    /// the next job tries again at once.
    #[test]
    fn a_failure_before_cargo_runs_is_tried_again_at_once() {
        let fx = Fixture::new(&[("Cargo.lock", lock_v1().as_str())]);
        let hidden = fx.cargo.with_extension("hidden");
        std::fs::rename(&fx.cargo, &hidden).unwrap();
        let err = fx.fill().expect_err("no cargo");
        assert!(err.to_string().contains("start cargo fetch"), "{err}");
        assert!(!fx.seed.join(FAILED_STAMP).exists());
        std::fs::rename(&hidden, &fx.cargo).unwrap();
        assert!(matches!(fx.fill().expect("fill"), Filled::Refreshed { .. }));
        assert!(
            !fx.seed.join(HOME).exists(),
            "the fill's HOME is removed after"
        );
    }
}
