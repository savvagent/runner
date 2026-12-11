//! The runner's private state file: the claims it holds, with their tokens, so a restarted
//! runner can still resolve or resume them (design §6.1).
//!
//! `$XDG_STATE_HOME/savvagent-runner/claims.json` (else `~/.local/state/...`): the directory is
//! 0700, the file 0600, both owned by the runner's user; anything else is tightened or refused.
//! It is the only file that holds a claim token (the run store never does). Writes are atomic
//! (a temporary file renamed over it). `claims.lock` beside it is held with an exclusive `flock`
//! for as long as the [`StateDir`] lives, so two runners can never share one state directory,
//! and so the identities they register.
//!
//! `oauth-client.json` beside it (0600 too) records the OAuth client `savvagent-runner login`
//! registered (RUN-36): its id, redirect URI, issuer and resource. None of it is a secret; the
//! refresh token is in the keyring.

use std::ffi::OsStr;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::Secret;

/// The `schema` this version reads and writes.
pub const STATE_SCHEMA: u32 = 1;
const STATE_FILE: &str = "claims.json";
const LOCK_FILE: &str = "claims.lock";
const OAUTH_CLIENT_FILE: &str = "oauth-client.json";
const DIR_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;
/// A state file larger than this is not one the runner wrote.
const MAX_STATE_BYTES: u64 = 4 * 1024 * 1024;

/// Why the state directory or file can't be used. Never carries the file's contents.
#[derive(Debug, thiserror::Error)]
pub enum StateError {
    #[error("no state directory: set XDG_STATE_HOME or HOME to an absolute path")]
    NoStateDir,
    #[error("{} is locked by another runner", .0.display())]
    Locked(PathBuf),
    #[error("{} is not owned by this user", .0.display())]
    NotOwned(PathBuf),
    #[error("{} is not a regular file or directory", .0.display())]
    NotRegular(PathBuf),
    #[error("{} is unreadable: {reason}", path.display())]
    Corrupt { path: PathBuf, reason: String },
    #[error("{}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

fn io_err(path: &Path) -> impl FnOnce(io::Error) -> StateError + '_ {
    move |source| StateError::Io {
        path: path.to_owned(),
        source,
    }
}

/// One held claim.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClaimRecord {
    pub job: String,
    #[serde(default)]
    pub ticket_ref: Option<String>,
    /// The registered repo slug the job was claimed through (`None` in a state file written
    /// before RUN-11).
    #[serde(default)]
    pub repo: Option<String>,
    /// The slot (1-based) that holds it.
    pub slot: u32,
    /// The claim generation the runner holds (`expectedAttempts`).
    pub attempts: i32,
    #[serde(with = "crate::secret::expose")]
    pub claim_token: Secret,
    #[serde(with = "time::serde::rfc3339")]
    pub claimed_at: OffsetDateTime,
}

/// The OAuth client `savvagent-runner login` registered. Tower ties the runner's claims to this
/// client (`client:<client_id>`), so it is kept across logins while it can be.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthClientRecord {
    pub client_id: String,
    /// The loopback redirect URI it was registered with.
    pub redirect_uri: String,
    /// The authorization server it was registered with.
    pub issuer: String,
    /// The MCP endpoint it is for.
    pub resource: String,
}

#[derive(Serialize, Deserialize)]
struct StateFile {
    schema: u32,
    claims: Vec<ClaimRecord>,
}

/// The open, locked state directory and the claims in it.
#[derive(Debug)]
pub struct StateDir {
    dir: PathBuf,
    claims: Mutex<Vec<ClaimRecord>>,
    /// Holds the `flock` until dropped.
    _lock: File,
}

impl StateDir {
    /// The default directory from the environment: see [`StateDir::path_from_env`].
    pub fn default_path() -> Result<PathBuf, StateError> {
        Self::path_from_env(
            std::env::var_os("XDG_STATE_HOME").as_deref(),
            std::env::var_os("HOME").as_deref(),
        )
    }

    /// `$XDG_STATE_HOME/savvagent-runner` when it is absolute (the XDG spec says to ignore a
    /// relative one), else `$HOME/.local/state/savvagent-runner`.
    pub fn path_from_env(
        xdg_state_home: Option<&OsStr>,
        home: Option<&OsStr>,
    ) -> Result<PathBuf, StateError> {
        let absolute = |v: Option<&OsStr>| v.map(PathBuf::from).filter(|p| p.is_absolute());
        let base = absolute(xdg_state_home)
            .or_else(|| absolute(home).map(|h| h.join(".local").join("state")))
            .ok_or(StateError::NoStateDir)?;
        Ok(base.join("savvagent-runner"))
    }

    /// Opens (creating it 0700 if needed) and locks `dir`, and reads its claims. Refuses a
    /// symlink, a directory or file owned by another user, and a directory another runner has
    /// locked.
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, StateError> {
        let dir = dir.into();
        DirBuilder::new()
            .recursive(true)
            .mode(DIR_MODE)
            .create(&dir)
            .map_err(io_err(&dir))?;
        let meta = fs::symlink_metadata(&dir).map_err(io_err(&dir))?;
        if !meta.is_dir() {
            return Err(StateError::NotRegular(dir));
        }
        check_owner(&dir, &meta)?;
        fs::set_permissions(&dir, Permissions::from_mode(DIR_MODE)).map_err(io_err(&dir))?;

        let lock_path = dir.join(LOCK_FILE);
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(FILE_MODE)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&lock_path)
            .map_err(io_err(&lock_path))?;
        match rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {}
            Err(rustix::io::Errno::WOULDBLOCK) => return Err(StateError::Locked(dir)),
            Err(err) => return Err(io_err(&lock_path)(err.into())),
        }

        let claims = read_claims(&dir.join(STATE_FILE))?;
        Ok(Self {
            dir,
            claims: Mutex::new(claims),
            _lock: lock,
        })
    }

    /// The directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The state file's path.
    pub fn file(&self) -> PathBuf {
        self.dir.join(STATE_FILE)
    }

    fn claims(&self) -> std::sync::MutexGuard<'_, Vec<ClaimRecord>> {
        self.claims.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The claims held, as last written.
    pub fn records(&self) -> Vec<ClaimRecord> {
        self.claims().clone()
    }

    /// The record for `job`, if held.
    pub fn record(&self, job: &str) -> Option<ClaimRecord> {
        self.claims().iter().find(|c| c.job == job).cloned()
    }

    /// Adds or replaces the record for `record.job` and writes the file.
    pub fn put(&self, record: ClaimRecord) -> Result<(), StateError> {
        let mut claims = self.claims();
        let mut next = claims.clone();
        next.retain(|c| c.job != record.job);
        next.push(record);
        self.write(&next)?;
        *claims = next;
        Ok(())
    }

    /// Removes `job`'s record (if any) and writes the file.
    pub fn remove(&self, job: &str) -> Result<(), StateError> {
        let mut claims = self.claims();
        if !claims.iter().any(|c| c.job == job) {
            return Ok(());
        }
        let next: Vec<ClaimRecord> = claims.iter().filter(|c| c.job != job).cloned().collect();
        self.write(&next)?;
        *claims = next;
        Ok(())
    }

    /// The OAuth client record, if `login` wrote one.
    pub fn oauth_client(&self) -> Result<Option<OAuthClientRecord>, StateError> {
        let path = self.dir.join(OAUTH_CLIENT_FILE);
        let Some(body) = read_private(&path)? else {
            return Ok(None);
        };
        serde_json::from_slice(&body)
            .map(Some)
            .map_err(|err| StateError::Corrupt {
                path,
                reason: err.classify_name().to_owned(),
            })
    }

    /// Writes the OAuth client record (0600, atomically).
    pub fn put_oauth_client(&self, record: &OAuthClientRecord) -> Result<(), StateError> {
        let path = self.dir.join(OAUTH_CLIENT_FILE);
        let body = serde_json::to_vec_pretty(record).map_err(|err| StateError::Corrupt {
            path: path.clone(),
            reason: format!("serializing: {}", err.classify_name()),
        })?;
        write_atomic(&path, &body)
    }

    fn write(&self, claims: &[ClaimRecord]) -> Result<(), StateError> {
        let path = self.file();
        let body = serde_json::to_vec_pretty(&StateFile {
            schema: STATE_SCHEMA,
            claims: claims.to_vec(),
        })
        .map_err(|err| StateError::Corrupt {
            path: path.clone(),
            reason: format!("serializing: {}", err.classify_name()),
        })?;
        write_atomic(&path, &body)
    }
}

trait ClassifyName {
    fn classify_name(&self) -> &'static str;
}

impl ClassifyName for serde_json::Error {
    /// The error's class without its message, which can quote the offending value (a token).
    fn classify_name(&self) -> &'static str {
        match self.classify() {
            serde_json::error::Category::Io => "i/o error",
            serde_json::error::Category::Syntax => "not JSON",
            serde_json::error::Category::Data => "unexpected fields or values",
            serde_json::error::Category::Eof => "truncated",
        }
    }
}

fn check_owner(path: &Path, meta: &fs::Metadata) -> Result<(), StateError> {
    if meta.uid() == rustix::process::geteuid().as_raw() {
        Ok(())
    } else {
        Err(StateError::NotOwned(path.to_owned()))
    }
}

/// The claims in `path`; none when it doesn't exist. A looser mode is tightened to 0600.
fn read_claims(path: &Path) -> Result<Vec<ClaimRecord>, StateError> {
    let Some(body) = read_private(path)? else {
        return Ok(Vec::new());
    };
    let corrupt = |reason: String| StateError::Corrupt {
        path: path.to_owned(),
        reason,
    };
    let schema = serde_json::from_slice::<serde_json::Value>(&body)
        .map_err(|err| corrupt(err.classify_name().to_owned()))?
        .get("schema")
        .and_then(serde_json::Value::as_u64);
    if schema != Some(u64::from(STATE_SCHEMA)) {
        return Err(corrupt(format!(
            "schema {} is not {STATE_SCHEMA}",
            schema.map_or_else(|| "missing".to_owned(), |s| s.to_string())
        )));
    }
    let state: StateFile =
        serde_json::from_slice(&body).map_err(|err| corrupt(err.classify_name().to_owned()))?;
    Ok(state.claims)
}

/// The bytes of the private file `path`; `None` when it doesn't exist. Refuses a symlink, a
/// non-file, another user's file or one over [`MAX_STATE_BYTES`]; a looser mode is tightened to
/// 0600.
fn read_private(path: &Path) -> Result<Option<Vec<u8>>, StateError> {
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)
    {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) if err.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) => {
            return Err(StateError::NotRegular(path.to_owned()));
        }
        Err(err) => return Err(io_err(path)(err)),
    };
    let meta = file.metadata().map_err(io_err(path))?;
    if !meta.is_file() {
        return Err(StateError::NotRegular(path.to_owned()));
    }
    check_owner(path, &meta)?;
    if meta.mode() & 0o077 != 0 {
        file.set_permissions(Permissions::from_mode(FILE_MODE))
            .map_err(io_err(path))?;
    }
    if meta.len() > MAX_STATE_BYTES {
        return Err(StateError::Corrupt {
            path: path.to_owned(),
            reason: format!("larger than {MAX_STATE_BYTES} bytes"),
        });
    }
    let mut body = Vec::new();
    file.read_to_end(&mut body).map_err(io_err(path))?;
    Ok(Some(body))
}

/// Replaces `path` atomically with a 0600 file holding `bytes`.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), StateError> {
    if fs::symlink_metadata(path).is_ok_and(|meta| !meta.file_type().is_file()) {
        return Err(StateError::NotRegular(path.to_owned()));
    }
    let name = path
        .file_name()
        .map_or_else(|| STATE_FILE.into(), |n| n.to_string_lossy());
    let tmp = path.with_file_name(format!(".{name}.tmp-{}", std::process::id()));
    // A stale temporary file from a crashed write of this pid is ours to replace.
    let _ = fs::remove_file(&tmp);
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(FILE_MODE)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&tmp)
            .map_err(io_err(&tmp))?;
        file.set_permissions(Permissions::from_mode(FILE_MODE))
            .map_err(io_err(&tmp))?;
        file.write_all(bytes).map_err(io_err(&tmp))?;
        file.sync_all().map_err(io_err(&tmp))?;
        fs::rename(&tmp, path).map_err(io_err(path))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;

    use time::macros::datetime;

    use super::{ClaimRecord, StateDir, StateError};
    use crate::Secret;

    const TOKEN: &str = "sav_clm_state-test-token-0123456789";

    /// Opens `dir`, retrying a `Locked` answer for a moment. A `StateDir` dropped just before
    /// releases its `flock`, but a child another test of this process forked at that moment holds
    /// a copy of the lock's descriptor until it execs (RUN-37).
    fn open(dir: impl AsRef<Path>) -> Result<StateDir, StateError> {
        for _ in 0..200 {
            match StateDir::open(dir.as_ref()) {
                Err(StateError::Locked(_)) => {
                    std::thread::sleep(std::time::Duration::from_millis(10))
                }
                other => return other,
            }
        }
        StateDir::open(dir.as_ref())
    }

    fn record(job: &str) -> ClaimRecord {
        ClaimRecord {
            job: job.into(),
            ticket_ref: Some("RUN-4".into()),
            repo: Some("runner".into()),
            slot: 1,
            attempts: 2,
            claim_token: Secret::new(TOKEN),
            claimed_at: datetime!(2026-12-10 18:00 UTC),
        }
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).expect("stat").permissions().mode() & 0o777
    }

    #[test]
    fn records_round_trip_through_a_private_file() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("state");
        std::fs::create_dir(&dir).expect("mkdir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        {
            let state = open(&dir).expect("opens");
            state.put(record("job-1")).expect("put");
            state.put(record("job-2")).expect("put");
            state.remove("job-1").expect("remove");
            assert_eq!(mode(&dir), 0o700);
            assert_eq!(mode(&state.file()), 0o600);
        }
        let state = open(&dir).expect("reopens");
        assert_eq!(state.records(), vec![record("job-2")]);
        let text = std::fs::read_to_string(state.file()).expect("reads");
        assert!(text.contains("\"schema\": 1"), "{text}");
    }

    #[test]
    fn a_second_open_is_locked_out_until_the_first_drops() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let first = open(tmp.path()).expect("opens");
        assert!(matches!(
            StateDir::open(tmp.path()),
            Err(StateError::Locked(_))
        ));
        drop(first);
        open(tmp.path()).expect("reopens once released");
    }

    #[test]
    fn a_loose_file_is_tightened_on_load() {
        let tmp = tempfile::tempdir().expect("tempdir");
        {
            let state = open(tmp.path()).expect("opens");
            state.put(record("job-1")).expect("put");
            std::fs::set_permissions(state.file(), std::fs::Permissions::from_mode(0o644))
                .expect("chmod");
        }
        let state = open(tmp.path()).expect("reopens");
        assert_eq!(mode(&state.file()), 0o600);
        assert_eq!(state.records().len(), 1);
    }

    #[test]
    fn a_symlinked_state_file_is_refused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let elsewhere = tmp.path().join("elsewhere.json");
        std::fs::write(&elsewhere, b"{}").expect("writes");
        let dir = tmp.path().join("state");
        std::fs::create_dir(&dir).expect("mkdir");
        std::os::unix::fs::symlink(&elsewhere, dir.join("claims.json")).expect("symlink");
        assert!(matches!(open(&dir), Err(StateError::NotRegular(_))));
    }

    #[test]
    fn a_bad_file_is_refused_without_quoting_it() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let file = tmp.path().join("claims.json");
        for body in [
            format!("{{\"schema\": 2, \"claims\": [\"{TOKEN}\"]}}"),
            format!(
                "{{\"schema\": 1, \"claims\": [{{\"job\": 7, \"claim_token\": \"{TOKEN}\"}}]}}"
            ),
            format!("not json {TOKEN}"),
        ] {
            std::fs::write(&file, &body).expect("writes");
            let err = open(tmp.path()).expect_err("refused");
            assert!(matches!(err, StateError::Corrupt { .. }), "{err:?}");
            assert!(!err.to_string().contains(TOKEN), "{err}");
            assert!(!format!("{err:?}").contains(TOKEN));
        }
    }

    #[test]
    fn the_default_path_follows_xdg() {
        let p = |x: Option<&str>, h: Option<&str>| {
            StateDir::path_from_env(x.map(OsStr::new), h.map(OsStr::new))
        };
        assert_eq!(
            p(Some("/xdg"), Some("/home/u")).expect("path"),
            Path::new("/xdg/savvagent-runner")
        );
        assert_eq!(
            p(Some("relative"), Some("/home/u")).expect("path"),
            Path::new("/home/u/.local/state/savvagent-runner")
        );
        assert!(matches!(p(None, Some("rel")), Err(StateError::NoStateDir)));
    }

    #[test]
    fn records_hide_the_token_in_debug() {
        assert!(!format!("{:?}", record("job-1")).contains(TOKEN));
    }

    #[test]
    fn the_oauth_client_record_round_trips_privately() {
        use super::OAuthClientRecord;
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = open(tmp.path().join("state")).expect("opens");
        assert_eq!(state.oauth_client().expect("reads"), None);
        let record = OAuthClientRecord {
            client_id: "client-1".into(),
            redirect_uri: "http://127.0.0.1:5000/callback".into(),
            issuer: "https://savvagent.com".into(),
            resource: "https://mcp.savvagent.com/mcp".into(),
        };
        state.put_oauth_client(&record).expect("writes");
        assert_eq!(state.oauth_client().expect("reads"), Some(record));
        let file = state.dir().join("oauth-client.json");
        assert_eq!(mode(&file), 0o600);
        std::fs::write(&file, b"not json").expect("garbles");
        assert!(matches!(
            state.oauth_client(),
            Err(StateError::Corrupt { .. })
        ));
    }
}
