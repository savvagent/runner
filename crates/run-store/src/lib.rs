//! The run store: savvagent-runner's private, per-job record of a run (design §6.9).
//!
//! Each job gets `runs/<job>/` (mode 0700) under the store root, default
//! `$XDG_DATA_HOME/savvagent-runner/runs` (else `~/.local/share/savvagent-runner/runs`), holding
//! 0600 files: `events.jsonl`, `transcript.jsonl` (the agent's raw output), `contract.md`,
//! `report.json`, `baseline.json`, `gate-<name>.log` and `summary.json` with the phase timeline,
//! cost and detector hits. Tokens never appear in any of them: every write is redacted (see
//! [`redact`]).
//!
//! Reads (`run`, `list`, `summary`, `events`) have no side effects.

pub mod redact;

mod fsx;
mod phase;
mod run;
mod summary;

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use time::OffsetDateTime;

pub use phase::Phase;
pub use run::Run;
pub use summary::{DetectorHit, SUMMARY_SCHEMA, Summary, TimelineEntry};

use redact::Redactor;

/// Why a store operation failed. Messages never echo the rejected value, which could be anything
/// a caller passed in, a token included.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("no data directory: set XDG_DATA_HOME or HOME to an absolute path")]
    NoDataDir,
    #[error("invalid {what}")]
    InvalidId { what: &'static str },
    #[error("a run for job {0} already exists")]
    AlreadyExists(String),
    #[error("no run for job {0}")]
    NotFound(String),
    #[error("no events recorded for job {0}")]
    NoEvents(String),
    #[error("{} is unreadable: {reason}", path.display())]
    Corrupt { path: PathBuf, reason: String },
    #[error("{} is not a regular file or directory of the store", path.display())]
    NotRegularFile { path: PathBuf },
    #[error("job {job}: cannot move from {from} to {to}")]
    IllegalTransition { job: String, from: Phase, to: Phase },
    #[error("invalid value: {0}")]
    InvalidValue(String),
    #[error("{}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// One entry of [`RunStore::list`]: a job id and its summary, or why it can't be read.
pub type Listed = (String, Result<Summary, StoreError>);

/// The store: a root directory of run directories, and the secrets every write is redacted of.
#[derive(Debug, Clone)]
pub struct RunStore {
    root: PathBuf,
    redactor: Arc<Redactor>,
}

impl RunStore {
    /// The default root from the environment: see [`RunStore::root_from_env`].
    pub fn default_root() -> Result<PathBuf, StoreError> {
        Self::root_from_env(
            std::env::var_os("XDG_DATA_HOME").as_deref(),
            std::env::var_os("HOME").as_deref(),
        )
    }

    /// `$XDG_DATA_HOME/savvagent-runner/runs` when `XDG_DATA_HOME` is an absolute path (the XDG
    /// base directory spec says to ignore a relative one), else
    /// `$HOME/.local/share/savvagent-runner/runs` when `HOME` is absolute.
    pub fn root_from_env(
        xdg_data_home: Option<&OsStr>,
        home: Option<&OsStr>,
    ) -> Result<PathBuf, StoreError> {
        let absolute = |value: Option<&OsStr>| {
            value
                .map(Path::new)
                .filter(|path| path.is_absolute())
                .map(Path::to_path_buf)
        };
        let data = absolute(xdg_data_home)
            .or_else(|| absolute(home).map(|home| home.join(".local").join("share")))
            .ok_or(StoreError::NoDataDir)?;
        Ok(data.join("savvagent-runner").join("runs"))
    }

    /// A store rooted at `root`. Nothing is created until the first run is.
    pub fn open(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            redactor: Arc::new(Redactor::default()),
        }
    }

    /// The store's root directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Registers a secret (a claim, lease or agent token, an API key) that must never be written
    /// to any run file. Applies to every run of this store, including ones already opened.
    /// Returns false, registering nothing, for a secret shorter than 8 bytes: replacing every
    /// short common string would shred the record, so such a value can't be protected this way.
    #[must_use = "a false return means the secret is too short to be redacted"]
    pub fn register_secret(&self, secret: &str) -> bool {
        self.redactor.register(secret)
    }

    /// `text` with every registered secret and token shape replaced, for text that has no run
    /// to redact it (a log line about a call that failed before any run existed).
    pub fn redact_text(&self, text: &str) -> String {
        String::from_utf8_lossy(&self.redactor.redact(text.as_bytes())).into_owned()
    }

    /// Creates `runs/<job>/` (0700) with its first `summary.json` (phase `claimed` at `at`).
    pub fn create_run(
        &self,
        job: &str,
        issue: &str,
        at: OffsetDateTime,
    ) -> Result<Run, StoreError> {
        validate_job(job)?;
        validate_issue(issue)?;
        fsx::ensure_private_dir(&self.root)?;
        let dir = self.root.join(job);
        if !fsx::create_private_dir(&dir)? {
            return Err(StoreError::AlreadyExists(job.to_owned()));
        }
        let run = Run::new(job, dir, Arc::clone(&self.redactor));
        if let Err(err) = run.init(issue, at) {
            // Don't leave a run without a summary behind: a retry would get AlreadyExists.
            // Best effort; the init error is the one worth reporting.
            let _ = std::fs::remove_dir_all(run.dir());
            return Err(err);
        }
        Ok(run)
    }

    /// Opens an existing run. A symlink in place of the run directory is refused.
    pub fn run(&self, job: &str) -> Result<Run, StoreError> {
        validate_job(job)?;
        let dir = self.root.join(job);
        match std::fs::symlink_metadata(&dir) {
            Ok(meta) if meta.is_dir() => Ok(Run::new(job, dir, Arc::clone(&self.redactor))),
            Ok(_) => Err(StoreError::NotRegularFile { path: dir }),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                Err(StoreError::NotFound(job.to_owned()))
            }
            Err(err) => Err(StoreError::Io {
                path: dir,
                source: err,
            }),
        }
    }

    /// Every run with its summary: readable ones by (start time, job id), then unreadable ones by
    /// job id. Entries that aren't run directories are skipped. A missing root is an empty store.
    pub fn list(&self) -> Result<Vec<Listed>, StoreError> {
        let entries = match std::fs::read_dir(&self.root) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(source) => {
                return Err(StoreError::Io {
                    path: self.root.clone(),
                    source,
                });
            }
        };
        let mut runs = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|source| StoreError::Io {
                path: self.root.clone(),
                source,
            })?;
            let Ok(job) = entry.file_name().into_string() else {
                continue;
            };
            if validate_job(&job).is_err() {
                continue;
            }
            let Ok(run) = self.run(&job) else {
                continue;
            };
            let summary = run.summary();
            runs.push((job, summary));
        }
        runs.sort_by(|(a_job, a), (b_job, b)| match (a, b) {
            (Ok(a), Ok(b)) => (a.started_at, a_job).cmp(&(b.started_at, b_job)),
            (Ok(_), Err(_)) => std::cmp::Ordering::Less,
            (Err(_), Ok(_)) => std::cmp::Ordering::Greater,
            (Err(_), Err(_)) => a_job.cmp(b_job),
        });
        Ok(runs)
    }
}

/// A job id: `[A-Za-z0-9][A-Za-z0-9_-]{0,63}` (Tower's are `job-N`). It becomes a directory name,
/// so nothing that could traverse (`/`, `..`) or hide (`.x`) is accepted.
fn validate_job(job: &str) -> Result<(), StoreError> {
    let bytes = job.as_bytes();
    let valid = (1..=64).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-');
    if valid {
        Ok(())
    } else {
        Err(StoreError::InvalidId { what: "job id" })
    }
}

/// An issue ref: 1 to 128 of `[A-Za-z0-9#/._-]` with no `..` (`RUN-3`, `owner/repo#12`).
fn validate_issue(issue: &str) -> Result<(), StoreError> {
    let valid = (1..=128).contains(&issue.len())
        && !issue.contains("..")
        && issue
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"#/._-".contains(&b));
    if valid {
        Ok(())
    } else {
        Err(StoreError::InvalidId { what: "issue ref" })
    }
}
