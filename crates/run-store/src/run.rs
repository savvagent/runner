//! One job's run directory.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use time::OffsetDateTime;

use crate::fsx::{self, io_error};
use crate::redact::Redactor;
use crate::summary::{DetectorHit, SUMMARY_SCHEMA, Summary, TimelineEntry};
use crate::{Phase, StoreError};

pub(crate) const SUMMARY_FILE: &str = "summary.json";
pub(crate) const EVENTS_FILE: &str = "events.jsonl";
const CONTRACT_FILE: &str = "contract.md";
const REPORT_FILE: &str = "report.json";
const TRANSCRIPT_FILE: &str = "transcript.jsonl";
const BASELINE_FILE: &str = "baseline.json";
const DELIVERY_FILE: &str = "delivery.json";

/// Where and what kind of JSON error, without serde_json's message: that can quote the stored
/// value (an unknown phase name, say), which is untrusted text that would reach a terminal.
fn json_error_reason(err: &serde_json::Error) -> String {
    let kind = match err.classify() {
        serde_json::error::Category::Io => "I/O error",
        serde_json::error::Category::Syntax => "invalid JSON",
        serde_json::error::Category::Data => "unexpected contents",
        serde_json::error::Category::Eof => "truncated JSON",
    };
    format!("{kind} at line {} column {}", err.line(), err.column())
}

/// One job's run directory, `runs/<job>/`. Every write goes through the store's redactor and
/// lands in a 0600 file. A run has one writer (the slot running the job); `summary.json` is
/// replaced atomically, so concurrent readers such as `status` always see a whole file.
#[derive(Debug, Clone)]
pub struct Run {
    job: String,
    dir: PathBuf,
    redactor: Arc<Redactor>,
}

impl Run {
    pub(crate) fn new(job: &str, dir: PathBuf, redactor: Arc<Redactor>) -> Self {
        Self {
            job: job.to_owned(),
            dir,
            redactor,
        }
    }

    /// Writes the first `summary.json`: phase `claimed` at `at`.
    pub(crate) fn init(&self, issue: &str, at: OffsetDateTime) -> Result<(), StoreError> {
        self.save(&Summary {
            schema: SUMMARY_SCHEMA,
            job: self.job.clone(),
            issue: issue.to_owned(),
            current: Phase::Claimed,
            started_at: at,
            updated_at: at,
            retries: 0,
            cost_usd: 0.0,
            timeline: vec![TimelineEntry {
                phase: Phase::Claimed,
                at,
            }],
            detector_hits: Vec::new(),
        })
    }

    /// The job id.
    pub fn job(&self) -> &str {
        &self.job
    }

    /// The run directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Reads `summary.json`.
    pub fn summary(&self) -> Result<Summary, StoreError> {
        let path = self.dir.join(SUMMARY_FILE);
        let bytes = std::fs::read(&path).map_err(io_error(&path))?;
        serde_json::from_slice(&bytes).map_err(|err| StoreError::Corrupt {
            path,
            reason: json_error_reason(&err),
        })
    }

    fn save(&self, summary: &Summary) -> Result<(), StoreError> {
        let path = self.dir.join(SUMMARY_FILE);
        let mut bytes = serde_json::to_vec_pretty(summary).map_err(|err| StoreError::Corrupt {
            path: path.clone(),
            reason: err.to_string(),
        })?;
        bytes.push(b'\n');
        fsx::write_atomic(&path, &self.redactor.redact(&bytes))
    }

    fn update(
        &self,
        at: OffsetDateTime,
        change: impl FnOnce(&mut Summary) -> Result<(), StoreError>,
    ) -> Result<Summary, StoreError> {
        let mut summary = self.summary()?;
        change(&mut summary)?;
        summary.updated_at = at;
        self.save(&summary)?;
        Ok(summary)
    }

    /// Moves the run to `phase`, refusing a transition [`Phase::can_follow`] doesn't allow.
    pub fn set_phase(&self, phase: Phase, at: OffsetDateTime) -> Result<Summary, StoreError> {
        self.update(at, |summary| {
            if !phase.can_follow(&summary.current, summary.retries) {
                return Err(StoreError::IllegalTransition {
                    job: self.job.clone(),
                    from: summary.current,
                    to: phase,
                });
            }
            if let Phase::Retrying { attempt } = phase {
                summary.retries = attempt;
            }
            summary.current = phase;
            summary.timeline.push(TimelineEntry { phase, at });
            Ok(())
        })
    }

    /// Records a detector firing. `detector` is a lowercase name such as `stall`; `detail` is
    /// free text (redacted like everything else).
    pub fn record_detector_hit(
        &self,
        detector: &str,
        detail: &str,
        at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let valid = !detector.is_empty()
            && detector.len() <= 32
            && detector
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        if !valid {
            return Err(StoreError::InvalidValue(
                "a detector name is 1 to 32 lowercase letters, digits or `_`".to_owned(),
            ));
        }
        self.update(at, |summary| {
            summary.detector_hits.push(DetectorHit {
                detector: detector.to_owned(),
                at,
                detail: detail.to_owned(),
            });
            Ok(())
        })
        .map(drop)
    }

    /// Adds to the run's cost.
    pub fn add_cost(&self, usd: f64, at: OffsetDateTime) -> Result<(), StoreError> {
        if !(usd.is_finite() && usd >= 0.0) {
            return Err(StoreError::InvalidValue(format!(
                "a cost is a non-negative number of dollars, got {usd}"
            )));
        }
        self.update(at, |summary| {
            summary.cost_usd += usd;
            Ok(())
        })
        .map(drop)
    }

    /// Appends one event to `events.jsonl` as a single JSON line.
    pub fn append_event(&self, event: &serde_json::Value) -> Result<(), StoreError> {
        let path = self.dir.join(EVENTS_FILE);
        // serde_json escapes every control character, so the line can't contain a newline.
        let mut line =
            serde_json::to_vec(event).map_err(|err| StoreError::InvalidValue(err.to_string()))?;
        line.push(b'\n');
        fsx::append(&path, &self.redactor.redact(&line))
    }

    /// Appends one line of the agent's raw output to `transcript.jsonl`, redacted like every
    /// other write. A trailing newline is added when `line` has none.
    pub fn append_transcript(&self, line: &[u8]) -> Result<(), StoreError> {
        let mut bytes = self.redactor.redact(line);
        if bytes.last() != Some(&b'\n') {
            bytes.push(b'\n');
        }
        fsx::append(&self.dir.join(TRANSCRIPT_FILE), &bytes)
    }

    /// Registers a secret with the store this run belongs to; see
    /// [`RunStore::register_secret`](crate::RunStore::register_secret).
    #[must_use = "a false return means the secret is too short to be redacted"]
    pub fn register_secret(&self, secret: &str) -> bool {
        self.redactor.register(secret)
    }

    /// `text` with every registered secret and token shape replaced: for text that leaves the
    /// machine (a Tracker request built from the agent's report), redacted like every write.
    pub fn redact_text(&self, text: &str) -> String {
        String::from_utf8_lossy(&self.redactor.redact(text.as_bytes())).into_owned()
    }

    /// The first registered secret or token shape `bytes` holds, if any (see
    /// [`Redactor::find`](crate::redact::Redactor::find)); never the secret itself. The deliver step
    /// passes this to `savvagent_runner_prepare::scan_push` before a push.
    pub fn find_secret(&self, bytes: &[u8]) -> Option<crate::redact::SecretKind> {
        self.redactor.find(bytes)
    }

    /// Every registered secret and token shape `bytes` holds (see
    /// [`Redactor::find_all`](crate::redact::Redactor::find_all)): kinds and, for token shapes,
    /// the matched bytes, which only the caller's comparison may read. The deliver step passes
    /// this to `savvagent_runner_prepare::scan_push`.
    pub fn find_secrets(&self, bytes: &[u8]) -> Vec<crate::redact::SecretMatch> {
        self.redactor.find_all(bytes)
    }

    /// Writes `contract.md`.
    pub fn write_contract(&self, text: &str) -> Result<(), StoreError> {
        self.write_file(CONTRACT_FILE, text.as_bytes())
    }

    /// Writes `report.json`, as the agent left it.
    pub fn write_report(&self, bytes: &[u8]) -> Result<(), StoreError> {
        self.write_file(REPORT_FILE, bytes)
    }

    /// Writes `baseline.json`: the quick gate's results on the base commit (design §6.3).
    pub fn write_baseline(&self, bytes: &[u8]) -> Result<(), StoreError> {
        self.write_file(BASELINE_FILE, bytes)
    }

    /// Writes `delivery.json`: the deliver step's record of the branch it pushed and the PR it
    /// opened, which a restarted runner reads to resume watching (design §6.8, §6.9).
    pub fn write_delivery(&self, bytes: &[u8]) -> Result<(), StoreError> {
        self.write_file(DELIVERY_FILE, bytes)
    }

    /// The contents of `delivery.json`; `None` before the deliver step wrote it. A symlink in
    /// its place is refused.
    pub fn delivery(&self) -> Result<Option<Vec<u8>>, StoreError> {
        let path = self.dir.join(DELIVERY_FILE);
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_file() => {}
            Ok(_) => return Err(StoreError::NotRegularFile { path }),
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(io_error(&path)(err)),
        }
        std::fs::read(&path).map(Some).map_err(io_error(&path))
    }

    /// Writes a gate's output to `gate-<name>.log`. `name` is 1 to 64 of `[a-z0-9_-]`.
    pub fn write_gate_output(&self, name: &str, bytes: &[u8]) -> Result<(), StoreError> {
        let valid = !name.is_empty()
            && name.len() <= 64
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
        if !valid {
            return Err(StoreError::InvalidId {
                what: "gate output name",
            });
        }
        self.write_file(&format!("gate-{name}.log"), bytes)
    }

    fn write_file(&self, name: &str, bytes: &[u8]) -> Result<(), StoreError> {
        fsx::write_atomic(&self.dir.join(name), &self.redactor.redact(bytes))
    }

    /// The raw contents of `events.jsonl`.
    pub fn events(&self) -> Result<Vec<u8>, StoreError> {
        let path = self.dir.join(EVENTS_FILE);
        match std::fs::read(&path) {
            Ok(bytes) => Ok(bytes),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                Err(StoreError::NoEvents(self.job.clone()))
            }
            Err(err) => Err(io_error(&path)(err)),
        }
    }
}
