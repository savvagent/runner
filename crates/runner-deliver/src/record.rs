//! `delivery.json`: what the deliver step did, so a restarted runner can finish sending and
//! resume watching without pushing, opening or filing anything twice.

use savvagent_run_store::Run;
use savvagent_runner_mcp::tower::{Evidence, NewIssue};
use serde::{Deserialize, Serialize};

use crate::DeliverError;
use crate::forge::PrRef;

/// The `schema` value this version writes.
pub const RECORD_SCHEMA: u32 = 1;

/// The deliver step's record of one job.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeliveryRecord {
    pub schema: u32,
    /// The issue key.
    pub key: String,
    /// The branch pushed to.
    pub branch: String,
    /// The commit the branch started from.
    pub base: String,
    /// The branch the PR merges into.
    #[serde(default)]
    pub trunk: String,
    /// The last commit pushed (the remote branch is there).
    pub pushed: Option<String>,
    /// The PR.
    pub pr: Option<PrRef>,
    /// The commit `gate.full` passed on: the one the PR was delivered at.
    pub gated: Option<String>,
    /// The `record_evidence` pieces to send, one per check.
    pub evidence: Vec<Evidence>,
    /// How many of `evidence` were sent.
    pub evidence_sent: usize,
    /// The follow-ups to file.
    pub follow_ups: Vec<NewIssue>,
    /// How many of `follow_ups` were handled (filed, or found already filed).
    pub follow_ups_filed: usize,
    /// Whether the in-review note was posted.
    pub review_noted: bool,
    /// Whether the watcher has noted that the PR's head moved off the gated commit.
    pub head_moved_noted: bool,
    /// Whether the watcher has noted that it cannot read the PR.
    pub unreadable_noted: bool,
    /// Whether the watcher has noted that `merge = auto` could not merge the PR.
    #[serde(default)]
    pub merge_failed_noted: bool,
    /// Set while a `file_issue` for `follow_ups[follow_ups_filed]` may have reached Tracker
    /// without being recorded, so a restart treats a duplicate answer as the runner's own.
    #[serde(default)]
    pub follow_up_in_flight: bool,
    /// The escalation the watcher keeps open while the PR waits on a person (`merge = human`),
    /// so a restart neither raises it twice nor loses track of it.
    #[serde(default)]
    pub ask: Option<OpenAsk>,
    /// Whether the watcher has noted that the merged issue's close waits for a person to
    /// record its ask.
    #[serde(default)]
    pub close_wait_noted: bool,
    /// The merge commit, once the PR is merged.
    pub merge_sha: Option<String>,
    /// How many `merge_sha` pieces (one per check) were sent.
    pub merge_evidence_sent: usize,
}

/// An escalation the watcher raised and keeps in step with the PR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenAsk {
    /// Tracker's id for it; `None` when the answer carried none, so it cannot be superseded.
    pub id: Option<String>,
    pub kind: AskKind,
}

/// What an [`OpenAsk`] asks of a person.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AskKind {
    /// Merge the PR at the gated commit.
    Merge,
    /// The PR moved off the gated commit or its target branch: review it, or close it.
    Moved,
}

impl DeliveryRecord {
    pub fn new(key: &str, branch: &str, base: &str) -> Self {
        Self {
            schema: RECORD_SCHEMA,
            key: key.to_owned(),
            branch: branch.to_owned(),
            base: base.to_owned(),
            trunk: String::new(),
            pushed: None,
            pr: None,
            gated: None,
            evidence: Vec::new(),
            evidence_sent: 0,
            follow_ups: Vec::new(),
            follow_ups_filed: 0,
            review_noted: false,
            head_moved_noted: false,
            unreadable_noted: false,
            merge_failed_noted: false,
            follow_up_in_flight: false,
            ask: None,
            close_wait_noted: false,
            merge_sha: None,
            merge_evidence_sent: 0,
        }
    }

    /// The run's record, if the deliver step wrote one.
    pub fn load(run: &Run) -> Result<Option<Self>, DeliverError> {
        let Some(bytes) = run.delivery()? else {
            return Ok(None);
        };
        let record: Self = serde_json::from_slice(&bytes)
            .map_err(|err| DeliverError::Record(format!("delivery.json: {err}")))?;
        if record.schema != RECORD_SCHEMA {
            return Err(DeliverError::Record(format!(
                "delivery.json has schema {}, expected {RECORD_SCHEMA}",
                record.schema
            )));
        }
        Ok(Some(record))
    }

    /// Writes the record (0600, redacted, replaced atomically).
    pub fn save(&self, run: &Run) -> Result<(), DeliverError> {
        let mut bytes =
            serde_json::to_vec_pretty(self).map_err(|err| DeliverError::Record(err.to_string()))?;
        bytes.push(b'\n');
        run.write_delivery(&bytes)?;
        Ok(())
    }
}
