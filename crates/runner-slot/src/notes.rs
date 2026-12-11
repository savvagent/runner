//! Phase notes (design §6.1, AC-2): one `add_issue_note` per phase change of a run.
//!
//! The run's `summary.json` timeline is the source: [`PhaseNotes::sync_to`] posts a note for each
//! entry it has not posted yet, `runner: <phase>`, and the runner-built reason when there is one
//! on the entry the reason belongs to. The text can only come from the runner: the phase's own
//! name, and a reason the caller built from a `TrackerNote`, a `VerifyNote` or a fixed string of
//! this crate. Never the agent's report, its transcript, or an error from a tool. The text is
//! redacted of every registered secret, then cut to [`MAX_NOTE_CHARS`].
//!
//! The pipeline thread writes phases while the async half posts notes, so a note must not guess
//! which entry a reason is for from the timeline's length at posting time: each progress message
//! carries the length of the timeline when it was sent, and `sync_to` posts only up to it. A
//! phase written after that waits for its own message.
//!
//! How many entries were posted is kept in the run directory (`notes.json`, mode 0600), so a
//! restarted runner neither posts an entry twice nor skips one. A note that cannot be sent is
//! logged and not retried: notes are best effort, resolving the job is not.

use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use savvagent_run_store::Run;
use savvagent_runner_mcp::TowerApi;
use serde::{Deserialize, Serialize};

/// The cursor's file in the run directory.
const NOTES_FILE: &str = "notes.json";
/// The longest note, in characters.
pub const MAX_NOTE_CHARS: usize = 300;
/// What every note starts with.
const PREFIX: &str = "runner: ";

#[derive(Debug, Default, Serialize, Deserialize)]
struct Cursor {
    posted: usize,
}

/// A run's note cursor.
#[derive(Debug)]
pub struct PhaseNotes {
    path: PathBuf,
    posted: usize,
}

impl PhaseNotes {
    /// The cursor of `run`: where the last runner left off, or the start.
    pub fn open(run: &Run) -> Self {
        let path = run.dir().join(NOTES_FILE);
        let posted = std::fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Cursor>(&bytes).ok())
            .map_or(0, |cursor| cursor.posted);
        Self { path, posted }
    }

    /// How many timeline entries have been handled.
    pub fn posted(&self) -> usize {
        self.posted
    }

    /// Posts a note for every timeline entry of `run` not posted yet, to issue `key`: all of
    /// them, with `reason` on the last. It must be a string the runner built (see the module
    /// docs). For when no phase is being written concurrently.
    pub async fn sync(&mut self, api: &TowerApi, key: &str, run: &Run, reason: Option<&str>) {
        self.sync_to(api, key, run, usize::MAX, reason).await;
    }

    /// Posts a note for every timeline entry of `run` not posted yet, but only the first
    /// `at_len` of them (the timeline's length when the progress message was sent), to issue
    /// `key`. `reason` is for entry `at_len - 1`, the phase that message announces; it is
    /// dropped when that entry was posted already. It must be a string the runner built.
    pub async fn sync_to(
        &mut self,
        api: &TowerApi,
        key: &str,
        run: &Run,
        at_len: usize,
        reason: Option<&str>,
    ) {
        let timeline = match run.summary() {
            Ok(summary) => summary.timeline,
            Err(err) => {
                tracing::warn!(job = run.job(), error = %err, "cannot read the run for its notes");
                return;
            }
        };
        let upto = at_len.min(timeline.len());
        for (index, entry) in timeline.iter().enumerate().take(upto).skip(self.posted) {
            let reason = reason.filter(|_| index + 1 == upto);
            let note = redacted_note(run, &entry.phase.to_string(), reason);
            if let Err(err) = api.add_issue_note(key, &note).await {
                let kind = crate::kinds::mcp_kind(&err);
                tracing::warn!(job = run.job(), kind, "a phase note was not sent");
            }
            self.posted = index + 1;
            self.save(run);
        }
    }

    fn save(&self, run: &Run) {
        if let Err(err) = self.write() {
            tracing::warn!(job = run.job(), error = %err, "cannot save the note cursor");
        }
    }

    fn write(&self) -> std::io::Result<()> {
        write_cursor(
            &self.path,
            &Cursor {
                posted: self.posted,
            },
        )
    }
}

/// Replaces the cursor file `path` with `cursor` as JSON, atomically, 0600.
pub(crate) fn write_cursor(path: &Path, cursor: &impl Serialize) -> std::io::Result<()> {
    let tmp = path.with_extension("json.tmp");
    let mut bytes = serde_json::to_vec(cursor).map_err(std::io::Error::other)?;
    bytes.push(b'\n');
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    std::fs::rename(&tmp, path)
}

/// `runner: <phase>` or `runner: <phase>: <reason>`, not yet cut.
fn compose(phase: &str, reason: Option<&str>) -> String {
    let mut text = format!("{PREFIX}{phase}");
    if let Some(reason) = reason {
        let reason = reason.strip_prefix(PREFIX).unwrap_or(reason);
        // A reason that opens with the phase's own name (a supervisor note reads `runner:
        // escalated: budget exceeded`) would say it twice.
        let reason = reason
            .strip_prefix(phase)
            .and_then(|rest| rest.strip_prefix(": "))
            .unwrap_or(reason);
        text.push_str(": ");
        text.push_str(reason);
    }
    text
}

/// `text` as one line of at most [`MAX_NOTE_CHARS`] characters.
fn one_short_line(text: &str) -> String {
    let one_line: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    one_line.chars().take(MAX_NOTE_CHARS).collect()
}

/// `runner: <phase>` or `runner: <phase>: <reason>`: one line, at most [`MAX_NOTE_CHARS`].
pub fn note_text(phase: &str, reason: Option<&str>) -> String {
    one_short_line(&compose(phase, reason))
}

/// [`note_text`] with every secret `run` knows removed first (redact, then cut: a secret that
/// straddles the limit must not survive as a prefix of itself).
fn redacted_note(run: &Run, phase: &str, reason: Option<&str>) -> String {
    one_short_line(&run.redact_text(&compose(phase, reason)))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::Arc;

    use savvagent_run_store::{Phase, RunStore};
    use savvagent_runner_mcp::McpClient;
    use savvagent_runner_mcp::testkit::FakeTower;
    use time::macros::datetime;

    use super::*;

    const T0: time::OffsetDateTime = datetime!(2026-12-10 12:00 UTC);

    fn api(fake: &Arc<FakeTower>) -> TowerApi {
        TowerApi::new(McpClient::new(fake.transport()))
    }

    fn texts(fake: &FakeTower) -> Vec<String> {
        fake.calls_named("add_issue_note")
            .iter()
            .map(|c| c.args["text"].as_str().unwrap().to_owned())
            .collect()
    }

    #[test]
    fn text_is_one_short_line_without_a_doubled_prefix() {
        assert_eq!(note_text("working", None), "runner: working");
        assert_eq!(
            note_text("failed", Some("runner: gate red")),
            "runner: failed: gate red"
        );
        // The phase is not said twice.
        assert_eq!(
            note_text("escalated", Some("runner: escalated: budget exceeded")),
            "runner: escalated: budget exceeded"
        );
        assert_eq!(
            note_text("failed", Some("failed over")),
            "runner: failed: failed over"
        );
        assert_eq!(
            note_text("failed", Some("a\nb\r\tc")),
            "runner: failed: a b  c"
        );
        assert_eq!(
            note_text("failed", Some(&"x".repeat(1000))).chars().count(),
            300
        );
    }

    #[tokio::test]
    async fn posts_each_entry_once_with_the_reason_on_the_last() {
        let fake = FakeTower::new();
        let api = api(&fake);
        let tmp = tempfile::tempdir().unwrap();
        let run = RunStore::open(tmp.path())
            .create_run("job-1", "RUN-1", T0)
            .unwrap();
        let mut notes = PhaseNotes::open(&run);
        notes.sync(&api, "RUN-1", &run, None).await;
        run.set_phase(Phase::Preparing, T0).unwrap();
        run.set_phase(Phase::Working, T0).unwrap();
        notes
            .sync(&api, "RUN-1", &run, Some("runner: started"))
            .await;
        notes.sync(&api, "RUN-1", &run, Some("again")).await;
        assert_eq!(
            texts(&fake),
            [
                "runner: claimed",
                "runner: preparing",
                "runner: working: started"
            ]
        );
        assert_eq!(notes.posted(), 3);
    }

    #[tokio::test]
    async fn a_restarted_watch_neither_reposts_nor_skips() {
        let fake = FakeTower::new();
        let api = api(&fake);
        let tmp = tempfile::tempdir().unwrap();
        let run = RunStore::open(tmp.path())
            .create_run("job-1", "RUN-1", T0)
            .unwrap();
        PhaseNotes::open(&run).sync(&api, "RUN-1", &run, None).await;
        run.set_phase(Phase::Preparing, T0).unwrap();
        let mut again = PhaseNotes::open(&run);
        assert_eq!(again.posted(), 1);
        again.sync(&api, "RUN-1", &run, None).await;
        assert_eq!(texts(&fake), ["runner: claimed", "runner: preparing"]);
        let mode = std::fs::metadata(run.dir().join("notes.json"))
            .unwrap()
            .permissions();
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(mode.mode() & 0o777, 0o600);
    }

    #[tokio::test]
    async fn a_failed_note_is_not_retried() {
        let fake = FakeTower::new();
        let api = api(&fake);
        let tmp = tempfile::tempdir().unwrap();
        let run = RunStore::open(tmp.path())
            .create_run("job-1", "RUN-1", T0)
            .unwrap();
        let mut notes = PhaseNotes::open(&run);
        fake.set_reachable(false);
        notes.sync(&api, "RUN-1", &run, None).await;
        fake.set_reachable(true);
        notes.sync(&api, "RUN-1", &run, None).await;
        assert!(texts(&fake).is_empty());
    }

    #[tokio::test]
    async fn a_reason_stays_on_the_entry_its_message_announced() {
        let fake = FakeTower::new();
        let api = api(&fake);
        let tmp = tempfile::tempdir().unwrap();
        let run = RunStore::open(tmp.path())
            .create_run("job-1", "RUN-1", T0)
            .unwrap();
        let mut notes = PhaseNotes::open(&run);
        // The pipeline is ahead of the async half: three entries exist (claimed, preparing,
        // failed) while the message for `preparing` is handled.
        run.set_phase(Phase::Preparing, T0).unwrap();
        run.set_phase(Phase::Failed, T0).unwrap();
        notes
            .sync_to(&api, "RUN-1", &run, 2, Some("runner: preparing reason"))
            .await;
        assert_eq!(
            texts(&fake),
            ["runner: claimed", "runner: preparing: preparing reason"]
        );
        assert_eq!(notes.posted(), 2);
        // The failure's own message carries its reason, and it lands on the failure.
        notes
            .sync_to(&api, "RUN-1", &run, 3, Some("the gate is red"))
            .await;
        assert_eq!(
            texts(&fake),
            [
                "runner: claimed",
                "runner: preparing: preparing reason",
                "runner: failed: the gate is red"
            ]
        );
    }

    #[tokio::test]
    async fn a_reason_for_an_entry_already_posted_is_dropped_not_moved() {
        let fake = FakeTower::new();
        let api = api(&fake);
        let tmp = tempfile::tempdir().unwrap();
        let run = RunStore::open(tmp.path())
            .create_run("job-1", "RUN-1", T0)
            .unwrap();
        let mut notes = PhaseNotes::open(&run);
        run.set_phase(Phase::Preparing, T0).unwrap();
        notes.sync(&api, "RUN-1", &run, None).await;
        run.set_phase(Phase::Working, T0).unwrap();
        // A late message for entry 2 (`preparing`): nothing more to post, and the reason does
        // not jump to `working`.
        notes.sync_to(&api, "RUN-1", &run, 2, Some("late")).await;
        assert_eq!(texts(&fake), ["runner: claimed", "runner: preparing"]);
        notes.sync(&api, "RUN-1", &run, None).await;
        assert_eq!(texts(&fake).last().unwrap(), "runner: working");
    }

    #[tokio::test]
    async fn notes_are_redacted_before_they_are_cut() {
        let fake = FakeTower::new();
        let api = api(&fake);
        let tmp = tempfile::tempdir().unwrap();
        let run = RunStore::open(tmp.path())
            .create_run("job-1", "RUN-1", T0)
            .unwrap();
        let secret = "sk-ant-api03-supersecretvalue";
        assert!(run.register_secret(secret));
        // The secret starts just inside the limit: cut first, a prefix of it would survive.
        let pad = "x".repeat(MAX_NOTE_CHARS - "runner: claimed: ".len() - 10);
        let reason = format!("{pad}{secret} tail");
        PhaseNotes::open(&run)
            .sync(&api, "RUN-1", &run, Some(&reason))
            .await;
        let sent = texts(&fake);
        assert_eq!(sent.len(), 1);
        assert!(!sent[0].contains("sk-ant"), "{}", sent[0]);
        assert!(!sent[0].contains("supersecret"), "{}", sent[0]);
        assert!(sent[0].chars().count() <= MAX_NOTE_CHARS);
    }
}
