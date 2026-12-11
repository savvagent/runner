//! The job log (RUN-44): each run's phase timeline, and the failing phase's output on a failure,
//! uploaded to Tower with `append_job_log` so the console can show why a job failed without
//! anyone reading the runner host.
//!
//! # Timeline
//!
//! [`JobLog::sync_to`] sends one entry per timeline entry of the run's `summary.json` not sent
//! yet, beside the phase notes ([`crate::notes`]), and like them only up to the length a
//! progress message announced. An entry carries the phase ([`Phase::label`]), its time, an
//! outcome (`started`, or the terminal phase's own name), the detector hits recorded since the
//! previous entry (the ones that led to this transition; a terminal entry takes every hit left),
//! and the runner-built reason the phase note carries, as `note`. How far it got is kept in the
//! run directory (`joblog.json`, 0600), so a restarted review neither resends nor skips.
//!
//! # Failure tail
//!
//! [`failure_tail`] is what a failed or escalated run uploads: the run's agent transcript and
//! gate logs written during the failing phase (the last phase before the terminal one; for a
//! failure in `verifying`, from the start of the agent phase it judged), oldest first, at most
//! [`MAX_TAIL_BYTES`] in all, shared fairly between the files. Each file's last
//! [`READ_WINDOW`] is read (from its first whole line, when the read starts mid-file, so no
//! secret is cut by the read's start), redacted by the run store's redactor, and only then cut,
//! so no cut can leave part of a secret, and every secret registered by then is removed even from
//! text written before it was registered. Control characters other than newline and tab are
//! replaced, the text being the repository's and the agent's. Symlinks are never followed.
//!
//! A run whose PR was merged gets no `done` entry: the claim was handed on before it, and Tower
//! takes job-log writes only for a claim (or for 30 minutes after this session's `fail_job`).
//!
//! # Best effort
//!
//! Every call is tried once, given up after [`LOG_TIMEOUT`], and a failure is logged (its kind
//! only) and dropped: the log never changes, retries or holds up a job. The tail is built and
//! sent by a task of its own after a successful `fail_job` (Tower takes it for 30 minutes after,
//! from the same session and claim token), so it holds up neither the job nor its slot.

use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use savvagent_run_store::{Phase, Run, Summary};
use savvagent_runner_mcp::{ClaimRef, JobLogEntry, JobLogTail, TowerApi};
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;

use crate::kinds::mcp_kind;
use crate::notes::write_cursor;

/// The cursor's file in the run directory.
const LOG_FILE: &str = "joblog.json";
/// How long one `append_job_log` may take before it is given up.
pub const LOG_TIMEOUT: Duration = Duration::from_secs(15);
/// The most tail text sent for a failure: Tower keeps the last 64 KiB of a phase.
pub const MAX_TAIL_BYTES: usize = 64 * 1024;
/// How much of the end of each output file is read (and redacted) to cut its tail from: a few
/// times the tail, so redaction leaves enough, and small enough to redact quickly.
pub const READ_WINDOW: u64 = 256 * 1024;
/// The most a read that starts mid-line drops of that line: more than any token is long, so no
/// token cut by the read's start reaches the redactor half-seen.
const SECRET_MARGIN: usize = 4096;
/// How long building the tail (reading and redacting the files) may take.
const BUILD_TIMEOUT: Duration = Duration::from_secs(30);
/// Tower's limits: entries per call, detector hits per entry, note characters.
const MAX_ENTRIES_PER_CALL: usize = 50;
const MAX_HITS: usize = 20;
const MAX_NOTE_CHARS: usize = 500;
/// The agent's output file in the run directory; gate logs are `gate-<name>.log`.
const TRANSCRIPT: &str = "transcript.jsonl";
/// Slack on the failing window's start, for file times coarser than the timeline's.
const MTIME_SLACK: Duration = Duration::from_secs(1);

#[derive(Debug, Default, Serialize, Deserialize)]
struct Cursor {
    posted: usize,
    hits_sent: usize,
}

/// A run's job-log cursor.
#[derive(Debug)]
pub struct JobLog {
    path: PathBuf,
    cursor: Cursor,
}

impl JobLog {
    /// The cursor of `run`: where the last runner left off, or the start.
    pub fn open(run: &Run) -> Self {
        let path = run.dir().join(LOG_FILE);
        let cursor = std::fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Cursor>(&bytes).ok())
            .unwrap_or_default();
        Self { path, cursor }
    }

    /// How many timeline entries have been handled.
    pub fn posted(&self) -> usize {
        self.cursor.posted
    }

    /// Sends an entry for every timeline entry of `run` not sent yet, up to the first `at_len`,
    /// for `claim`; `reason` (runner-built, see [`crate::notes`]) goes on entry `at_len - 1`.
    /// Without a claim (it was handed on or lost) nothing is sent and nothing is skipped. An
    /// entry that could not be sent is not sent again.
    pub async fn sync_to(
        &mut self,
        api: &TowerApi,
        claim: Option<&ClaimRef>,
        run: &Run,
        at_len: usize,
        reason: Option<&str>,
    ) {
        let Some(claim) = claim else { return };
        let summary = match run.summary() {
            Ok(summary) => summary,
            Err(err) => {
                tracing::warn!(job = run.job(), error = %err, "cannot read the run for its job log");
                return;
            }
        };
        let (entries, upto, hits_sent) = entries(run, &summary, &self.cursor, at_len, reason);
        if entries.is_empty() {
            return;
        }
        for chunk in entries.chunks(MAX_ENTRIES_PER_CALL) {
            send(api, claim, run.job(), chunk, &[]).await;
        }
        self.cursor.posted = upto;
        self.cursor.hits_sent = hits_sent;
        if let Err(err) = write_cursor(&self.path, &self.cursor) {
            tracing::warn!(job = run.job(), error = %err, "cannot save the job-log cursor");
        }
    }

    /// [`JobLog::sync_to`] for the whole timeline, for when no phase is being written.
    pub async fn sync(
        &mut self,
        api: &TowerApi,
        claim: Option<&ClaimRef>,
        run: &Run,
        reason: Option<&str>,
    ) {
        self.sync_to(api, claim, run, usize::MAX, reason).await;
    }
}

/// The entries for timeline entries `cursor.posted..at_len`, with the new cursor values.
fn entries(
    run: &Run,
    summary: &Summary,
    cursor: &Cursor,
    at_len: usize,
    reason: Option<&str>,
) -> (Vec<JobLogEntry>, usize, usize) {
    let upto = at_len.min(summary.timeline.len());
    let mut hits_sent = cursor.hits_sent.min(summary.detector_hits.len());
    let mut out = Vec::new();
    for (index, entry) in summary
        .timeline
        .iter()
        .enumerate()
        .take(upto)
        .skip(cursor.posted)
    {
        let terminal = entry.phase.is_terminal();
        let mut labels: Vec<String> = Vec::new();
        for hit in &summary.detector_hits[hits_sent..] {
            if !terminal && hit.at > entry.at {
                break;
            }
            hits_sent += 1;
            // A name Tower would refuse would cost the whole call: it is left out.
            if labels.len() < MAX_HITS
                && valid_hit(&hit.detector)
                && !labels.contains(&hit.detector)
            {
                labels.push(hit.detector.clone());
            }
        }
        let note = reason
            .filter(|_| index + 1 == upto)
            .map(|reason| note_text(run, reason));
        out.push(JobLogEntry {
            phase: entry.phase.label(),
            at: entry.at.format(&Rfc3339).ok(),
            detector_hits: labels,
            outcome: Some(if terminal {
                entry.phase.label()
            } else {
                "started".to_owned()
            }),
            note,
        });
    }
    (out, upto.max(cursor.posted), hits_sent)
}

/// Whether `name` is a detector-hit label Tower takes: 1 to 64 of `A-Z a-z 0-9 _ . : -`, starting
/// with a letter or digit, and not `null`.
fn valid_hit(name: &str) -> bool {
    name.bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphanumeric())
        && name.len() <= 64
        && name != "null"
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
}

/// `reason` redacted, on one line, cut to [`MAX_NOTE_CHARS`] (redacted first, so no cut leaves
/// part of a secret).
fn note_text(run: &Run, reason: &str) -> String {
    run.redact_text(reason)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_NOTE_CHARS)
        .collect()
}

/// One `append_job_log`, bounded and best effort.
async fn send(
    api: &TowerApi,
    claim: &ClaimRef,
    job: &str,
    entries: &[JobLogEntry],
    tails: &[JobLogTail],
) -> bool {
    match tokio::time::timeout(LOG_TIMEOUT, api.append_job_log(claim, entries, tails)).await {
        Ok(Ok(())) => true,
        Ok(Err(err)) => {
            tracing::warn!(job, kind = mcp_kind(&err), "the job log was not sent");
            false
        }
        Err(_) => {
            tracing::warn!(job, kind = "timeout", "the job log was not sent");
            false
        }
    }
}

/// Uploads [`failure_tail`] of `run` for `claim`: once, best effort, building it for at most
/// [`BUILD_TIMEOUT`]. For after the job was failed with that claim.
pub async fn upload_failure_tail(api: &TowerApi, claim: &ClaimRef, run: &Run) {
    let build = {
        let run = run.clone();
        tokio::task::spawn_blocking(move || failure_tail(&run))
    };
    let tail = match tokio::time::timeout(BUILD_TIMEOUT, build).await {
        Ok(Ok(tail)) => tail,
        Ok(Err(_)) => None,
        Err(_) => {
            tracing::warn!(job = run.job(), "building the failure's tail took too long");
            None
        }
    };
    let Some(tail) = tail else { return };
    if send(api, claim, run.job(), &[], &[tail]).await {
        tracing::info!(job = run.job(), "the failure's output tail was uploaded");
    }
}

/// The failing phase's output of a run that ended `failed` or `escalated`: see the module docs.
/// `None` when the run did not fail or wrote no output in that phase.
pub fn failure_tail(run: &Run) -> Option<JobLogTail> {
    let summary = run.summary().ok()?;
    let timeline = &summary.timeline;
    let end = timeline.last()?;
    if !matches!(end.phase, Phase::Failed | Phase::Escalated) {
        return None;
    }
    let failing_index = timeline.len().checked_sub(2)?;
    let failing = &timeline[failing_index];
    // A verify judges the agent phase before it: its transcript belongs to the failure.
    let start = match failing_index.checked_sub(1).map(|i| &timeline[i]) {
        Some(prev)
            if failing.phase == Phase::Verifying
                && matches!(prev.phase, Phase::Working | Phase::Retrying { .. }) =>
        {
            prev.at
        }
        _ => failing.at,
    };
    let since = SystemTime::from(start)
        .checked_sub(MTIME_SLACK)
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let files = output_files(run.dir(), since);
    if files.is_empty() {
        return None;
    }
    let texts: Vec<(String, String)> = files
        .into_iter()
        .filter_map(|(name, path)| {
            let raw = read_end(&path, READ_WINDOW).ok()?;
            let text = printable(&run.redact_text(&String::from_utf8_lossy(&raw)));
            (!text.trim().is_empty()).then_some((name, text))
        })
        .collect();
    if texts.is_empty() {
        return None;
    }
    let text = assemble(&texts, MAX_TAIL_BYTES);
    Some(JobLogTail {
        phase: failing.phase.label(),
        text,
    })
}

/// Whether `b` can be part of a token or key (the redactor's shapes and registered secrets are
/// all in `A-Z a-z 0-9 _ - . + / = ~`).
fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"_-.+/=~".contains(&b)
}

/// `text` with every control character but newline and tab replaced by a space: the output is
/// the repository's and the agent's, and may be shown in a terminal.
fn printable(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() && c != '\n' && c != '\t' {
                ' '
            } else {
                c
            }
        })
        .collect()
}

/// The run directory's output files (the transcript and `gate-*.log`) that are regular files
/// modified at or after `since`, oldest first.
fn output_files(dir: &Path, since: SystemTime) -> Vec<(String, PathBuf)> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut found: Vec<(SystemTime, String, PathBuf)> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let output =
                name == TRANSCRIPT || (name.starts_with("gate-") && name.ends_with(".log"));
            if !output {
                return None;
            }
            // Not followed: a symlink's own metadata is not a regular file's.
            let meta = std::fs::symlink_metadata(entry.path()).ok()?;
            let modified = meta.modified().ok()?;
            (meta.is_file() && modified >= since).then(|| (modified, name, entry.path()))
        })
        .collect();
    found.sort();
    found
        .into_iter()
        .map(|(_, name, path)| (name, path))
        .collect()
}

/// The last `window` bytes of the regular file at `path`, from the first whole line when that
/// is not the file's start (or, from a line longer than that, without its first
/// [`SECRET_MARGIN`] bytes), so nothing cut by the read's start reaches the redactor half-seen.
/// Opened without following a symlink or blocking on a FIFO; anything but a regular file is
/// refused.
fn read_end(path: &Path, window: u64) -> std::io::Result<Vec<u8>> {
    use rustix::fs::{Mode, OFlags};
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let mut file = std::fs::File::from(fd);
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let start = meta.len().saturating_sub(window);
    file.seek(SeekFrom::Start(start))?;
    let mut bytes = Vec::new();
    file.take(window).read_to_end(&mut bytes)?;
    if start > 0 {
        // The cut line is dropped, but never more than `SECRET_MARGIN` of it: a window inside
        // one long line (a large tool result) keeps that line's end. A cut inside the line could
        // land in a token, so it goes on past the rest of that token, which the redactor could
        // not know half-seen.
        let margin = SECRET_MARGIN.min(bytes.len());
        let cut = match bytes[..margin].iter().position(|b| *b == b'\n') {
            Some(newline) => newline + 1,
            None => {
                margin
                    + bytes[margin..]
                        .iter()
                        .position(|b| !is_token_byte(*b))
                        .unwrap_or(bytes.len() - margin)
            }
        };
        bytes.drain(..cut);
    }
    Ok(bytes)
}

/// The files' texts, each under a `==> <name> <==` header and cut to its end, oldest first, at
/// most `max` bytes in all. The room is shared fairly: each file gets an equal share of what is
/// left, and a file needing less than its share leaves the rest to the others.
fn assemble(texts: &[(String, String)], max: usize) -> String {
    let headers: Vec<String> = texts
        .iter()
        .map(|(name, _)| format!("==> {name} <==\n"))
        .collect();
    // Each part ends with a newline it may add.
    let overhead: usize = headers.iter().map(|h| h.len() + 1).sum();
    let mut room = max.saturating_sub(overhead);
    let mut order: Vec<usize> = (0..texts.len()).collect();
    order.sort_by_key(|&i| texts[i].1.len());
    let mut shares = vec![0; texts.len()];
    for (done, &i) in order.iter().enumerate() {
        let share = room / (texts.len() - done);
        shares[i] = texts[i].1.len().min(share);
        room -= shares[i];
    }
    let mut out = String::new();
    for ((header, (_, text)), share) in headers.iter().zip(texts).zip(shares) {
        out.push_str(header);
        out.push_str(suffix(text, share));
        if !out.ends_with('\n') {
            out.push('\n');
        }
    }
    suffix(&out, max).to_owned()
}

/// The longest end of `text` of at most `max` bytes that starts on a character boundary.
fn suffix(text: &str, max: usize) -> &str {
    let mut start = text.len().saturating_sub(max);
    while !text.is_char_boundary(start) {
        start += 1;
    }
    &text[start..]
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::Arc;

    use savvagent_run_store::RunStore;
    use savvagent_runner_mcp::testkit::FakeTower;
    use savvagent_runner_mcp::{McpClient, Secret};
    use serde_json::json;
    use time::OffsetDateTime;
    use time::macros::datetime;

    use super::*;

    const T0: OffsetDateTime = datetime!(2026-12-11 12:00 UTC);

    fn api(fake: &Arc<FakeTower>) -> TowerApi {
        TowerApi::new(McpClient::new(fake.transport()))
    }

    /// A claim of `job-1` the fake holds, and its ref.
    async fn claimed(fake: &Arc<FakeTower>, api: &TowerApi) -> ClaimRef {
        fake.add_job("job-1", "RUN-1", "runner");
        let agent = api.register_agent("runner@h.1", "h", true).await.unwrap();
        let claim = api
            .claim_jobs(&["job-1"], 3600, "runner@h/1", &agent.agent_token)
            .await
            .unwrap()
            .remove(0);
        ClaimRef {
            job: "job-1".into(),
            attempts: claim.job.attempts,
            claim_token: claim.claim_token.unwrap(),
        }
    }

    fn entries_sent(fake: &FakeTower) -> Vec<serde_json::Value> {
        fake.job_logs("job-1")
            .iter()
            .flat_map(|args| args["entries"].as_array().cloned().unwrap_or_default())
            .collect()
    }

    #[tokio::test]
    async fn each_entry_is_sent_once_with_its_hits_and_the_reason() {
        let fake = FakeTower::new();
        let api = api(&fake);
        let claim = claimed(&fake, &api).await;
        let tmp = tempfile::tempdir().unwrap();
        let run = RunStore::open(tmp.path())
            .create_run("job-1", "RUN-1", T0)
            .unwrap();
        let at = |s: i64| T0 + time::Duration::seconds(s);
        run.set_phase(Phase::Preparing, at(1)).unwrap();
        run.set_phase(Phase::Working, at(2)).unwrap();
        run.record_detector_hit("stall", "quiet", at(3)).unwrap();
        run.record_detector_hit("stall", "quiet", at(4)).unwrap();
        run.set_phase(Phase::Retrying { attempt: 1 }, at(5))
            .unwrap();
        let mut log = JobLog::open(&run);
        log.sync_to(&api, Some(&claim), &run, 4, Some("runner: stalled"))
            .await;
        run.record_detector_hit("budget", "spent", at(6)).unwrap();
        run.set_phase(Phase::Escalated, at(7)).unwrap();
        log.sync(&api, Some(&claim), &run, None).await;
        log.sync(&api, Some(&claim), &run, Some("again")).await;

        assert_eq!(
            entries_sent(&fake),
            [
                json!({"phase": "claimed", "at": "2026-12-11T12:00:00Z", "outcome": "started"}),
                json!({"phase": "preparing", "at": "2026-12-11T12:00:01Z", "outcome": "started"}),
                json!({"phase": "working", "at": "2026-12-11T12:00:02Z", "outcome": "started"}),
                json!({"phase": "retrying:1", "at": "2026-12-11T12:00:05Z", "outcome": "started",
                       "detectorHits": ["stall"], "note": "runner: stalled"}),
                json!({"phase": "escalated", "at": "2026-12-11T12:00:07Z",
                       "outcome": "escalated", "detectorHits": ["budget"]}),
            ]
        );
        assert_eq!(
            fake.job_logs("job-1").len(),
            2,
            "one call per sync with news"
        );
        // A restarted cursor neither resends nor skips.
        assert_eq!(JobLog::open(&run).posted(), 5);
        let mode = std::fs::metadata(run.dir().join("joblog.json"))
            .unwrap()
            .permissions();
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(mode.mode() & 0o777, 0o600);
    }

    #[tokio::test]
    async fn without_a_claim_nothing_is_sent_and_a_failed_send_is_not_retried() {
        let fake = FakeTower::new();
        let api = api(&fake);
        let claim = claimed(&fake, &api).await;
        let tmp = tempfile::tempdir().unwrap();
        let run = RunStore::open(tmp.path())
            .create_run("job-1", "RUN-1", T0)
            .unwrap();
        let mut log = JobLog::open(&run);
        log.sync(&api, None, &run, None).await;
        assert_eq!(log.posted(), 0);
        fake.refuse_tool("append_job_log", "job_log_full");
        log.sync(&api, Some(&claim), &run, None).await;
        assert_eq!(log.posted(), 1);
        log.sync(&api, Some(&claim), &run, None).await;
        assert_eq!(fake.calls_named("append_job_log").len(), 1);
    }

    /// A run that went through `phases` (each entered `secs` ago) and then failed now, with
    /// `files` (name, contents, modified `secs` ago) in its directory.
    fn failed_run(tmp: &Path, phases: &[(Phase, i64)], files: &[(&str, &[u8], u64)]) -> Run {
        let now = OffsetDateTime::now_utc();
        let run = RunStore::open(tmp)
            .create_run("job-1", "RUN-1", now - time::Duration::hours(2))
            .unwrap();
        for (phase, ago) in phases {
            run.set_phase(*phase, now - time::Duration::seconds(*ago))
                .unwrap();
        }
        for (name, bytes, ago) in files {
            let path = run.dir().join(name);
            std::fs::write(&path, bytes).unwrap();
            std::fs::File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(SystemTime::now() - Duration::from_secs(*ago))
                .unwrap();
        }
        run.set_phase(Phase::Failed, now).unwrap();
        run
    }

    #[test]
    fn the_tail_holds_the_failing_phases_output_only_and_fits_the_cap() {
        let tmp = tempfile::tempdir().unwrap();
        let big = "g".repeat(200 * 1024) + "GATE-END";
        let run = failed_run(
            tmp.path(),
            &[
                (Phase::Preparing, 3600),
                (Phase::Working, 600),
                (Phase::Verifying, 60),
            ],
            &[
                ("gate-baseline-quick.log", b"old baseline output\n", 3000),
                // Written while the agent worked: a failed verify judged it, so it is sent.
                ("transcript.jsonl", b"{\"type\":\"result\"}\n", 300),
                ("gate-verify-1.log", big.as_bytes(), 10),
                ("notes.json", b"{\"posted\":1}\n", 10),
            ],
        );
        let tail = failure_tail(&run).unwrap();
        assert_eq!(tail.phase, "verifying");
        assert!(tail.text.len() <= MAX_TAIL_BYTES, "{}", tail.text.len());
        assert!(
            tail.text.starts_with("==> transcript.jsonl <==\n"),
            "oldest first"
        );
        assert!(tail.text.contains("==> gate-verify-1.log <=="));
        assert!(
            tail.text.contains("GATE-END"),
            "the end of the gate output is kept"
        );
        assert!(
            tail.text.contains("{\"type\":\"result\"}"),
            "the small file is whole"
        );
        assert!(
            !tail.text.contains("old baseline"),
            "an earlier phase's output is not sent"
        );
        assert!(!tail.text.contains("posted"), "only output files are sent");
    }

    #[test]
    fn a_failure_in_working_does_not_reach_back_into_preparing() {
        let tmp = tempfile::tempdir().unwrap();
        let run = failed_run(
            tmp.path(),
            &[(Phase::Preparing, 3600), (Phase::Working, 600)],
            &[
                ("gate-bootstrap-0.log", b"bootstrap output\n", 3000),
                ("transcript.jsonl", b"agent output\n", 5),
            ],
        );
        let tail = failure_tail(&run).unwrap();
        assert_eq!(tail.phase, "working");
        assert_eq!(tail.text, "==> transcript.jsonl <==\nagent output\n");
    }

    #[test]
    fn a_run_that_did_not_fail_or_wrote_nothing_has_no_tail() {
        let tmp = tempfile::tempdir().unwrap();
        let run = RunStore::open(tmp.path())
            .create_run("job-1", "RUN-1", T0)
            .unwrap();
        assert!(failure_tail(&run).is_none());
        run.set_phase(Phase::Failed, T0).unwrap();
        assert!(
            failure_tail(&run).is_none(),
            "only `claimed` before it, and no output"
        );
    }

    /// AC-3: a secret registered with the redactor never appears in an uploaded tail, though the
    /// output was written before it was registered and a cut of the raw text would fall inside
    /// it (each pad length moves that cut one byte through the secret).
    #[tokio::test]
    async fn a_registered_secret_never_reaches_an_uploaded_tail() {
        let secret = "correct-horse-battery-staple-1234567890";
        let header = "==> transcript.jsonl <==\n".len();
        // With this pad, the last 64 KiB of the raw file starts `offset` bytes into the secret.
        let base = MAX_TAIL_BYTES - header - 2 - 2 * secret.len();
        for offset in 1..secret.len() {
            let fake = FakeTower::new();
            let api = api(&fake);
            let claim = claimed(&fake, &api).await;
            let tmp = tempfile::tempdir().unwrap();
            let pad = "x".repeat(base + offset);
            let transcript = format!("{secret}{pad}{secret}\n");
            let raw_cut = &transcript[transcript.len() - (MAX_TAIL_BYTES - header - 1)..];
            assert!(
                raw_cut.starts_with(&secret[offset..]),
                "the test cuts inside the secret"
            );
            let run = failed_run(
                tmp.path(),
                &[(Phase::Preparing, 3600), (Phase::Working, 600)],
                &[("transcript.jsonl", transcript.as_bytes(), 10)],
            );
            assert!(run.register_secret(secret));
            upload_failure_tail(&api, &claim, &run).await;

            let calls = fake.job_logs("job-1");
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0]["tails"][0]["phase"], "working");
            let sent = calls[0]["tails"][0]["text"].as_str().unwrap();
            assert!(sent.len() <= MAX_TAIL_BYTES);
            assert!(sent.ends_with("[REDACTED]\n"), "offset {offset}");
            for part in [secret, &secret[offset..], &secret[secret.len() - 8..]] {
                assert!(!sent.contains(part), "offset {offset}: {part} leaked");
            }
        }
    }

    /// AC-4: an upload Tower refuses is logged and dropped; and Tower takes the tail after the
    /// job was failed with the same claim.
    #[tokio::test]
    async fn the_tail_is_taken_after_fail_job_and_a_refusal_is_dropped() {
        let fake = FakeTower::new();
        let api = api(&fake);
        let claim = claimed(&fake, &api).await;
        let tmp = tempfile::tempdir().unwrap();
        let run = failed_run(
            tmp.path(),
            &[(Phase::Preparing, 600)],
            &[("gate-bootstrap-0.log", b"npm ERR! missing script\n", 10)],
        );
        api.fail_job(&claim, savvagent_runner_mcp::FailureKind::GateFailed, "red")
            .await
            .unwrap();
        upload_failure_tail(&api, &claim, &run).await;
        let other = ClaimRef {
            claim_token: Secret::new("sav_clm_notthetokenatall0000"),
            ..claim.clone()
        };
        upload_failure_tail(&api, &other, &run).await;
        let calls = fake.calls_named("append_job_log");
        assert_eq!(calls.len(), 2, "each tried once");
        assert!(
            calls[0].args["tails"][0]["text"]
                .as_str()
                .unwrap()
                .contains("npm ERR!")
        );
        assert_eq!(fake.job_status("job-1"), Some("failed"));
    }

    #[test]
    fn a_failure_in_a_retry_sends_that_retrys_output_and_no_symlink_is_followed() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside.log");
        std::fs::write(&outside, "secret outside the run\n").unwrap();
        let run = failed_run(
            &tmp.path().join("runs"),
            &[
                (Phase::Preparing, 3600),
                (Phase::Working, 1800),
                (Phase::Verifying, 1200),
                (Phase::Retrying { attempt: 1 }, 600),
            ],
            &[
                ("gate-verify-1.log", b"first verify\n", 900),
                ("transcript.jsonl", b"retry output\n", 5),
            ],
        );
        std::os::unix::fs::symlink(&outside, run.dir().join("gate-planted.log")).unwrap();
        let tail = failure_tail(&run).unwrap();
        assert_eq!(tail.phase, "retrying:1");
        assert_eq!(tail.text, "==> transcript.jsonl <==\nretry output\n");
        // Even named directly, the symlink is not opened.
        assert!(read_end(&run.dir().join("gate-planted.log"), READ_WINDOW).is_err());
    }

    #[test]
    fn a_read_that_starts_mid_file_starts_at_its_first_whole_line() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("gate-big.log");
        let secret = "sav_clm_ABCDEFGHIJKLMNOPQRSTUVWX";
        // The read's start falls inside the secret's line.
        let window = usize::try_from(READ_WINDOW).unwrap();
        let body = format!("{}\n", "y ".repeat(window / 2 - 5));
        std::fs::write(&path, format!("{secret}{body}")).unwrap();
        // Its only newline ends the file: the read is one long line, kept but for its start (and
        // the rest of a token the cut lands in).
        let read = read_end(&path, READ_WINDOW).unwrap();
        let dropped = window - read.len();
        assert!(
            (SECRET_MARGIN..=SECRET_MARGIN + 1).contains(&dropped),
            "{dropped}"
        );
        assert!(!String::from_utf8(read).unwrap().contains("WX"));
        // A token straddling the margin's cut is dropped whole, not left half-seen.
        let lead = 10_000;
        let secret_at = lead + 1;
        // The window starts so that its margin's cut lands mid-secret.
        let start = secret_at + secret.len() / 2 - SECRET_MARGIN;
        let file_len = start + window;
        let pad = file_len - 1 - (lead + 1 + secret.len() + 1);
        let line = format!("{} {secret} {}", "p".repeat(lead), "r".repeat(pad));
        std::fs::write(&path, format!("{line}\n")).unwrap();
        let read = String::from_utf8(read_end(&path, READ_WINDOW).unwrap()).unwrap();
        assert!(!read.contains("WX"));
        let read = read.trim_start();
        assert!(read.starts_with('r'), "{}", &read[..12]);
        std::fs::write(
            &path,
            format!("head\n{secret}\nzz\n{}", "q".repeat(window - 8)),
        )
        .unwrap();
        let read = String::from_utf8(read_end(&path, READ_WINDOW).unwrap()).unwrap();
        assert!(!read.contains("WX"), "the cut secret's line is dropped");
        assert!(
            read.starts_with("zz\n") || read.starts_with('q'),
            "{}",
            &read[..10]
        );
        // A small file is read whole.
        std::fs::write(&path, "one\ntwo\n").unwrap();
        assert_eq!(read_end(&path, READ_WINDOW).unwrap(), b"one\ntwo\n");
    }

    #[test]
    fn hit_labels_tower_would_refuse_are_left_out_and_control_characters_replaced() {
        assert!(valid_hit("stall") && valid_hit("loop:gate") && valid_hit("a1"));
        assert!(!valid_hit("") && !valid_hit("null") && !valid_hit("-x") && !valid_hit("a b"));
        assert!(!valid_hit(&"a".repeat(65)));
        assert_eq!(printable("a\x1b[31mb\tc\r\n"), "a [31mb\tc \n");
    }

    /// A transport that never answers `append_job_log`.
    struct Hangs(Arc<dyn savvagent_runner_mcp::Transport>);

    impl savvagent_runner_mcp::Transport for Hangs {
        fn send(
            &self,
            message: serde_json::Value,
        ) -> savvagent_runner_mcp::transport::BoxFuture<
            '_,
            Result<Option<serde_json::Value>, savvagent_runner_mcp::TransportError>,
        > {
            let hang = message["params"]["name"] == "append_job_log";
            Box::pin(async move {
                if hang {
                    std::future::pending::<()>().await;
                }
                self.0.send(message).await
            })
        }
    }

    /// AC-4: an `append_job_log` that never answers is given up after [`LOG_TIMEOUT`], once.
    #[tokio::test(start_paused = true)]
    async fn a_hanging_call_is_given_up_after_the_timeout() {
        let fake = FakeTower::new();
        let claim = claimed(&fake, &api(&fake)).await;
        let api = TowerApi::new(McpClient::new(Arc::new(Hangs(fake.transport()))));
        let tmp = tempfile::tempdir().unwrap();
        let run = RunStore::open(tmp.path())
            .create_run("job-1", "RUN-1", T0)
            .unwrap();
        let mut log = JobLog::open(&run);
        let started = tokio::time::Instant::now();
        log.sync(&api, Some(&claim), &run, None).await;
        assert_eq!(started.elapsed(), LOG_TIMEOUT);
        assert_eq!(log.posted(), 1, "not tried again");
    }

    #[test]
    fn shares_are_fair_and_cuts_land_on_characters() {
        let texts = vec![
            ("a".to_owned(), "é".repeat(100)),
            ("b".to_owned(), "short".to_owned()),
        ];
        let out = assemble(&texts, 120);
        assert!(out.len() <= 120, "{}", out.len());
        assert!(out.contains("==> b <==\nshort\n"));
        assert!(out.starts_with("==> a <==\n"));
        assert_eq!(suffix("héllo", 4), "llo");
    }
}
