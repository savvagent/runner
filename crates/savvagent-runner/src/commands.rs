//! `status`, `show` and `logs`: read-only views of the run store (design §6.9).
//!
//! Rendering takes the clock as an argument, so in-flight elapsed times are testable. Text that
//! came from a run (an issue ref, a detector's detail) is untrusted, so control characters are
//! escaped before it reaches the terminal.

use std::fmt;
use std::io::{self, Write};

use savvagent_run_store::{RunStore, StoreError, Summary};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

/// Why a command failed.
#[derive(Debug)]
pub enum CommandError {
    Store(StoreError),
    Io(io::Error),
}

impl fmt::Display for CommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(err) => err.fmt(f),
            Self::Io(err) => write!(f, "cannot write output: {err}"),
        }
    }
}

impl std::error::Error for CommandError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Store(err) => Some(err),
            Self::Io(err) => Some(err),
        }
    }
}

impl From<StoreError> for CommandError {
    fn from(err: StoreError) -> Self {
        Self::Store(err)
    }
}

impl From<io::Error> for CommandError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// `status`: one line per run, `<job>  <issue>  <phase>  <elapsed>  retries <n>  $<cost>`,
/// columns aligned, oldest first; an unreadable run as `<job>  (unreadable: <reason>)`.
pub fn status(
    store: &RunStore,
    now: OffsetDateTime,
    out: &mut impl Write,
) -> Result<(), CommandError> {
    let runs = store.list()?;
    if runs.is_empty() {
        writeln!(out, "no runs in {}", store.root().display())?;
        return Ok(());
    }
    let mut rows = Vec::new();
    let mut unreadable = Vec::new();
    for (job, summary) in runs {
        match summary {
            Ok(s) => rows.push(vec![
                job,
                printable(&s.issue),
                s.current.to_string(),
                format_elapsed(elapsed(&s, now)),
                format!("retries {}", s.retries),
                format_cost(s.cost_usd),
            ]),
            Err(err) => unreadable.push(format!(
                "{job}  (unreadable: {})",
                printable(&err.to_string())
            )),
        }
    }
    for line in align(&rows) {
        writeln!(out, "{line}")?;
    }
    for line in unreadable {
        writeln!(out, "{line}")?;
    }
    Ok(())
}

/// `show <job>`: the run's header, its phase timeline and its detector hits.
pub fn show(
    store: &RunStore,
    job: &str,
    now: OffsetDateTime,
    out: &mut impl Write,
) -> Result<(), CommandError> {
    let s = store.run(job)?.summary()?;
    let header = [
        ("job", s.job.clone()),
        ("issue", s.issue.clone()),
        ("phase", s.current.to_string()),
        ("elapsed", format_elapsed(elapsed(&s, now))),
        ("retries", s.retries.to_string()),
        ("cost", format_cost(s.cost_usd)),
    ];
    for (label, value) in header {
        writeln!(out, "{label:<7}  {}", printable(&value))?;
    }
    writeln!(out, "\ntimeline:")?;
    for entry in &s.timeline {
        writeln!(out, "  {}  {}", timestamp(entry.at), entry.phase)?;
    }
    writeln!(out, "\ndetector hits:")?;
    if s.detector_hits.is_empty() {
        writeln!(out, "  none")?;
    }
    for hit in &s.detector_hits {
        writeln!(
            out,
            "  {}  {}  {}",
            timestamp(hit.at),
            printable(&hit.detector),
            printable(&hit.detail)
        )?;
    }
    Ok(())
}

/// `logs <job>`: `events.jsonl` exactly as stored, or, when `to_terminal`, with the characters
/// a terminal would act on escaped. serde_json escapes C0 controls, but not DEL, C1 controls
/// (U+009B is a CSI) or bidi overrides, and event text comes from the agent.
pub fn logs(
    store: &RunStore,
    job: &str,
    to_terminal: bool,
    out: &mut impl Write,
) -> Result<(), CommandError> {
    let events = store.run(job)?.events()?;
    if to_terminal {
        out.write_all(terminal_safe(&String::from_utf8_lossy(&events)).as_bytes())?;
    } else {
        out.write_all(&events)?;
    }
    out.flush()?;
    Ok(())
}

/// `text` with control characters other than newline, and bidi controls, escaped.
fn terminal_safe(text: &str) -> String {
    text.chars()
        .map(|c| {
            if (c.is_control() && c != '\n') || is_bidi_control(c) {
                c.escape_unicode().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// How long the run took (ended) or has taken so far (in flight). Never negative.
fn elapsed(summary: &Summary, now: OffsetDateTime) -> Duration {
    let end = summary.ended_at().unwrap_or(now);
    (end - summary.started_at).max(Duration::ZERO)
}

/// `45s`, `12m03s`, `1h02m`, `2d03h`: the two most significant units.
pub fn format_elapsed(elapsed: Duration) -> String {
    let secs = elapsed.whole_seconds().max(0);
    let (days, hours, minutes, seconds) =
        (secs / 86_400, secs / 3600 % 24, secs / 60 % 60, secs % 60);
    if days > 0 {
        format!("{days}d{hours:02}h")
    } else if hours > 0 {
        format!("{hours}h{minutes:02}m")
    } else if minutes > 0 {
        format!("{minutes}m{seconds:02}s")
    } else {
        format!("{seconds}s")
    }
}

fn format_cost(usd: f64) -> String {
    format!("${usd:.2}")
}

fn timestamp(at: OffsetDateTime) -> String {
    // RFC 3339 formatting of a valid OffsetDateTime only fails for years outside 0..=9999.
    at.format(&Rfc3339).unwrap_or_else(|_| at.to_string())
}

/// `text` with control characters (terminal escapes, newlines) and bidi controls escaped.
pub fn printable(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() || is_bidi_control(c) {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// Joins each row's cells with two spaces, padding every column but the last to its widest cell.
fn align(rows: &[Vec<String>]) -> Vec<String> {
    let columns = rows.first().map_or(0, Vec::len);
    let widths: Vec<usize> = (0..columns)
        .map(|i| {
            rows.iter()
                .map(|row| row[i].chars().count())
                .max()
                .unwrap_or(0)
        })
        .collect();
    rows.iter()
        .map(|row| {
            let mut line = String::new();
            for (i, cell) in row.iter().enumerate() {
                if i + 1 == row.len() {
                    line.push_str(cell);
                } else {
                    line.push_str(cell);
                    line.push_str(&" ".repeat(widths[i] - cell.chars().count() + 2));
                }
            }
            line
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use savvagent_run_store::Phase;
    use time::macros::datetime;

    #[test]
    fn elapsed_formats() {
        for (secs, text) in [
            (0, "0s"),
            (45, "45s"),
            (60, "1m00s"),
            (723, "12m03s"),
            (3600 + 120 + 59, "1h02m"),
            (2 * 86_400 + 3 * 3600 + 5, "2d03h"),
            (-30, "0s"),
        ] {
            assert_eq!(format_elapsed(Duration::seconds(secs)), text, "{secs}");
        }
    }

    #[test]
    fn in_flight_elapsed_uses_now() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let store = RunStore::open(tmp.path().join("runs"));
        let start = datetime!(2026-12-10 09:00:00 UTC);
        let run = store.create_run("job-5", "RUN-9", start).expect("run");
        run.set_phase(Phase::Preparing, start).expect("phase");
        run.set_phase(Phase::Working, start).expect("phase");
        run.add_cost(0.333, start).expect("cost");

        let mut out = Vec::new();
        status(&store, start + Duration::seconds(754), &mut out).expect("status");
        assert_eq!(
            String::from_utf8(out).expect("utf-8"),
            "job-5  RUN-9  working  12m34s  retries 0  $0.33\n"
        );

        let mut out = Vec::new();
        show(&store, "job-5", start + Duration::hours(3), &mut out).expect("show");
        let text = String::from_utf8(out).expect("utf-8");
        assert!(text.contains("elapsed  3h00m\n"), "{text}");
        assert!(text.contains("  2026-12-10T09:00:00Z  working\n"), "{text}");
    }

    #[test]
    fn terminal_logs_escape_c1_and_bidi_but_keep_newlines() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let store = RunStore::open(tmp.path().join("runs"));
        let run = store
            .create_run("job-5", "RUN-9", datetime!(2026-12-10 09:00:00 UTC))
            .expect("run");
        run.append_event(&serde_json::json!({"t": "a\u{9b}2Jb\u{202e}c\u{7f}"}))
            .expect("event");
        let mut raw = Vec::new();
        logs(&store, "job-5", false, &mut raw).expect("logs");
        assert_eq!(raw, run.events().expect("events"));
        let mut safe = Vec::new();
        logs(&store, "job-5", true, &mut safe).expect("logs");
        assert_eq!(
            String::from_utf8(safe).expect("utf-8"),
            "{\"t\":\"a\\u{9b}2Jb\\u{202e}c\\u{7f}\"}\n"
        );
    }

    #[test]
    fn control_characters_are_escaped() {
        assert_eq!(printable("a\u{202e}b"), "a\\u{202e}b");
        assert_eq!(printable("a\u{1b}[2Jb\nc"), "a\\u{1b}[2Jb\\nc");
        assert_eq!(printable("plain é"), "plain é");
    }
}
