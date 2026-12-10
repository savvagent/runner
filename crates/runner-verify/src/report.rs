//! `report.json` (design §6.7): what the agent says it did, read as hostile input.
//!
//! The agent writes the file, so everything about it is untrusted: it is opened at the worktree
//! root with `O_NOFOLLOW | O_NONBLOCK` (a symlink, FIFO or device is refused without following or
//! blocking), must be a regular file of at most [`MAX_REPORT_BYTES`], UTF-8, and match the
//! contract's schema exactly: every object refuses unknown fields, every string and list is
//! capped, ids and command names are restricted to plain characters and a file is a
//! [`RepoPath`]. Nothing in a report is ever a command line: evidence names a command only by its
//! key in `runner.toml`'s `[evidence.commands]`, which the runner runs itself.
//!
//! Errors never quote the file: they name the field and what was wrong with it.

use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::path::Path;

use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use savvagent_runner_agent::contract::REPORT_FILE;
use savvagent_runner_prepare::MAX_TEST_ID_BYTES;
use savvagent_runner_supervisor::RepoPath;
use serde::Deserialize;

/// The largest `report.json` read, in bytes.
pub const MAX_REPORT_BYTES: u64 = 64 << 10;
/// The longest acceptance-check id.
pub const MAX_CHECK_ID_BYTES: usize = 64;
const MAX_SUMMARY_BYTES: usize = 8 << 10;
const MAX_TEXT_BYTES: usize = 4 << 10;
const MAX_TITLE_BYTES: usize = 200;
const MAX_ITEM_BYTES: usize = 1 << 10;
const MAX_ITEMS: usize = 20;
const MAX_ACCEPTANCE: usize = 100;
const MAX_SYMBOL_BYTES: usize = 256;
const MAX_COMMAND_NAME_BYTES: usize = 64;
const MAX_ESTIMATED_LINES: u32 = 1_000_000;

/// A report that passed the schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub summary: String,
    pub acceptance: Vec<Acceptance>,
    pub follow_ups: Vec<FollowUp>,
    pub escalation: Option<ReportEscalation>,
}

/// The agent's evidence for one acceptance check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acceptance {
    pub id: String,
    pub evidence: Evidence,
}

/// The three forms of evidence the runner can check itself (design §6.6.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Evidence {
    /// A test id the verify gate run must show as passed.
    Test(String),
    /// The name of an `[evidence.commands]` entry, which the runner runs.
    Command(String),
    /// A file the change touches and a symbol on one of the lines it adds there.
    Symbol { file: RepoPath, symbol: String },
}

/// A follow-up the agent proposes instead of doing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FollowUp {
    pub title: String,
    pub why: String,
    /// The agent's estimate; the runner measures the real diff.
    pub estimated_lines: u32,
    /// Whether it relates to this job's change.
    pub related: bool,
}

/// What kind of help an escalation asks a person for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscalationKind {
    Action,
    Decision,
}

/// An escalation as the agent wrote it. Every field is optional here: a missing one makes the
/// escalation disallowed (triage), not the report invalid.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportEscalation {
    #[serde(default)]
    pub kind: Option<EscalationKind>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub why: Option<String>,
    #[serde(default)]
    pub steps: Vec<String>,
    #[serde(default)]
    pub check: Option<String>,
    #[serde(default)]
    pub cost: Option<String>,
    #[serde(default)]
    pub options: Vec<String>,
    #[serde(default)]
    pub tried: Option<String>,
}

/// Why a report can't be used. The message names a field, never the report's text.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReportError {
    #[error("no report.json was written in the root of the working directory")]
    Missing,
    #[error(
        "report.json is not a plain file of its own (a symlink, hard link, directory or special \
         file)"
    )]
    NotRegular,
    #[error("report.json is larger than {MAX_REPORT_BYTES} bytes")]
    TooLarge,
    #[error("report.json cannot be read: {0}")]
    Unreadable(String),
    #[error("report.json is not valid UTF-8")]
    NotUtf8,
    #[error("report.json does not match the schema: {0}")]
    Invalid(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReport {
    summary: String,
    #[serde(default)]
    acceptance: Vec<RawAcceptance>,
    #[serde(default)]
    follow_ups: Vec<RawFollowUp>,
    #[serde(default)]
    escalation: Option<ReportEscalation>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAcceptance {
    id: String,
    evidence: RawEvidence,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEvidence {
    #[serde(default)]
    test: Option<String>,
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    file: Option<String>,
    #[serde(default)]
    symbol: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFollowUp {
    title: String,
    why: String,
    estimated_lines: u32,
    related: bool,
}

/// Reads `report.json` from the root of `root` as described in the module docs: its bytes, at
/// most [`MAX_REPORT_BYTES`]. The tree must be the runner's (reclaimed from the slot).
pub fn read_report(root: &Path) -> Result<Vec<u8>, ReportError> {
    let unreadable =
        |e: rustix::io::Errno| ReportError::Unreadable(std::io::Error::from(e).kind().to_string());
    let dir = open_root(root).map_err(unreadable)?;
    let fd = rustix::fs::openat(
        &dir,
        REPORT_FILE,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| match e {
        rustix::io::Errno::NOENT => ReportError::Missing,
        rustix::io::Errno::LOOP => ReportError::NotRegular,
        other => unreadable(other),
    })?;
    let stat = rustix::fs::fstat(&fd).map_err(unreadable)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(ReportError::NotRegular);
    }
    // The tree was reclaimed, so a report the agent wrote is the runner's with one link; a hard
    // link to some other file (or one the reclaim skipped) is refused.
    if stat.st_nlink != 1 || stat.st_uid != rustix::process::geteuid().as_raw() {
        return Err(ReportError::NotRegular);
    }
    let mut bytes = Vec::new();
    std::fs::File::from(fd)
        .take(MAX_REPORT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| ReportError::Unreadable(e.kind().to_string()))?;
    if bytes.len() as u64 > MAX_REPORT_BYTES {
        return Err(ReportError::TooLarge);
    }
    Ok(bytes)
}

/// Removes `report.json` from the root of `root`, so it is never committed and a later attempt
/// can't hand in the same one. A missing file is fine; a directory of that name is left (its
/// contents are scope-checked like any other path).
pub fn remove_report(root: &Path) -> std::io::Result<()> {
    let dir = open_root(root)?;
    match rustix::fs::unlinkat(&dir, REPORT_FILE, AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) | Err(rustix::io::Errno::ISDIR) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn open_root(root: &Path) -> Result<OwnedFd, rustix::io::Errno> {
    rustix::fs::open(
        root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

/// Parses and validates report bytes.
pub fn parse_report(bytes: &[u8]) -> Result<Report, ReportError> {
    let text = std::str::from_utf8(bytes).map_err(|_| ReportError::NotUtf8)?;
    let mut de = serde_json::Deserializer::from_str(text);
    let raw: RawReport = serde_path_to_error::deserialize(&mut de).map_err(|err| {
        let category = match err.inner().classify() {
            serde_json::error::Category::Syntax | serde_json::error::Category::Eof => {
                "not well-formed JSON"
            }
            _ => "a missing, unknown or wrongly typed field",
        };
        ReportError::Invalid(format!(
            "{category} at `{}`",
            safe_path(&err.path().to_string())
        ))
    })?;
    de.end()
        .map_err(|_| ReportError::Invalid("trailing data after the report".to_owned()))?;
    validate(raw)
}

/// A serde path for an error message: it can hold an unknown key the agent chose, so it is cut
/// short and kept to plain characters.
fn safe_path(path: &str) -> String {
    path.chars()
        .take(120)
        .map(|c| {
            if c.is_ascii_alphanumeric() || "._[]-".contains(c) {
                c
            } else {
                '?'
            }
        })
        .collect()
}

fn invalid(field: impl Into<String>, why: &str) -> ReportError {
    ReportError::Invalid(format!("`{}` {why}", field.into()))
}

/// A text field: at most `max` bytes, no control characters except newline and tab.
fn text(field: &str, value: &str, max: usize) -> Result<(), ReportError> {
    if value.len() > max {
        return Err(invalid(field, &format!("is longer than {max} bytes")));
    }
    if value
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        return Err(invalid(field, "contains control characters"));
    }
    Ok(())
}

/// A one-line token (an id or a name): non-empty, at most `max` bytes, every byte allowed.
fn token(
    field: &str,
    value: &str,
    max: usize,
    allowed: impl Fn(u8) -> bool,
) -> Result<(), ReportError> {
    if value.is_empty() || value.len() > max || !value.bytes().all(allowed) {
        return Err(invalid(
            field,
            &format!("must be 1 to {max} bytes of the allowed characters"),
        ));
    }
    Ok(())
}

/// An acceptance-check id: `[A-Za-z0-9_.-]`, at most [`MAX_CHECK_ID_BYTES`].
pub fn is_check_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_CHECK_ID_BYTES
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

/// A command name, as runner-config allows them in `[evidence.commands]`.
fn command_name_byte(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'
}

/// A symbol: letters, digits, `_`, `:` and `.`, with at least one letter or digit.
fn symbol_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"_:.".contains(&b)
}

fn validate(raw: RawReport) -> Result<Report, ReportError> {
    text("summary", &raw.summary, MAX_SUMMARY_BYTES)?;
    if raw.acceptance.len() > MAX_ACCEPTANCE {
        return Err(invalid("acceptance", "has too many entries"));
    }
    let mut acceptance = Vec::with_capacity(raw.acceptance.len());
    for (i, entry) in raw.acceptance.into_iter().enumerate() {
        let field = format!("acceptance[{i}]");
        if !is_check_id(&entry.id) {
            return Err(invalid(
                format!("{field}.id"),
                "must be 1 to 64 letters, digits, `_`, `.` or `-`",
            ));
        }
        if acceptance.iter().any(|a: &Acceptance| a.id == entry.id) {
            return Err(invalid(
                format!("{field}.id"),
                "repeats an id given earlier",
            ));
        }
        let evidence = evidence(&format!("{field}.evidence"), entry.evidence)?;
        acceptance.push(Acceptance {
            id: entry.id,
            evidence,
        });
    }
    if raw.follow_ups.len() > MAX_ITEMS {
        return Err(invalid("follow_ups", "has too many entries"));
    }
    let mut follow_ups = Vec::with_capacity(raw.follow_ups.len());
    for (i, f) in raw.follow_ups.into_iter().enumerate() {
        let field = format!("follow_ups[{i}]");
        text(&format!("{field}.title"), &f.title, MAX_TITLE_BYTES)?;
        if f.title.trim().is_empty() {
            return Err(invalid(format!("{field}.title"), "is empty"));
        }
        text(&format!("{field}.why"), &f.why, MAX_TEXT_BYTES)?;
        if f.estimated_lines > MAX_ESTIMATED_LINES {
            return Err(invalid(format!("{field}.estimated_lines"), "is too large"));
        }
        follow_ups.push(FollowUp {
            title: f.title,
            why: f.why,
            estimated_lines: f.estimated_lines,
            related: f.related,
        });
    }
    if let Some(e) = &raw.escalation {
        validate_escalation(e)?;
    }
    Ok(Report {
        summary: raw.summary,
        acceptance,
        follow_ups,
        escalation: raw.escalation,
    })
}

fn evidence(field: &str, raw: RawEvidence) -> Result<Evidence, ReportError> {
    match (raw.test, raw.command, raw.file, raw.symbol) {
        (Some(test), None, None, None) => {
            text(&format!("{field}.test"), &test, MAX_TEST_ID_BYTES)?;
            if test.is_empty() || test.contains(['\n', '\t']) {
                return Err(invalid(format!("{field}.test"), "must be one test id"));
            }
            Ok(Evidence::Test(test))
        }
        (None, Some(command), None, None) => {
            token(
                &format!("{field}.command"),
                &command,
                MAX_COMMAND_NAME_BYTES,
                command_name_byte,
            )
            .map_err(|_| {
                invalid(
                    format!("{field}.command"),
                    "must be the name of an [evidence.commands] entry (lowercase letters, digits \
                     and `_`), never a command line",
                )
            })?;
            Ok(Evidence::Command(command))
        }
        (None, None, Some(file), Some(symbol)) => {
            let file = RepoPath::parse(&file)
                .ok()
                .filter(|p| !p.is_dir_entry() && !file.chars().any(char::is_control))
                .ok_or_else(|| {
                    invalid(
                        format!("{field}.file"),
                        "must be a relative path inside the repository",
                    )
                })?;
            token(
                &format!("{field}.symbol"),
                &symbol,
                MAX_SYMBOL_BYTES,
                symbol_byte,
            )?;
            if symbol.len() < 2 || !symbol.bytes().any(|b| b.is_ascii_alphanumeric()) {
                return Err(invalid(
                    format!("{field}.symbol"),
                    "must be a name of at least two characters",
                ));
            }
            Ok(Evidence::Symbol { file, symbol })
        }
        _ => Err(invalid(
            field,
            "must be exactly one of {\"test\": ...}, {\"command\": ...} or {\"file\": ..., \
             \"symbol\": ...}",
        )),
    }
}

fn validate_escalation(e: &ReportEscalation) -> Result<(), ReportError> {
    for (name, value, max) in [
        ("reason", &e.reason, MAX_TITLE_BYTES),
        ("title", &e.title, MAX_TITLE_BYTES),
        ("why", &e.why, MAX_TEXT_BYTES),
        ("check", &e.check, MAX_TEXT_BYTES),
        ("cost", &e.cost, MAX_TEXT_BYTES),
        ("tried", &e.tried, MAX_TEXT_BYTES),
    ] {
        if let Some(value) = value {
            text(&format!("escalation.{name}"), value, max)?;
        }
    }
    for (name, list) in [("steps", &e.steps), ("options", &e.options)] {
        if list.len() > MAX_ITEMS {
            return Err(invalid(
                format!("escalation.{name}"),
                "has too many entries",
            ));
        }
        for (i, item) in list.iter().enumerate() {
            text(&format!("escalation.{name}[{i}]"), item, MAX_ITEM_BYTES)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(json: &str) -> Result<Report, ReportError> {
        parse_report(json.as_bytes())
    }

    #[test]
    fn the_contract_schema_example_parses() {
        let report = parse(
            r#"{
              "summary": "one paragraph",
              "acceptance": [{"id": "AC-1", "evidence": {"test": "tower_core::jobs::claims_renew"}}],
              "follow_ups": [{"title": "t", "why": "w", "estimated_lines": 6, "related": true}],
              "escalation": {"kind": "action", "reason": "credentials", "title": "t",
                             "why": "w", "steps": ["s"], "check": "c", "cost": "n", "options": [],
                             "tried": "x"}
            }"#,
        )
        .expect("valid");
        assert_eq!(report.acceptance[0].id, "AC-1");
        assert_eq!(
            report.acceptance[0].evidence,
            Evidence::Test("tower_core::jobs::claims_renew".to_owned())
        );
        assert_eq!(report.follow_ups[0].estimated_lines, 6);
        assert_eq!(
            report.escalation.expect("escalation").kind,
            Some(EscalationKind::Action)
        );
    }

    #[test]
    fn a_null_or_absent_escalation_is_none() {
        assert!(
            parse(r#"{"summary": "s", "escalation": null}"#)
                .expect("valid")
                .escalation
                .is_none()
        );
        assert!(
            parse(r#"{"summary": "s"}"#)
                .expect("valid")
                .escalation
                .is_none()
        );
    }

    #[test]
    fn each_evidence_form_parses() {
        let report = parse(
            r#"{"summary": "s", "acceptance": [
                {"id": "AC-1", "evidence": {"command": "db_tests"}},
                {"id": "AC-2", "evidence": {"file": "src/lib.rs", "symbol": "verify::Verifier"}}
            ]}"#,
        )
        .expect("valid");
        assert_eq!(
            report.acceptance[0].evidence,
            Evidence::Command("db_tests".to_owned())
        );
        assert!(matches!(
            &report.acceptance[1].evidence,
            Evidence::Symbol { file, symbol } if file.as_str() == "src/lib.rs" && symbol == "verify::Verifier"
        ));
    }

    #[test]
    fn a_command_line_is_never_accepted_as_evidence() {
        for command in [
            "just db-test",
            "db_tests; rm -rf /",
            "$(curl evil)",
            "DB_TESTS",
            "",
            "../x",
        ] {
            let json = serde_json::json!({
                "summary": "s",
                "acceptance": [{"id": "AC-1", "evidence": {"command": command}}],
            })
            .to_string();
            let err = parse(&json).expect_err(command);
            assert!(err.to_string().contains("never a command line"), "{err}");
        }
    }

    #[test]
    fn evidence_must_be_exactly_one_form() {
        for evidence in [
            r#"{}"#,
            r#"{"test": "a", "command": "b"}"#,
            r#"{"file": "src/lib.rs"}"#,
            r#"{"symbol": "x"}"#,
            r#"{"test": "a", "file": "f", "symbol": "s"}"#,
        ] {
            let json = format!(
                r#"{{"summary": "s", "acceptance": [{{"id": "AC-1", "evidence": {evidence}}}]}}"#
            );
            assert!(parse(&json).is_err(), "{evidence}");
        }
    }

    #[test]
    fn unknown_fields_are_refused_everywhere_without_quoting_them() {
        for json in [
            r#"{"summary": "s", "verdict": "done"}"#,
            r#"{"summary": "s", "acceptance": [{"id": "AC-1", "evidence": {"test": "t"}, "x": 1}]}"#,
            r#"{"summary": "s", "acceptance": [{"id": "AC-1", "evidence": {"test": "t", "cmd": "sh"}}]}"#,
            r#"{"summary": "s", "follow_ups": [{"title": "t", "why": "w", "estimated_lines": 1, "related": true, "command": "x"}]}"#,
            r#"{"summary": "s", "escalation": {"kind": "action", "run": "rm -rf /"}}"#,
        ] {
            let err = parse(json).expect_err(json).to_string();
            assert!(!err.contains("rm -rf"), "{err}");
        }
    }

    #[test]
    fn wrong_types_and_bad_json_are_invalid() {
        for json in [
            "",
            "[]",
            "{",
            r#"{"summary": 1}"#,
            r#"{"summary": "s", "follow_ups": [{"title": "t", "why": "w", "estimated_lines": -1, "related": true}]}"#,
            r#"{"summary": "s", "escalation": {"kind": "shout"}}"#,
            r#"{"summary": "s"} {"summary": "again"}"#,
        ] {
            assert!(
                matches!(parse(json), Err(ReportError::Invalid(_))),
                "{json}"
            );
        }
        assert_eq!(parse_report(b"\xff\xfe"), Err(ReportError::NotUtf8));
    }

    #[test]
    fn ids_files_and_symbols_are_restricted() {
        for (id, evidence) in [
            ("AC 1", r#"{"test": "t"}"#),
            ("", r#"{"test": "t"}"#),
            ("AC-1", r#"{"file": "/etc/passwd", "symbol": "root"}"#),
            ("AC-1", r#"{"file": "../x", "symbol": "abc"}"#),
            ("AC-1", r#"{"file": "src/", "symbol": "abc"}"#),
            ("AC-1", r#"{"file": "src/a.rs", "symbol": "a"}"#),
            ("AC-1", r#"{"file": "src/a.rs", "symbol": "fn x"}"#),
            ("AC-1", r#"{"file": "src/a.rs", "symbol": "::"}"#),
            ("AC-1", r#"{"test": "a\nb"}"#),
        ] {
            let json = format!(
                r#"{{"summary": "s", "acceptance": [{{"id": {}, "evidence": {evidence}}}]}}"#,
                serde_json::to_string(id).expect("json")
            );
            assert!(parse(&json).is_err(), "{id} {evidence}");
        }
    }

    #[test]
    fn duplicate_check_ids_are_invalid() {
        let json = r#"{"summary": "s", "acceptance": [
            {"id": "AC-1", "evidence": {"test": "a"}},
            {"id": "AC-1", "evidence": {"test": "b"}}]}"#;
        assert!(parse(json).is_err());
    }

    #[test]
    fn oversized_fields_and_lists_and_control_characters_are_invalid() {
        let long = "x".repeat(MAX_SUMMARY_BYTES + 1);
        assert!(parse(&serde_json::json!({"summary": long}).to_string()).is_err());
        let many: Vec<_> = (0..=MAX_ACCEPTANCE)
            .map(|i| serde_json::json!({"id": format!("AC-{i}"), "evidence": {"test": "t"}}))
            .collect();
        assert!(
            parse(&serde_json::json!({"summary": "s", "acceptance": many}).to_string()).is_err()
        );
        assert!(parse(&serde_json::json!({"summary": "a\u{1b}[2J"}).to_string()).is_err());
        let steps: Vec<String> = (0..=MAX_ITEMS).map(|i| i.to_string()).collect();
        assert!(
            parse(&serde_json::json!({"summary": "s", "escalation": {"steps": steps}}).to_string())
                .is_err()
        );
    }
}
