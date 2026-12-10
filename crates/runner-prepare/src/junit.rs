//! JUnit XML from the gate, parsed into passed, failed and skipped test ids.
//!
//! The file is written by repo code running as the slot user, so it is untrusted:
//!
//! - [`read_junit`] opens it relative to the worktree one component at a time with `O_NOFOLLOW`,
//!   so neither the file nor any directory on its path can be a symlink to a runner file; it
//!   reads only a regular file (`O_NONBLOCK`, then a type check: a FIFO can't hang the runner)
//!   and at most [`MAX_JUNIT_BYTES`].
//! - [`parse_junit`] never resolves a DTD or an external entity (quick-xml doesn't), refuses
//!   undefined entity references, and caps the number of test cases and the length of an id.
//!   quick-xml is 0.41 or later: earlier releases check duplicate attribute names in quadratic
//!   time (RUSTSEC-2026-0194).
//!
//! A test id is `classname::name` (just `name` when the classname is empty). A test case with a
//! `<failure>` or `<error>` child failed, one with `<skipped>` was skipped, and any other passed.
//! nextest's `flakyFailure`, `flakyError`, `rerunFailure` and `rerunError` record earlier tries
//! and don't change the outcome. An id seen more than once takes the worst outcome (failed, then
//! skipped, then passed), so an id counts as passed only if every run of it passed: a skipped
//! test never counts as passed (RUN-6 AC-2).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::path::{Component, Path};

use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};
use rustix::fs::{FileType, Mode, OFlags};

/// The largest JUnit file read, in bytes.
pub const MAX_JUNIT_BYTES: u64 = 32 << 20;
/// The most test cases one file may hold.
pub const MAX_TEST_CASES: usize = 500_000;
/// The longest test id accepted, in bytes.
pub const MAX_TEST_ID_BYTES: usize = 4096;

/// How one test ended. Ordered from best to worst, which is how duplicates combine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Passed,
    Skipped,
    Failed,
}

/// A gate run's test results, by test id.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
#[serde(transparent)]
pub struct TestResults {
    tests: BTreeMap<String, Outcome>,
}

impl TestResults {
    fn record(&mut self, id: String, outcome: Outcome) {
        let entry = self.tests.entry(id).or_insert(outcome);
        *entry = (*entry).max(outcome);
    }

    /// Every test id with its outcome.
    pub fn outcomes(&self) -> &BTreeMap<String, Outcome> {
        &self.tests
    }

    /// The outcome of one test, if it ran.
    pub fn outcome(&self, id: &str) -> Option<Outcome> {
        self.tests.get(id).copied()
    }

    fn ids(&self, outcome: Outcome) -> BTreeSet<String> {
        self.tests
            .iter()
            .filter(|(_, o)| **o == outcome)
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// Ids that passed (never a skipped one).
    pub fn passed(&self) -> BTreeSet<String> {
        self.ids(Outcome::Passed)
    }

    /// Ids that failed or errored.
    pub fn failed(&self) -> BTreeSet<String> {
        self.ids(Outcome::Failed)
    }

    /// Ids that were skipped.
    pub fn skipped(&self) -> BTreeSet<String> {
        self.ids(Outcome::Skipped)
    }

    /// How many distinct test ids there are.
    pub fn len(&self) -> usize {
        self.tests.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tests.is_empty()
    }
}

/// Why a JUnit file was refused. The message never quotes the file's contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JunitError {
    /// No file at the path.
    Missing,
    /// It can't be read safely or at all (a symlink, not a regular file, too large, I/O).
    Unreadable(String),
    /// It is not JUnit XML this parser accepts.
    Invalid(String),
}

impl std::fmt::Display for JunitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing => f.write_str("no file was written"),
            Self::Unreadable(why) => write!(f, "cannot be read: {why}"),
            Self::Invalid(why) => write!(f, "is not valid JUnit XML: {why}"),
        }
    }
}

/// Reads `relative` under `root` without following any symlink, as described in the module
/// docs. `relative` must have only normal components (runner-config already refuses `..` and
/// absolute paths; this checks again).
pub fn read_junit(root: &Path, relative: &Path) -> Result<Vec<u8>, JunitError> {
    let mut parts: Vec<&OsStr> = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(part) => parts.push(part),
            Component::CurDir => {}
            _ => {
                return Err(JunitError::Unreadable(
                    "the path must be relative with no `..`".to_owned(),
                ));
            }
        }
    }
    let Some((file, dirs)) = parts.split_last() else {
        return Err(JunitError::Unreadable("the path is empty".to_owned()));
    };
    let unreadable =
        |e: rustix::io::Errno| JunitError::Unreadable(std::io::Error::from(e).to_string());
    let not_found = |e: rustix::io::Errno| {
        if e == rustix::io::Errno::NOENT {
            JunitError::Missing
        } else if e == rustix::io::Errno::LOOP || e == rustix::io::Errno::NOTDIR {
            JunitError::Unreadable("a symlink or non-directory is on its path".to_owned())
        } else {
            unreadable(e)
        }
    };
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut dir: OwnedFd = rustix::fs::open(root, dir_flags, Mode::empty()).map_err(unreadable)?;
    for part in dirs {
        dir = rustix::fs::openat(&dir, *part, dir_flags, Mode::empty()).map_err(not_found)?;
    }
    let fd = rustix::fs::openat(
        &dir,
        *file,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(not_found)?;
    let stat = rustix::fs::fstat(&fd).map_err(unreadable)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(JunitError::Unreadable("not a regular file".to_owned()));
    }
    let mut bytes = Vec::new();
    std::fs::File::from(fd)
        .take(MAX_JUNIT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| JunitError::Unreadable(e.to_string()))?;
    if bytes.len() as u64 > MAX_JUNIT_BYTES {
        return Err(JunitError::Unreadable(format!(
            "larger than {MAX_JUNIT_BYTES} bytes"
        )));
    }
    Ok(bytes)
}

/// Parses JUnit XML, as described in the module docs.
pub fn parse_junit(bytes: &[u8]) -> Result<TestResults, JunitError> {
    let text =
        std::str::from_utf8(bytes).map_err(|_| JunitError::Invalid("not UTF-8".to_owned()))?;
    let invalid = |why: String| JunitError::Invalid(why);
    let mut reader = Reader::from_str(text);
    reader.config_mut().check_end_names = true;
    let mut results = TestResults::default();
    let mut cases = 0usize;
    // The open test case: its id and its outcome so far.
    let mut open: Option<(String, Outcome)> = None;
    // Elements open inside the current test case, so a nested `<testcase>` is caught.
    let mut depth_in_case = 0usize;
    let mut saw_root = false;
    // Elements open at all, so a truncated document or a second root is caught.
    let mut depth = 0usize;
    loop {
        // quick-xml's messages can quote names from the file; only the position is kept.
        let event = reader.read_event().map_err(|_| {
            invalid(format!(
                "malformed XML near byte {}",
                reader.buffer_position()
            ))
        })?;
        match event {
            Event::Start(ref e) | Event::Empty(ref e) => {
                let empty = matches!(event, Event::Empty(_));
                let name = e.local_name();
                let name = name.as_ref();
                if depth == 0 && saw_root {
                    return Err(invalid("more than one root element".to_owned()));
                }
                if !empty {
                    depth += 1;
                }
                if !saw_root {
                    if name != b"testsuites" && name != b"testsuite" {
                        return Err(invalid(
                            "the root element must be <testsuites> or <testsuite>".to_owned(),
                        ));
                    }
                    saw_root = true;
                }
                if let Some((_, outcome)) = open.as_mut() {
                    if name == b"testcase" {
                        return Err(invalid("a <testcase> inside a <testcase>".to_owned()));
                    }
                    // Only direct children of the test case decide its outcome.
                    if depth_in_case == 0 {
                        match name {
                            b"failure" | b"error" => *outcome = (*outcome).max(Outcome::Failed),
                            b"skipped" => *outcome = (*outcome).max(Outcome::Skipped),
                            _ => {}
                        }
                    }
                    if !empty {
                        depth_in_case += 1;
                    }
                } else if name == b"testcase" {
                    cases += 1;
                    if cases > MAX_TEST_CASES {
                        return Err(invalid(format!("more than {MAX_TEST_CASES} test cases")));
                    }
                    let id = test_id(e)?;
                    if empty {
                        results.record(id, Outcome::Passed);
                    } else {
                        open = Some((id, Outcome::Passed));
                        depth_in_case = 0;
                    }
                }
            }
            Event::End(ref e) => {
                depth = depth.saturating_sub(1);
                if open.is_some() {
                    if depth_in_case == 0 {
                        // The end of the test case itself (check_end_names matched it).
                        debug_assert_eq!(e.local_name().as_ref(), b"testcase");
                        if let Some((id, outcome)) = open.take() {
                            results.record(id, outcome);
                        }
                    } else {
                        depth_in_case -= 1;
                    }
                }
            }
            // Text, CDATA, comments, processing instructions and the DOCTYPE carry no results.
            // A DOCTYPE is never processed: its entities are not defined for the attributes
            // below, so a reference to one fails to unescape.
            Event::Eof => {
                // quick-xml doesn't report elements left open at the end: a truncated file
                // (a full disk, a reporter killed mid-write) must not read as fewer failures.
                if depth != 0 || open.is_some() {
                    return Err(invalid("the document ends inside an element".to_owned()));
                }
                break;
            }
            _ => {}
        }
    }
    if !saw_root {
        return Err(invalid("no <testsuites> or <testsuite> element".to_owned()));
    }
    Ok(results)
}

/// `classname::name`, or `name` when the classname is empty.
fn test_id(e: &BytesStart<'_>) -> Result<String, JunitError> {
    let mut name = None;
    let mut classname = None;
    for attr in e.attributes() {
        let attr = attr.map_err(|_| JunitError::Invalid("a malformed attribute".to_owned()))?;
        let value = || {
            // JUnit emitters write XML 1.0; the version only changes whitespace normalization.
            attr.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                .map(|v| v.into_owned())
                .map_err(|_| {
                    JunitError::Invalid("an attribute value that can't be unescaped".to_owned())
                })
        };
        match attr.key.local_name().as_ref() {
            b"name" => name = Some(value()?),
            b"classname" => classname = Some(value()?),
            _ => {}
        }
    }
    let name = name
        .filter(|n| !n.is_empty())
        .ok_or_else(|| JunitError::Invalid("a <testcase> without a name".to_owned()))?;
    let id = match classname.filter(|c| !c.is_empty()) {
        Some(class) => format!("{class}::{name}"),
        None => name,
    };
    if id.len() > MAX_TEST_ID_BYTES {
        return Err(JunitError::Invalid(format!(
            "a test id longer than {MAX_TEST_ID_BYTES} bytes"
        )));
    }
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    fn set(ids: &[&str]) -> BTreeSet<String> {
        ids.iter().map(|s| (*s).to_owned()).collect()
    }

    const NEXTEST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="nextest-run" tests="6" failures="2" errors="1">
  <testsuite name="crate::bin" tests="6">
    <testcase name="ok" classname="crate::bin" time="0.01"/>
    <testcase name="ok_with_output" classname="crate::bin"><system-out>fine</system-out></testcase>
    <testcase name="fails" classname="crate::bin"><failure type="test failure">boom</failure></testcase>
    <testcase name="errors" classname="crate::bin"><error message="x"/></testcase>
    <testcase name="skipped" classname="crate::bin"><skipped/></testcase>
    <testcase name="flaky" classname="crate::bin"><flakyFailure>first try</flakyFailure></testcase>
    <testcase name="rerun_then_fail" classname="crate::bin"><rerunFailure/><failure/></testcase>
    <testcase name="no_class" classname=""/>
  </testsuite>
</testsuites>"#;

    // AC-2: passed, failed and skipped ids, and a skipped test is never passed.
    #[test]
    fn ac2_results_split_into_passed_failed_and_skipped() {
        let r = parse_junit(NEXTEST.as_bytes()).expect("parse");
        assert_eq!(
            r.passed(),
            set(&[
                "crate::bin::ok",
                "crate::bin::ok_with_output",
                "crate::bin::flaky",
                "no_class"
            ])
        );
        assert_eq!(
            r.failed(),
            set(&[
                "crate::bin::fails",
                "crate::bin::errors",
                "crate::bin::rerun_then_fail"
            ])
        );
        assert_eq!(r.skipped(), set(&["crate::bin::skipped"]));
        assert!(!r.passed().contains("crate::bin::skipped"));
        assert_eq!(r.outcome("crate::bin::skipped"), Some(Outcome::Skipped));
        assert_eq!(r.len(), 8);
    }

    #[test]
    fn ac2_a_duplicate_id_takes_its_worst_outcome() {
        let xml = r#"<testsuites>
          <testsuite name="a"><testcase name="t"/><testcase name="u"/><testcase name="v"><skipped/></testcase></testsuite>
          <testsuite name="b"><testcase name="t"><skipped/></testcase><testcase name="u"><failure/></testcase><testcase name="v"/></testsuite>
        </testsuites>"#;
        let r = parse_junit(xml.as_bytes()).expect("parse");
        assert_eq!(r.outcome("t"), Some(Outcome::Skipped));
        assert_eq!(r.outcome("u"), Some(Outcome::Failed));
        assert_eq!(r.outcome("v"), Some(Outcome::Skipped));
        assert!(r.passed().is_empty());
    }

    #[test]
    fn a_single_testsuite_root_and_escaped_names_parse() {
        let xml = r#"<testsuite name="s"><testcase classname="m" name="a &lt;b&gt; &amp; &#99;"/></testsuite>"#;
        let r = parse_junit(xml.as_bytes()).expect("parse");
        assert_eq!(r.passed(), set(&["m::a <b> & c"]));
    }

    #[test]
    fn only_direct_children_decide_an_outcome() {
        let xml = r#"<testsuite><testcase name="t"><system-out><failure/></system-out></testcase></testsuite>"#;
        // `<failure>` nested in output is text-like noise, not the test's result.
        let r = parse_junit(xml.as_bytes()).expect("parse");
        assert_eq!(r.outcome("t"), Some(Outcome::Passed));
    }

    #[test]
    fn malformed_or_hostile_xml_is_refused() {
        let cases = [
            "",
            "not xml",
            "<html/>",
            "<testsuite><testcase name=\"a\"></testsuite>",
            "<testsuite><testcase name=\"a\"><failure/>",
            "<testsuite><testcase name=\"a\"/><testcase name=\"b\"><failure>",
            "<testsuite>",
            "<testsuite/><other/>",
            "<testsuite/><testsuite><testcase name=\"x\"><failure/></testcase></testsuite>",
            "<testsuite><testcase/></testsuite>",
            "<testsuite><testcase name=\"\"/></testsuite>",
            "<testsuite><testcase name=\"a\"><testcase name=\"b\"/></testcase></testsuite>",
            "<!DOCTYPE t [<!ENTITY x \"boom\">]><testsuite><testcase name=\"&x;\"/></testsuite>",
            "<!DOCTYPE t [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><testsuite><testcase name=\"&x;\"/></testsuite>",
        ];
        for xml in cases {
            assert!(
                matches!(parse_junit(xml.as_bytes()), Err(JunitError::Invalid(_))),
                "{xml:?}"
            );
        }
        assert!(matches!(
            parse_junit(&[0xff, 0xfe]),
            Err(JunitError::Invalid(_))
        ));
    }

    #[test]
    fn limits_are_enforced() {
        let long = "a".repeat(MAX_TEST_ID_BYTES + 1);
        let xml = format!("<testsuite><testcase name=\"{long}\"/></testsuite>");
        assert!(parse_junit(xml.as_bytes()).is_err());

        let mut xml = String::from("<testsuite>");
        for i in 0..=MAX_TEST_CASES {
            xml.push_str(&format!("<testcase name=\"t{i}\"/>"));
        }
        xml.push_str("</testsuite>");
        let err = parse_junit(xml.as_bytes()).expect_err("too many");
        assert!(err.to_string().contains("test cases"), "{err}");
    }

    #[test]
    fn read_junit_reads_a_regular_file() {
        let tmp = tempfile::tempdir().expect("tmp");
        fs::create_dir_all(tmp.path().join("target/nextest")).expect("dirs");
        fs::write(tmp.path().join("target/nextest/junit.xml"), "<testsuite/>").expect("write");
        let bytes = read_junit(tmp.path(), Path::new("./target/nextest/junit.xml")).expect("read");
        assert_eq!(bytes, b"<testsuite/>");
        assert_eq!(
            read_junit(tmp.path(), Path::new("target/nextest/other.xml")),
            Err(JunitError::Missing)
        );
    }

    #[test]
    fn read_junit_refuses_symlinks_anywhere_on_the_path() {
        let outside = tempfile::tempdir().expect("outside");
        fs::write(outside.path().join("secret.xml"), "<testsuite/>").expect("secret");
        let tmp = tempfile::tempdir().expect("tmp");
        // The file itself is a symlink.
        symlink(
            outside.path().join("secret.xml"),
            tmp.path().join("junit.xml"),
        )
        .expect("link");
        assert!(matches!(
            read_junit(tmp.path(), Path::new("junit.xml")),
            Err(JunitError::Unreadable(_))
        ));
        // A directory on the path is a symlink.
        symlink(outside.path(), tmp.path().join("target")).expect("dir link");
        assert!(matches!(
            read_junit(tmp.path(), Path::new("target/secret.xml")),
            Err(JunitError::Unreadable(_))
        ));
        // `..` and absolute paths are refused outright.
        assert!(read_junit(tmp.path(), Path::new("../x.xml")).is_err());
        assert!(read_junit(tmp.path(), Path::new("/etc/passwd")).is_err());
    }

    #[test]
    fn read_junit_refuses_fifos_without_blocking_and_caps_size() {
        let tmp = tempfile::tempdir().expect("tmp");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            tmp.path().join("fifo.xml"),
            FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .expect("mkfifo");
        assert!(matches!(
            read_junit(tmp.path(), Path::new("fifo.xml")),
            Err(JunitError::Unreadable(_))
        ));
        let big = fs::File::create(tmp.path().join("big.xml")).expect("big");
        big.set_len(MAX_JUNIT_BYTES + 1).expect("set_len");
        let err = read_junit(tmp.path(), Path::new("big.xml")).expect_err("too big");
        assert!(err.to_string().contains("larger than"), "{err}");
    }
}
