//! Acceptance evidence (design §6.6.3): every check of the issue needs evidence the runner can
//! confirm itself. The agent's word is never enough.

use std::collections::BTreeMap;

use savvagent_runner_prepare::{Outcome, TestResults};
use savvagent_runner_supervisor::RepoPath;

use crate::report::{Acceptance, Evidence};
use crate::tree::Diff;

/// How a check was proved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Proof {
    /// The test passed in this verify's gate run.
    Test(String),
    /// Every one of these tests (two or more, named together) passed in this verify's gate run.
    Tests(Vec<String>),
    /// The runner ran the named `[evidence.commands]` entry and it exited 0.
    Command(String),
    /// The file changed and the symbol is on a line the change adds to it.
    Symbol { file: RepoPath, symbol: String },
}

/// Why a check's evidence was not accepted, in the runner's words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unverified {
    /// The report gives no evidence for the check.
    NoEvidence,
    /// The quick gate writes no JUnit, so no test id can be confirmed.
    NoTestResults,
    /// The test did not run in the gate.
    TestNotRun,
    /// The test was skipped.
    TestSkipped,
    /// The test failed.
    TestFailed,
    /// No `[evidence.commands]` entry has that name.
    UnknownCommand,
    /// The command did not exit 0.
    CommandFailed,
    /// The file is not part of the change.
    FileNotChanged,
    /// The symbol is not on any line the change adds to the file.
    SymbolNotAdded,
}

impl Unverified {
    pub fn describe(self) -> &'static str {
        match self {
            Self::NoEvidence => "your report gives no evidence for it",
            Self::NoTestResults => {
                "this repository's quick gate writes no JUnit, so a test id can't be confirmed"
            }
            Self::TestNotRun => "the test you named did not run in the gate",
            Self::TestSkipped => "the test you named was skipped (a skipped test proves nothing)",
            Self::TestFailed => "the test you named failed",
            Self::UnknownCommand => "the command you named is not in [evidence.commands]",
            Self::CommandFailed => "the runner ran the command you named and it did not succeed",
            Self::FileNotChanged => "the file you named is not part of your change",
            Self::SymbolNotAdded => {
                "the symbol you named is not on any line your change adds to that file"
            }
        }
    }
}

/// One check's result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckResult {
    pub id: String,
    pub outcome: Result<Proof, Unverified>,
}

/// What the runner itself established, for [`check_evidence`].
pub struct Established<'a> {
    /// This verify's gate results, when the gate writes JUnit.
    pub tests: Option<&'a TestResults>,
    /// Each named command the runner ran: whether it exited 0. A name missing here is not an
    /// `[evidence.commands]` entry.
    pub commands: &'a BTreeMap<String, bool>,
    /// The change from the base commit.
    pub diff: &'a Diff,
    /// The lines the change adds, for each file a symbol was claimed in.
    pub added: &'a BTreeMap<RepoPath, Vec<String>>,
}

/// Checks the report's evidence for each of the issue's `checks`, in order. Report entries for
/// ids the issue doesn't have are ignored.
pub fn check_evidence(
    checks: &[String],
    report: &[Acceptance],
    known: &Established<'_>,
) -> Vec<CheckResult> {
    checks
        .iter()
        .map(|id| {
            let outcome = match report.iter().find(|a| &a.id == id) {
                None => Err(Unverified::NoEvidence),
                Some(entry) => prove(&entry.evidence, known),
            };
            CheckResult {
                id: id.clone(),
                outcome,
            }
        })
        .collect()
}

fn prove(evidence: &Evidence, known: &Established<'_>) -> Result<Proof, Unverified> {
    match evidence {
        Evidence::Test(named) => {
            let tests = known.tests.ok_or(Unverified::NoTestResults)?;
            // The whole text first: a gate's JUnit id may itself contain the separator.
            let whole = named.trim();
            if let Some((id, outcome)) = find_test(tests, whole) {
                return match outcome {
                    Outcome::Passed => Ok(Proof::Test(id)),
                    Outcome::Skipped => Err(Unverified::TestSkipped),
                    Outcome::Failed => Err(Unverified::TestFailed),
                };
            }
            let mut proved = Vec::new();
            for id in whole.split(TEST_ID_SEPARATOR).map(str::trim) {
                if id.is_empty() {
                    continue;
                }
                let (id, outcome) = find_test(tests, id).ok_or(Unverified::TestNotRun)?;
                match outcome {
                    Outcome::Passed => proved.push(id),
                    Outcome::Skipped => return Err(Unverified::TestSkipped),
                    Outcome::Failed => return Err(Unverified::TestFailed),
                }
            }
            match proved.len() {
                0 => Err(Unverified::TestNotRun),
                1 => Ok(Proof::Test(proved.remove(0))),
                _ => Ok(Proof::Tests(proved)),
            }
        }
        Evidence::Command(name) => match known.commands.get(name) {
            None => Err(Unverified::UnknownCommand),
            Some(false) => Err(Unverified::CommandFailed),
            Some(true) => Ok(Proof::Command(name.clone())),
        },
        Evidence::Symbol { file, symbol } => {
            if !known.diff.files.contains_key(file) {
                return Err(Unverified::FileNotChanged);
            }
            let added = known.added.get(file).map(Vec::as_slice).unwrap_or(&[]);
            if added.iter().any(|line| has_word(line, symbol)) {
                Ok(Proof::Symbol {
                    file: file.clone(),
                    symbol: symbol.clone(),
                })
            } else {
                Err(Unverified::SymbolNotAdded)
            }
        }
    }
}

/// What joins several test ids in one piece of test evidence: every one must pass.
pub const TEST_ID_SEPARATOR: char = ';';

/// The gate's result for test `id`, with the id as the gate's JUnit names it: `id` itself, or
/// written the way cargo-nextest prints a test (`<binary id> <test path>`, one space), the JUnit
/// id `<binary id>::<test path>`.
fn find_test(tests: &TestResults, id: &str) -> Option<(String, Outcome)> {
    if let Some(outcome) = tests.outcome(id) {
        return Some((id.to_owned(), outcome));
    }
    let (binary, test) = id.split_once(' ')?;
    if binary.is_empty() || test.is_empty() || test.contains(char::is_whitespace) {
        return None;
    }
    let junit = format!("{binary}::{test}");
    tests.outcome(&junit).map(|outcome| (junit, outcome))
}

/// Whether `word` occurs in `line` with no identifier character right before or after it.
pub fn has_word(line: &str, word: &str) -> bool {
    let ident = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
    line.match_indices(word).any(|(at, _)| {
        !ident(line[..at].chars().next_back()) && !ident(line[at + word.len()..].chars().next())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::FileDiff;
    use savvagent_runner_prepare::parse_junit;

    fn path(p: &str) -> RepoPath {
        RepoPath::parse(p).expect("path")
    }

    fn entry(id: &str, evidence: Evidence) -> Acceptance {
        Acceptance {
            id: id.to_owned(),
            evidence,
        }
    }

    #[test]
    fn whole_words_only() {
        assert!(has_word("pub fn verify_report() {", "verify_report"));
        assert!(has_word("x = Verifier::new();", "Verifier::new"));
        assert!(!has_word("pub fn verify_reports() {", "verify_report"));
        assert!(!has_word("fn preverify_report()", "verify_report"));
        assert!(!has_word("", "x1"));
    }

    #[test]
    fn each_form_is_accepted_only_under_its_rule() {
        let tests = parse_junit(
            br#"<testsuite><testcase name="ok"/><testcase name="skip"><skipped/></testcase><testcase name="bad"><failure/></testcase></testsuite>"#,
        )
        .expect("junit");
        let commands = BTreeMap::from([("db".to_owned(), true), ("lint".to_owned(), false)]);
        let diff = Diff {
            files: BTreeMap::from([(path("src/lib.rs"), FileDiff { lines: 2 })]),
        };
        let added = BTreeMap::from([(path("src/lib.rs"), vec!["pub fn shiny() {}".to_owned()])]);
        let known = Established {
            tests: Some(&tests),
            commands: &commands,
            diff: &diff,
            added: &added,
        };
        let sym = |file: &str, symbol: &str| Evidence::Symbol {
            file: path(file),
            symbol: symbol.to_owned(),
        };
        let cases = [
            (Evidence::Test("ok".into()), Ok(Proof::Test("ok".into()))),
            (Evidence::Test("skip".into()), Err(Unverified::TestSkipped)),
            (Evidence::Test("bad".into()), Err(Unverified::TestFailed)),
            (Evidence::Test("nope".into()), Err(Unverified::TestNotRun)),
            (
                Evidence::Command("db".into()),
                Ok(Proof::Command("db".into())),
            ),
            (
                Evidence::Command("lint".into()),
                Err(Unverified::CommandFailed),
            ),
            (
                Evidence::Command("x".into()),
                Err(Unverified::UnknownCommand),
            ),
            (
                sym("src/lib.rs", "shiny"),
                Ok(Proof::Symbol {
                    file: path("src/lib.rs"),
                    symbol: "shiny".into(),
                }),
            ),
            (sym("src/lib.rs", "shin"), Err(Unverified::SymbolNotAdded)),
            (
                sym("src/other.rs", "shiny"),
                Err(Unverified::FileNotChanged),
            ),
        ];
        for (evidence, want) in cases {
            let report = [entry("AC-1", evidence.clone())];
            let got = check_evidence(&["AC-1".to_owned()], &report, &known);
            assert_eq!(got[0].outcome, want, "{evidence:?}");
        }
        // RUN-62: nextest's printed form names the same tests.
        let nextest = parse_junit(
            br#"<testsuite><testcase classname="pkg::e2e" name="works"/><testcase classname="pkg::e2e" name="skips"><skipped/></testcase><testcase classname="pkg" name="m::tests::fails"><failure/></testcase><testcase classname="pkg" name="m::tests::passes"/><testcase name="param[a;b]"/><testcase name="spaced name"/><testcase classname="spaced" name="name"><failure/></testcase></testsuite>"#,
        )
        .expect("junit");
        let known_nextest = Established {
            tests: Some(&nextest),
            ..known
        };
        let cases = [
            ("pkg::e2e::works", Ok(Proof::Test("pkg::e2e::works".into()))),
            ("pkg::e2e works", Ok(Proof::Test("pkg::e2e::works".into()))),
            (
                " pkg::e2e works ",
                Ok(Proof::Test("pkg::e2e::works".into())),
            ),
            ("pkg::e2e skips", Err(Unverified::TestSkipped)),
            ("pkg m::tests::fails", Err(Unverified::TestFailed)),
            ("pkg::e2e nope", Err(Unverified::TestNotRun)),
            ("pkg::e2e  works", Err(Unverified::TestNotRun)),
            ("pkg::e2e works now", Err(Unverified::TestNotRun)),
            ("works", Err(Unverified::TestNotRun)),
            // Several tests: every one must pass, and the first that doesn't says why.
            (
                "pkg::e2e works; pkg m::tests::passes",
                Ok(Proof::Tests(vec![
                    "pkg::e2e::works".into(),
                    "pkg::m::tests::passes".into(),
                ])),
            ),
            // A JUnit id that holds the separator or a space is matched whole, as written.
            ("param[a;b]", Ok(Proof::Test("param[a;b]".into()))),
            ("spaced name", Ok(Proof::Test("spaced name".into()))),
            ("pkg::e2e works; pkg::e2e nope", Err(Unverified::TestNotRun)),
            (
                "pkg::e2e works;pkg::e2e skips",
                Err(Unverified::TestSkipped),
            ),
            (
                "pkg m::tests::fails; pkg::e2e works",
                Err(Unverified::TestFailed),
            ),
            ("pkg::e2e works;", Ok(Proof::Test("pkg::e2e::works".into()))),
            (" ; ", Err(Unverified::TestNotRun)),
            ("", Err(Unverified::TestNotRun)),
        ];
        for (named, want) in cases {
            let report = [entry("AC-1", Evidence::Test(named.into()))];
            let got = check_evidence(&["AC-1".to_owned()], &report, &known_nextest);
            assert_eq!(got[0].outcome, want, "{named:?}");
        }
        // A missing entry, and an entry for an id the issue doesn't have.
        let report = [entry("AC-9", Evidence::Test("ok".into()))];
        let got = check_evidence(&["AC-1".to_owned()], &report, &known);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].outcome, Err(Unverified::NoEvidence));
        // No JUnit: no test id can be confirmed.
        let none = Established {
            tests: None,
            ..known
        };
        let report = [entry("AC-1", Evidence::Test("ok".into()))];
        assert_eq!(
            check_evidence(&["AC-1".to_owned()], &report, &none)[0].outcome,
            Err(Unverified::NoTestResults)
        );
    }
}
