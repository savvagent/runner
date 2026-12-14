//! The PR's title and body, and the evidence the runner records.
//!
//! The issue's title and the agent's summary and evidence names are untrusted. Where they go to
//! GitHub they are redacted ([`outbound`]), `#`, `@` and `://` are replaced by look-alikes so the
//! text can't close or link an issue or mention anyone (a person's squash merge can carry the body
//! into a commit message on the trunk, where GitHub acts on those too), and the summary sits in a fenced
//! block longer than any backtick run inside it, under the "agent-written" header. (`GH-123` is
//! defanged too.) A runner merge (`merge = auto`) writes its own commit message, so the body
//! never reaches the trunk's history from the runner. The body
//! starts `Refs <issue>` and never has a closing keyword: Tracker closes the issue.

use savvagent_run_store::Run;
use savvagent_runner_mcp::tower::{Evidence, EvidenceKind};
use savvagent_runner_verify::evidence::Proof;
use savvagent_runner_verify::triage::{AGENT_WRITTEN, outbound};

/// The longest PR title, in characters, before the issue key.
const MAX_TITLE_CHARS: usize = 120;
/// The longest PR body, in characters (GitHub's limit is 65,536).
pub const MAX_BODY_CHARS: usize = 60_000;
/// The longest proof shown in a table cell, in characters.
const MAX_CELL_CHARS: usize = 200;

/// Untrusted text with `#`, `@` and `://` replaced by look-alikes (fullwidth `＃` and `＠`, and
/// `:⁄⁄` with fraction slashes), so GitHub finds no issue reference, mention or link in it.
pub fn neutralize(text: &str) -> String {
    let text = text
        .replace("://", ":\u{2044}\u{2044}")
        .replace('#', "\u{FF03}")
        .replace('@', "\u{FF20}");
    // `GH-123` is an issue reference too: its hyphen becomes a non-breaking one.
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    for (i, &c) in chars.iter().enumerate() {
        let gh_ref = c == '-'
            && i >= 2
            && chars[i - 2].eq_ignore_ascii_case(&'g')
            && chars[i - 1].eq_ignore_ascii_case(&'h')
            && chars.get(i + 1).is_some_and(char::is_ascii_digit);
        out.push(if gh_ref { '\u{2011}' } else { c });
    }
    out
}

/// One line of untrusted text, at most `max` characters.
fn one_line(text: &str, max: usize) -> String {
    let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    line.chars().take(max).collect()
}

/// The PR title: the issue's title (redacted, neutralized, one line) and its key.
pub fn pr_title(run: &Run, key: &str, issue_title: &str) -> String {
    let title = one_line(&neutralize(&outbound(run, issue_title)), MAX_TITLE_CHARS);
    if title.is_empty() {
        format!("Deliver {key}")
    } else {
        format!("{title} ({key})")
    }
}

/// How a check was proved, in the runner's words with the untrusted names in code spans.
pub fn describe_proof(run: &Run, proof: &Proof) -> String {
    match proof {
        Proof::Test(id) => format!("test {} passed in the quick gate", cell(run, id)),
        Proof::Tests(ids) => {
            let ids: Vec<String> = ids.iter().map(|id| cell(run, id)).collect();
            format!("tests {} all passed in the quick gate", ids.join(", "))
        }
        Proof::Command(name) => format!(
            "the runner ran the `[evidence.commands]` entry {} and it succeeded",
            cell(run, name)
        ),
        Proof::Symbol { file, symbol } => format!(
            "{} is on a line the change adds to {}",
            cell(run, symbol),
            cell(run, file.as_str())
        ),
    }
}

/// Untrusted text for a table cell: one line, no `|` or backtick, in a code span.
fn cell(run: &Run, text: &str) -> String {
    let text = one_line(&neutralize(&outbound(run, text)), MAX_CELL_CHARS)
        .replace('|', "/")
        .replace('`', "'");
    format!("`{text}`")
}

/// A fence of backticks longer than any run of backticks in `text` (at least three).
fn fence(text: &str) -> String {
    let mut longest = 0;
    let mut run = 0;
    for c in text.chars() {
        if c == '`' {
            run += 1;
            longest = longest.max(run);
        } else {
            run = 0;
        }
    }
    "`".repeat((longest + 1).max(3))
}

/// What the PR body is built from.
#[derive(Debug, Clone, Copy)]
pub struct BodyParts<'a> {
    pub key: &'a str,
    pub job: &'a str,
    /// The agent's summary, raw.
    pub summary: &'a str,
    pub checks: &'a [(String, Proof)],
    /// The pushed commit.
    pub commit: &'a str,
}

/// The PR body, at most [`MAX_BODY_CHARS`]: `Refs <key>`, the agent's summary, the evidence
/// table and where the run record is.
pub fn pr_body(run: &Run, parts: &BodyParts<'_>) -> String {
    let mut table = String::from("| Check | How the runner proved it |\n|---|---|\n");
    for (id, proof) in parts.checks {
        table.push_str(&format!(
            "| {} | {} |\n",
            cell(run, id),
            describe_proof(run, proof)
        ));
    }
    let tail = format!(
        "\n## Evidence\n\n{table}\nCommit `{}`. The runner runs `gate.full` on this commit after \
         the push and records the result on {} with the mapping above.\n\nRun record: \
         `savvagent-runner show {}` on the runner's host.\n",
        parts.commit, parts.key, parts.job
    );
    let head = format!("Refs {}\n\n## Summary\n\n{AGENT_WRITTEN}\n\n", parts.key);
    let room = MAX_BODY_CHARS
        .saturating_sub(head.chars().count() + tail.chars().count())
        .saturating_sub(64);
    let mut summary: String = neutralize(&outbound(run, parts.summary));
    if summary.chars().count() > room {
        summary = summary.chars().take(room).collect();
        summary.push_str("\n[cut by the runner]");
    }
    let fence = fence(&summary);
    format!("{head}{fence}text\n{summary}\n{fence}\n{tail}")
}

/// The `record_evidence` note for one check: how it was proved, on which commit, and that the
/// full gate passed there, with the PR's URL.
pub fn check_evidence(
    run: &Run,
    check: &str,
    proof: &Proof,
    commit: &str,
    gate: &str,
    pr_url: &str,
) -> Evidence {
    Evidence {
        check: check.to_owned(),
        kind: EvidenceKind::Note,
        sha: None,
        text: format!(
            "savvagent-runner: {}; on commit {commit} the full gate (`{}`) passed.",
            describe_proof(run, proof),
            one_line(&outbound(run, gate), MAX_CELL_CHARS).replace('`', "'")
        ),
        url: Some(pr_url.to_owned()),
        ci_context: None,
        ci_state: None,
        repo: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn neutralize_defangs_references_mentions_and_urls() {
        let text = neutralize(
            "Fixes #12, closes owner/repo#3, cc @alice, https://github.com/o/r/issues/1",
        );
        assert!(!text.contains('#'), "{text}");
        assert!(!text.contains('@'), "{text}");
        assert!(!text.contains("://"), "{text}");
    }

    #[test]
    fn a_fence_outgrows_the_text_inside() {
        assert_eq!(fence("plain"), "```");
        assert_eq!(fence("a ```` b"), "`````");
    }

    #[test]
    fn one_line_collapses_and_caps() {
        assert_eq!(one_line("a\n b\tc", 10), "a b c");
        assert_eq!(one_line("abcdef", 3), "abc");
    }
}
