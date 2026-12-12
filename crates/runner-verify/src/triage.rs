//! Report triage (design §6.7): which escalations may reach a person, and which follow-ups the
//! agent does now versus files.
//!
//! Text from the report that leaves the machine (an escalation's fields, a follow-up's title and
//! why) is the agent's: it is redacted with the run's redactor and stripped of invisible
//! formatting characters before it goes into a Tracker request.

use savvagent_run_store::Run;
use savvagent_runner_config::RunnerConfig;
use savvagent_runner_mcp::tower::{
    Check, Escalation, Hold, IssueSpec, IssueType, MAX_ACTION_TITLE_CHARS, NewIssue, Priority,
    clip_chars,
};

/// Tracker's bounds on a decision's options: 2 to 5 labels of at most 80 characters.
const MAX_OPTIONS: usize = 5;
const MAX_OPTION_CHARS: usize = 80;

use crate::report::{EscalationKind, FollowUp, ReportEscalation};

/// The `reason` prefixes design §6.7 gives escalations, so the console shows who acts:
/// `ACTION:` and `DECISION:`, or `ACTION FOR <who>:` and `DECISION FOR <who>:` when the
/// repository's `policy.escalate_to` names someone. Nobody is named by default: the runner is
/// public code, and who acts is the repository's to say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prefixes {
    pub action: String,
    pub decision: String,
}

impl Prefixes {
    pub fn from_config(config: &RunnerConfig) -> Self {
        match &config.policy.escalate_to {
            Some(who) => Self {
                action: format!("ACTION FOR {who}:"),
                decision: format!("DECISION FOR {who}:"),
            },
            None => Self::default(),
        }
    }
}

impl Default for Prefixes {
    fn default() -> Self {
        Self {
            action: "ACTION:".to_owned(),
            decision: "DECISION:".to_owned(),
        }
    }
}

/// Why an escalation is not allowed, in the runner's words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disallowed {
    /// The reason is missing or not one of `policy.human_only`.
    Reason,
    /// A field the escalation's kind needs is missing or empty.
    Missing(&'static str),
}

impl Disallowed {
    pub fn describe(self) -> String {
        match self {
            Self::Reason => "its reason is not one of the reasons you may stop for".to_owned(),
            Self::Missing(field) => format!("it has no `{field}`, which a person needs to act"),
        }
    }
}

/// Checks an escalation against `human_only` and the fields its kind needs: `title` and `why`
/// always; `steps` and `check` for an action; at least two `options` for a decision; `cost` when
/// the reason is `recurring_cost`.
pub fn check_escalation(e: &ReportEscalation, human_only: &[String]) -> Result<(), Disallowed> {
    let reason = e.reason.as_deref().unwrap_or_default();
    if !human_only.iter().any(|r| r == reason) {
        return Err(Disallowed::Reason);
    }
    let present = |v: &Option<String>| v.as_deref().is_some_and(|t| !t.trim().is_empty());
    let kind = e.kind.ok_or(Disallowed::Missing("kind"))?;
    if !present(&e.title) {
        return Err(Disallowed::Missing("title"));
    }
    if !present(&e.why) {
        return Err(Disallowed::Missing("why"));
    }
    match kind {
        EscalationKind::Action => {
            if e.steps.iter().all(|s| s.trim().is_empty()) {
                return Err(Disallowed::Missing("steps"));
            }
            if !present(&e.check) {
                return Err(Disallowed::Missing("check"));
            }
        }
        EscalationKind::Decision => {
            if e.options.iter().filter(|o| !o.trim().is_empty()).count() < 2 {
                return Err(Disallowed::Missing("options"));
            }
        }
    }
    if reason == "recurring_cost" && !present(&e.cost) {
        return Err(Disallowed::Missing("cost"));
    }
    Ok(())
}

/// The `escalate_issue` request for an allowed escalation on issue `key`.
///
/// Every field the agent wrote reaches a person marked as the agent's: the title in quotes after
/// the runner's prefix, `why` and `tried` as a block quote under [`AGENT_WRITTEN`], each step
/// and option in quotes, and `check` and `cost` as block quotes.
pub fn escalation_request(
    key: &str,
    e: &ReportEscalation,
    run: &Run,
    prefixes: &Prefixes,
) -> Escalation {
    let clean = |t: &str| outbound(run, t);
    let opt = |v: &Option<String>| v.as_deref().filter(|t| !t.trim().is_empty()).map(clean);
    let decision = e.kind == Some(EscalationKind::Decision);
    // The runner checked only that the reason is allowed and the fields are there: say so, and
    // quote what the agent wrote.
    let mut why = format!(
        "{AGENT_WRITTEN}\n\n{}",
        quote(&opt(&e.why).unwrap_or_default())
    );
    if let Some(tried) = opt(&e.tried) {
        why.push_str(&format!(
            "\n>\n> Tried: {}",
            quote(&tried).trim_start_matches("> ")
        ));
    }
    // Clipped before it is quoted, so the closing quote that marks the agent's words survives.
    let title_text = |prefix: &str| {
        let room = MAX_ACTION_TITLE_CHARS.saturating_sub(prefix.chars().count() + 3);
        clip_chars(&one_line(&opt(&e.title).unwrap_or_default()), room)
    };
    if decision {
        let title = quote_inline(&opt(&e.title).unwrap_or_default());
        // A decision carries a reason and options only: the agent's explanation is part of the
        // reason, still marked as the agent's.
        let mut options: Vec<String> = Vec::new();
        for o in e.options.iter().filter(|s| !s.trim().is_empty()) {
            let label = quote_inline(&clip_chars(&one_line(&clean(o)), MAX_OPTION_CHARS - 2));
            let same = |l: &String| l.to_lowercase() == label.to_lowercase();
            if !options.iter().any(same) && options.len() < MAX_OPTIONS {
                options.push(label);
            }
        }
        if options.len() < 2 {
            options.clear();
        }
        return Escalation::decision(
            key,
            format!("{} {title}\n\n{why}", prefixes.decision),
            options,
        );
    }
    let steps: Vec<String> = e
        .steps
        .iter()
        .filter(|s| !s.trim().is_empty())
        .map(|s| quote_inline(&clip_chars(&one_line(&clean(s)), 998)))
        .collect();
    // An action needs a cost: the agent's own, or a plain statement that it gave none.
    let cost = opt(&e.cost).map_or_else(
        || "The agent gave no estimate of the time this takes a person.".to_owned(),
        |t| quote(&t),
    );
    Escalation::action(
        key,
        format!(
            "{} {}",
            prefixes.action,
            quote_inline(&title_text(&prefixes.action))
        ),
        why,
        steps,
        opt(&e.check).map(|t| quote(&t)).unwrap_or_default(),
        cost,
    )
}

/// The `escalate_issue` request when checks still lack evidence after a send-back: a decision on
/// the checks, named by their ids, in the runner's words.
pub fn spec_ambiguous_request(
    key: &str,
    checks: &[(String, &'static str)],
    prefixes: &Prefixes,
) -> Escalation {
    let ids: Vec<&str> = checks.iter().map(|(id, _)| id.as_str()).collect();
    let why = checks
        .iter()
        .map(|(id, why)| format!("- {id}: {why}"))
        .collect::<Vec<_>>()
        .join("\n");
    // A decision carries a reason and options only: what the agent was told goes in the reason.
    Escalation::decision(
        key,
        format!(
            "{} acceptance check(s) {} have no evidence the runner can verify. The agent was sent \
             back once and still gave no verifiable evidence:\n{why}",
            prefixes.decision,
            ids.join(", ")
        ),
        vec![
            "Reword the check so a test, an evidence command or a symbol can prove it".to_owned(),
            "Accept the check on human review of the PR".to_owned(),
        ],
    )
}

/// Whether the agent should do `f` now, on this branch: related and within the allowance.
pub fn do_now(f: &FollowUp, fix_allowance_lines: u32) -> bool {
    f.related && f.estimated_lines <= fix_allowance_lines
}

/// Where a filed follow-up goes, besides its text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileTarget {
    /// The issue the follow-up came from.
    pub key: String,
    /// The repository slug.
    pub repo: String,
    /// The issue's epic, if any.
    pub parent_epic: Option<String>,
}

/// The most follow-ups one job files; the rest are dropped (and recorded).
pub const MAX_FILED_FOLLOW_UPS: usize = 5;

/// The header on agent text the runner passes to a person unverified.
pub const AGENT_WRITTEN: &str = "Agent-written and unverified (the runner checked only its shape):";

/// The `file_issue` request for a follow-up: a task, normal priority, under the issue's epic.
///
/// The spec (goal and check) is the runner's own text, asking a person to triage the proposal;
/// the agent's words are only in the title and, quoted under [`AGENT_WRITTEN`], in the body, so
/// an agent that later works the issue doesn't take them as its spec.
pub fn follow_up_issue(f: &FollowUp, target: &FileTarget, run: &Run, reason: &str) -> NewIssue {
    let title = outbound(run, &f.title);
    NewIssue {
        title: title.clone(),
        issue_type: IssueType::Task,
        priority: Priority::Normal,
        parent_epic: target.parent_epic.clone(),
        repo: target.repo.clone(),
        spec: IssueSpec {
            goal: format!(
                "Triage a follow-up the agent working on {} proposed: decide whether it is \
                 wanted, and rewrite this spec before anyone works on it.",
                target.key
            ),
            acceptance_checks: vec![Check {
                id: None,
                text: "A person has reviewed the proposal in the body and replaced this spec."
                    .to_owned(),
            }],
            guardrails: Vec::new(),
            non_goals: Vec::new(),
        },
        body: format!(
            "Filed by savvagent-runner from {}: {reason}. The agent estimated {} line(s); \
             related to that change: {}.\n\n{AGENT_WRITTEN}\n\n{}\n>\n{}",
            target.key,
            f.estimated_lines,
            f.related,
            quote(&title),
            quote(&outbound(run, &f.why)),
        ),
        hold: Some(Hold::untriaged_follow_up()),
    }
}

/// A title for de-duplication: lowercase, whitespace collapsed.
pub fn normalized_title(title: &str) -> String {
    title
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// `text` on one line.
fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// `text` on one line, in double quotes: agent text inside the runner's own sentence or list.
fn quote_inline(text: &str) -> String {
    format!(
        "\"{}\"",
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    )
}

/// `text` as a Markdown block quote.
fn quote(text: &str) -> String {
    text.lines()
        .map(|l| format!("> {l}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Agent text bound for Tracker: redacted, invisible formatting characters and control
/// characters other than newline and tab replaced.
pub fn outbound(run: &Run, text: &str) -> String {
    run.redact_text(text)
        .chars()
        .map(|c| {
            if is_invisible(c) || (c.is_control() && c != '\n' && c != '\t') {
                '\u{FFFD}'
            } else {
                c
            }
        })
        .collect()
}

/// Format characters that change how text reads without being seen: zero-width characters,
/// bidirectional controls, line and paragraph separators, the soft hyphen and the tag block.
fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
    )
}
