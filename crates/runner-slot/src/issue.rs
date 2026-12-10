//! The claim's context bundle, parsed (design §6.2).
//!
//! `claim_jobs` returns the issue as Tracker's `get_issue_context` shapes it: `issue.{key, title,
//! type}`, `spec.{goal, acceptance_checks: [{id, text}], guardrails, non_goals}` and
//! `parent_epic.key`. All of it is untrusted text, and any string may arrive wrapped as
//! `{"untrusted": true, "text": "..."}`. Nothing here is trusted beyond its shape: the key is
//! checked against the claim's own ticket reference, and the branch slug is written by the
//! runner from the title's letters and digits, never taken from the bundle.

use savvagent_runner_agent::contract::{Check, IssueSpec};
use savvagent_runner_prepare::IssueType;
use savvagent_runner_verify::IssueRef;
use serde_json::Value;

/// The longest slug the runner writes itself, before any `-a<attempts>` suffix.
pub const MAX_SLUG: usize = 40;
/// How many words of the title the slug keeps.
const SLUG_WORDS: usize = 6;
/// The most acceptance checks a bundle may carry.
const MAX_CHECKS: usize = 64;

/// The issue a job works on, as the slot needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueInfo {
    pub key: String,
    pub title: String,
    pub issue_type: IssueType,
    /// What the agent's contract is rendered from.
    pub spec: IssueSpec,
    /// What verify and deliver work with.
    pub issue_ref: IssueRef,
}

/// Why a bundle could not be used. Messages name the missing part, never quote the bundle.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IssueError {
    #[error("the claim carried no context bundle")]
    NoContext,
    #[error("the context bundle has no {0}")]
    Missing(&'static str),
    #[error("the context bundle's {0} is not usable")]
    Invalid(&'static str),
    #[error("the context bundle is for a different issue than the claim")]
    KeyMismatch,
}

/// A string field: plain, or wrapped as `{"untrusted": true, "text": "..."}`.
fn text(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Object(map) => map.get("text").and_then(Value::as_str).map(str::to_owned),
        _ => None,
    }
}

/// A list of strings (each plain or wrapped); anything that is not a list is empty.
fn texts(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(text).collect())
        .unwrap_or_default()
}

/// Parses `context` for the claim `ticket_ref` of `repo`.
pub fn parse_issue(
    context: Option<&Value>,
    ticket_ref: Option<&str>,
    repo: &str,
) -> Result<IssueInfo, IssueError> {
    let context = context.ok_or(IssueError::NoContext)?;
    let issue = &context["issue"];
    let key = issue
        .get("key")
        .and_then(text)
        .filter(|k| !k.trim().is_empty())
        .ok_or(IssueError::Missing("issue key"))?;
    if ticket_ref.is_some_and(|expected| expected != key) {
        return Err(IssueError::KeyMismatch);
    }
    let title = issue
        .get("title")
        .and_then(text)
        .filter(|t| !t.trim().is_empty())
        .ok_or(IssueError::Missing("issue title"))?;
    let issue_type = match issue
        .get("type")
        .and_then(text)
        .map(|t| t.to_ascii_lowercase())
        .as_deref()
    {
        Some("feature" | "story") => IssueType::Feature,
        Some("bug" | "defect") => IssueType::Defect,
        _ => IssueType::Task,
    };

    let spec = &context["spec"];
    let goal = spec.get("goal").and_then(text).unwrap_or_default();
    let raw_checks = spec
        .get("acceptance_checks")
        .and_then(Value::as_array)
        .filter(|checks| !checks.is_empty())
        .ok_or(IssueError::Missing("acceptance checks"))?;
    if raw_checks.len() > MAX_CHECKS {
        return Err(IssueError::Invalid("acceptance checks"));
    }
    let mut checks = Vec::with_capacity(raw_checks.len());
    for raw in raw_checks {
        let id = raw
            .get("id")
            .and_then(text)
            .filter(|id| !id.is_empty())
            .ok_or(IssueError::Missing("acceptance check id"))?;
        let body = raw.get("text").and_then(text).unwrap_or_default();
        checks.push(Check { id, text: body });
    }

    let parent_epic = context
        .get("parent_epic")
        .and_then(|epic| epic.get("key").and_then(text).or_else(|| text(epic)))
        .filter(|k| !k.is_empty());
    let issue_ref = IssueRef {
        key: key.clone(),
        repo: repo.to_owned(),
        parent_epic,
        checks: checks.iter().map(|c| c.id.clone()).collect(),
    };
    // The key and check ids go into the runner's own text (commits, notes): hold them to the
    // rules verify and deliver apply, so a bad one fails here as a missing context.
    issue_ref
        .validate()
        .map_err(|_| IssueError::Invalid("issue key or acceptance check id"))?;

    Ok(IssueInfo {
        spec: IssueSpec {
            title: title.clone(),
            goal,
            checks,
            guardrails: texts(spec.get("guardrails")),
            non_goals: texts(spec.get("non_goals")),
        },
        key,
        title,
        issue_type,
        issue_ref,
    })
}

/// The branch slug for `title`: the first six words of its ASCII letters and digits, lowercased
/// and joined by `-`, at most [`MAX_SLUG`] bytes, `work` when the title has none. Always a valid
/// slug (`runner_config::is_slug`).
pub fn branch_slug(title: &str) -> String {
    let words: Vec<String> = title
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .take(SLUG_WORDS)
        .map(str::to_ascii_lowercase)
        .collect();
    let mut slug = words.join("-");
    slug.truncate(MAX_SLUG);
    // A cut inside a word is fine; a cut right after a `-` leaves an empty word.
    while slug.ends_with('-') {
        slug.pop();
    }
    if slug.is_empty() {
        "work".to_owned()
    } else {
        slug
    }
}

/// `slug`, made unique to a re-pended job: `-a<attempts>` once the claim generation is past 1,
/// so a new claim never collides with the branch an earlier one pushed.
pub fn attempt_slug(slug: &str, attempts: i32) -> String {
    if attempts > 1 {
        format!("{slug}-a{attempts}")
    } else {
        slug.to_owned()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::json;

    use super::*;

    fn bundle() -> Value {
        json!({
            "issue": {"key": "RUN-11", "title": "Run N slots end to end", "type": "story"},
            "spec": {
                "goal": "wire it",
                "acceptance_checks": [
                    {"id": "AC-1", "text": "covers every exit"},
                    {"id": "AC-2", "text": {"untrusted": true, "text": "posts a note"}}
                ],
                "guardrails": ["no tokens"],
                "non_goals": [{"untrusted": true, "text": "a UI"}]
            },
            "parent_epic": {"key": "RUN-1"}
        })
    }

    #[test]
    fn parses_a_bundle() {
        let info = parse_issue(Some(&bundle()), Some("RUN-11"), "runner").unwrap();
        assert_eq!(info.key, "RUN-11");
        assert_eq!(info.title, "Run N slots end to end");
        assert_eq!(info.issue_type, IssueType::Feature);
        assert_eq!(info.spec.goal, "wire it");
        assert_eq!(info.spec.checks[1].text, "posts a note");
        assert_eq!(info.spec.non_goals, vec!["a UI".to_owned()]);
        assert_eq!(info.issue_ref.repo, "runner");
        assert_eq!(info.issue_ref.parent_epic.as_deref(), Some("RUN-1"));
        assert_eq!(info.issue_ref.checks, vec!["AC-1", "AC-2"]);
    }

    #[test]
    fn wrapped_strings_are_unwrapped() {
        let mut b = bundle();
        b["issue"]["title"] = json!({"untrusted": true, "text": "Wrapped title"});
        b["issue"]["key"] = json!({"untrusted": true, "text": "RUN-11"});
        let info = parse_issue(Some(&b), None, "runner").unwrap();
        assert_eq!(info.title, "Wrapped title");
        assert_eq!(info.key, "RUN-11");
    }

    #[test]
    fn issue_types_map() {
        for (raw, want) in [
            ("feature", IssueType::Feature),
            ("story", IssueType::Feature),
            ("bug", IssueType::Defect),
            ("defect", IssueType::Defect),
            ("chore", IssueType::Task),
            ("epic", IssueType::Task),
        ] {
            let mut b = bundle();
            b["issue"]["type"] = json!(raw);
            assert_eq!(parse_issue(Some(&b), None, "r").unwrap().issue_type, want);
        }
        let mut b = bundle();
        b["issue"].as_object_mut().unwrap().remove("type");
        assert_eq!(
            parse_issue(Some(&b), None, "r").unwrap().issue_type,
            IssueType::Task
        );
    }

    #[test]
    fn a_missing_part_is_an_error() {
        assert_eq!(parse_issue(None, None, "r"), Err(IssueError::NoContext));
        type Change = fn(&mut Value);
        let cases: [(&str, Change); 5] = [
            ("issue key", |b| {
                b["issue"].as_object_mut().unwrap().remove("key");
            }),
            ("issue title", |b| b["issue"]["title"] = json!("  ")),
            ("acceptance checks", |b| {
                b["spec"]["acceptance_checks"] = json!([]);
            }),
            ("acceptance checks", |b| {
                b["spec"]
                    .as_object_mut()
                    .unwrap()
                    .remove("acceptance_checks");
            }),
            ("acceptance check id", |b| {
                b["spec"]["acceptance_checks"] = json!([{"text": "no id"}]);
            }),
        ];
        for (what, change) in cases {
            let mut b = bundle();
            change(&mut b);
            assert_eq!(
                parse_issue(Some(&b), None, "r"),
                Err(IssueError::Missing(what)),
                "{what}"
            );
        }
    }

    #[test]
    fn the_key_must_match_the_claim() {
        assert_eq!(
            parse_issue(Some(&bundle()), Some("RUN-12"), "r"),
            Err(IssueError::KeyMismatch)
        );
        assert!(parse_issue(Some(&bundle()), None, "r").is_ok());
    }

    #[test]
    fn unusable_keys_and_ids_are_refused() {
        let mut b = bundle();
        b["issue"]["key"] = json!("not a key");
        assert!(matches!(
            parse_issue(Some(&b), None, "r"),
            Err(IssueError::Invalid(_))
        ));
        let mut b = bundle();
        b["spec"]["acceptance_checks"] = json!([{"id": "AC 1; rm", "text": "x"}]);
        assert!(matches!(
            parse_issue(Some(&b), None, "r"),
            Err(IssueError::Invalid(_))
        ));
    }

    #[test]
    fn slugs_are_runner_written() {
        assert_eq!(
            branch_slug("Run N slots end to end, with notes!"),
            "run-n-slots-end-to-end"
        );
        assert_eq!(branch_slug("Ünïcode only: ÄÖ"), "n-code-only");
        assert_eq!(branch_slug("!!!"), "work");
        assert_eq!(branch_slug(""), "work");
        let long = branch_slug(&"abcdefghij ".repeat(10));
        assert!(long.len() <= MAX_SLUG, "{long}");
        let words = branch_slug("../../etc/passwd; rm -rf");
        assert_eq!(words, "etc-passwd-rm-rf");
        for title in ["x", "a b c d e f g h", "--a--", &"z".repeat(100), "A-B_C"] {
            let slug = branch_slug(title);
            assert!(
                savvagent_runner_config::is_slug(&slug, '-') && slug.len() <= MAX_SLUG,
                "{title:?} -> {slug:?}"
            );
        }
    }

    #[test]
    fn a_repended_job_gets_its_own_slug() {
        assert_eq!(attempt_slug("a-b", 0), "a-b");
        assert_eq!(attempt_slug("a-b", 1), "a-b");
        assert_eq!(attempt_slug("a-b", 3), "a-b-a3");
        assert!(savvagent_runner_config::is_slug(
            &attempt_slug("a-b", 3),
            '-'
        ));
    }
}
