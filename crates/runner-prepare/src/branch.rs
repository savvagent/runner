//! The job's branch name: `branch_format` with `{type}` from `branch_types`, then validated.
//!
//! The name becomes a git ref and a git argument, and its inputs (the issue key, the slug) come
//! from outside the runner, so each placeholder value is checked against a strict pattern and
//! the rendered name against git's ref rules (RUN-3 deferred "validate the rendered branch name"
//! to this story). `git check-ref-format --branch` is the final word, run by
//! [`crate::git::Git::check_branch_name`].

use savvagent_runner_config::RunnerConfig;

use crate::error::PrepareError;

/// The longest branch name accepted, in bytes.
pub const MAX_BRANCH_BYTES: usize = 200;
/// The longest slug accepted, in bytes.
pub const MAX_SLUG_BYTES: usize = 64;

/// The issue's type, which picks `{type}` from `[branch_types]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueType {
    Defect,
    Feature,
    Task,
}

/// What a branch name is made of.
#[derive(Debug, Clone, Copy)]
pub struct BranchInputs<'a> {
    pub issue_type: IssueType,
    /// The issue key, such as `RUN-6`: `[A-Za-z0-9]+` words joined by `-`.
    pub issue: &'a str,
    /// A slug the runner wrote (never raw ticket text): `[a-z0-9]+` words joined by `-`.
    pub slug: &'a str,
}

/// Renders and validates the branch name for `inputs` under `config`.
pub fn render_branch(
    config: &RunnerConfig,
    inputs: &BranchInputs<'_>,
) -> Result<String, PrepareError> {
    if !words(inputs.issue, |b| b.is_ascii_alphanumeric()) || inputs.issue.len() > 64 {
        return Err(PrepareError::invalid(
            "issue key",
            "must be letters and digits joined by `-`, at most 64 bytes",
        ));
    }
    if !words(inputs.slug, |b| {
        b.is_ascii_lowercase() || b.is_ascii_digit()
    }) || inputs.slug.len() > MAX_SLUG_BYTES
    {
        return Err(PrepareError::invalid(
            "slug",
            format!(
                "must be lowercase letters and digits joined by `-`, at most {MAX_SLUG_BYTES} bytes"
            ),
        ));
    }
    let types = &config.branch_types;
    let kind = match inputs.issue_type {
        IssueType::Defect => &types.defect,
        IssueType::Feature => &types.feature,
        IssueType::Task => &types.task,
    };
    let name = config
        .branch_format
        .replace("{type}", kind)
        .replace("{issue}", inputs.issue)
        .replace("{slug}", inputs.slug);
    validate_branch_name(&name)?;
    Ok(name)
}

/// `[A-Za-z0-9]`-class words (as `word_byte` decides) joined by single `-`.
fn words(value: &str, word_byte: impl Fn(u8) -> bool) -> bool {
    !value.is_empty()
        && value
            .split('-')
            .all(|w| !w.is_empty() && w.bytes().all(&word_byte))
}

/// Git's ref rules (`git help check-ref-format`) restricted to a safe ASCII alphabet, plus a
/// length cap and no leading `-` (it would be an option to git).
pub fn validate_branch_name(name: &str) -> Result<(), PrepareError> {
    let bad = |reason: &str| Err(PrepareError::invalid("branch name", reason.to_owned()));
    if name.is_empty() || name.len() > MAX_BRANCH_BYTES {
        return bad("must be 1 to 200 bytes");
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
    {
        return bad("only letters, digits, `/`, `.`, `_` and `-` are allowed");
    }
    if name.starts_with('-') || name.starts_with('/') || name.ends_with('/') || name.ends_with('.')
    {
        return bad("must not start with `-` or `/`, or end with `/` or `.`");
    }
    if name.contains("..") || name.contains("//") {
        return bad("must not contain `..` or `//`");
    }
    for component in name.split('/') {
        if component.starts_with('.') || component.ends_with(".lock") {
            return bad("no component may start with `.` or end with `.lock`");
        }
    }
    if name == "HEAD" {
        return bad("must not be `HEAD`");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(extra: &str) -> RunnerConfig {
        RunnerConfig::from_toml_str(&format!(
            "{extra}\n[gate]\nquick = \"true\"\nfull = \"true\"\n"
        ))
        .expect("config")
    }

    fn inputs<'a>(issue_type: IssueType, issue: &'a str, slug: &'a str) -> BranchInputs<'a> {
        BranchInputs {
            issue_type,
            issue,
            slug,
        }
    }

    #[test]
    fn the_default_format_uses_the_default_types() {
        let c = config("");
        let cases = [
            (IssueType::Feature, "feat/RUN-6-prepare"),
            (IssueType::Defect, "fix/RUN-6-prepare"),
            (IssueType::Task, "chore/RUN-6-prepare"),
        ];
        for (ty, want) in cases {
            assert_eq!(
                render_branch(&c, &inputs(ty, "RUN-6", "prepare")).expect("branch"),
                want
            );
        }
    }

    #[test]
    fn a_custom_format_and_types_are_followed() {
        let c = config(
            "branch_format = \"agents/{issue}/{type}-{slug}\"\n[branch_types]\ndefect = \"bug\"\nfeature = \"feature\"\ntask = \"task\"",
        );
        assert_eq!(
            render_branch(&c, &inputs(IssueType::Defect, "SVC-12", "fix-it")).expect("branch"),
            "agents/SVC-12/bug-fix-it"
        );
    }

    #[test]
    fn unsafe_inputs_are_refused() {
        let c = config("");
        for (issue, slug) in [
            ("RUN-6", "Has-Caps"),
            ("RUN-6", "a--b"),
            ("RUN-6", "-lead"),
            ("RUN-6", "semi;colon"),
            ("RUN-6", ""),
            ("RUN 6", "ok"),
            ("RUN-6/..", "ok"),
            ("", "ok"),
        ] {
            let err =
                render_branch(&c, &inputs(IssueType::Task, issue, slug)).expect_err("refused");
            assert!(
                matches!(err, PrepareError::InvalidInput { .. }),
                "{issue} {slug}: {err}"
            );
        }
        let long = "a".repeat(MAX_SLUG_BYTES + 1);
        assert!(render_branch(&c, &inputs(IssueType::Task, "RUN-6", &long)).is_err());
    }

    #[test]
    fn rendered_names_are_checked_against_ref_rules() {
        for name in [
            "a/.hidden",
            "a/b.lock",
            "a//b",
            "a/b/",
            "a/b.",
            "-x",
            "HEAD",
            "a@{b",
            "a b",
            "a~b",
            "a:b",
        ] {
            assert!(validate_branch_name(name).is_err(), "{name}");
        }
        assert!(validate_branch_name(&"a".repeat(MAX_BRANCH_BYTES + 1)).is_err());
        for name in ["feat/RUN-6-x", "a.b/c_d-e"] {
            validate_branch_name(name).expect(name);
        }
    }

    #[test]
    fn a_format_whose_output_breaks_ref_rules_is_refused() {
        // runner-config accepts `.` in the literal text; `{slug}.lock` then renders a bad ref.
        let c = config("branch_format = \"{type}/{issue}-{slug}.lock\"");
        assert!(render_branch(&c, &inputs(IssueType::Task, "RUN-6", "x")).is_err());
    }
}
