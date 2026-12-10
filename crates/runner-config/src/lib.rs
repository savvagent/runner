//! Typed, validated `.savvagent/runner.toml`: the machine-readable form of a repo's Development
//! Workflow facts (gate commands, scope, thresholds) that the runner reads instead of a model.
//!
//! The file comes from the target repository, so it is untrusted input: it is size-capped, every
//! table rejects unknown keys, and every value is range-checked. Each error names the dotted key
//! it is about (`policy.retries: ...`), so a repo owner can fix the file without guessing.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::Read as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use serde::Deserialize;

/// The largest `runner.toml` the runner reads, in bytes.
pub const MAX_CONFIG_BYTES: u64 = 1 << 20;

/// The parsed `.savvagent/runner.toml`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunnerConfig {
    /// The branch name pattern; placeholders `{type}`, `{issue}` (required) and `{slug}`.
    #[serde(default = "default_branch_format")]
    pub branch_format: String,
    /// Commands run in a fresh worktree before the agent starts.
    #[serde(default)]
    pub bootstrap: Vec<String>,
    /// The gate commands and their limits. Required.
    pub gate: GateConfig,
    /// Issue type to branch `{type}`.
    #[serde(default)]
    pub branch_types: BranchTypes,
    /// Paths the agent may and may not change.
    #[serde(default)]
    pub scope: ScopeConfig,
    /// Named commands a report may cite as evidence.
    #[serde(default)]
    pub evidence: EvidenceConfig,
    /// Spend limits.
    #[serde(default)]
    pub budget: BudgetConfig,
    /// What happens once the PR is open and once it merges.
    #[serde(default)]
    pub handoff: HandoffConfig,
    /// Retry, stall and escalation thresholds.
    #[serde(default)]
    pub policy: PolicyConfig,
}

/// `[gate]`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateConfig {
    /// The fast gate run after each agent pass.
    pub quick: String,
    /// The full gate run on the pushed commit.
    pub full: String,
    /// Where the quick gate writes JUnit XML, when it does.
    #[serde(default)]
    pub junit: Option<String>,
    #[serde(default = "default_quick_timeout_minutes")]
    pub quick_timeout_minutes: u32,
    #[serde(default = "default_full_timeout_minutes")]
    pub full_timeout_minutes: u32,
    /// Baseline failures tolerated before dispatch stops for the repo.
    #[serde(default)]
    pub baseline_red_limit: u32,
}

/// `[branch_types]`: issue type to branch `{type}`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BranchTypes {
    pub defect: String,
    pub feature: String,
    pub task: String,
}

impl Default for BranchTypes {
    fn default() -> Self {
        Self {
            defect: "fix".to_owned(),
            feature: "feat".to_owned(),
            task: "chore".to_owned(),
        }
    }
}

/// `[scope]`: glob patterns over repo-relative paths.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ScopeConfig {
    pub allow: Vec<String>,
    pub deny: Vec<String>,
    /// Files matching these that exist at the base commit may not change.
    pub immutable: Vec<String>,
}

/// The defaults deny `.github/**` (CI and workflow files, which run with the repository's
/// credentials) and `.savvagent/**` (this file: an agent must not widen its own scope for the
/// next run). A repo that omits `[scope]`, or only its `deny`, gets them; one that sets `deny`
/// replaces them. The supervisor denies `.savvagent/**` and any `.git` component regardless.
impl Default for ScopeConfig {
    fn default() -> Self {
        Self {
            allow: vec!["**".to_owned()],
            deny: vec![".github/**".to_owned(), ".savvagent/**".to_owned()],
            immutable: Vec::new(),
        }
    }
}

/// `[evidence]`.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct EvidenceConfig {
    /// Name to command: the only commands a report may name as evidence.
    pub commands: BTreeMap<String, String>,
}

/// `[budget]`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BudgetConfig {
    /// The most one job may spend, in US dollars. None: no cap.
    pub per_job_usd: Option<f64>,
    /// How much of the last failure a retry's contract carries.
    pub retry_context_bytes: u32,
}

impl Default for BudgetConfig {
    fn default() -> Self {
        Self {
            per_job_usd: None,
            retry_context_bytes: 20_000,
        }
    }
}

/// `[handoff]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct HandoffConfig {
    pub merge: MergeMode,
    pub after_merge: AfterMerge,
    /// How often the PR watcher reads a delivered PR's state, in minutes (design §6.8: 5).
    pub poll_minutes: u32,
}

impl Default for HandoffConfig {
    fn default() -> Self {
        Self {
            merge: MergeMode::default(),
            after_merge: AfterMerge::default(),
            poll_minutes: 5,
        }
    }
}

/// Who merges a delivered PR.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MergeMode {
    /// A person merges (the v1 default).
    #[default]
    Human,
    /// The runner merges once the gate is green.
    Auto,
}

/// What the runner does after a merge.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AfterMerge {
    /// Hand the job to whoever deploys. The default, because it never closes the issue itself.
    #[default]
    AwaitDeploy,
    /// Close the issue (for repos with no deploy step).
    Close,
}

/// `[policy]`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PolicyConfig {
    /// The only reasons an agent may stop to ask a person.
    pub human_only: Vec<String>,
    pub fix_allowance_lines: u32,
    /// The most lines (added plus removed, against the base commit) a job's change may have.
    /// A runnable guardrail that verify enforces (design §6.6.4). None: no limit.
    pub max_diff_lines: Option<u32>,
    pub retries: u32,
    pub max_resumes: u32,
    pub stall_minutes: u32,
    pub max_job_minutes: u32,
    /// Who an escalation addresses, in its `reason` prefix: `ACTION FOR <escalate_to>:` and
    /// `DECISION FOR <escalate_to>:`. None (the default): `ACTION:` and `DECISION:`, so a public
    /// repository's runner names nobody. 1 to 40 of letters, digits, space, `.`, `_` and `-`.
    pub escalate_to: Option<String>,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            human_only: [
                "credentials",
                "destructive_migration",
                "recurring_cost",
                "dns",
                "production_secret",
                "product_decision",
            ]
            .map(str::to_owned)
            .to_vec(),
            fix_allowance_lines: 20,
            max_diff_lines: None,
            retries: 2,
            max_resumes: 3,
            stall_minutes: 15,
            max_job_minutes: 90,
            escalate_to: None,
        }
    }
}

fn default_branch_format() -> String {
    "{type}/{issue}-{slug}".to_owned()
}

fn default_quick_timeout_minutes() -> u32 {
    20
}

fn default_full_timeout_minutes() -> u32 {
    45
}

/// A `runner.toml` that can't be used. `Display` starts with the dotted key when there is one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    key: Option<String>,
    message: String,
}

impl ConfigError {
    fn at(key: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            key: Some(key.into()),
            message: message.into(),
        }
    }

    fn whole_file(message: impl Into<String>) -> Self {
        Self {
            key: None,
            message: message.into(),
        }
    }

    /// The dotted key the error is about, when there is one.
    pub fn key(&self) -> Option<&str> {
        self.key.as_deref()
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.key {
            Some(key) => write!(f, "{key}: {}", self.message),
            None => f.write_str(&self.message),
        }
    }
}

impl std::error::Error for ConfigError {}

impl RunnerConfig {
    /// Reads and validates `<repo>/.savvagent/runner.toml`. The repo is untrusted, so a
    /// `.savvagent` that is a symlink is refused (it could point the runner at its own files),
    /// as is a `runner.toml` that is one (see [`RunnerConfig::load`]).
    pub fn load_from_repo(repo: &Path) -> Result<Self, ConfigError> {
        let dir = repo.join(".savvagent");
        match std::fs::symlink_metadata(&dir) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => {
                return Err(ConfigError::whole_file(format!(
                    "{} is not a directory",
                    dir.display()
                )));
            }
            Err(err) => {
                return Err(ConfigError::whole_file(format!(
                    "cannot open {}: {err}",
                    dir.display()
                )));
            }
        }
        Self::load(&dir.join("runner.toml"))
    }

    /// Reads and validates a `runner.toml` file. Only a regular file is read: a symlink is
    /// refused (`O_NOFOLLOW`), so the file can't stand in for one the runner can read and the
    /// repo can't, and a FIFO or device is refused without blocking (`O_NONBLOCK`, then a
    /// regular-file check on the open file). Over [`MAX_CONFIG_BYTES`] is refused too.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|err| {
                ConfigError::whole_file(format!("cannot open {}: {err}", path.display()))
            })?;
        let is_file = file.metadata().map(|m| m.is_file()).unwrap_or(false);
        if !is_file {
            return Err(ConfigError::whole_file(format!(
                "{} is not a regular file",
                path.display()
            )));
        }
        let mut bytes = Vec::new();
        file.take(MAX_CONFIG_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|err| {
                ConfigError::whole_file(format!("cannot read {}: {err}", path.display()))
            })?;
        if bytes.len() as u64 > MAX_CONFIG_BYTES {
            return Err(ConfigError::whole_file(format!(
                "{} is larger than {MAX_CONFIG_BYTES} bytes",
                path.display()
            )));
        }
        let text = String::from_utf8(bytes).map_err(|_| {
            ConfigError::whole_file(format!("{} is not valid UTF-8", path.display()))
        })?;
        Self::from_toml_str(&text)
    }

    /// Parses and validates `runner.toml` text.
    pub fn from_toml_str(text: &str) -> Result<Self, ConfigError> {
        let deserializer = toml::Deserializer::parse(text)
            .map_err(|err| ConfigError::whole_file(err.to_string().trim_end().to_owned()))?;
        let config: Self = serde_path_to_error::deserialize(deserializer).map_err(serde_error)?;
        config.validate()?;
        Ok(config)
    }

    /// The semantic checks serde can't express: ranges, non-empty commands, compilable globs.
    fn validate(&self) -> Result<(), ConfigError> {
        validate_branch_format(&self.branch_format)?;
        for (i, command) in self.bootstrap.iter().enumerate() {
            non_empty(&format!("bootstrap[{i}]"), command)?;
        }

        let gate = &self.gate;
        non_empty("gate.quick", &gate.quick)?;
        non_empty("gate.full", &gate.full)?;
        if let Some(junit) = &gate.junit {
            relative_path("gate.junit", junit)?;
        }
        minutes("gate.quick_timeout_minutes", gate.quick_timeout_minutes)?;
        minutes("gate.full_timeout_minutes", gate.full_timeout_minutes)?;
        in_range(
            "gate.baseline_red_limit",
            gate.baseline_red_limit,
            0,
            10_000,
        )?;

        let types = &self.branch_types;
        slug("branch_types.defect", &types.defect)?;
        slug("branch_types.feature", &types.feature)?;
        slug("branch_types.task", &types.task)?;

        for (name, globs) in [
            ("scope.allow", &self.scope.allow),
            ("scope.deny", &self.scope.deny),
            ("scope.immutable", &self.scope.immutable),
        ] {
            for (i, glob) in globs.iter().enumerate() {
                let key = format!("{name}[{i}]");
                non_empty(&key, glob)?;
                globset::Glob::new(glob).map_err(|err| {
                    ConfigError::at(&key, format!("invalid glob: {}", err.kind()))
                })?;
            }
        }

        for (name, command) in &self.evidence.commands {
            let key = format!("evidence.commands.{name}");
            let valid_name = !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
            if !valid_name {
                return Err(ConfigError::at(
                    key,
                    "a command name may use only lowercase letters, digits and `_`",
                ));
            }
            non_empty(&key, command)?;
        }

        if let Some(usd) = self.budget.per_job_usd
            && !(usd.is_finite() && usd > 0.0)
        {
            return Err(ConfigError::at(
                "budget.per_job_usd",
                format!("must be a positive number of dollars, got {usd}"),
            ));
        }
        in_range(
            "budget.retry_context_bytes",
            self.budget.retry_context_bytes,
            1,
            1 << 20,
        )?;

        minutes("handoff.poll_minutes", self.handoff.poll_minutes)?;

        let policy = &self.policy;
        if let Some(who) = &policy.escalate_to {
            let valid = !who.trim().is_empty()
                && who.chars().count() <= 40
                && who
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || " ._-".contains(c));
            if !valid {
                return Err(ConfigError::at(
                    "policy.escalate_to",
                    "must be 1 to 40 of letters, digits, space, `.`, `_` and `-`",
                ));
            }
        }
        let mut seen = BTreeSet::new();
        for (i, reason) in policy.human_only.iter().enumerate() {
            let key = format!("policy.human_only[{i}]");
            slug_with(&key, reason, b'_')?;
            if !seen.insert(reason.as_str()) {
                return Err(ConfigError::at(key, format!("`{reason}` is listed twice")));
            }
        }
        in_range(
            "policy.fix_allowance_lines",
            policy.fix_allowance_lines,
            0,
            1000,
        )?;
        if let Some(lines) = policy.max_diff_lines {
            in_range("policy.max_diff_lines", lines, 1, 1_000_000)?;
        }
        in_range("policy.retries", policy.retries, 0, 10)?;
        in_range("policy.max_resumes", policy.max_resumes, 0, 10)?;
        minutes("policy.stall_minutes", policy.stall_minutes)?;
        minutes("policy.max_job_minutes", policy.max_job_minutes)?;
        if policy.stall_minutes >= policy.max_job_minutes {
            return Err(ConfigError::at(
                "policy.stall_minutes",
                format!(
                    "must be less than policy.max_job_minutes ({}), got {}",
                    policy.max_job_minutes, policy.stall_minutes
                ),
            ));
        }
        Ok(())
    }
}

/// Turns a serde error into one naming its key. serde_path_to_error gives the path, which for
/// an unknown key already ends in that key; a missing key is only in serde's message.
fn serde_error(err: serde_path_to_error::Error<toml::de::Error>) -> ConfigError {
    let path = err.path().to_string();
    let path = if path == "." { String::new() } else { path };
    let message = err.inner().message().to_owned();
    if let Some(field) = backticked_after(&message, "missing field ") {
        let key = if path.is_empty() {
            field.to_owned()
        } else {
            format!("{path}.{field}")
        };
        return ConfigError::at(key, "missing required key");
    }
    if let Some(rest) = message.strip_prefix("unknown field ") {
        // "unknown field `x`, expected one of ..." -> "unknown key (expected one of ...)".
        let expected = rest.split_once(", ").map_or("", |(_, tail)| tail);
        let message = if expected.is_empty() {
            "unknown key".to_owned()
        } else {
            format!("unknown key ({expected})")
        };
        return ConfigError::at(path, message);
    }
    if path.is_empty() {
        ConfigError::whole_file(message)
    } else {
        ConfigError::at(path, message)
    }
}

fn backticked_after<'a>(message: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = message.strip_prefix(prefix)?.strip_prefix('`')?;
    rest.split_once('`').map(|(field, _)| field)
}

fn validate_branch_format(format: &str) -> Result<(), ConfigError> {
    const KEY: &str = "branch_format";
    let mut rest = format;
    let mut has_issue = false;
    while let Some(start) = rest.find('{') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('}') else {
            return Err(ConfigError::at(KEY, "unclosed `{`"));
        };
        match &after[..end] {
            "issue" => has_issue = true,
            "type" | "slug" => {}
            other => {
                return Err(ConfigError::at(
                    KEY,
                    format!(
                        "unknown placeholder `{{{other}}}` (expected `{{type}}`, `{{issue}}` or `{{slug}}`)"
                    ),
                ));
            }
        }
        rest = &after[end + 1..];
    }
    if rest.contains('}') {
        return Err(ConfigError::at(KEY, "unmatched `}`"));
    }
    // The literal text becomes part of a git ref and a command argument: keep it to ref-safe
    // characters, with no leading `-` (an option to git) and no `..` (invalid in a ref).
    let literal: String = {
        let mut out = String::new();
        let mut inside = false;
        for c in format.chars() {
            match c {
                '{' => inside = true,
                '}' => inside = false,
                c if !inside => out.push(c),
                _ => {}
            }
        }
        out
    };
    if !literal
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "/._-".contains(c))
    {
        return Err(ConfigError::at(
            KEY,
            "outside placeholders, only letters, digits, `/`, `.`, `_` and `-` are allowed",
        ));
    }
    if format.starts_with('-') || format.starts_with('/') || format.contains("..") {
        return Err(ConfigError::at(
            KEY,
            "must not start with `-` or `/` or contain `..`",
        ));
    }
    if !has_issue {
        return Err(ConfigError::at(KEY, "must contain `{issue}`"));
    }
    Ok(())
}

/// A path relative to the repo root that can't leave it: not absolute, no `..` component.
fn relative_path(key: &str, value: &str) -> Result<(), ConfigError> {
    non_empty(key, value)?;
    let path = Path::new(value);
    let escapes = path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir));
    if escapes {
        Err(ConfigError::at(
            key,
            "must be a path inside the repository (relative, with no `..`)",
        ))
    } else {
        Ok(())
    }
}

fn non_empty(key: &str, value: &str) -> Result<(), ConfigError> {
    if value.trim().is_empty() {
        Err(ConfigError::at(key, "must not be empty"))
    } else {
        Ok(())
    }
}

fn minutes(key: &str, value: u32) -> Result<(), ConfigError> {
    in_range(key, value, 1, 1440)
}

fn in_range(key: &str, value: u32, min: u32, max: u32) -> Result<(), ConfigError> {
    if (min..=max).contains(&value) {
        Ok(())
    } else {
        Err(ConfigError::at(
            key,
            format!("must be between {min} and {max}, got {value}"),
        ))
    }
}

/// A lowercase slug: `[a-z0-9]+` words joined by `-`.
fn slug(key: &str, value: &str) -> Result<(), ConfigError> {
    slug_with(key, value, b'-')
}

/// Whether `value` is a lowercase slug: `[a-z0-9]+` words joined by single `separator`s. The one
/// definition of a slug, shared with the branch-name rendering in `savvagent-runner-prepare`.
pub fn is_slug(value: &str, separator: char) -> bool {
    !value.is_empty()
        && value.split(separator).all(|word| {
            !word.is_empty()
                && word
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
}

/// A lowercase slug whose words are joined by `separator`.
fn slug_with(key: &str, value: &str, separator: u8) -> Result<(), ConfigError> {
    if is_slug(value, separator as char) {
        Ok(())
    } else {
        Err(ConfigError::at(
            key,
            format!(
                "must be lowercase letters and digits joined by `{}`, got {value:?}",
                separator as char
            ),
        ))
    }
}
