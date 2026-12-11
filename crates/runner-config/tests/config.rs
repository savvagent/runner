//! `.savvagent/runner.toml` parsing and validation (RUN-3 AC-1).

use std::io::Write as _;

use savvagent_runner_config::{AfterMerge, MAX_CONFIG_BYTES, MergeMode, RunnerConfig};

/// The design spec's §6.12 example, verbatim apart from its comments.
const DESIGN_EXAMPLE: &str = r#"
branch_format = "{type}/{issue}-{slug}"   # type: feat for features, fix for defects, chore for tasks
bootstrap = ["just seed-target", "just hooks"]
[gate]
quick = "just test-changed"
full = "just ci"
junit = "target/nextest/ci/junit.xml"
quick_timeout_minutes = 20
full_timeout_minutes = 45
baseline_red_limit = 0
[branch_types]
defect = "fix"
feature = "feat"
task = "chore"
[scope]
allow = ["crates/**", "services/**", "apps/**", "packages/**", "docs/**", "tools/**"]
deny = [".github/**"]
immutable = ["crates/*/migrations/*.sql"]
[evidence.commands]
db_tests = "just db-test"
[budget]
per_job_usd = 15
retry_context_bytes = 20000
[handoff]
merge = "human"
after_merge = "await_deploy"
[policy]
human_only = ["credentials", "destructive_migration", "recurring_cost", "dns", "production_secret", "product_decision"]
fix_allowance_lines = 20
retries = 2
stall_minutes = 15
max_job_minutes = 90
"#;

const MINIMAL: &str = "[gate]\nquick = \"q\"\nfull = \"f\"\n";

fn parse(text: &str) -> Result<RunnerConfig, String> {
    RunnerConfig::from_toml_str(text).map_err(|err| err.to_string())
}

/// Parses `MINIMAL` plus `extra` and returns the error message, failing the test if it parsed.
fn reject(extra: &str) -> String {
    let text = format!("{MINIMAL}{extra}");
    match parse(&text) {
        Ok(config) => panic!("expected a rejection for {extra:?}, got {config:?}"),
        Err(message) => message,
    }
}

fn assert_names_key(message: &str, key: &str) {
    assert!(
        message.starts_with(&format!("{key}: ")),
        "expected the message to start with `{key}: `, got: {message}"
    );
}

#[test]
fn design_example_parses() {
    let config = parse(DESIGN_EXAMPLE).expect("the §6.12 example parses");
    assert_eq!(config.branch_format, "{type}/{issue}-{slug}");
    assert_eq!(config.bootstrap, ["just seed-target", "just hooks"]);
    assert_eq!(config.gate.quick, "just test-changed");
    assert_eq!(config.gate.full, "just ci");
    assert_eq!(
        config.gate.junit.as_deref(),
        Some("target/nextest/ci/junit.xml")
    );
    assert_eq!(config.branch_types.defect, "fix");
    assert_eq!(config.scope.deny, [".github/**"]);
    assert_eq!(config.scope.immutable, ["crates/*/migrations/*.sql"]);
    assert_eq!(
        config.evidence.commands.get("db_tests").map(String::as_str),
        Some("just db-test")
    );
    assert_eq!(config.budget.per_job_usd, Some(15.0));
    assert_eq!(config.handoff.merge, MergeMode::Human);
    assert_eq!(config.handoff.after_merge, AfterMerge::AwaitDeploy);
    assert_eq!(config.policy.human_only.len(), 6);
}

#[test]
fn minimal_file_gets_defaults() {
    let config = parse(MINIMAL).expect("a file with only [gate] parses");
    // The four defaults the ticket names.
    assert_eq!(config.policy.retries, 2);
    assert_eq!(config.policy.stall_minutes, 15);
    assert_eq!(config.policy.max_job_minutes, 90);
    assert_eq!(config.policy.fix_allowance_lines, 20);
    // The rest of the defaults (spec A2).
    assert_eq!(config.policy.max_resumes, 3);
    assert_eq!(config.policy.max_diff_lines, None);
    assert_eq!(
        config.policy.human_only,
        [
            "credentials",
            "destructive_migration",
            "recurring_cost",
            "dns",
            "production_secret",
            "product_decision"
        ]
    );
    assert_eq!(config.branch_format, "{type}/{issue}-{slug}");
    assert!(config.bootstrap.is_empty());
    assert_eq!(config.gate.junit, None);
    assert_eq!(config.gate.quick_timeout_minutes, 20);
    assert_eq!(config.gate.full_timeout_minutes, 45);
    assert_eq!(config.gate.baseline_red_limit, 0);
    assert_eq!(config.branch_types.defect, "fix");
    assert_eq!(config.branch_types.feature, "feat");
    assert_eq!(config.branch_types.task, "chore");
    assert_eq!(config.scope.allow, ["**"]);
    assert_eq!(config.scope.deny, [".github/**", ".savvagent/**"]);
    assert!(config.scope.immutable.is_empty());
    assert!(config.evidence.commands.is_empty());
    assert_eq!(config.budget.per_job_usd, None);
    assert_eq!(config.budget.retry_context_bytes, 20_000);
    assert_eq!(config.handoff.merge, MergeMode::Human);
    assert_eq!(config.handoff.after_merge, AfterMerge::AwaitDeploy);
    assert_eq!(config.handoff.poll_minutes, 5);
    assert_eq!(config.policy.escalate_to, None);
}

#[test]
fn escalate_to_names_who_acts() {
    let config = parse(&format!("{MINIMAL}[policy]\nescalate_to = \"Jo Doe\"\n")).expect("parses");
    assert_eq!(config.policy.escalate_to.as_deref(), Some("Jo Doe"));
    for bad in [
        "\"\"",
        "\"  \"",
        "\"a:b\"",
        "\"line\\nbreak\"",
        &format!("\"{}\"", "x".repeat(41)),
    ] {
        assert_names_key(
            &reject(&format!("[policy]\nescalate_to = {bad}\n")),
            "policy.escalate_to",
        );
    }
}

#[test]
fn poll_minutes_is_in_range() {
    let config = parse(&format!("{MINIMAL}[handoff]\npoll_minutes = 1\n")).expect("parses");
    assert_eq!(config.handoff.poll_minutes, 1);
    for bad in ["0", "1441"] {
        assert_names_key(
            &reject(&format!("[handoff]\npoll_minutes = {bad}\n")),
            "handoff.poll_minutes",
        );
    }
}

#[test]
fn float_budget_is_accepted() {
    let config = parse(&format!("{MINIMAL}[budget]\nper_job_usd = 2.5\n")).expect("parses");
    assert_eq!(config.budget.per_job_usd, Some(2.5));
}

#[test]
fn unknown_top_level_key() {
    let message = parse(&format!("retires = 1\n{MINIMAL}")).expect_err("rejected");
    assert_names_key(&message, "retires");
    assert!(message.contains("unknown key"), "{message}");
}

#[test]
fn unknown_nested_key() {
    let message = reject("[policy]\nretires = 1\n");
    assert_names_key(&message, "policy.retires");
    assert!(message.contains("unknown key"), "{message}");
}

#[test]
fn unknown_table() {
    assert_names_key(&reject("[polcy]\n"), "polcy");
}

#[test]
fn unknown_evidence_table_key() {
    assert_names_key(&reject("[evidence]\ncommand = {}\n"), "evidence.command");
}

#[test]
fn missing_gate() {
    let message = parse("[policy]\nretries = 1\n").expect_err("rejected");
    assert_names_key(&message, "gate");
    assert!(message.contains("missing"), "{message}");
}

#[test]
fn missing_gate_full() {
    let message = parse("[gate]\nquick = \"q\"\n").expect_err("rejected");
    assert_names_key(&message, "gate.full");
}

#[test]
fn wrong_type() {
    assert_names_key(&reject("[policy]\nretries = \"two\"\n"), "policy.retries");
}

#[test]
fn wrong_type_in_list() {
    assert_names_key(
        &reject("[policy]\nhuman_only = [\"dns\", 3]\n"),
        "policy.human_only[1]",
    );
}

#[test]
fn negative_number() {
    assert_names_key(&reject("[policy]\nretries = -1\n"), "policy.retries");
}

#[test]
fn out_of_range_numbers() {
    for (table, key, value) in [
        ("policy", "retries", "11"),
        ("policy", "max_resumes", "11"),
        ("policy", "fix_allowance_lines", "1001"),
        ("policy", "max_diff_lines", "0"),
        ("policy", "max_diff_lines", "1000001"),
        ("policy", "max_job_minutes", "1441"),
        ("gate", "baseline_red_limit", "10001"),
        ("budget", "retry_context_bytes", "1048577"),
        ("budget", "retry_context_bytes", "0"),
    ] {
        let text = if table == "gate" {
            format!("[gate]\nquick = \"q\"\nfull = \"f\"\n{key} = {value}\n")
        } else {
            format!("{MINIMAL}[{table}]\n{key} = {value}\n")
        };
        let message = parse(&text).expect_err("rejected");
        assert_names_key(&message, &format!("{table}.{key}"));
    }
}

#[test]
fn zero_minutes() {
    assert_names_key(
        &reject("[policy]\nstall_minutes = 0\n"),
        "policy.stall_minutes",
    );
    let message = parse("[gate]\nquick = \"q\"\nfull = \"f\"\nfull_timeout_minutes = 0\n")
        .expect_err("rejected");
    assert_names_key(&message, "gate.full_timeout_minutes");
}

#[test]
fn stall_not_below_max_job() {
    assert_names_key(
        &reject("[policy]\nstall_minutes = 90\nmax_job_minutes = 90\n"),
        "policy.stall_minutes",
    );
}

#[test]
fn empty_gate_command() {
    let message = parse("[gate]\nquick = \"q\"\nfull = \"  \"\n").expect_err("rejected");
    assert_names_key(&message, "gate.full");
}

#[test]
fn empty_bootstrap_command() {
    let message = parse(&format!("bootstrap = [\"ok\", \"\"]\n{MINIMAL}")).expect_err("rejected");
    assert_names_key(&message, "bootstrap[1]");
}

#[test]
fn bad_glob() {
    assert_names_key(
        &reject("[scope]\nallow = [\"crates/**\", \"a[\"]\n"),
        "scope.allow[1]",
    );
    assert_names_key(&reject("[scope]\ndeny = [\"\"]\n"), "scope.deny[0]");
}

#[test]
fn bad_merge_mode() {
    assert_names_key(&reject("[handoff]\nmerge = \"yolo\"\n"), "handoff.merge");
    assert_names_key(
        &reject("[handoff]\nafter_merge = \"deploy\"\n"),
        "handoff.after_merge",
    );
}

#[test]
fn bad_branch_format_placeholder() {
    let message = parse(&format!(
        "branch_format = \"{{kind}}/{{issue}}\"\n{MINIMAL}"
    ))
    .expect_err("rejected");
    assert_names_key(&message, "branch_format");
}

#[test]
fn branch_format_without_issue() {
    let message =
        parse(&format!("branch_format = \"{{type}}/{{slug}}\"\n{MINIMAL}")).expect_err("rejected");
    assert_names_key(&message, "branch_format");
}

#[test]
fn bad_branch_type() {
    assert_names_key(
        &reject("[branch_types]\ntask = \"Chore Stuff\"\n"),
        "branch_types.task",
    );
}

#[test]
fn bad_human_only_reasons() {
    assert_names_key(
        &reject("[policy]\nhuman_only = [\"dns\", \"dns\"]\n"),
        "policy.human_only[1]",
    );
    assert_names_key(
        &reject("[policy]\nhuman_only = [\"Not A Slug\"]\n"),
        "policy.human_only[0]",
    );
}

#[test]
fn bad_evidence_commands() {
    assert_names_key(
        &reject("[evidence.commands]\n\"Bad Name\" = \"x\"\n"),
        "evidence.commands.Bad Name",
    );
    assert_names_key(
        &reject("[evidence.commands]\ndb = \"\"\n"),
        "evidence.commands.db",
    );
}

#[test]
fn nonpositive_budget() {
    assert_names_key(&reject("[budget]\nper_job_usd = 0\n"), "budget.per_job_usd");
    assert_names_key(
        &reject("[budget]\nper_job_usd = -3.5\n"),
        "budget.per_job_usd",
    );
    assert_names_key(
        &reject("[budget]\nper_job_usd = inf\n"),
        "budget.per_job_usd",
    );
}

#[test]
fn syntax_error_reports_line() {
    let message = parse("[gate\nquick = 1\n").expect_err("rejected");
    assert!(message.contains("line 1"), "{message}");
}

#[test]
fn load_reads_file() {
    let mut file = tempfile::NamedTempFile::new().expect("temp file");
    file.write_all(MINIMAL.as_bytes()).expect("write");
    let config = RunnerConfig::load(file.path()).expect("loads");
    assert_eq!(config.gate.full, "f");
}

#[test]
fn load_rejects_oversized_file() {
    let mut file = tempfile::NamedTempFile::new().expect("temp file");
    file.write_all(MINIMAL.as_bytes()).expect("write");
    let padding = vec![b'#'; usize::try_from(MAX_CONFIG_BYTES).expect("fits")];
    file.write_all(&padding).expect("write");
    let message = RunnerConfig::load(file.path())
        .expect_err("rejected")
        .to_string();
    assert!(message.contains("larger than"), "{message}");
}

#[test]
fn load_rejects_non_utf8() {
    let mut file = tempfile::NamedTempFile::new().expect("temp file");
    file.write_all(b"[gate]\nquick = \"\xff\"\n")
        .expect("write");
    let message = RunnerConfig::load(file.path())
        .expect_err("rejected")
        .to_string();
    assert!(message.contains("UTF-8"), "{message}");
}

#[test]
fn unknown_key_message_in_full() {
    assert_eq!(
        reject("[handoff]\nmerg = \"auto\"\n"),
        "handoff.merg: unknown key (expected one of `merge`, `after_merge`, `poll_minutes`)"
    );
}

#[test]
fn junit_must_stay_inside_the_repo() {
    for junit in ["/etc/x.xml", "../x.xml", "target/../../x.xml"] {
        let text = format!("[gate]\nquick = \"q\"\nfull = \"f\"\njunit = \"{junit}\"\n");
        assert_names_key(&parse(&text).expect_err("rejected"), "gate.junit");
    }
    let text = "[gate]\nquick = \"q\"\nfull = \"f\"\njunit = \"target/junit.xml\"\n";
    parse(text).expect("a relative path is fine");
}

#[test]
fn branch_format_literal_text_is_ref_safe() {
    for format in [
        "-{issue}",
        "/{issue}",
        "a..b/{issue}",
        "feat {issue}",
        "x~{issue}",
        "x:{issue}",
    ] {
        let message =
            parse(&format!("branch_format = \"{format}\"\n{MINIMAL}")).expect_err("rejected");
        assert_names_key(&message, "branch_format");
    }
    parse(&format!(
        "branch_format = \"agents/{{type}}_{{issue}}.{{slug}}\"\n{MINIMAL}"
    ))
    .expect("ref-safe literal text is fine");
}

#[test]
fn load_refuses_a_symlink() {
    let dir = tempfile::tempdir().expect("temp dir");
    let secret = dir.path().join("secret");
    std::fs::write(&secret, "token = \"sav_clm_secretsecretsecret\"\n").expect("write");
    let link = dir.path().join("runner.toml");
    std::os::unix::fs::symlink(&secret, &link).expect("symlink");
    let message = RunnerConfig::load(&link).expect_err("refused").to_string();
    assert!(!message.contains("sav_clm_"), "{message}");
}

#[test]
fn load_refuses_a_fifo_without_blocking() {
    let dir = tempfile::tempdir().expect("temp dir");
    let fifo = dir.path().join("runner.toml");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo runs");
    assert!(status.success(), "mkfifo");
    let message = RunnerConfig::load(&fifo).expect_err("refused").to_string();
    assert!(message.contains("not a regular file"), "{message}");
}

#[test]
fn load_from_repo_reads_dot_savvagent_and_refuses_a_symlinked_dir() {
    let repo = tempfile::tempdir().expect("temp dir");
    std::fs::create_dir(repo.path().join(".savvagent")).expect("mkdir");
    std::fs::write(repo.path().join(".savvagent/runner.toml"), MINIMAL).expect("write");
    let config = RunnerConfig::load_from_repo(repo.path()).expect("loads");
    assert_eq!(config.gate.quick, "q");

    let other = tempfile::tempdir().expect("temp dir");
    std::fs::create_dir(other.path().join("real")).expect("mkdir");
    std::fs::write(other.path().join("real/runner.toml"), MINIMAL).expect("write");
    std::os::unix::fs::symlink(other.path().join("real"), other.path().join(".savvagent"))
        .expect("symlink");
    let message = RunnerConfig::load_from_repo(other.path())
        .expect_err("refused")
        .to_string();
    assert!(message.contains("not a directory"), "{message}");
}

#[test]
fn max_diff_lines_is_optional_and_read_when_set() {
    let config = parse(&format!("{MINIMAL}[policy]\nmax_diff_lines = 400\n")).expect("valid");
    assert_eq!(config.policy.max_diff_lines, Some(400));
}

/// RUN-28: a repository cannot grant itself egress, exposed directories or variables. Those live
/// only in the operator's host configuration; `runner.toml` has no key for them.
#[test]
fn runner_toml_has_no_sandbox_keys() {
    let base = "[gate]\nquick = \"q\"\nfull = \"f\"\n";
    for extra in [
        "egress = [\"evil.example.com\"]\n",
        "expose = [\"/home/runner/.ssh\"]\n",
        "env = { LD_PRELOAD = \"/x\" }\n",
        "[sandbox]\negress = [\"evil.example.com\"]\n",
    ] {
        let text = if extra.starts_with('[') {
            format!("{base}{extra}")
        } else {
            format!("{extra}{base}")
        };
        let err = RunnerConfig::from_toml_str(&text).expect_err(extra);
        assert!(err.to_string().contains("unknown key"), "{extra}: {err}");
    }
    let err = RunnerConfig::from_toml_str(&format!("{base}egress = [\"x.io\"]\n"))
        .expect_err("a gate key");
    assert!(err.to_string().contains("unknown key"), "{err}");
}

/// The runner repository's own `.savvagent/runner.toml` is valid, and keeps what its jobs may
/// change away from CI, the dependency policy, the toolchain pin and itself.
#[test]
fn the_runner_repos_own_config_is_valid() {
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let config = RunnerConfig::load_from_repo(&repo).expect("the runner's own runner.toml");
    assert_eq!(config.handoff.merge, MergeMode::Human);
    assert_eq!(config.handoff.after_merge, AfterMerge::Close);
    for denied in [
        ".github/**",
        ".savvagent/**",
        "deny.toml",
        "rust-toolchain.toml",
    ] {
        assert!(
            config.scope.deny.iter().any(|d| d == denied),
            "{denied} is denied"
        );
    }
    for gate in [&config.gate.quick, &config.gate.full] {
        assert!(gate.contains("cargo test --locked"), "{gate}");
    }
    assert!(config.gate.full.contains("cargo fmt --all --check"));
    assert!(config.gate.full.contains("-D warnings"));
    assert!(config.budget.per_job_usd.is_some());
}
