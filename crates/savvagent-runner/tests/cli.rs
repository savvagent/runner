//! End-to-end checks of the `savvagent-runner` binary's command line.

use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_savvagent-runner"))
        .args(args)
        .output()
        .expect("the savvagent-runner binary runs")
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("stdout is UTF-8")
}

/// The checkout's HEAD, when git can read it: the commit every gate run builds from.
fn checkout_head() -> Option<String> {
    let output = Command::new("git")
        .args(["-C", env!("CARGO_MANIFEST_DIR"), "rev-parse", "HEAD"])
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8(output.stdout).ok())
        .flatten()
        .map(|s| s.trim().to_owned())
}

#[test]
fn version_prints_name_and_stamped_version() {
    let want = format!("savvagent-runner {}", savvagent_runner_mcp::VERSION);
    for flag in ["--version", "-V"] {
        let output = run(&[flag]);
        assert!(output.status.success(), "{flag} exits 0");
        assert_eq!(stdout(&output).trim(), want, "{flag} output");
    }
    // RUN-58 AC-1: built in a checkout, the version carries its commit.
    if let Some(head) = checkout_head() {
        assert_eq!(
            want,
            format!(
                "savvagent-runner {}+g{}",
                env!("CARGO_PKG_VERSION"),
                &head[..12]
            )
        );
    }
}

#[test]
fn version_command_prints_the_version_and_build_commit_offline() {
    let output = run(&["version"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let commit =
        savvagent_runner_mcp::BUILD_COMMIT.unwrap_or("unknown (built outside a git checkout)");
    assert_eq!(
        stdout(&output),
        format!(
            "savvagent-runner {}\ncommit  {commit}\n",
            savvagent_runner_mcp::VERSION
        )
    );
    if let Some(head) = checkout_head() {
        assert_eq!(savvagent_runner_mcp::BUILD_COMMIT, Some(head.as_str()));
    }
}

#[test]
fn help_prints_usage() {
    for flag in ["--help", "-h"] {
        let output = run(&[flag]);
        assert!(output.status.success(), "{flag} exits 0");
        let text = stdout(&output);
        assert!(
            text.contains("Usage: savvagent-runner"),
            "{flag} output: {text}"
        );
        assert!(text.contains("--version"), "{flag} output: {text}");
    }
}

#[test]
fn no_arguments_prints_help_and_succeeds() {
    let output = run(&[]);
    assert!(output.status.success(), "no arguments exits 0");
    assert!(stdout(&output).contains("Usage: savvagent-runner"));
}

#[test]
fn unknown_flag_is_rejected() {
    let output = run(&["--no-such-flag"]);
    assert_eq!(
        output.status.code(),
        Some(2),
        "clap's usage-error exit code"
    );
    assert!(output.stdout.is_empty(), "errors go to stderr only");
}

// `status`, `show` and `logs` over the committed fixture store (RUN-3 AC-3). Every fixture run is
// in a terminal phase, so elapsed times are fixed (end minus start) and the output is exact.

fn fixture_runs() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/runs")
}

fn run_on_fixtures(args: &[&str]) -> Output {
    let runs = fixture_runs();
    let mut full = vec!["--runs-dir", runs.to_str().expect("UTF-8 path")];
    full.extend_from_slice(args);
    run(&full)
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("stderr is UTF-8")
}

const STATUS: &str = "\
job-103  RUN-12  escalated  45s     retries 0  $0.00
job-101  RUN-3   done       2h02m   retries 0  $1.25
job-102  RUN-7   failed     47m05s  retries 2  $7.50
";

#[test]
fn status_prints_one_line_per_job() {
    let output = run_on_fixtures(&["status"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(stdout(&output), STATUS);
}

fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).expect("mkdir");
    for entry in std::fs::read_dir(from).expect("read fixtures") {
        let entry = entry.expect("entry");
        let target = to.join(entry.file_name());
        if entry.path().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).expect("copy");
        }
    }
}

#[test]
fn status_uses_xdg_data_home() {
    let data = tempfile::tempdir().expect("temp dir");
    copy_dir(&fixture_runs(), &data.path().join("savvagent-runner/runs"));
    let output = Command::new(env!("CARGO_BIN_EXE_savvagent-runner"))
        .arg("status")
        .env("XDG_DATA_HOME", data.path())
        .env("HOME", "/nonexistent")
        .output()
        .expect("runs");
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(stdout(&output), STATUS);
}

#[test]
fn status_falls_back_to_home() {
    let home = tempfile::tempdir().expect("temp dir");
    copy_dir(
        &fixture_runs(),
        &home.path().join(".local/share/savvagent-runner/runs"),
    );
    let output = Command::new(env!("CARGO_BIN_EXE_savvagent-runner"))
        .arg("status")
        .env_remove("XDG_DATA_HOME")
        .env("HOME", home.path())
        .output()
        .expect("runs");
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(stdout(&output), STATUS);
}

#[test]
fn status_with_no_runs() {
    let empty = tempfile::tempdir().expect("temp dir");
    let dir = empty.path().join("runs");
    let output = run(&["--runs-dir", dir.to_str().expect("UTF-8"), "status"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(stdout(&output), format!("no runs in {}\n", dir.display()));
}

#[test]
fn status_lists_an_unreadable_run() {
    let data = tempfile::tempdir().expect("temp dir");
    let runs = data.path().join("runs");
    copy_dir(&fixture_runs(), &runs);
    std::fs::write(runs.join("job-103/summary.json"), b"{broken").expect("corrupt");
    let output = run(&["--runs-dir", runs.to_str().expect("UTF-8"), "status"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 3, "{text}");
    assert!(lines[0].starts_with("job-101  RUN-3"), "{text}");
    assert!(lines[2].starts_with("job-103  (unreadable: "), "{text}");
}

#[test]
fn show_prints_timeline_and_detector_hits() {
    let output = run_on_fixtures(&["show", "job-102"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        stdout(&output),
        "\
job      job-102
issue    RUN-7
phase    failed
elapsed  47m05s
retries  2
cost     $7.50

timeline:
  2026-12-10T10:00:00Z  claimed
  2026-12-10T10:00:30Z  preparing
  2026-12-10T10:02:00Z  working
  2026-12-10T10:17:00Z  retrying 1
  2026-12-10T10:30:00Z  verifying
  2026-12-10T10:33:00Z  retrying 2
  2026-12-10T10:47:05Z  failed

detector hits:
  2026-12-10T10:17:00Z  stall  no change for 15 minutes after editing src/lib.rs
  2026-12-10T10:47:00Z  loop  same failing test after 3 edits: store::tests::modes\\u{1b}[31m
"
    );
}

#[test]
fn show_without_detector_hits() {
    let output = run_on_fixtures(&["show", "job-103"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stdout(&output).ends_with("detector hits:\n  none\n"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn show_unknown_job_fails() {
    let output = run_on_fixtures(&["show", "job-999"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(
        stderr(&output),
        "savvagent-runner: no run for job job-999\n"
    );
}

#[test]
fn show_invalid_job_id_fails() {
    let output = run_on_fixtures(&["show", "../job-101"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stderr(&output), "savvagent-runner: invalid job id\n");
}

#[test]
fn logs_prints_raw_events() {
    let output = run_on_fixtures(&["logs", "job-101"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let expected = std::fs::read(fixture_runs().join("job-101/events.jsonl")).expect("fixture");
    assert_eq!(output.stdout, expected);
}

#[test]
fn logs_without_events_fails() {
    let output = run_on_fixtures(&["logs", "job-103"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        stderr(&output),
        "savvagent-runner: no events recorded for job job-103\n"
    );
}

#[test]
fn logs_unknown_job_fails() {
    let output = run_on_fixtures(&["logs", "job-999"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        stderr(&output),
        "savvagent-runner: no run for job job-999\n"
    );
}

#[test]
fn reading_the_fixtures_changes_nothing() {
    let before = std::fs::read(fixture_runs().join("job-101/summary.json")).expect("fixture");
    run_on_fixtures(&["status"]);
    run_on_fixtures(&["show", "job-101"]);
    run_on_fixtures(&["logs", "job-101"]);
    let after = std::fs::read(fixture_runs().join("job-101/summary.json")).expect("fixture");
    assert_eq!(before, after);
}

#[test]
fn show_error_on_a_hostile_summary_is_terminal_safe() {
    let data = tempfile::tempdir().expect("temp dir");
    let runs = data.path().join("runs");
    copy_dir(&fixture_runs(), &runs);
    std::fs::write(
        runs.join("job-103/summary.json"),
        "{\"schema\":1,\"current\":{\"phase\":\"\\u001b]0;pwned\\u0007\"}}",
    )
    .expect("write");
    let output = run(&[
        "--runs-dir",
        runs.to_str().expect("UTF-8"),
        "show",
        "job-103",
    ]);
    assert_eq!(output.status.code(), Some(1));
    assert!(!output.stderr.contains(&0x1b), "{}", stderr(&output));
    assert!(!stderr(&output).contains("pwned"), "{}", stderr(&output));
}

/// The keyring is out of reach (no session bus), so a test never reads the operator's.
const NO_KEYRING: &str = "unix:path=/nonexistent/savvagent-runner-test-bus";

/// `run` with the model key and GitHub token set to fake values, no `SAVVAGENT_TOKEN`, no
/// keyring, and `args`.
fn run_with_fake_secrets(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_savvagent-runner"))
        .arg("run")
        .args(args)
        .env_remove("SAVVAGENT_TOKEN")
        .env("DBUS_SESSION_BUS_ADDRESS", NO_KEYRING)
        .env("ANTHROPIC_API_KEY", "fake-anthropic-key-0002")
        .env("GH_TOKEN", "fake-github-token-0003")
        .output()
        .expect("the savvagent-runner binary runs")
}

/// RUN-36: a personal token in `SAVVAGENT_TOKEN` stops `run` before anything else, naming
/// `login`, and is never echoed.
#[test]
fn run_refuses_a_personal_token_naming_login() {
    let dir = tempfile::tempdir().expect("tempdir");
    let missing = dir.path().join("absent.toml");
    let output = Command::new(env!("CARGO_BIN_EXE_savvagent-runner"))
        .args(["run", "--config", missing.to_str().expect("utf-8")])
        .args([
            "--runs-dir",
            dir.path().join("runs").to_str().expect("utf-8"),
        ])
        .env("SAVVAGENT_TOKEN", "fake-savvagent-token-0001")
        .env("DBUS_SESSION_BUS_ADDRESS", NO_KEYRING)
        .env("ANTHROPIC_API_KEY", "fake-anthropic-key-0002")
        .env("GH_TOKEN", "fake-github-token-0003")
        .output()
        .expect("the savvagent-runner binary runs");
    assert!(!output.status.success());
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(err.contains("SAVVAGENT_TOKEN"), "{err}");
    assert!(err.contains("savvagent-runner login"), "{err}");
    assert!(
        !err.contains("cannot read"),
        "refused before the config: {err}"
    );
    assert!(!err.contains("fake-savvagent-token-0001"), "{err}");
}

#[test]
fn run_with_a_missing_config_fails_without_contacting_anything() {
    let dir = tempfile::tempdir().expect("tempdir");
    let missing = dir.path().join("absent.toml");
    let runs = dir.path().join("runs");
    let output = run_with_fake_secrets(&[
        "--config",
        missing.to_str().expect("utf-8"),
        "--runs-dir",
        runs.to_str().expect("utf-8"),
    ]);
    assert!(!output.status.success());
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(err.contains("cannot read"), "{err}");
}

#[test]
fn run_refuses_a_config_with_a_secret_field_and_never_echoes_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join("config.toml");
    std::fs::write(&config, "token = \"fake-pasted-secret-9999\"\n").expect("write");
    let runs = dir.path().join("runs");
    let output = run_with_fake_secrets(&[
        "--config",
        config.to_str().expect("utf-8"),
        "--runs-dir",
        runs.to_str().expect("utf-8"),
    ]);
    assert!(!output.status.success());
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(err.contains("unknown field"), "{err}");
    assert!(!err.contains("fake-pasted-secret-9999"), "{err}");
    for fake in ["fake-anthropic-key-0002", "fake-github-token-0003"] {
        assert!(!err.contains(fake), "{err}");
    }
}

#[test]
fn run_installs_the_log_before_reading_the_config() {
    let dir = tempfile::tempdir().expect("tempdir");
    let missing = dir.path().join("absent.toml");
    let runs = dir.path().join("runs");
    let output = Command::new(env!("CARGO_BIN_EXE_savvagent-runner"))
        .args(["run", "--config", missing.to_str().expect("utf-8")])
        .args(["--runs-dir", runs.to_str().expect("utf-8")])
        .env_remove("SAVVAGENT_TOKEN")
        .env("DBUS_SESSION_BUS_ADDRESS", NO_KEYRING)
        .env("ANTHROPIC_API_KEY", "fake-anthropic-key-0002")
        .env("GH_TOKEN", "fake-github-token-0003")
        .env("SAVVAGENT_RUNNER_LOG", "warn,=[")
        .output()
        .expect("the savvagent-runner binary runs");
    assert!(!output.status.success());
    let err = String::from_utf8_lossy(&output.stderr);
    // The bad filter stops it before the (missing) config is read.
    assert!(
        err.contains("SAVVAGENT_RUNNER_LOG is not a valid filter"),
        "{err}"
    );
    assert!(!err.contains("cannot read"), "{err}");
}

/// RUN-34 AC-6: `run` outside a configured repository refuses, naming `--all` and `init`,
/// before it sets anything up.
#[test]
fn run_outside_a_configured_repo_refuses_naming_all_and_init() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join("config.toml");
    std::fs::write(
        &config,
        format!(
            "slots = 1\nclaude = \"/bin/true\"\ngh = \"/usr/bin/gh\"\nhelper = \"/bin/true\"\n\
             [commit]\nname = \"n\"\nemail = \"e@example.com\"\n[[repos]]\nslug = \"runner\"\n\
             github = \"savvagent/runner\"\nclone = {:?}\n",
            dir.path().join("clone").display().to_string()
        ),
    )
    .expect("write");
    let elsewhere = dir.path().join("elsewhere");
    std::fs::create_dir_all(&elsewhere).expect("dir");
    let output = Command::new(env!("CARGO_BIN_EXE_savvagent-runner"))
        .current_dir(&elsewhere)
        .args(["run", "--config", config.to_str().expect("utf-8")])
        .args([
            "--runs-dir",
            dir.path().join("runs").to_str().expect("utf-8"),
        ])
        .env_remove("SAVVAGENT_TOKEN")
        .env("DBUS_SESSION_BUS_ADDRESS", NO_KEYRING)
        .env("ANTHROPIC_API_KEY", "fake-anthropic-key-0002")
        .env("GH_TOKEN", "fake-github-token-0003")
        .output()
        .expect("the savvagent-runner binary runs");
    assert!(!output.status.success());
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(err.contains("run --all"), "{err}");
    assert!(err.contains("savvagent-runner init"), "{err}");
    assert!(
        !err.contains("XDG_RUNTIME_DIR"),
        "refused before the setup: {err}"
    );
}

/// RUN-34: `init` outside a git checkout says so and writes nothing.
#[test]
fn init_outside_a_checkout_refuses_and_writes_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join("cfg/config.toml");
    let output = Command::new(env!("CARGO_BIN_EXE_savvagent-runner"))
        .current_dir(dir.path())
        .args(["init", "--config", config.to_str().expect("utf-8")])
        .args([
            "--runs-dir",
            dir.path().join("runs").to_str().expect("utf-8"),
        ])
        .env("DBUS_SESSION_BUS_ADDRESS", NO_KEYRING)
        .output()
        .expect("the savvagent-runner binary runs");
    assert!(!output.status.success());
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(err.contains("not inside a git checkout"), "{err}");
    assert!(!config.exists());
}

/// A fake Secret Service on its own socket whose default collection is locked, recording the
/// methods called. The socket's directory lives as long as the returned guard.
fn locked_keyring_bus() -> (
    String,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    tempfile::TempDir,
) {
    use savvagent_runner_mcp::dbus::{Value, fake};
    let dir = tempfile::tempdir().expect("tempdir");
    let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = std::sync::Arc::clone(&calls);
    let address = fake::serve(&dir.path().join("bus"), move |_, member, _| {
        seen.lock().expect("lock").push(member.to_owned());
        match member {
            "ReadAlias" => Ok(vec![Value::Path(
                "/org/freedesktop/secrets/collection/login".into(),
            )]),
            "Get" => Ok(vec![Value::Variant(Box::new(Value::Bool(true)))]),
            "OpenSession" => Ok(vec![
                Value::Variant(Box::new(Value::Str(String::new()))),
                Value::Path("/org/freedesktop/secrets/session/s1".into()),
            ]),
            _ => Ok(vec![]),
        }
    });
    (address, calls, dir)
}

/// RUN-62: the keyring password is read from a terminal only. Piped in, it is refused before the
/// Secret Service hears of it, and the exit is non-zero.
#[test]
fn keyring_never_reads_the_password_from_a_pipe() {
    use std::io::Write as _;
    use std::process::Stdio;
    let (address, calls, _dir) = locked_keyring_bus();
    let mut child = Command::new(env!("CARGO_BIN_EXE_savvagent-runner"))
        .arg("keyring")
        .env("DBUS_SESSION_BUS_ADDRESS", &address)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("runs");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(b"pw-from-a-pipe\n")
        .expect("write");
    let output = child.wait_with_output().expect("exits");
    assert!(!output.status.success());
    let err = stderr(&output);
    assert!(err.contains("only from a terminal"), "{err}");
    assert!(!err.contains("pw-from-a-pipe") && !stdout(&output).contains("pw-from-a-pipe"));
    let calls = calls.lock().expect("lock");
    assert!(
        !calls
            .iter()
            .any(|c| c.contains("Password") || c == "OpenSession"),
        "{calls:?}"
    );
}

/// RUN-62: with no session bus, `keyring` fails with a non-zero exit, never a success.
#[test]
fn keyring_without_a_session_bus_is_an_error() {
    let output = Command::new(env!("CARGO_BIN_EXE_savvagent-runner"))
        .arg("keyring")
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .env("XDG_RUNTIME_DIR", "/nonexistent-runtime-dir")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("runs");
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("no session bus"),
        "{}",
        stderr(&output)
    );
}

/// RUN-62 AC-3: the README's manual-setup and service sections give the headless first-run and
/// after-reboot steps with `savvagent-runner keyring`, and warn off `gnome-keyring-daemon
/// --unlock`.
#[test]
fn the_readme_documents_the_headless_keyring_steps() {
    let readme = include_str!("../../../README.md");
    let section = |title: &str| {
        let start = readme.find(title).unwrap_or_else(|| panic!("{title}"));
        let rest = &readme[start + title.len()..];
        let end = rest.find("\n### ").unwrap_or(rest.len());
        &rest[..end]
    };
    for title in [
        "### Manual setup (reference)",
        "### Running as a systemd user service",
    ] {
        let text = section(title);
        assert!(text.contains("savvagent-runner keyring"), "{title}");
        assert!(text.contains("reboot"), "{title}");
        assert!(text.contains("gnome-keyring-daemon --unlock"), "{title}");
        assert!(text.contains("orphan"), "{title}");
    }
}
