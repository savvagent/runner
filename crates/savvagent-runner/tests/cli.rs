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

#[test]
fn version_prints_name_and_crate_version() {
    for flag in ["--version", "-V"] {
        let output = run(&[flag]);
        assert!(output.status.success(), "{flag} exits 0");
        assert_eq!(
            stdout(&output).trim(),
            format!("savvagent-runner {}", env!("CARGO_PKG_VERSION")),
            "{flag} output",
        );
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
