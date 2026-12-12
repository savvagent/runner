//! This repository's own `.savvagent/runner.toml` (RUN-48).
//!
//! The quick gate writes JUnit through cargo-nextest's `ci` profile, and the runner reads the
//! file at `gate.junit`. The path is nextest's `<target>/nextest/<profile>/<junit.path>`, so the
//! profile the gate runs, the profile `.config/nextest.toml` defines and `gate.junit` must agree:
//! if they drift, every gate run is red ("no file was written") and no job on this repo can start.

use std::path::{Path, PathBuf};

use savvagent_runner_config::RunnerConfig;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn the_quick_gate_writes_the_junit_the_runner_reads() {
    let root = repo_root();
    let config = RunnerConfig::load_from_repo(&root).expect("this repo's runner.toml loads");

    let junit = config
        .gate
        .junit
        .as_deref()
        .expect("gate.junit is set, so test ids can be checked as evidence");
    assert_eq!(junit, "target/nextest/ci/junit.xml");
    let parts: Vec<&str> = junit.split('/').collect();
    let [target, "nextest", profile, file] = parts[..] else {
        panic!("gate.junit is not <target>/nextest/<profile>/<file>: {junit}");
    };
    assert_eq!(target, "target", "the worktree's own target directory");

    let quick = &config.gate.quick;
    assert!(
        quick.starts_with(
            "export NO_PROXY=localhost,127.0.0.1,::1 no_proxy=localhost,127.0.0.1,::1 && "
        ),
        "runner-mcp's loopback tests need the proxy exemption: {quick}"
    );
    // nextest runs no doctests, so cargo test runs them, first: a doctest failure then leaves no
    // JUnit and the run is red as a whole, which a baseline's failing tests can't cover.
    assert!(
        quick.contains(&format!(
            "cargo test --locked --workspace --doc && cargo nextest run --locked --workspace --profile {profile} "
        )),
        "the gate runs doctests, then nextest's {profile} profile: {quick}"
    );
    // The profile decides which tests count, so the runner's agent must not edit it.
    assert!(
        config.scope.deny.iter().any(|glob| glob == ".config/**"),
        "[scope] deny covers .config/**"
    );

    let nextest = std::fs::read_to_string(root.join(".config/nextest.toml"))
        .expect("read .config/nextest.toml");
    let nextest: toml::Table = nextest.parse().expect(".config/nextest.toml parses");
    // Nothing else: a `[profile.default]` is inherited by every profile, and a `default-filter`,
    // `overrides` or `retries` there or here could drop or retry failing tests unseen.
    let keys = |t: &toml::Table| {
        let mut keys: Vec<String> = t.keys().cloned().collect();
        keys.sort();
        keys
    };
    assert_eq!(keys(&nextest), ["profile"], ".config/nextest.toml");
    let profiles = nextest["profile"].as_table().expect("[profile] is a table");
    assert_eq!(keys(profiles), [profile], ".config/nextest.toml profiles");
    let profile_table = profiles[profile]
        .as_table()
        .unwrap_or_else(|| panic!("[profile.{profile}] is a table"));
    assert_eq!(
        keys(profile_table),
        ["fail-fast", "junit", "retries"],
        "[profile.{profile}] keys"
    );
    let junit_table = profile_table["junit"]
        .as_table()
        .unwrap_or_else(|| panic!("[profile.{profile}.junit] is a table"));
    assert_eq!(
        keys(junit_table),
        ["path"],
        "[profile.{profile}.junit] keys"
    );
    assert_eq!(
        profile_table
            .get("junit")
            .and_then(|j| j.get("path"))
            .and_then(|p| p.as_str()),
        Some(file),
        "[profile.{profile}.junit] path is the file gate.junit names"
    );
    // One run names every failing test: the baseline and blame need the whole set.
    assert_eq!(
        profile_table.get("fail-fast").and_then(|f| f.as_bool()),
        Some(false),
        "[profile.{profile}] fail-fast = false"
    );
    // A retried pass would report a failing test as passed.
    assert_eq!(
        profile_table.get("retries").and_then(|r| r.as_integer()),
        Some(0),
        "[profile.{profile}] retries = 0"
    );
}
