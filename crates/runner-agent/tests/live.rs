//! Live smoke tests: a real `claude` in a real sandbox, against the model API, which it reaches
//! through the runner's model endpoint (the key stays in the runner).
//!
//! They need, beyond the sandbox host setup in the README:
//! - `ANTHROPIC_API_KEY`: a model API key (a dedicated, spend-capped one), for
//!   `live_claude_reads_a_file_in_the_sandbox` only; `live_the_model_api_is_reached_through_the_runner`
//!   uses a deliberately invalid key and needs none;
//! - `SAVVAGENT_TEST_CLAUDE`: the absolute path of a supported `claude` binary that the slot's
//!   uid can read and execute (the default install under `~/.local/share/claude` is 0700, so
//!   install a copy elsewhere, under `/opt` say);
//! - `SAVVAGENT_TEST_HELPER`: the built `savvagent-sandbox-helper`;
//! - `SAVVAGENT_TEST_SLOT_HOME`: an absolute path, not yet existing, for slot 1's home;
//! - `SAVVAGENT_TEST_RUNTIME_DIR`: a 0700 directory of the runner's own, for proxy sockets.
//!
//! They are `#[ignore]`d, so `cargo test` reports it as ignored (not a pass); run it with
//! `cargo test -p savvagent-runner-agent --test live -- --ignored`. Even then, without the variables
//! it prints `SKIP` and returns. `just ci` doesn't run it; the recorded-stream tests in `claude.rs` are
//! what `just ci` checks.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use savvagent_run_store::RunStore;
use savvagent_runner_agent::claude::{ClaudeCodeAdapter, ClaudeConfig};
use savvagent_runner_agent::{AgentAdapter, AgentEvent, ApiKey, RunRequest};
use savvagent_sandbox::{Executor, SandboxConfig, SubordinateIds};

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

#[test]
#[ignore = "live: needs ANTHROPIC_API_KEY, a supported claude and a sandbox host; run with --ignored"]
fn live_claude_reads_a_file_in_the_sandbox() {
    let (Some(key), Some(claude), Some(helper), Some(home), Some(runtime)) = (
        var("ANTHROPIC_API_KEY"),
        var("SAVVAGENT_TEST_CLAUDE"),
        var("SAVVAGENT_TEST_HELPER"),
        var("SAVVAGENT_TEST_SLOT_HOME"),
        var("SAVVAGENT_TEST_RUNTIME_DIR"),
    ) else {
        eprintln!(
            "SKIP live_claude_reads_a_file_in_the_sandbox: ANTHROPIC_API_KEY, \
             SAVVAGENT_TEST_CLAUDE, SAVVAGENT_TEST_HELPER, SAVVAGENT_TEST_SLOT_HOME and \
             SAVVAGENT_TEST_RUNTIME_DIR are not all set (this is not a pass)"
        );
        return;
    };
    let slot = SubordinateIds::for_current_user()
        .and_then(|ids| ids.slot(1))
        .expect("subordinate ids");
    let home = PathBuf::from(home);
    // Beside the home, not in it: the runner can't enter the slot's 0700 home once it is handed
    // over, and it checks the worktree's path.
    let worktree = PathBuf::from(format!("{}-wt", home.display()));
    let agent_home = home.join("agent");
    for dir in [&worktree, &agent_home] {
        std::fs::create_dir_all(dir).expect("mkdir");
    }
    std::fs::write(worktree.join("note.txt"), "hello from the live test\n").expect("write");
    let executor = Executor::new(SandboxConfig::new(
        slot,
        home.clone(),
        PathBuf::from(helper),
        PathBuf::from(runtime),
    ))
    .expect("sandbox host setup");
    executor.prepare_home(&home).expect("hand over the home");
    executor
        .prepare_workspace(&worktree)
        .expect("hand over the worktree");

    let config = ClaudeConfig::new(&claude, ApiKey::new(key).expect("key")).expect("config");
    let adapter = ClaudeCodeAdapter::new(config, Arc::new(executor));
    let info = adapter.preflight().expect("preflight");
    eprintln!("claude {}", info.version);
    let run = adapter
        .start(RunRequest {
            worktree,
            agent_home,
            contract: "Read note.txt with the Read tool and reply with its first line only.".into(),
            timeout: Duration::from_secs(180),
            extra_egress: vec![],
            extra_expose: vec![],
            extra_env: vec![],
            max_budget_usd: Some(0.5),
            transcript: None,
        })
        .expect("start");
    let mut saw = (false, false, false);
    loop {
        match run
            .events()
            .recv_timeout(Duration::from_secs(200))
            .expect("an event")
        {
            AgentEvent::ToolCall { tool, .. } if tool == "Read" => saw.0 = true,
            AgentEvent::Usage { .. } => saw.1 = true,
            AgentEvent::Exit { code, .. } => {
                saw.2 = code == Some(0);
                break;
            }
            _ => {}
        }
    }
    assert_eq!(saw, (true, true, true), "Read call, usage, clean exit");
}

/// RUN-16: claude in the sandbox reaches the real model API only through the runner's model
/// endpoint, which adds the key. With a deliberately invalid key, the API's own authentication
/// error in the transcript shows the whole path worked: `ANTHROPIC_BASE_URL` on loopback inside
/// the sandbox, `NO_PROXY`, the service bridge, the token check and TLS to the API with the key
/// added. The sandbox has no egress to the API at all.
#[test]
#[ignore = "live: needs a supported claude and a sandbox host (no API key); run with --ignored"]
fn live_the_model_api_is_reached_through_the_runner() {
    let (Some(claude), Some(helper), Some(home), Some(runtime)) = (
        var("SAVVAGENT_TEST_CLAUDE"),
        var("SAVVAGENT_TEST_HELPER"),
        var("SAVVAGENT_TEST_SLOT_HOME"),
        var("SAVVAGENT_TEST_RUNTIME_DIR"),
    ) else {
        eprintln!(
            "SKIP live_the_model_api_is_reached_through_the_runner: SAVVAGENT_TEST_CLAUDE, \
             SAVVAGENT_TEST_HELPER, SAVVAGENT_TEST_SLOT_HOME and SAVVAGENT_TEST_RUNTIME_DIR are \
             not all set (this is not a pass)"
        );
        return;
    };
    let slot = SubordinateIds::for_current_user()
        .and_then(|ids| ids.slot(2))
        .expect("subordinate ids");
    let home = PathBuf::from(home);
    // The worktree sits beside the home, handed over as a workspace: the runner can't enter the
    // slot's 0700 home once it is handed over, and it checks the worktree's path.
    let worktree = PathBuf::from(format!("{}-wt", home.display()));
    let agent_home = home.join("agent");
    for dir in [&worktree, &agent_home] {
        std::fs::create_dir_all(dir).expect("mkdir");
    }
    let executor = Executor::new(SandboxConfig::new(
        slot,
        home.clone(),
        PathBuf::from(helper),
        PathBuf::from(runtime),
    ))
    .expect("sandbox host setup");
    executor.prepare_home(&home).expect("hand over the home");
    executor
        .prepare_workspace(&worktree)
        .expect("hand over the worktree");
    let store_dir = tempfile::tempdir().expect("tmp");
    let store = RunStore::open(store_dir.path().join("runs"));
    let job = store
        .create_run("job-live", "RUN-16", time::OffsetDateTime::now_utc())
        .expect("run");

    let key = "sk-ant-api03-deliberately-invalid-live-check-key";
    let config = ClaudeConfig::new(&claude, ApiKey::new(key).expect("key")).expect("config");
    let executor = Arc::new(executor);
    let adapter = ClaudeCodeAdapter::new(config, Arc::clone(&executor) as Arc<_>);
    adapter.preflight().expect("preflight");
    let run = adapter
        .start(RunRequest {
            worktree,
            agent_home,
            contract: "Reply with the word ok.".into(),
            timeout: Duration::from_secs(180),
            extra_egress: vec![],
            extra_expose: vec![],
            extra_env: vec![],
            max_budget_usd: Some(0.05),
            transcript: Some(job.clone()),
        })
        .expect("start");
    loop {
        if let AgentEvent::Exit { .. } = run
            .events()
            .recv_timeout(Duration::from_secs(200))
            .expect("an event")
        {
            break;
        }
    }
    drop(run);
    let _ = executor.reclaim_workspace(&PathBuf::from(format!("{}-wt", home.display())));
    let _ = executor.reclaim_home(&home);
    let text = std::fs::read_to_string(job.dir().join("transcript.jsonl")).expect("transcript");
    eprintln!("{text}");
    assert!(
        text.contains("authentication_error") || text.contains("Invalid API key"),
        "the API's own auth error"
    );
    assert!(
        !text.contains("runner's model proxy"),
        "the proxy refused the agent"
    );
    assert!(!text.contains(key));
}
