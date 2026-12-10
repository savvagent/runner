//! The supervisor loop over scripted event streams on virtual time (AC-1 to AC-4). Nothing here
//! sleeps: waits advance a ManualClock.

#![allow(clippy::unwrap_used)]

use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use savvagent_run_store::{Phase, Run, RunStore};
use savvagent_runner_agent::{AgentError, AgentEvent, AgentRun, ExecStatus};
use savvagent_runner_config::RunnerConfig;
use savvagent_runner_supervisor::{
    ChannelSource, Clock, Handoff, HandoffError, ManualClock, NoHandoff, Outcome, RepoPath,
    ScopeCheck, ScriptedSource, Step, StopFlag, Supervisor, SupervisorParts, SupervisorSettings,
    Worktree, WorktreeError,
};
use time::OffsetDateTime;
use time::macros::datetime;

const T0: OffsetDateTime = datetime!(2026-12-10 12:00 UTC);
const MIN: Duration = Duration::from_secs(60);
const SENTINEL: &str = "SENTINEL-7f3a";

// ---- fakes ----

#[derive(Default)]
struct AgentLog {
    terminates: usize,
    stops: usize,
    resumes: Vec<String>,
}

struct FakeAgent {
    rx: Receiver<AgentEvent>,
    log: Arc<Mutex<AgentLog>>,
    fail_stop: bool,
    /// Where `terminate` sends the process's Exit, for an agent that obeys SIGTERM.
    exit_on_terminate: Option<Sender<AgentEvent>>,
}

impl FakeAgent {
    fn new() -> (Self, Sender<AgentEvent>, Arc<Mutex<AgentLog>>) {
        let (tx, rx) = channel();
        let log = Arc::new(Mutex::new(AgentLog::default()));
        (
            Self {
                rx,
                log: Arc::clone(&log),
                fail_stop: false,
                exit_on_terminate: None,
            },
            tx,
            log,
        )
    }
}

impl AgentRun for FakeAgent {
    fn events(&self) -> &Receiver<AgentEvent> {
        &self.rx
    }

    fn resume(&mut self, message: &str) -> Result<(), AgentError> {
        self.log.lock().unwrap().resumes.push(message.to_owned());
        Ok(())
    }

    fn terminate(&mut self) -> Result<(), AgentError> {
        self.log.lock().unwrap().terminates += 1;
        if let Some(tx) = &self.exit_on_terminate {
            tx.send(AgentEvent::Exit { at: T0, code: None }).unwrap();
        }
        Ok(())
    }

    fn stop(&mut self) -> Result<ExecStatus, AgentError> {
        self.log.lock().unwrap().stops += 1;
        if self.fail_stop {
            return Err(AgentError::Invalid("cannot stop".into()));
        }
        Ok(ExecStatus::Signaled(9))
    }
}

#[derive(Default)]
struct TreeState {
    /// (appears at, path): a change the agent makes at that time.
    changes: Vec<(OffsetDateTime, RepoPath)>,
    /// When the fingerprint changes, if ever.
    fingerprint_changes_at: Vec<OffsetDateTime>,
    at_base: Vec<RepoPath>,
    reverted: Vec<RepoPath>,
    /// `.git` entries only the authoritative walk finds.
    nested: Vec<RepoPath>,
    fail_fingerprint: bool,
    fail_revert: bool,
}

struct FakeTree {
    clock: ManualClock,
    state: Arc<Mutex<TreeState>>,
}

impl Worktree for FakeTree {
    fn fingerprint(&mut self) -> Result<[u8; 32], WorktreeError> {
        if self.state.lock().unwrap().fail_fingerprint {
            return Err(WorktreeError::Unsupported("unreadable"));
        }
        let now = self.clock.now();
        let n = self
            .state
            .lock()
            .unwrap()
            .fingerprint_changes_at
            .iter()
            .filter(|t| **t <= now)
            .count();
        Ok([n as u8; 32])
    }

    fn changed_paths(&mut self) -> Result<Vec<RepoPath>, WorktreeError> {
        let now = self.clock.now();
        let state = self.state.lock().unwrap();
        Ok(state
            .changes
            .iter()
            .filter(|(t, p)| *t <= now && !state.reverted.contains(p))
            .map(|(_, p)| p.clone())
            .collect())
    }

    fn nested_git_entries(&mut self) -> Result<Vec<RepoPath>, WorktreeError> {
        let state = self.state.lock().unwrap();
        Ok(state
            .nested
            .iter()
            .filter(|p| !state.reverted.contains(p))
            .cloned()
            .collect())
    }

    fn exists_at_base(&mut self, path: &RepoPath) -> Result<bool, WorktreeError> {
        Ok(self.state.lock().unwrap().at_base.contains(path))
    }

    fn revert(&mut self, path: &RepoPath) -> Result<(), WorktreeError> {
        let mut state = self.state.lock().unwrap();
        if state.fail_revert {
            return Err(WorktreeError::Unsupported("cannot revert"));
        }
        state.reverted.push(path.clone());
        Ok(())
    }
}

struct FailingHandoff;

impl Handoff for FailingHandoff {
    fn reclaim(&self, _root: &std::path::Path) -> Result<(), HandoffError> {
        Err(HandoffError {
            action: "reclaim",
            detail: "refused".into(),
        })
    }
    fn hand_over(&self, _root: &std::path::Path) -> Result<(), HandoffError> {
        Ok(())
    }
}

// ---- harness ----

struct Harness {
    _dir: tempfile::TempDir,
    run: Run,
    clock: ManualClock,
    tree: Arc<Mutex<TreeState>>,
    sup: Supervisor,
}

fn config(extra: &str) -> RunnerConfig {
    RunnerConfig::from_toml_str(&format!(
        "[gate]\nquick = \"just test\"\nfull = \"just ci\"\n{extra}"
    ))
    .unwrap()
}

fn harness(config: &RunnerConfig) -> Harness {
    harness_with(config, T0, Arc::new(NoHandoff), |_| {})
}

fn harness_started(config: &RunnerConfig, started: OffsetDateTime) -> Harness {
    harness_with(config, started, Arc::new(NoHandoff), |_| {})
}

/// `prepare` runs on the fresh run before the supervisor is built from it.
fn harness_with(
    config: &RunnerConfig,
    started: OffsetDateTime,
    handoff: Arc<dyn Handoff>,
    prepare: impl FnOnce(&Run),
) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let store = RunStore::open(dir.path().join("runs"));
    let run = store.create_run("job-8", "RUN-8", T0).unwrap();
    run.set_phase(Phase::Preparing, T0).unwrap();
    run.set_phase(Phase::Working, T0).unwrap();
    prepare(&run);
    let clock = ManualClock::new(T0);
    let tree = Arc::new(Mutex::new(TreeState::default()));
    let sup = Supervisor::new(
        run.clone(),
        config,
        SupervisorSettings::from_config(config),
        started,
        SupervisorParts {
            worktree: Box::new(FakeTree {
                clock: clock.clone(),
                state: Arc::clone(&tree),
            }),
            root: PathBuf::from("/nonexistent-worktree"),
            handoff,
            clock: Arc::new(clock.clone()),
        },
    )
    .unwrap();
    Harness {
        _dir: dir,
        run,
        clock,
        tree,
        sup,
    }
}

fn tool(tool: &str, digest: u8) -> Step {
    Step::Event(AgentEvent::ToolCall {
        at: T0,
        id: format!("call-{digest}"),
        tool: tool.to_owned(),
        input_digest: [digest; 32],
        paths: vec![PathBuf::from("src/lib.rs")],
        command: None,
    })
}

fn text() -> Step {
    Step::Event(AgentEvent::Text { at: T0, chars: 12 })
}

fn usage(cost: f64) -> Step {
    Step::Event(AgentEvent::Usage {
        at: T0,
        input_tokens: 10,
        output_tokens: 5,
        cost_usd: Some(cost),
    })
}

fn exit(code: Option<i32>) -> Step {
    Step::Event(AgentEvent::Exit { at: T0, code })
}

fn wait(d: Duration) -> Step {
    Step::Wait(d)
}

fn events(run: &Run) -> Vec<serde_json::Value> {
    String::from_utf8(run.events().unwrap())
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn agent_events(run: &Run) -> usize {
    events(run)
        .iter()
        .filter(|e| e["kind"] != "supervisor")
        .count()
}

fn actions(run: &Run) -> Vec<String> {
    events(run)
        .iter()
        .filter(|e| e["kind"] == "supervisor")
        .map(|e| e["action"].as_str().unwrap().to_owned())
        .collect()
}

// ---- stall ----

#[test]
fn a_stall_stops_and_retries_naming_the_last_step() {
    let mut h = harness(&config(""));
    let (mut agent, _tx, log) = FakeAgent::new();
    let mut source = ScriptedSource::new(
        h.clock.clone(),
        [tool("Bash", 1), wait(20 * MIN), exit(None)],
    );
    let outcome = h.sup.run_attempt(&mut agent, &mut source).unwrap();
    let Outcome::Retry { context, note } = outcome else {
        panic!("expected a retry, got {outcome:?}");
    };
    // Stopped at exactly stall_minutes (15), plus the drain's wait.
    assert!(h.clock.now() >= T0 + 15 * MIN && h.clock.now() <= T0 + 15 * MIN + MIN);
    assert_eq!(context.attempt, 2);
    assert!(
        context.details.contains("`Bash` on src/lib.rs"),
        "{}",
        context.details
    );
    assert_eq!(log.lock().unwrap().stops, 1);
    assert_eq!(
        note.as_str(),
        "runner: the stall detector stopped the agent; retrying (attempt 1)"
    );
    let summary = h.run.summary().unwrap();
    assert_eq!(summary.current, Phase::Retrying { attempt: 1 });
    assert_eq!(summary.detector_hits[0].detector, "stall");
    assert_eq!(h.sup.ledger().retries_used(), 1);
}

#[test]
fn text_alone_is_not_progress() {
    let mut h = harness(&config(""));
    let (mut agent, _tx, _log) = FakeAgent::new();
    // A text event every 10 s for 20 minutes: faster than the poll, never a tool call.
    let mut steps = Vec::new();
    for _ in 0..120 {
        steps.push(text());
        steps.push(wait(Duration::from_secs(10)));
    }
    let mut source = ScriptedSource::new(h.clock.clone(), steps);
    let outcome = h.sup.run_attempt(&mut agent, &mut source).unwrap();
    assert!(matches!(outcome, Outcome::Retry { .. }), "{outcome:?}");
    assert!(h.clock.now() < T0 + 16 * MIN);
}

#[test]
fn a_worktree_change_keeps_the_agent_alive() {
    let mut h = harness(&config(""));
    h.tree.lock().unwrap().fingerprint_changes_at = vec![T0 + 10 * MIN];
    let (mut agent, _tx, _log) = FakeAgent::new();
    let mut source = ScriptedSource::new(h.clock.clone(), [wait(24 * MIN), exit(Some(0))]);
    let outcome = h.sup.run_attempt(&mut agent, &mut source).unwrap();
    assert_eq!(outcome, Outcome::Exited { code: Some(0) });
}

// ---- loop ----

#[test]
fn a_repeated_call_stops_and_retries_naming_the_tool() {
    let mut h = harness(&config(""));
    let (mut agent, _tx, _log) = FakeAgent::new();
    let mut source = ScriptedSource::new(
        h.clock.clone(),
        [
            tool("Grep", 3),
            tool("Read", 4),
            tool("Grep", 3),
            tool("Grep", 3),
            exit(None),
        ],
    );
    let Outcome::Retry { context, .. } = h.sup.run_attempt(&mut agent, &mut source).unwrap() else {
        panic!("expected a retry");
    };
    assert!(
        context
            .details
            .contains("`Grep` with the same input 3 times")
    );
    assert_eq!(h.run.summary().unwrap().detector_hits[0].detector, "loop");
    // The stopped process's Exit was drained, not left for the next attempt.
    assert_eq!(source.remaining(), 0);
}

#[test]
fn varied_calls_are_not_a_loop() {
    let mut h = harness(&config(""));
    let (mut agent, _tx, _log) = FakeAgent::new();
    let mut steps: Vec<Step> = (0..30u8).map(|i| tool("Bash", i)).collect();
    steps.push(exit(Some(0)));
    let mut source = ScriptedSource::new(h.clock.clone(), steps);
    assert_eq!(
        h.sup.run_attempt(&mut agent, &mut source).unwrap(),
        Outcome::Exited { code: Some(0) }
    );
}

// ---- scope (AC-2) ----

fn change(h: &Harness, at: OffsetDateTime, path: &str) {
    h.tree
        .lock()
        .unwrap()
        .changes
        .push((at, RepoPath::parse(path).unwrap()));
}

#[test]
fn a_scope_violation_is_reverted_and_the_agent_resumed_with_the_rule() {
    let mut h = harness(&config(""));
    change(&h, T0 + MIN, ".github/workflows/ci.yml");
    let (mut agent, _tx, log) = FakeAgent::new();
    let mut source = ScriptedSource::new(
        h.clock.clone(),
        [
            tool("Write", 1),
            // Up to the poll at one minute, which finds the change; the stopped process's Exit
            // is queued by the time stop() returns, as ClaudeRun guarantees.
            wait(MIN),
            exit(None),
            // The resumed process.
            tool("Edit", 2),
            exit(Some(0)),
        ],
    );
    let outcome = h.sup.run_attempt(&mut agent, &mut source).unwrap();
    assert_eq!(outcome, Outcome::Exited { code: Some(0) });
    let tree = h.tree.lock().unwrap();
    assert_eq!(
        tree.reverted,
        [RepoPath::parse(".github/workflows/ci.yml").unwrap()]
    );
    let log = log.lock().unwrap();
    assert_eq!(log.stops, 1);
    assert_eq!(log.resumes.len(), 1);
    let message = &log.resumes[0];
    assert!(
        message.contains("this repository's scope denies"),
        "{message}"
    );
    // The path is the agent's text: it is in a data block, not the runner's instruction.
    let (instruction, data) = message.split_once("```").unwrap();
    assert!(!instruction.contains(".github/workflows/ci.yml"));
    assert!(data.contains(".github/workflows/ci.yml"));
    assert_eq!(h.sup.ledger().resumes_used(), 1);
    assert_eq!(h.sup.ledger().retries_used(), 0);
    assert_eq!(h.run.summary().unwrap().current, Phase::Working);
    assert_eq!(
        actions(&h.run),
        ["stop", "revert", "resume"].map(str::to_owned)
    );
}

#[test]
fn a_violation_found_when_the_agent_exits_is_reverted_and_resumed() {
    let mut h = harness(&config("[scope]\nallow = [\"src/**\"]\n"));
    change(&h, T0, "README.md");
    let (mut agent, _tx, log) = FakeAgent::new();
    let mut source = ScriptedSource::new(h.clock.clone(), [exit(Some(0)), exit(Some(0))]);
    let outcome = h.sup.run_attempt(&mut agent, &mut source).unwrap();
    assert_eq!(outcome, Outcome::Exited { code: Some(0) });
    let log = log.lock().unwrap();
    // It had exited: nothing to stop.
    assert_eq!(log.stops, 0);
    assert!(log.resumes[0].contains("outside what this repository's scope allows"));
}

#[test]
fn an_immutable_file_at_the_base_is_reverted_but_a_new_one_is_not() {
    let mut h = harness(&config("[scope]\nimmutable = [\"migrations/*.sql\"]\n"));
    change(&h, T0, "migrations/0001.sql");
    change(&h, T0, "migrations/0002.sql");
    h.tree.lock().unwrap().at_base = vec![RepoPath::parse("migrations/0001.sql").unwrap()];
    let (mut agent, _tx, _log) = FakeAgent::new();
    let mut source = ScriptedSource::new(h.clock.clone(), [exit(Some(0)), exit(Some(0))]);
    h.sup.run_attempt(&mut agent, &mut source).unwrap();
    assert_eq!(
        h.tree.lock().unwrap().reverted,
        [RepoPath::parse("migrations/0001.sql").unwrap()]
    );
}

#[test]
fn a_second_scope_offence_ends_the_run() {
    let mut h = harness(&config(""));
    change(&h, T0 + MIN, ".github/a.yml");
    change(&h, T0 + 5 * MIN, ".savvagent/runner.toml");
    let (mut agent, _tx, log) = FakeAgent::new();
    let mut source = ScriptedSource::new(
        h.clock.clone(),
        [
            tool("Write", 1),
            wait(MIN),
            exit(None),
            tool("Write", 2),
            // Resumed at one minute; the poll at five minutes finds the second change.
            wait(4 * MIN),
            exit(None),
        ],
    );
    let outcome = h.sup.run_attempt(&mut agent, &mut source).unwrap();
    let Outcome::Escalated { note } = outcome else {
        panic!("expected escalation, got {outcome:?}");
    };
    assert_eq!(
        note.as_str(),
        "runner: escalated: second out-of-scope change (1 file(s) reverted)"
    );
    assert_eq!(h.tree.lock().unwrap().reverted.len(), 2);
    let log = log.lock().unwrap();
    assert_eq!(log.stops, 2);
    assert_eq!(log.resumes.len(), 1);
    assert_eq!(h.run.summary().unwrap().current, Phase::Escalated);
}

// ---- counting (AC-3) ----

#[test]
fn running_out_of_retries_escalates() {
    let cfg = config("[policy]\nretries = 1\n");
    let mut h = harness(&cfg);
    let (mut agent, _tx, _log) = FakeAgent::new();
    let mut first = ScriptedSource::new(h.clock.clone(), [wait(16 * MIN), exit(None)]);
    assert!(matches!(
        h.sup.run_attempt(&mut agent, &mut first).unwrap(),
        Outcome::Retry { .. }
    ));
    let mut second = ScriptedSource::new(h.clock.clone(), [wait(16 * MIN), exit(None)]);
    let Outcome::Escalated { note } = h.sup.run_attempt(&mut agent, &mut second).unwrap() else {
        panic!("expected escalation");
    };
    assert_eq!(
        note.as_str(),
        "runner: escalated: retries exhausted (1 allowed)"
    );
    let summary = h.run.summary().unwrap();
    assert_eq!(summary.current, Phase::Escalated);
    assert_eq!(summary.retries, 1);
}

#[test]
fn running_out_of_resumes_escalates_without_touching_retries() {
    let cfg = config("[policy]\nmax_resumes = 0\n");
    let mut h = harness(&cfg);
    change(&h, T0, ".github/a.yml");
    let (mut agent, _tx, log) = FakeAgent::new();
    let mut source = ScriptedSource::new(h.clock.clone(), [exit(Some(0))]);
    let Outcome::Escalated { note } = h.sup.run_attempt(&mut agent, &mut source).unwrap() else {
        panic!("expected escalation");
    };
    assert_eq!(
        note.as_str(),
        "runner: escalated: resumes exhausted (0 allowed)"
    );
    assert!(log.lock().unwrap().resumes.is_empty());
    assert_eq!(h.sup.ledger().retries_used(), 0);
    assert_eq!(h.run.summary().unwrap().current, Phase::Escalated);
}

// ---- budget ----

#[test]
fn cost_over_the_cap_across_processes_escalates() {
    let cfg = config("[budget]\nper_job_usd = 1.0\n");
    let mut h = harness(&cfg);
    let (mut agent, _tx, _log) = FakeAgent::new();
    let mut first = ScriptedSource::new(h.clock.clone(), [usage(0.6), exit(Some(0))]);
    assert_eq!(
        h.sup.run_attempt(&mut agent, &mut first).unwrap(),
        Outcome::Exited { code: Some(0) }
    );
    // The next process of the same job (a resume or retry).
    let mut second = ScriptedSource::new(h.clock.clone(), [usage(0.6), exit(Some(0))]);
    let Outcome::Escalated { note } = h.sup.run_attempt(&mut agent, &mut second).unwrap() else {
        panic!("expected escalation");
    };
    assert_eq!(
        note.as_str(),
        "runner: escalated: budget exceeded: spent $1.20 of $1.00"
    );
    let summary = h.run.summary().unwrap();
    assert!((summary.cost_usd - 1.2).abs() < 1e-9);
    assert_eq!(summary.detector_hits[0].detector, "budget");
}

#[test]
fn the_wall_clock_runs_across_attempts() {
    let cfg = config("[policy]\nmax_job_minutes = 20\nstall_minutes = 15\n");
    // The job started 18 minutes before this attempt.
    let mut h = harness_started(&cfg, T0 - 18 * MIN);
    let (mut agent, _tx, log) = FakeAgent::new();
    let mut source = ScriptedSource::new(
        h.clock.clone(),
        [
            tool("Bash", 1),
            wait(MIN),
            tool("Bash", 2),
            wait(5 * MIN),
            exit(None),
        ],
    );
    let Outcome::Escalated { note } = h.sup.run_attempt(&mut agent, &mut source).unwrap() else {
        panic!("expected escalation");
    };
    assert_eq!(
        note.as_str(),
        "runner: escalated: wall clock exceeded: 20 of 20 minutes"
    );
    assert_eq!(h.clock.now(), T0 + 2 * MIN + Duration::from_secs(10));
    assert_eq!(log.lock().unwrap().stops, 1);
}

// ---- the record (AC-4) ----

#[test]
fn every_event_is_recorded_and_no_note_carries_agent_text() {
    let mut h = harness(&config(""));
    let secret_path = format!(".github/{SENTINEL}.yml");
    change(&h, T0 + MIN, &secret_path);
    let (mut agent, _tx, _log) = FakeAgent::new();
    let call = |digest| {
        Step::Event(AgentEvent::ToolCall {
            at: T0,
            id: "c".into(),
            tool: format!("Tool{SENTINEL}"),
            input_digest: [digest; 32],
            paths: vec![PathBuf::from(&secret_path)],
            command: Some(format!("echo {SENTINEL}")),
        })
    };
    let steps = [
        text(),
        call(1),
        wait(MIN),
        exit(None),
        call(9),
        call(9),
        call(9),
        exit(None),
    ];
    let read = steps.iter().filter(|s| matches!(s, Step::Event(_))).count();
    let mut source = ScriptedSource::new(h.clock.clone(), steps);
    let outcome = h.sup.run_attempt(&mut agent, &mut source).unwrap();
    let Outcome::Retry { note, context } = outcome else {
        panic!("expected a loop retry, got {outcome:?}");
    };
    assert!(!note.as_str().contains(SENTINEL));
    // The agent is told what it repeated (fenced as data by the contract).
    assert!(context.details.contains(SENTINEL));
    // Every event read is in events.jsonl, the agent's text included (the private record).
    assert_eq!(agent_events(&h.run), read);
    assert!(
        String::from_utf8(h.run.events().unwrap())
            .unwrap()
            .contains(SENTINEL)
    );
}

#[test]
fn escalation_notes_never_carry_agent_text() {
    let mut h = harness(&config(""));
    change(&h, T0, &format!(".github/{SENTINEL}"));
    change(&h, T0 + 3 * MIN, &format!(".savvagent/{SENTINEL}"));
    let (mut agent, _tx, _log) = FakeAgent::new();
    let mut source =
        ScriptedSource::new(h.clock.clone(), [exit(Some(0)), wait(4 * MIN), exit(None)]);
    let Outcome::Escalated { note } = h.sup.run_attempt(&mut agent, &mut source).unwrap() else {
        panic!("expected escalation");
    };
    assert!(!note.as_str().contains(SENTINEL));
    // The local record names the files.
    let hits = h.run.summary().unwrap().detector_hits;
    assert!(hits.iter().all(|hit| hit.detail.contains(SENTINEL)));
}

// ---- the production source ----

#[test]
fn the_channel_source_drives_an_attempt() {
    let mut h = harness(&config(""));
    let (mut agent, tx, _log) = FakeAgent::new();
    for step in [tool("Bash", 1), usage(0.1), exit(Some(0))] {
        let Step::Event(event) = step else {
            unreachable!()
        };
        tx.send(event).unwrap();
    }
    let outcome = h.sup.run_attempt(&mut agent, &mut ChannelSource).unwrap();
    assert_eq!(outcome, Outcome::Exited { code: Some(0) });
    assert_eq!(agent_events(&h.run), 3);
}

// ---- review round: seeding, drains and failure paths ----

#[test]
fn a_rebuilt_supervisor_continues_from_the_stores_retries_and_cost() {
    let cfg = config("[policy]\nretries = 2\n[budget]\nper_job_usd = 1.0\n");
    let mut h = harness_with(&cfg, T0, Arc::new(NoHandoff), |run| {
        run.set_phase(Phase::Retrying { attempt: 1 }, T0).unwrap();
        run.set_phase(Phase::Verifying, T0).unwrap();
        run.set_phase(Phase::Working, T0).unwrap();
        run.add_cost(0.75, T0).unwrap();
    });
    assert_eq!(h.sup.ledger().retries_used(), 1);
    assert!((h.sup.ledger().cost_usd() - 0.75).abs() < 1e-9);
    let (mut agent, _tx, _log) = FakeAgent::new();
    let mut source = ScriptedSource::new(h.clock.clone(), [wait(16 * MIN), exit(None)]);
    let outcome = h.sup.run_attempt(&mut agent, &mut source).unwrap();
    assert!(matches!(outcome, Outcome::Retry { .. }), "{outcome:?}");
    assert_eq!(
        h.run.summary().unwrap().current,
        Phase::Retrying { attempt: 2 }
    );
    // Spend carried over: 0.75 recorded before plus 0.3 now passes the 1.00 cap.
    let mut next = ScriptedSource::new(h.clock.clone(), [usage(0.3), exit(Some(0))]);
    assert!(matches!(
        h.sup.run_attempt(&mut agent, &mut next).unwrap(),
        Outcome::Escalated { .. }
    ));
}

#[test]
fn usage_read_while_draining_is_charged() {
    let mut h = harness(&config(""));
    let (mut agent, _tx, _log) = FakeAgent::new();
    let mut source = ScriptedSource::new(
        h.clock.clone(),
        [
            tool("Grep", 3),
            tool("Grep", 3),
            tool("Grep", 3),
            usage(0.4),
            exit(None),
        ],
    );
    assert!(matches!(
        h.sup.run_attempt(&mut agent, &mut source).unwrap(),
        Outcome::Retry { .. }
    ));
    assert!((h.run.summary().unwrap().cost_usd - 0.4).abs() < 1e-9);
    assert_eq!(source.remaining(), 0);
}

#[test]
fn what_the_full_check_finds_after_a_stop_is_the_same_offence() {
    let mut h = harness(&config(""));
    change(&h, T0 + MIN, ".github/a.yml");
    // Visible only to the authoritative walk that follows the stop.
    h.tree.lock().unwrap().nested = vec![RepoPath::parse("src/.git").unwrap()];
    let (mut agent, _tx, log) = FakeAgent::new();
    let mut source = ScriptedSource::new(h.clock.clone(), [wait(MIN), exit(None), exit(Some(0))]);
    let outcome = h.sup.run_attempt(&mut agent, &mut source).unwrap();
    assert_eq!(outcome, Outcome::Exited { code: Some(0) });
    assert_eq!(h.tree.lock().unwrap().reverted.len(), 2);
    assert_eq!(log.lock().unwrap().resumes.len(), 1);
    assert_eq!(h.run.summary().unwrap().detector_hits.len(), 1);
}

#[test]
fn an_agent_that_cannot_be_stopped_escalates() {
    let mut h = harness(&config(""));
    let (mut agent, _tx, _log) = FakeAgent::new();
    agent.fail_stop = true;
    let stop_failed = h.sup.stop_failed();
    assert!(!stop_failed.load(std::sync::atomic::Ordering::SeqCst));
    let mut source = ScriptedSource::new(h.clock.clone(), [wait(16 * MIN)]);
    let Outcome::Escalated { note } = h.sup.run_attempt(&mut agent, &mut source).unwrap() else {
        panic!("expected escalation");
    };
    assert!(note.as_str().starts_with("runner: escalated: "), "{note:?}");
    assert!(actions(&h.run).contains(&"escalate".to_owned()));
    assert_eq!(h.run.summary().unwrap().current, Phase::Escalated);
    // The caller can tell that a process may still be running.
    assert!(stop_failed.load(std::sync::atomic::Ordering::SeqCst));
}

#[test]
fn a_failed_revert_escalates() {
    let mut h = harness(&config(""));
    change(&h, T0, ".github/a.yml");
    h.tree.lock().unwrap().fail_revert = true;
    let (mut agent, _tx, log) = FakeAgent::new();
    let mut source = ScriptedSource::new(h.clock.clone(), [exit(Some(0))]);
    let outcome = h.sup.run_attempt(&mut agent, &mut source).unwrap();
    assert!(matches!(outcome, Outcome::Escalated { .. }), "{outcome:?}");
    assert!(log.lock().unwrap().resumes.is_empty());
    assert_eq!(h.run.summary().unwrap().current, Phase::Escalated);
}

#[test]
fn a_failed_reclaim_escalates() {
    let cfg = config("");
    let mut h = harness_with(&cfg, T0, Arc::new(FailingHandoff), |_| {});
    let (mut agent, _tx, _log) = FakeAgent::new();
    let mut source = ScriptedSource::new(h.clock.clone(), [exit(Some(0))]);
    let outcome = h.sup.run_attempt(&mut agent, &mut source).unwrap();
    assert!(matches!(outcome, Outcome::Escalated { .. }), "{outcome:?}");
    assert_eq!(h.run.summary().unwrap().current, Phase::Escalated);
}

#[test]
fn a_drain_that_never_sees_the_exit_is_not_resumed() {
    let mut h = harness(&config(""));
    change(&h, T0 + MIN, ".github/a.yml");
    let (mut agent, _tx, log) = FakeAgent::new();
    // The stopped process's Exit comes only after the drain timeout.
    let mut source = ScriptedSource::new(
        h.clock.clone(),
        [wait(MIN), wait(2 * MIN), exit(None), exit(Some(0))],
    );
    let outcome = h.sup.run_attempt(&mut agent, &mut source).unwrap();
    assert!(matches!(outcome, Outcome::Escalated { .. }), "{outcome:?}");
    assert!(log.lock().unwrap().resumes.is_empty());
    assert!(actions(&h.run).contains(&"drain_incomplete".to_owned()));
}

#[test]
fn a_worktree_unreadable_for_ten_polls_escalates() {
    let mut h = harness(&config(""));
    h.tree.lock().unwrap().fail_fingerprint = true;
    let (mut agent, _tx, _log) = FakeAgent::new();
    let mut source = ScriptedSource::new(h.clock.clone(), [wait(14 * MIN)]);
    let outcome = h.sup.run_attempt(&mut agent, &mut source).unwrap();
    assert!(matches!(outcome, Outcome::Escalated { .. }), "{outcome:?}");
    let failures = actions(&h.run)
        .iter()
        .filter(|a| *a == "poll_failed")
        .count();
    assert_eq!(failures, 10);
}

#[test]
fn an_incomplete_drain_still_retries_since_a_retry_starts_a_new_run() {
    let mut h = harness(&config(""));
    let (mut agent, _tx, _log) = FakeAgent::new();
    // A stall stops the agent, whose Exit never comes within the drain timeout.
    let mut source = ScriptedSource::new(h.clock.clone(), [wait(16 * MIN), wait(2 * MIN)]);
    let outcome = h.sup.run_attempt(&mut agent, &mut source).unwrap();
    assert!(matches!(outcome, Outcome::Retry { .. }), "{outcome:?}");
    assert!(actions(&h.run).contains(&"drain_incomplete".to_owned()));
}

// ---- the authoritative scope check outside an attempt (RUN-9) ----

fn nested(h: &Harness, path: &str) {
    h.tree
        .lock()
        .unwrap()
        .nested
        .push(RepoPath::parse(path).unwrap());
}

#[test]
fn a_stall_retry_reverts_what_only_the_full_check_finds() {
    let mut h = harness(&config(""));
    // A `.git` entry the polls can't see: only the authoritative walk finds it.
    nested(&h, "vendor/x/.git");
    let (mut agent, _tx, _log) = FakeAgent::new();
    let mut source = ScriptedSource::new(
        h.clock.clone(),
        [tool("Bash", 1), wait(20 * MIN), exit(None)],
    );
    let outcome = h.sup.run_attempt(&mut agent, &mut source).unwrap();
    let Outcome::Retry { context, .. } = outcome else {
        panic!("expected a retry, got {outcome:?}");
    };
    assert_eq!(
        h.tree.lock().unwrap().reverted,
        [RepoPath::parse("vendor/x/.git").unwrap()]
    );
    assert!(
        context
            .details
            .contains("reverted your out-of-scope changes"),
        "{}",
        context.details
    );
    assert!(context.details.contains("vendor/x/.git"));
    assert_eq!(h.sup.ledger().retries_used(), 1);
    assert_eq!(h.sup.ledger().resumes_used(), 0);
    // The stopped process's exit is still behind the scripted wait: the drain gives up on it.
    assert_eq!(
        actions(&h.run),
        ["stop", "drain_incomplete", "revert", "retry"].map(str::to_owned)
    );
}

#[test]
fn a_second_offence_found_at_a_retry_escalates() {
    let mut h = harness(&config(""));
    change(&h, T0, ".github/a.yml");
    let first = h.sup.enforce_scope().unwrap();
    assert!(matches!(first, ScopeCheck::Reverted { .. }), "{first:?}");
    nested(&h, "vendor/x/.git");
    let (mut agent, _tx, _log) = FakeAgent::new();
    let mut source = ScriptedSource::new(
        h.clock.clone(),
        [tool("Bash", 1), wait(20 * MIN), exit(None)],
    );
    let outcome = h.sup.run_attempt(&mut agent, &mut source).unwrap();
    let Outcome::Escalated { note } = outcome else {
        panic!("expected escalation, got {outcome:?}");
    };
    assert!(
        note.as_str().contains("second out-of-scope change"),
        "{note}"
    );
    assert_eq!(h.sup.ledger().retries_used(), 0);
    assert_eq!(h.run.summary().unwrap().current, Phase::Escalated);
}

#[test]
fn enforce_scope_reports_clean_reverted_and_escalated() {
    let mut h = harness(&config("[scope]\nallow = [\"src/**\"]\n"));
    // The agent's report at the root is never a violation.
    change(&h, T0, "report.json");
    assert_eq!(h.sup.enforce_scope().unwrap(), ScopeCheck::Clean);

    change(&h, T0, "README.md");
    let ScopeCheck::Reverted { rules, paths, note } = h.sup.enforce_scope().unwrap() else {
        panic!("expected a revert");
    };
    assert_eq!(
        rules,
        ["the path is outside what this repository's scope allows"]
    );
    assert_eq!(paths, ["README.md"]);
    assert_eq!(
        note.as_str(),
        "runner: reverted 1 out-of-scope change(s) and resumed the agent with the rule"
    );
    // Counting the offence takes no resume: the caller takes one when it sends the agent back.
    assert_eq!(h.sup.ledger().resumes_used(), 0);
    assert_eq!(h.run.summary().unwrap().current, Phase::Working);

    change(&h, T0, "Cargo.toml");
    let ScopeCheck::Escalated { note } = h.sup.enforce_scope().unwrap() else {
        panic!("expected escalation");
    };
    assert!(note.as_str().contains("second out-of-scope change"));
    assert_eq!(h.run.summary().unwrap().current, Phase::Escalated);
}

#[test]
fn enforce_scope_escalates_when_the_tree_cannot_be_reclaimed() {
    let mut h = harness_with(&config(""), T0, Arc::new(FailingHandoff), |_| {});
    let ScopeCheck::Escalated { note } = h.sup.enforce_scope().unwrap() else {
        panic!("expected escalation");
    };
    assert!(note.as_str().contains("could not be checked"), "{note}");
}

// ---- stop flag (RUN-11 AC-3) ----

fn action_times(run: &Run) -> Vec<(String, String)> {
    events(run)
        .iter()
        .filter(|e| e["kind"] == "supervisor")
        .map(|e| {
            (
                e["action"].as_str().unwrap().to_owned(),
                e["at"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

#[test]
fn a_tripped_stop_flag_terminates_then_kills_after_ten_seconds() {
    let mut h = harness(&config(""));
    let flag = StopFlag::new();
    h.sup.stop_on(flag.clone());
    let (mut agent, _tx, log) = FakeAgent::new();
    // The agent ignores SIGTERM: nothing but silence follows.
    let mut source = ScriptedSource::new(h.clock.clone(), [wait(60 * MIN)]);
    flag.trip();
    let outcome = h.sup.run_attempt(&mut agent, &mut source).unwrap();
    assert_eq!(outcome, Outcome::Stopped { killed: true });
    assert_eq!(log.lock().unwrap().terminates, 1);
    assert_eq!(log.lock().unwrap().stops, 1);
    let times = action_times(&h.run);
    assert_eq!(
        times[0],
        ("terminate".to_owned(), "2026-12-10T12:00:00Z".to_owned())
    );
    assert_eq!(
        times[1],
        ("stop".to_owned(), "2026-12-10T12:00:10Z".to_owned())
    );
    // The phase is the caller's to end.
    assert_eq!(h.run.summary().unwrap().current, Phase::Working);
}

#[test]
fn an_agent_that_exits_on_sigterm_is_not_killed() {
    let mut h = harness(&config(""));
    let flag = StopFlag::new();
    h.sup.stop_on(flag.clone());
    let (mut agent, _tx, log) = FakeAgent::new();
    let mut source =
        ScriptedSource::new(h.clock.clone(), [wait(Duration::from_secs(3)), exit(None)]);
    flag.trip();
    let outcome = h.sup.run_attempt(&mut agent, &mut source).unwrap();
    assert_eq!(outcome, Outcome::Stopped { killed: false });
    assert_eq!(log.lock().unwrap().terminates, 1);
    assert_eq!(log.lock().unwrap().stops, 0);
    assert_eq!(h.clock.now(), T0 + Duration::from_secs(3));
}

#[test]
fn a_flag_tripped_mid_attempt_is_seen_within_a_second() {
    let mut h = harness(&config(""));
    let flag = StopFlag::new();
    h.sup.stop_on(flag.clone());
    let (mut agent, tx, log) = FakeAgent::new();
    agent.exit_on_terminate = Some(tx.clone());
    let tripper = flag.clone();
    // Real time: the channel source waits at most STOP_POLL between looks at the flag.
    let started = std::time::Instant::now();
    let handle = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        tripper.trip();
    });
    let outcome = h.sup.run_attempt(&mut agent, &mut ChannelSource).unwrap();
    handle.join().unwrap();
    drop(tx);
    assert_eq!(outcome, Outcome::Stopped { killed: false });
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(log.lock().unwrap().terminates, 1);
}
