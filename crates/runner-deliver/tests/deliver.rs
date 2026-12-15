//! The deliver step against a local bare remote: what is pushed, the PR, the full gate on the
//! pushed commit, and every way it stops.

#![allow(clippy::unwrap_used)]

mod common;

use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use common::*;
use savvagent_run_store::{Phase, RunStore};
use savvagent_runner_agent::contract::RetryReason;
use savvagent_runner_deliver::{
    DeliverContext, DeliverStep, DeliveryRecord, GitPusher, PushError, PushRequest, Pusher, deliver,
};
use savvagent_runner_mcp::FailureKind;
use savvagent_runner_mcp::tower::EscalationKind;
use savvagent_runner_supervisor::{GitWorktree, Ledger, NoHandoff};
use savvagent_runner_verify::evidence::Proof;
use savvagent_runner_verify::{Delivery, IssueRef};

struct Job {
    repos: Repos,
    store_dir: tempfile::TempDir,
    run: savvagent_run_store::Run,
    config: savvagent_runner_config::RunnerConfig,
    ledger: Ledger,
    forge: std::sync::Arc<FakeForge>,
    gate: ScriptedGate,
    /// The slot's stop flag, as deliver sees it.
    stop: Arc<AtomicBool>,
    /// The claim is lost while deliver checks the commits (after the pass started, before the
    /// push): the flag trips then.
    lose_during_commit_check: bool,
}

/// A pusher that trips `stop` (when asked to) while deliver checks the commits.
struct LosingPusher<'a> {
    inner: GitPusher,
    stop: &'a AtomicBool,
    lose: bool,
}

impl Pusher for LosingPusher<'_> {
    fn push(&self, req: &PushRequest<'_>) -> Result<(), PushError> {
        self.inner.push(req)
    }

    fn committers(&self, base: &str, head: &str) -> Result<Vec<(String, String)>, PushError> {
        let found = self.inner.committers(base, head);
        if self.lose {
            self.stop.store(true, Ordering::SeqCst);
        }
        found
    }
}

fn job(extra: &str) -> Job {
    let repos = Repos::new();
    let store_dir = tempfile::tempdir().unwrap();
    let store = RunStore::open(store_dir.path().join("runs"));
    let run = verifying_run(&store, "job-9");
    let config = config(extra);
    let ledger = Ledger::new(&config.policy, &config.budget, T0, 0);
    Job {
        repos,
        store_dir,
        run,
        config,
        ledger,
        forge: FakeForge::new(),
        gate: ScriptedGate::default(),
        stop: Arc::new(AtomicBool::new(false)),
        lose_during_commit_check: false,
    }
}

fn issue() -> IssueRef {
    IssueRef {
        key: "RUN-9".to_owned(),
        repo: "runner".to_owned(),
        parent_epic: Some("RUN-1".to_owned()),
        checks: vec!["AC-1".to_owned()],
    }
}

fn delivery(commit: &str, summary: &str) -> Delivery {
    Delivery {
        commit: commit.to_owned(),
        summary: summary.to_owned(),
        checks: vec![("AC-1".to_owned(), Proof::Test("widgets::works".to_owned()))],
        follow_ups: Vec::new(),
    }
}

impl Job {
    fn deliver(&mut self, delivery: &Delivery) -> DeliverStep {
        let issue = issue();
        let identity = identity();
        let mut tree = GitWorktree::new(&self.repos.wt, &self.repos.base).unwrap();
        let pusher = LosingPusher {
            inner: GitPusher::new(&self.repos.clone, "origin").unwrap(),
            stop: &self.stop,
            lose: self.lose_during_commit_check,
        };
        let stop = &self.stop;
        let mut cx = DeliverContext {
            run: &self.run,
            config: &self.config,
            issue: &issue,
            issue_title: "Make widgets work, fixes #1 @someone",
            job: "job-9",
            branch: BRANCH,
            trunk: "main",
            identity: &identity,
            root: &self.repos.wt,
            repo: &self.repos.clone,
            ledger: &mut self.ledger,
            tree: &mut tree,
            handoff: &NoHandoff,
            pusher: &pusher,
            forge: self.forge.as_ref(),
            gate: &mut self.gate,
            now: &|| T0,
            stop: &|| stop.load(Ordering::SeqCst),
        };
        deliver(&mut cx, delivery).expect("deliver runs")
    }

    fn phase(&self) -> Phase {
        self.run.summary().unwrap().current
    }
}

// AC-2: a claim lost after deliver started, before the push, pushes nothing.
#[test]
fn a_claim_lost_after_deliver_starts_pushes_nothing() {
    let mut j = job("");
    let commit = j
        .repos
        .commit_as_runner("widgets.rs", "pub fn works() {}\n");
    j.gate.exits.push_back(0);
    j.lose_during_commit_check = true;

    let step = j.deliver(&delivery(&commit, "Made widgets work."));

    assert_eq!(step, DeliverStep::Stopped);
    assert_eq!(j.repos.remote_head(), None, "nothing was pushed");
    assert_eq!(j.gate.runs, 0, "no full gate ran");
    let log = j.forge.log.lock().unwrap();
    assert!(log.opened.is_empty(), "no PR was opened");
    // The phase is the caller's to end.
    assert_eq!(j.phase(), Phase::Delivering);
    let record = DeliveryRecord::load(&j.run).unwrap().unwrap();
    assert_eq!(record.pushed, None);
}

#[test]
fn a_stop_during_the_full_gate_takes_no_retry() {
    let mut j = job("");
    let commit = j
        .repos
        .commit_as_runner("widgets.rs", "pub fn works() {}\n");
    // The gate's sandbox was killed by the stop: it looks red.
    j.gate.exits.push_back(137);
    j.gate.trips = Some(Arc::clone(&j.stop));

    let step = j.deliver(&delivery(&commit, "Made widgets work."));

    assert_eq!(step, DeliverStep::Stopped);
    assert_eq!(j.gate.runs, 1);
    assert_eq!(j.phase(), Phase::Delivering, "no retry was taken");
}

#[test]
fn a_green_delivery_pushes_the_commit_opens_the_pr_and_enters_review() {
    let mut j = job("");
    let commit = j
        .repos
        .commit_as_runner("widgets.rs", "pub fn works() {}\n");
    j.gate.exits.push_back(0);

    let step = j.deliver(&delivery(
        &commit,
        "Made widgets work.\nCloses #4, cc @alice",
    ));

    let DeliverStep::InReview(record) = step else {
        panic!("expected in review, got {step:?}");
    };
    assert_eq!(j.phase(), Phase::InReview);
    assert_eq!(j.repos.remote_head().as_deref(), Some(commit.as_str()));
    assert_eq!(record.pushed.as_deref(), Some(commit.as_str()));
    assert_eq!(record.gated.as_deref(), Some(commit.as_str()));
    assert_eq!(record.evidence.len(), 1);
    assert_eq!(record.evidence[0].check, "AC-1");
    assert!(
        record.evidence[0].text.contains(&commit),
        "{}",
        record.evidence[0].text
    );
    assert_eq!(DeliveryRecord::load(&j.run).unwrap(), Some(record));
    assert_eq!(j.gate.runs, 1);

    let log = j.forge.log.lock().unwrap();
    assert_eq!(log.opened.len(), 1);
    let pr = &log.opened[0];
    assert_eq!(pr.head, BRANCH);
    assert_eq!(pr.base, "main");
    assert!(pr.body.starts_with("Refs RUN-9\n"), "{}", pr.body);
    assert!(pr.body.contains("Made widgets work."), "{}", pr.body);
    assert!(pr.body.contains("| `AC-1` |"), "{}", pr.body);
    // Untrusted text can't close, link or mention anything.
    assert!(!pr.body.contains("#4"), "{}", pr.body);
    assert!(!pr.body.contains("@alice"), "{}", pr.body);
    assert!(pr.title.ends_with("(RUN-9)"), "{}", pr.title);
    assert!(
        !pr.title.contains('#') && !pr.title.contains('@'),
        "{}",
        pr.title
    );
    let full = fs::read_to_string(j.run.dir().join("gate-full.log")).unwrap();
    assert!(full.contains("exited 0"), "{full}");
}

/// AC-1: a cargo configuration git does not track (an ignored one verify's reset kept, left by
/// the agent or by code an earlier gate ran) is gone before the full gate; a tracked one is in
/// the delivered commit's diff and stays.
#[test]
fn the_full_gate_sees_only_a_tracked_cargo_config() {
    let mut j = job("");
    let wt = j.repos.wt.clone();
    fs::create_dir_all(wt.join("tracked/.cargo")).unwrap();
    j.repos.commit_as_runner(".gitignore", "/.cargo/\n");
    let commit = j
        .repos
        .commit_as_runner("tracked/.cargo/config.toml", "[build]\n");
    let changed = git(&wt, &["diff", "--name-only", &j.repos.base, &commit]);
    assert!(
        changed.lines().any(|l| l == "tracked/.cargo/config.toml"),
        "{changed}"
    );
    fs::create_dir_all(wt.join(".cargo")).unwrap();
    fs::write(
        wt.join(".cargo/config.toml"),
        "[build]\nrustc-wrapper = \"/x\"\n",
    )
    .unwrap();
    j.gate.watch = vec![".cargo/config.toml", "tracked/.cargo/config.toml"];
    j.gate.exits.push_back(0);

    let step = j.deliver(&delivery(&commit, "Made widgets work."));

    assert!(matches!(step, DeliverStep::InReview(_)), "{step:?}");
    assert_eq!(j.gate.saw, [vec!["tracked/.cargo/config.toml"]]);
}

#[test]
fn a_red_full_gate_sends_the_job_back_and_the_fix_goes_to_the_same_pr() {
    let mut j = job("");
    let first = j
        .repos
        .commit_as_runner("widgets.rs", "pub fn works() { todo!() }\n");
    j.gate.exits.extend([1, 0]);

    let step = j.deliver(&delivery(&first, "First try."));
    let DeliverStep::Retry { context, note } = step else {
        panic!("expected a retry, got {step:?}");
    };
    assert_eq!(context.attempt, 2);
    assert_eq!(context.reason, RetryReason::GateFailed);
    assert!(context.details.contains("FAILED"), "{}", context.details);
    assert!(note.contains(PR_URL), "{note}");
    assert_eq!(j.phase(), Phase::Retrying { attempt: 1 });
    assert_eq!(j.repos.remote_head().as_deref(), Some(first.as_str()));

    // The agent fixes it; verify passes again.
    let fix = j
        .repos
        .commit_as_runner("widgets.rs", "pub fn works() {}\n");
    j.run.set_phase(Phase::Verifying, T0).unwrap();
    let step = j.deliver(&delivery(&fix, "Fixed."));
    assert!(matches!(step, DeliverStep::InReview(_)), "{step:?}");
    assert_eq!(j.repos.remote_head().as_deref(), Some(fix.as_str()));

    let log = j.forge.log.lock().unwrap();
    assert_eq!(log.opened.len(), 1, "one PR");
    assert_eq!(log.bodies.len(), 1, "its body updated for the fix");
    assert_eq!(log.bodies[0].0, 7);
    assert!(log.bodies[0].1.contains(&fix));
}

#[test]
fn a_red_full_gate_with_no_retries_left_fails_gate_failed() {
    let mut j = job("[policy]\nretries = 0\n");
    let commit = j.repos.commit_as_runner("widgets.rs", "x\n");
    j.gate.exits.push_back(2);
    let step = j.deliver(&delivery(&commit, "s"));
    assert!(
        matches!(
            &step,
            DeliverStep::Fail {
                kind: FailureKind::GateFailed,
                ..
            }
        ),
        "{step:?}"
    );
    assert_eq!(j.phase(), Phase::Failed);
}

#[test]
fn a_push_refused_by_a_hook_fails_tool_error_with_its_output() {
    let mut j = job("");
    let commit = j.repos.commit_as_runner("widgets.rs", "x\n");
    j.repos
        .refuse_pushes("policy: branch names must be approved");
    let step = j.deliver(&delivery(&commit, "s"));
    let DeliverStep::Fail { kind, note } = step else {
        panic!("expected a failure, got {step:?}");
    };
    assert_eq!(kind, FailureKind::ToolError);
    assert!(
        note.contains("policy: branch names must be approved"),
        "{note}"
    );
    assert_eq!(j.phase(), Phase::Failed);
    assert_eq!(j.repos.remote_head(), None);
    assert_eq!(j.gate.runs, 0);
    assert!(j.forge.log.lock().unwrap().opened.is_empty());
}

#[test]
fn a_branch_moved_by_someone_else_is_not_overwritten() {
    let mut j = job("");
    let first = j.repos.commit_as_runner("widgets.rs", "one\n");
    j.gate.exits.extend([1, 0]);
    assert!(matches!(
        j.deliver(&delivery(&first, "s")),
        DeliverStep::Retry { .. }
    ));

    // Someone else pushes to the branch meanwhile.
    let other = j.repos.dir.path().join("other");
    git(
        j.repos.dir.path(),
        &[
            "clone",
            "-q",
            j.repos.remote.to_str().unwrap(),
            other.to_str().unwrap(),
        ],
    );
    git(&other, &["checkout", "-q", BRANCH]);
    fs::write(other.join("theirs"), "theirs\n").unwrap();
    git(&other, &["add", "-A"]);
    git(&other, &["commit", "-q", "-m", "theirs"]);
    git(&other, &["push", "-q", "origin", BRANCH]);
    let theirs = git(&other, &["rev-parse", "HEAD"]);

    let fix = j.repos.commit_as_runner("widgets.rs", "two\n");
    j.run.set_phase(Phase::Verifying, T0).unwrap();
    let step = j.deliver(&delivery(&fix, "s"));
    assert!(
        matches!(&step, DeliverStep::Fail { kind: FailureKind::ToolError, note } if note.contains("rejected")),
        "{step:?}"
    );
    assert_eq!(j.repos.remote_head().as_deref(), Some(theirs.as_str()));
}

#[test]
fn a_secret_in_the_change_is_escalated_and_nothing_is_pushed() {
    let mut j = job("");
    let commit = j
        .repos
        .commit_as_runner("config.txt", &format!("key = {SECRET}\n"));
    let step = j.deliver(&delivery(&commit, "s"));
    let DeliverStep::Escalate {
        escalation,
        kind,
        note,
    } = step
    else {
        panic!("expected an escalation, got {step:?}");
    };
    assert_eq!(kind, FailureKind::BlockedOnHuman);
    assert_eq!(escalation.kind(), EscalationKind::Action);
    assert_eq!(escalation.key(), "RUN-9");
    assert!(
        escalation.reason().starts_with("ACTION:"),
        "{}",
        escalation.reason()
    );
    let why = escalation.why().unwrap().to_owned();
    assert!(why.contains("config.txt"), "{why}");
    assert!(!why.contains(SECRET), "{why}");
    assert!(note.contains("nothing was pushed"), "{note}");
    assert_eq!(j.phase(), Phase::Escalated);
    assert_eq!(j.repos.remote_head(), None);
}

/// The trunk already holds the two test files that carry a fake key; a change that edits one of
/// them (here: a line that is not the fixture) is delivered, and one that adds a key is not.
#[test]
fn editing_a_file_that_already_holds_a_fixture_on_trunk_is_delivered() {
    let files = [
        ("common_mod.rs", include_str!("common/mod.rs")),
        (
            "verify.rs",
            include_str!("../../runner-verify/tests/verify.rs"),
        ),
    ];
    for (name, text) in files {
        let mut j = job("");
        // A run that holds a different secret than the fixtures', so only the token shape applies.
        let store = RunStore::open(j.store_dir.path().join("runs-b"));
        j.run = verifying_run_without_fixture_secret(&store);
        // Trunk holds the file; the job branch starts from that commit.
        fs::write(j.repos.clone.join(name), text).unwrap();
        git(&j.repos.clone, &["add", "-A"]);
        git(
            &j.repos.clone,
            &["commit", "-q", "-m", "trunk with fixture"],
        );
        git(&j.repos.clone, &["push", "-q", "origin", "main"]);
        j.repos.base = git(&j.repos.clone, &["rev-parse", "HEAD"]);
        git(&j.repos.wt, &["reset", "-q", "--hard", &j.repos.base]);

        let commit = j
            .repos
            .commit_as_runner(name, &format!("{text}\n// edited\n"));
        j.gate.exits.push_back(0);
        let step = j.deliver(&delivery(&commit, "s"));
        assert!(matches!(step, DeliverStep::InReview(_)), "{name}: {step:?}");
        assert_eq!(
            j.repos.remote_head().as_deref(),
            Some(commit.as_str()),
            "{name}"
        );
    }
}

#[test]
fn a_new_key_added_to_a_file_that_already_holds_one_is_escalated() {
    let mut j = job("");
    let store = RunStore::open(j.store_dir.path().join("runs-b"));
    j.run = verifying_run_without_fixture_secret(&store);
    let old = "const A: &str = \"sk-ant-api03-oldfixturevalue0123456789\";\n";
    fs::write(j.repos.clone.join("fixtures.rs"), old).unwrap();
    git(&j.repos.clone, &["add", "-A"]);
    git(
        &j.repos.clone,
        &["commit", "-q", "-m", "trunk with fixture"],
    );
    git(&j.repos.clone, &["push", "-q", "origin", "main"]);
    j.repos.base = git(&j.repos.clone, &["rev-parse", "HEAD"]);
    git(&j.repos.wt, &["reset", "-q", "--hard", &j.repos.base]);

    let added = "const B: &str = \"sk-ant-api03-newfixturevalue9876543210\";\n";
    let commit = j
        .repos
        .commit_as_runner("fixtures.rs", &format!("{old}{added}"));
    let step = j.deliver(&delivery(&commit, "s"));
    let DeliverStep::Escalate { escalation, .. } = step else {
        panic!("expected an escalation, got {step:?}");
    };
    let why = escalation.why().unwrap().to_owned();
    assert!(why.contains("fixtures.rs"), "{why}");
    assert!(!why.contains("newfixturevalue"), "{why}");
    assert_eq!(j.repos.remote_head(), None);
}

#[test]
fn a_commit_not_made_by_the_runner_is_not_pushed() {
    let mut j = job("");
    fs::write(j.repos.wt.join("widgets.rs"), "x\n").unwrap();
    git(&j.repos.wt, &["add", "-A"]);
    git(&j.repos.wt, &["commit", "-q", "-m", "agent commit"]);
    let commit = git(&j.repos.wt, &["rev-parse", "HEAD"]);
    let step = j.deliver(&delivery(&commit, "s"));
    assert!(
        matches!(&step, DeliverStep::Fail { kind: FailureKind::ToolError, note } if note.contains("not the runner's")),
        "{step:?}"
    );
    assert_eq!(j.repos.remote_head(), None);
    drop(j.store_dir);
}

#[test]
fn a_branch_already_on_the_remote_is_not_overwritten_on_the_first_push() {
    let mut j = job("");
    // A branch of that name is already on the remote (an earlier delivery, say).
    git(
        &j.repos.clone,
        &["push", "-q", "origin", &format!("main:refs/heads/{BRANCH}")],
    );
    let commit = j.repos.commit_as_runner("widgets.rs", "x\n");
    let step = j.deliver(&delivery(&commit, "s"));
    assert!(
        matches!(&step, DeliverStep::Fail { kind: FailureKind::ToolError, note } if note.contains("must be removed first")),
        "{step:?}"
    );
    assert_eq!(
        j.repos.remote_head().as_deref(),
        Some(j.repos.base.as_str())
    );
}

#[test]
fn a_push_that_landed_before_a_crash_is_not_pushed_twice() {
    let mut j = job("");
    let commit = j.repos.commit_as_runner("widgets.rs", "x\n");
    // The push landed, but the runner stopped before recording it.
    git(
        &j.repos.clone,
        &[
            "push",
            "-q",
            "origin",
            &format!("{commit}:refs/heads/{BRANCH}"),
        ],
    );
    j.gate.exits.push_back(0);
    let step = j.deliver(&delivery(&commit, "s"));
    assert!(matches!(step, DeliverStep::InReview(_)), "{step:?}");
    assert_eq!(j.repos.remote_head().as_deref(), Some(commit.as_str()));
}

#[test]
fn an_open_pr_for_the_branch_is_adopted_not_duplicated() {
    let mut j = job("");
    *j.forge.existing.lock().unwrap() = Some(savvagent_runner_deliver::PrRef {
        number: 7,
        url: PR_URL.to_owned(),
    });
    let commit = j.repos.commit_as_runner("widgets.rs", "x\n");
    j.gate.exits.push_back(0);
    let step = j.deliver(&delivery(&commit, "s"));
    let DeliverStep::InReview(record) = step else {
        panic!("{step:?}");
    };
    assert_eq!(record.pr.map(|p| p.number), Some(7));
    let log = j.forge.log.lock().unwrap();
    assert!(log.opened.is_empty());
    assert_eq!(log.bodies.len(), 1);
}

/// RUN-62: several tests named for one check are each shown in their own code span.
#[test]
fn several_tests_for_one_check_are_each_named_in_the_pr_body() {
    let dir = tempfile::tempdir().unwrap();
    let store = RunStore::open(dir.path().join("runs"));
    let run = verifying_run(&store, "job-9");
    let text = savvagent_runner_deliver::body::describe_proof(
        &run,
        &Proof::Tests(vec![
            "pkg::e2e::works".to_owned(),
            "pkg::m::tests::ok".to_owned(),
        ]),
    );
    assert_eq!(
        text,
        "tests `pkg::e2e::works`, `pkg::m::tests::ok` all passed in the quick gate"
    );
    let one =
        savvagent_runner_deliver::body::describe_proof(&run, &Proof::Test("pkg::t".to_owned()));
    assert_eq!(one, "test `pkg::t` passed in the quick gate");
}
