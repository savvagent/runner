//! Verify through the real sandbox: the quick gate and a named evidence command run as the slot,
//! and the tree moves between the slot and the runner around them.
//!
//! Like the other sandbox tests these need the sandbox host setup (README, "Sandbox host setup";
//! `just ci` needs it on the host) and the `savvagent-sandbox-helper` binary, which `cargo test
//! --workspace` builds. Without either they fail with the reason; they never skip.

#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use savvagent_run_store::{Phase, Run, RunStore};
use savvagent_runner_agent::contract::RetryReason;
use savvagent_runner_config::RunnerConfig;
use savvagent_runner_prepare::SandboxCommand;
use savvagent_runner_supervisor::{
    CommitIdentity, GitWorktree, Handoff, ManualClock, Supervisor, SupervisorParts,
    SupervisorSettings,
};
use savvagent_runner_verify::evidence::Proof;
use savvagent_runner_verify::{ExecutorSandbox, IssueRef, Verdict, Verifier, VerifyContext};
use savvagent_sandbox::{Executor, SandboxConfig, SubordinateIds};
use time::OffsetDateTime;

const T0: OffsetDateTime = OffsetDateTime::UNIX_EPOCH;

/// Writes `out/junit.xml` from `tests.txt` (`<name> pass|fail` per line); exits 1 on a failure.
const GATE_SH: &str = r#"set -e
mkdir -p out
fail=0
{
  echo '<testsuites><testsuite name="fixture">'
  while read -r name outcome; do
    case "$outcome" in
      pass) echo "<testcase classname=\"fixture\" name=\"$name\"/>" ;;
      fail) echo "<testcase classname=\"fixture\" name=\"$name\"><failure/></testcase>"; fail=1 ;;
    esac
  done < tests.txt
  echo '</testsuite></testsuites>'
} > out/junit.xml
exit $fail
"#;

const RUNNER_TOML: &str = r#"[gate]
quick = "sh gate.sh"
full = "sh gate.sh"
junit = "out/junit.xml"
quick_timeout_minutes = 2
[evidence.commands]
uid_check = "mkdir -p out && id -u > out/evidence.uid && grep -q shiny src/lib.rs"
"#;

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args([
            "-c",
            "user.name=fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "commit.gpgsign=false",
            "-C",
        ])
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn helper() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    exe.ancestors()
        .skip(1)
        .map(|dir| dir.join("savvagent-sandbox-helper"))
        .find(|path| path.is_file())
        .unwrap_or_else(|| {
            panic!(
                "no savvagent-sandbox-helper above {}: run the tests with `cargo test --workspace` \
                 so the sandbox helper is built",
                exe.display()
            )
        })
}

struct Fixture {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    wt: PathBuf,
    base: String,
    exec: Arc<Executor>,
    run: Run,
    config: RunnerConfig,
}

impl Fixture {
    fn new(slot_index: u32) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        let wt = root.join("wt");
        fs::create_dir_all(wt.join("src")).unwrap();
        git(&wt, &["init", "--quiet", "-b", "main"]);
        fs::write(wt.join("gate.sh"), GATE_SH).unwrap();
        fs::write(wt.join(".gitignore"), "out/\n").unwrap();
        fs::write(wt.join("tests.txt"), "base_works pass\n").unwrap();
        fs::write(wt.join("src/lib.rs"), "pub fn base() {}\n").unwrap();
        git(&wt, &["add", "-A"]);
        git(&wt, &["commit", "--quiet", "-m", "base"]);
        let base = git(&wt, &["rev-parse", "HEAD"]);

        let store = RunStore::open(root.join("runs"));
        let run = store.create_run("job-9", "RUN-9", T0).unwrap();
        run.set_phase(Phase::Preparing, T0).unwrap();
        run.set_phase(Phase::Working, T0).unwrap();

        let runtime = root.join("runtime");
        fs::create_dir(&runtime).unwrap();
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
        let home = root.join("slot-home");
        fs::create_dir(&home).unwrap();
        let ids = SubordinateIds::for_current_user()
            .expect("subordinate ids (README: Sandbox host setup)");
        let slot = ids.slot(slot_index).expect("slot ids");
        let exec = Executor::new(SandboxConfig::new(slot, home.clone(), helper(), runtime))
            .expect("executor (README: Sandbox host setup)");
        exec.prepare_home(&home).unwrap();
        Self {
            _tmp: tmp,
            root,
            wt,
            base,
            exec: Arc::new(exec),
            run,
            config: RunnerConfig::from_toml_str(RUNNER_TOML).unwrap(),
        }
    }

    /// Hands the tree to the slot and edits it as the slot, like an agent.
    fn agent_writes(&self, files: &[(&str, &str)]) {
        self.exec.hand_over(&self.wt).unwrap();
        for (path, text) in files {
            let script = format!("printf '%s' '{text}' > {path}");
            let out = self
                .exec
                .run(
                    &savvagent_sandbox::ExecRequest::new(
                        "sh",
                        &self.wt,
                        std::time::Duration::from_secs(60),
                    )
                    .args(["-c", &script]),
                )
                .unwrap();
            assert!(out.status.success(), "{:?}", out.status);
        }
    }

    fn verify(&self, verifier: &mut Verifier, sup: &mut Supervisor, checks: &[&str]) -> Verdict {
        let issue = IssueRef {
            key: "RUN-9".to_owned(),
            repo: "runner".to_owned(),
            parent_epic: None,
            checks: checks.iter().map(|c| (*c).to_owned()).collect(),
        };
        let identity = CommitIdentity::new("savvagent-runner", "runner@example.invalid").unwrap();
        let command = SandboxCommand::new();
        let mut sandbox = ExecutorSandbox {
            exec: &self.exec,
            command: &command,
        };
        let mut tree = GitWorktree::new(&self.wt, &self.base).unwrap();
        let mut cx = VerifyContext {
            run: &self.run,
            config: &self.config,
            issue: &issue,
            baseline: &BTreeSet::new(),
            identity: &identity,
            root: &self.wt,
            supervisor: sup,
            tree: &mut tree,
            sandbox: &mut sandbox,
            handoff: &*self.exec,
            now: T0,
        };
        verifier.verify(&mut cx).unwrap()
    }

    fn supervisor(&self) -> Supervisor {
        Supervisor::new(
            self.run.clone(),
            &self.config,
            SupervisorSettings::from_config(&self.config),
            T0,
            SupervisorParts {
                worktree: Box::new(GitWorktree::new(&self.wt, &self.base).unwrap()),
                root: self.wt.clone(),
                handoff: self.exec.clone(),
                clock: Arc::new(ManualClock::new(T0)),
            },
        )
        .unwrap()
    }

    fn assert_runner_owns_everything(&self) {
        let me = rustix::process::getuid().as_raw();
        for entry in walk(&self.wt) {
            let uid = fs::symlink_metadata(&entry).unwrap().uid();
            assert_eq!(uid, me, "{} is still slot-owned", entry.display());
        }
    }
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let meta = fs::symlink_metadata(&path).unwrap();
        out.push(path.clone());
        if meta.is_dir() {
            out.extend(walk(&path));
        }
    }
    out
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.exec.reclaim(&self.wt);
        let _ = self
            .exec
            .reclaim_home(&self.exec.config().slot_home.clone());
    }
}

#[test]
fn the_gate_and_a_named_evidence_command_run_as_the_slot_and_the_job_delivers() {
    let f = Fixture::new(52);
    let mut sup = f.supervisor();
    let mut verifier = Verifier::new();
    let report = r#"{"summary": "s", "acceptance": [
        {"id": "AC-1", "evidence": {"test": "fixture::shiny_works"}},
        {"id": "AC-2", "evidence": {"command": "uid_check"}},
        {"id": "AC-3", "evidence": {"file": "src/lib.rs", "symbol": "shiny"}}]}"#;
    f.agent_writes(&[
        ("src/lib.rs", "pub fn base() {}\npub fn shiny() {}\n"),
        ("tests.txt", "base_works pass\nshiny_works pass\n"),
        ("report.json", report),
    ]);
    // The supervisor reclaims the tree at the scope check; the verifier hands it over and back
    // around the gate.
    let verdict = f.verify(&mut verifier, &mut sup, &["AC-1", "AC-2", "AC-3"]);
    let Verdict::Deliver(delivery) = verdict else {
        panic!("expected delivery: {verdict:?}");
    };
    assert_eq!(delivery.checks.len(), 3);
    assert_eq!(delivery.checks[1].1, Proof::Command("uid_check".to_owned()));
    assert_eq!(delivery.commit, git(&f.wt, &["rev-parse", "HEAD"]));
    let uid: u32 = fs::read_to_string(f.wt.join("out/evidence.uid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(
        uid,
        f.exec.config().slot.uid,
        "evidence commands run as the slot"
    );
    assert!(f.run.dir().join("gate-verify-1.log").exists());
    assert!(f.run.dir().join("gate-evidence-uid_check.log").exists());
    f.assert_runner_owns_everything();
    let _ = &f.root;
}

#[test]
fn a_red_gate_in_the_sandbox_retries_and_hands_the_tree_back_to_the_slot() {
    let f = Fixture::new(53);
    let mut sup = f.supervisor();
    let mut verifier = Verifier::new();
    f.agent_writes(&[
        ("tests.txt", "base_works pass\nnew_bug fail\n"),
        (
            "report.json",
            r#"{"summary": "s", "acceptance": [{"id": "AC-1", "evidence": {"test": "fixture::base_works"}}]}"#,
        ),
    ]);
    let Verdict::Retry { context, .. } = f.verify(&mut verifier, &mut sup, &["AC-1"]) else {
        panic!("expected a retry");
    };
    assert_eq!(context.reason, RetryReason::GateFailed);
    assert!(context.details.contains("new_bug"), "{}", context.details);
    // The next attempt is the slot's: the tree's files are slot-owned again.
    let uid = fs::symlink_metadata(f.wt.join("tests.txt")).unwrap().uid();
    assert_eq!(uid, f.exec.config().slot.uid);
    f.exec.reclaim(&f.wt).unwrap();
    f.assert_runner_owns_everything();
}

#[test]
fn a_gate_the_agent_made_exit_0_without_junit_is_a_red_gate_not_a_runner_error() {
    let f = Fixture::new(54);
    let mut sup = f.supervisor();
    let mut verifier = Verifier::new();
    f.agent_writes(&[
        ("gate.sh", "exit 0"),
        (
            "report.json",
            r#"{"summary": "s", "acceptance": [{"id": "AC-1", "evidence": {"test": "fixture::base_works"}}]}"#,
        ),
    ]);
    let verdict = f.verify(&mut verifier, &mut sup, &["AC-1"]);
    let Verdict::Retry { context, .. } = verdict else {
        panic!("expected a retry: {verdict:?}");
    };
    assert_eq!(context.reason, RetryReason::GateFailed);
    assert!(
        context.details.contains("JUnit file could not be used"),
        "{}",
        context.details
    );
    f.exec.reclaim(&f.wt).unwrap();
    f.assert_runner_owns_everything();
}
