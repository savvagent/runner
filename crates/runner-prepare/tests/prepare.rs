//! `prepare` end to end through the real sandbox, one or more tests per acceptance check of
//! RUN-6.
//!
//! Like RUN-5's sandbox tests, these need the sandbox host setup (README, "Sandbox host setup";
//! `just ci` needs it on the host) and the `savvagent-sandbox-helper` binary, which `cargo test
//! --workspace` builds. Without either they fail with the reason; they never skip.
//!
//! Every fixture lives in a tempdir whose `Drop` takes slot-owned files back and removes the
//! worktree before the tempdir goes, so nothing slot-owned is left in `/tmp`; each test also
//! asserts its own cleanup.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use savvagent_run_store::{Run, RunStore};
use savvagent_runner_prepare::{
    BranchInputs, Failure, FailureKind, IssueType, PrepareError, PrepareRequest, Prepared,
    SandboxCommand, attribute, discard, prepare, run_quick_gate,
};
use savvagent_sandbox::{ExecRequest, Executor, SandboxConfig, SubordinateIds};

/// Writes `out/junit.xml` from `tests.txt` (`<name> pass|fail|skip` per line) and exits 1 when
/// any test failed: a stand-in for nextest's JUnit output.
const GATE_SH: &str = r#"set -e
mkdir -p out
fail=0
{
  echo '<testsuites><testsuite name="fixture">'
  while read -r name outcome; do
    case "$outcome" in
      pass) echo "<testcase classname=\"fixture\" name=\"$name\"/>" ;;
      fail) echo "<testcase classname=\"fixture\" name=\"$name\"><failure/></testcase>"; fail=1 ;;
      skip) echo "<testcase classname=\"fixture\" name=\"$name\"><skipped/></testcase>" ;;
    esac
  done < tests.txt
  echo '</testsuite></testsuites>'
} > out/junit.xml
exit $fail
"#;

fn runner_toml(limit: u32, quick: &str) -> String {
    format!(
        r#"bootstrap = ["id -u > bootstrap.uid"]
[gate]
quick = "{quick}"
full = "{quick}"
junit = "out/junit.xml"
quick_timeout_minutes = 2
baseline_red_limit = {limit}
"#
    )
}

fn git(dir: &Path, args: &[&str]) {
    let status = Command::new("git")
        .args([
            "-c",
            "user.name=fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "core.hooksPath=/dev/null",
            "-C",
        ])
        .arg(dir)
        .args(args)
        .status()
        .expect("git");
    assert!(status.success(), "git {args:?}");
}

/// The helper binary, built into the target directory (`target/<profile>/`) when the whole
/// workspace is built. The test binary sits below it: in `deps/`, or deeper under cargo's newer
/// build-dir layout (`build/<package>/<hash>/`), so look in each ancestor.
fn helper() -> PathBuf {
    let exe = std::env::current_exe().expect("current exe");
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
    seed: PathBuf,
    repo: PathBuf,
    worktree: PathBuf,
    exec: Executor,
    run: Run,
    branch: Option<String>,
}

impl Fixture {
    /// A bare origin whose `main` holds `files`, the runner's clone of it, a run record and a
    /// slot's sandbox.
    fn new(slot_index: u32, files: &[(&str, &str)]) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = fs::canonicalize(tmp.path()).expect("canonical");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).expect("chmod root");
        let seed = root.join("seed");
        fs::create_dir(&seed).expect("seed");
        git(
            &root,
            &["init", "--quiet", "--bare", "-b", "main", "origin.git"],
        );
        git(&seed, &["init", "--quiet", "-b", "main"]);
        for (path, text) in files {
            let p = seed.join(path);
            fs::create_dir_all(p.parent().expect("parent")).expect("dirs");
            fs::write(&p, text).expect("write");
        }
        git(&seed, &["add", "-A"]);
        git(&seed, &["commit", "--quiet", "-m", "base"]);
        git(&seed, &["remote", "add", "origin", "../origin.git"]);
        git(&seed, &["push", "--quiet", "origin", "main"]);
        git(&root, &["clone", "--quiet", "origin.git", "repo"]);

        let store = RunStore::open(root.join("runs"));
        let run = store
            .create_run("job-1", "RUN-6", time::OffsetDateTime::UNIX_EPOCH)
            .expect("run");
        let worktree = run.dir().join("wt");

        let runtime = root.join("runtime");
        fs::create_dir(&runtime).expect("runtime");
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).expect("chmod");
        let home = root.join("slot-home");
        fs::create_dir(&home).expect("home");
        let ids = SubordinateIds::for_current_user()
            .expect("subordinate ids (README: Sandbox host setup)");
        let slot = ids.slot(slot_index).expect("slot ids");
        let config = SandboxConfig::new(slot, home.clone(), helper(), runtime);
        let exec = Executor::new(config).expect("executor (README: Sandbox host setup)");
        exec.prepare_home(&home).expect("prepare home");
        Self {
            _tmp: tmp,
            repo: root.join("repo"),
            root,
            seed,
            worktree,
            exec,
            run,
            branch: None,
        }
    }

    fn request<'a>(&'a self, command: &'a SandboxCommand, slug: &'a str) -> PrepareRequest<'a> {
        PrepareRequest {
            repo: &self.repo,
            remote: "origin",
            default_branch: "main",
            worktree: &self.worktree,
            branch: BranchInputs {
                issue_type: IssueType::Feature,
                issue: "RUN-6",
                slug,
            },
            command,
            run: &self.run,
        }
    }

    fn prepare(&mut self) -> Result<Prepared, PrepareError> {
        self.branch = Some("feat/RUN-6-fixture".to_owned());
        let command = SandboxCommand::new();
        prepare(&self.exec, &self.request(&command, "fixture"))
    }

    /// Run `script` in the worktree as the slot, like an agent editing files.
    fn slot_sh(&self, script: &str) {
        let out = self
            .exec
            .run(
                &ExecRequest::new("sh", &self.worktree, Duration::from_secs(60))
                    .args(["-c", script]),
            )
            .expect("run");
        assert!(
            out.status.success(),
            "{:?}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// After a failed `prepare`: it removed the worktree and the branch itself.
    fn assert_prepare_cleaned_up(&self) {
        assert!(!self.worktree.exists(), "prepare left its worktree behind");
        let branch = self.branch.as_deref().expect("branch");
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.repo)
            .args(["branch", "--list", branch])
            .output()
            .expect("git branch");
        assert!(out.stdout.is_empty(), "prepare left its branch behind");
    }

    /// Removes the worktree and branch, and asserts nothing is left behind.
    fn discard(&mut self) {
        if let Some(branch) = self.branch.take() {
            discard(&self.exec, &self.repo, &self.worktree, &branch).expect("discard");
            assert!(!self.worktree.exists(), "worktree left behind");
            let out = Command::new("git")
                .arg("-C")
                .arg(&self.repo)
                .args(["branch", "--list", &branch])
                .output()
                .expect("git branch");
            assert!(out.stdout.is_empty(), "branch left behind");
        }
        let home = self.exec.config().slot_home.clone();
        self.exec.reclaim_home(&home).expect("reclaim home");
        let me = rustix::process::getuid().as_raw();
        for entry in walk(&self.root) {
            let uid = fs::symlink_metadata(&entry).expect("stat").uid();
            assert_eq!(uid, me, "{} is still slot-owned", entry.display());
        }
    }
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).expect("read_dir") {
        let path = entry.expect("entry").path();
        let meta = fs::symlink_metadata(&path).expect("stat");
        out.push(path.clone());
        if meta.is_dir() {
            out.extend(walk(&path));
        }
    }
    out
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // Best effort when a test failed before its own discard: slot-owned files can't be
        // removed by the runner, so take them back before the tempdir is deleted.
        if let Some(branch) = self.branch.take() {
            let _ = discard(&self.exec, &self.repo, &self.worktree, &branch);
        }
        let _ = self
            .exec
            .reclaim_home(&self.exec.config().slot_home.clone());
    }
}

fn test_ids(ids: &[&str]) -> BTreeSet<Failure> {
    ids.iter()
        .map(|id| Failure::Test(format!("fixture::{id}")))
        .collect()
}

// AC-1: a test failing on the base commit is a baseline failure; a new failure on the branch is
// the only one attributed to the job.
#[test]
fn ac1_only_new_failures_are_attributed_to_the_job() {
    let mut f = Fixture::new(
        41,
        &[
            (".savvagent/runner.toml", &runner_toml(1, "sh gate.sh")),
            ("gate.sh", GATE_SH),
            ("tests.txt", "alpha pass\nbroken_on_main fail\nslow skip\n"),
        ],
    );
    let prepared = f.prepare().expect("prepare");
    assert_eq!(prepared.baseline_failures(), &test_ids(&["broken_on_main"]));
    let results = prepared.baseline.results.as_ref().expect("results");
    assert_eq!(results.skipped().len(), 1);
    assert!(!results.passed().contains("fixture::slow"));

    // The agent breaks `alpha` on the branch; `broken_on_main` is still red.
    f.slot_sh("printf 'alpha fail\\nbroken_on_main fail\\nslow skip\\n' > tests.txt");
    let command = SandboxCommand::new();
    let branch_run =
        run_quick_gate(&f.exec, &f.worktree, &prepared.config, &command).expect("gate");
    assert_eq!(branch_run.failures, test_ids(&["alpha", "broken_on_main"]));
    let blame = attribute(prepared.baseline_failures(), &branch_run);
    assert_eq!(blame.job, test_ids(&["alpha"]));
    assert_eq!(blame.preexisting, test_ids(&["broken_on_main"]));

    // The baseline is in the run record.
    let record: serde_json::Value =
        serde_json::from_slice(&fs::read(f.run.dir().join("baseline.json")).expect("baseline"))
            .expect("json");
    assert_eq!(record["base"], prepared.base);
    assert_eq!(
        record["baseline_failures"],
        serde_json::json!([{"test": "fixture::broken_on_main"}])
    );
    assert!(f.run.dir().join("gate-baseline-quick.log").is_file());
    f.discard();
}

// AC-1 with a later commit on origin: the base is fresh `origin/main`, not the clone's stale
// copy.
#[test]
fn ac1_the_base_is_fresh_origin_main() {
    let mut f = Fixture::new(
        42,
        &[
            (".savvagent/runner.toml", &runner_toml(0, "sh gate.sh")),
            ("gate.sh", GATE_SH),
            ("tests.txt", "alpha fail\n"),
        ],
    );
    // Fixed on origin after the runner cloned.
    fs::write(f.seed.join("tests.txt"), "alpha pass\n").expect("write");
    git(&f.seed, &["commit", "--quiet", "-am", "fix alpha"]);
    git(&f.seed, &["push", "--quiet", "origin", "main"]);
    let prepared = f.prepare().expect("prepare on the fixed commit");
    assert!(prepared.baseline.is_green());
    let head = Command::new("git")
        .arg("-C")
        .arg(&f.seed)
        .args(["rev-parse", "HEAD"])
        .output()
        .expect("rev-parse");
    assert_eq!(String::from_utf8_lossy(&head.stdout).trim(), prepared.base);
    f.discard();
}

// AC-3: a baseline red beyond baseline_red_limit stops the job before the agent starts:
// GATE_FAILED, "main is red".
#[test]
fn ac3_a_red_baseline_over_the_limit_stops_the_job() {
    let mut f = Fixture::new(
        43,
        &[
            (".savvagent/runner.toml", &runner_toml(1, "sh gate.sh")),
            ("gate.sh", GATE_SH),
            ("tests.txt", "a fail\nb fail\nc pass\n"),
        ],
    );
    let err = f.prepare().expect_err("red baseline");
    f.assert_prepare_cleaned_up();
    assert_eq!(err.failure_kind(), FailureKind::GateFailed);
    assert_eq!(err.reason(), "main is red");
    match &err {
        PrepareError::BaselineRed {
            limit, failures, ..
        } => {
            assert_eq!(*limit, 1);
            assert_eq!(failures, &test_ids(&["a", "b"]));
        }
        other => panic!("expected BaselineRed, got {other}"),
    }
    // The baseline was still recorded for the run's record.
    assert!(f.run.dir().join("baseline.json").is_file());
    f.discard();
}

#[test]
fn ac3_a_baseline_at_the_limit_proceeds() {
    let mut f = Fixture::new(
        44,
        &[
            (".savvagent/runner.toml", &runner_toml(2, "sh gate.sh")),
            ("gate.sh", GATE_SH),
            ("tests.txt", "a fail\nb fail\nc pass\n"),
        ],
    );
    let prepared = f.prepare().expect("at the limit");
    assert_eq!(prepared.baseline_failures(), &test_ids(&["a", "b"]));
    f.discard();
}

#[test]
fn ac3_a_gate_that_fails_without_naming_a_test_stops_the_job_whatever_the_limit() {
    let mut f = Fixture::new(
        45,
        &[(
            ".savvagent/runner.toml",
            &runner_toml(100, "echo does not compile; exit 101"),
        )],
    );
    let err = f.prepare().expect_err("red baseline");
    f.assert_prepare_cleaned_up();
    match &err {
        PrepareError::BaselineRed { failures, .. } => {
            assert_eq!(failures, &[Failure::GateExit].into_iter().collect());
        }
        other => panic!("expected BaselineRed, got {other}"),
    }
    assert_eq!(err.reason(), "main is red");
    f.discard();
}

// AC-4: the branch follows branch_format and branch_types; bootstrap and the gate run through
// the Executor, as the slot's uid.
#[test]
fn ac4_branch_name_and_commands_run_as_the_slot() {
    let toml = format!(
        "branch_format = \"agents/{{type}}/{{issue}}-{{slug}}\"\n{}[branch_types]\nfeature = \"feature\"\n",
        runner_toml(0, "id -u > gate.uid; sh gate.sh")
    );
    let mut f = Fixture::new(
        46,
        &[
            (".savvagent/runner.toml", &toml),
            ("gate.sh", GATE_SH),
            ("tests.txt", "a pass\n"),
        ],
    );
    let command = SandboxCommand::new();
    f.branch = Some("agents/feature/RUN-6-names".to_owned());
    let prepared = prepare(&f.exec, &f.request(&command, "names")).expect("prepare");
    assert_eq!(prepared.branch, "agents/feature/RUN-6-names");
    let head = Command::new("git")
        .arg("-C")
        .arg(&prepared.worktree)
        .args(["symbolic-ref", "--short", "HEAD"])
        .output()
        .expect("symbolic-ref");
    assert_eq!(
        String::from_utf8_lossy(&head.stdout).trim(),
        prepared.branch
    );

    let slot_uid = f.exec.config().slot.uid;
    assert_ne!(slot_uid, rustix::process::getuid().as_raw());
    for file in ["bootstrap.uid", "gate.uid", "out/junit.xml"] {
        let path = prepared.worktree.join(file);
        assert_eq!(
            fs::metadata(&path).expect(file).uid(),
            slot_uid,
            "{file} was not written by the slot"
        );
    }
    let uid_seen = fs::read_to_string(prepared.worktree.join("gate.uid")).expect("gate.uid");
    assert_eq!(uid_seen.trim(), slot_uid.to_string());
    assert!(f.run.dir().join("gate-bootstrap-0.log").is_file());
    f.discard();
}

// A JUnit file committed to the repository can't stand in for a gate that wrote none.
#[test]
fn a_committed_junit_file_does_not_stand_in_for_the_gate() {
    let mut f = Fixture::new(
        47,
        &[
            (".savvagent/runner.toml", &runner_toml(0, "true")),
            (
                "out/junit.xml",
                "<testsuite><testcase name=\"fake\"/></testsuite>",
            ),
        ],
    );
    let err = f.prepare().expect_err("no junit written");
    f.assert_prepare_cleaned_up();
    assert!(matches!(err, PrepareError::Junit { .. }), "{err}");
    assert_eq!(err.failure_kind(), FailureKind::ToolError);
    f.discard();
}

#[test]
fn a_failing_bootstrap_stops_prepare_with_a_tool_error() {
    let toml = runner_toml(0, "true").replace("id -u > bootstrap.uid", "exit 3");
    let mut f = Fixture::new(48, &[(".savvagent/runner.toml", &toml)]);
    let err = f.prepare().expect_err("bootstrap fails");
    f.assert_prepare_cleaned_up();
    assert!(f.run.dir().join("gate-bootstrap-0.log").is_file());
    assert!(
        matches!(err, PrepareError::Bootstrap { index: 0, .. }),
        "{err}"
    );
    assert_eq!(err.failure_kind(), FailureKind::ToolError);
    f.discard();
}

#[test]
fn a_missing_runner_toml_is_refused_before_any_worktree_exists() {
    let mut f = Fixture::new(49, &[("README", "no config")]);
    let err = f.prepare().expect_err("no config");
    assert!(matches!(err, PrepareError::Config(_)), "{err}");
    assert!(!f.worktree.exists());
    f.discard();
}

#[test]
fn a_branch_that_already_exists_is_refused_and_left_alone() {
    let mut f = Fixture::new(
        50,
        &[
            (".savvagent/runner.toml", &runner_toml(0, "sh gate.sh")),
            ("gate.sh", GATE_SH),
            ("tests.txt", "a pass\n"),
        ],
    );
    git(&f.repo, &["branch", "feat/RUN-6-fixture"]);
    let err = f.prepare().expect_err("branch exists");
    assert!(matches!(err, PrepareError::InvalidInput { .. }), "{err}");
    assert!(!f.worktree.exists());
    // Not prepare's branch, so not prepare's to delete; the fixture's discard removes it.
    let out = Command::new("git")
        .arg("-C")
        .arg(&f.repo)
        .args(["branch", "--list", "feat/RUN-6-fixture"])
        .output()
        .expect("git branch");
    assert!(!out.stdout.is_empty());
    f.discard();
}
