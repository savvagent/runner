//! Shared setup: a local bare remote, the runner's clone and a job worktree; a recording forge
//! and a scripted full gate. Nothing here reaches GitHub.

#![allow(dead_code)] // Each test binary uses a different part of this module.
#![allow(clippy::unwrap_used)]

use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use savvagent_run_store::{Phase, Run, RunStore};
use savvagent_runner_config::RunnerConfig;
use savvagent_runner_deliver::{
    CheckReport, CheckState, DeliverError, Forge, ForgeError, FullGate, FullGateRun, NewPr, PrRef,
    PrState, PrStatus,
};
use savvagent_sandbox::ExecStatus;
use savvagent_test_support::write_script;
use time::OffsetDateTime;
use time::macros::datetime;

pub const T0: OffsetDateTime = datetime!(2026-12-10 12:00 UTC);
pub const SECRET: &str = "sk-ant-api03-supersecretvalue0123456789";
pub const BRANCH: &str = "feat/RUN-9-thing";
pub const RUNNER_EMAIL: &str = "runner@example.invalid";

pub const CONFIG: &str = r#"
[gate]
quick = "just test"
full = "just ci"
"#;

pub fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.com",
            "-c",
            "init.defaultBranch=main",
            "-c",
            "commit.gpgsign=false",
        ])
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .expect("git runs");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// A bare remote, the runner's clone of it (remote `origin`) and a worktree on the job's branch.
pub struct Repos {
    pub dir: tempfile::TempDir,
    pub remote: PathBuf,
    pub clone: PathBuf,
    pub wt: PathBuf,
    pub base: String,
}

impl Repos {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let remote = dir.path().join("remote.git");
        let clone = dir.path().join("clone");
        let wt = dir.path().join("wt");
        fs::create_dir_all(&remote).unwrap();
        git(&remote, &["init", "-q", "--bare"]);
        fs::create_dir_all(&clone).unwrap();
        git(&clone, &["init", "-q"]);
        fs::write(clone.join("README"), "base\n").unwrap();
        git(&clone, &["add", "-A"]);
        git(&clone, &["commit", "-q", "-m", "base"]);
        let base = git(&clone, &["rev-parse", "HEAD"]);
        git(
            &clone,
            &[
                "remote",
                "add",
                "origin",
                remote.to_str().expect("utf-8 path"),
            ],
        );
        git(&clone, &["push", "-q", "origin", "main"]);
        git(
            &clone,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                BRANCH,
                wt.to_str().expect("utf-8 path"),
                &base,
            ],
        );
        Self {
            dir,
            remote,
            clone,
            wt,
            base,
        }
    }

    /// Writes `path` in the worktree and commits it as the runner.
    pub fn commit_as_runner(&self, path: &str, text: &str) -> String {
        fs::write(self.wt.join(path), text).unwrap();
        let tree = savvagent_runner_supervisor::GitWorktree::new(&self.wt, &self.base).unwrap();
        tree.commit_all(&identity(), "runner commit").unwrap()
    }

    /// The commit the remote's job branch is at, if it exists.
    pub fn remote_head(&self) -> Option<String> {
        let out = Command::new("git")
            .args(["-C"])
            .arg(&self.remote)
            .args(["rev-parse", "--verify", "-q"])
            .arg(format!("refs/heads/{BRANCH}"))
            .output()
            .unwrap();
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
    }

    /// A pre-receive hook on the remote that prints `message` and refuses every push.
    pub fn refuse_pushes(&self, message: &str) {
        let hook = self.remote.join("hooks/pre-receive");
        write_script(&hook, &format!("#!/bin/sh\necho '{message}' >&2\nexit 1\n"));
    }
}

pub fn identity() -> savvagent_runner_supervisor::CommitIdentity {
    savvagent_runner_supervisor::CommitIdentity::new("savvagent-runner", RUNNER_EMAIL).unwrap()
}

pub fn config(extra: &str) -> RunnerConfig {
    RunnerConfig::from_toml_str(&format!("{CONFIG}{extra}")).unwrap()
}

/// A run at `verifying`, with [`SECRET`] registered.
pub fn verifying_run(store: &RunStore, job: &str) -> Run {
    let run = store.create_run(job, "RUN-9", T0).unwrap();
    for phase in [Phase::Preparing, Phase::Working, Phase::Verifying] {
        run.set_phase(phase, T0).unwrap();
    }
    assert!(run.register_secret(SECRET));
    run
}

/// A run at `verifying` that holds a registered secret other than [`SECRET`], for tests whose
/// files legitimately contain that fixture.
pub fn verifying_run_without_fixture_secret(store: &RunStore) -> Run {
    let run = store.create_run("job-9", "RUN-9", T0).unwrap();
    for phase in [Phase::Preparing, Phase::Working, Phase::Verifying] {
        run.set_phase(phase, T0).unwrap();
    }
    // Built at run time, so this file never holds the registered value itself.
    assert!(run.register_secret(&["runner-held", "token-0123456789"].join("-")));
    run
}

/// What the recording forge was asked.
#[derive(Debug, Default)]
pub struct ForgeLog {
    pub opened: Vec<NewPr>,
    pub bodies: Vec<(u64, String)>,
    pub status_calls: Vec<tokio::time::Instant>,
    pub merges: Vec<(u64, String)>,
}

/// A forge in memory: one PR, whose state the test scripts.
#[derive(Default)]
pub struct FakeForge {
    pub log: Mutex<ForgeLog>,
    /// What `pr_status` answers, front first; the last one repeats.
    pub statuses: Mutex<VecDeque<Result<PrStatus, ForgeError>>>,
    pub existing: Mutex<Option<PrRef>>,
    /// What `checks` answers.
    pub checks: Mutex<Vec<CheckState>>,
    /// While true, `checks` fails.
    pub checks_unreadable: Mutex<bool>,
    /// What `checks` reports it could not read.
    pub checks_unread: Mutex<Option<&'static str>>,
}

pub const PR_URL: &str = "https://github.com/acme/widgets/pull/7";

impl FakeForge {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn answer(&self, status: Result<PrStatus, ForgeError>) {
        self.statuses.lock().unwrap().push_back(status);
    }
}

pub fn open(head: &str) -> PrStatus {
    PrStatus {
        state: PrState::Open,
        head_sha: head.to_owned(),
        base: "main".to_owned(),
    }
}

impl Forge for FakeForge {
    fn find_pr(&self, _head: &str, _base: &str) -> Result<Option<PrRef>, ForgeError> {
        Ok(self.existing.lock().unwrap().clone())
    }

    fn open_pr(&self, pr: &NewPr) -> Result<PrRef, ForgeError> {
        self.log.lock().unwrap().opened.push(pr.clone());
        let pr = PrRef {
            number: 7,
            url: PR_URL.to_owned(),
        };
        *self.existing.lock().unwrap() = Some(pr.clone());
        Ok(pr)
    }

    fn update_body(&self, number: u64, body: &str) -> Result<(), ForgeError> {
        self.log
            .lock()
            .unwrap()
            .bodies
            .push((number, body.to_owned()));
        Ok(())
    }

    fn pr_status(&self, _number: u64) -> Result<PrStatus, ForgeError> {
        self.log
            .lock()
            .unwrap()
            .status_calls
            .push(tokio::time::Instant::now());
        let mut statuses = self.statuses.lock().unwrap();
        if statuses.len() > 1 {
            statuses.pop_front().unwrap()
        } else {
            statuses.front().cloned().expect("a scripted status")
        }
    }

    fn merge(&self, number: u64, head_sha: &str, _key: &str) -> Result<(), ForgeError> {
        self.log
            .lock()
            .unwrap()
            .merges
            .push((number, head_sha.to_owned()));
        Ok(())
    }

    fn checks(&self, _sha: &str) -> Result<CheckReport, ForgeError> {
        if *self.checks_unreadable.lock().unwrap() {
            return Err(ForgeError {
                action: "read the checks",
                detail: "HTTP 502".to_owned(),
            });
        }
        Ok(CheckReport {
            checks: self.checks.lock().unwrap().clone(),
            unread: *self.checks_unread.lock().unwrap(),
        })
    }

    fn merge_command(&self, number: u64, head_sha: &str, key: &str) -> String {
        format!("gh pr merge {number} --match-head-commit {head_sha} --subject '{key}'")
    }
}

/// A full gate that answers from a script and records each run.
#[derive(Default)]
pub struct ScriptedGate {
    pub exits: VecDeque<i32>,
    pub runs: usize,
    /// Tripped while the gate runs: the slot's stop arrives mid-gate.
    pub trips: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    /// Paths to look for in the tree when the gate runs.
    pub watch: Vec<&'static str>,
    /// For each run, the paths of `watch` the tree held.
    pub saw: Vec<Vec<&'static str>>,
}

impl FullGate for ScriptedGate {
    fn run(&mut self, root: &Path, _config: &RunnerConfig) -> Result<FullGateRun, DeliverError> {
        self.runs += 1;
        let saw = self
            .watch
            .iter()
            .copied()
            .filter(|path| fs::symlink_metadata(root.join(path)).is_ok())
            .collect();
        self.saw.push(saw);
        if let Some(flag) = &self.trips {
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        let code = self.exits.pop_front().expect("a scripted gate exit");
        Ok(FullGateRun {
            status: ExecStatus::Exited(code),
            log: format!("status: exited {code}\nstderr:\ntest widgets ... FAILED\n").into_bytes(),
        })
    }
}
