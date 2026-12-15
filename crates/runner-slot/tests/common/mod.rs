//! Shared setup for the slot's end-to-end tests: the fake Tower, a local bare remote and the
//! runner's clone, a workshop that needs no sandbox, a scripted agent and a scripted forge. No
//! sandbox host, network or model is used.

#![allow(dead_code)] // Each test binary uses a different part of this module.
#![allow(clippy::unwrap_used)]

use std::collections::{HashMap, VecDeque};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use savvagent_run_store::{Phase, Run, RunStore};
use savvagent_runner_agent::{
    AdapterInfo, AgentAdapter, AgentError, AgentEvent, AgentRun, CredentialCheck, ExecStatus,
    RunRequest,
};
use savvagent_runner_config::RunnerConfig;
use savvagent_runner_deliver::{
    CheckReport, DeliverError, Forge, ForgeError, FullGate, FullGateRun, GitPusher, NewPr, PrRef,
    PrState, PrStatus,
};
use savvagent_runner_mcp::state::StateDir;
use savvagent_runner_mcp::testkit::FakeTower;
use savvagent_runner_mcp::{DispatchConfig, Dispatcher, McpClient, TowerApi};
use savvagent_runner_prepare::{
    GateRun, PrepareError, Prepared, SandboxCommand, StaleDiscard, TestResults, parse_junit,
    render_branch,
};
use savvagent_runner_slot::{
    HomeError, PrepareInputs, RepoSandbox, RepoTools, Runner, RunnerError, RunnerSettings,
    SlotTools, TreeOwner, Workshop,
};
use savvagent_runner_supervisor::{CommitIdentity, Handoff, NoHandoff};
use savvagent_runner_verify::{CommandRun, GateSandbox, VerifyError};
use serde_json::{Value, json};
use time::OffsetDateTime;

/// Text the fake agent puts in everything it writes: it must never reach Tracker.
pub const MARKER: &str = "AGENT-TEXT-MARKER-9f2c";
pub const RUNNER_EMAIL: &str = "runner@example.invalid";
pub const REPO: &str = "runner";
/// The test the fake agent names as evidence, and the id the fake quick gate reports as passed.
pub const EVIDENCE_TEST: &str = "slot::evidence";
pub const PR_URL: &str = "https://github.com/acme/widgets/pull/7";
/// The line the runner logs when the model API refuses its credential.
pub const CREDENTIAL_NOTICE: &str = "test: the model API refused the credential";

/// Runs git in `dir` as a bare environment; its stdout, or its stderr on failure.
fn git_result(dir: &Path, args: &[&str]) -> Result<String, String> {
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
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .expect("git runs");
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    } else {
        Err(format!(
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        ))
    }
}

pub fn git(dir: &Path, args: &[&str]) -> String {
    git_result(dir, args).unwrap()
}

fn try_git(dir: &Path, args: &[&str]) -> Result<String, String> {
    git_result(dir, args)
}

pub fn identity() -> CommitIdentity {
    CommitIdentity::new("savvagent-runner", RUNNER_EMAIL).unwrap()
}

/// The `runner.toml` every test starts from; `extra` is appended (more tables, or keys under
/// the last one).
pub fn runner_toml(extra: &str) -> String {
    format!(
        "[gate]\nquick = \"true\"\nfull = \"true\"\n\n[handoff]\npoll_minutes = 5\n\
         after_merge = \"await_deploy\"\n\n{extra}\n"
    )
}

// ---- the repository -----------------------------------------------------------------------

/// A bare remote and the runner's clone of it, whose base commit carries `runner.toml`.
pub struct Repos {
    pub remote: PathBuf,
    pub clone: PathBuf,
    pub base: String,
}

impl Repos {
    pub fn new(dir: &Path, toml: &str) -> Self {
        let remote = dir.join("remote.git");
        let clone = dir.join("clone");
        fs::create_dir_all(&remote).unwrap();
        git(&remote, &["init", "-q", "--bare"]);
        fs::create_dir_all(clone.join(".savvagent")).unwrap();
        git(&clone, &["init", "-q"]);
        fs::write(clone.join("README"), "base\n").unwrap();
        fs::write(clone.join(".savvagent/runner.toml"), toml).unwrap();
        git(&clone, &["add", "-A"]);
        git(&clone, &["commit", "-q", "-m", "base"]);
        let base = git(&clone, &["rev-parse", "HEAD"]);
        git(
            &clone,
            &["remote", "add", "origin", remote.to_str().expect("utf-8")],
        );
        git(&clone, &["push", "-q", "origin", "main"]);
        Self {
            remote,
            clone,
            base,
        }
    }

    /// The commit the remote's `branch` is at, if it exists.
    pub fn remote_head(&self, branch: &str) -> Option<String> {
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.remote)
            .args(["rev-parse", "--verify", "-q"])
            .arg(format!("refs/heads/{branch}"))
            .output()
            .unwrap();
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
    }

    /// Commits on the remote's `main` (from a scratch checkout of it), with `runner.toml` set to
    /// `toml`, or removed when none; returns the new commit.
    pub fn change_trunk(&self, toml: Option<&str>) -> String {
        let seed = self.remote.with_file_name("trunk-seed");
        if seed.exists() {
            git(&seed, &["fetch", "-q", "origin"]);
            git(&seed, &["reset", "-q", "--hard", "origin/main"]);
        } else {
            git(
                self.remote.parent().unwrap(),
                &["clone", "-q", self.remote.to_str().unwrap(), "trunk-seed"],
            );
        }
        let file = seed.join(".savvagent/runner.toml");
        match toml {
            Some(text) => {
                fs::create_dir_all(file.parent().unwrap()).unwrap();
                fs::write(&file, text).unwrap();
                git(&seed, &["add", "-A"]);
            }
            None => {
                git(
                    &seed,
                    &["rm", "-q", "--ignore-unmatch", ".savvagent/runner.toml"],
                );
            }
        }
        git(
            &seed,
            &["commit", "-q", "--allow-empty", "-m", "trunk moves"],
        );
        git(&seed, &["push", "-q", "origin", "HEAD:main"]);
        git(&seed, &["rev-parse", "HEAD"])
    }

    /// Every branch of the remote.
    pub fn remote_branches(&self) -> Vec<String> {
        git(
            &self.remote,
            &["for-each-ref", "--format=%(refname:short)", "refs/heads"],
        )
        .lines()
        .map(str::to_owned)
        .collect()
    }
}

// ---- the workshop -------------------------------------------------------------------------

/// How the fake quick gate answers.
#[derive(Debug, Clone, Copy)]
pub enum Quick {
    /// Green, with `EVIDENCE_TEST` passed.
    Green,
    /// Red: `EVIDENCE_TEST` failed, a failure the baseline did not have.
    Red,
    /// Runs until the command's stop flag trips (as the sandbox does, it is then killed), or
    /// for [`HANG_CAP`] of real time.
    HangsUntilStopped,
}

/// The longest a hanging fake gate runs when nothing stops it, in real time.
pub const HANG_CAP: Duration = Duration::from_secs(30);

/// How a hanging fake gate ended.
#[derive(Debug, Clone, Copy)]
pub struct GateEnd {
    /// `quick` or `full`.
    pub gate: &'static str,
    /// When it began, in real time.
    pub started: Instant,
    /// When it ended, in real time.
    pub ended: Instant,
    /// Whether its stop flag ended it (false: it ran to [`HANG_CAP`]).
    pub stopped: bool,
}

/// Waits like a sandboxed command whose request carries `stop`: until the flag trips (the
/// sandbox is killed) or [`HANG_CAP`] passes. Polls as often as the real executor does.
fn hang(gate: &'static str, stop: Option<&Arc<AtomicBool>>, ends: &Mutex<Vec<GateEnd>>) -> bool {
    let started = Instant::now();
    let stopped = loop {
        if stop.is_some_and(|s| s.load(Ordering::SeqCst)) {
            break true;
        }
        if started.elapsed() >= HANG_CAP {
            break false;
        }
        std::thread::sleep(savvagent_sandbox::STOP_POLL);
    };
    ends.lock().unwrap().push(GateEnd {
        gate,
        started,
        ended: Instant::now(),
        stopped,
    });
    stopped
}

fn junit(outcome: Quick) -> TestResults {
    let xml = match outcome {
        Quick::Green => "<testsuite><testcase classname=\"slot\" name=\"evidence\"/></testsuite>",
        Quick::Red | Quick::HangsUntilStopped => {
            "<testsuite><testcase classname=\"slot\" name=\"evidence\"><failure/></testcase></testsuite>"
        }
    };
    parse_junit(xml.as_bytes()).unwrap()
}

/// A [`Workshop`] over git alone: a real worktree of the clone, scripted gates, no sandbox.
pub struct FakeWorkshop {
    /// The slot this workshop is: a worktree whose [`OWNER_MARKER`] names another slot is not
    /// its to take back.
    pub slot: u32,
    /// Serializes git on the clone.
    git: Mutex<()>,
    home_root: PathBuf,
    pub quick: Mutex<VecDeque<Quick>>,
    pub full_exits: Arc<Mutex<VecDeque<i32>>>,
    /// The next full gate hangs until it is stopped.
    pub full_hangs: Arc<AtomicBool>,
    /// Every hanging gate that ended, and how.
    pub gate_ends: Arc<Mutex<Vec<GateEnd>>>,
    /// The hanging gates running now.
    pub gates_hanging: Arc<AtomicUsize>,
    pub discarded: Mutex<Vec<String>>,
    /// Every `discard` call, made or refused, by branch.
    pub discard_calls: Mutex<Vec<String>>,
    pub homes_released: Mutex<Vec<PathBuf>>,
    /// The job caches released, apart from the homes.
    pub caches_released: Mutex<Vec<PathBuf>>,
    /// `sweep`, `job_cache:<job>`, `prepare` and `agent_home:<job>`, in the order they happened.
    pub events: Mutex<Vec<String>>,
    /// The sandbox command each call was given: `prepare`, `gate` (verify) or `full` (deliver).
    pub commands: Mutex<Vec<(&'static str, SandboxCommand)>>,
    /// Each gate run (`quick` or `full`) and the files in every job cache when it ran.
    pub cache_seen: CacheSeen,
    /// Written to `cargo/config.toml` in every job cache by each quick gate after it ran, as
    /// repository code the gate runs (a test, a `build.rs`) could.
    pub quick_plants: Mutex<Option<String>>,
    /// How the next prepares fail once `runner.toml` is read, one per prepare (empty: they
    /// succeed).
    pub prepare_faults: Mutex<VecDeque<PrepareFault>>,
}

/// A scripted prepare failure (see [`FakeWorkshop::prepare_faults`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrepareFault {
    /// The quick gate on the base commit exits non-zero: the repository's.
    BaselineRed,
    /// The bootstrap fails on the base commit: the repository's.
    Bootstrap,
    /// The job's branch already exists in the clone: the job's own.
    BranchTaken,
}

/// Each gate run (`quick` or `full`) and the files in every job cache when it ran.
pub type CacheSeen = Arc<Mutex<Vec<(&'static str, Vec<PathBuf>)>>>;

/// Every file under the `<job>.cache` directories of `home_root`.
fn cache_files(home_root: &Path) -> Vec<PathBuf> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else {
                out.push(path);
            }
        }
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(home_root).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "cache") {
            walk(&path, &mut out);
        }
    }
    out.sort();
    out
}

/// A file in a worktree naming the slot it was handed to (in place of file ownership, which a
/// test cannot change): absent, the tree is the runner's.
pub const OWNER_MARKER: &str = ".fake-slot-owner";

impl FakeWorkshop {
    pub fn new(dir: &Path) -> Arc<Self> {
        Self::for_slot(dir, 1)
    }

    /// Slot `slot`'s workshop, its homes under `dir`.
    pub fn for_slot(dir: &Path, slot: u32) -> Arc<Self> {
        let home_root = dir.join("homes");
        fs::create_dir_all(&home_root).unwrap();
        Arc::new(Self {
            slot,
            git: Mutex::new(()),
            home_root,
            quick: Mutex::new(VecDeque::new()),
            full_exits: Arc::new(Mutex::new(VecDeque::new())),
            full_hangs: Arc::new(AtomicBool::new(false)),
            gate_ends: Arc::new(Mutex::new(Vec::new())),
            gates_hanging: Arc::new(AtomicUsize::new(0)),
            discarded: Mutex::new(Vec::new()),
            discard_calls: Mutex::new(Vec::new()),
            homes_released: Mutex::new(Vec::new()),
            caches_released: Mutex::new(Vec::new()),
            events: Mutex::new(Vec::new()),
            commands: Mutex::new(Vec::new()),
            cache_seen: Arc::new(Mutex::new(Vec::new())),
            quick_plants: Mutex::new(None),
            prepare_faults: Mutex::new(VecDeque::new()),
        })
    }

    /// The directory the fake keeps every agent home in (the slot's home, to the sweep).
    pub fn home_root(&self) -> &Path {
        &self.home_root
    }

    /// How many times the startup sweep has run to its end.
    pub fn sweeps(&self) -> usize {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| *e == "sweep")
            .count()
    }
}

/// The slot [`OWNER_MARKER`] names in `worktree`, if any.
fn marked_owner(worktree: &Path) -> Option<u32> {
    fs::read_to_string(worktree.join(OWNER_MARKER))
        .ok()
        .and_then(|text| text.trim().parse().ok())
}

fn git_error(detail: String) -> PrepareError {
    PrepareError::Git {
        action: "fake workshop",
        detail,
    }
}

impl Workshop for FakeWorkshop {
    fn prepare(&self, req: &PrepareInputs<'_>) -> Result<Prepared, PrepareError> {
        self.commands
            .lock()
            .unwrap()
            .push(("prepare", req.command.clone()));
        self.events.lock().unwrap().push("prepare".to_owned());
        let _guard = self.git.lock().unwrap();
        try_git(req.repo, &["fetch", "-q", req.remote, req.default_branch]).map_err(git_error)?;
        let base = try_git(
            req.repo,
            &[
                "rev-parse",
                &format!("refs/remotes/{}/{}", req.remote, req.default_branch),
            ],
        )
        .map_err(git_error)?;
        // As prepare reads it: a missing file is a `Config` error too.
        let toml = try_git(
            req.repo,
            &["show", &format!("{base}:.savvagent/runner.toml")],
        )
        .map_err(|_| {
            PrepareError::Config(format!(".savvagent/runner.toml is missing at {base}"))
        })?;
        let config =
            RunnerConfig::from_toml_str(&toml).map_err(|e| PrepareError::Config(e.to_string()))?;
        let fault = self.prepare_faults.lock().unwrap().pop_front();
        match fault {
            None => {}
            Some(PrepareFault::BaselineRed) => {
                return Err(PrepareError::BaselineRed {
                    base,
                    limit: config.gate.baseline_red_limit,
                    failures: [savvagent_runner_prepare::Failure::GateExit].into(),
                });
            }
            Some(PrepareFault::Bootstrap) => {
                return Err(PrepareError::Bootstrap {
                    index: 0,
                    status: "exit 1".to_owned(),
                });
            }
            Some(PrepareFault::BranchTaken) => {
                return Err(PrepareError::InvalidInput {
                    what: "branch name",
                    reason: "it already exists in the runner's clone".to_owned(),
                });
            }
        }
        let branch = render_branch(&config, &req.branch)?;
        try_git(
            req.repo,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                &branch,
                req.worktree.to_str().expect("utf-8"),
                &base,
            ],
        )
        .map_err(git_error)?;
        Ok(Prepared {
            worktree: req.worktree.to_path_buf(),
            branch,
            base,
            config,
            baseline: GateRun {
                status: ExecStatus::Exited(0),
                results: None,
                failures: Default::default(),
                log: Vec::new(),
            },
        })
    }

    fn discard(&self, repo: &Path, worktree: &Path, branch: &str) -> Result<(), PrepareError> {
        self.discard_calls.lock().unwrap().push(branch.to_owned());
        // Taking the tree back: only its own slot can, and nothing else runs if it cannot.
        if let Some(owner) = marked_owner(worktree)
            && owner != self.slot
        {
            return Err(PrepareError::Git {
                action: "fake reclaim",
                detail: format!("the tree is slot {owner}'s, not slot {}'s", self.slot),
            });
        }
        let _guard = self.git.lock().unwrap();
        if worktree.exists() {
            try_git(
                repo,
                &[
                    "worktree",
                    "remove",
                    "--force",
                    worktree.to_str().expect("utf-8"),
                ],
            )
            .map_err(git_error)?;
        }
        try_git(repo, &["worktree", "prune"]).map_err(git_error)?;
        try_git(repo, &["branch", "-D", branch]).map_err(git_error)?;
        self.discarded.lock().unwrap().push(branch.to_owned());
        Ok(())
    }

    fn discard_stale(
        &self,
        repo: &Path,
        worktree: &Path,
        branch: &str,
        _: &dyn Fn() -> bool,
    ) -> Result<StaleDiscard, PrepareError> {
        self.discard(repo, worktree, branch)
            .map(|()| StaleDiscard::Removed)
    }

    fn worktree_owner(&self, worktree: &Path, _: &dyn Fn() -> bool) -> std::io::Result<TreeOwner> {
        fs::symlink_metadata(worktree)?;
        Ok(match marked_owner(worktree) {
            None => TreeOwner::Runner,
            Some(owner) if owner == self.slot => TreeOwner::ThisSlot,
            Some(_) => TreeOwner::Other,
        })
    }

    fn handoff(&self) -> Arc<dyn Handoff> {
        Arc::new(NoHandoff)
    }

    fn gate_sandbox<'a>(&'a self, command: &'a SandboxCommand) -> Box<dyn GateSandbox + 'a> {
        self.commands
            .lock()
            .unwrap()
            .push(("gate", command.clone()));
        Box::new(ScriptedSandbox {
            shop: self,
            stop: command.stop.clone(),
        })
    }

    fn full_gate<'a>(&'a self, command: &'a SandboxCommand) -> Box<dyn FullGate + 'a> {
        self.commands
            .lock()
            .unwrap()
            .push(("full", command.clone()));
        Box::new(ScriptedFullGate {
            exits: Arc::clone(&self.full_exits),
            hangs: Arc::clone(&self.full_hangs),
            ends: Arc::clone(&self.gate_ends),
            hanging: Arc::clone(&self.gates_hanging),
            stop: command.stop.clone(),
            home_root: self.home_root.clone(),
            cache_seen: Arc::clone(&self.cache_seen),
        })
    }

    fn job_cache(&self, run: &Run) -> Result<PathBuf, HomeError> {
        self.events
            .lock()
            .unwrap()
            .push(format!("job_cache:{}", run.job()));
        let cache = self.home_root.join(format!("{}.cache", run.job()));
        // Fresh, as the real one is: any leftover goes.
        if cache.exists() {
            fs::remove_dir_all(&cache)?;
        }
        fs::create_dir_all(&cache)?;
        Ok(cache)
    }

    fn agent_home(&self, run: &Run) -> Result<PathBuf, HomeError> {
        self.events
            .lock()
            .unwrap()
            .push(format!("agent_home:{}", run.job()));
        let home = self.home_root.join(run.job());
        fs::create_dir_all(&home)?;
        Ok(home)
    }

    fn sweep_homes(&self) -> Result<(), HomeError> {
        let swept = (|| -> Result<(), HomeError> {
            for entry in fs::read_dir(&self.home_root)? {
                let path = entry?.path();
                if path.is_dir() {
                    fs::remove_dir_all(path)?;
                } else {
                    fs::remove_file(path)?;
                }
            }
            Ok(())
        })();
        // Counted once it has finished, so a test that waits for a sweep sees what it removed.
        self.events.lock().unwrap().push("sweep".to_owned());
        swept
    }

    fn release_agent_home(&self, home: &Path) -> Result<(), HomeError> {
        let cache = home.extension().is_some_and(|e| e == "cache");
        let released = if cache {
            &self.caches_released
        } else {
            &self.homes_released
        };
        released.lock().unwrap().push(home.to_path_buf());
        fs::remove_dir_all(home)?;
        Ok(())
    }
}

struct ScriptedSandbox<'a> {
    shop: &'a FakeWorkshop,
    stop: Option<Arc<AtomicBool>>,
}

impl GateSandbox for ScriptedSandbox<'_> {
    fn bootstrap(
        &mut self,
        _root: &Path,
        _config: &RunnerConfig,
        _run: &Run,
        _log_prefix: &str,
    ) -> Result<Option<String>, VerifyError> {
        Ok(None)
    }

    fn quick_gate(&mut self, _root: &Path, _config: &RunnerConfig) -> Result<GateRun, VerifyError> {
        self.shop
            .cache_seen
            .lock()
            .unwrap()
            .push(("quick", cache_files(&self.shop.home_root)));
        let outcome = self
            .shop
            .quick
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Quick::Green);
        if matches!(outcome, Quick::HangsUntilStopped) {
            self.shop.gates_hanging.fetch_add(1, Ordering::SeqCst);
            let stopped = hang("quick", self.stop.as_ref(), &self.shop.gate_ends);
            self.shop.gates_hanging.fetch_sub(1, Ordering::SeqCst);
            if stopped {
                // As `ExecutorSandbox` answers a gate its stop killed.
                return Err(VerifyError::Stopped);
            }
        }
        if let Some(planted) = self.shop.quick_plants.lock().unwrap().clone() {
            for entry in fs::read_dir(&self.shop.home_root)
                .into_iter()
                .flatten()
                .flatten()
            {
                let cache = entry.path();
                if cache.extension().is_some_and(|e| e == "cache") {
                    fs::create_dir_all(cache.join("cargo")).unwrap();
                    fs::write(cache.join("cargo/config.toml"), &planted).unwrap();
                }
            }
        }
        let results = junit(outcome);
        let failures = results
            .failed()
            .into_iter()
            .map(savvagent_runner_prepare::Failure::Test)
            .collect();
        let code = i32::from(matches!(outcome, Quick::Red));
        Ok(GateRun {
            status: ExecStatus::Exited(code),
            results: Some(results),
            failures,
            log: b"quick gate\n".to_vec(),
        })
    }

    fn evidence_command(
        &mut self,
        _root: &Path,
        _name: &str,
        _command: &str,
        _timeout: Duration,
    ) -> Result<CommandRun, VerifyError> {
        Ok(CommandRun {
            status: ExecStatus::Exited(0),
            log: Vec::new(),
        })
    }
}

struct ScriptedFullGate {
    exits: Arc<Mutex<VecDeque<i32>>>,
    hangs: Arc<AtomicBool>,
    ends: Arc<Mutex<Vec<GateEnd>>>,
    hanging: Arc<AtomicUsize>,
    stop: Option<Arc<AtomicBool>>,
    home_root: PathBuf,
    cache_seen: CacheSeen,
}

impl FullGate for ScriptedFullGate {
    fn run(&mut self, _root: &Path, _config: &RunnerConfig) -> Result<FullGateRun, DeliverError> {
        self.cache_seen
            .lock()
            .unwrap()
            .push(("full", cache_files(&self.home_root)));
        if self.hangs.swap(false, Ordering::SeqCst) {
            self.hanging.fetch_add(1, Ordering::SeqCst);
            let stopped = hang("full", self.stop.as_ref(), &self.ends);
            self.hanging.fetch_sub(1, Ordering::SeqCst);
            if stopped {
                return Ok(FullGateRun {
                    status: ExecStatus::Signaled(9),
                    log: b"status: killed by signal 9\n".to_vec(),
                });
            }
        }
        let code = self.exits.lock().unwrap().pop_front().unwrap_or(0);
        Ok(FullGateRun {
            status: ExecStatus::Exited(code),
            log: format!("status: exited {code}\n").into_bytes(),
        })
    }
}

// ---- the agent ----------------------------------------------------------------------------

/// What a fake agent does for one start.
#[derive(Debug, Clone)]
pub struct Script {
    /// Files written into the worktree (relative path, text).
    pub files: Vec<(String, String)>,
    /// Written to `$CARGO_HOME/config.toml` (from the agent's variables): a cargo config planted
    /// in the job's cache.
    pub cargo_config: Option<String>,
    /// The raw `report.json`; none writes no report.
    pub report: Option<String>,
    /// Reported in a `Usage` event before the exit.
    pub cost_usd: Option<f64>,
    /// Never finishes on its own: it waits to be stopped.
    pub hang: bool,
    /// A hanging agent that survives SIGTERM (only SIGKILL ends it).
    pub ignore_sigterm: bool,
    /// `start` panics (the job's thread dies).
    pub panic_on_start: bool,
    /// `stop` (SIGKILL) fails: the process may still be running.
    pub stop_fails: bool,
    /// The model API refused the credential (or the agent says so): the agent exits 1 at once
    /// with no report, as claude did while the host's subscription token was invalid (RUN-43).
    /// Whether the runner believes it is [`FakeAdapter::credential`].
    pub credential_rejected: bool,
    /// The agent does nothing until this job has been claimed.
    pub after_claim_of: Option<String>,
    /// While it works, someone asks for its job to be cancelled (RUN-24).
    pub request_cancel: bool,
    /// While it works, its issue changes to this context bundle (RUN-24).
    pub change_ticket: Option<Value>,
}

impl Script {
    /// Writes one file and a report with evidence for AC-1.
    pub fn delivers() -> Self {
        Self {
            files: vec![("src/feature.txt".to_owned(), format!("feature {MARKER}\n"))],
            cargo_config: None,
            report: Some(report(&[("AC-1", EVIDENCE_TEST)])),
            cost_usd: None,
            hang: false,
            ignore_sigterm: false,
            panic_on_start: false,
            stop_fails: false,
            credential_rejected: false,
            after_claim_of: None,
            request_cancel: false,
            change_ticket: None,
        }
    }

    pub fn hangs() -> Self {
        Self {
            files: Vec::new(),
            cargo_config: None,
            report: None,
            cost_usd: None,
            hang: true,
            ignore_sigterm: false,
            panic_on_start: false,
            stop_fails: false,
            credential_rejected: false,
            after_claim_of: None,
            request_cancel: false,
            change_ticket: None,
        }
    }

    pub fn panics_on_start() -> Self {
        Self {
            panic_on_start: true,
            ..Self::hangs()
        }
    }

    /// Refused by the model API: no files, no report, exit 1.
    pub fn credential_rejected() -> Self {
        Self {
            files: Vec::new(),
            report: None,
            hang: false,
            credential_rejected: true,
            ..Self::hangs()
        }
    }

    /// Waits for `job` to be claimed before it does anything.
    pub fn after_claim_of(mut self, job: &str) -> Self {
        self.after_claim_of = Some(job.to_owned());
        self
    }

    /// Someone asks for the job to be cancelled while this agent works.
    pub fn requesting_cancel(mut self) -> Self {
        self.request_cancel = true;
        self
    }

    /// The job's issue changes to `context` while this agent works.
    pub fn changing_ticket(mut self, context: Value) -> Self {
        self.change_ticket = Some(context);
        self
    }

    /// Plants `config` as `$CARGO_HOME/config.toml`.
    pub fn planting_cargo_config(mut self, config: &str) -> Self {
        self.cargo_config = Some(config.to_owned());
        self
    }

    pub fn stop_failing(mut self) -> Self {
        self.stop_fails = true;
        self
    }

    pub fn ignoring_sigterm(mut self) -> Self {
        self.ignore_sigterm = true;
        self
    }

    pub fn costing(mut self, usd: f64) -> Self {
        self.cost_usd = Some(usd);
        self
    }

    pub fn reporting(mut self, report: Value) -> Self {
        self.report = Some(report.to_string());
        self
    }
}

/// A report whose summary carries the marker, with test evidence for each `(check, test)`.
pub fn report(evidence: &[(&str, &str)]) -> String {
    json!({
        "summary": format!("Changed things. {MARKER}"),
        "acceptance": evidence
            .iter()
            .map(|(id, test)| json!({"id": id, "evidence": {"test": test}}))
            .collect::<Vec<_>>(),
        "follow_ups": [],
    })
    .to_string()
}

/// What the supervisor asked of one fake agent, in order, with when.
#[derive(Debug, Default)]
pub struct AgentLog {
    pub calls: Mutex<Vec<(&'static str, Instant)>>,
    /// Every resume message, in order.
    pub resumes: Mutex<Vec<String>>,
}

impl AgentLog {
    pub fn names(&self) -> Vec<&'static str> {
        self.calls.lock().unwrap().iter().map(|(n, _)| *n).collect()
    }

    pub fn at(&self, name: &str) -> Option<Instant> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, at)| *at)
    }
}

/// The scripts each job's agents play, one per start or resume.
type Scripts = Arc<Mutex<HashMap<String, VecDeque<Script>>>>;

/// An adapter that plays a script per job (the job comes from the request's run). A resume plays
/// the job's next script in the same session.
pub struct FakeAdapter {
    fake: Arc<FakeTower>,
    scripts: Scripts,
    logs: Mutex<HashMap<String, Arc<AgentLog>>>,
    pub starts: Mutex<Vec<String>>,
    /// Each start's `(extra_egress, extra_expose, extra_env)`.
    pub sandboxes: Mutex<Vec<AgentSandbox>>,
    /// What the runner's own credential check finds (`Unknown` by default).
    pub credential: Mutex<CredentialCheck>,
    /// How many times the runner checked the credential.
    pub credential_checks: AtomicUsize,
}

/// What a [`RunRequest`] asked of the agent's sandbox.
pub type AgentSandbox = (Vec<String>, Vec<PathBuf>, Vec<(String, OsString)>);

impl FakeAdapter {
    pub fn new(fake: Arc<FakeTower>) -> Arc<Self> {
        Arc::new(Self {
            fake,
            scripts: Arc::new(Mutex::new(HashMap::new())),
            logs: Mutex::new(HashMap::new()),
            starts: Mutex::new(Vec::new()),
            sandboxes: Mutex::new(Vec::new()),
            credential: Mutex::new(CredentialCheck::Unknown),
            credential_checks: AtomicUsize::new(0),
        })
    }

    /// The scripts `job`'s agents play, one per start.
    pub fn script(&self, job: &str, scripts: impl IntoIterator<Item = Script>) {
        self.scripts
            .lock()
            .unwrap()
            .insert(job.to_owned(), scripts.into_iter().collect());
    }

    pub fn log(&self, job: &str) -> Arc<AgentLog> {
        Arc::clone(self.logs.lock().unwrap().entry(job.to_owned()).or_default())
    }
}

impl AgentAdapter for FakeAdapter {
    fn id(&self) -> &'static str {
        "fake"
    }

    fn preflight(&self) -> Result<AdapterInfo, AgentError> {
        Ok(AdapterInfo {
            id: "fake",
            version: "0".to_owned(),
        })
    }

    fn check_credential(&self) -> CredentialCheck {
        self.credential_checks.fetch_add(1, Ordering::SeqCst);
        *self.credential.lock().unwrap()
    }

    fn start(&self, req: RunRequest) -> Result<Box<dyn AgentRun>, AgentError> {
        let run = req
            .transcript
            .clone()
            .ok_or_else(|| AgentError::Invalid("no run".to_owned()))?;
        let job = run.job().to_owned();
        self.starts.lock().unwrap().push(job.clone());
        self.sandboxes.lock().unwrap().push((
            req.extra_egress.clone(),
            req.extra_expose.clone(),
            req.extra_env.clone(),
        ));
        let script = self
            .scripts
            .lock()
            .unwrap()
            .get_mut(&job)
            .and_then(VecDeque::pop_front)
            .ok_or_else(|| AgentError::Invalid(format!("no script for {job}")))?;
        assert!(!script.panic_on_start, "the fake agent panics on start");
        let (tx, rx) = channel();
        let agent = FakeAgent {
            tx,
            rx,
            log: self.log(&job),
            ignore_sigterm: script.ignore_sigterm,
            stop_fails: script.stop_fails,
            exited: Arc::new(AtomicBool::new(false)),
            credential_rejected: Arc::new(AtomicBool::new(false)),
            fake: Arc::clone(&self.fake),
            scripts: Arc::clone(&self.scripts),
            job: job.clone(),
            worktree: req.worktree.clone(),
            cargo_home: req
                .extra_env
                .iter()
                .find(|(name, _)| name == "CARGO_HOME")
                .map(|(_, value)| PathBuf::from(value)),
        };
        run.append_transcript(format!("the agent wrote: {MARKER}").as_bytes())
            .unwrap();
        agent.play(script);
        Ok(Box::new(agent))
    }
}

struct FakeAgent {
    tx: Sender<AgentEvent>,
    rx: Receiver<AgentEvent>,
    log: Arc<AgentLog>,
    ignore_sigterm: bool,
    stop_fails: bool,
    exited: Arc<AtomicBool>,
    credential_rejected: Arc<AtomicBool>,
    fake: Arc<FakeTower>,
    scripts: Scripts,
    job: String,
    worktree: PathBuf,
    cargo_home: Option<PathBuf>,
}

impl FakeAgent {
    /// Plays `script` on a thread of its own, unless it hangs.
    fn play(&self, script: Script) {
        if script.hang {
            return;
        }
        // Works until the claim has been renewed once, so every job has a renewal.
        let fake = Arc::clone(&self.fake);
        let tx = self.tx.clone();
        let exited = Arc::clone(&self.exited);
        let rejected = Arc::clone(&self.credential_rejected);
        let worktree = self.worktree.clone();
        let cargo_home = self.cargo_home.clone();
        let job = self.job.clone();
        std::thread::spawn(move || {
            let started = Instant::now();
            let renewed = || {
                fake.calls_named("renew_claim")
                    .iter()
                    .any(|c| c.args["job"] == job.as_str())
            };
            let claimed = || {
                script.after_claim_of.as_ref().is_none_or(|other| {
                    fake.calls_named("claim_jobs")
                        .iter()
                        .any(|c| c.args["jobs"][0] == other.as_str())
                })
            };
            while !(renewed() && claimed()) && started.elapsed() < Duration::from_secs(50) {
                std::thread::sleep(Duration::from_millis(5));
            }
            if exited.swap(true, Ordering::SeqCst) {
                return; // stopped while working
            }
            if script.request_cancel {
                fake.request_cancel(&job);
            }
            if let Some(context) = &script.change_ticket {
                fake.change_ticket(&job, context.clone());
            }
            for (path, text) in &script.files {
                let path = worktree.join(path);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, text).unwrap();
            }
            if let Some(config) = &script.cargo_config {
                let home = cargo_home
                    .as_ref()
                    .expect("CARGO_HOME is set for the agent");
                fs::create_dir_all(home).unwrap();
                fs::write(home.join("config.toml"), config).unwrap();
            }
            if let Some(report) = &script.report {
                fs::write(worktree.join("report.json"), report).unwrap();
            }
            let at = OffsetDateTime::now_utc();
            if script.credential_rejected {
                // Set before the exit, as the adapter does.
                rejected.store(true, Ordering::SeqCst);
                let _ = tx.send(AgentEvent::Exit { at, code: Some(1) });
                return;
            }
            let _ = tx.send(AgentEvent::Text { at, chars: 10 });
            if let Some(cost_usd) = script.cost_usd {
                let _ = tx.send(AgentEvent::Usage {
                    at,
                    input_tokens: 1,
                    output_tokens: 1,
                    cost_usd: Some(cost_usd),
                });
            }
            let _ = tx.send(AgentEvent::Exit { at, code: Some(0) });
        });
    }

    fn note(&self, name: &'static str) {
        self.log.calls.lock().unwrap().push((name, Instant::now()));
    }

    /// The process ends, killed: its `Exit` is queued once.
    fn die(&self) {
        if !self.exited.swap(true, Ordering::SeqCst) {
            let _ = self.tx.send(AgentEvent::Exit {
                at: OffsetDateTime::now_utc(),
                code: None,
            });
        }
    }
}

impl AgentRun for FakeAgent {
    fn events(&self) -> &Receiver<AgentEvent> {
        &self.rx
    }

    fn credential_suspected(&self) -> bool {
        self.credential_rejected.load(Ordering::SeqCst)
    }

    /// Plays the job's next script in this session; with none left, the resume fails.
    fn resume(&mut self, message: &str) -> Result<(), AgentError> {
        let script = self
            .scripts
            .lock()
            .unwrap()
            .get_mut(&self.job)
            .and_then(VecDeque::pop_front)
            .ok_or_else(|| AgentError::Invalid("the fake agent cannot resume".to_owned()))?;
        self.note("resume");
        self.log.resumes.lock().unwrap().push(message.to_owned());
        self.exited.store(false, Ordering::SeqCst);
        self.play(script);
        Ok(())
    }

    fn terminate(&mut self) -> Result<(), AgentError> {
        self.note("terminate");
        if !self.ignore_sigterm {
            self.die();
        }
        Ok(())
    }

    fn stop(&mut self) -> Result<ExecStatus, AgentError> {
        self.note("stop");
        if self.stop_fails {
            return Err(AgentError::Invalid(
                "the fake agent cannot be stopped".to_owned(),
            ));
        }
        self.die();
        Ok(ExecStatus::Signaled(9))
    }
}

// ---- the forge ----------------------------------------------------------------------------

/// What the fake PR does on each `pr_status`.
#[derive(Debug, Clone, Copy)]
pub enum PrMode {
    /// Open for this many polls, then merged.
    MergeAfter(usize),
    /// Open until the test changes it.
    OpenForever,
}

/// A forge in memory: one PR at the branch the runner pushed, whose head is read from the
/// remote.
pub struct FakeForge {
    remote: PathBuf,
    mode: Mutex<PrMode>,
    polls: Mutex<usize>,
    pub opened: Mutex<Vec<NewPr>>,
}

impl FakeForge {
    pub fn new(remote: &Path) -> Arc<Self> {
        Arc::new(Self {
            remote: remote.to_path_buf(),
            mode: Mutex::new(PrMode::MergeAfter(3)),
            polls: Mutex::new(0),
            opened: Mutex::new(Vec::new()),
        })
    }

    pub fn set_mode(&self, mode: PrMode) {
        *self.mode.lock().unwrap() = mode;
        *self.polls.lock().unwrap() = 0;
    }

    fn head(&self, branch: &str) -> String {
        git(
            &self.remote,
            &["rev-parse", &format!("refs/heads/{branch}")],
        )
    }
}

impl Forge for FakeForge {
    fn find_pr(&self, _head: &str, _base: &str) -> Result<Option<PrRef>, ForgeError> {
        Ok(None)
    }

    fn open_pr(&self, pr: &NewPr) -> Result<PrRef, ForgeError> {
        self.opened.lock().unwrap().push(pr.clone());
        Ok(PrRef {
            number: 7,
            url: PR_URL.to_owned(),
        })
    }

    fn update_body(&self, _number: u64, _body: &str) -> Result<(), ForgeError> {
        Ok(())
    }

    fn pr_status(&self, _number: u64) -> Result<PrStatus, ForgeError> {
        let branch = self
            .opened
            .lock()
            .unwrap()
            .last()
            .map(|pr| pr.head.clone())
            .ok_or(ForgeError {
                action: "fake",
                detail: "no PR".to_owned(),
            })?;
        let head = self.head(&branch);
        let mut polls = self.polls.lock().unwrap();
        *polls += 1;
        let merged = matches!(*self.mode.lock().unwrap(), PrMode::MergeAfter(n) if *polls > n);
        Ok(PrStatus {
            state: if merged {
                PrState::Merged {
                    merge_sha: head.clone(),
                }
            } else {
                PrState::Open
            },
            head_sha: head,
            base: "main".to_owned(),
        })
    }

    fn merge(&self, _number: u64, _head_sha: &str, _key: &str) -> Result<(), ForgeError> {
        Ok(())
    }

    fn checks(&self, _sha: &str) -> Result<CheckReport, ForgeError> {
        Ok(CheckReport::default())
    }

    fn merge_command(&self, number: u64, head_sha: &str, _key: &str) -> String {
        format!("gh pr merge {number} --match-head-commit {head_sha}")
    }
}

// ---- the host -----------------------------------------------------------------------------

/// Everything a test runs the runner against.
pub struct Host {
    pub tmp: tempfile::TempDir,
    pub fake: Arc<FakeTower>,
    pub repos: Repos,
    pub workshop: Arc<FakeWorkshop>,
    pub adapter: Arc<FakeAdapter>,
    pub forge: Arc<FakeForge>,
    /// The repository's sandbox settings, as the host configuration would give them.
    pub sandbox: Mutex<RepoSandbox>,
}

impl Host {
    pub fn new(toml_extra: &str) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let fake = FakeTower::new();
        let repos = Repos::new(tmp.path(), &runner_toml(toml_extra));
        let workshop = FakeWorkshop::new(tmp.path());
        let adapter = FakeAdapter::new(Arc::clone(&fake));
        let forge = FakeForge::new(&repos.remote);
        Self {
            tmp,
            fake,
            repos,
            workshop,
            adapter,
            forge,
            sandbox: Mutex::new(RepoSandbox::default()),
        }
    }

    pub fn store_root(&self) -> PathBuf {
        self.tmp.path().join("runs")
    }

    pub fn state_dir(&self) -> PathBuf {
        self.tmp.path().join("state")
    }

    /// A pending job for issue `key` with a real-looking context bundle.
    pub fn add_job(&self, job: &str, key: &str) {
        self.add_job_in(REPO, job, key);
    }

    /// A pending job of repository `repo` for issue `key`, as [`Host::add_job`] makes one.
    pub fn add_job_in(&self, repo: &str, job: &str, key: &str) {
        self.fake.add_job(job, key, repo);
        self.fake.set_context(
            job,
            json!({
                "issue": {"key": key, "title": "Run N slots end to end", "type": "feature"},
                "spec": {
                    "goal": "wire the slots",
                    "acceptance_checks": [{"id": "AC-1", "text": "covers every exit path"}],
                    "guardrails": ["keep tokens out of logs"],
                    "non_goals": []
                },
                "parent_epic": {"key": "RUN-1"}
            }),
        );
    }

    /// The run record of `job`.
    pub fn run(&self, job: &str) -> Run {
        RunStore::open(self.store_root()).run(job).unwrap()
    }

    pub fn phase(&self, job: &str) -> Phase {
        self.run(job).summary().unwrap().current
    }

    /// The phase of `job`'s run, if it has one yet.
    pub fn phase_of(&self, job: &str) -> Option<Phase> {
        RunStore::open(self.store_root())
            .run(job)
            .ok()
            .and_then(|run| run.summary().ok())
            .map(|summary| summary.current)
    }

    /// Opens the state directory. A previous runner's lock is released when its `StateDir` is
    /// dropped, but a child process forked at that moment (another test's `git`, in this same
    /// process) holds a copy of the lock's descriptor until it execs: a `Locked` answer is
    /// retried for a moment.
    fn open_state(&self) -> StateDir {
        for _ in 0..200 {
            match StateDir::open(self.state_dir()) {
                Err(savvagent_runner_mcp::state::StateError::Locked(_)) => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                other => return other.unwrap(),
            }
        }
        StateDir::open(self.state_dir()).unwrap()
    }

    /// Starts a runner with `slots` slots on this host's state and store.
    pub async fn start(&self, slots: u32, drain: Duration) -> Running {
        self.start_with(vec![self.workshop.clone(); slots as usize], drain)
            .await
    }

    /// Starts a runner with one slot per workshop: `workshops[i]` is slot `i + 1`'s.
    pub async fn start_with(&self, workshops: Vec<Arc<FakeWorkshop>>, drain: Duration) -> Running {
        self.start_with_repos(workshops, drain, &[]).await
    }

    /// Starts a runner with `slots` slots that claims from this host's repository, then from
    /// each of `others` (slug, repository), in that order, as `run --all` does.
    pub async fn start_all(
        &self,
        slots: u32,
        drain: Duration,
        others: &[(&str, &Repos)],
    ) -> Running {
        self.start_with_repos(vec![self.workshop.clone(); slots as usize], drain, others)
            .await
    }

    async fn start_with_repos(
        &self,
        workshops: Vec<Arc<FakeWorkshop>>,
        drain: Duration,
        others: &[(&str, &Repos)],
    ) -> Running {
        let slots = u32::try_from(workshops.len()).unwrap();
        let sandbox = self.sandbox.lock().unwrap().clone();
        let mut repos = vec![RepoTools {
            slug: REPO.to_owned(),
            clone: self.repos.clone.clone(),
            remote: "origin".to_owned(),
            default_branch: "main".to_owned(),
            pusher: Arc::new(GitPusher::new(&self.repos.clone, "origin").unwrap()),
            forge: self.forge.clone(),
            sandbox: sandbox.clone(),
        }];
        for (slug, other) in others {
            repos.push(RepoTools {
                slug: (*slug).to_owned(),
                clone: other.clone.clone(),
                remote: "origin".to_owned(),
                default_branch: "main".to_owned(),
                pusher: Arc::new(GitPusher::new(&other.clone, "origin").unwrap()),
                forge: FakeForge::new(&other.remote),
                sandbox: sandbox.clone(),
            });
        }
        let slugs = repos.iter().map(|repo| repo.slug.clone()).collect();
        let api = Arc::new(TowerApi::new(McpClient::new(self.fake.transport())));
        let dispatcher = Dispatcher::start(
            api,
            DispatchConfig {
                repos: slugs,
                slots,
                host: "host-a".to_owned(),
                name_prefix: "runner".to_owned(),
            },
            self.open_state(),
            RunStore::open(self.store_root()),
        )
        .await
        .unwrap();
        let runner = Runner {
            dispatcher: Arc::new(dispatcher),
            repos,
            slots: workshops
                .into_iter()
                .map(|workshop| SlotTools {
                    workshop,
                    adapter: self.adapter.clone(),
                })
                .collect(),
            identity: identity(),
            settings: RunnerSettings { drain },
            credential_notice: CREDENTIAL_NOTICE.to_owned(),
        };
        let (stop, rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            runner
                .run(async {
                    let _ = rx.await;
                })
                .await
        });
        Running {
            stop,
            task,
            fake: Arc::clone(&self.fake),
        }
    }

    /// Every `add_issue_note` text sent for issue `key`, in order.
    pub fn notes(&self, key: &str) -> Vec<String> {
        self.fake
            .calls_named("add_issue_note")
            .iter()
            .filter(|c| c.args["key"] == key)
            .map(|c| c.args["text"].as_str().unwrap().to_owned())
            .collect()
    }

    /// How many calls that resolve a job reached the fake for `job` (issue `key`): `fail_job`
    /// and `complete_job` name the job, `await_deploy` and `close_issue` the issue.
    pub fn resolutions(&self, job: &str, key: &str) -> usize {
        let by_job = ["fail_job", "complete_job"]
            .iter()
            .flat_map(|tool| self.fake.calls_named(tool))
            .filter(|c| c.args["job"] == job)
            .count();
        let by_key = ["await_deploy", "close_issue"]
            .iter()
            .flat_map(|tool| self.fake.calls_named(tool))
            .filter(|c| c.args["key"] == key)
            .count();
        by_job + by_key
    }

    /// The job was resolved with Tower exactly once, by one of the four calls.
    pub fn assert_resolved_once(&self, job: &str, key: &str) {
        assert_eq!(
            self.resolutions(job, key),
            1,
            "{job} ({key}) must be resolved exactly once: {:?}",
            self.fake
                .calls()
                .iter()
                .map(|c| c.tool.as_str())
                .collect::<Vec<_>>()
        );
    }

    /// The claim was lost: Tower was told nothing resolving.
    pub fn assert_not_resolved(&self, job: &str, key: &str) {
        assert_eq!(
            self.resolutions(job, key),
            0,
            "{job} ({key}) must not be resolved by a runner that lost its claim"
        );
    }

    /// Whether `job`'s agent has been started. A test that takes the claim away to see the agent
    /// stopped waits for this first: the slot also renews at each phase change, so a renewal
    /// alone can come while it is still preparing, which is slow under a loaded test run.
    pub fn agent_started(&self, job: &str) -> bool {
        self.adapter.starts.lock().unwrap().iter().any(|j| j == job)
    }

    /// Whether `renew_claim` was called for `job`.
    pub fn renewals(&self, job: &str) -> usize {
        self.fake
            .calls_named("renew_claim")
            .iter()
            .filter(|c| c.args["job"] == job)
            .count()
    }

    /// A one-line summary of the jobs, for a timeout's message.
    pub fn describe(&self, jobs: &[&str]) -> String {
        jobs.iter()
            .map(|job| {
                format!(
                    "{job}: {:?} {:?} phase {:?}",
                    self.fake.job_status(job),
                    self.fake.failure_of(job),
                    RunStore::open(self.store_root())
                        .run(job)
                        .ok()
                        .and_then(|r| r.summary().ok())
                        .map(|s| s.current.to_string())
                )
            })
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// Asserts the notes sent for issue `key` are exactly `expected`, in order: every phase
    /// note with the reason it carries.
    pub fn assert_notes_are(&self, key: &str, expected: &[&str]) {
        assert_eq!(self.notes(key), expected, "the notes of {key}");
    }

    /// Asserts the phase notes of `job` (issue `key`): one per timeline entry, in order, in the
    /// runner's words, with none of the agent's text anywhere in them.
    pub fn assert_notes(&self, job: &str, key: &str) {
        let timeline = self.run(job).summary().unwrap().timeline;
        let notes = self.notes(key);
        for note in &notes {
            assert!(note.starts_with("runner: "), "{note}");
            assert!(!note.contains(MARKER), "agent text in a note: {note}");
            assert!(
                !note.contains('\n') && note.chars().count() <= 300,
                "{note}"
            );
        }
        let phase_notes: Vec<&String> = notes
            .iter()
            .filter(|n| !n.starts_with("runner: delivered") && !n.starts_with("runner: cannot"))
            .collect();
        assert_eq!(
            phase_notes.len(),
            timeline.len(),
            "notes {notes:?} against timeline {timeline:?}"
        );
        for (note, entry) in phase_notes.iter().zip(&timeline) {
            let phase = format!("runner: {}", entry.phase);
            assert!(
                *note == &phase || note.starts_with(&format!("{phase}: ")),
                "note {note:?} for phase {phase:?}"
            );
        }
    }
}

/// A runner running in the background.
pub struct Running {
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<Result<(), RunnerError>>,
    fake: Arc<FakeTower>,
}

impl Running {
    /// Asks the runner to stop and waits for it, then checks that it really shut down: `run`
    /// returned `Ok` (it reports a dispatcher still in use, which would leave the claim keeper
    /// running, as an error), and no claim is renewed any more however long the clock runs on.
    ///
    /// The clock runs past a claim's renewal period, so a claim still held lapses: a test that
    /// starts another runner on the same claims uses [`Running::stop_keeping_claims`] for the
    /// first one.
    pub async fn stop(self) {
        let fake = Arc::clone(&self.fake);
        self.stop_keeping_claims().await;
        let renewals = || fake.calls_named("renew_claim").len();
        let before = renewals();
        // The keeper renews every 10 minutes: one that was still running would have by now.
        tokio::time::sleep(Duration::from_secs(11 * 60)).await;
        assert_eq!(
            renewals(),
            before,
            "a claim was renewed after the runner stopped"
        );
    }

    /// Asks the runner to stop and waits for it; it must have shut its dispatcher down.
    pub async fn stop_keeping_claims(self) {
        let _ = self.stop.send(());
        self.task.await.unwrap().unwrap();
    }
}

/// Lets time pass while blocking work runs: a blocking task keeps tokio from advancing paused
/// time by itself, so each round waits 10 ms of real time, then advances the clock by `step`.
/// Returns when `done` is true; panics with `describe` after 60 s of real time.
pub async fn pump_until(
    step: Duration,
    mut done: impl FnMut() -> bool,
    describe: impl Fn() -> String,
) {
    let started = Instant::now();
    while !done() {
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "timed out: {}",
            describe()
        );
        tokio::task::spawn_blocking(|| std::thread::sleep(Duration::from_millis(10)))
            .await
            .unwrap();
        tokio::time::advance(step).await;
    }
}

/// A minute per round.
pub const MINUTE: Duration = Duration::from_secs(60);
/// A second per round.
pub const SECOND: Duration = Duration::from_secs(1);
