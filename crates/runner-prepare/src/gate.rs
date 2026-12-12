//! Running the quick gate through the sandbox, reading its results, and blame.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use savvagent_runner_config::RunnerConfig;
use savvagent_sandbox::{
    EgressAllowlist, EnvPolicy, ExecOutput, ExecRequest, ExecStatus, Executor,
};
use serde::{Deserialize, Serialize};

use crate::error::PrepareError;
use crate::junit::{JunitError, TestResults, parse_junit, read_junit};

/// How much of each output stream is stored in the run record, in bytes (the end of what
/// [`Executor::run`] kept, where the failures and the summary are).
pub const MAX_STORED_OUTPUT: usize = 1 << 20;

/// The exit status the sandbox reports when it failed to start the command.
pub(crate) const SANDBOX_FAILED: i32 = 125;

/// What every repo command gets in the sandbox besides its cwd: the environment, the egress
/// allowlist and any extra directories to expose, writable or read-only (a toolchain under the
/// runner's home, say), and the job's stop flag.
#[derive(Debug, Clone)]
pub struct SandboxCommand {
    pub env: EnvPolicy,
    pub egress: EgressAllowlist,
    pub expose: Vec<PathBuf>,
    pub expose_read_only: Vec<PathBuf>,
    /// The slot's stop flag: once it is true, a running command's sandbox is killed
    /// ([`ExecRequest::stop_on`]) instead of running to its timeout.
    pub stop: Option<Arc<AtomicBool>>,
}

impl SandboxCommand {
    /// No inherited variables, no egress, nothing extra exposed.
    pub fn new() -> Self {
        Self {
            env: EnvPolicy::new(),
            egress: EgressAllowlist::new(),
            expose: Vec::new(),
            expose_read_only: Vec::new(),
            stop: None,
        }
    }

    /// A request to run `script` with `sh -c` in `cwd`; `args` become `$0`, `$1`, ... `script`
    /// must be the runner's or the repository's configured text, never a report's.
    pub fn shell(&self, cwd: &Path, timeout: Duration, script: &str, args: &[&str]) -> ExecRequest {
        let mut req = ExecRequest::new("sh", cwd, timeout)
            .arg("-c")
            .arg(script)
            .args(args.iter().copied())
            .env(self.env.clone())
            .egress(self.egress.clone());
        for dir in &self.expose {
            req = req.expose(dir.clone());
        }
        for dir in &self.expose_read_only {
            req = req.expose_read_only(dir.clone());
        }
        if let Some(stop) = &self.stop {
            req = req.stop_on(Arc::clone(stop));
        }
        req
    }
}

impl Default for SandboxCommand {
    fn default() -> Self {
        Self::new()
    }
}

/// One failure of a gate run.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Failure {
    /// A test the JUnit file reports as failed or errored.
    Test(String),
    /// The gate was red without naming a failing test: it exited non-zero (a compile error), was
    /// killed by a signal or timed out (design §11), or wrote no JUnit. It is never covered by
    /// the baseline: on the base commit it always stops the job, and on the branch it is always
    /// the job's.
    GateExit,
}

/// The result of one quick-gate run.
#[derive(Debug, Clone)]
pub struct GateRun {
    pub status: ExecStatus,
    /// Per-test results, when the gate writes JUnit and the file could be used.
    pub results: Option<TestResults>,
    /// What made the run red; empty when it is green.
    pub failures: BTreeSet<Failure>,
    /// The stored log: status, then the tail of stdout and stderr.
    pub log: Vec<u8>,
}

impl GateRun {
    pub fn is_green(&self) -> bool {
        self.failures.is_empty()
    }

    /// The baseline as stored in `baseline.json`.
    pub(crate) fn record(&self, base: &str, branch: &str) -> serde_json::Value {
        serde_json::json!({
            "base": base,
            "branch": branch,
            "status": status_text(self.status),
            "baseline_failures": self.failures,
            "results": self.results,
        })
    }
}

/// The failures on a later run that are the job's, and those already red on the base commit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Blame {
    /// Failures not in the baseline, plus any [`Failure::GateExit`]: the job's to fix.
    pub job: BTreeSet<Failure>,
    /// Failures that were already in the baseline: not the job's.
    pub preexisting: BTreeSet<Failure>,
}

/// Splits `run`'s failures into the job's and the baseline's (design §6.3, §6.6).
///
/// Test ids come from a JUnit file that repo code writes, so a branch could report a new failure
/// under an id already in the baseline. Blame decides what the agent is asked to fix; it is not
/// a security boundary, and the human review of the PR still sees the gate's real output.
pub fn attribute(baseline_failures: &BTreeSet<Failure>, run: &GateRun) -> Blame {
    let mut blame = Blame::default();
    for failure in &run.failures {
        if *failure != Failure::GateExit && baseline_failures.contains(failure) {
            blame.preexisting.insert(failure.clone());
        } else {
            blame.job.insert(failure.clone());
        }
    }
    blame
}

pub(crate) fn status_text(status: ExecStatus) -> String {
    match status {
        ExecStatus::Exited(code) => format!("exited {code}"),
        ExecStatus::Signaled(sig) => format!("killed by signal {sig}"),
        ExecStatus::TimedOut => "timed out".to_owned(),
    }
}

/// The JUnit file of one run, as far as it was read.
pub(crate) enum JunitRead {
    /// `gate.junit` is not set.
    NotConfigured,
    Read {
        path: PathBuf,
        bytes: Result<Vec<u8>, JunitError>,
    },
}

/// Turns a gate's exit status and JUnit into a [`GateRun`] (without its log).
///
/// - Exit 125 is the sandbox failing to start: an error, never a red gate.
/// - On success, a configured JUnit file must exist and parse; its failed tests make the run red.
/// - On failure (non-zero exit, signal, timeout), a missing or unusable JUnit file leaves the
///   run with no results; the failed tests it lists, or [`Failure::GateExit`] when it lists none,
///   make the run red.
pub(crate) fn classify(status: ExecStatus, junit: JunitRead) -> Result<GateRun, PrepareError> {
    if status == ExecStatus::Exited(SANDBOX_FAILED) {
        return Err(PrepareError::SandboxStart);
    }
    let success = status.success();
    let results = match junit {
        JunitRead::NotConfigured => None,
        JunitRead::Read { path, bytes } => {
            let parsed = bytes.and_then(|b| parse_junit(&b));
            match parsed {
                Ok(results) => Some(results),
                Err(err) if success => {
                    return Err(PrepareError::Junit {
                        path,
                        reason: err.to_string(),
                    });
                }
                Err(_) => None,
            }
        }
    };
    let mut failures: BTreeSet<Failure> = results
        .as_ref()
        .map(|r| r.failed().into_iter().map(Failure::Test).collect())
        .unwrap_or_default();
    if !success && failures.is_empty() {
        failures.insert(Failure::GateExit);
    }
    Ok(GateRun {
        status,
        results,
        failures,
        log: Vec::new(),
    })
}

/// The stored form of a command's output: its status, whether the sandbox cut it, then the last
/// [`MAX_STORED_OUTPUT`] bytes of each stream.
pub(crate) fn output_log(out: &ExecOutput) -> Vec<u8> {
    format_log(
        out.status,
        &out.stdout,
        &out.stderr,
        out.truncated,
        &out.egress_denied,
    )
}

fn format_log(
    status: ExecStatus,
    stdout: &[u8],
    stderr: &[u8],
    truncated: bool,
    egress_denied: &[String],
) -> Vec<u8> {
    let tail = |b: &[u8]| -> Vec<u8> { b[b.len().saturating_sub(MAX_STORED_OUTPUT)..].to_vec() };
    let mut log = format!(
        "status: {}\ntruncated by the sandbox: {truncated}\n--- stdout (last {} of {} bytes) ---\n",
        status_text(status),
        stdout.len().min(MAX_STORED_OUTPUT),
        stdout.len()
    )
    .into_bytes();
    log.extend(tail(stdout));
    log.extend(
        format!(
            "\n--- stderr (last {} of {} bytes) ---\n",
            stderr.len().min(MAX_STORED_OUTPUT),
            stderr.len()
        )
        .into_bytes(),
    );
    log.extend(tail(stderr));
    if !egress_denied.is_empty() {
        log.extend(format!("\n--- egress denied ---\n{}\n", egress_denied.join("\n")).into_bytes());
    }
    log
}

/// Runs `gate.quick` in `worktree` through the sandbox and reads its results.
///
/// The JUnit file is removed first, in the same sandboxed shell, so neither a file committed to
/// the repository nor an earlier run's results (the baseline's, on a later verify run) can stand
/// in for this run's. The worktree must have been handed to the slot
/// ([`Executor::prepare_workspace`]). The JUnit file is then read as the runner, without
/// following symlinks and size-capped ([`read_junit`]); a slot that makes it unreadable makes
/// the run red (or an error on exit 0), never green.
pub fn run_quick_gate(
    exec: &Executor,
    worktree: &Path,
    config: &RunnerConfig,
    command: &SandboxCommand,
) -> Result<GateRun, PrepareError> {
    let gate = &config.gate;
    let timeout = Duration::from_secs(u64::from(gate.quick_timeout_minutes) * 60);
    let req = match &gate.junit {
        Some(junit) => command.shell(
            worktree,
            timeout,
            r#"rm -f -- "$1" || exit 1; exec sh -c "$2""#,
            &["sh", junit, &gate.quick],
        ),
        None => command.shell(worktree, timeout, &gate.quick, &[]),
    };
    let out = exec.run(&req)?;
    let junit = match &gate.junit {
        None => JunitRead::NotConfigured,
        Some(junit) => JunitRead::Read {
            path: PathBuf::from(junit),
            bytes: read_junit(worktree, Path::new(junit)),
        },
    };
    let mut run = classify(out.status, junit)?;
    run.log = output_log(&out);
    Ok(run)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shell_request_carries_the_commands_env_egress_and_exposures() {
        let command = SandboxCommand {
            env: EnvPolicy::new().set("CARGO_HOME", "/jobs/1/cargo"),
            egress: EgressAllowlist::new()
                .allow("index.crates.io")
                .expect("egress rule"),
            expose: vec![PathBuf::from("/srv/rw")],
            expose_read_only: vec![PathBuf::from("/opt/rustup")],
            stop: Some(Arc::new(AtomicBool::new(false))),
        };
        let req = command.shell(Path::new("/w"), Duration::from_secs(5), "true", &[]);
        let debug = format!("{req:?}");
        assert!(debug.contains("CARGO_HOME"), "{debug}");
        assert!(debug.contains("index.crates.io"), "{debug}");
        assert!(debug.contains("expose: [\"/srv/rw\"]"), "{debug}");
        assert!(
            debug.contains("expose_read_only: [\"/opt/rustup\"]"),
            "{debug}"
        );
        assert!(
            debug.contains("stop: true"),
            "the stop flag is carried: {debug}"
        );
    }

    const RED: &str = r#"<testsuite><testcase name="a"/><testcase name="b"><failure/></testcase><testcase name="s"><skipped/></testcase></testsuite>"#;
    const GREEN: &str =
        r#"<testsuite><testcase name="a"/><testcase name="s"><skipped/></testcase></testsuite>"#;

    fn read(xml: &str) -> JunitRead {
        JunitRead::Read {
            path: PathBuf::from("out/junit.xml"),
            bytes: Ok(xml.as_bytes().to_vec()),
        }
    }

    fn missing() -> JunitRead {
        JunitRead::Read {
            path: PathBuf::from("out/junit.xml"),
            bytes: Err(JunitError::Missing),
        }
    }

    fn tests(ids: &[&str]) -> BTreeSet<Failure> {
        ids.iter()
            .map(|id| Failure::Test((*id).to_owned()))
            .collect()
    }

    #[test]
    fn a_clean_exit_with_clean_junit_is_green() {
        let run = classify(ExecStatus::Exited(0), read(GREEN)).expect("classify");
        assert!(run.is_green());
        assert_eq!(run.results.expect("results").passed().len(), 1);
    }

    #[test]
    fn failed_tests_make_a_run_red_whatever_the_exit_status() {
        for status in [ExecStatus::Exited(0), ExecStatus::Exited(101)] {
            let run = classify(status, read(RED)).expect("classify");
            assert_eq!(run.failures, tests(&["b"]), "{status:?}");
        }
    }

    #[test]
    fn a_red_exit_without_failed_tests_is_a_gate_exit() {
        for status in [
            ExecStatus::Exited(1),
            ExecStatus::Signaled(9),
            ExecStatus::TimedOut,
        ] {
            for junit in [
                missing(),
                read(GREEN),
                read("<broken"),
                JunitRead::NotConfigured,
            ] {
                let run = classify(status, junit).expect("classify");
                assert_eq!(
                    run.failures,
                    [Failure::GateExit].into_iter().collect(),
                    "{status:?}"
                );
            }
        }
    }

    #[test]
    fn a_clean_exit_with_missing_or_bad_junit_is_an_error_not_green() {
        for junit in [missing(), read("<broken"), read("<html/>")] {
            let err = classify(ExecStatus::Exited(0), junit).expect_err("error");
            assert!(matches!(err, PrepareError::Junit { .. }), "{err}");
        }
    }

    #[test]
    fn without_junit_the_exit_status_decides() {
        let run = classify(ExecStatus::Exited(0), JunitRead::NotConfigured).expect("green");
        assert!(run.is_green() && run.results.is_none());
    }

    #[test]
    fn a_sandbox_that_failed_to_start_is_an_error() {
        let err = classify(ExecStatus::Exited(125), read(RED)).expect_err("error");
        assert!(matches!(err, PrepareError::SandboxStart));
    }

    fn run_with(failures: BTreeSet<Failure>) -> GateRun {
        GateRun {
            status: ExecStatus::Exited(1),
            results: None,
            failures,
            log: Vec::new(),
        }
    }

    #[test]
    fn only_failures_missing_from_the_baseline_are_the_jobs() {
        let baseline = tests(&["old", "fixed-later"]);
        let blame = attribute(&baseline, &run_with(tests(&["old", "new"])));
        assert_eq!(blame.job, tests(&["new"]));
        assert_eq!(blame.preexisting, tests(&["old"]));
    }

    #[test]
    fn a_gate_exit_is_always_the_jobs() {
        let mut baseline = tests(&["old"]);
        baseline.insert(Failure::GateExit);
        let blame = attribute(
            &baseline,
            &run_with([Failure::GateExit].into_iter().collect()),
        );
        assert_eq!(blame.job, [Failure::GateExit].into_iter().collect());
        assert!(blame.preexisting.is_empty());
    }

    #[test]
    fn the_stored_log_keeps_the_end_of_each_stream() {
        let stdout = [vec![b'a'; MAX_STORED_OUTPUT], b"END".to_vec()].concat();
        let log = format_log(ExecStatus::Exited(1), &stdout, b"err", false, &[]);
        let text = String::from_utf8_lossy(&log);
        assert!(text.starts_with("status: exited 1\n"));
        assert!(text.contains("END\n--- stderr"));
        assert!(log.len() < MAX_STORED_OUTPUT + 1000);
    }
}
