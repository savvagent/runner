//! The blocking half of a job: prepare, the agent attempts under the supervisor, verify and
//! deliver, in one synchronous function that runs on a blocking thread.
//!
//! Everything here touches repository code, git or a child process, so none of it may run on an
//! async worker. It never calls Tower: it writes the run's phases, reports progress (so the async
//! half can post the phase notes while it works) and returns how the job ended ([`Ended`]). The
//! async half then sends what Tower needs. The supervisor, verifier and worktrees stay on this
//! one thread for the whole job.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::Duration;

use savvagent_run_store::{Phase, Run, StoreError};
use savvagent_runner_agent::contract::{Baseline, Contract, RetryContext, resume_message};
use savvagent_runner_agent::{CredentialCheck, RunRequest};
use savvagent_runner_config::RunnerConfig;
use savvagent_runner_deliver::{DeliverContext, DeliverStep, deliver};
use savvagent_runner_mcp::tower::{Escalation, NewIssue};
use savvagent_runner_mcp::{FailureKind, LostSignal};
use savvagent_runner_prepare::{BranchInputs, Failure, PrepareError};
use savvagent_runner_supervisor::{
    ChannelSource, CommitIdentity, GitWorktree, Handoff, Outcome, StopFlag, Supervisor,
    SupervisorParts, SupervisorSettings, SystemClock,
};
use savvagent_runner_verify::triage::Prefixes;
use savvagent_runner_verify::{Verdict, Verifier, VerifyContext};
use time::OffsetDateTime;
use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::oneshot;

use crate::issue::{IssueInfo, attempt_slug, branch_slug};
use crate::recheck::{Recheck, RecheckRequest};
use crate::seams::{PrepareInputs, RepoTools, SlotTools};

/// How the blocking half of a job ended. Phases are already written, except for [`Ended::Lost`].
#[derive(Debug)]
pub(crate) enum Ended {
    /// Phase `in_review`: the PR is open, the worktree is kept for the watch.
    InReview {
        config: Arc<RunnerConfig>,
        worktree: PathBuf,
        branch: String,
    },
    /// Phase `failed`: fail the job `kind` with `error`.
    Failed { kind: FailureKind, error: String },
    /// Phase `escalated`: send `escalation` when there is one, then fail the job `kind`.
    Escalated {
        escalation: Option<Escalation>,
        kind: FailureKind,
        error: String,
    },
    /// The claim was lost (or the runner is stopping): the run's phase is left to the async half.
    Lost,
    /// Phase `failed`: the model API refused the runner's credential (RUN-43). The job did
    /// nothing wrong: hand it back, and stop claiming work no job could finish.
    CredentialRejected,
    /// Phase `failed`: a cancel was requested before delivery (RUN-24). Nothing was pushed:
    /// cancel the job.
    Cancelled,
}

/// Who wins between a cancel request a claim renewal shows (the async half) and delivery (this
/// half), decided once: a cancel that wins stops the job wherever it is, with nothing pushed;
/// once delivery has won (the last check before delivery found no cancel), a cancel is not acted
/// on, so nothing pushed or opened is undone. The review that follows does not watch for one.
#[derive(Debug, Clone, Default)]
pub(crate) struct CancelGate(Arc<AtomicU8>);

impl CancelGate {
    const OPEN: u8 = 0;
    const CANCELLED: u8 = 1;
    const DELIVERING: u8 = 2;

    /// A cancel was requested: true when it stops the job (delivery has not started).
    pub fn cancel(&self) -> bool {
        self.swap(Self::CANCELLED)
    }

    /// Delivery starts: true unless a cancel got there first.
    fn deliver(&self) -> bool {
        self.swap(Self::DELIVERING)
    }

    /// Whether a cancel won.
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst) == Self::CANCELLED
    }

    fn swap(&self, to: u8) -> bool {
        self.0
            .compare_exchange(Self::OPEN, to, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
            || self.0.load(Ordering::SeqCst) == to
    }
}

/// Sent to the async half: post the phase notes up to the first `at_len` timeline entries, with
/// `reason` on the last of them. `at_len` is the timeline's length when this was sent, so a
/// reason belongs to the phase that was current then, not to one written since (see `notes`).
#[derive(Debug)]
pub(crate) struct Progress {
    pub at_len: usize,
    pub reason: Option<String>,
}

/// Everything the blocking half works with.
pub(crate) struct Pipeline {
    pub job: String,
    pub run: Run,
    pub info: IssueInfo,
    /// The claim generation, for the branch's slug.
    pub attempts: i32,
    pub repo: RepoTools,
    pub tools: SlotTools,
    pub identity: CommitIdentity,
    pub drain: Duration,
    pub flag: StopFlag,
    pub lost: LostSignal,
    /// A cancel a claim renewal showed (the async half trips `flag` when it wins the gate).
    pub cancel: CancelGate,
    pub progress: UnboundedSender<Progress>,
    /// Where the checks before delivery are asked (RUN-24): the async half answers each.
    pub rechecks: UnboundedSender<RecheckRequest>,
}

/// What a check before delivery leaves the job to do.
enum Next {
    /// Go on: verify, or deliver.
    Go,
    /// The issue changed: resume the agent with this message (a resume is already taken).
    Resume(String),
    /// The job ends here.
    End(Ended),
}

/// The resume instruction for an issue that changed after the claim (its text follows in a data
/// block).
const CHANGED_INSTRUCTION: &str = "The issue changed after you started. Its updated text is in \
     the block below: the acceptance checks first, then the title, goal, guardrails and \
     non-goals. Check your change against it and change what it needs, then write report.json \
     again, with evidence for every acceptance check listed there, by its id.";

/// A person's options when a limit of `runner.toml` stopped the run.
const LIMIT_OPTIONS: &[&str] = &[
    "Raise the limit in runner.toml and re-pend the job",
    "Close the issue",
];

/// A person's options when the issue changed and the runner cannot check the work against it.
const CHANGED_OPTIONS: &[&str] = &[
    "Re-pend the job against the updated issue",
    "Close the issue",
];

/// The phase note of a run that is cancelled.
pub(crate) const CANCELLED: &str = "a cancel was requested; the job is cancelled";

/// The phase note of a run whose agent is resumed for a changed issue.
const RESUMED_FOR_CHANGE: &str = "the issue changed after the claim; resumed the agent with it";

/// The changed issue as the agent is sent it: every acceptance check first, so a cut could only
/// ever lose the rest (and a text too long to send whole is not sent at all).
fn changed_issue_text(info: &IssueInfo) -> String {
    let spec = &info.spec;
    let mut out = String::from("Acceptance checks:\n");
    for check in &spec.checks {
        out.push_str(&format!("{}: {}\n", check.id, check.text));
    }
    out.push_str(&format!("\nTitle: {}\n\nGoal: {}\n", spec.title, spec.goal));
    for (name, items) in [
        ("Guardrails", &spec.guardrails),
        ("Non-goals", &spec.non_goals),
    ] {
        out.push_str(&format!("\n{name}:\n"));
        if items.is_empty() {
            out.push_str("(none)\n");
        }
        for item in items {
            out.push_str(&format!("- {item}\n"));
        }
    }
    out
}

/// What a job leaves to clean up, removed when this is dropped: the agent's home always (unless
/// its agent could not be stopped), the worktree unless the job went to review. A drop also
/// happens when the job's thread panics, so a panic in `drive` still cleans up.
struct Cleanup<'a> {
    pipeline: &'a Pipeline,
    worktree: Option<(PathBuf, String)>,
    home: Option<PathBuf>,
    /// The job's cache directory (`{job_cache}`), removed like the home.
    cache: Option<PathBuf>,
    /// Set when an agent could not be stopped (its process may be running): its home is left
    /// where it is, for the next start's sweep, because removing it under a live process would
    /// let it keep (or recreate) what it can reach.
    stop_failed: Arc<AtomicBool>,
    /// The PR is open: the worktree stays for the review.
    keep_worktree: bool,
}

impl<'a> Cleanup<'a> {
    fn new(pipeline: &'a Pipeline) -> Self {
        Self {
            pipeline,
            worktree: None,
            home: None,
            cache: None,
            stop_failed: Arc::new(AtomicBool::new(false)),
            keep_worktree: false,
        }
    }
}

impl Drop for Cleanup<'_> {
    fn drop(&mut self) {
        let pipeline = self.pipeline;
        let workshop = &pipeline.tools.workshop;
        if let Some(home) = self.home.take() {
            if self.stop_failed.load(Ordering::SeqCst) {
                tracing::warn!(
                    job = %pipeline.job,
                    "an agent could not be stopped; its home is left for the next start's sweep"
                );
            } else if let Err(err) = workshop.release_agent_home(&home) {
                tracing::warn!(job = %pipeline.job, error = %err, "could not remove the agent's home");
            }
        }
        // The agent can write the cache too, so it stays with the home when the agent may live.
        if let Some(cache) = self.cache.take()
            && !self.stop_failed.load(Ordering::SeqCst)
            && let Err(err) = workshop.release_agent_home(&cache)
        {
            tracing::warn!(job = %pipeline.job, error = %err, "could not remove the job's cache");
        }
        if !self.keep_worktree
            && let Some((worktree, branch)) = self.worktree.take()
            && let Err(err) = workshop.discard(&pipeline.repo.clone, &worktree, &branch)
        {
            let err = pipeline.run.redact_text(&err.to_string());
            tracing::warn!(job = %pipeline.job, error = %err, "could not remove the worktree");
        }
    }
}

/// The longest decision prefix (from `runner.toml`) put in an escalation's reason.
const MAX_PREFIX_CHARS: usize = 40;

/// `prefix` as it may appear in an escalation: printable characters only, no line breaks, at
/// most [`MAX_PREFIX_CHARS`]. The repository's own file chose it, so it is not trusted to be
/// short or plain.
fn capped_prefix(prefix: &str) -> String {
    let plain: String = prefix.chars().filter(|c| !c.is_control()).collect();
    let plain = plain.trim();
    if plain.is_empty() {
        return "DECISION:".to_owned();
    }
    if plain.chars().count() <= MAX_PREFIX_CHARS {
        return plain.to_owned();
    }
    // Still ends like a prefix.
    let mut cut: String = plain.chars().take(MAX_PREFIX_CHARS - 1).collect();
    cut.push(':');
    cut
}

/// The reason on the phase note of a run whose agent the model API refused (RUN-43).
pub(crate) const CREDENTIAL_REJECTED: &str =
    "the model API refused the runner's credential; the job is handed back";

/// The fixed texts `fail_job` gets for a runner failure, by source: the detail goes only to the
/// log and the run record.
fn runner_error(source: &str) -> String {
    format!("runner error: {source}")
}

/// Empties the job's cache, at the same path `cache` the gates' variables name, before a gate;
/// with `seed`, it then holds fresh copies of the seed's crates.
fn fresh_cache(
    workshop: &dyn crate::Workshop,
    run: &Run,
    cache: &std::path::Path,
    seed: Option<&crate::CacheSeed>,
) -> Result<(), String> {
    match workshop.job_cache(run, seed) {
        Ok(fresh) if fresh == cache => Ok(()),
        Ok(fresh) => Err(format!(
            "the job's cache moved from {} to {}",
            cache.display(),
            fresh.display()
        )),
        Err(err) => Err(err.to_string()),
    }
}

impl Pipeline {
    /// Runs the job and cleans up after it: the agent's home always, the worktree unless the job
    /// went to review. The cleanup is a drop guard, so it also runs when `drive` panics.
    pub fn execute(self) -> Ended {
        let mut cleanup = Cleanup::new(&self);
        let mut ended = self.drive(&mut cleanup);
        // A cancel stopped the work the way a lost claim does, but the claim is still ours: the
        // job is cancelled, not abandoned.
        if matches!(ended, Ended::Lost)
            && self.cancel.is_cancelled()
            && self.lost.reason().is_none()
        {
            ended = self.cancelled();
        }
        cleanup.keep_worktree = matches!(ended, Ended::InReview { .. });
        drop(cleanup);
        ended
    }

    fn lost(&self) -> bool {
        self.flag.is_tripped() || self.lost.reason().is_some()
    }

    fn progress(&self, reason: Option<&str>) {
        // When the timeline cannot be read, "everything so far" is the safe answer.
        let at_len = self
            .run
            .summary()
            .map_or(usize::MAX, |summary| summary.timeline.len());
        // The receiver is gone only when the job future was dropped: nobody wants the note.
        let _ = self.progress.send(Progress {
            at_len,
            reason: reason.map(str::to_owned),
        });
    }

    /// Moves the run to `phase` unless it is there already or over.
    fn enter(&self, phase: Phase) -> Result<(), StoreError> {
        let current = self.run.summary()?.current;
        if current == phase || current.is_terminal() {
            return Ok(());
        }
        self.run.set_phase(phase, OffsetDateTime::now_utc())?;
        Ok(())
    }

    /// Ends the job failed. `reason` goes on the phase note: the runner's own words only.
    fn failed(&self, kind: FailureKind, error: String, reason: &str) -> Ended {
        if let Err(err) = self.enter(Phase::Failed) {
            tracing::error!(job = %self.job, error = %err, "could not mark the run failed");
        }
        self.progress(Some(reason));
        Ended::Failed { kind, error }
    }

    /// The runner itself failed (`source` is one of its fixed names): the detail is logged and
    /// kept in the run record, never sent to Tower.
    fn tool_error(&self, source: &str, detail: &dyn std::fmt::Display) -> Ended {
        let detail = self.run.redact_text(&detail.to_string());
        tracing::error!(job = %self.job, source, %detail, "runner error");
        let recorded = self.run.append_event(&serde_json::json!({
            "kind": "slot",
            "action": "error",
            "source": source,
            "detail": detail,
        }));
        if let Err(err) = recorded {
            tracing::warn!(job = %self.job, error = %err, "could not record a runner error");
        }
        let error = runner_error(source);
        self.failed(FailureKind::ToolError, error.clone(), &error)
    }

    /// Ends the job escalated, sending `escalation` first when there is one.
    fn escalated(
        &self,
        escalation: Option<Escalation>,
        kind: FailureKind,
        error: String,
        reason: &str,
    ) -> Ended {
        if let Err(err) = self.enter(Phase::Escalated) {
            tracing::error!(job = %self.job, error = %err, "could not mark the run escalated");
        }
        self.progress(Some(reason));
        Ended::Escalated {
            escalation,
            kind,
            error,
        }
    }

    /// Whether the runner's own check finds the credential refused, after the agent looked
    /// refused. Anything else (taken, or no clear answer) leaves the job to end as it would have,
    /// so a job whose agent fakes a refusal is failed like any other, never handed back.
    fn credential_confirmed(&self) -> bool {
        let check = self.tools.adapter.check_credential();
        let recorded = self.run.append_event(&serde_json::json!({
            "kind": "slot",
            "action": "credential_check",
            "result": format!("{check:?}").to_lowercase(),
        }));
        if let Err(err) = recorded {
            tracing::warn!(job = %self.job, error = %err, "could not record the credential check");
        }
        if check != CredentialCheck::Rejected {
            tracing::warn!(
                job = %self.job,
                ?check,
                "the agent looked refused by the model API, but the runner's own check does not \
                 confirm it; the job goes on"
            );
        }
        check == CredentialCheck::Rejected
    }

    /// The model API refused the credential: the run ends here, before any retry or verify (a
    /// missing report would otherwise spend the job's retry on an agent that never ran).
    fn credential_rejected(&self) -> Ended {
        tracing::warn!(job = %self.job, "the model API refused the credential; ending the run");
        let recorded = self.run.append_event(&serde_json::json!({
            "kind": "slot",
            "action": "credential_rejected",
        }));
        if let Err(err) = recorded {
            tracing::warn!(job = %self.job, error = %err, "could not record the refusal");
        }
        if let Err(err) = self.enter(Phase::Failed) {
            tracing::error!(job = %self.job, error = %err, "could not mark the run failed");
        }
        self.progress(Some(CREDENTIAL_REJECTED));
        Ended::CredentialRejected
    }

    /// A cancel was requested: the run ends `failed`, nothing pushed (RUN-24), whether the
    /// check before delivery saw it or a claim renewal did and stopped the work (RUN-81).
    fn cancelled(&self) -> Ended {
        let recorded = self.run.append_event(&serde_json::json!({
            "kind": "slot",
            "action": "cancel_requested",
        }));
        if let Err(err) = recorded {
            tracing::warn!(job = %self.job, error = %err, "could not record the cancel request");
        }
        if let Err(err) = self.enter(Phase::Failed) {
            tracing::error!(job = %self.job, error = %err, "could not mark the run failed");
        }
        self.progress(Some(CANCELLED));
        Ended::Cancelled
    }

    /// Asks the async half whether the job may go on to delivery. `None` when nobody answers:
    /// the claim was lost during the check (RUN-54), or the job future was dropped (the runner
    /// is stopping).
    fn ask_recheck(&self, last: bool) -> Option<Recheck> {
        let (reply, answer) = oneshot::channel();
        self.rechecks.send(RecheckRequest { last, reply }).ok()?;
        answer.blocking_recv().ok()
    }

    /// The check before delivery (RUN-24), run after the agent exits (before verify) and again
    /// after a `Deliver` verdict (before the push: `last`). A cancel request ends the run; a
    /// changed issue replaces `info`, and when its text differs the agent is resumed with it, so
    /// its next report is verified against the new checks. With no resume left a person
    /// decides: nothing is delivered against checks the issue no longer has.
    ///
    /// A cancel a claim renewal shows stops the job at any point before delivery (see
    /// [`CancelGate`]); one requested after the `last` check is not acted on: the push, the PR
    /// and the review go on, and the job ends as a delivered one does.
    fn before_delivery(
        &self,
        last: bool,
        info: &mut IssueInfo,
        config: &RunnerConfig,
        supervisor: &mut Supervisor,
        handoff: &dyn Handoff,
        root: &std::path::Path,
    ) -> Next {
        let answer = self.ask_recheck(last);
        if self.lost() {
            return Next::End(Ended::Lost);
        }
        let new = match answer {
            None => return Next::End(Ended::Lost),
            Some(Recheck::Proceed) => return Next::Go,
            Some(Recheck::Cancel) => return Next::End(self.cancelled()),
            Some(Recheck::Unreadable { source }) => {
                return Next::End(self.tool_error(source, &"Tower could not be read"));
            }
            Some(Recheck::Unusable(why)) => {
                return Next::End(self.failed(FailureKind::ContextMissing, why.clone(), &why));
            }
            Some(Recheck::Changed(new)) => *new,
        };
        let same = new.spec == info.spec;
        *info = new;
        if same {
            return Next::Go;
        }
        let details = changed_issue_text(info);
        let max = config.budget.retry_context_bytes as usize;
        if details.len() > max {
            return Next::End(self.escalated_by_runner(
                config,
                "the issue changed after the claim and its new text is too long to send the agent",
                CHANGED_OPTIONS,
            ));
        }
        if supervisor.ledger_mut().take_resume().is_err() {
            return Next::End(self.escalated_by_runner(
                config,
                "the issue changed after the claim and no resume is left to check the work \
                 against it",
                CHANGED_OPTIONS,
            ));
        }
        // The same order as the verifier's own resume (`Verifier::try_resume`): the ledger,
        // then the tree handed to the slot, then the phase.
        if let Err(err) = handoff.hand_over(root) {
            return Next::End(self.tool_error("ticket changed", &err));
        }
        if let Err(err) = self
            .enter(Phase::Verifying)
            .and_then(|()| self.enter(Phase::Working))
        {
            return Next::End(self.tool_error("ticket changed", &err));
        }
        let recorded = self.run.append_event(&serde_json::json!({
            "kind": "slot",
            "action": "ticket_changed",
            "checks": info.issue_ref.checks,
        }));
        if let Err(err) = recorded {
            tracing::warn!(job = %self.job, error = %err, "could not record the issue change");
        }
        self.progress(Some(RESUMED_FOR_CHANGE));
        Next::Resume(resume_message(CHANGED_INSTRUCTION, &details, max))
    }

    /// The runner escalated (budget, scope, retries exhausted, a changed issue it cannot check
    /// the work against): a decision for a person, between `options`.
    fn escalated_by_runner(&self, config: &RunnerConfig, note: &str, options: &[&str]) -> Ended {
        let why = note.strip_prefix("runner: ").unwrap_or(note);
        let escalation = Escalation::decision(
            self.info.key.clone(),
            format!(
                "{} {why}",
                capped_prefix(&Prefixes::from_config(config).decision)
            ),
            options.iter().map(|o| (*o).to_owned()).collect(),
        );
        self.escalated(
            Some(escalation),
            FailureKind::BlockedOnHuman,
            note.to_owned(),
            note,
        )
    }

    fn prepare_failed(&self, err: PrepareError, cleanup: &mut Cleanup<'_>) -> Ended {
        if let PrepareError::CleanupFailed {
            worktree, branch, ..
        } = &err
        {
            cleanup.worktree = Some((worktree.clone(), branch.clone()));
        }
        // A lost claim killed the bootstrap or the baseline gate: not a red baseline.
        if self.lost() {
            return Ended::Lost;
        }
        if err.failure_kind() == savvagent_runner_prepare::FailureKind::GateFailed {
            let detail = self.run.redact_text(&err.to_string());
            tracing::warn!(job = %self.job, %detail, "the baseline is red");
            let text = match &err {
                PrepareError::BaselineRed { .. } => err.to_string(),
                other => other.reason(),
            };
            return self.failed(
                FailureKind::GateFailed,
                text,
                savvagent_runner_prepare::MAIN_IS_RED,
            );
        }
        self.tool_error("prepare", &err)
    }

    fn drive(&self, cleanup: &mut Cleanup<'_>) -> Ended {
        // Replaced when the issue changes after the claim (RUN-24).
        let mut info = self.info.clone();
        let run = &self.run;
        let workshop = &self.tools.workshop;

        if let Err(err) = self.enter(Phase::Preparing) {
            return self.tool_error("prepare", &err);
        }
        self.progress(None);
        if self.lost() {
            return Ended::Lost;
        }
        // The crate seed, when the repository has one: filled by the runner, outside the
        // sandbox, from the base commit, before prepare and before the first job cache. A
        // failure is a warning: the caches then start empty.
        let seed = self.repo.crate_seed.as_ref().and_then(|seed| {
            crate::crate_seed::refill(
                seed,
                &self.repo.clone,
                &self.repo.remote,
                &self.repo.default_branch,
                self.repo.sandbox.cargo_home_in_job_cache(),
                &self.job,
            )
        });
        // The job's cache first: the repository's commands may keep a tool's cache in it (a
        // `{job_cache}` variable of the host configuration), from the bootstrap on.
        let cache = match workshop.job_cache(run, seed.as_ref()) {
            Ok(cache) => cache,
            Err(err) => return self.tool_error("prepare", &err),
        };
        cleanup.cache = Some(cache.clone());
        // One command for every repository command of the job: bootstrap, gates, evidence. The
        // host configuration checked the egress rules at startup, so this fails only on a bug.
        let mut command = match self.repo.sandbox.command(&cache) {
            Ok(command) => command,
            Err(err) => return self.tool_error("prepare", &err),
        };
        // A lost claim kills whatever repository command is running (a quick or full gate, a
        // bootstrap, an evidence command) instead of letting it run to its own timeout.
        command.stop = Some(self.flag.shared());
        let slug = attempt_slug(&branch_slug(&info.title), self.attempts);
        let worktree = run.dir().join("wt");
        let prepared = match workshop.prepare(&PrepareInputs {
            repo: &self.repo.clone,
            remote: &self.repo.remote,
            default_branch: &self.repo.default_branch,
            worktree: &worktree,
            branch: BranchInputs {
                issue_type: info.issue_type,
                issue: &info.key,
                slug: &slug,
            },
            command: &command,
            run,
        }) {
            Ok(prepared) => prepared,
            Err(err) => return self.prepare_failed(err, cleanup),
        };
        cleanup.worktree = Some((prepared.worktree.clone(), prepared.branch.clone()));
        let config = &prepared.config;
        let root = prepared.worktree.clone();
        let base = prepared.base.clone();

        let handoff = workshop.handoff();
        let started = OffsetDateTime::now_utc();
        let mut settings = SupervisorSettings::from_config(config);
        settings.drain_timeout = self.drain;
        let parts = GitWorktree::new(&root, &base).map(|tree| SupervisorParts {
            worktree: Box::new(tree),
            root: root.clone(),
            handoff: Arc::clone(&handoff),
            clock: Arc::new(SystemClock),
        });
        let mut supervisor = match parts.map_err(|e| e.to_string()).and_then(|parts| {
            Supervisor::new(run.clone(), config, settings, started, parts)
                .map_err(|e| e.to_string())
        }) {
            Ok(supervisor) => supervisor,
            Err(err) => return self.tool_error("prepare", &err),
        };
        supervisor.stop_on(self.flag.clone());
        cleanup.stop_failed = supervisor.stop_failed();
        let mut tree = match GitWorktree::new(&root, &base) {
            Ok(tree) => tree,
            Err(err) => return self.tool_error("prepare", &err),
        };
        // After the bootstrap, so no repository command has seen it: the agent starts empty.
        let home = match workshop.agent_home(run) {
            Ok(home) => home,
            Err(err) => return self.tool_error("prepare", &err),
        };
        cleanup.home = Some(home.clone());
        if let Err(err) = self.enter(Phase::Working) {
            return self.tool_error("prepare", &err);
        }
        self.progress(None);

        let baseline = Baseline {
            base_sha: base.clone(),
            gate: config.gate.quick.clone(),
            failures: prepared
                .baseline_failures()
                .iter()
                .filter_map(|f| match f {
                    Failure::Test(id) => Some(id.clone()),
                    Failure::GateExit => None,
                })
                .collect(),
        };
        let mut verifier = Verifier::new();
        let mut retry: Option<RetryContext> = None;
        // Follow-ups of a `Deliver` verdict set aside when the issue changed before the push:
        // the verifier will not queue them again, so they go with the next delivery.
        let mut carried: Vec<NewIssue> = Vec::new();

        'job: loop {
            if self.lost() {
                return Ended::Lost;
            }
            let contract = Contract {
                issue: info.spec.clone(),
                baseline: baseline.clone(),
                retry: retry.take(),
            };
            let contract = match contract.write(config, run) {
                Ok(text) => text,
                Err(err) => return self.tool_error("agent start", &err),
            };
            let ledger = supervisor.ledger();
            let now = OffsetDateTime::now_utc();
            let request = RunRequest {
                worktree: root.clone(),
                agent_home: home.clone(),
                contract,
                timeout: ledger.remaining_time(now).max(Duration::from_secs(1)),
                extra_egress: self.repo.sandbox.egress.clone(),
                extra_expose: self.repo.sandbox.expose.clone(),
                extra_env: self.repo.sandbox.env(&cache),
                max_budget_usd: ledger.remaining_usd(),
                transcript: Some(run.clone()),
            };
            let mut agent = match self.tools.adapter.start(request) {
                Ok(agent) => agent,
                Err(err) => return self.tool_error("agent start", &err),
            };
            // The runner checks the credential itself at most once per agent: the agent could
            // otherwise have it check over and over. A check that finds nothing either way (a
            // network blip) is not repeated for this agent: the job then ends as usual, and the
            // next job's agent checks again.
            let mut credential_checked = false;

            'agent: loop {
                let outcome = match supervisor.run_attempt(&mut *agent, &mut ChannelSource) {
                    Ok(outcome) => outcome,
                    Err(err) => {
                        // Best effort: the run is over either way. A stop that fails leaves
                        // the agent's home alone (see `Cleanup`).
                        if agent.stop().is_err() {
                            cleanup.stop_failed.store(true, Ordering::SeqCst);
                        }
                        return self.tool_error("supervise", &err);
                    }
                };
                // Before the outcome is acted on: a refused credential is no reason to retry,
                // escalate or verify. The agent's word is only a suspicion (the sandbox can fake
                // it), so the runner's own check decides. A stopped run is the claim's or the
                // runner's to end.
                if !matches!(outcome, Outcome::Stopped { .. })
                    && !credential_checked
                    && agent.credential_suspected()
                {
                    credential_checked = true;
                    if self.credential_confirmed() {
                        return self.credential_rejected();
                    }
                }
                match outcome {
                    Outcome::Exited { .. } => {}
                    Outcome::Retry { context, note } => {
                        self.progress(Some(note.as_str()));
                        retry = Some(context);
                        continue 'job;
                    }
                    Outcome::Escalated { note } => {
                        return self.escalated_by_runner(config, note.as_str(), LIMIT_OPTIONS);
                    }
                    Outcome::Stopped { .. } => return Ended::Lost,
                }

                if self.lost() {
                    return Ended::Lost;
                }
                match self.before_delivery(
                    false,
                    &mut info,
                    config,
                    &mut supervisor,
                    &*handoff,
                    &root,
                ) {
                    Next::Go => {}
                    Next::Resume(message) => {
                        if let Err(err) = agent.resume(&message) {
                            return self.tool_error("agent start", &err);
                        }
                        continue 'agent;
                    }
                    Next::End(ended) => return ended,
                }
                if let Err(err) = self.enter(Phase::Verifying) {
                    return self.tool_error("verify", &err);
                }
                self.progress(None);
                // The agent could write the job's cache (it is in the slot's home), and nothing
                // it leaves there shows in the diff: a cargo config with a `rustc-wrapper`, an
                // edited crate source. So each gate starts from an empty cache.
                if let Err(err) = fresh_cache(&**workshop, run, &cache, seed.as_ref()) {
                    return self.tool_error("verify", &err);
                }
                let mut sandbox = workshop.gate_sandbox(&command);
                let verdict = verifier.verify(&mut VerifyContext {
                    run,
                    config,
                    issue: &info.issue_ref,
                    baseline: prepared.baseline_failures(),
                    identity: &self.identity,
                    root: &root,
                    supervisor: &mut supervisor,
                    tree: &mut tree,
                    sandbox: &mut *sandbox,
                    handoff: &*handoff,
                    now: OffsetDateTime::now_utc(),
                });
                drop(sandbox);
                // A lost claim killed the gate: its verdict says nothing about the change.
                if self.lost() {
                    return Ended::Lost;
                }
                let mut delivery = match verdict {
                    Ok(Verdict::Deliver(mut delivery)) => {
                        delivery.follow_ups.splice(0..0, carried.drain(..));
                        delivery
                    }
                    Ok(Verdict::Retry { context, note }) => {
                        self.progress(Some(note.as_str()));
                        retry = Some(context);
                        continue 'job;
                    }
                    Ok(Verdict::Resume { message, note }) => {
                        if let Err(err) = agent.resume(&message) {
                            return self.tool_error("agent start", &err);
                        }
                        self.progress(Some(note.as_str()));
                        continue 'agent;
                    }
                    Ok(Verdict::Escalate {
                        escalation,
                        kind,
                        note,
                    }) => {
                        return self.escalated(
                            Some(escalation),
                            kind,
                            note.to_string(),
                            note.as_str(),
                        );
                    }
                    Ok(Verdict::Fail { kind, note }) => {
                        // The supervisor ended the run escalated (a second scope offence, an
                        // unreadable tree): a person decides, like any other escalation.
                        let escalated = run
                            .summary()
                            .is_ok_and(|summary| summary.current == Phase::Escalated);
                        if escalated {
                            return self.escalated_by_runner(config, note.as_str(), LIMIT_OPTIONS);
                        }
                        return self.failed(kind, note.to_string(), note.as_str());
                    }
                    Err(err) => return self.tool_error("verify", &err),
                };

                if self.lost() {
                    return Ended::Lost;
                }
                // Verify took a while: ask again right before the push.
                match self.before_delivery(
                    true,
                    &mut info,
                    config,
                    &mut supervisor,
                    &*handoff,
                    &root,
                ) {
                    Next::Go => {}
                    Next::Resume(message) => {
                        carried.append(&mut delivery.follow_ups);
                        if let Err(err) = agent.resume(&message) {
                            return self.tool_error("agent start", &err);
                        }
                        continue 'agent;
                    }
                    Next::End(ended) => return ended,
                }
                // From here a cancel is not acted on: what is pushed stays pushed.
                if !self.cancel.deliver() {
                    return self.cancelled();
                }
                // From here a lost claim kills the full gate's sandbox, and deliver checks it
                // again right before the push (`DeliverStep::Stopped`).
                if self.lost() {
                    return Ended::Lost;
                }
                if let Err(err) = self.enter(Phase::Delivering) {
                    return self.tool_error("deliver", &err);
                }
                self.progress(None);
                // The verify gate ran the agent's code (its tests, a `build.rs`) as the slot,
                // with the same cache: what it wrote there must not steer the full gate either.
                if let Err(err) = fresh_cache(&**workshop, run, &cache, seed.as_ref()) {
                    return self.tool_error("deliver", &err);
                }
                let mut gate = workshop.full_gate(&command);
                let step = deliver(
                    &mut DeliverContext {
                        run,
                        config,
                        issue: &info.issue_ref,
                        issue_title: &info.title,
                        job: &self.job,
                        branch: &prepared.branch,
                        trunk: &self.repo.default_branch,
                        identity: &self.identity,
                        root: &root,
                        repo: &self.repo.clone,
                        ledger: supervisor.ledger_mut(),
                        tree: &mut tree,
                        handoff: &*handoff,
                        pusher: &*self.repo.pusher,
                        forge: &*self.repo.forge,
                        gate: &mut *gate,
                        now: &OffsetDateTime::now_utc,
                        stop: &|| self.lost(),
                    },
                    &delivery,
                );
                drop(gate);
                match step {
                    Ok(DeliverStep::InReview(_)) => {
                        self.progress(None);
                        return Ended::InReview {
                            config: Arc::new(prepared.config.clone()),
                            worktree: prepared.worktree.clone(),
                            branch: prepared.branch.clone(),
                        };
                    }
                    Ok(DeliverStep::Retry { context, .. }) => {
                        self.progress(Some("the full gate was red on the pushed commit; retrying"));
                        retry = Some(context);
                        continue 'job;
                    }
                    Ok(DeliverStep::Escalate {
                        escalation,
                        kind,
                        note,
                    }) => {
                        return self.escalated(
                            Some(escalation),
                            kind,
                            note,
                            "delivery stopped and was escalated",
                        );
                    }
                    Ok(DeliverStep::Fail { kind, note }) => {
                        return self.failed(kind, note, "delivery failed");
                    }
                    Ok(DeliverStep::Stopped) => return Ended::Lost,
                    // The stop's kill can surface as an error (the gate's sandbox, say).
                    Err(_) if self.lost() => return Ended::Lost,
                    Err(err) => return self.tool_error("deliver", &err),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cancel_and_delivery_are_decided_once() {
        let gate = CancelGate::default();
        assert!(gate.cancel(), "a cancel before delivery stops the job");
        assert!(gate.cancel(), "and is still a cancel when seen again");
        assert!(!gate.deliver(), "delivery does not start after a cancel");
        assert!(gate.is_cancelled());

        let gate = CancelGate::default();
        assert!(gate.deliver());
        assert!(
            !gate.cancel(),
            "a cancel after delivery started is not acted on"
        );
        assert!(!gate.is_cancelled());
    }

    #[test]
    fn a_decision_prefix_is_printable_short_and_still_a_prefix() {
        assert_eq!(capped_prefix("DECISION:"), "DECISION:");
        assert_eq!(capped_prefix("DECISION FOR alice:"), "DECISION FOR alice:");
        assert_eq!(
            capped_prefix("DECISION FOR a\nb\r\x1b[31m:"),
            "DECISION FOR ab[31m:"
        );
        assert_eq!(capped_prefix(" \n "), "DECISION:");
        let long = capped_prefix(&format!("DECISION FOR {}:", "x".repeat(500)));
        assert_eq!(long.chars().count(), MAX_PREFIX_CHARS);
        assert!(long.ends_with(':'), "{long}");
    }
}
