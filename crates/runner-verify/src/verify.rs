//! The verifier: after the agent exits, the harness decides (design §6.6, §6.7).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use savvagent_run_store::{Phase, Run};
use savvagent_runner_agent::contract::{RetryContext, RetryReason, resume_message};
use savvagent_runner_config::RunnerConfig;
use savvagent_runner_mcp::FailureKind;
use savvagent_runner_mcp::tower::{Escalation, NewIssue};
use savvagent_runner_prepare::{Failure, GateRun, attribute};
use savvagent_runner_supervisor::detect::LoopHit;
use savvagent_runner_supervisor::{
    CommitIdentity, Detector, Handoff, RepoPath, ScopeCheck, Supervisor,
};
use time::OffsetDateTime;

use crate::error::VerifyError;
use crate::evidence::{CheckResult, Established, Proof, check_evidence};
use crate::report::{Evidence, FollowUp, Report, ReportError, parse_report, read_report};
use crate::sandbox::{GateSandbox, status_text};
use crate::tree::{Diff, VerifyTree};
use crate::triage::{
    FileTarget, MAX_FILED_FOLLOW_UPS, Prefixes, check_escalation, do_now, escalation_request,
    follow_up_issue, normalized_title, spec_ambiguous_request,
};

/// The issue a job works on, as verify needs it. Check ids come from the claim's bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueRef {
    /// The issue key, such as `RUN-9`.
    pub key: String,
    /// The repository slug, for filed follow-ups.
    pub repo: String,
    /// The issue's epic, for filed follow-ups.
    pub parent_epic: Option<String>,
    /// The ids of its acceptance checks.
    pub checks: Vec<String>,
}

impl IssueRef {
    /// Checks what goes into the runner's own text (commit messages, notes, the agent's resume
    /// instructions) unquoted: the key is `PROJECT-123` and every check id is
    /// [`is_check_id`](crate::report::is_check_id), the same rule a report's ids follow.
    pub fn validate(&self) -> Result<(), VerifyError> {
        let key_ok = self.key.split_once('-').is_some_and(|(project, number)| {
            !project.is_empty()
                && project.len() <= 16
                && project.starts_with(|c: char| c.is_ascii_uppercase())
                && project
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                && !number.is_empty()
                && number.len() <= 12
                && number.bytes().all(|b| b.is_ascii_digit())
        });
        if !key_ok {
            return Err(VerifyError::Invalid(
                "the issue key is not PROJECT-123".to_owned(),
            ));
        }
        if let Some(i) = self
            .checks
            .iter()
            .position(|id| !crate::report::is_check_id(id))
        {
            return Err(VerifyError::Invalid(format!(
                "acceptance check {i} has an id the runner can't use (1 to 64 of A-Z a-z 0-9 _ . -)"
            )));
        }
        Ok(())
    }
}

/// Everything one verify pass works with.
pub struct VerifyContext<'a> {
    pub run: &'a Run,
    /// The repository's `runner.toml` at the base commit.
    pub config: &'a RunnerConfig,
    pub issue: &'a IssueRef,
    /// The quick gate's failures on the base commit (prepare's).
    pub baseline: &'a BTreeSet<Failure>,
    /// Who the runner commits the agent's work as.
    pub identity: &'a CommitIdentity,
    /// The worktree root.
    pub root: &'a Path,
    /// The job's supervisor: its ledger, loop detector and scope check.
    pub supervisor: &'a mut Supervisor,
    pub tree: &'a mut dyn VerifyTree,
    pub sandbox: &'a mut dyn GateSandbox,
    /// Moves the tree between the slot and the runner around sandboxed runs.
    pub handoff: &'a dyn Handoff,
    pub now: OffsetDateTime,
}

/// A one-line note for Tracker, built only from the runner's words, numbers and the issue's own
/// check ids: never from the agent's text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyNote(String);

impl VerifyNote {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for VerifyNote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn note(text: impl Into<String>) -> VerifyNote {
    VerifyNote(format!("runner: {}", text.into()))
}

/// The job passed verification.
#[derive(Debug, Clone, PartialEq)]
pub struct Delivery {
    /// The verified commit, which the tree is at.
    pub commit: String,
    /// The report's summary, as the agent wrote it (untrusted: quote it, redacted, wherever it
    /// goes).
    pub summary: String,
    /// How each acceptance check was proved, in the issue's order.
    pub checks: Vec<(String, Proof)>,
    /// `file_issue` requests for follow-ups the agent did not do here.
    pub follow_ups: Vec<NewIssue>,
}

/// What the orchestrator (RUN-11) does next. The phase each verdict needs is already written
/// (except `delivering`, which RUN-10 writes); the ledger has been charged for a retry or resume.
#[derive(Debug, Clone, PartialEq)]
pub enum Verdict {
    /// Deliver (design §6.8). The run stays `verifying`; the tree is the runner's, at the
    /// verified commit.
    Deliver(Delivery),
    /// Start a fresh agent attempt with `context` in its contract. Phase `retrying n`; the tree
    /// is the slot's.
    Retry {
        context: RetryContext,
        note: VerifyNote,
    },
    /// Resume the same session with `message` (built with `resume_message`). Phase `working`;
    /// the tree is the slot's.
    Resume { message: String, note: VerifyNote },
    /// Send `escalation` (`escalate_issue`), then fail the job `kind`. Phase `escalated`; the
    /// tree is the runner's.
    Escalate {
        escalation: Escalation,
        kind: FailureKind,
        note: VerifyNote,
    },
    /// Fail the job `kind`. Phase `failed` (or `escalated`, when the supervisor ended the run).
    /// The tree is the runner's.
    Fail { kind: FailureKind, note: VerifyNote },
}

/// A follow-up being done on the branch, and what to deliver if it grows too large.
#[derive(Debug, Clone)]
struct Pending {
    follow_up: FollowUp,
    checkpoint: String,
    delivery: Delivery,
}

/// One job's verifier. It keeps the counts design §6.6 and §6.7 limit (invalid reports,
/// evidence send-backs, rejected escalations) and the follow-up in progress; retries and
/// resumes come from the supervisor's ledger. Build one per job, beside its supervisor. The
/// state is in memory: a restarted runner fails a mid-run job (RUN-11).
#[derive(Debug, Default)]
pub struct Verifier {
    pass: u32,
    invalid_reports: u32,
    evidence_send_backs: u32,
    escalation_rejections: u32,
    pending: Option<Pending>,
    /// Follow-up titles already handled (done, in progress or queued to file).
    seen: BTreeSet<String>,
    to_file: Vec<NewIssue>,
    /// Follow-ups queued to file so far, and those dropped past the cap.
    filed: usize,
    dropped_follow_ups: usize,
}

/// What evidence commands proved, by name.
type CommandResults = BTreeMap<String, bool>;

impl Verifier {
    pub fn new() -> Self {
        Self::default()
    }

    /// Verifies the agent's work after it exited (the supervisor's `Outcome::Exited`), and
    /// decides what happens next. Errors are the runner's own failures (RUN-11: `TOOL_ERROR`).
    pub fn verify(&mut self, cx: &mut VerifyContext<'_>) -> Result<Verdict, VerifyError> {
        cx.issue.validate()?;
        self.pass += 1;
        if cx.run.summary()?.current != Phase::Verifying {
            cx.run.set_phase(Phase::Verifying, cx.now)?;
        }

        // 1. The authoritative scope check: forbidden and immutable paths (a guardrail).
        match cx.supervisor.enforce_scope()? {
            ScopeCheck::Clean => {}
            ScopeCheck::Reverted { rules, paths, .. } => {
                let instruction = format!(
                    "The runner reverted your changes to the files in the block below, because \
                     they broke these scope rules of this repository:\n\n- {}\n\nDon't change \
                     them again: a second out-of-scope change ends the run. Finish within scope, \
                     then write report.json again.",
                    rules.join("\n- ")
                );
                return self.resume(
                    cx,
                    &instruction,
                    &paths.join("\n"),
                    FailureKind::Other,
                    note("reverted out-of-scope changes found at verify and resumed the agent"),
                );
            }
            ScopeCheck::Escalated { note: why } => {
                // The supervisor has already ended the run `escalated`.
                return self.fail(cx, FailureKind::Other, VerifyNote(why.as_str().to_owned()));
            }
        }

        // 2. The report: read as hostile input, kept in the run record, removed from the tree.
        let report = self.take_report(cx)?;

        // 3. Commit what the agent left, after removing what git ignores and any cargo
        //    configuration it added (RUN-69): committed, it would steer the quick gate and the
        //    evidence commands before anyone reviews it. One the repository already tracks stays.
        cx.tree.remove_untracked_cargo_config()?;
        cx.tree.clean_ignored()?;
        let commit = cx.tree.commit(
            cx.identity,
            &format!("runner: verify pass {} ({})", self.pass, cx.issue.key),
        )?;

        // 4. A follow-up done on the branch must stay within twice the fix allowance.
        if let Some(pending) = self.pending.take() {
            let lines = cx.tree.diff(&pending.checkpoint, &commit)?.lines();
            let limit = follow_up_limit(cx.config);
            if lines > limit {
                cx.tree.reset_to(&pending.checkpoint)?;
                self.file(
                    cx,
                    &pending.follow_up,
                    "the agent's change for it grew past twice the fix allowance, so the branch \
                     was reset to before it",
                );
                // The pass that verified the checkpoint stands; of this report, only new
                // follow-ups are kept (filed). An escalation in it is dropped with the change.
                let mut dropped_escalation = false;
                if let Ok(report) = &report {
                    for f in &report.follow_ups {
                        if !self.seen.contains(&normalized_title(&f.title)) {
                            self.file(cx, f, "the agent proposed it as a follow-up");
                        }
                    }
                    dropped_escalation = report.escalation.is_some();
                }
                record(
                    cx,
                    "follow_up_reset",
                    &format!(
                        "{lines} lines against a limit of {limit}; escalation dropped: \
                         {dropped_escalation}"
                    ),
                )?;
                let mut delivery = pending.delivery;
                delivery.follow_ups = self.take_follow_ups();
                return Ok(Verdict::Deliver(delivery));
            }
        }

        let report = match report {
            Ok(report) => report,
            Err(err) => return self.invalid_report(cx, &err),
        };

        // 5. An escalation: only for a reason a person must handle, with everything filled in.
        if let Some(escalation) = &report.escalation {
            return match check_escalation(escalation, &cx.config.policy.human_only) {
                Ok(()) => {
                    cx.run.set_phase(Phase::Escalated, cx.now)?;
                    Ok(Verdict::Escalate {
                        escalation: escalation_request(
                            &cx.issue.key,
                            escalation,
                            cx.run,
                            &Prefixes::from_config(cx.config),
                        ),
                        kind: FailureKind::BlockedOnHuman,
                        note: note("the agent asked a person for a reason this repository allows"),
                    })
                }
                Err(why) => {
                    self.escalation_rejections += 1;
                    if self.escalation_rejections >= 2 {
                        return self.fail(
                            cx,
                            FailureKind::Other,
                            note("the agent escalated twice for reasons that are not allowed"),
                        );
                    }
                    let allowed = cx
                        .config
                        .policy
                        .human_only
                        .iter()
                        .map(|r| format!("`{r}`"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    let instruction = format!(
                        "This is yours to do. The runner did not accept your escalation: {}. You \
                         may stop to ask a person only for these reasons: {}, with every field \
                         filled in. Do the work instead, then write report.json again without an \
                         escalation.",
                        why.describe(),
                        if allowed.is_empty() {
                            "(none)".to_owned()
                        } else {
                            allowed
                        }
                    );
                    self.resume(
                        cx,
                        &instruction,
                        "",
                        FailureKind::Other,
                        note("rejected an escalation that is not allowed and resumed the agent"),
                    )
                }
            };
        }

        // 6. A tracked cargo configuration that is a symlink (or otherwise not plain) would
        //    steer the gates with a file outside the tree, unseen in the diff: refused before
        //    any gate runs.
        let linked = cx.tree.tracked_non_regular_cargo_config(&commit)?;
        if !linked.is_empty() {
            let paths: Vec<&str> = linked.iter().map(RepoPath::as_str).collect();
            record(cx, "non_regular_cargo_config", &paths.join(", "))?;
            return self.resume(
                cx,
                "The runner will not run the gates on this tree: the cargo configuration entries \
                 in the block below are tracked but are not a plain `.cargo` directory or plain \
                 `config`/`config.toml` files (a symlink, say), so cargo would read a \
                 configuration from outside the tree. Replace them with regular files or remove \
                 them, then write report.json again.",
                &paths.join("\n"),
                FailureKind::Other,
                note("refused a tracked cargo configuration that is not a regular file and resumed the agent"),
            );
        }

        // 7. Bootstrap again (step 3 removed what it installed), then the quick gate and the
        // named evidence commands, in the slot's sandbox.
        let (gate, commands) = match self.run_sandboxed(cx, &report, &commit)? {
            Sandboxed::Ran(gate, commands) => (gate, commands),
            Sandboxed::BootstrapFailed(why) => {
                return self.retry(
                    cx,
                    RetryReason::GateFailed,
                    format!(
                        "With your change, this repository's bootstrap no longer succeeds: \
                         {why}. Fix it so bootstrap and the quick gate pass."
                    ),
                    FailureKind::GateFailed,
                    note("bootstrap failed with the agent's change; retrying"),
                );
            }
        };
        cx.run
            .write_gate_output(&format!("verify-{}", self.pass), &gate.log)?;
        let blame = attribute(cx.baseline, &gate);
        let failing: Vec<String> = blame
            .job
            .iter()
            .filter_map(|f| match f {
                Failure::Test(id) => Some(id.clone()),
                Failure::GateExit => None,
            })
            .collect();
        let looped = cx.supervisor.observe_gate_failures(&failing);
        if !blame.job.is_empty() {
            return self.gate_failed(cx, &gate, &blame.job, looped);
        }

        // 8. Runnable guardrails beyond scope: the diff size limit.
        let base = cx.tree.base().to_owned();
        let diff = cx.tree.diff(&base, &commit)?;
        if let Some(max) = cx.config.policy.max_diff_lines {
            let lines = diff.lines();
            if lines > u64::from(max) {
                let instruction = format!(
                    "Your change is {lines} lines (added plus removed) against the base commit; \
                     this repository allows at most {max}. Make it smaller, then write \
                     report.json again."
                );
                return self.resume(
                    cx,
                    &instruction,
                    "",
                    FailureKind::Other,
                    note(format!(
                        "the change is over the diff limit ({lines} > {max} lines); resumed the \
                         agent"
                    )),
                );
            }
        }

        // 9. Evidence for every acceptance check.
        let results = self.check_evidence(cx, &report, &commit, &diff, &gate, &commands)?;
        let unverified: Vec<(String, &'static str)> = results
            .iter()
            .filter_map(|r| {
                r.outcome
                    .as_ref()
                    .err()
                    .map(|why| (r.id.clone(), why.describe()))
            })
            .collect();
        if !unverified.is_empty() {
            return self.missing_evidence(cx, &unverified);
        }
        let checks = results
            .into_iter()
            .filter_map(|r| r.outcome.ok().map(|p| (r.id, p)))
            .collect();
        let delivery = Delivery {
            commit: commit.clone(),
            summary: report.summary.clone(),
            checks,
            follow_ups: Vec::new(),
        };

        // 10. Follow-ups: one small related one at a time is done now; the rest are filed.
        let mut now: Option<FollowUp> = None;
        for f in &report.follow_ups {
            if !self.seen.insert(normalized_title(&f.title)) {
                continue;
            }
            if now.is_none() && do_now(f, cx.config.policy.fix_allowance_lines) {
                now = Some(f.clone());
            } else {
                self.file(cx, f, "the agent proposed it as a follow-up");
            }
        }
        if let Some(f) = now {
            let instruction = format!(
                "Everything else verified. Do the follow-up below now, on this branch: it is \
                 related and small, so it is in scope. It may change at most {} lines; past that \
                 the runner undoes it and files it instead. Then write report.json again.",
                follow_up_limit(cx.config)
            );
            let resumed = self.try_resume(
                cx,
                &instruction,
                &format!("{}\n\n{}", f.title, f.why),
                note("resumed the agent to do a small related follow-up on the branch"),
            )?;
            if let Some(verdict) = resumed {
                self.pending = Some(Pending {
                    follow_up: f,
                    checkpoint: commit,
                    delivery,
                });
                return Ok(verdict);
            }
            self.file(cx, &f, "no resume was left to do it on the branch");
        }
        let mut delivery = delivery;
        delivery.follow_ups = self.take_follow_ups();
        if self.dropped_follow_ups > 0 {
            record(
                cx,
                "follow_ups_dropped",
                &format!(
                    "{} past the cap of {MAX_FILED_FOLLOW_UPS}",
                    self.dropped_follow_ups
                ),
            )?;
        }
        record(cx, "verified", &commit)?;
        Ok(Verdict::Deliver(delivery))
    }

    /// Reads, stores and removes `report.json`; its parse result.
    fn take_report(
        &mut self,
        cx: &mut VerifyContext<'_>,
    ) -> Result<Result<Report, ReportError>, VerifyError> {
        let read = read_report(cx.root);
        // Removed whatever happens next, so it is never committed.
        let removed = crate::report::remove_report(cx.root).map_err(|source| VerifyError::Io {
            action: "remove report.json",
            source,
        });
        let parsed = match read {
            Ok(bytes) => {
                cx.run.write_report(&bytes)?;
                parse_report(&bytes)
            }
            Err(err) => Err(err),
        };
        removed?;
        Ok(parsed)
    }

    /// Hands the tree to the slot, runs bootstrap and the gate (and, when it has no new
    /// failures, the evidence commands the report names), takes the tree back and resets it to
    /// `commit`, so nothing they wrote reaches what is delivered.
    fn run_sandboxed(
        &mut self,
        cx: &mut VerifyContext<'_>,
        report: &Report,
        commit: &str,
    ) -> Result<Sandboxed, VerifyError> {
        cx.tree.remove_untracked_cargo_config()?;
        cx.handoff.hand_over(cx.root)?;
        let ran = self.gate_and_commands(cx, report);
        let reclaimed = cx.handoff.reclaim(cx.root);
        let ran = ran?;
        reclaimed?;
        cx.tree.reset_to(commit)?;
        Ok(ran)
    }

    fn gate_and_commands(
        &mut self,
        cx: &mut VerifyContext<'_>,
        report: &Report,
    ) -> Result<Sandboxed, VerifyError> {
        let prefix = format!("verify-{}-bootstrap", self.pass);
        if let Some(why) = cx.sandbox.bootstrap(cx.root, cx.config, cx.run, &prefix)? {
            return Ok(Sandboxed::BootstrapFailed(why));
        }
        // What bootstrap wrote may not steer the gate, nor what either wrote the evidence
        // commands: untracked cargo configuration is removed between the steps.
        self.remove_planted_cargo_config(cx)?;
        let gate = cx.sandbox.quick_gate(cx.root, cx.config)?;
        let mut commands = CommandResults::new();
        if !attribute(cx.baseline, &gate).job.is_empty() {
            return Ok(Sandboxed::Ran(gate, commands));
        }
        let runs_commands = report.acceptance.iter().any(|entry| {
            matches!(&entry.evidence, Evidence::Command(name)
                if cx.config.evidence.commands.contains_key(name))
        });
        if runs_commands {
            self.remove_planted_cargo_config(cx)?;
        }
        let timeout = Duration::from_secs(u64::from(cx.config.gate.quick_timeout_minutes) * 60);
        for entry in &report.acceptance {
            let Evidence::Command(name) = &entry.evidence else {
                continue;
            };
            // Only a configured entry runs, and only the configured command line.
            let Some(command) = cx.config.evidence.commands.get(name) else {
                continue;
            };
            if commands.contains_key(name) {
                continue;
            }
            let run = cx
                .sandbox
                .evidence_command(cx.root, name, command, timeout)?;
            let log_name: String = format!("evidence-{name}").chars().take(64).collect();
            cx.run.write_gate_output(&log_name, &run.log)?;
            record(
                cx,
                "evidence_command",
                &format!("{name}: {}", status_text(run.status)),
            )?;
            commands.insert(name.clone(), run.status.success());
        }
        Ok(Sandboxed::Ran(gate, commands))
    }

    /// Takes the tree back from the slot, removes the cargo configuration git does not track
    /// (what the last sandboxed step wrote), and hands it over again.
    fn remove_planted_cargo_config(
        &mut self,
        cx: &mut VerifyContext<'_>,
    ) -> Result<(), VerifyError> {
        cx.handoff.reclaim(cx.root)?;
        cx.tree.remove_untracked_cargo_config()?;
        cx.handoff.hand_over(cx.root)?;
        Ok(())
    }

    fn check_evidence(
        &mut self,
        cx: &mut VerifyContext<'_>,
        report: &Report,
        commit: &str,
        diff: &Diff,
        gate: &GateRun,
        commands: &CommandResults,
    ) -> Result<Vec<CheckResult>, VerifyError> {
        let mut added: BTreeMap<RepoPath, Vec<String>> = BTreeMap::new();
        let base = cx.tree.base().to_owned();
        for entry in &report.acceptance {
            if let Evidence::Symbol { file, .. } = &entry.evidence
                && diff.files.contains_key(file)
                && !added.contains_key(file)
            {
                let lines = cx.tree.added_lines(&base, commit, file)?;
                added.insert(file.clone(), lines);
            }
        }
        Ok(check_evidence(
            &cx.issue.checks,
            &report.acceptance,
            &Established {
                tests: gate.results.as_ref(),
                commands,
                diff,
                added: &added,
            },
        ))
    }

    fn invalid_report(
        &mut self,
        cx: &mut VerifyContext<'_>,
        err: &ReportError,
    ) -> Result<Verdict, VerifyError> {
        self.invalid_reports += 1;
        record(cx, "invalid_report", &err.to_string())?;
        if self.invalid_reports >= 2 {
            return self.fail(
                cx,
                FailureKind::Other,
                note("the agent's report was missing or invalid twice"),
            );
        }
        self.retry(
            cx,
            RetryReason::TriageRejected,
            format!(
                "The runner could not use your report: {err}. When you stop, write report.json in \
                 the root of your working directory, exactly in the contract's shape."
            ),
            FailureKind::Other,
            note("the agent's report was missing or invalid; retrying"),
        )
    }

    fn gate_failed(
        &mut self,
        cx: &mut VerifyContext<'_>,
        gate: &GateRun,
        job: &BTreeSet<Failure>,
        looped: Option<LoopHit>,
    ) -> Result<Verdict, VerifyError> {
        let listing: Vec<String> = job
            .iter()
            .map(|f| match f {
                Failure::Test(id) => id.clone(),
                Failure::GateExit => {
                    "(the gate itself failed: a non-zero exit with no failing test named, a \
                     timeout, or no test results)"
                        .to_owned()
                }
            })
            .collect();
        let output = String::from_utf8_lossy(&gate.log);
        if let Some(LoopHit::RepeatedFailingTest { test }) = looped {
            cx.run.record_detector_hit(
                Detector::Loop.name(),
                &format!("gate test {test}"),
                cx.now,
            )?;
            return self.retry(
                cx,
                RetryReason::DetectorStop,
                format!(
                    "The same test failed after three rounds of edits: {test}. Step back and \
                     find out why before changing it again.\n\nNew failures:\n{}\n\nGate \
                     output:\n{output}",
                    listing.join("\n")
                ),
                FailureKind::InfiniteLoop,
                note("the same gate test kept failing after edits; retrying"),
            );
        }
        self.retry(
            cx,
            RetryReason::GateFailed,
            format!(
                "The quick gate has failures that are not on the base commit, so they are \
                 yours:\n{}\n\nGate output:\n{output}",
                listing.join("\n")
            ),
            FailureKind::GateFailed,
            note(format!(
                "the quick gate has {} new failure(s); retrying",
                job.len()
            )),
        )
    }

    fn missing_evidence(
        &mut self,
        cx: &mut VerifyContext<'_>,
        unverified: &[(String, &'static str)],
    ) -> Result<Verdict, VerifyError> {
        self.evidence_send_backs += 1;
        let ids: Vec<&str> = unverified.iter().map(|(id, _)| id.as_str()).collect();
        record(cx, "unverified_checks", &ids.join(", "))?;
        let escalate = |cx: &mut VerifyContext<'_>, why: &str| -> Result<Verdict, VerifyError> {
            cx.run.set_phase(Phase::Escalated, cx.now)?;
            Ok(Verdict::Escalate {
                escalation: spec_ambiguous_request(
                    &cx.issue.key,
                    unverified,
                    &Prefixes::from_config(cx.config),
                ),
                kind: FailureKind::SpecAmbiguous,
                note: note(format!(
                    "no verifiable evidence for {} {why}; asked a person",
                    ids.join(", ")
                )),
            })
        };
        if self.evidence_send_backs >= 2 {
            return escalate(cx, "after a send-back");
        }
        let lines: Vec<String> = unverified
            .iter()
            .map(|(id, why)| format!("- {id}: {why}"))
            .collect();
        let instruction = format!(
            "The runner could not verify these acceptance checks:\n{}\n\nEvidence is accepted only \
             as one of:\n- {{\"test\": \"<id>\"}}: a test that passes (not skipped) in the quick \
             gate, named by its id in the gate's JUnit report: its classname, `::`, then its name \
             (with cargo-nextest `<binary id>::<test path>`, for example \
             `my-crate::e2e::a_test`); several ids joined by `;` must all pass;\n- \
             {{\"command\": \"<name>\"}}: the name of an [evidence.commands] entry in \
             .savvagent/runner.toml, which the runner runs itself (never a command line);\n- \
             {{\"file\": \"<path>\", \"symbol\": \"<name>\"}}: a file your change touches and a \
             name on a line it adds there.\nAdd what is missing (a test, usually), then write \
             report.json again.",
            lines.join("\n")
        );
        let why = note(format!(
            "no verifiable evidence for {}; resumed the agent once",
            ids.join(", ")
        ));
        match self.try_resume(cx, &instruction, "", why)? {
            Some(verdict) => Ok(verdict),
            // No resume left to send it back: a person decides now.
            None => escalate(cx, "and no resume left to send the agent back"),
        }
    }

    /// The follow-ups queued to file, for a delivery.
    fn take_follow_ups(&mut self) -> Vec<NewIssue> {
        std::mem::take(&mut self.to_file)
    }

    /// Queues a follow-up to file, up to [`MAX_FILED_FOLLOW_UPS`] per job.
    fn file(&mut self, cx: &VerifyContext<'_>, f: &FollowUp, reason: &str) {
        self.seen.insert(normalized_title(&f.title));
        if self.filed >= MAX_FILED_FOLLOW_UPS {
            self.dropped_follow_ups += 1;
            return;
        }
        self.filed += 1;
        let target = FileTarget {
            key: cx.issue.key.clone(),
            repo: cx.issue.repo.clone(),
            parent_epic: cx.issue.parent_epic.clone(),
        };
        self.to_file
            .push(follow_up_issue(f, &target, cx.run, reason));
    }

    /// A resume from the ledger: phase `working`, tree handed to the slot. Out of resumes: fails
    /// the job `exhausted_kind`.
    fn resume(
        &mut self,
        cx: &mut VerifyContext<'_>,
        instruction: &str,
        details: &str,
        exhausted_kind: FailureKind,
        why: VerifyNote,
    ) -> Result<Verdict, VerifyError> {
        match self.try_resume(cx, instruction, details, why)? {
            Some(verdict) => Ok(verdict),
            None => self.fail(
                cx,
                exhausted_kind,
                note(format!(
                    "resumes exhausted ({} allowed)",
                    cx.config.policy.max_resumes
                )),
            ),
        }
    }

    /// A resume, when the ledger has one left; `None` (and nothing changed) when it doesn't.
    /// Order, shared with [`Self::retry`]: charge the ledger, hand the tree to the slot, write
    /// the phase, record. On an error the tree is the runner's unless the hand-over succeeded.
    fn try_resume(
        &mut self,
        cx: &mut VerifyContext<'_>,
        instruction: &str,
        details: &str,
        why: VerifyNote,
    ) -> Result<Option<Verdict>, VerifyError> {
        if cx.supervisor.ledger_mut().take_resume().is_err() {
            return Ok(None);
        }
        cx.handoff.hand_over(cx.root)?;
        cx.run.set_phase(Phase::Working, cx.now)?;
        record(cx, "resume", why.as_str())?;
        Ok(Some(Verdict::Resume {
            message: resume_message(
                instruction,
                details,
                cx.config.budget.retry_context_bytes as usize,
            ),
            note: why,
        }))
    }

    /// A retry from the ledger: phase `retrying n`, tree handed to the slot. Out of retries:
    /// fails the job `exhausted_kind`.
    fn retry(
        &mut self,
        cx: &mut VerifyContext<'_>,
        reason: RetryReason,
        details: String,
        exhausted_kind: FailureKind,
        why: VerifyNote,
    ) -> Result<Verdict, VerifyError> {
        let Ok(n) = cx.supervisor.ledger_mut().take_retry() else {
            return self.fail(
                cx,
                exhausted_kind,
                note(format!(
                    "retries exhausted ({} allowed)",
                    cx.config.policy.retries
                )),
            );
        };
        cx.handoff.hand_over(cx.root)?;
        cx.run.set_phase(Phase::Retrying { attempt: n }, cx.now)?;
        record(cx, "retry", why.as_str())?;
        Ok(Verdict::Retry {
            context: RetryContext {
                attempt: n + 1,
                reason,
                details,
            },
            note: why,
        })
    }

    fn fail(
        &mut self,
        cx: &mut VerifyContext<'_>,
        kind: FailureKind,
        why: VerifyNote,
    ) -> Result<Verdict, VerifyError> {
        if !cx.run.summary()?.current.is_terminal() {
            cx.run.set_phase(Phase::Failed, cx.now)?;
        }
        record(cx, "fail", why.as_str())?;
        Ok(Verdict::Fail { kind, note: why })
    }
}

/// What the sandboxed part of a verify pass found.
enum Sandboxed {
    /// A bootstrap command failed with the agent's change.
    BootstrapFailed(String),
    /// The gate ran, and the evidence commands when it had no new failures.
    Ran(GateRun, CommandResults),
}

/// The most lines a follow-up done on the branch may change: twice the fix allowance.
fn follow_up_limit(config: &RunnerConfig) -> u64 {
    u64::from(config.policy.fix_allowance_lines).saturating_mul(2)
}

/// Appends a `{"kind": "verify", ...}` record to the run's events.
fn record(cx: &VerifyContext<'_>, action: &str, detail: &str) -> Result<(), VerifyError> {
    let at = cx
        .now
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|err| VerifyError::Invalid(err.to_string()))?;
    cx.run.append_event(&serde_json::json!({
        "kind": "verify",
        "at": at,
        "action": action,
        "detail": detail,
    }))?;
    Ok(())
}
