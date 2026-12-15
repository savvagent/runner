//! The deliver step (design §6.8 steps 1 to 4): check, scan (RUN-16's `scan_push`) and push the
//! verified commit, open or update the PR, run `gate.full` on the pushed commit, and decide what happens next.

use std::path::Path;

use savvagent_run_store::redact::SecretKind;
use savvagent_run_store::{Phase, Run};
use savvagent_runner_agent::contract::{RetryContext, RetryReason};
use savvagent_runner_config::RunnerConfig;
use savvagent_runner_mcp::FailureKind;
use savvagent_runner_mcp::tower::Escalation;
use savvagent_runner_prepare::{ObjectKind, SecretFinding, scan_push};
use savvagent_runner_supervisor::{CommitIdentity, Handoff, Ledger};
use savvagent_runner_verify::triage::{Prefixes, outbound};
use savvagent_runner_verify::{Delivery, IssueRef, VerifyTree};
use time::OffsetDateTime;

use crate::DeliverError;
use crate::body::{BodyParts, check_evidence, pr_body, pr_title};
use crate::forge::{Forge, NewPr};
use crate::gate::FullGate;
use crate::git::{PushError, PushRequest, Pusher, is_full_sha};
use crate::record::DeliveryRecord;

/// The most characters of a refused push's output a failure note carries.
const MAX_NOTE_OUTPUT: usize = 2000;
/// The most scan findings an escalation lists.
const MAX_FINDINGS: usize = 20;

/// Everything one deliver pass works with.
pub struct DeliverContext<'a> {
    pub run: &'a Run,
    /// The repository's `runner.toml` at the base commit.
    pub config: &'a RunnerConfig,
    pub issue: &'a IssueRef,
    /// The issue's title (untrusted), for the PR title.
    pub issue_title: &'a str,
    /// The job id, for the PR body's pointer to the run record.
    pub job: &'a str,
    /// The job's branch, pushed to the remote under the same name.
    pub branch: &'a str,
    /// The branch the PR merges into (the trunk).
    pub trunk: &'a str,
    /// Who the runner commits as; every pushed commit must carry its email.
    pub identity: &'a CommitIdentity,
    /// The worktree root.
    pub root: &'a Path,
    /// The runner's clone, whose object store the worktree uses: the secret scan reads it, and
    /// `pusher` pushes from it.
    pub repo: &'a Path,
    /// The job's ledger, charged for a retry after a red full gate.
    pub ledger: &'a mut Ledger,
    pub tree: &'a mut dyn VerifyTree,
    /// Moves the tree between the slot and the runner around the full gate.
    pub handoff: &'a dyn Handoff,
    pub pusher: &'a dyn Pusher,
    pub forge: &'a dyn Forge,
    pub gate: &'a mut dyn FullGate,
    /// The time each phase and event is written at.
    pub now: &'a (dyn Fn() -> OffsetDateTime + Sync),
    /// True once the slot must stop (its claim was lost, or the runner is stopping). Checked
    /// right before the push, so a loss that arrived after the pass started pushes nothing, and
    /// again after the full gate, whose sandbox the stop kills.
    pub stop: &'a (dyn Fn() -> bool + Sync),
}

/// What the orchestrator (RUN-11) does after a deliver pass. Each step's phase is written.
#[derive(Debug, Clone, PartialEq)]
pub enum DeliverStep {
    /// Phase `in_review`: the slot is free. Call [`send_delivery`](crate::send_delivery), then
    /// [`watch_pr`](crate::watch_pr). The tree is the runner's, at the delivered commit.
    InReview(DeliveryRecord),
    /// The full gate was red on the pushed commit: start a fresh agent attempt with `context`.
    /// Phase `retrying n`; the ledger is charged; the tree is the slot's. The fix is delivered
    /// to the same branch and PR.
    Retry { context: RetryContext, note: String },
    /// Send `escalation` (`escalate_issue`), then fail the job `kind`. Phase `escalated`.
    Escalate {
        escalation: Escalation,
        kind: FailureKind,
        note: String,
    },
    /// Fail the job `kind` with `note`. Phase `failed`.
    Fail { kind: FailureKind, note: String },
    /// [`DeliverContext::stop`] was true: before the push (nothing was pushed), or after the full
    /// gate (its result is not acted on, no retry is taken). The phase is left as it was and
    /// the tree is the runner's; the caller ends the run.
    Stopped,
}

/// Delivers `delivery` (verify's [`Verdict::Deliver`](savvagent_runner_verify::Verdict)). The
/// run is `verifying` (or `delivering`, resumed); the tree is the runner's, at the verified
/// commit. Errors are the runner's own failures (`TOOL_ERROR`); the tree is the runner's unless
/// the error came while the full gate held it.
pub fn deliver(
    cx: &mut DeliverContext<'_>,
    delivery: &Delivery,
) -> Result<DeliverStep, DeliverError> {
    // Tool output in an error (gh's or git's stderr) leaves here redacted, wherever the caller
    // sends it.
    deliver_pass(cx, delivery).map_err(|err| match err {
        DeliverError::Forge(mut e) => {
            e.detail = cx.run.redact_text(&e.detail);
            DeliverError::Forge(e)
        }
        DeliverError::Push(PushError::Git(text)) => {
            DeliverError::Push(PushError::Git(cx.run.redact_text(&text)))
        }
        DeliverError::Push(PushError::Rejected(text)) => {
            DeliverError::Push(PushError::Rejected(cx.run.redact_text(&text)))
        }
        other => other,
    })
}

fn deliver_pass(
    cx: &mut DeliverContext<'_>,
    delivery: &Delivery,
) -> Result<DeliverStep, DeliverError> {
    cx.issue
        .validate()
        .map_err(|err| DeliverError::Invalid(err.to_string()))?;
    savvagent_runner_prepare::validate_branch_name(cx.branch)
        .and_then(|()| savvagent_runner_prepare::validate_branch_name(cx.trunk))
        .map_err(|err| DeliverError::Invalid(err.to_string()))?;
    if cx.branch == cx.trunk {
        return Err(DeliverError::Invalid(
            "the job's branch can't be the trunk".to_owned(),
        ));
    }
    let job_ok = (1..=64).contains(&cx.job.len())
        && cx
            .job
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if !job_ok {
        return Err(DeliverError::Invalid("the job id is not plain".to_owned()));
    }
    let commit = delivery.commit.as_str();
    let base = cx.tree.base().to_owned();
    if !is_full_sha(commit) || !is_full_sha(&base) {
        return Err(DeliverError::Invalid(
            "the delivered and base commits must be full commit ids".to_owned(),
        ));
    }
    match cx.run.summary()?.current {
        Phase::Verifying => {
            cx.run.set_phase(Phase::Delivering, (cx.now)())?;
        }
        Phase::Delivering => {}
        other => {
            return Err(DeliverError::Invalid(format!(
                "deliver needs a verifying run, not {other:?}"
            )));
        }
    }
    let mut record = match DeliveryRecord::load(cx.run)? {
        Some(r) if r.key == cx.issue.key && r.branch == cx.branch && r.base == base => r,
        Some(_) => {
            return Err(DeliverError::Record(
                "delivery.json is for another issue, branch or base".to_owned(),
            ));
        }
        None => DeliveryRecord::new(&cx.issue.key, cx.branch, &base),
    };
    record.trunk = cx.trunk.to_owned();
    record.save(cx.run)?;

    // 1. Every commit pushed is the runner's.
    let commits = cx.pusher.committers(&base, commit)?;
    if commits.is_empty() {
        return fail(cx, FailureKind::ToolError, "there is no commit to deliver");
    }
    let email = cx.identity.email();
    let ours = |e: &str| e.eq_ignore_ascii_case(email);
    if commits.iter().any(|(a, c)| !ours(a) || !ours(c)) {
        return fail(
            cx,
            FailureKind::ToolError,
            "a commit on the branch is not the runner's: nothing was pushed",
        );
    }

    // 2. The pre-push secret scan, on exactly what is pushed next.
    let mut exclude = vec![base.as_str()];
    if let Some(pushed) = record.pushed.as_deref() {
        exclude.push(pushed);
    }
    match scan_push(cx.repo, commit, &exclude, &|bytes| {
        cx.run.find_secrets(bytes)
    }) {
        Ok(found) if found.is_empty() => {}
        Ok(found) => {
            let list = found
                .iter()
                .take(MAX_FINDINGS)
                .map(|f| format!("> {}", one_line(&outbound(cx.run, &describe_finding(f)))))
                .collect::<Vec<_>>()
                .join("\n");
            return escalate_secret(
                cx,
                &format!("The pre-push secret scan found this in the change:\n\n{list}"),
                &format!("the pre-push secret scan found {} item(s)", found.len()),
            );
        }
        Err(err) => {
            return escalate_secret(
                cx,
                &format!(
                    "The pre-push secret scan could not finish:\n\n> {}",
                    one_line(&outbound(cx.run, &err.to_string()))
                ),
                "the pre-push secret scan could not finish",
            );
        }
    }

    // 3. Push exactly that commit, if the remote branch is where the runner left it. Not once
    // the slot must stop: the claim may already be someone else's.
    if (cx.stop)() {
        event(cx, "stopped", "before the push; nothing was pushed")?;
        return Ok(DeliverStep::Stopped);
    }
    let pushed = cx.pusher.push(&PushRequest {
        sha: commit,
        branch: cx.branch,
        expect: record.pushed.as_deref(),
    });
    match pushed {
        Ok(()) => {}
        Err(PushError::Rejected(output)) => {
            let output: String = outbound(cx.run, &output)
                .chars()
                .take(MAX_NOTE_OUTPUT)
                .collect();
            let hint = if record.pushed.is_none() {
                " (the runner pushes a new branch only where none exists: a branch of that name \
                 on the remote, from an earlier delivery or someone else, must be removed first)"
            } else {
                ""
            };
            return fail(
                cx,
                FailureKind::ToolError,
                &format!("the push was rejected{hint}:\n{output}"),
            );
        }
        Err(err) => return Err(err.into()),
    }
    record.pushed = Some(commit.to_owned());
    record.gated = None;
    record.save(cx.run)?;
    event(cx, "pushed", commit)?;

    // 4. The PR: the one already open for the branch, or a new one.
    let body = pr_body(
        cx.run,
        &BodyParts {
            key: &cx.issue.key,
            job: cx.job,
            summary: &delivery.summary,
            checks: &delivery.checks,
            commit,
        },
    );
    let pr = match record.pr.clone() {
        Some(pr) => {
            cx.forge.update_body(pr.number, &body)?;
            pr
        }
        None => match cx.forge.find_pr(cx.branch, cx.trunk)? {
            Some(pr) => {
                cx.forge.update_body(pr.number, &body)?;
                pr
            }
            None => cx.forge.open_pr(&NewPr {
                title: pr_title(cx.run, &cx.issue.key, cx.issue_title),
                body,
                head: cx.branch.to_owned(),
                base: cx.trunk.to_owned(),
            })?,
        },
    };
    record.pr = Some(pr.clone());
    record.save(cx.run)?;
    event(cx, "pr", &pr.url)?;

    // 5. gate.full on the pushed commit, in the sandbox. Verify's reset kept ignored files, so
    // a cargo configuration its bootstrap, gate or evidence commands left goes first.
    cx.tree.remove_untracked_cargo_config()?;
    cx.handoff.hand_over(cx.root)?;
    let ran = cx.gate.run(cx.root, cx.config);
    if let Err(err) = cx.handoff.reclaim(cx.root) {
        if let Err(gate) = &ran {
            tracing::error!(error = %gate, "the full gate failed, and then reclaiming the tree");
        }
        return Err(err.into());
    }
    cx.tree.reset_to(commit)?;
    // A stop kills the gate's sandbox: its status says nothing about the commit.
    if (cx.stop)() {
        event(cx, "stopped", "during the full gate")?;
        return Ok(DeliverStep::Stopped);
    }
    let ran = ran?;
    cx.run.write_gate_output("full", &ran.log)?;
    if !ran.is_green() {
        let Ok(n) = cx.ledger.take_retry() else {
            return fail(
                cx,
                FailureKind::GateFailed,
                &format!(
                    "the full gate is red on {commit} ({}); retries exhausted ({} allowed)",
                    ran.describe(),
                    cx.config.policy.retries
                ),
            );
        };
        cx.run
            .set_phase(Phase::Retrying { attempt: n }, (cx.now)())?;
        cx.handoff.hand_over(cx.root)?;
        let note = format!(
            "runner: the full gate is red on {commit} ({}); retry {n}, the fix goes to PR {}",
            ran.describe(),
            pr.url
        );
        event(cx, "retry", &note)?;
        return Ok(DeliverStep::Retry {
            context: RetryContext {
                attempt: n + 1,
                reason: RetryReason::GateFailed,
                details: cx.run.redact_text(&String::from_utf8_lossy(&ran.log)),
            },
            note,
        });
    }

    // 6. Green: in review, with the evidence to send.
    record.gated = Some(commit.to_owned());
    record.evidence = delivery
        .checks
        .iter()
        .map(|(check, proof)| {
            check_evidence(cx.run, check, proof, commit, &cx.config.gate.full, &pr.url)
        })
        .collect();
    // Nothing was sent yet: the run only now enters `in_review`, and `deliver` refuses a run
    // that is already there, so these never reset what `send_delivery` sent.
    record.evidence_sent = 0;
    record.follow_ups = delivery.follow_ups.clone();
    record.follow_ups_filed = 0;
    record.review_noted = false;
    record.save(cx.run)?;
    cx.run.set_phase(Phase::InReview, (cx.now)())?;
    event(cx, "in_review", &pr.url)?;
    Ok(DeliverStep::InReview(record))
}

/// A finding in the runner's words: the object and the kind of secret, never the secret.
fn describe_finding(f: &SecretFinding) -> String {
    let kind = match f.kind {
        ObjectKind::Commit => "commit",
        ObjectKind::Tree => "tree",
        ObjectKind::Blob => "file",
        ObjectKind::Tag => "tag",
    };
    let secret = match f.secret {
        SecretKind::Registered => "a secret the runner holds",
        SecretKind::Shape(label) => label,
    };
    match &f.path {
        Some(path) => format!("{kind} {} ({path}): {secret}", f.object),
        None => format!("{kind} {}: {secret}", f.object),
    }
}

fn one_line(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(300)
        .collect()
}

fn fail(
    cx: &mut DeliverContext<'_>,
    kind: FailureKind,
    why: &str,
) -> Result<DeliverStep, DeliverError> {
    cx.run.set_phase(Phase::Failed, (cx.now)())?;
    let note = format!("runner: {why}");
    event(cx, "fail", &note)?;
    Ok(DeliverStep::Fail { kind, note })
}

/// The scan refused the push: someone must look at the change.
fn escalate_secret(
    cx: &mut DeliverContext<'_>,
    why: &str,
    summary: &str,
) -> Result<DeliverStep, DeliverError> {
    let prefixes = Prefixes::from_config(cx.config);
    let escalation = Escalation::action(
        cx.issue.key.clone(),
        format!(
            "{} Check the change on branch {} for a secret before it is pushed",
            prefixes.action, cx.branch
        ),
        why,
        vec![
            format!("Inspect the branch {} in the runner's clone", cx.branch),
            "Remove the secret from the change and rotate it if it is real".to_owned(),
            "Re-open the job".to_owned(),
        ],
        "The pre-push secret scan passes on the next delivery",
        "A few minutes to inspect the change and remove the secret, plus rotating it if it is real",
    );
    cx.run.set_phase(Phase::Escalated, (cx.now)())?;
    let note = format!("runner: {summary}; nothing was pushed");
    event(cx, "escalate", &note)?;
    Ok(DeliverStep::Escalate {
        escalation,
        kind: FailureKind::BlockedOnHuman,
        note,
    })
}

/// Appends a `{"kind": "deliver", ...}` record to the run's events.
fn event(cx: &DeliverContext<'_>, action: &str, detail: &str) -> Result<(), DeliverError> {
    let at = (cx.now)()
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|err| DeliverError::Invalid(err.to_string()))?;
    cx.run.append_event(&serde_json::json!({
        "kind": "deliver",
        "at": at,
        "action": action,
        "detail": detail,
    }))?;
    Ok(())
}
