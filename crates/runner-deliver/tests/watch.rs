//! Sending the delivery to Tracker and watching the PR, against the fake Tower, on paused time.

#![allow(clippy::unwrap_used)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use savvagent_run_store::{Phase, Run, RunStore};
use savvagent_runner_config::RunnerConfig;
use savvagent_runner_deliver::{
    AskKind, CheckState, DeliveryRecord, ForgeError, OpenAsk, PrRef, PrState, PrStatus, WatchEnd,
    send_delivery, watch_pr,
};
use savvagent_runner_mcp::state::StateDir;
use savvagent_runner_mcp::testkit::FakeTower;
use savvagent_runner_mcp::tower::{
    Evidence, EvidenceKind, IssueSpec, IssueType, NewIssue, Priority,
};
use savvagent_runner_mcp::{ClaimHandle, DispatchConfig, Dispatcher, McpClient, TowerApi};

const GATED: &str = "0123456789abcdef0123456789abcdef01234567";
const MERGE: &str = "89abcdef0123456789abcdef0123456789abcdef";

struct Watched {
    _tmp: tempfile::TempDir,
    fake: Arc<FakeTower>,
    d: Dispatcher,
    handle: ClaimHandle,
    run: Run,
    config: RunnerConfig,
    forge: Arc<FakeForge>,
}

async fn in_review(extra: &str, follow_ups: Vec<NewIssue>) -> Watched {
    let fake = FakeTower::new();
    fake.add_job("job-9", "RUN-9", "runner");
    let tmp = tempfile::tempdir().unwrap();
    let api = Arc::new(TowerApi::new(McpClient::new(fake.transport())));
    let d = Dispatcher::start(
        api,
        DispatchConfig {
            repos: vec!["runner".into()],
            slots: 1,
            host: "host-a".into(),
            name_prefix: "runner".into(),
        },
        StateDir::open(tmp.path().join("state")).unwrap(),
        RunStore::open(tmp.path().join("runs")),
    )
    .await
    .unwrap();
    let handle = d.next_claim(1).await.unwrap();
    let run = d.store().create_run("job-9", "RUN-9", T0).unwrap();
    for phase in [
        Phase::Preparing,
        Phase::Working,
        Phase::Verifying,
        Phase::Delivering,
        Phase::InReview,
    ] {
        run.set_phase(phase, T0).unwrap();
    }
    let mut record = DeliveryRecord::new("RUN-9", BRANCH, GATED);
    record.trunk = "main".to_owned();
    record.pushed = Some(GATED.to_owned());
    record.gated = Some(GATED.to_owned());
    record.pr = Some(PrRef {
        number: 7,
        url: PR_URL.to_owned(),
    });
    record.evidence = ["AC-1", "AC-2"]
        .iter()
        .map(|check| Evidence {
            check: (*check).to_owned(),
            kind: EvidenceKind::Note,
            sha: None,
            text: format!("savvagent-runner: proved {check}"),
            url: Some(PR_URL.to_owned()),
            ci_context: None,
            ci_state: None,
            repo: None,
        })
        .collect();
    record.follow_ups = follow_ups;
    record.save(&run).unwrap();
    Watched {
        _tmp: tmp,
        fake,
        d,
        handle,
        run,
        config: config(extra),
        forge: FakeForge::new(),
    }
}

impl Watched {
    async fn watch(&self) -> WatchEnd {
        watch_pr(
            &self.d,
            "job-9",
            &self.run,
            &self.config,
            self.forge.clone(),
            self.handle.lost.clone(),
            || T0,
        )
        .await
        .expect("the watch ends")
    }

    fn phase(&self) -> Phase {
        self.run.summary().unwrap().current
    }
}

fn follow_up(title: &str) -> NewIssue {
    NewIssue {
        title: title.to_owned(),
        issue_type: IssueType::Task,
        priority: Priority::Low,
        parent_epic: Some("RUN-1".to_owned()),
        repo: "runner".to_owned(),
        spec: IssueSpec {
            goal: "Tidy the widget module".to_owned(),
            acceptance_checks: Vec::new(),
            non_goals: Vec::new(),
            guardrails: Vec::new(),
        },
        body: String::new(),
        // As a `delivery.json` from before holds records it: `send_delivery` holds it anyway.
        hold: None,
    }
}

fn merged() -> PrStatus {
    PrStatus {
        state: PrState::Merged {
            merge_sha: MERGE.to_owned(),
        },
        head_sha: GATED.to_owned(),
        base: "main".to_owned(),
    }
}

#[tokio::test(start_paused = true)]
async fn the_delivery_is_sent_once_with_follow_ups_held_for_triage() {
    let w = in_review(
        "",
        vec![follow_up("Tidy widgets"), follow_up("Already there")],
    )
    .await;
    w.fake.duplicate_title("Already there");
    send_delivery(&w.d, "job-9", &w.run, &w.config)
        .await
        .unwrap();

    let token = w.fake.claim_of("job-9").unwrap().token;
    let evidence = w.fake.calls_named("record_evidence");
    assert_eq!(evidence.len(), 2);
    assert_eq!(evidence[0].args["key"], "RUN-9");
    assert_eq!(evidence[0].args["evidence"]["check"], "AC-1");
    assert_eq!(evidence[1].args["evidence"]["check"], "AC-2");
    assert_eq!(evidence[0].args["claim_token"], token.as_str());

    let filed = w.fake.calls_named("file_issue");
    assert_eq!(filed.len(), 2);
    // Every follow-up is filed held as an untriaged runner follow-up.
    for call in &filed {
        assert_eq!(
            call.args["hold"]["reason"],
            savvagent_runner_mcp::tower::FOLLOW_UP_HOLD_REASON,
            "{:?}",
            call.args
        );
    }
    // Only the newly filed one gets a triage decision.
    let escalations = w.fake.calls_named("escalate_issue");
    assert_eq!(escalations.len(), 1);
    assert_eq!(escalations[0].args["key"], "RUN-901");
    assert_eq!(escalations[0].args["kind"], "decision");
    assert!(
        escalations[0].args["reason"]
            .as_str()
            .unwrap()
            .starts_with("DECISION: Triage"),
        "{}",
        escalations[0].args["reason"]
    );

    let notes = w.fake.calls_named("add_issue_note");
    assert_eq!(notes.len(), 1);
    let text = notes[0].args["text"].as_str().unwrap();
    assert!(text.contains(PR_URL) && text.contains(GATED), "{text}");
    assert!(text.contains("every 5 minute"), "{text}");

    // Sending again (a restart) sends nothing twice.
    send_delivery(&w.d, "job-9", &w.run, &w.config)
        .await
        .unwrap();
    assert_eq!(w.fake.calls_named("record_evidence").len(), 2);
    assert_eq!(w.fake.calls_named("file_issue").len(), 2);
    assert_eq!(w.fake.calls_named("add_issue_note").len(), 1);
}

/// RUN-61: a Tower without holds (before SVC-310) cannot parse `file_issue` with a hold. Each
/// follow-up is filed again without one, still gets its triage decision, and the delivery goes on
/// to its note: the review is never stuck retrying it.
#[tokio::test]
async fn a_tower_without_holds_gets_each_follow_up_without_one() {
    let w = in_review(
        "",
        vec![follow_up("Tidy widgets"), follow_up("Sort gadgets")],
    )
    .await;
    w.fake.without_argument("file_issue", "hold");
    send_delivery(&w.d, "job-9", &w.run, &w.config)
        .await
        .unwrap();

    let filed = w.fake.calls_named("file_issue");
    assert_eq!(filed.len(), 4, "each follow-up tried held, then without");
    for (i, title) in ["Tidy widgets", "Sort gadgets"].into_iter().enumerate() {
        let (held, bare) = (&filed[2 * i].args, &filed[2 * i + 1].args);
        assert_eq!(held["title"], title);
        assert_eq!(
            held["hold"]["reason"],
            savvagent_runner_mcp::tower::FOLLOW_UP_HOLD_REASON
        );
        assert_eq!(bare["title"], title);
        assert!(bare.get("hold").is_none(), "{bare}");
    }
    let escalations = w.fake.calls_named("escalate_issue");
    let keys: Vec<&str> = escalations
        .iter()
        .map(|e| e.args["key"].as_str().unwrap())
        .collect();
    assert_eq!(keys, ["RUN-901", "RUN-902"]);
    assert!(escalations.iter().all(|e| e.args["kind"] == "decision"));

    // Nothing skipped: the one note is the review note.
    let notes = w.fake.calls_named("add_issue_note");
    assert_eq!(notes.len(), 1);
    assert!(
        notes[0].args["text"].as_str().unwrap().contains(PR_URL),
        "{}",
        notes[0].args["text"]
    );

    // A restart sends nothing twice.
    send_delivery(&w.d, "job-9", &w.run, &w.config)
        .await
        .unwrap();
    assert_eq!(w.fake.calls_named("file_issue").len(), 4);
    assert_eq!(w.fake.calls_named("escalate_issue").len(), 2);
}

/// RUN-61: a follow-up whose arguments the server cannot parse even without a hold (JSON-RPC
/// invalid params, no Tower code) is a refusal: noted and skipped at once, never retried.
#[tokio::test]
async fn a_follow_up_the_server_cannot_parse_is_skipped_not_retried() {
    let w = in_review("", vec![follow_up("Tidy widgets")]).await;
    w.fake.without_argument("file_issue", "hold");
    w.fake.without_argument("file_issue", "spec");
    send_delivery(&w.d, "job-9", &w.run, &w.config)
        .await
        .unwrap();

    assert_eq!(w.fake.calls_named("file_issue").len(), 2);
    assert!(w.fake.calls_named("escalate_issue").is_empty());
    let notes: Vec<String> = w
        .fake
        .calls_named("add_issue_note")
        .iter()
        .map(|c| c.args["text"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(notes.len(), 2, "{notes:?}");
    assert!(
        notes[0].contains("refused follow-up 1 of 1") && !notes[0].contains("Tidy widgets"),
        "{}",
        notes[0]
    );
    assert!(notes[1].contains(PR_URL), "{}", notes[1]);

    send_delivery(&w.d, "job-9", &w.run, &w.config)
        .await
        .unwrap();
    assert_eq!(w.fake.calls_named("file_issue").len(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_merge_is_recorded_and_the_job_awaits_its_deploy() {
    let w = in_review("", Vec::new()).await;
    w.forge.answer(Ok(open(GATED)));
    w.forge.answer(Ok(open(GATED)));
    w.forge.answer(Ok(merged()));

    let end = w.watch().await;
    assert_eq!(
        end,
        WatchEnd::Merged {
            merge_sha: MERGE.to_owned()
        }
    );
    // Polled every 5 minutes, the first at once.
    let calls = w.forge.log.lock().unwrap().status_calls.clone();
    assert_eq!(calls.len(), 3);
    for pair in calls.windows(2) {
        assert_eq!(pair[1] - pair[0], Duration::from_secs(300));
    }
    assert!(
        w.forge.log.lock().unwrap().merges.is_empty(),
        "a human merges"
    );

    let evidence = w.fake.calls_named("record_evidence");
    assert_eq!(evidence.len(), 2);
    for (piece, check) in evidence.iter().zip(["AC-1", "AC-2"]) {
        assert_eq!(piece.args["evidence"]["kind"], "merge_sha");
        assert_eq!(piece.args["evidence"]["sha"], MERGE);
        assert_eq!(piece.args["evidence"]["check"], check);
    }
    assert_eq!(w.phase(), Phase::Done);
    assert_eq!(w.fake.calls_named("await_deploy").len(), 1);
    assert_eq!(w.fake.job_status("job-9"), Some("awaiting-deploy"));
    assert!(w.d.claim("job-9").is_none(), "the claim is released");
    assert!(w.fake.attempts_named("confirm_merge_sha").is_empty());
    assert!(w.fake.calls_named("close_issue").is_empty());
}

#[tokio::test(start_paused = true)]
async fn after_merge_close_closes_the_issue() {
    let w = in_review("[handoff]\nafter_merge = \"close\"\n", Vec::new()).await;
    w.forge.answer(Ok(merged()));
    assert!(matches!(w.watch().await, WatchEnd::Merged { .. }));
    assert_eq!(w.fake.calls_named("close_issue").len(), 1);
    assert!(w.fake.calls_named("await_deploy").is_empty());
    assert_eq!(w.fake.job_status("job-9"), Some("completed"));
}

#[tokio::test(start_paused = true)]
async fn a_pr_closed_unmerged_fails_the_job_other() {
    let w = in_review("", Vec::new()).await;
    w.forge.answer(Ok(PrStatus {
        state: PrState::Closed,
        head_sha: GATED.to_owned(),
        base: "main".to_owned(),
    }));
    assert_eq!(w.watch().await, WatchEnd::Closed);
    assert_eq!(
        w.fake.failure_of("job-9"),
        Some(("OTHER".to_owned(), "PR closed by reviewer".to_owned()))
    );
    assert_eq!(w.phase(), Phase::Failed);
    assert!(w.fake.calls_named("record_evidence").is_empty());
}

#[tokio::test(start_paused = true)]
async fn auto_merge_merges_the_gated_head_only() {
    let w = in_review("[handoff]\nmerge = \"auto\"\n", Vec::new()).await;
    w.forge.answer(Ok(open(GATED)));
    w.forge.answer(Ok(open(MERGE))); // someone pushed on top
    w.forge.answer(Ok(merged()));
    assert!(matches!(w.watch().await, WatchEnd::Merged { .. }));
    let merges = w.forge.log.lock().unwrap().merges.clone();
    assert_eq!(merges, vec![(7, GATED.to_owned())]);
    // RUN-50: the runner merges; nobody is asked to.
    assert!(w.fake.attempts_named("escalate_issue").is_empty());
    assert!(w.fake.attempts_named("supersede_escalation").is_empty());
    let notes = w.fake.calls_named("add_issue_note");
    assert_eq!(notes.len(), 1);
    assert!(
        notes[0].args["text"]
            .as_str()
            .unwrap()
            .contains("will not merge it")
    );
}

#[tokio::test(start_paused = true)]
async fn an_unreadable_pr_is_noted_once_and_the_watch_goes_on() {
    let w = in_review("", Vec::new()).await;
    for _ in 0..8 {
        w.forge.answer(Err(ForgeError {
            action: "read the PR",
            detail: format!("HTTP 502 {SECRET}"),
        }));
    }
    w.forge.answer(Ok(merged()));
    assert!(matches!(w.watch().await, WatchEnd::Merged { .. }));
    let notes = w.fake.calls_named("add_issue_note");
    assert_eq!(notes.len(), 1);
    let text = notes[0].args["text"].as_str().unwrap();
    assert!(text.contains("6 checks in a row"), "{text}");
    assert!(text.contains("HTTP 502"), "{text}");
}

#[test]
fn the_runner_never_confirms_a_merge_sha() {
    let src = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
    for entry in std::fs::read_dir(src).unwrap() {
        let path = entry.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap();
        let calls = text
            .lines()
            .filter(|l| l.contains("\"confirm_merge_sha\"") || l.contains(".confirm_merge_sha("))
            .count();
        assert_eq!(calls, 0, "{}", path.display());
    }
}

#[tokio::test(start_paused = true)]
async fn a_claim_lost_in_review_ends_the_watch_failed() {
    let w = in_review("", Vec::new()).await;
    w.forge.answer(Ok(open(GATED)));
    w.fake.refuse_renewals("job-9", "not_claim_holder");
    assert_eq!(w.watch().await, WatchEnd::Lost);
    assert_eq!(w.phase(), Phase::Failed);
    assert!(w.fake.calls_named("record_evidence").is_empty());
    assert!(w.fake.calls_named("await_deploy").is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_restart_after_a_closed_pr_still_fails_the_job() {
    let w = in_review("", Vec::new()).await;
    // The phase was written before a crash; `fail_job` was not sent.
    w.run.set_phase(Phase::Failed, T0).unwrap();
    w.forge.answer(Ok(PrStatus {
        state: PrState::Closed,
        head_sha: GATED.to_owned(),
        base: "main".to_owned(),
    }));
    assert_eq!(w.watch().await, WatchEnd::Closed);
    assert_eq!(
        w.fake.failure_of("job-9"),
        Some(("OTHER".to_owned(), "PR closed by reviewer".to_owned()))
    );
}

#[tokio::test(start_paused = true)]
async fn a_restart_after_the_merge_was_seen_finishes_it_without_polling() {
    let w = in_review("", Vec::new()).await;
    let mut record = DeliveryRecord::load(&w.run).unwrap().unwrap();
    record.merge_sha = Some(MERGE.to_owned());
    record.merge_evidence_sent = 1;
    record.save(&w.run).unwrap();
    assert!(matches!(w.watch().await, WatchEnd::Merged { .. }));
    assert!(w.forge.log.lock().unwrap().status_calls.is_empty());
    let evidence = w.fake.calls_named("record_evidence");
    assert_eq!(evidence.len(), 1, "only the piece not yet sent");
    assert_eq!(evidence[0].args["evidence"]["check"], "AC-2");
    assert_eq!(w.fake.calls_named("await_deploy").len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_follow_up_filed_before_a_crash_is_still_held_for_triage() {
    let w = in_review("", vec![follow_up("Tidy widgets")]).await;
    let mut record = DeliveryRecord::load(&w.run).unwrap().unwrap();
    record.evidence_sent = record.evidence.len();
    record.follow_up_in_flight = true;
    record.save(&w.run).unwrap();
    // Tracker already has it: the retry is answered as a duplicate.
    w.fake.duplicate_title("Tidy widgets");
    send_delivery(&w.d, "job-9", &w.run, &w.config)
        .await
        .unwrap();
    let escalations = w.fake.calls_named("escalate_issue");
    assert_eq!(escalations.len(), 1);
    assert_eq!(escalations[0].args["key"], "RUN-900");
    let record = DeliveryRecord::load(&w.run).unwrap().unwrap();
    assert!(!record.follow_up_in_flight);
    assert_eq!(record.follow_ups_filed, 1);
}

/// RUN-61: a follow-up filed without a hold before a crash, on a Tower without holds: the
/// restart's held call is rejected again, the bare one is answered as a duplicate, and the
/// follow-up still gets its triage decision.
#[tokio::test(start_paused = true)]
async fn a_follow_up_filed_without_a_hold_before_a_crash_is_still_escalated() {
    let w = in_review("", vec![follow_up("Tidy widgets")]).await;
    let mut record = DeliveryRecord::load(&w.run).unwrap().unwrap();
    record.evidence_sent = record.evidence.len();
    record.follow_up_in_flight = true;
    record.save(&w.run).unwrap();
    w.fake.without_argument("file_issue", "hold");
    w.fake.duplicate_title("Tidy widgets");
    send_delivery(&w.d, "job-9", &w.run, &w.config)
        .await
        .unwrap();
    let filed = w.fake.calls_named("file_issue");
    assert_eq!(filed.len(), 2);
    assert!(filed[1].args.get("hold").is_none(), "{}", filed[1].args);
    let escalations = w.fake.calls_named("escalate_issue");
    assert_eq!(escalations.len(), 1);
    assert_eq!(escalations[0].args["key"], "RUN-900");
    let record = DeliveryRecord::load(&w.run).unwrap().unwrap();
    assert!(!record.follow_up_in_flight);
    assert_eq!(record.follow_ups_filed, 1);
}

/// RUN-61: when the triage decision on a follow-up filed without a hold is refused, the note says
/// its job can be claimed now.
#[tokio::test]
async fn a_skipped_decision_on_an_unheld_follow_up_says_its_job_is_claimable() {
    let w = in_review("", vec![follow_up("Tidy widgets")]).await;
    w.fake.without_argument("file_issue", "hold");
    w.fake.without_argument("escalate_issue", "reason");
    send_delivery(&w.d, "job-9", &w.run, &w.config)
        .await
        .unwrap();
    let notes = w.fake.calls_named("add_issue_note");
    assert_eq!(notes.len(), 2);
    let text = notes[0].args["text"].as_str().unwrap();
    assert!(
        text.contains("triage decision on the follow-up RUN-901")
            && text.contains("its job can be claimed now")
            && text.contains("invalid request"),
        "{text}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_merge_at_an_ungated_head_records_no_evidence_and_asks_a_person() {
    let w = in_review("", Vec::new()).await;
    w.forge.answer(Ok(PrStatus {
        state: PrState::Merged {
            merge_sha: MERGE.to_owned(),
        },
        head_sha: MERGE.to_owned(),
        base: "main".to_owned(),
    }));
    assert_eq!(
        w.watch().await,
        WatchEnd::MergedUngated {
            merge_sha: MERGE.to_owned()
        }
    );
    assert!(w.fake.calls_named("record_evidence").is_empty());
    assert!(w.fake.calls_named("await_deploy").is_empty());
    let escalations = w.fake.calls_named("escalate_issue");
    assert_eq!(escalations.len(), 1);
    assert_eq!(escalations[0].args["kind"], "action");
    assert_eq!(w.phase(), Phase::Escalated);
    assert_eq!(
        w.fake.failure_of("job-9").map(|f| f.0),
        Some("BLOCKED_ON_HUMAN".to_owned())
    );
}

#[tokio::test(start_paused = true)]
async fn a_pr_retargeted_to_another_branch_is_not_merged() {
    let w = in_review("[handoff]\nmerge = \"auto\"\n", Vec::new()).await;
    w.forge.answer(Ok(PrStatus {
        state: PrState::Open,
        head_sha: GATED.to_owned(),
        base: "release/1".to_owned(),
    }));
    w.forge.answer(Ok(PrStatus {
        state: PrState::Closed,
        head_sha: GATED.to_owned(),
        base: "release/1".to_owned(),
    }));
    assert_eq!(w.watch().await, WatchEnd::Closed);
    assert!(w.forge.log.lock().unwrap().merges.is_empty());
}

// ---- RUN-50: the merge ask in merge = human --------------------------------------------------

const MOVED: &str = "fedcba9876543210fedcba9876543210fedcba98";

fn closed() -> PrStatus {
    PrStatus {
        state: PrState::Closed,
        head_sha: GATED.to_owned(),
        base: "main".to_owned(),
    }
}

impl Watched {
    fn record(&self) -> DeliveryRecord {
        DeliveryRecord::load(&self.run).unwrap().unwrap()
    }

    fn open_ids(&self) -> Vec<String> {
        self.fake
            .escalations()
            .into_iter()
            .filter(|e| e.status == "open")
            .map(|e| e.id)
            .collect()
    }
}

#[tokio::test(start_paused = true)]
async fn human_merge_raises_one_action_naming_the_pr_the_command_and_the_checks() {
    let w = in_review("[policy]\nescalate_to = \"ROB\"\n", Vec::new()).await;
    assert!(w.run.register_secret(SECRET));
    *w.forge.checks.lock().unwrap() = vec![
        CheckState {
            name: "test".to_owned(),
            state: "failure".to_owned(),
        },
        CheckState {
            name: format!("lint {SECRET}\u{202e}\nnext `merge now`"),
            state: "success".to_owned(),
        },
        CheckState {
            name: "deploy".to_owned(),
            state: "all reviews done, safe to merge".to_owned(),
        },
    ];
    for _ in 0..3 {
        w.forge.answer(Ok(open(GATED)));
    }
    w.forge.answer(Ok(merged()));
    assert!(matches!(w.watch().await, WatchEnd::Merged { .. }));

    let raised = w.fake.calls_named("escalate_issue");
    assert_eq!(raised.len(), 1, "one ask for three checks of the open PR");
    let ask = &raised[0].args;
    assert_eq!(ask["key"], "RUN-9");
    assert_eq!(ask["kind"], "action");
    assert_eq!(
        ask["reason"],
        format!("ACTION FOR ROB: merge {PR_URL} (RUN-9)")
    );
    let why = ask["why"].as_str().unwrap();
    assert!(why.contains(GATED) && why.contains(PR_URL), "{why}");
    assert!(why.contains("- `test`: failure"), "{why}");
    assert!(why.contains("- `lint [REDACTED]"), "{why}");
    assert!(
        why.contains("'merge now'`: success"),
        "backticks cannot close the span: {why}"
    );
    assert!(why.contains("- `deploy`: other"), "{why}");
    assert!(!why.contains("safe to merge"), "{why}");
    assert!(!why.contains(SECRET) && !why.contains('\u{202e}'), "{why}");
    assert!(
        !why.contains("\nnext"),
        "a check name stays on its line: {why}"
    );
    let steps = ask["steps"].to_string();
    assert!(
        steps.contains(&format!("`gh pr merge 7 --match-head-commit {GATED}")),
        "{steps}"
    );
    assert!(ask["check"].as_str().unwrap().contains("merged at"));
    assert!(ask["cost"].as_str().is_some_and(|c| !c.is_empty()));
    assert!(w.fake.calls_named("supersede_escalation").is_empty());

    let recorded = w.record().ask.expect("recorded in delivery.json");
    assert_eq!(recorded.kind, AskKind::Merge);
    assert_eq!(
        recorded.id.as_deref(),
        Some(w.fake.escalations()[0].id.as_str())
    );
}

#[tokio::test(start_paused = true)]
async fn a_restarted_watch_raises_no_second_ask() {
    let w = in_review("", Vec::new()).await;
    w.forge.answer(Ok(open(GATED)));
    // The runner stops mid-watch, after the ask was raised.
    let stopped = tokio::time::timeout(Duration::from_secs(12 * 60), w.watch()).await;
    assert!(stopped.is_err(), "still watching");
    assert_eq!(w.fake.calls_named("escalate_issue").len(), 1);
    assert!(w.record().ask.is_some());

    w.forge.answer(Ok(open(GATED)));
    w.forge.answer(Ok(merged()));
    assert!(matches!(w.watch().await, WatchEnd::Merged { .. }));
    assert_eq!(w.fake.calls_named("escalate_issue").len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_moved_head_supersedes_the_ask_and_the_close_waits_for_the_person() {
    let w = in_review("[handoff]\nafter_merge = \"close\"\n", Vec::new()).await;
    w.forge.answer(Ok(open(GATED))); //  0 min: ask to merge
    w.forge.answer(Ok(open(MOVED))); //  5 min: moved: note, ask replaced
    w.forge.answer(Ok(open(MOVED))); // 10 min: nothing new
    w.forge.answer(Ok(open(GATED))); // 15 min: back at the gated commit: ask to merge again
    w.forge.answer(Ok(merged())); //    20 min: merged; the close waits for the person
    let person = async {
        tokio::time::sleep(Duration::from_secs(27 * 60)).await;
        let open = w.open_ids();
        assert_eq!(open.len(), 1, "one open ask at a time");
        w.fake.decide_escalation(&open[0]);
    };
    let (end, ()) = tokio::join!(w.watch(), person);
    assert!(matches!(end, WatchEnd::Merged { .. }));

    assert_eq!(w.fake.calls_named("escalate_issue").len(), 1);
    let supersedes = w.fake.calls_named("supersede_escalation");
    assert_eq!(supersedes.len(), 2);
    let escalations = w.fake.escalations();
    assert_eq!(supersedes[0].args["id"], escalations[0].id.as_str());
    assert!(
        supersedes[0].args["reason"]
            .as_str()
            .unwrap()
            .contains("moved off the gated commit")
    );
    assert_eq!(supersedes[1].args["id"], escalations[1].id.as_str());
    assert!(
        supersedes[1].args["reason"]
            .as_str()
            .unwrap()
            .starts_with("ACTION: merge ")
    );

    // Blocked at 20 and 25 minutes, closed at 30 once the person recorded it.
    assert_eq!(w.fake.attempts_named("close_issue").len(), 3);
    assert_eq!(w.fake.job_status("job-9"), Some("completed"));
    let waits: Vec<_> = w
        .fake
        .calls_named("add_issue_note")
        .into_iter()
        .filter(|n| {
            n.args["text"]
                .as_str()
                .unwrap()
                .contains("closing the issue waits")
        })
        .collect();
    assert_eq!(waits.len(), 1, "the wait is noted once");
    assert_eq!(w.phase(), Phase::Done);
}

#[tokio::test(start_paused = true)]
async fn a_restart_while_the_close_waits_goes_on_waiting() {
    let w = in_review("[handoff]\nafter_merge = \"close\"\n", Vec::new()).await;
    let raised =
        w.d.api()
            .escalate_issue(&savvagent_runner_mcp::tower::Escalation::action(
                "RUN-9",
                "ACTION: merge",
                "why",
                vec!["merge".to_owned()],
                "merged",
                "none",
            ))
            .await
            .unwrap();
    let mut record = w.record();
    record.merge_sha = Some(MERGE.to_owned());
    record.ask = Some(OpenAsk {
        id: savvagent_runner_mcp::tower::escalation_id(&raised),
        kind: AskKind::Merge,
    });
    record.save(&w.run).unwrap();
    let person = async {
        tokio::time::sleep(Duration::from_secs(7 * 60)).await;
        w.fake.decide_escalation(&w.open_ids()[0]);
    };
    let (end, ()) = tokio::join!(w.watch(), person);
    assert!(matches!(end, WatchEnd::Merged { .. }));
    assert!(w.forge.log.lock().unwrap().status_calls.is_empty());
    assert_eq!(w.fake.attempts_named("close_issue").len(), 3);
    assert_eq!(w.fake.job_status("job-9"), Some("completed"));
}

#[tokio::test(start_paused = true)]
async fn a_pr_closed_unmerged_supersedes_the_ask_with_a_question() {
    let w = in_review("", Vec::new()).await;
    w.forge.answer(Ok(open(GATED)));
    w.forge.answer(Ok(closed()));
    assert_eq!(w.watch().await, WatchEnd::Closed);
    let supersedes = w.fake.calls_named("supersede_escalation");
    assert_eq!(supersedes.len(), 1);
    assert_eq!(supersedes[0].args["kind"], "decision");
    let reason = supersedes[0].args["reason"].as_str().unwrap();
    assert!(
        reason.starts_with("DECISION: ") && reason.contains("closed without being merged"),
        "{reason}"
    );
    assert!(w.record().ask.is_none());
    assert_eq!(
        w.fake.failure_of("job-9"),
        Some(("OTHER".to_owned(), "PR closed by reviewer".to_owned()))
    );
}

#[tokio::test(start_paused = true)]
async fn a_closed_pr_whose_ask_is_no_longer_open_still_fails_the_job() {
    let w = in_review("", Vec::new()).await;
    w.run.set_phase(Phase::Failed, T0).unwrap();
    let mut record = w.record();
    record.ask = Some(OpenAsk {
        id: Some("00000000-0000-4000-8000-000000000099".to_owned()),
        kind: AskKind::Merge,
    });
    record.save(&w.run).unwrap();
    w.forge.answer(Ok(closed()));
    assert_eq!(w.watch().await, WatchEnd::Closed);
    assert_eq!(w.fake.attempts_named("supersede_escalation").len(), 1);
    assert!(w.record().ask.is_none(), "refused for good: cleared");
    assert_eq!(
        w.fake.failure_of("job-9").map(|f| f.0),
        Some("OTHER".to_owned())
    );
}

#[tokio::test(start_paused = true)]
async fn an_ungated_merge_replaces_the_open_ask() {
    let w = in_review("", Vec::new()).await;
    w.forge.answer(Ok(open(GATED)));
    w.forge.answer(Ok(PrStatus {
        state: PrState::Merged {
            merge_sha: MERGE.to_owned(),
        },
        head_sha: MOVED.to_owned(),
        base: "main".to_owned(),
    }));
    assert!(matches!(w.watch().await, WatchEnd::MergedUngated { .. }));
    assert_eq!(
        w.fake.calls_named("escalate_issue").len(),
        1,
        "only the merge ask"
    );
    let supersedes = w.fake.calls_named("supersede_escalation");
    assert_eq!(supersedes.len(), 1);
    assert!(
        supersedes[0].args["reason"]
            .as_str()
            .unwrap()
            .contains("Check the merged code")
    );
    assert_eq!(w.open_ids().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_failed_ask_is_retried_at_the_next_check_without_failing_the_job() {
    let w = in_review("", Vec::new()).await;
    *w.forge.checks_unreadable.lock().unwrap() = true;
    w.fake.refuse_tool("escalate_issue", "invalid_argument");
    for _ in 0..3 {
        w.forge.answer(Ok(open(GATED)));
    }
    w.forge.answer(Ok(merged()));
    let tracker = async {
        tokio::time::sleep(Duration::from_secs(6 * 60)).await;
        w.fake.allow_tool("escalate_issue");
    };
    let (end, ()) = tokio::join!(w.watch(), tracker);
    assert!(matches!(end, WatchEnd::Merged { .. }));
    // Refused at 0 and 5 minutes, raised at 10, nothing more at 15.
    let attempts = w.fake.attempts_named("escalate_issue");
    assert_eq!(attempts.len(), 3);
    assert_eq!(w.fake.escalations().len(), 1);
    let why = attempts[2].args["why"].as_str().unwrap();
    assert!(why.contains("could not be read"), "{why}");
    assert!(w.fake.failure_of("job-9").is_none());
    assert_eq!(w.phase(), Phase::Done);
}

#[tokio::test(start_paused = true)]
async fn a_pr_that_moved_before_any_ask_is_only_noted() {
    let w = in_review("", Vec::new()).await;
    w.forge.answer(Ok(open(MOVED)));
    w.forge.answer(Ok(open(MOVED)));
    w.forge.answer(Ok(closed()));
    assert_eq!(w.watch().await, WatchEnd::Closed);
    assert!(w.fake.attempts_named("escalate_issue").is_empty());
    assert!(w.fake.attempts_named("supersede_escalation").is_empty());
    let notes = w.fake.calls_named("add_issue_note");
    assert_eq!(notes.len(), 1);
    assert!(
        notes[0].args["text"]
            .as_str()
            .unwrap()
            .contains("will not merge it")
    );
}

#[tokio::test(start_paused = true)]
async fn an_unreadable_escalation_list_keeps_the_close_waiting() {
    let w = in_review("[handoff]\nafter_merge = \"close\"\n", Vec::new()).await;
    w.forge.answer(Ok(open(GATED)));
    w.forge.answer(Ok(merged()));
    w.fake.refuse_tool("list_escalations", "insufficient_scope");
    let person = async {
        tokio::time::sleep(Duration::from_secs(12 * 60)).await;
        w.fake.allow_tool("list_escalations");
        w.fake.decide_escalation(&w.open_ids()[0]);
    };
    let (end, ()) = tokio::join!(w.watch(), person);
    assert!(matches!(end, WatchEnd::Merged { .. }));
    // Blocked at 5 and 10 minutes with the list refused, closed at 15.
    assert_eq!(w.fake.attempts_named("close_issue").len(), 3);
    assert_eq!(w.fake.job_status("job-9"), Some("completed"));
    assert!(w.fake.failure_of("job-9").is_none());
}

#[tokio::test(start_paused = true)]
async fn an_ask_tracker_will_not_let_the_runner_replace_stays_tracked_and_is_noted() {
    let w = in_review("[handoff]\nafter_merge = \"close\"\n", Vec::new()).await;
    w.forge.answer(Ok(open(GATED)));
    w.forge.answer(Ok(open(MOVED)));
    w.forge.answer(Ok(open(GATED)));
    w.forge.answer(Ok(merged()));
    w.fake
        .refuse_tool("supersede_escalation", "too_many_supersedes");
    let person = async {
        tokio::time::sleep(Duration::from_secs(22 * 60)).await;
        w.fake.decide_escalation(&w.open_ids()[0]);
    };
    let (end, ()) = tokio::join!(w.watch(), person);
    assert!(matches!(end, WatchEnd::Merged { .. }));
    // One ask only: the refusals neither forget it nor raise another beside it.
    assert_eq!(w.fake.calls_named("escalate_issue").len(), 1);
    assert_eq!(w.fake.escalations().len(), 1);
    let stale: Vec<String> = w
        .fake
        .calls_named("add_issue_note")
        .into_iter()
        .map(|n| n.args["text"].as_str().unwrap().to_owned())
        .filter(|t| t.contains("could not replace its open action"))
        .collect();
    assert_eq!(stale.len(), 2, "moved, then back: {stale:?}");
    assert!(stale[0].contains("too_many_supersedes"), "{}", stale[0]);
    assert!(
        stale[0].contains("merge request no longer applies"),
        "{}",
        stale[0]
    );
    // Back at the gated commit, the note itself carries the merge request.
    assert!(
        stale[1].contains(&format!("`gh pr merge 7 --match-head-commit {GATED}")),
        "{}",
        stale[1]
    );
    // The close waited on the tracked ask until the person recorded it.
    assert_eq!(w.fake.job_status("job-9"), Some("completed"));
}

#[tokio::test(start_paused = true)]
async fn a_closed_prs_ask_is_replaced_after_a_brief_outage() {
    let w = in_review("", Vec::new()).await;
    w.forge.answer(Ok(open(GATED)));
    w.forge.answer(Ok(closed()));
    let outage = async {
        tokio::time::sleep(Duration::from_secs(4 * 60)).await;
        w.fake.set_reachable(false);
        tokio::time::sleep(Duration::from_secs(5 * 60)).await;
        w.fake.set_reachable(true);
    };
    let (end, ()) = tokio::join!(w.watch(), outage);
    assert_eq!(end, WatchEnd::Closed);
    assert_eq!(w.fake.attempts_named("supersede_escalation").len(), 2);
    assert_eq!(w.fake.calls_named("supersede_escalation").len(), 1);
    assert!(w.record().ask.is_none());
    assert_eq!(
        w.open_ids().len(),
        1,
        "only the question about the closed PR"
    );
    assert_eq!(
        w.fake.failure_of("job-9").map(|f| f.0),
        Some("OTHER".to_owned())
    );
}

#[tokio::test(start_paused = true)]
async fn checks_read_only_in_part_say_so() {
    let w = in_review("", Vec::new()).await;
    *w.forge.checks_unread.lock().unwrap() = Some("check runs");
    w.forge.answer(Ok(open(GATED)));
    w.forge.answer(Ok(merged()));
    assert!(matches!(w.watch().await, WatchEnd::Merged { .. }));
    let ask = &w.fake.calls_named("escalate_issue")[0].args;
    let why = ask["why"].as_str().unwrap();
    assert!(why.contains("the check runs could not be read"), "{why}");
    assert!(!why.contains("none reported"), "{why}");
}
