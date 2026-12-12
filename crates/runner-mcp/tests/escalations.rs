//! RUN-53: the two shapes of escalation Tracker accepts (SVC-227), and the fake Tower refusing
//! every other one, exactly as Tracker does.

use savvagent_runner_mcp::testkit::escalation_accepted;
use savvagent_runner_mcp::tower::Escalation;
use serde_json::{Value, json};

fn action() -> Escalation {
    Escalation::action(
        "RUN-1",
        "ACTION: Check the branch",
        "because",
        vec!["look".to_owned()],
        "it is fine",
        "five minutes",
    )
}

fn decision() -> Escalation {
    Escalation::decision(
        "RUN-1",
        "DECISION: which?",
        vec!["One".to_owned(), "Two".to_owned()],
    )
}

fn wire(e: &Escalation) -> Value {
    json!(e)
}

#[test]
fn the_two_shapes_serialize_to_what_tracker_takes() {
    assert_eq!(
        wire(&decision()),
        json!({"kind": "decision", "key": "RUN-1", "reason": "DECISION: which?",
               "options": ["One", "Two"]})
    );
    assert_eq!(
        wire(&action()),
        json!({"kind": "action", "key": "RUN-1", "reason": "ACTION: Check the branch",
               "why": "because", "steps": ["look"], "check": "it is fine",
               "cost": "five minutes"})
    );
    assert!(escalation_accepted(&wire(&decision())));
    assert!(escalation_accepted(&wire(&action())));
    // A yes/no decision has no options.
    assert!(escalation_accepted(&wire(&Escalation::decision(
        "RUN-1",
        "DECISION: ok?",
        Vec::new()
    ))));
}

#[test]
fn a_decision_with_any_action_field_is_refused() {
    for field in ["why", "steps", "check", "cost"] {
        let mut args = wire(&decision());
        args[field] = if field == "steps" {
            json!(["x"])
        } else {
            json!("x")
        };
        assert!(!escalation_accepted(&args), "{field}: {args}");
    }
}

#[test]
fn an_action_missing_any_field_or_with_options_is_refused() {
    for field in ["why", "steps", "check", "cost"] {
        let mut args = wire(&action());
        args.as_object_mut().expect("an object").remove(field);
        assert!(!escalation_accepted(&args), "missing {field}");
        args[field] = if field == "steps" {
            json!([])
        } else {
            json!("  ")
        };
        assert!(!escalation_accepted(&args), "empty {field}");
    }
    let mut args = wire(&action());
    args["options"] = json!(["a", "b"]);
    assert!(!escalation_accepted(&args));
}

#[test]
fn the_option_and_title_bounds_are_tracker_s() {
    let with = |options: Vec<String>| wire(&Escalation::decision("RUN-1", "DECISION: x", options));
    assert!(!escalation_accepted(&with(vec!["only one".to_owned()])));
    assert!(!escalation_accepted(&with(vec![
        "same".to_owned(),
        "SAME".to_owned()
    ])));
    assert!(!escalation_accepted(&with(
        (0..6).map(|i| format!("o{i}")).collect()
    )));
    assert!(!escalation_accepted(&with(vec![
        "a".repeat(81),
        "b".to_owned()
    ])));
    let mut args = wire(&action());
    args["reason"] = json!("t".repeat(201));
    assert!(!escalation_accepted(&args));
    args["reason"] = json!("two\nlines");
    assert!(!escalation_accepted(&args));
}

#[test]
fn an_action_title_is_cut_to_one_line_of_at_most_200_characters() {
    let e = Escalation::action(
        "RUN-1",
        format!("ACTION: {}\nmore", "long ".repeat(100)),
        "why",
        vec!["step".to_owned()],
        "check",
        "cost",
    );
    assert!(e.reason().chars().count() <= 200);
    assert!(!e.reason().contains('\n'));
    assert!(escalation_accepted(&wire(&e)));
}

#[test]
fn steps_and_a_decision_reason_are_cut_to_trackers_totals() {
    let steps: Vec<String> = (0..40).map(|_| "\u{1f600}".repeat(900)).collect();
    let e = Escalation::action("RUN-1", "ACTION: x", "why", steps, "check", "cost");
    assert!(escalation_accepted(&wire(&e)));
    assert!(e.steps().is_some_and(|s| s.len() <= 30));
    let d = Escalation::decision("RUN-1", "r".repeat(40_000), Vec::new());
    assert!(escalation_accepted(&wire(&d)));
}

#[test]
fn control_and_hidden_characters_are_refused() {
    let mut args = wire(&action());
    args["reason"] = json!("tab\rtitle");
    assert!(!escalation_accepted(&args));
    let mut args = wire(&action());
    args["why"] =
        json!("soft\u{ad}hyphen is not hidden in why? it is a format char only in titles");
    // `why` is free text: only control characters are refused there.
    assert!(escalation_accepted(&args));
    args["why"] = json!("bell\u{7}");
    assert!(!escalation_accepted(&args));
    let args = wire(&Escalation::decision(
        "RUN-1",
        "d",
        vec!["a\u{ad}b".to_owned(), "c".to_owned()],
    ));
    assert!(!escalation_accepted(&args));
}

/// RUN-50: an escalation's id is read from Tracker's answer only when it is a UUID.
#[test]
fn an_escalation_id_is_read_only_when_it_is_a_uuid() {
    use savvagent_runner_mcp::tower::escalation_id;
    let id = "a70cfb9e-98ce-49c9-b126-c7d45f1e195f";
    assert_eq!(
        escalation_id(&json!({"escalation": {"id": id}})).as_deref(),
        Some(id)
    );
    assert_eq!(
        escalation_id(&json!({"escalation": {"id": id.to_uppercase()}})).as_deref(),
        Some(id)
    );
    for bad in [
        json!({"escalation": {"id": "../../etc"}}),
        json!({"escalation": {"id": "a70cfb9e-98ce-49c9-b126-c7d45f1e195"}}),
        json!({"escalation": {"id": "a70cfb9e_98ce-49c9-b126-c7d45f1e195f"}}),
        json!({"escalation": {"id": 7}}),
        json!({"ok": true}),
    ] {
        assert_eq!(escalation_id(&bad), None, "{bad}");
    }
}

/// RUN-50: the runner supersedes and lists escalations, and an open one blocks the close, as
/// Tracker does.
#[tokio::test(start_paused = true)]
async fn escalations_are_superseded_listed_and_block_the_close() {
    use savvagent_run_store::RunStore;
    use savvagent_runner_mcp::state::StateDir;
    use savvagent_runner_mcp::testkit::FakeTower;
    use savvagent_runner_mcp::tower::escalation_id;
    use savvagent_runner_mcp::{DispatchConfig, Dispatcher, HandOff, McpClient, TowerApi};
    use std::sync::Arc;

    let fake = FakeTower::new();
    fake.add_job("job-1", "RUN-1", "runner");
    let tmp = tempfile::tempdir().expect("tempdir");
    let api = Arc::new(TowerApi::new(McpClient::new(fake.transport())));
    let d = Dispatcher::start(
        Arc::clone(&api),
        DispatchConfig {
            repos: vec!["runner".into()],
            slots: 1,
            host: "host-a".into(),
            name_prefix: "runner".into(),
        },
        StateDir::open(tmp.path().join("state")).expect("state"),
        RunStore::open(tmp.path().join("runs")),
    )
    .await
    .expect("dispatcher starts");
    let _handle = d.next_claim(1).await.expect("claims");

    let first = escalation_id(&api.escalate_issue(&action()).await.expect("raised")).expect("id");
    assert_eq!(
        api.open_escalation_ids("RUN-1").await.expect("listed"),
        vec![first.clone()]
    );

    let answer = api
        .supersede_escalation(&first, &decision())
        .await
        .expect("superseded");
    let second = escalation_id(&answer).expect("new id");
    assert_ne!(first, second);
    assert_eq!(answer["superseded"]["id"], first.as_str());
    let call = &fake.calls_named("supersede_escalation")[0].args;
    assert_eq!(call["id"], first.as_str());
    assert!(call.get("key").is_none(), "{call}");
    assert_eq!(
        api.open_escalation_ids("RUN-1").await.expect("listed"),
        vec![second.clone()]
    );
    // The old one is closed: superseding it again is refused.
    let refused = api
        .supersede_escalation(&first, &action())
        .await
        .expect_err("refused");
    assert_eq!(refused.kind(), Some("escalation_decided"));

    // Open, it blocks the close; decided, the close goes through.
    let blocked = d
        .hand_off("job-1", "RUN-1", HandOff::Close)
        .await
        .expect_err("refused");
    assert!(blocked.to_string().contains("close_blocked"), "{blocked}");
    assert!(
        d.claim("job-1").is_some(),
        "a blocked close keeps the claim"
    );
    fake.decide_escalation(&second);
    assert!(
        api.open_escalation_ids("RUN-1")
            .await
            .expect("listed")
            .is_empty()
    );
    d.hand_off("job-1", "RUN-1", HandOff::Close)
        .await
        .expect("closed");
    assert_eq!(fake.job_status("job-1"), Some("completed"));
}
