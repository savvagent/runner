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
