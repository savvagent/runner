//! The detectors, the ledger and the Tracker notes on their own (AC-1, AC-3).

#![allow(clippy::unwrap_used)]

use std::time::Duration;

use savvagent_runner_config::{BudgetConfig, PolicyConfig, ScopeConfig};
use savvagent_runner_supervisor::detect::{
    BudgetDetector, BudgetHit, LoopDetector, LoopHit, Rule, ScopePolicy, StallDetector,
};
use savvagent_runner_supervisor::{
    Counter, Detector, EscalationReason, Exhausted, Ledger, RepoPath, TrackerNote,
};
use time::OffsetDateTime;
use time::macros::datetime;

const T0: OffsetDateTime = datetime!(2026-12-10 12:00 UTC);
const MIN: Duration = Duration::from_secs(60);

fn path(p: &str) -> RepoPath {
    RepoPath::parse(p).unwrap()
}

// ---- stall ----

#[test]
fn stall_fires_at_the_limit_and_not_before() {
    let stall = StallDetector::new(15 * MIN, T0);
    assert_eq!(stall.check(T0 + 15 * MIN - Duration::from_secs(1)), None);
    assert_eq!(stall.check(T0 + 15 * MIN), Some(15 * MIN));
    assert_eq!(stall.deadline(), T0 + 15 * MIN);
}

#[test]
fn a_tool_call_restarts_the_stall_clock() {
    let mut stall = StallDetector::new(15 * MIN, T0);
    stall.progress(T0 + 10 * MIN);
    assert_eq!(stall.check(T0 + 24 * MIN), None);
    assert!(stall.check(T0 + 25 * MIN).is_some());
}

#[test]
fn only_a_changed_fingerprint_is_progress() {
    let mut stall = StallDetector::new(15 * MIN, T0);
    // The first fingerprint is the reference, not progress.
    assert!(!stall.observe_fingerprint([1; 32], T0 + 5 * MIN));
    assert!(!stall.observe_fingerprint([1; 32], T0 + 10 * MIN));
    assert!(stall.check(T0 + 15 * MIN).is_some());
    assert!(stall.observe_fingerprint([2; 32], T0 + 14 * MIN));
    assert_eq!(stall.check(T0 + 28 * MIN), None);
    assert!(stall.check(T0 + 29 * MIN).is_some());
}

// ---- loop ----

#[test]
fn the_same_call_three_times_in_twenty_is_a_loop() {
    let mut loops = LoopDetector::new();
    assert_eq!(loops.observe_call("Bash", [7; 32]), None);
    for i in 0..10u8 {
        assert_eq!(loops.observe_call("Read", [i; 32]), None);
    }
    assert_eq!(loops.observe_call("Bash", [7; 32]), None);
    assert_eq!(
        loops.observe_call("Bash", [7; 32]),
        Some(LoopHit::RepeatedCall {
            tool: "Bash".into(),
            count: 3
        })
    );
}

#[test]
fn repeats_spread_wider_than_the_window_are_not_a_loop() {
    let mut loops = LoopDetector::new();
    for _ in 0..3 {
        assert_eq!(loops.observe_call("Bash", [7; 32]), None);
        // 19 other calls: the next repeat is 20 calls later, outside the window of 20.
        for i in 0..19u8 {
            assert_eq!(loops.observe_call("Read", [i; 32]), None);
        }
    }
}

#[test]
fn the_same_tool_with_different_input_is_not_a_loop() {
    let mut loops = LoopDetector::new();
    for i in 0..20u8 {
        assert_eq!(loops.observe_call("Bash", [i; 32]), None);
    }
    // And a different tool with the same digest isn't the same call either.
    assert_eq!(loops.observe_call("Edit", [0; 32]), None);
    assert_eq!(loops.observe_call("Write", [0; 32]), None);
}

#[test]
fn clearing_calls_forgets_the_window() {
    let mut loops = LoopDetector::new();
    loops.observe_call("Bash", [7; 32]);
    loops.observe_call("Bash", [7; 32]);
    loops.clear_calls();
    assert_eq!(loops.observe_call("Bash", [7; 32]), None);
}

#[test]
fn a_test_failing_three_times_across_edits_is_a_loop() {
    let mut loops = LoopDetector::new();
    let failing = vec!["crate::t::b".to_owned(), "crate::t::a".to_owned()];
    assert_eq!(loops.observe_gate_failures(&failing), None);
    loops.observe_edit();
    assert_eq!(loops.observe_gate_failures(&failing), None);
    // No edit since: the same failure doesn't count again.
    assert_eq!(loops.observe_gate_failures(&failing), None);
    loops.observe_edit();
    assert_eq!(
        loops.observe_gate_failures(&failing),
        Some(LoopHit::RepeatedFailingTest {
            test: "crate::t::a".into()
        })
    );
}

#[test]
fn a_test_that_passes_in_between_starts_over() {
    let mut loops = LoopDetector::new();
    let failing = vec!["t".to_owned()];
    loops.observe_gate_failures(&failing);
    loops.observe_edit();
    loops.observe_gate_failures(&failing);
    loops.observe_edit();
    loops.observe_gate_failures(&[]);
    loops.observe_edit();
    assert_eq!(loops.observe_gate_failures(&failing), None);
}

// ---- scope ----

fn policy(allow: &[&str], deny: &[&str], immutable: &[&str]) -> ScopePolicy {
    let owned = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect();
    ScopePolicy::new(&ScopeConfig {
        allow: owned(allow),
        deny: owned(deny),
        immutable: owned(immutable),
    })
    .unwrap()
}

fn check(policy: &ScopePolicy, p: &str, at_base: bool) -> Option<Rule> {
    policy
        .check(&path(p), || Ok::<_, std::convert::Infallible>(at_base))
        .unwrap()
}

#[test]
fn scope_allow() {
    let p = policy(&["crates/**", "docs/**"], &[], &[]);
    assert_eq!(check(&p, "crates/a/src/lib.rs", false), None);
    assert_eq!(check(&p, "docs/x.md", false), None);
    assert_eq!(check(&p, "README.md", false), Some(Rule::OutsideAllow));
    assert_eq!(check(&p, "cratesx/a.rs", false), Some(Rule::OutsideAllow));
}

#[test]
fn the_root_report_is_never_out_of_scope_but_nothing_else_named_like_it_is_exempt() {
    let p = policy(&["crates/**"], &["*.json"], &[]);
    assert_eq!(check(&p, "report.json", false), None);
    assert_eq!(p.check_ignored(&path("report.json")), None);
    assert_eq!(check(&p, "sub/report.json", false), Some(Rule::Denied));
    assert_eq!(
        check(&p, "report.json/inner", false),
        Some(Rule::OutsideAllow)
    );
    assert_eq!(
        p.check(&RepoPath::parse("report.json/").unwrap(), || Ok::<
            _,
            std::convert::Infallible,
        >(
            false
        ))
        .unwrap(),
        Some(Rule::NestedRepo)
    );
}

#[test]
fn scope_deny_wins_over_allow() {
    let p = policy(&["**"], &[".github/**", "*.pem"], &[]);
    assert_eq!(
        check(&p, ".github/workflows/ci.yml", false),
        Some(Rule::Denied)
    );
    // A pattern without `/` matches at any depth, as in gitignore.
    assert_eq!(check(&p, "deep/dir/key.pem", false), Some(Rule::Denied));
    assert_eq!(check(&p, "key.pem", false), Some(Rule::Denied));
    assert_eq!(check(&p, "src/main.rs", false), None);
}

#[test]
fn scope_single_star_stays_in_one_directory() {
    let p = policy(&["**"], &[], &["crates/*/migrations/*.sql"]);
    assert_eq!(
        check(&p, "crates/db/migrations/0001.sql", true),
        Some(Rule::Immutable)
    );
    assert_eq!(check(&p, "crates/db/x/migrations/0001.sql", true), None);
}

#[test]
fn scope_immutable_only_for_files_at_the_base() {
    let p = policy(&["**"], &[], &["migrations/*.sql"]);
    assert_eq!(
        check(&p, "migrations/0001.sql", true),
        Some(Rule::Immutable)
    );
    // A new migration doesn't exist at the base: allowed.
    assert_eq!(check(&p, "migrations/0002.sql", false), None);
}

#[test]
fn scope_immutable_asks_the_base_only_when_it_matters() {
    let p = policy(&["**"], &[], &["migrations/*.sql"]);
    let asked = std::cell::Cell::new(false);
    let rule = p
        .check(&path("src/lib.rs"), || {
            asked.set(true);
            Ok::<_, std::convert::Infallible>(true)
        })
        .unwrap();
    assert_eq!(rule, None);
    assert!(!asked.get());
}

#[test]
fn scope_built_in_rules_apply_whatever_the_config_says() {
    let p = policy(&["**"], &[], &[]);
    assert_eq!(
        check(&p, ".savvagent/runner.toml", false),
        Some(Rule::BuiltIn)
    );
    assert_eq!(check(&p, ".git", false), Some(Rule::BuiltIn));
    assert_eq!(check(&p, "sub/.git/config", false), Some(Rule::NestedRepo));
    assert_eq!(check(&p, "src/.git", false), Some(Rule::NestedRepo));
    assert_eq!(check(&p, "vendor/repo/", false), Some(Rule::NestedRepo));
    assert_eq!(check(&p, "a/.gitignore", false), None);
}

#[test]
fn the_default_scope_denies_ci_and_runner_config() {
    let p = ScopePolicy::new(&ScopeConfig::default()).unwrap();
    assert_eq!(
        p.check(&path(".github/workflows/ci.yml"), || Ok::<_, ()>(true))
            .unwrap(),
        Some(Rule::Denied)
    );
    assert_eq!(
        p.check(&path("src/lib.rs"), || Ok::<_, ()>(true)).unwrap(),
        None
    );
}

// ---- budget ----

#[test]
fn budget_cost_over_the_cap() {
    let budget = BudgetDetector::new(Some(15.0), 90 * MIN);
    assert_eq!(budget.check(15.0, T0, T0 + MIN), None);
    assert_eq!(
        budget.check(15.01, T0, T0 + MIN),
        Some(BudgetHit::Cost {
            spent_usd: 15.01,
            cap_usd: 15.0
        })
    );
}

#[test]
fn budget_without_a_cost_cap_only_checks_the_clock() {
    let budget = BudgetDetector::new(None, 90 * MIN);
    assert_eq!(budget.check(1e9, T0, T0 + MIN), None);
}

#[test]
fn budget_wall_clock() {
    let budget = BudgetDetector::new(Some(15.0), 90 * MIN);
    assert_eq!(budget.check(0.0, T0, T0 + 89 * MIN), None);
    assert_eq!(
        budget.check(0.0, T0, T0 + 90 * MIN),
        Some(BudgetHit::WallClock {
            elapsed: 90 * MIN,
            cap: 90 * MIN
        })
    );
    assert_eq!(budget.deadline(T0), T0 + 90 * MIN);
}

// ---- ledger ----

fn ledger(retries: u32, max_resumes: u32, so_far: u32) -> Ledger {
    let policy = PolicyConfig {
        retries,
        max_resumes,
        ..PolicyConfig::default()
    };
    Ledger::new(&policy, &BudgetConfig::default(), T0, so_far)
}

#[test]
fn retries_and_resumes_are_counted_separately() {
    let mut l = ledger(2, 3, 0);
    assert_eq!(l.take_resume(), Ok(1));
    assert_eq!(l.take_resume(), Ok(2));
    assert_eq!(l.retries_used(), 0);
    assert_eq!(l.take_retry(), Ok(1));
    assert_eq!(l.resumes_used(), 2);
    assert_eq!(l.take_retry(), Ok(2));
    assert_eq!(
        l.take_retry(),
        Err(Exhausted {
            kind: Counter::Retries,
            cap: 2
        })
    );
    assert_eq!(l.take_resume(), Ok(3));
    assert_eq!(
        l.take_resume(),
        Err(Exhausted {
            kind: Counter::Resumes,
            cap: 3
        })
    );
}

#[test]
fn zero_caps_exhaust_at_once() {
    let mut l = ledger(0, 0, 0);
    assert!(l.take_retry().is_err());
    assert!(l.take_resume().is_err());
}

#[test]
fn a_ledger_continues_from_the_stores_retry_count() {
    let mut l = ledger(2, 3, 1);
    assert_eq!(l.take_retry(), Ok(2));
    assert!(l.take_retry().is_err());
}

#[test]
fn ledger_cost_and_remaining_budget() {
    let policy = PolicyConfig {
        max_job_minutes: 90,
        ..PolicyConfig::default()
    };
    let budget = BudgetConfig {
        per_job_usd: Some(10.0),
        ..BudgetConfig::default()
    };
    let mut l = Ledger::new(&policy, &budget, T0, 0);
    assert!(l.add_cost(4.0));
    assert!(!l.add_cost(f64::NAN));
    assert!(!l.add_cost(-1.0));
    assert_eq!(l.cost_usd(), 4.0);
    assert_eq!(l.remaining_usd(), Some(6.0));
    assert_eq!(l.remaining_time(T0 + 30 * MIN), 60 * MIN);
    assert_eq!(l.remaining_time(T0 + 100 * MIN), Duration::ZERO);
}

// ---- notes ----

#[test]
fn notes_are_the_runners_words() {
    assert_eq!(
        TrackerNote::retry(Detector::Stall, 1).as_str(),
        "runner: the stall detector stopped the agent; retrying (attempt 1)"
    );
    assert_eq!(
        TrackerNote::escalated(EscalationReason::Exhausted(Exhausted {
            kind: Counter::Resumes,
            cap: 3
        }))
        .as_str(),
        "runner: escalated: resumes exhausted (3 allowed)"
    );
    assert_eq!(
        TrackerNote::escalated(EscalationReason::Budget(BudgetHit::Cost {
            spent_usd: 15.5,
            cap_usd: 15.0
        }))
        .as_str(),
        "runner: escalated: budget exceeded: spent $15.50 of $15.00"
    );
}
