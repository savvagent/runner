//! The run store (RUN-3 AC-2 and the token guardrail).

use std::ffi::OsStr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use savvagent_run_store::{Phase, RunStore, StoreError};
use serde_json::json;
use time::OffsetDateTime;
use time::macros::datetime;

const T0: OffsetDateTime = datetime!(2026-12-10 17:40:00 UTC);

fn at(minutes: i64) -> OffsetDateTime {
    T0 + time::Duration::minutes(minutes)
}

fn store() -> (tempfile::TempDir, RunStore) {
    let dir = tempfile::tempdir().expect("temp dir");
    let store = RunStore::open(dir.path().join("savvagent-runner").join("runs"));
    (dir, store)
}

fn mode(path: &Path) -> u32 {
    std::fs::symlink_metadata(path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777
}

fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir).expect("read dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            files.extend(files_under(&path));
        } else {
            files.push(path);
        }
    }
    files.sort();
    files
}

fn summary_json(dir: &Path) -> serde_json::Value {
    let bytes = std::fs::read(dir.join("summary.json")).expect("summary.json");
    serde_json::from_slice(&bytes).expect("summary.json is JSON")
}

#[test]
fn run_dir_is_0700_and_files_0600() {
    let (_tmp, store) = store();
    let run = store.create_run("job-1", "RUN-3", at(0)).expect("created");
    run.write_contract("contract").expect("contract");
    run.write_report(b"{}").expect("report");
    run.write_baseline(b"{}").expect("baseline");
    run.write_gate_output("quick", b"ok").expect("gate output");
    run.append_event(&json!({"type": "text"})).expect("event");
    run.set_phase(Phase::Preparing, at(1)).expect("phase");

    assert_eq!(mode(store.root()), 0o700, "runs/");
    assert_eq!(mode(run.dir()), 0o700, "runs/<job>/");
    let files = files_under(run.dir());
    let names: Vec<_> = files
        .iter()
        .map(|p| p.file_name().expect("name").to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        names,
        [
            "baseline.json",
            "contract.md",
            "events.jsonl",
            "gate-quick.log",
            "report.json",
            "summary.json"
        ]
    );
    for file in &files {
        assert_eq!(mode(file), 0o600, "{}", file.display());
    }
}

#[test]
fn an_existing_loose_root_is_tightened() {
    let (_tmp, store) = store();
    std::fs::create_dir_all(store.root()).expect("mkdir");
    std::fs::set_permissions(store.root(), std::fs::Permissions::from_mode(0o755)).expect("chmod");
    store.create_run("job-1", "RUN-3", at(0)).expect("created");
    assert_eq!(mode(store.root()), 0o700);
}

#[test]
fn full_phase_sequence_is_recorded() {
    let (_tmp, store) = store();
    let run = store.create_run("job-7", "RUN-3", at(0)).expect("created");
    let sequence = [
        Phase::Preparing,
        Phase::Working,
        Phase::Verifying,
        Phase::Retrying { attempt: 1 },
        Phase::Verifying,
        Phase::Delivering,
        Phase::InReview,
        Phase::Done,
    ];
    for (i, phase) in sequence.into_iter().enumerate() {
        let minutes = i64::try_from(i).expect("small") + 1;
        run.set_phase(phase, at(minutes)).expect("legal transition");
    }

    let summary = summary_json(run.dir());
    let phases: Vec<String> = summary["timeline"]
        .as_array()
        .expect("timeline")
        .iter()
        .map(|entry| match entry.get("attempt") {
            Some(attempt) => format!("{} {attempt}", entry["phase"].as_str().expect("phase")),
            None => entry["phase"].as_str().expect("phase").to_owned(),
        })
        .collect();
    assert_eq!(
        phases,
        [
            "claimed",
            "preparing",
            "working",
            "verifying",
            "retrying 1",
            "verifying",
            "delivering",
            "in_review",
            "done"
        ]
    );
    assert_eq!(summary["timeline"][0]["at"], "2026-12-10T17:40:00Z");
    assert_eq!(summary["current"], json!({"phase": "done"}));
    assert_eq!(summary["retries"], 1);
    assert_eq!(summary["job"], "job-7");
    assert_eq!(summary["issue"], "RUN-3");
    assert_eq!(summary["schema"], 1);
    assert_eq!(summary["started_at"], "2026-12-10T17:40:00Z");
    assert_eq!(summary["updated_at"], "2026-12-10T17:48:00Z");

    let read = run.summary().expect("reads back");
    assert_eq!(read.current, Phase::Done);
    assert_eq!(read.timeline.len(), 9);
}

#[test]
fn failed_and_escalated_end_a_run() {
    for terminal in [Phase::Failed, Phase::Escalated] {
        let (_tmp, store) = store();
        let run = store.create_run("job-1", "RUN-3", at(0)).expect("created");
        run.set_phase(Phase::Preparing, at(1)).expect("legal");
        run.set_phase(terminal, at(2)).expect("legal");
        let err = run
            .set_phase(Phase::Working, at(3))
            .expect_err("terminal phases end the run");
        assert!(matches!(err, StoreError::IllegalTransition { .. }), "{err}");
    }
}

#[test]
fn resume_then_second_retry_is_accepted() {
    let (_tmp, store) = store();
    let run = store.create_run("job-1", "RUN-3", at(0)).expect("created");
    for phase in [
        Phase::Preparing,
        Phase::Working,
        Phase::Retrying { attempt: 1 },
        Phase::Verifying,
        Phase::Working,
        Phase::Retrying { attempt: 2 },
        Phase::Verifying,
        Phase::Delivering,
        Phase::Retrying { attempt: 3 },
    ] {
        run.set_phase(phase, at(1)).expect("legal transition");
    }
    assert_eq!(run.summary().expect("summary").retries, 3);
}

#[test]
fn illegal_transitions_are_refused() {
    let cases: &[(&[Phase], Phase)] = &[
        (&[], Phase::Working),
        (&[], Phase::Claimed),
        (&[Phase::Preparing], Phase::Verifying),
        (
            &[Phase::Preparing, Phase::Working],
            Phase::Retrying { attempt: 2 },
        ),
        (
            &[Phase::Preparing, Phase::Working],
            Phase::Retrying { attempt: 0 },
        ),
        (
            &[
                Phase::Preparing,
                Phase::Working,
                Phase::Retrying { attempt: 1 },
            ],
            Phase::Working,
        ),
        (
            &[
                Phase::Preparing,
                Phase::Working,
                Phase::Verifying,
                Phase::Delivering,
            ],
            Phase::Done,
        ),
        (
            &[
                Phase::Preparing,
                Phase::Working,
                Phase::Verifying,
                Phase::Delivering,
                Phase::InReview,
            ],
            Phase::Working,
        ),
        (&[Phase::Failed], Phase::Failed),
    ];
    for (before, next) in cases {
        let (_tmp, store) = store();
        let run = store.create_run("job-1", "RUN-3", at(0)).expect("created");
        for phase in *before {
            run.set_phase(*phase, at(1)).expect("setup is legal");
        }
        let err = run
            .set_phase(*next, at(2))
            .expect_err(&format!("{before:?} then {next} is refused"));
        assert!(matches!(err, StoreError::IllegalTransition { .. }), "{err}");
        // A refused transition records nothing.
        assert_eq!(
            run.summary().expect("summary").timeline.len(),
            before.len() + 1
        );
    }
}

#[test]
fn create_run_twice_is_refused() {
    let (_tmp, store) = store();
    store.create_run("job-1", "RUN-3", at(0)).expect("created");
    let err = store
        .create_run("job-1", "RUN-3", at(1))
        .expect_err("refused");
    assert!(matches!(err, StoreError::AlreadyExists(_)), "{err}");
}

#[test]
fn invalid_ids_are_refused() {
    let (_tmp, store) = store();
    let long = "a".repeat(65);
    for job in ["", "../x", "a/b", ".hidden", "-x", "job 1", long.as_str()] {
        let err = store
            .create_run(job, "RUN-3", at(0))
            .expect_err("invalid job id");
        assert!(
            matches!(err, StoreError::InvalidId { .. }),
            "{job:?}: {err}"
        );
        assert!(matches!(store.run(job), Err(StoreError::InvalidId { .. })));
    }
    for issue in ["", "RUN-3/../x", "RUN 3", "RUN-3\n"] {
        let err = store
            .create_run("job-1", issue, at(0))
            .expect_err("invalid issue");
        assert!(
            matches!(err, StoreError::InvalidId { .. }),
            "{issue:?}: {err}"
        );
    }
    store
        .create_run("job-1", "savvagent/runner#12", at(0))
        .expect("a GitHub-style ref is fine");
}

#[test]
fn missing_run_is_not_found() {
    let (_tmp, store) = store();
    assert!(matches!(store.run("job-9"), Err(StoreError::NotFound(_))));
}

#[test]
fn events_are_appended_as_json_lines() {
    let (_tmp, store) = store();
    let run = store.create_run("job-1", "RUN-3", at(0)).expect("created");
    assert!(matches!(run.events(), Err(StoreError::NoEvents(_))));
    run.append_event(&json!({"type": "text", "chars": 12}))
        .expect("event");
    run.append_event(&json!({"type": "exit", "code": 0, "note": "a\nb"}))
        .expect("event");
    let events = String::from_utf8(run.events().expect("events")).expect("utf-8");
    assert_eq!(
        events,
        "{\"chars\":12,\"type\":\"text\"}\n{\"code\":0,\"note\":\"a\\nb\",\"type\":\"exit\"}\n"
    );
}

#[test]
fn symlinked_files_are_refused() {
    let (tmp, store) = store();
    let run = store.create_run("job-1", "RUN-3", at(0)).expect("created");
    let target = tmp.path().join("elsewhere");
    std::fs::write(&target, b"").expect("target");
    std::os::unix::fs::symlink(&target, run.dir().join("events.jsonl")).expect("symlink");
    let err = run.append_event(&json!({})).expect_err("refused");
    assert!(matches!(err, StoreError::NotRegularFile { .. }), "{err}");
    assert_eq!(std::fs::read(&target).expect("target"), b"");
}

#[test]
fn symlinked_run_dir_is_refused() {
    let (tmp, store) = store();
    store.create_run("job-1", "RUN-3", at(0)).expect("created");
    let elsewhere = tmp.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).expect("dir");
    std::os::unix::fs::symlink(&elsewhere, store.root().join("job-2")).expect("symlink");
    assert!(store.run("job-2").is_err());
}

#[test]
fn detector_hits_and_cost_are_recorded() {
    let (_tmp, store) = store();
    let run = store.create_run("job-1", "RUN-3", at(0)).expect("created");
    run.record_detector_hit("stall", "no change for 15 minutes", at(20))
        .expect("hit");
    run.add_cost(1.25, at(21)).expect("cost");
    run.add_cost(0.5, at(22)).expect("cost");
    assert!(run.add_cost(-1.0, at(23)).is_err());
    assert!(run.add_cost(f64::NAN, at(23)).is_err());
    assert!(run.record_detector_hit("Bad Name", "x", at(23)).is_err());
    let summary = run.summary().expect("summary");
    assert_eq!(summary.detector_hits.len(), 1);
    assert_eq!(summary.detector_hits[0].detector, "stall");
    assert_eq!(summary.detector_hits[0].at, at(20));
    assert!((summary.cost_usd - 1.75).abs() < 1e-9);
    assert_eq!(summary.updated_at, at(22));
}

#[test]
fn gate_output_names_are_checked() {
    let (_tmp, store) = store();
    let run = store.create_run("job-1", "RUN-3", at(0)).expect("created");
    for name in ["", "../x", "a/b", "Quick", "a.b"] {
        assert!(
            matches!(
                run.write_gate_output(name, b"x"),
                Err(StoreError::InvalidId { .. })
            ),
            "{name:?}"
        );
    }
}

#[test]
fn tokens_never_reach_any_file() {
    let (_tmp, store) = store();
    let claim = "sav_clm_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_xyz";
    let api_key = "plain-secret-value-1234567890";
    let late = "late-registered-secret-0987654321";
    let shapes = [
        "sav_agt_ZKmQknyKrGon06C6s_Dl9ZN13lyJim7zABCD",
        "sav_lse_4_VgFMpCpYK8gTOywRGs7KItMyVJbhvpjp",
        "sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz012345",
        "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
        "gho_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
        "github_pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz",
    ];
    assert!(store.register_secret(claim));
    assert!(store.register_secret(api_key));
    let run = store.create_run("job-1", "RUN-3", at(0)).expect("created");
    // Registered after the run was opened: still applies to it.
    assert!(store.register_secret(late));

    let mut all = vec![claim, api_key, late];
    all.extend(shapes);
    let text = all.join(" | ");
    run.append_event(&json!({"type": "text", "text": text}))
        .expect("event");
    run.record_detector_hit("loop", &text, at(1)).expect("hit");
    run.write_contract(&text).expect("contract");
    run.write_report(text.as_bytes()).expect("report");
    run.write_baseline(text.as_bytes()).expect("baseline");
    let mut gate = b"\xff\xfe non-utf8 ".to_vec();
    gate.extend_from_slice(text.as_bytes());
    run.write_gate_output("full", &gate).expect("gate");
    run.set_phase(Phase::Preparing, at(2)).expect("phase");

    let files = files_under(run.dir());
    assert_eq!(files.len(), 6);
    for file in &files {
        let bytes = std::fs::read(file).expect("read");
        for token in &all {
            assert!(
                !bytes
                    .windows(token.len())
                    .any(|window| window == token.as_bytes()),
                "{} contains {token}",
                file.display()
            );
        }
        assert!(
            bytes
                .windows(b"[REDACTED]".len())
                .any(|w| w == b"[REDACTED]"),
            "{} was redacted",
            file.display()
        );
    }
    // Redaction keeps the JSON files valid.
    summary_json(run.dir());
    for line in String::from_utf8(run.events().expect("events"))
        .expect("utf-8")
        .lines()
    {
        serde_json::from_str::<serde_json::Value>(line).expect("event line is JSON");
    }
}

#[test]
fn root_resolution_respects_xdg_data_home() {
    let os = |s: &str| Some(OsStr::new(s).to_owned());
    let resolve = |xdg: Option<std::ffi::OsString>, home: Option<std::ffi::OsString>| {
        RunStore::root_from_env(xdg.as_deref(), home.as_deref())
    };
    assert_eq!(
        resolve(os("/data"), os("/home/u")).expect("xdg"),
        PathBuf::from("/data/savvagent-runner/runs")
    );
    assert_eq!(
        resolve(None, os("/home/u")).expect("home"),
        PathBuf::from("/home/u/.local/share/savvagent-runner/runs")
    );
    // A relative or empty XDG_DATA_HOME is ignored, per the XDG base directory spec.
    assert_eq!(
        resolve(os("rel"), os("/home/u")).expect("home"),
        PathBuf::from("/home/u/.local/share/savvagent-runner/runs")
    );
    assert_eq!(
        resolve(os(""), os("/home/u")).expect("home"),
        PathBuf::from("/home/u/.local/share/savvagent-runner/runs")
    );
    assert!(matches!(resolve(None, None), Err(StoreError::NoDataDir)));
    assert!(matches!(
        resolve(None, os("rel")),
        Err(StoreError::NoDataDir)
    ));
}

#[test]
fn list_sorts_by_start_and_puts_unreadable_runs_last() {
    let (_tmp, store) = store();
    assert!(store.list().expect("missing root is empty").is_empty());
    store.create_run("job-2", "RUN-2", at(5)).expect("created");
    store.create_run("job-1", "RUN-1", at(9)).expect("created");
    store.create_run("job-3", "RUN-3", at(5)).expect("created");
    let broken = store.create_run("job-0", "RUN-0", at(0)).expect("created");
    std::fs::write(broken.dir().join("summary.json"), b"{not json").expect("corrupt");
    std::fs::write(store.root().join("stray-file"), b"").expect("stray");

    let listed = store.list().expect("list");
    let jobs: Vec<&str> = listed.iter().map(|(job, _)| job.as_str()).collect();
    assert_eq!(jobs, ["job-2", "job-3", "job-1", "job-0"]);
    assert!(matches!(listed[3].1, Err(StoreError::Corrupt { .. })));
}

#[test]
fn reads_change_nothing() {
    let (_tmp, store) = store();
    let run = store.create_run("job-1", "RUN-3", at(0)).expect("created");
    run.append_event(&json!({})).expect("event");
    std::fs::set_permissions(run.dir(), std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let summary = run.dir().join("summary.json");
    std::fs::set_permissions(&summary, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    let before = std::fs::read(&summary).expect("read");

    let reopened = store.run("job-1").expect("opens");
    reopened.summary().expect("summary");
    reopened.events().expect("events");
    store.list().expect("list");

    assert_eq!(mode(run.dir()), 0o755);
    assert_eq!(mode(&summary), 0o644);
    assert_eq!(std::fs::read(&summary).expect("read"), before);
}

#[test]
fn a_corrupt_summary_does_not_echo_its_contents() {
    let (_tmp, store) = store();
    let run = store.create_run("job-1", "RUN-3", at(0)).expect("created");
    let mut summary = summary_json(run.dir());
    summary["current"] = json!({"phase": "\u{1b}]0;pwned\u{7}"});
    std::fs::write(
        run.dir().join("summary.json"),
        serde_json::to_vec(&summary).expect("serializes"),
    )
    .expect("write");
    let message = run.summary().expect_err("corrupt").to_string();
    assert!(message.contains("unexpected contents at line"), "{message}");
    assert!(!message.contains("pwned"), "{message}");
}

#[test]
fn transcript_lines_are_0600_and_redacted() {
    let (_tmp, store) = store();
    let run = store.create_run("job-1", "RUN-7", at(0)).expect("created");
    assert!(run.register_secret("the-registered-model-key"));
    run.append_transcript(br#"{"type":"user","text":"the-registered-model-key"}"#)
        .expect("line");
    run.append_transcript(b"second line\n").expect("line");
    let path = run.dir().join("transcript.jsonl");
    assert_eq!(mode(&path), 0o600);
    let text = std::fs::read_to_string(&path).expect("read");
    assert_eq!(
        text,
        "{\"type\":\"user\",\"text\":\"[REDACTED]\"}\nsecond line\n"
    );
}

#[test]
fn redact_text_replaces_registered_secrets_and_token_shapes() {
    let (_dir, store) = store();
    let run = store.create_run("job-9", "RUN-9", at(0)).expect("create");
    assert!(run.register_secret("hunter2-very-secret"));
    let text = run.redact_text("key hunter2-very-secret and sav_clm_NhgnOICZyAAAAAAAAAAAAAAAAAAAA");
    assert!(!text.contains("hunter2-very-secret"), "{text}");
    assert!(!text.contains("sav_clm_"), "{text}");
    assert!(text.starts_with("key "));
}

#[test]
fn delivery_record_round_trips_0600_and_redacted() {
    let (_dir, store) = store();
    let run = store.create_run("job-10", "RUN-10", T0).expect("run");
    assert_eq!(run.delivery().expect("reads"), None);
    assert!(run.register_secret("sav_clm_abcdefghijklmnop"));
    run.write_delivery(br#"{"pr": 7, "note": "sav_clm_abcdefghijklmnop"}"#)
        .expect("writes");
    let bytes = run.delivery().expect("reads").expect("present");
    let text = String::from_utf8(bytes).expect("utf-8");
    assert!(text.contains("\"pr\": 7"), "{text}");
    assert!(!text.contains("sav_clm_abcdefghijklmnop"), "{text}");
    assert_eq!(mode(&run.dir().join("delivery.json")), 0o600);

    std::fs::remove_file(run.dir().join("delivery.json")).expect("remove");
    std::os::unix::fs::symlink("/etc/passwd", run.dir().join("delivery.json")).expect("symlink");
    assert!(matches!(
        run.delivery(),
        Err(StoreError::NotRegularFile { .. })
    ));
}

#[test]
fn a_store_redacts_text_without_a_run() {
    let tmp = tempfile::tempdir().expect("ok");
    let store = RunStore::open(tmp.path());
    assert!(store.register_secret("sav_clm_registered-claim-token"));
    let text = store.redact_text("refused sav_clm_registered-claim-token for the job");
    assert!(!text.contains("registered-claim-token"), "{text}");
    assert!(text.contains("for the job"), "{text}");
}
