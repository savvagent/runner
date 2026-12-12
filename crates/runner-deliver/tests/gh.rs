//! `GhCli` against a fake `gh`: a script that records its argv, environment and stdin and
//! answers from a file. Nothing reaches GitHub.

#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};

use savvagent_run_store::RunStore;
use savvagent_runner_deliver::{Forge, GhCli, GhSettings, NewPr, PrState};
use savvagent_runner_mcp::Secret;

const TOKEN: &str = "ghp_faketoken0123456789abcdefghijklmnopqrstu";
const HEAD: &str = "0123456789abcdef0123456789abcdef01234567";
const MERGE: &str = "89abcdef0123456789abcdef0123456789abcdef";

struct FakeGh {
    dir: tempfile::TempDir,
}

impl FakeGh {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().display();
        let script = format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$@\" > '{d}/argv'\n\
             env > '{d}/env'\n\
             pwd > '{d}/cwd'\n\
             cat > '{d}/stdin'\n\
             cat '{d}/answer'\n\
             if [ -f '{d}/stderr' ]; then cat '{d}/stderr' >&2; exit 1; fi\n"
        );
        savvagent_test_support::write_script(&dir.path().join("gh"), &script);
        fs::create_dir(dir.path().join("config")).unwrap();
        fs::write(dir.path().join("answer"), "").unwrap();
        Self { dir }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn store(&self) -> RunStore {
        RunStore::open(self.path().join("runs"))
    }

    fn cli(&self, author: Option<&str>) -> GhCli {
        GhCli::new(
            GhSettings {
                program: self.path().join("gh"),
                repo: "acme/widgets".to_owned(),
                host: "github.com".to_owned(),
                token: Secret::new(TOKEN.to_owned()),
                config_dir: self.path().join("config"),
                merge_author_email: author.map(str::to_owned),
            },
            &self.store(),
        )
        .unwrap()
    }

    fn answer(&self, json: serde_json::Value) {
        fs::write(self.path().join("answer"), json.to_string()).unwrap();
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.path().join(name)).unwrap()
    }

    fn argv(&self) -> Vec<String> {
        self.read("argv").lines().map(str::to_owned).collect()
    }
}

fn pull(state: &str, merged: bool) -> serde_json::Value {
    serde_json::json!({
        "number": 7,
        "html_url": "https://github.com/acme/widgets/pull/7",
        "state": state,
        "merged": merged,
        "merge_commit_sha": if merged { Some(MERGE) } else { None },
        "head": { "sha": HEAD, "repo": { "full_name": "acme/widgets" } },
        "base": { "ref": "main" },
    })
}

#[test]
fn a_pr_is_opened_with_its_text_on_stdin_and_the_token_only_in_the_environment() {
    let gh = FakeGh::new();
    gh.answer(pull("open", false));
    let hostile = "$(touch /tmp/pwned) `id` ; --title x\n--body";
    let pr = gh
        .cli(None)
        .open_pr(&NewPr {
            title: format!("Title {hostile}"),
            body: format!("Refs RUN-9\n\n{hostile}"),
            head: "feat/RUN-9-thing".to_owned(),
            base: "main".to_owned(),
        })
        .unwrap();
    assert_eq!(pr.number, 7);
    assert_eq!(pr.url, "https://github.com/acme/widgets/pull/7");

    let argv = gh.argv();
    assert_eq!(
        argv,
        [
            "api",
            "--method",
            "POST",
            "repos/acme/widgets/pulls",
            "--input",
            "-"
        ]
    );
    let sent: serde_json::Value = serde_json::from_str(&gh.read("stdin")).unwrap();
    assert_eq!(sent["title"], format!("Title {hostile}"));
    assert_eq!(sent["head"], "feat/RUN-9-thing");
    assert_eq!(sent["base"], "main");
    assert!(sent["body"].as_str().unwrap().starts_with("Refs RUN-9\n"));

    let env = gh.read("env");
    assert!(
        env.lines().any(|l| l == format!("GH_TOKEN={TOKEN}")),
        "{env}"
    );
    assert!(env.lines().any(|l| l == "GH_PROMPT_DISABLED=1"), "{env}");
    assert!(
        env.lines()
            .any(|l| l == format!("GH_CONFIG_DIR={}", gh.path().join("config").display())),
        "{env}"
    );
    assert!(!argv.iter().any(|a| a.contains(TOKEN)));
    // Nothing else from the runner's environment leaks in.
    assert!(!env.contains("CARGO"), "{env}");
    // Not inside any repository.
    assert_eq!(
        gh.read("cwd").trim(),
        gh.path().join("config").display().to_string()
    );
}

#[test]
fn pr_states_are_read() {
    let gh = FakeGh::new();
    let cli = gh.cli(None);
    gh.answer(pull("open", false));
    let s = cli.pr_status(7).unwrap();
    assert_eq!(s.state, PrState::Open);
    assert_eq!(s.head_sha, HEAD);
    assert_eq!(gh.argv(), ["api", "repos/acme/widgets/pulls/7"]);

    gh.answer(pull("closed", true));
    assert_eq!(
        cli.pr_status(7).unwrap().state,
        PrState::Merged {
            merge_sha: MERGE.to_owned()
        }
    );

    gh.answer(pull("closed", false));
    assert_eq!(cli.pr_status(7).unwrap().state, PrState::Closed);

    gh.answer(
        serde_json::json!({"number": 7, "html_url": "https://x/7", "state": "closed",
        "merged": true, "merge_commit_sha": "nope", "head": {"sha": HEAD}}),
    );
    assert!(
        cli.pr_status(7).is_err(),
        "a merge without a commit id is refused"
    );
}

#[test]
fn an_existing_pr_is_found_by_branch() {
    let gh = FakeGh::new();
    let mut other_base = pull("open", false);
    other_base["number"] = 6.into();
    other_base["base"]["ref"] = "release/1".into();
    gh.answer(serde_json::json!([other_base, pull("open", false)]));
    let found = gh.cli(None).find_pr("feat/RUN-9-thing", "main").unwrap();
    assert_eq!(found.map(|p| p.number), Some(7));
    assert_eq!(
        gh.argv(),
        [
            "api",
            "--method",
            "GET",
            "repos/acme/widgets/pulls",
            "-f",
            "head=acme:feat/RUN-9-thing",
            "-f",
            "state=open"
        ]
    );
    gh.answer(serde_json::json!([]));
    assert_eq!(
        gh.cli(None).find_pr("feat/RUN-9-thing", "main").unwrap(),
        None
    );
    assert!(gh.cli(None).find_pr("--exec=x", "main").is_err());
}

#[test]
fn a_body_update_goes_on_stdin() {
    let gh = FakeGh::new();
    gh.answer(pull("open", false));
    gh.cli(None).update_body(7, "Refs RUN-9\n\nnew").unwrap();
    assert_eq!(
        gh.argv(),
        [
            "api",
            "--method",
            "PATCH",
            "repos/acme/widgets/pulls/7",
            "--input",
            "-"
        ]
    );
    let sent: serde_json::Value = serde_json::from_str(&gh.read("stdin")).unwrap();
    assert_eq!(sent, serde_json::json!({"body": "Refs RUN-9\n\nnew"}));
}

#[test]
fn an_auto_merge_names_the_head_it_was_gated_on() {
    let gh = FakeGh::new();
    gh.cli(Some("rob@example.com"))
        .merge(7, HEAD, "RUN-9")
        .unwrap();
    assert_eq!(
        gh.argv(),
        [
            "pr",
            "merge",
            "7",
            "--repo",
            "acme/widgets",
            "--squash",
            "--delete-branch",
            "--match-head-commit",
            HEAD,
            "--subject",
            "RUN-9: merge the runner's delivery (PR 7)",
            "--body",
            "Refs RUN-9",
            "--author-email",
            "rob@example.com"
        ]
    );
    assert!(gh.cli(None).merge(7, "HEAD", "RUN-9").is_err());
    assert!(gh.cli(None).merge(7, HEAD, "x; y").is_err());
}

/// RUN-50: the command a person is asked to run is the one auto mode runs.
#[test]
fn the_merge_command_shown_is_the_auto_merge_argv() {
    let gh = FakeGh::new();
    assert_eq!(
        gh.cli(Some("rob@example.com"))
            .merge_command(7, HEAD, "RUN-9"),
        format!(
            "gh pr merge 7 --repo acme/widgets --squash --delete-branch --match-head-commit \
             {HEAD} --subject 'RUN-9: merge the runner'\\''s delivery (PR 7)' --body \
             'Refs RUN-9' --author-email rob@example.com"
        )
    );
    let shown = gh.cli(None).merge_command(7, HEAD, "RUN-9");
    assert!(
        !shown.contains(TOKEN) && !shown.contains("author"),
        "{shown}"
    );
    assert!(
        gh.cli(None)
            .merge_command(7, "HEAD", "RUN-9")
            .starts_with("(no merge command"),
    );
}

/// RUN-50: a commit's check runs and statuses are read, each with its state.
#[test]
fn a_commits_checks_are_read() {
    let gh = FakeGh::new();
    gh.answer(serde_json::json!({
        "check_runs": [
            {"name": "test", "status": "completed", "conclusion": "failure"},
            {"name": "lint", "status": "in_progress", "conclusion": null},
        ],
        "state": "pending",
        "statuses": [{"context": "ci/deploy", "state": "pending"}],
    }));
    let report = gh.cli(None).checks(HEAD).unwrap();
    assert_eq!(report.unread, None);
    let pairs: Vec<(&str, &str)> = report
        .checks
        .iter()
        .map(|c| (c.name.as_str(), c.state.as_str()))
        .collect();
    assert_eq!(
        pairs,
        [
            ("test", "failure"),
            ("lint", "in_progress"),
            ("ci/deploy", "pending")
        ]
    );
    // The last call read the commit statuses; the token is only in the environment.
    assert_eq!(
        gh.argv(),
        [
            "api",
            &format!("repos/acme/widgets/commits/{HEAD}/status?per_page=100")
        ]
    );
    assert!(gh.cli(None).checks("HEAD; id").is_err());

    // Neither readable (a token without the checks and statuses permissions): an error.
    fs::write(
        gh.path().join("stderr"),
        "HTTP 403: Resource not accessible\n",
    )
    .unwrap();
    let err = gh.cli(None).checks(HEAD).unwrap_err();
    assert!(err.detail.contains("HTTP 403"), "{err}");
}

#[test]
fn a_gh_failure_carries_its_output() {
    let gh = FakeGh::new();
    fs::write(gh.path().join("stderr"), "HTTP 422: Validation Failed\n").unwrap();
    let err = gh.cli(None).pr_status(7).unwrap_err();
    assert_eq!(err.action, "read the PR");
    assert!(err.detail.contains("HTTP 422"), "{err}");
}

#[test]
fn settings_are_checked() {
    let gh = FakeGh::new();
    let settings = |repo: &str, program: PathBuf, email: Option<&str>| GhSettings {
        program,
        repo: repo.to_owned(),
        host: "github.com".to_owned(),
        token: Secret::new(TOKEN.to_owned()),
        config_dir: gh.path().join("config"),
        merge_author_email: email.map(str::to_owned),
    };
    let gh_path = gh.path().join("gh");
    let store = gh.store();
    let new = |s| GhCli::new(s, &store);
    assert!(new(settings("acme", gh_path.clone(), None)).is_err());
    assert!(new(settings("acme/-x", gh_path.clone(), None)).is_err());
    assert!(new(settings("acme/w", PathBuf::from("gh"), None)).is_err());
    assert!(new(settings("acme/w", gh_path.clone(), Some("--x@y"))).is_err());
    assert!(new(settings("acme/w", gh_path, Some("a@b.c"))).is_ok());
}

#[test]
fn the_token_is_registered_with_the_run_store() {
    let gh = FakeGh::new();
    let store = gh.store();
    let _cli = GhCli::new(
        GhSettings {
            program: gh.path().join("gh"),
            repo: "acme/widgets".to_owned(),
            host: "github.com".to_owned(),
            token: Secret::new(TOKEN.to_owned()),
            config_dir: gh.path().join("config"),
            merge_author_email: None,
        },
        &store,
    )
    .unwrap();
    let run = store
        .create_run("job-9", "RUN-9", time::OffsetDateTime::UNIX_EPOCH)
        .unwrap();
    assert!(!run.redact_text(&format!("token {TOKEN}")).contains(TOKEN));
}
