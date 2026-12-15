//! GitWorktree against a real repository: the diff, the fingerprint and the revert, including
//! the hostile cases an agent can set up (symlinked parents, hard links, nested repositories,
//! FIFOs). Needs `git` on PATH.

#![allow(clippy::unwrap_used)]

use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use savvagent_run_store::{Phase, RunStore};
use savvagent_runner_agent::{AgentError, AgentEvent, AgentRun, ExecStatus};
use savvagent_runner_config::RunnerConfig;
use savvagent_runner_supervisor::detect::{Rule, ScopePolicy};
use savvagent_runner_supervisor::{
    GitWorktree, ManualClock, NoHandoff, Outcome, RepoPath, ScriptedSource, Step, Supervisor,
    SupervisorParts, SupervisorSettings, Worktree,
};
use time::macros::datetime;

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
        .args([
            "-c",
            "init.defaultBranch=main",
            "-c",
            "commit.gpgsign=false",
        ])
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

/// A repository with a base commit:
/// `src/lib.rs`, `src/run.sh` (0755), `docs/a.md`, `link -> src/lib.rs`, `.gitignore` (target/).
struct Repo {
    dir: tempfile::TempDir,
    base: String,
}

impl Repo {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        git(root, &["init", "-q"]);
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("docs")).unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn base() {}\n").unwrap();
        savvagent_test_support::write_script(&root.join("src/run.sh"), "#!/bin/sh\necho base\n");
        fs::write(root.join("docs/a.md"), "# a\n").unwrap();
        fs::write(root.join(".gitignore"), "target/\n").unwrap();
        symlink("src/lib.rs", root.join("link")).unwrap();
        git(root, &["add", "-A"]);
        git(root, &["commit", "-q", "-m", "base"]);
        let base = git(root, &["rev-parse", "HEAD"]);
        Self { dir, base }
    }

    fn root(&self) -> &Path {
        self.dir.path()
    }

    fn tree(&self) -> GitWorktree {
        GitWorktree::new(self.root(), &self.base).unwrap()
    }
}

fn p(path: &str) -> RepoPath {
    RepoPath::parse(path).unwrap()
}

fn names(paths: &[RepoPath]) -> Vec<String> {
    paths.iter().map(ToString::to_string).collect()
}

#[test]
fn a_base_must_be_a_full_commit_id() {
    let repo = Repo::new();
    assert!(GitWorktree::new(repo.root(), "HEAD").is_err());
    assert!(GitWorktree::new(repo.root(), "--output=/tmp/x").is_err());
    assert!(GitWorktree::new(repo.root(), &repo.base).is_ok());
}

#[test]
fn changed_paths_lists_modified_deleted_and_untracked_but_not_ignored() {
    let repo = Repo::new();
    let root = repo.root();
    fs::write(root.join("src/lib.rs"), "changed\n").unwrap();
    fs::remove_file(root.join("docs/a.md")).unwrap();
    fs::create_dir_all(root.join("new/deep")).unwrap();
    fs::write(root.join("new/deep/x.txt"), "x").unwrap();
    fs::create_dir_all(root.join("target")).unwrap();
    fs::write(root.join("target/out.bin"), "build").unwrap();
    let mut tree = repo.tree();
    assert_eq!(
        names(&tree.changed_paths().unwrap()),
        ["docs/a.md", "new/deep/x.txt", "src/lib.rs"]
    );
}

#[test]
fn committed_changes_on_the_branch_still_count() {
    let repo = Repo::new();
    fs::write(repo.root().join("docs/a.md"), "edited and committed\n").unwrap();
    git(repo.root(), &["commit", "-q", "-am", "work"]);
    assert_eq!(names(&repo.tree().changed_paths().unwrap()), ["docs/a.md"]);
}

#[test]
fn a_nested_repository_is_listed_as_a_directory_entry() {
    let repo = Repo::new();
    let sub = repo.root().join("vendor/sub");
    fs::create_dir_all(&sub).unwrap();
    git(&sub, &["init", "-q"]);
    fs::write(sub.join("f"), "x").unwrap();
    let listed = repo.tree().changed_paths().unwrap();
    assert_eq!(names(&listed), ["vendor/sub/"]);
    assert!(listed[0].is_dir_entry());
}

#[test]
fn a_git_directory_inside_a_tracked_directory_is_found_by_the_walk() {
    let repo = Repo::new();
    fs::create_dir_all(repo.root().join("src/.git")).unwrap();
    fs::write(repo.root().join("src/.git/config"), "[core]\n").unwrap();
    let mut tree = repo.tree();
    // git itself never lists it.
    assert!(tree.changed_paths().unwrap().is_empty());
    assert_eq!(names(&tree.nested_git_entries().unwrap()), ["src/.git"]);
    tree.revert(&p("src/.git")).unwrap();
    assert!(!repo.root().join("src/.git").exists());
    assert!(tree.nested_git_entries().unwrap().is_empty());
}

#[test]
fn exists_at_base() {
    let repo = Repo::new();
    let mut tree = repo.tree();
    assert!(tree.exists_at_base(&p("src/lib.rs")).unwrap());
    assert!(!tree.exists_at_base(&p("src/new.rs")).unwrap());
    // Pathspecs are literal: a glob names nothing.
    assert!(!tree.exists_at_base(&p("src/*")).unwrap());
}

#[test]
fn revert_restores_contents_and_mode() {
    let repo = Repo::new();
    let root = repo.root();
    fs::write(root.join("src/lib.rs"), "agent\n").unwrap();
    fs::write(root.join("src/run.sh"), "agent\n").unwrap();
    fs::set_permissions(root.join("src/run.sh"), fs::Permissions::from_mode(0o644)).unwrap();
    let mut tree = repo.tree();
    tree.revert(&p("src/lib.rs")).unwrap();
    tree.revert(&p("src/run.sh")).unwrap();
    assert_eq!(
        fs::read_to_string(root.join("src/lib.rs")).unwrap(),
        "pub fn base() {}\n"
    );
    let run = fs::metadata(root.join("src/run.sh")).unwrap();
    assert_eq!(run.permissions().mode() & 0o777, 0o755);
    assert!(tree.changed_paths().unwrap().is_empty());
}

#[test]
fn revert_removes_an_added_file_and_recreates_a_deleted_one() {
    let repo = Repo::new();
    let root = repo.root();
    fs::write(root.join("src/new.rs"), "x").unwrap();
    fs::remove_dir_all(root.join("docs")).unwrap();
    let mut tree = repo.tree();
    tree.revert(&p("src/new.rs")).unwrap();
    tree.revert(&p("docs/a.md")).unwrap();
    assert!(!root.join("src/new.rs").exists());
    assert_eq!(fs::read_to_string(root.join("docs/a.md")).unwrap(), "# a\n");
    assert!(tree.changed_paths().unwrap().is_empty());
}

#[test]
fn revert_restores_a_symlink_as_a_symlink() {
    let repo = Repo::new();
    let root = repo.root();
    fs::remove_file(root.join("link")).unwrap();
    fs::write(root.join("link"), "now a file").unwrap();
    let mut tree = repo.tree();
    tree.revert(&p("link")).unwrap();
    let meta = fs::symlink_metadata(root.join("link")).unwrap();
    assert!(meta.file_type().is_symlink());
    assert_eq!(
        fs::read_link(root.join("link")).unwrap(),
        Path::new("src/lib.rs")
    );
}

#[test]
fn revert_never_follows_a_symlinked_parent_out_of_the_tree() {
    let repo = Repo::new();
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("a.md"), "outside\n").unwrap();
    let root = repo.root();
    fs::remove_dir_all(root.join("docs")).unwrap();
    symlink(outside.path(), root.join("docs")).unwrap();
    let mut tree = repo.tree();
    // Reverting the file through the link is refused, not followed.
    assert!(tree.revert(&p("docs/a.md")).is_err());
    assert_eq!(
        fs::read_to_string(outside.path().join("a.md")).unwrap(),
        "outside\n"
    );
    // Reverting the link itself removes it and puts the base directory back.
    tree.revert(&p("docs")).unwrap();
    assert!(fs::symlink_metadata(root.join("docs")).unwrap().is_dir());
    assert_eq!(fs::read_to_string(root.join("docs/a.md")).unwrap(), "# a\n");
    assert_eq!(
        fs::read_to_string(outside.path().join("a.md")).unwrap(),
        "outside\n"
    );
}

#[test]
fn revert_replaces_a_hard_link_instead_of_writing_through_it() {
    let repo = Repo::new();
    let outside = tempfile::tempdir().unwrap();
    let victim = outside.path().join("victim");
    fs::write(&victim, "runner data\n").unwrap();
    let root = repo.root();
    fs::remove_file(root.join("src/lib.rs")).unwrap();
    fs::hard_link(&victim, root.join("src/lib.rs")).unwrap();
    repo.tree().revert(&p("src/lib.rs")).unwrap();
    assert_eq!(fs::read_to_string(&victim).unwrap(), "runner data\n");
    assert_eq!(
        fs::read_to_string(root.join("src/lib.rs")).unwrap(),
        "pub fn base() {}\n"
    );
}

#[test]
fn revert_removes_a_nested_repository_without_following_links() {
    let repo = Repo::new();
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("keep"), "keep").unwrap();
    let sub = repo.root().join("vendor/sub");
    fs::create_dir_all(&sub).unwrap();
    git(&sub, &["init", "-q"]);
    symlink(outside.path(), sub.join("escape")).unwrap();
    let mut tree = repo.tree();
    tree.revert(&p("vendor/sub/")).unwrap();
    assert!(!sub.exists());
    assert!(outside.path().join("keep").exists());
}

#[test]
fn the_fingerprint_moves_with_visible_changes_only() {
    let repo = Repo::new();
    let root = repo.root();
    let mut tree = repo.tree();
    let first = tree.fingerprint().unwrap();
    assert_eq!(tree.fingerprint().unwrap(), first);
    // Build output is ignored.
    fs::create_dir_all(root.join("target")).unwrap();
    fs::write(root.join("target/x"), "build").unwrap();
    assert_eq!(tree.fingerprint().unwrap(), first);
    fs::write(root.join("src/lib.rs"), "one\n").unwrap();
    let edited = tree.fingerprint().unwrap();
    assert_ne!(edited, first);
    // A second edit to an already-modified file changes it too (contents, not just status).
    fs::write(root.join("src/lib.rs"), "two\n").unwrap();
    assert_ne!(tree.fingerprint().unwrap(), edited);
    fs::write(root.join("new.txt"), "n").unwrap();
    assert_ne!(tree.fingerprint().unwrap(), edited);
}

#[test]
fn a_fifo_in_the_tree_does_not_block_the_fingerprint() {
    let repo = Repo::new();
    let fifo = repo.root().join("pipe");
    let made = Command::new("mkfifo").arg(&fifo).status().unwrap();
    assert!(made.success());
    let (tx, rx) = std::sync::mpsc::channel();
    let mut tree = repo.tree();
    std::thread::spawn(move || {
        let _ = tx.send(tree.fingerprint().is_ok());
    });
    assert_eq!(rx.recv_timeout(Duration::from_secs(30)), Ok(true));
}

// ---- end to end: the supervisor reverting on a real tree (AC-2) ----

struct ExitedAgent(std::sync::mpsc::Receiver<AgentEvent>, Vec<String>);

impl AgentRun for ExitedAgent {
    fn events(&self) -> &std::sync::mpsc::Receiver<AgentEvent> {
        &self.0
    }
    fn resume(&mut self, message: &str) -> Result<(), AgentError> {
        self.1.push(message.to_owned());
        Ok(())
    }
    fn stop(&mut self) -> Result<ExecStatus, AgentError> {
        Ok(ExecStatus::Exited(0))
    }
}

#[test]
fn the_supervisor_reverts_on_a_real_worktree_and_resumes() {
    let repo = Repo::new();
    let root = repo.root();
    fs::create_dir_all(root.join(".github")).unwrap();
    fs::write(root.join(".github/ci.yml"), "evil").unwrap();
    // Hidden from git by a .gitignore that ignores itself: still a denied path.
    fs::create_dir_all(root.join(".github/workflows")).unwrap();
    fs::write(root.join(".github/workflows/.gitignore"), "*\n").unwrap();
    fs::write(root.join(".github/workflows/hidden.yml"), "evil").unwrap();
    fs::write(root.join("src/lib.rs"), "pub fn agent() {}\n").unwrap();
    let config = RunnerConfig::from_toml_str("[gate]\nquick = \"t\"\nfull = \"t\"\n").unwrap();
    let store_dir = tempfile::tempdir().unwrap();
    let t0 = datetime!(2026-12-10 12:00 UTC);
    let run = RunStore::open(store_dir.path())
        .create_run("job-9", "RUN-8", t0)
        .unwrap();
    run.set_phase(Phase::Preparing, t0).unwrap();
    run.set_phase(Phase::Working, t0).unwrap();
    let clock = ManualClock::new(t0);
    let mut sup = Supervisor::new(
        run,
        &config,
        SupervisorSettings::from_config(&config),
        t0,
        SupervisorParts {
            worktree: Box::new(repo.tree()),
            root: root.to_path_buf(),
            handoff: Arc::new(NoHandoff),
            clock: Arc::new(clock.clone()),
        },
    )
    .unwrap();
    let (_tx, rx) = std::sync::mpsc::channel();
    let mut agent = ExitedAgent(rx, Vec::new());
    let exit = || {
        Step::Event(AgentEvent::Exit {
            at: t0,
            code: Some(0),
        })
    };
    let mut source = ScriptedSource::new(clock, [exit(), exit()]);
    let outcome = sup.run_attempt(&mut agent, &mut source).unwrap();
    assert_eq!(outcome, Outcome::Exited { code: Some(0) });
    assert!(!root.join(".github/ci.yml").exists());
    assert!(!root.join(".github/workflows/hidden.yml").exists());
    // In-scope work is untouched.
    assert_eq!(
        fs::read_to_string(root.join("src/lib.rs")).unwrap(),
        "pub fn agent() {}\n"
    );
    assert_eq!(agent.1.len(), 1);
}

#[test]
fn a_base_with_submodules_is_refused() {
    let repo = Repo::new();
    let gitlink = format!("160000,{},vendor/sub", repo.base);
    git(
        repo.root(),
        &["update-index", "--add", "--cacheinfo", &gitlink],
    );
    git(repo.root(), &["commit", "-q", "-m", "submodule"]);
    let base = git(repo.root(), &["rev-parse", "HEAD"]);
    assert!(GitWorktree::new(repo.root(), base.trim()).is_err());
}

#[test]
fn ignored_files_are_listed_and_held_to_deny_but_not_allow() {
    let repo = Repo::new();
    let root = repo.root();
    fs::create_dir_all(root.join("target")).unwrap();
    fs::write(root.join(".gitignore"), "target/\n").unwrap();
    fs::write(root.join("target/out.bin"), "build").unwrap();
    fs::create_dir_all(root.join(".github/workflows")).unwrap();
    fs::write(root.join(".github/workflows/.gitignore"), "*\n").unwrap();
    fs::write(root.join(".github/workflows/x.yml"), "evil").unwrap();
    let mut tree = repo.tree();
    let ignored = tree.ignored_paths().unwrap();
    let policy = ScopePolicy::new(&savvagent_runner_config::ScopeConfig {
        allow: vec!["src/**".into()],
        ..savvagent_runner_config::ScopeConfig::default()
    })
    .unwrap();
    let judged: Vec<(String, Option<Rule>)> = ignored
        .iter()
        .map(|p| (p.as_str().to_owned(), policy.check_ignored(p)))
        .collect();
    assert!(
        judged.contains(&("target/out.bin".to_owned(), None)),
        "{judged:?}"
    );
    assert!(
        judged
            .iter()
            .any(|(p, rule)| p.starts_with(".github/workflows") && *rule == Some(Rule::Denied)),
        "{judged:?}"
    );
}

#[test]
fn a_denied_file_in_an_ignored_directory_is_still_judged() {
    let repo = Repo::new();
    let root = repo.root();
    fs::write(root.join(".gitignore"), "certs/\n").unwrap();
    fs::create_dir_all(root.join("certs")).unwrap();
    fs::write(root.join("certs/prod.pem"), "key").unwrap();
    let ignored = repo.tree().ignored_paths().unwrap();
    let policy = ScopePolicy::new(&savvagent_runner_config::ScopeConfig {
        deny: vec!["*.pem".into()],
        ..savvagent_runner_config::ScopeConfig::default()
    })
    .unwrap();
    let pem = ignored
        .iter()
        .find(|p| p.as_str() == "certs/prod.pem")
        .expect("each ignored file is listed");
    assert_eq!(policy.check_ignored(pem), Some(Rule::Denied));
}

// ---- commits, resets and diffs for verify (RUN-9) ----

fn identity() -> savvagent_runner_supervisor::CommitIdentity {
    savvagent_runner_supervisor::CommitIdentity::new("savvagent-runner", "runner@example.invalid")
        .unwrap()
}

#[test]
fn commit_all_records_tracked_and_untracked_work_as_the_runner() {
    let repo = Repo::new();
    let tree = repo.tree();
    fs::write(
        repo.root().join("src/lib.rs"),
        "pub fn base() {}\npub fn added() {}\n",
    )
    .unwrap();
    fs::write(repo.root().join("src/new.rs"), "pub fn fresh() {}\n").unwrap();
    let commit = tree
        .commit_all(&identity(), "runner: verify 1 (RUN-9)")
        .unwrap();
    assert_eq!(commit.len(), 40);
    assert_eq!(tree.head().unwrap(), commit);
    assert_eq!(
        git(repo.root(), &["log", "-1", "--format=%an <%ae>|%cn|%s"]),
        "savvagent-runner <runner@example.invalid>|savvagent-runner|runner: verify 1 (RUN-9)"
    );
    assert_eq!(git(repo.root(), &["status", "--porcelain"]), "");
    // An unchanged tree still gets its own commit.
    let again = tree
        .commit_all(&identity(), "runner: verify 2 (RUN-9)")
        .unwrap();
    assert_ne!(again, commit);
}

#[test]
fn commit_all_never_runs_the_repositorys_hooks() {
    let repo = Repo::new();
    let hooks = repo.root().join(".git/hooks");
    fs::create_dir_all(&hooks).unwrap();
    let marker = repo.root().join("hook-ran");
    savvagent_test_support::write_script(
        &hooks.join("pre-commit"),
        &format!("#!/bin/sh\ntouch {}\n", marker.display()),
    );
    fs::write(repo.root().join("docs/a.md"), "# changed\n").unwrap();
    repo.tree()
        .commit_all(&identity(), "runner: verify")
        .unwrap();
    assert!(!marker.exists());
}

#[test]
fn commit_identity_and_message_are_validated() {
    use savvagent_runner_supervisor::CommitIdentity;
    assert!(CommitIdentity::new("", "a@b").is_err());
    assert!(CommitIdentity::new("a", "a@b>\nx").is_err());
    assert!(CommitIdentity::new("a <b>", "a@b").is_err());
    let repo = Repo::new();
    assert!(repo.tree().commit_all(&identity(), "bad\0message").is_err());
}

#[test]
fn reset_to_restores_a_commit_and_drops_untracked_but_not_ignored_files() {
    let repo = Repo::new();
    let tree = repo.tree();
    fs::write(repo.root().join("src/lib.rs"), "pub fn kept() {}\n").unwrap();
    let checkpoint = tree.commit_all(&identity(), "checkpoint").unwrap();
    fs::write(repo.root().join("src/lib.rs"), "pub fn later() {}\n").unwrap();
    fs::write(repo.root().join("src/extra.rs"), "x\n").unwrap();
    fs::create_dir_all(repo.root().join("target")).unwrap();
    fs::write(repo.root().join("target/out"), "build\n").unwrap();
    tree.commit_all(&identity(), "after").unwrap();
    fs::write(repo.root().join("stray.txt"), "untracked\n").unwrap();

    tree.reset_to(&checkpoint).unwrap();
    assert_eq!(tree.head().unwrap(), checkpoint);
    assert_eq!(
        fs::read_to_string(repo.root().join("src/lib.rs")).unwrap(),
        "pub fn kept() {}\n"
    );
    assert!(!repo.root().join("src/extra.rs").exists());
    assert!(!repo.root().join("stray.txt").exists());
    assert!(
        repo.root().join("target/out").exists(),
        "ignored output stays"
    );

    tree.clean_ignored().unwrap();
    assert!(!repo.root().join("target").exists());
    assert!(repo.root().join("src/lib.rs").exists());
}

/// An untracked cargo configuration (ignored or not, in any directory, or a `.cargo`
/// symlink) is removed before a gate; a tracked one stays and is in the diff for review; build
/// output and other files under `.cargo` are kept.
#[test]
fn untracked_cargo_config_is_removed_and_a_tracked_one_is_in_the_diff() {
    let repo = Repo::new();
    let tree = repo.tree();
    let root = repo.root();
    fs::create_dir_all(root.join("tracked/.cargo")).unwrap();
    fs::write(root.join("tracked/.cargo/config.toml"), "[build]\n").unwrap();
    let head = tree.commit_all(&identity(), "tracked config").unwrap();
    let changed: Vec<String> = tree
        .diff_stat(&repo.base, &head)
        .unwrap()
        .iter()
        .map(|s| s.path.as_str().to_owned())
        .collect();
    assert_eq!(changed, ["tracked/.cargo/config.toml"]);

    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("config.toml"), "[build]\n").unwrap();
    fs::create_dir_all(root.join(".cargo")).unwrap();
    fs::write(
        root.join(".cargo/config.toml"),
        "[build]\nrustc-wrapper = \"/x\"\n",
    )
    .unwrap();
    fs::write(root.join(".cargo/notes.txt"), "kept\n").unwrap();
    fs::create_dir_all(root.join("target/.cargo")).unwrap();
    fs::write(root.join("target/.cargo/config"), "[build]\n").unwrap();
    fs::write(root.join("target/out"), "build\n").unwrap();
    fs::create_dir_all(root.join("sub")).unwrap();
    symlink(outside.path(), root.join("sub/.cargo")).unwrap();

    let removed: Vec<String> = tree
        .remove_untracked_cargo_config()
        .unwrap()
        .iter()
        .map(|p| p.as_str().to_owned())
        .collect();
    assert_eq!(
        removed,
        [".cargo/config.toml", "sub/.cargo", "target/.cargo/config"]
    );
    assert!(!root.join(".cargo/config.toml").exists());
    assert!(!root.join("target/.cargo/config").exists());
    assert!(fs::symlink_metadata(root.join("sub/.cargo")).is_err());
    assert!(
        outside.path().join("config.toml").exists(),
        "a symlink is removed, not followed"
    );
    assert!(root.join("tracked/.cargo/config.toml").exists());
    assert!(root.join(".cargo/notes.txt").exists());
    assert!(root.join("target/out").exists());
    assert!(tree.remove_untracked_cargo_config().unwrap().is_empty());
}

/// A tracked `.cargo` that is not a directory, or a tracked `.cargo/config*` that is not a
/// regular file, is named; plain ones (and other files named `config`) are not.
#[test]
fn tracked_cargo_config_symlinks_are_named() {
    let repo = Repo::new();
    let tree = repo.tree();
    let root = repo.root();
    assert!(
        tree.tracked_non_regular_cargo_config(&repo.base)
            .unwrap()
            .is_empty()
    );
    fs::create_dir_all(root.join("plain/.cargo")).unwrap();
    fs::write(root.join("plain/.cargo/config.toml"), "[build]\n").unwrap();
    fs::write(root.join("plain/config"), "not cargo\n").unwrap();
    symlink("/tmp", root.join("plain/linked-config")).unwrap();
    symlink("/tmp/elsewhere", root.join(".cargo")).unwrap();
    fs::create_dir_all(root.join("sub/.cargo")).unwrap();
    symlink("/tmp/x.toml", root.join("sub/.cargo/config.toml")).unwrap();
    symlink("/tmp/y", root.join("sub/.cargo/config")).unwrap();
    let head = tree.commit_all(&identity(), "cargo links").unwrap();
    let found: Vec<String> = tree
        .tracked_non_regular_cargo_config(&head)
        .unwrap()
        .iter()
        .map(|p| p.as_str().to_owned())
        .collect();
    assert_eq!(
        found,
        [".cargo", "sub/.cargo/config", "sub/.cargo/config.toml"]
    );
}

#[test]
fn clean_ignored_removes_a_nested_repository_inside_an_ignored_directory() {
    let repo = Repo::new();
    let nested = repo.root().join("target/sub");
    fs::create_dir_all(&nested).unwrap();
    git(&nested, &["init", "-q"]);
    fs::write(nested.join("f"), "x\n").unwrap();
    repo.tree().clean_ignored().unwrap();
    assert!(!repo.root().join("target").exists());
}

#[test]
fn revisions_must_be_full_commit_ids() {
    let repo = Repo::new();
    let tree = repo.tree();
    for rev in ["HEAD", "--all", "main", &repo.base[..12]] {
        assert!(tree.reset_to(rev).is_err(), "{rev}");
        assert!(tree.diff_stat(rev, &repo.base).is_err(), "{rev}");
    }
}

#[test]
fn diff_stat_and_added_lines_between_commits() {
    let repo = Repo::new();
    let tree = repo.tree();
    fs::write(
        repo.root().join("src/lib.rs"),
        "pub fn base() {}\npub fn evidence_symbol() {}\n++ not a header\n",
    )
    .unwrap();
    fs::write(repo.root().join("docs/a.md"), "").unwrap();
    fs::write(repo.root().join("blob.bin"), [0u8, 1, 2, 0, 255]).unwrap();
    let head = tree.commit_all(&identity(), "work").unwrap();

    let mut stats = tree.diff_stat(&repo.base, &head).unwrap();
    stats.sort_by(|a, b| a.path.cmp(&b.path));
    let got: Vec<(String, u64)> = stats
        .iter()
        .map(|s| (s.path.as_str().to_owned(), s.lines))
        .collect();
    assert_eq!(
        got,
        [
            ("blob.bin".to_owned(), 1),
            ("docs/a.md".to_owned(), 1),
            ("src/lib.rs".to_owned(), 2),
        ]
    );
    let added = tree
        .added_lines(&repo.base, &head, &RepoPath::parse("src/lib.rs").unwrap())
        .unwrap();
    assert_eq!(added, ["pub fn evidence_symbol() {}", "++ not a header"]);
    let none = tree
        .added_lines(&repo.base, &head, &RepoPath::parse("docs/a.md").unwrap())
        .unwrap();
    assert!(none.is_empty());
}
