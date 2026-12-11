//! RUN-34: `init` makes the runner's clone and proves it can push, in delivery's bare git
//! environment, without pushing anything.

mod common;

use common::{Repos, git};
use savvagent_runner_deliver::git::PUSH_CHECK_BRANCH;
use savvagent_runner_deliver::{GitPusher, PushError, clone_with_helper, git_output};

#[test]
fn a_clone_gets_its_own_credential_helper_and_its_push_check_passes() {
    let repos = Repos::new();
    let dest = repos.dir.path().join("runner-clone");
    let url = repos.remote.to_str().expect("utf-8 path");
    clone_with_helper(url, &dest, "!/usr/bin/gh auth git-credential").expect("clones");
    assert_eq!(
        git_output(&dest, &["config", "--local", "--get", "credential.helper"]).expect("config"),
        "!/usr/bin/gh auth git-credential"
    );
    assert_eq!(
        git_output(&dest, &["remote", "get-url", "origin"]).expect("remote"),
        url
    );

    let pusher = GitPusher::new(&dest, "origin").expect("pusher");
    pusher.check_push("main").expect("a dry run is authorized");
    // A dry run: the check branch never reaches the remote.
    let branches = git(&repos.remote, &["branch", "--list", PUSH_CHECK_BRANCH]);
    assert!(branches.is_empty(), "{branches}");
}

#[test]
fn a_push_check_that_cannot_reach_the_remote_says_so() {
    let repos = Repos::new();
    let dest = repos.dir.path().join("runner-clone");
    clone_with_helper(
        repos.remote.to_str().expect("utf-8 path"),
        &dest,
        "!/bin/false",
    )
    .expect("clones");
    std::fs::remove_dir_all(&repos.remote).expect("remove the remote");
    let pusher = GitPusher::new(&dest, "origin").expect("pusher");
    let err = pusher.check_push("main").expect_err("no remote");
    assert!(matches!(err, PushError::Rejected(_)), "{err}");
    let err = pusher
        .check_push("--upload-pack=x")
        .expect_err("not a branch");
    assert!(matches!(err, PushError::Git(_)), "{err}");
}

#[test]
fn a_clone_refuses_an_option_for_a_source_and_reports_a_failure() {
    let repos = Repos::new();
    let dest = repos.dir.path().join("runner-clone");
    let err = clone_with_helper("--upload-pack=touch /tmp/x", &dest, "!/bin/false")
        .expect_err("an option");
    assert!(matches!(err, PushError::Git(_)), "{err}");
    let err = clone_with_helper(
        repos.dir.path().join("absent.git").to_str().expect("utf-8"),
        &dest,
        "!/bin/false",
    )
    .expect_err("no such remote");
    assert!(matches!(err, PushError::Git(_)), "{err}");
    assert!(!dest.exists());
}
