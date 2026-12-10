//! End-to-end tests of the sandbox, one or more per acceptance check of RUN-5.
//!
//! These need what production needs: unprivileged user namespaces, a subordinate uid/gid range
//! for the user running the tests, `newuidmap`/`newgidmap`, util-linux `unshare` and iproute2
//! (README, "Sandbox host setup"; CI's test job sets the same up). Where that is missing they fail
//! with the setup error; they never skip.

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use savvagent_sandbox::{
    EgressAllowlist, EnvPolicy, ExecOutput, ExecRequest, ExecStatus, Executor, SandboxConfig,
    SubordinateIds,
};

const SECRET: &str = "sav_clm_runner_state_secret";

struct Fixture {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    workspace: PathBuf,
    state_file: PathBuf,
    exec: Executor,
}

fn fixture(slot_index: u32) -> Fixture {
    fixture_with(slot_index, |_| {})
}

fn fixture_with(slot_index: u32, configure: impl FnOnce(&mut SandboxConfig)) -> Fixture {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().to_path_buf();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).expect("chmod root");

    // The runner's private state, as RUN-3 keeps it: a 0700 directory with a 0600 file.
    let state_dir = root.join("state");
    fs::create_dir(&state_dir).expect("state dir");
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).expect("chmod state");
    let state_file = state_dir.join("claims.json");
    fs::write(&state_file, SECRET).expect("state file");
    fs::set_permissions(&state_file, fs::Permissions::from_mode(0o600)).expect("chmod file");

    let runtime = root.join("runtime");
    fs::create_dir(&runtime).expect("runtime");
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).expect("chmod runtime");
    let home = root.join("slot-home");
    fs::create_dir(&home).expect("home");
    let workspace = root.join("workspace");
    fs::create_dir(&workspace).expect("workspace");

    let ids =
        SubordinateIds::for_current_user().expect("subordinate ids (README: Sandbox host setup)");
    let slot = ids.slot(slot_index).expect("slot ids");
    let mut config = SandboxConfig::new(
        slot,
        home.clone(),
        PathBuf::from(env!("CARGO_BIN_EXE_savvagent-sandbox-helper")),
        runtime,
    );
    configure(&mut config);
    let exec = Executor::new(config).expect("executor (README: Sandbox host setup)");
    // The fixture exists before anything is handed to the slot, so its `Drop` takes the home and
    // the workspace back even when a later step panics: a slot-owned directory left behind is
    // one the runner's user can't delete.
    let f = Fixture {
        _tmp: tmp,
        root,
        workspace,
        state_file,
        exec,
    };
    f.exec.prepare_home(&home).expect("prepare home");
    f.exec
        .prepare_workspace(&f.workspace)
        .expect("prepare workspace");
    f
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // Slot-owned files can't be removed by the runner; take everything back first.
        let _ = self.exec.reclaim_workspace(&self.workspace);
        let home = self.exec.config().slot_home.clone();
        let _ = self.exec.reclaim_home(&home);
    }
}

fn sh(f: &Fixture, script: &str) -> ExecRequest {
    ExecRequest::new("sh", &f.workspace, Duration::from_secs(60)).args(["-c", script])
}

fn run(f: &Fixture, req: &ExecRequest) -> ExecOutput {
    let out = f.exec.run(req).expect("run");
    eprintln!(
        "status {:?}\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn stdout(out: &ExecOutput) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

// AC-1: the command runs as the slot user and cannot read the runner's state file or token.
#[test]
fn ac1_commands_run_as_the_slot_user_and_cannot_read_runner_state() {
    let f = fixture(11);
    let slot = f.exec.config().slot;
    let state = f.state_file.display().to_string();
    let req = sh(
        &f,
        &format!("id -u; id -g; cat '{state}' && echo READ-STATE; echo made > made-by-slot"),
    )
    .expose(f.root.join("state"));
    let out = run(&f, &req);
    assert!(out.status.success());
    let text = stdout(&out);
    let mut lines = text.lines();
    assert_eq!(lines.next(), Some(slot.uid.to_string().as_str()));
    assert_eq!(lines.next(), Some(slot.gid.to_string().as_str()));
    assert!(
        !text.contains(SECRET) && !text.contains("READ-STATE"),
        "{text}"
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("Permission denied"));

    // Seen from the host, what it wrote belongs to the slot's uid, not the runner's.
    let made = fs::metadata(f.workspace.join("made-by-slot")).expect("made");
    assert_eq!(made.uid(), slot.uid);
    assert_ne!(made.uid(), rustix::process::getuid().as_raw());
}

#[test]
fn ac1_the_runners_home_and_run_are_hidden() {
    let f = fixture(12);
    let home = std::env::var("HOME").expect("HOME");
    let out = run(
        &f,
        &sh(
            &f,
            &format!(
                "ls -A '{home}' | wc -l; ls -A /run | wc -l; \
                 test -e /run/dbus/system_bus_socket && echo BUS; \
                 test -e /run/systemd/resolve/io.systemd.Resolve && echo RESOLVER; true"
            ),
        ),
    );
    assert!(out.status.success());
    assert_eq!(stdout(&out), "0\n0\n");
}

#[test]
fn ac1_the_slot_cannot_unmount_the_hiding_tmpfs() {
    let f = fixture(13);
    let home = std::env::var("HOME").expect("HOME");
    // Directly, and from a nested user namespace where the slot is root: mounts inherited from a
    // more privileged namespace are locked together, so neither reveals the runner's home.
    let script = format!(
        "umount '{home}' 2>/dev/null && echo UNMOUNTED; \
         unshare --user --map-root-user --mount sh -c \"umount -l '{home}' 2>/dev/null && echo NESTED-UNMOUNTED; ls -A '{home}' | wc -l\" || true"
    );
    let out = run(&f, &sh(&f, &script));
    let text = stdout(&out);
    assert!(!text.contains("UNMOUNTED"), "{text}");
    assert!(
        text.trim_end().ends_with('0') || text.trim().is_empty(),
        "{text}"
    );
}

// AC-2: the environment is built from an allowlist; no runner secret is present.
#[test]
fn ac2_the_environment_holds_only_allowlisted_names() {
    let f = fixture(14);
    let parent: HashMap<String, OsString> = [
        ("SAVVAGENT_TOKEN", "sav_agt_planted"),
        ("SAVVAGENT_CLAIM_TOKEN", "sav_clm_planted"),
        ("GH_TOKEN", "gho_planted"),
        ("GITHUB_TOKEN", "ghs_planted"),
        ("AWS_SECRET_ACCESS_KEY", "aws_planted"),
        ("TERM", "xterm-test"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), OsString::from(v)))
    .collect();
    let req = ExecRequest::new("env", &f.workspace, Duration::from_secs(30))
        .env(
            EnvPolicy::new()
                .inherit("TERM")
                .set("ANTHROPIC_API_KEY", "sk-deliberate"),
        )
        .parent_env(parent);
    let out = run(&f, &req);
    assert!(out.status.success());
    let text = stdout(&out);
    for planted in ["planted", "sav_", "gho_", "ghs_"] {
        assert!(!text.contains(planted), "{planted} leaked:\n{text}");
    }
    let mut names: Vec<&str> = text.lines().filter_map(|l| l.split('=').next()).collect();
    names.sort_unstable();
    let mut expected = vec![
        "ALL_PROXY",
        "ANTHROPIC_API_KEY",
        "HOME",
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "LANG",
        "PATH",
        "TERM",
        "TMPDIR",
        "all_proxy",
        "http_proxy",
        "https_proxy",
    ];
    // `env` may print PWD when the shell sets it; nothing else may appear.
    names.retain(|n| *n != "PWD");
    expected.sort_unstable();
    assert_eq!(names, expected);

    // And the real process environment (cargo's variables, CI's) never leaks either.
    let out = run(
        &f,
        &ExecRequest::new("env", &f.workspace, Duration::from_secs(30)),
    );
    for (name, _) in std::env::vars_os() {
        let name = name.to_string_lossy().into_owned();
        if ["PATH", "HOME", "LANG", "TMPDIR"].contains(&name.as_str())
            || name.ends_with("_proxy")
            || name.ends_with("_PROXY")
        {
            continue;
        }
        assert!(!stdout(&out).contains(&format!("{name}=")), "{name} leaked");
    }
}

#[test]
fn ac2_runner_secrets_are_refused_before_anything_starts() {
    let f = fixture(15);
    for policy in [
        EnvPolicy::new().inherit("SAVVAGENT_TOKEN"),
        EnvPolicy::new().set("GH_TOKEN", "x"),
        EnvPolicy::new().inherit("MY_API_TOKEN"),
    ] {
        let req = ExecRequest::new("true", &f.workspace, Duration::from_secs(5)).env(policy);
        assert!(matches!(
            f.exec.run(&req),
            Err(savvagent_sandbox::Error::ForbiddenEnv { .. })
        ));
    }
}

fn http_server() -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let t = thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            let _ = s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nreachable",
            );
        }
    });
    (port, t)
}

// AC-3: egress reaches configured hosts only.
#[test]
fn ac3_egress_reaches_allowlisted_hosts_only() {
    let f = fixture(16);
    let (allowed, server) = http_server();
    let other = TcpListener::bind("127.0.0.1:0").expect("bind other");
    let other_port = other.local_addr().expect("addr").port();
    let egress = EgressAllowlist::new()
        .allow(&format!("127.0.0.1:{allowed}"))
        .expect("rule");

    // Through the proxy to the allowed host: works. (127.0.0.1 here names the runner's host: the
    // proxy resolves and dials it outside the sandbox.)
    let script = format!(
        "curl -sS --max-time 20 --proxytunnel -x \"$HTTPS_PROXY\" http://127.0.0.1:{allowed}/"
    );
    let out = run(&f, &sh(&f, &script).egress(egress.clone()));
    assert!(out.status.success());
    assert_eq!(stdout(&out), "reachable");
    server.join().expect("server");

    // Through the proxy to anything else: refused.
    let script = format!(
        "curl -sS --max-time 20 --proxytunnel -x \"$HTTPS_PROXY\" http://127.0.0.1:{other_port}/"
    );
    let out = run(&f, &sh(&f, &script).egress(egress.clone()));
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("403"));
    assert_eq!(out.egress_denied, vec![format!("127.0.0.1:{other_port}")]);

    // Around the proxy: there is no route out, and the host's loopback isn't the sandbox's.
    let script = format!(
        "curl -sS --noproxy '*' --max-time 10 https://1.1.1.1/ && echo DIRECT-OK; \
         curl -sS --noproxy '*' --max-time 10 http://127.0.0.1:{allowed}/ && echo LOOPBACK-OK; \
         curl -sS --noproxy '*' --max-time 10 https://example.com/ && echo DNS-OK; true"
    );
    let out = run(&f, &sh(&f, &script).egress(egress));
    let text = stdout(&out);
    assert!(!text.contains("-OK"), "{text}");
    drop(other);
}

#[test]
fn ac3_no_allowlist_means_no_egress() {
    let f = fixture(17);
    let out = run(
        &f,
        &sh(
            &f,
            "curl -sS --max-time 10 --proxytunnel -x \"$HTTPS_PROXY\" https://example.com/",
        ),
    );
    assert!(!out.status.success());
    assert_eq!(out.egress_denied, vec!["example.com:443".to_string()]);
}

fn git(dir: &Path, args: &[&str]) {
    let status = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
        .args(args)
        .current_dir(dir)
        .status()
        .expect("git");
    assert!(status.success(), "git {args:?}");
}

// AC-4: .git is read-only to the slot user.
#[test]
fn ac4_git_directory_is_read_only_to_the_slot() {
    let f = fixture(18);
    f.exec.reclaim_workspace(&f.workspace).expect("reclaim");
    git(&f.workspace, &["init", "-q"]);
    fs::write(f.workspace.join("src.txt"), "original\n").expect("src");
    git(&f.workspace, &["add", "."]);
    git(&f.workspace, &["commit", "-qm", "init"]);
    f.exec.prepare_workspace(&f.workspace).expect("prepare");

    let script = "echo changed > src.txt && echo EDIT-OK; \
                  echo new > new.txt && echo CREATE-OK; \
                  touch .git/evil && echo GIT-WRITE; \
                  echo x >> .git/config && echo CONFIG-WRITE; \
                  mkdir -p .git/hooks && echo hook > .git/hooks/pre-commit && echo HOOK-WRITE; \
                  mv .git .git-moved && echo GIT-MOVED; \
                  rm -rf .git 2>/dev/null; true";
    let out = run(&f, &sh(&f, script));
    let text = stdout(&out);
    assert!(
        text.contains("EDIT-OK") && text.contains("CREATE-OK"),
        "{text}"
    );
    for bad in ["GIT-WRITE", "CONFIG-WRITE", "HOOK-WRITE", "GIT-MOVED"] {
        assert!(!text.contains(bad), "{bad}:\n{text}");
    }
    let me = rustix::process::getuid().as_raw();
    let git_dir = fs::metadata(f.workspace.join(".git")).expect(".git survived");
    assert_eq!(git_dir.uid(), me);
    assert!(f.workspace.join(".git/HEAD").is_file() && !f.workspace.join(".git/evil").exists());

    // The runner takes the tree back and commits the slot's edits as itself.
    f.exec.reclaim_workspace(&f.workspace).expect("reclaim");
    assert_eq!(
        fs::metadata(f.workspace.join("new.txt"))
            .expect("new")
            .uid(),
        me
    );
    git(&f.workspace, &["add", "."]);
    git(&f.workspace, &["commit", "-qm", "slot edits"]);
}

#[test]
fn ac4_a_planted_symlink_does_not_steer_the_ownership_walk() {
    let f = fixture(19);
    let state = f.state_file.display().to_string();
    let out = run(
        &f,
        &sh(
            &f,
            &format!("ln -s '{state}' link && mkdir d && ln -s '{state}' d/link"),
        ),
    );
    assert!(out.status.success());
    f.exec.reclaim_workspace(&f.workspace).expect("reclaim");
    f.exec
        .prepare_workspace(&f.workspace)
        .expect("prepare again");
    let meta = fs::metadata(&f.state_file).expect("state");
    assert_eq!(meta.uid(), rustix::process::getuid().as_raw());
    assert_eq!(meta.mode() & 0o777, 0o600);
}

// AC-4: each command has a timeout that kills its whole process group, escapees included.
#[test]
fn ac4_timeout_kills_the_command_and_everything_it_started() {
    let f = fixture(20);
    let script = "setsid sh -c 'while :; do date +%s%N > tick; sleep 0.1; done' & \
                  sh -c 'trap \"\" TERM HUP; sleep 300' & sleep 300";
    let req = ExecRequest::new("sh", &f.workspace, Duration::from_secs(3)).args(["-c", script]);
    let started = Instant::now();
    let out = run(&f, &req);
    assert_eq!(out.status, ExecStatus::TimedOut);
    assert!(
        started.elapsed() < Duration::from_secs(15),
        "{:?}",
        started.elapsed()
    );

    let tick = f.workspace.join("tick");
    thread::sleep(Duration::from_millis(500));
    let first = fs::read_to_string(&tick).unwrap_or_default();
    thread::sleep(Duration::from_millis(800));
    let second = fs::read_to_string(&tick).unwrap_or_default();
    assert!(!first.is_empty(), "the background writer never ran");
    assert_eq!(first, second, "a process outlived the timeout");
}

#[test]
fn exit_codes_and_signals_are_reported() {
    let f = fixture(21);
    assert_eq!(run(&f, &sh(&f, "exit 7")).status, ExecStatus::Exited(7));
    assert_eq!(
        run(&f, &sh(&f, "kill -9 $$")).status,
        ExecStatus::Exited(128 + 9)
    );
    let missing = ExecRequest::new("no-such-program-xyz", &f.workspace, Duration::from_secs(10));
    assert_eq!(run(&f, &missing).status, ExecStatus::Exited(127));
}

#[test]
fn stdin_reaches_the_command_after_the_environment_block() {
    let f = fixture(22);
    let req =
        ExecRequest::new("cat", &f.workspace, Duration::from_secs(10)).stdin("contract text\n");
    let out = run(&f, &req);
    assert!(out.status.success());
    assert_eq!(stdout(&out), "contract text\n");
}

#[test]
fn paths_with_a_symlinked_parent_are_refused() {
    let f = fixture(23);
    let real = f.root.join("real");
    fs::create_dir_all(real.join("sub")).expect("real");
    std::os::unix::fs::symlink(&real, f.root.join("alias")).expect("alias");
    let via_link = f.root.join("alias").join("sub");
    let req = ExecRequest::new("true", &via_link, Duration::from_secs(5));
    assert!(matches!(
        f.exec.run(&req),
        Err(savvagent_sandbox::Error::Invalid(_))
    ));
    let req = ExecRequest::new("true", &f.workspace, Duration::from_secs(5)).expose(&via_link);
    assert!(matches!(
        f.exec.run(&req),
        Err(savvagent_sandbox::Error::Invalid(_))
    ));
}

#[test]
fn the_workspace_root_is_closed_to_other_users() {
    let f = fixture(24);
    let meta = fs::metadata(&f.workspace).expect("workspace");
    assert_eq!(meta.mode() & 0o7777, 0o1770);
    assert_eq!(meta.gid(), f.exec.config().slot.gid);
    assert_eq!(meta.uid(), rustix::process::getuid().as_raw());
    let home = fs::metadata(&f.exec.config().slot_home).expect("home");
    assert_eq!(home.mode() & 0o777, 0o700);
    assert_eq!(home.uid(), f.exec.config().slot.uid);
}

#[test]
fn nested_user_namespaces_are_not_available_to_the_slot() {
    let f = fixture(25);
    let out = run(
        &f,
        &sh(
            &f,
            "unshare --user true && echo NESTED-OK; cat /proc/sys/user/max_user_namespaces",
        ),
    );
    let text = stdout(&out);
    assert!(!text.contains("NESTED-OK"), "{text}");
    assert!(text.trim_end().ends_with('0'), "{text}");
}

#[test]
fn debug_output_of_a_request_hides_secrets() {
    let req = ExecRequest::new("true", "/", Duration::from_secs(1))
        .env(EnvPolicy::new().set("ANTHROPIC_API_KEY", "sk-planted-secret"))
        .stdin("contract with sk-planted-secret");
    let text = format!("{req:?}");
    assert!(!text.contains("sk-planted-secret"), "{text}");
}

#[test]
fn reclaim_home_gives_the_home_and_its_contents_back_to_the_runner() {
    let f = fixture(26);
    let home = f.exec.config().slot_home.clone();
    let out = run(
        &f,
        &sh(
            &f,
            "cd \"$HOME\" && mkdir -p .cache/x && echo hi > .cache/x/f",
        ),
    );
    assert!(out.status.success());
    f.exec.reclaim_home(&home).expect("reclaim home");
    let me = rustix::process::getuid().as_raw();
    for path in [
        home.clone(),
        home.join(".cache"),
        home.join(".cache/x"),
        home.join(".cache/x/f"),
    ] {
        assert_eq!(
            fs::symlink_metadata(&path).expect("stat").uid(),
            me,
            "{}",
            path.display()
        );
    }
    assert_eq!(fs::metadata(&home).expect("home").mode() & 0o777, 0o700);
    // The runner can now remove it.
    fs::remove_dir_all(home.join(".cache")).expect("remove");
}

// AC-3 (RUN-14): a descriptor the runner leaked without O_CLOEXEC doesn't reach the command.
#[test]
fn ac3_an_fd_leaked_without_cloexec_is_not_inherited() {
    let f = fixture(28);
    // rustix adds no O_CLOEXEC on its own: this is the leak foreign code in the runner could make.
    let leaked = rustix::fs::open(
        &f.state_file,
        rustix::fs::OFlags::RDONLY,
        rustix::fs::Mode::empty(),
    )
    .expect("open without O_CLOEXEC");
    let flags = rustix::io::fcntl_getfd(&leaked).expect("fd flags");
    assert!(!flags.contains(rustix::io::FdFlags::CLOEXEC));
    let n = rustix::fd::AsRawFd::as_raw_fd(&leaked);
    let out = run(
        &f,
        &sh(
            &f,
            &format!("[ -e /proc/$$/fd/{n} ] && echo LEAKED; cat <&{n}; ls /proc/$$/fd; true"),
        ),
    );
    let text = stdout(&out);
    assert!(!text.contains("LEAKED") && !text.contains(SECRET), "{text}");
    // The shell's descriptor table (`$$`, not `ls`'s own) holds only the standard streams.
    let fds: Vec<i32> = text.lines().filter_map(|l| l.trim().parse().ok()).collect();
    assert_eq!(fds, vec![0, 1, 2], "{text}");
    drop(leaked);
}
