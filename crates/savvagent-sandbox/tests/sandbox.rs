//! End-to-end tests of the sandbox, one or more per acceptance check of RUN-5.
//!
//! These need what production needs: unprivileged user namespaces, a subordinate uid/gid range
//! for the user running the tests, `newuidmap`/`newgidmap`, util-linux `unshare` and iproute2
//! (README, "Sandbox host setup"; `just ci` needs it on the host). Where that is missing they fail
//! with the setup error; they never skip.

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use savvagent_sandbox::{
    DEFAULT_MEMORY_BYTES, DEFAULT_TASKS, EgressAllowlist, EnvPolicy, ExecOutput, ExecRequest,
    ExecStatus, Executor, LoopbackService, PROXY_PORT, SandboxConfig, SubordinateIds,
};
use savvagent_test_support::write_script;

const SECRET: &str = "sav_clm_runner_state_secret";
/// Set when this test binary runs again as a helper process for one of its own tests (inside a
/// sandbox, or as a stand-in runner); names the role.
const ROLE_VAR: &str = "SANDBOX_TEST_ROLE";

fn role() -> Option<String> {
    std::env::var(ROLE_VAR).ok()
}

/// Arguments that make this test binary run exactly one of its tests, printing as it goes.
fn self_args(test: &str) -> [&str; 4] {
    [test, "--exact", "--nocapture", "--test-threads=1"]
}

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

/// A runner-side service that answers one HTTP request with what it was asked for.
struct HttpService;

impl LoopbackService for HttpService {
    fn serve(&self, conn: std::os::unix::net::UnixStream) {
        let mut reader = BufReader::new(&conn);
        let mut line = String::new();
        let _ = reader.read_line(&mut line);
        let body = format!("served {}", line.trim());
        let _ = (&conn).write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        );
    }
}

// RUN-16: a runner-side service is reached on its loopback port, directly: the proxy variables
// are set, and only `NO_PROXY` keeps curl from sending the request to the egress proxy (which
// would refuse plain HTTP).
#[test]
fn a_loopback_service_is_reached_from_inside() {
    let f = fixture(33);
    let svc: std::sync::Arc<dyn LoopbackService> = std::sync::Arc::new(HttpService);
    let out = run(
        &f,
        &sh(
            &f,
            "test -n \"$HTTP_PROXY\" && test \"$NO_PROXY\" = localhost,127.0.0.1,::1 && \
             curl -sS --max-time 20 http://127.0.0.1:3129/v1/ping",
        )
        .service(3129, svc),
    );
    assert!(out.status.success());
    assert_eq!(stdout(&out), "served GET /v1/ping HTTP/1.1");
    assert!(out.egress_denied.is_empty(), "{:?}", out.egress_denied);
}

#[test]
fn loopback_service_ports_are_validated() {
    let f = fixture(34);
    let svc: std::sync::Arc<dyn LoopbackService> = std::sync::Arc::new(HttpService);
    for ports in [vec![0], vec![PROXY_PORT], vec![3129, 3129]] {
        let mut req = sh(&f, "true");
        for p in &ports {
            req = req.service(*p, std::sync::Arc::clone(&svc));
        }
        assert!(
            matches!(f.exec.run(&req), Err(savvagent_sandbox::Error::Invalid(_))),
            "{ports:?}"
        );
    }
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
    let slot_uid = f.exec.config().slot.uid;
    // Each background process announces itself with a file. The writer appends rather than
    // truncating: `> tick` empties the file before writing it, so a kill between the two left it
    // looking as though the writer never ran (RUN-17).
    let script = "setsid sh -c 'while :; do echo >> tick; sleep 0.1; done' & \
                  sh -c 'trap \"\" TERM HUP; : > stubborn; sleep 300' & sleep 300";
    // The timeout runs from spawn, sandbox setup included; leave a slow runner room to start both.
    let timeout = Duration::from_secs(10);
    let req = ExecRequest::new("sh", &f.workspace, timeout).args(["-c", script]);
    let started = Instant::now();
    let mut child = f.exec.spawn(&req).expect("spawn");

    let tick = f.workspace.join("tick");
    let stubborn = f.workspace.join("stubborn");
    let tick_len = || fs::metadata(&tick).map_or(0, |m| m.len());
    while tick_len() == 0 || !stubborn.exists() {
        assert_eq!(
            child.try_wait().expect("poll"),
            None,
            "the command ended early"
        );
        assert!(
            Instant::now() < child.deadline(),
            "the background processes had not started when the timeout passed"
        );
        thread::sleep(Duration::from_millis(20));
    }

    assert_eq!(child.wait().expect("wait"), ExecStatus::TimedOut);
    assert!(
        started.elapsed() < timeout + Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
    let killed = Instant::now();
    loop {
        let left = live_processes_of(slot_uid);
        if left.is_empty() {
            break;
        }
        assert!(
            killed.elapsed() < Duration::from_secs(5),
            "still running 5 s after the timeout: slot processes {left:?}"
        );
        thread::sleep(Duration::from_millis(50));
    }
    let first = tick_len();
    thread::sleep(Duration::from_millis(800));
    assert_eq!(first, tick_len(), "a process outlived the timeout");
}

/// Waits until no live process of `uid` is left, failing after `within`.
fn wait_for_no_processes_of(uid: u32, within: Duration, what: &str) {
    let since = Instant::now();
    loop {
        let left = live_processes_of(uid);
        if left.is_empty() {
            return;
        }
        assert!(
            since.elapsed() < within,
            "still running {within:?} after {what}: slot processes {left:?}"
        );
        thread::sleep(Duration::from_millis(50));
    }
}

// RUN-23: a request's stop flag kills the whole sandbox through `Executor::run`, escapees
// included, long before its timeout.
#[test]
fn stop_on_kills_the_command_and_everything_it_started_through_run() {
    let f = fixture(38);
    let slot_uid = f.exec.config().slot.uid;
    // As in the timeout test: the writer appends (RUN-17) and each background process announces
    // itself with a file.
    let script = "setsid sh -c 'while :; do echo >> tick; sleep 0.1; done' & \
                  sh -c 'trap \"\" TERM HUP; : > stubborn; sleep 300' & sleep 300";
    let stop = Arc::new(AtomicBool::new(false));
    let req = ExecRequest::new("sh", &f.workspace, Duration::from_secs(600))
        .args(["-c", script])
        .stop_on(Arc::clone(&stop));

    let tick = f.workspace.join("tick");
    let stubborn = f.workspace.join("stubborn");
    let tick_len = {
        let tick = tick.clone();
        move || fs::metadata(&tick).map_or(0, |m| m.len())
    };
    let setter = {
        let stop = Arc::clone(&stop);
        let tick_len = tick_len.clone();
        thread::spawn(move || {
            // Sandbox setup is slow on a loaded host; give it plenty of room (RUN-17).
            let started = Instant::now();
            let announced = loop {
                if tick_len() > 0 && stubborn.exists() {
                    break true;
                }
                if started.elapsed() > Duration::from_secs(60) {
                    break false;
                }
                thread::sleep(Duration::from_millis(20));
            };
            // Set the flag either way, so a failure here doesn't hold `run` for 600 s.
            stop.store(true, Ordering::SeqCst);
            (announced, Instant::now())
        })
    };

    let out = run(&f, &req);
    let returned = Instant::now();
    let (announced, set_at) = setter.join().expect("stop setter");
    assert!(
        announced,
        "the background processes never announced themselves"
    );
    assert_eq!(out.status, ExecStatus::Signaled(9));
    assert!(
        returned.duration_since(set_at) < Duration::from_secs(10),
        "run returned {:?} after the flag was set",
        returned.duration_since(set_at)
    );
    wait_for_no_processes_of(slot_uid, Duration::from_secs(5), "the stop");
    let first = tick_len();
    assert!(first > 0, "the writer never ticked");
    thread::sleep(Duration::from_millis(800));
    assert_eq!(first, tick_len(), "a process outlived the stop");
}

// RUN-23: a flag already set when `run` starts stops the command at once.
#[test]
fn stop_on_set_before_run_kills_the_command() {
    let f = fixture(39);
    let slot_uid = f.exec.config().slot.uid;
    let stop = Arc::new(AtomicBool::new(true));
    let req = ExecRequest::new("sleep", &f.workspace, Duration::from_secs(600))
        .args(["300"])
        .stop_on(stop);
    let started = Instant::now();
    let out = run(&f, &req);
    assert_eq!(out.status, ExecStatus::Signaled(9));
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
    wait_for_no_processes_of(slot_uid, Duration::from_secs(5), "the stop");
}

// RUN-23: a flag that is never set changes nothing about a command that ends on its own.
#[test]
fn stop_on_never_set_leaves_the_command_alone() {
    let f = fixture(40);
    let script = "echo done; exit 3";
    let plain = ExecRequest::new("sh", &f.workspace, Duration::from_secs(600)).args(["-c", script]);
    let started = Instant::now();
    let without = run(&f, &plain);
    let without_took = started.elapsed();
    assert_eq!(without.status, ExecStatus::Exited(3));

    let stop = Arc::new(AtomicBool::new(false));
    let req = plain.clone().stop_on(Arc::clone(&stop));
    let started = Instant::now();
    let out = run(&f, &req);
    let took = started.elapsed();
    assert_eq!(out.status, ExecStatus::Exited(3));
    assert_eq!(stdout(&out), "done\n");
    assert!(!stop.load(Ordering::SeqCst));
    // Sandbox setup time varies on a loaded host: allow generous slack over the flagless run.
    assert!(
        took < without_took + Duration::from_secs(10) && took < Duration::from_secs(60),
        "with a flag {took:?}, without {without_took:?}"
    );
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

// RUN-11 AC-3: a lost claim first asks the agent to stop. `terminate` sends SIGTERM, which a
// command can handle; the sandbox then ends without a kill.
#[test]
fn terminate_asks_the_command_to_stop() {
    let f = fixture(35);
    let script = "trap 'echo got-term > term; exit 0' TERM; : > ready; \
                  while :; do sleep 0.1; done";
    let req = ExecRequest::new("sh", &f.workspace, Duration::from_secs(60)).args(["-c", script]);
    let mut child = f.exec.spawn(&req).expect("spawn");
    let ready = f.workspace.join("ready");
    let started = Instant::now();
    while !ready.exists() {
        assert_eq!(child.try_wait().expect("poll"), None, "ended early");
        assert!(started.elapsed() < Duration::from_secs(20), "never ready");
        thread::sleep(Duration::from_millis(20));
    }
    child.terminate().expect("terminate");
    let status = child
        .wait_timeout(Duration::from_secs(10))
        .expect("wait")
        .expect("the command stopped within 10 s of SIGTERM");
    assert_ne!(status, ExecStatus::TimedOut);
    // Terminating a finished command is a no-op.
    child.terminate().expect("terminate again");
}

/// SIGKILLs every live process of the slot uid when dropped, so a failed stop test doesn't leave a
/// setsid escapee looping on the host. The runner's user owns the slot's user namespace, so it may
/// signal them.
struct KillSlot(u32);

impl Drop for KillSlot {
    fn drop(&mut self) {
        for pid in live_processes_of(self.0) {
            if let Some(pid) = rustix::process::Pid::from_raw(pid as i32) {
                let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
            }
        }
    }
}

fn file_len(path: &Path) -> u64 {
    fs::metadata(path).map_or(0, |m| m.len())
}

/// Wait up to 5 s for every process of the slot uid to be gone.
fn assert_slot_empties(slot_uid: u32, what: &str) {
    let since = Instant::now();
    loop {
        let left = live_processes_of(slot_uid);
        if left.is_empty() {
            return;
        }
        assert!(
            since.elapsed() < Duration::from_secs(5),
            "still running 5 s after {what}: slot processes {left:?}"
        );
        thread::sleep(Duration::from_millis(50));
    }
}

// RUN-59 AC-2 (RUN-23): a stop flag set while `Executor::run` waits kills the whole sandbox,
// escapees included, long before the request's timeout.
#[test]
fn a_stop_flag_set_mid_run_kills_the_command_and_everything_it_started() {
    let f = fixture(38);
    let slot_uid = f.exec.config().slot.uid;
    let _reap = KillSlot(slot_uid);
    // As in the AC-4 timeout test: a setsid writer that escapes the command's session, and a
    // child that ignores SIGTERM. Each announces itself with a file.
    let script = "setsid sh -c 'while :; do echo >> tick; sleep 0.1; done' & \
                  sh -c 'trap \"\" TERM HUP; : > stubborn; sleep 300' & sleep 300";
    let stop = Arc::new(AtomicBool::new(false));
    let req = ExecRequest::new("sh", &f.workspace, Duration::from_secs(600))
        .args(["-c", script])
        .stop_on(Arc::clone(&stop));

    let tick = f.workspace.join("tick");
    let stubborn = f.workspace.join("stubborn");
    // Set the flag once both background processes are running, or after 60 s regardless, so a
    // command that never got that far fails the assertions below instead of hanging the test.
    let tripper = {
        let stop = Arc::clone(&stop);
        let tick = tick.clone();
        thread::spawn(move || {
            let started = Instant::now();
            let ready = loop {
                if file_len(&tick) > 0 && stubborn.exists() {
                    break true;
                }
                if started.elapsed() > Duration::from_secs(60) {
                    break false;
                }
                thread::sleep(Duration::from_millis(20));
            };
            stop.store(true, Ordering::SeqCst);
            (ready, Instant::now())
        })
    };

    let out = run(&f, &req);
    let returned = Instant::now();
    let (ready, tripped) = tripper.join().expect("tripper");
    assert!(
        ready,
        "the background processes had not started within 60 s"
    );
    assert_eq!(out.status, ExecStatus::Signaled(9));
    assert!(
        returned.duration_since(tripped) < Duration::from_secs(10),
        "run returned {:?} after the flag was set",
        returned.duration_since(tripped)
    );
    assert_slot_empties(slot_uid, "the stop");
    let first = file_len(&tick);
    thread::sleep(Duration::from_millis(800));
    assert_eq!(first, file_len(&tick), "a process outlived the stop");
}

// RUN-59 AC-3: a flag already set when `Executor::run` is called stops the command at once.
#[test]
fn a_stop_flag_set_before_run_stops_the_command_at_once() {
    let f = fixture(39);
    let slot_uid = f.exec.config().slot.uid;
    let _reap = KillSlot(slot_uid);
    let req = ExecRequest::new("sleep", &f.workspace, Duration::from_secs(600))
        .args(["300"])
        .stop_on(Arc::new(AtomicBool::new(true)));
    let started = Instant::now();
    let out = run(&f, &req);
    assert_eq!(out.status, ExecStatus::Signaled(9));
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "run returned after {:?}",
        started.elapsed()
    );
    assert_slot_empties(slot_uid, "the stop");
}

// RUN-59 AC-4: a flag that is never set changes nothing about a command that ends on its own.
#[test]
fn a_stop_flag_never_set_leaves_the_result_unchanged() {
    let f = fixture(40);
    let slot_uid = f.exec.config().slot.uid;
    let _reap = KillSlot(slot_uid);
    let script = "echo done; exit 3";
    let plain = ExecRequest::new("sh", &f.workspace, Duration::from_secs(600)).args(["-c", script]);
    let flagged = ExecRequest::new("sh", &f.workspace, Duration::from_secs(600))
        .args(["-c", script])
        .stop_on(Arc::new(AtomicBool::new(false)));

    let started = Instant::now();
    let without = run(&f, &plain);
    let without_took = started.elapsed();
    let started = Instant::now();
    let with = run(&f, &flagged);
    let with_took = started.elapsed();

    for out in [&without, &with] {
        assert_eq!(out.status, ExecStatus::Exited(3));
        assert_eq!(stdout(out), "done\n");
    }
    // Polling the flag adds at most a STOP_POLL to the wait; allow slack for a loaded host.
    assert!(
        with_took < without_took + Duration::from_secs(5),
        "with a flag {with_took:?}, without {without_took:?}"
    );
    assert_slot_empties(slot_uid, "the command exited");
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

/// A copy of this test binary the slot can execute (the build directory may well be 0700), in a
/// directory of its own to expose.
fn slot_readable_self(f: &Fixture) -> (PathBuf, PathBuf) {
    let dir = f.root.join("bin");
    fs::create_dir(&dir).expect("bin dir");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).expect("chmod bin dir");
    let exe = dir.join("sandbox-test");
    fs::copy(std::env::current_exe().expect("test binary"), &exe).expect("copy test binary");
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).expect("chmod test binary");
    (exe, dir)
}

// AC-1 (RUN-14): allocating past the memory limit fails; within it, it works.
#[test]
fn ac1_memory_past_the_limit_is_refused() {
    let f = fixture_with(27, |c| c.limits.memory_bytes = Some(256 << 20));
    let out = run(&f, &sh(&f, "dd if=/dev/zero of=/dev/null bs=512M count=1"));
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    // coreutils words it "memory exhausted" or "IO error: out of memory" depending on version.
    assert!(
        err.contains("memory exhausted") || err.contains("out of memory"),
        "{err}"
    );
    let out = run(&f, &sh(&f, "dd if=/dev/zero of=/dev/null bs=16M count=1"));
    assert!(out.status.success());
}

// AC-1 (RUN-14): forking past the task limit fails with EAGAIN. The forking is done by this test
// binary itself, run again inside the sandbox: a shell would retry a failed fork for seconds.
#[test]
fn ac1_forking_past_the_task_limit_is_refused() {
    const LIMIT: u64 = 16;
    if role().as_deref() == Some("forker") {
        let mut children = Vec::new();
        let mut errno = None;
        for _ in 0..64 {
            match Command::new("sleep").arg("30").spawn() {
                Ok(child) => children.push(child),
                Err(e) => {
                    errno = e.raw_os_error();
                    break;
                }
            }
        }
        println!("SPAWNED {} ERRNO {errno:?}", children.len());
        for mut child in children {
            let _ = child.kill();
            let _ = child.wait();
        }
        return;
    }
    let f = fixture_with(30, |c| c.limits.tasks = Some(LIMIT));
    let (exe, dir) = slot_readable_self(&f);
    let req = ExecRequest::new(&exe, &f.workspace, Duration::from_secs(60))
        .args(self_args("ac1_forking_past_the_task_limit_is_refused"))
        .expose(dir)
        .env(EnvPolicy::new().set(ROLE_VAR, "forker"));
    let out = run(&f, &req);
    assert!(out.status.success());
    let text = stdout(&out);
    // libtest prints the test's name on the same line, ahead of the report.
    let line = text
        .lines()
        .find_map(|l| l.find("SPAWNED ").map(|at| &l[at..]))
        .unwrap_or_else(|| panic!("no report:\n{text}"));
    let mut words = line.split_whitespace().skip(1);
    let spawned: u64 = words.next().and_then(|n| n.parse().ok()).expect("count");
    assert_eq!(line.split_whitespace().last(), Some("Some(11)"), "{line}");
    // The harness's own threads count too, so fewer than LIMIT children fit, but some do.
    assert!(spawned > 0 && spawned < LIMIT, "{line}");
}

// RUN-14: a process that uses up its CPU time is killed.
#[test]
fn cpu_time_past_the_limit_kills_the_process() {
    let f = fixture_with(31, |c| c.limits.cpu_seconds = Some(1));
    let started = Instant::now();
    let out = run(&f, &sh(&f, "while :; do :; done"));
    // SIGKILL (soft and hard limits are equal); SIGXCPU accepted too.
    assert!(
        matches!(
            out.status,
            ExecStatus::Exited(137) | ExecStatus::Exited(152)
        ),
        "{:?}",
        out.status
    );
    assert!(started.elapsed() < Duration::from_secs(20));
}

// RUN-14: with no explicit configuration, memory and tasks are bounded, core dumps are off and the
// command is the OOM killer's first choice. (Defaults above the host's hard limits are clamped, and
// this test then fails: the host's limits are below what the defaults assume.)
#[test]
fn default_limits_apply() {
    let f = fixture(32);
    let out = run(&f, &sh(&f, "cat /proc/self/limits"));
    assert!(out.status.success());
    let text = stdout(&out);
    let limit = |name: &str| {
        let line = text
            .lines()
            .find(|l| l.starts_with(name))
            .unwrap_or_else(|| panic!("{name} missing:\n{text}"));
        let fields: Vec<&str> = line[name.len()..].split_whitespace().collect();
        (fields[0].to_string(), fields[1].to_string())
    };
    let mem = DEFAULT_MEMORY_BYTES.to_string();
    assert_eq!(limit("Max data size"), (mem.clone(), mem));
    let tasks = DEFAULT_TASKS.to_string();
    assert_eq!(limit("Max processes"), (tasks.clone(), tasks));
    assert_eq!(limit("Max core file size"), ("0".into(), "0".into()));
    let out = run(&f, &sh(&f, "cat /proc/self/oom_score_adj"));
    assert_eq!(stdout(&out).trim(), "1000");
}

/// Pids of the processes whose parent is `parent`, from `/proc`.
fn children_of(parent: u32) -> Vec<u32> {
    let mut found = Vec::new();
    for entry in fs::read_dir("/proc").expect("/proc").flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        // The command name is in parentheses and may contain spaces; the fields after it don't.
        let after = &stat[stat.rfind(')').map_or(0, |i| i + 1)..];
        let ppid = after
            .split_whitespace()
            .nth(1)
            .and_then(|p| p.parse::<u32>().ok());
        if ppid == Some(parent) {
            found.push(pid);
        }
    }
    found
}

/// Pids of live (not zombie) processes whose real uid is `uid`.
fn live_processes_of(uid: u32) -> Vec<u32> {
    let mut found = Vec::new();
    for entry in fs::read_dir("/proc").expect("/proc").flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) else {
            continue;
        };
        let field = |name: &str| {
            status
                .lines()
                .find_map(|l| l.strip_prefix(name))
                .map(str::trim)
                .unwrap_or_default()
                .to_string()
        };
        let real_uid = field("Uid:").split_whitespace().next().map(str::to_string);
        if real_uid == Some(uid.to_string()) && !field("State:").starts_with('Z') {
            found.push(pid);
        }
    }
    found
}

fn is_gone_or_zombie(pid: u32) -> bool {
    match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Err(_) => true,
        Ok(stat) => stat[stat.rfind(')').map_or(0, |i| i + 1)..]
            .split_whitespace()
            .next()
            .is_some_and(|state| state == "Z" || state == "X"),
    }
}

/// Kills the stand-in runner's sandbox if an assertion fails, so a failing run doesn't leave the
/// slot's processes behind: their process group is the `unshare` process's, which runs as us.
struct KillGroups(Vec<u32>);

impl Drop for KillGroups {
    fn drop(&mut self) {
        for &pgid in &self.0 {
            if let Some(pid) = rustix::process::Pid::from_raw(pgid as i32) {
                let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
            }
        }
    }
}

// AC-2 (RUN-14): when the runner is SIGKILLed mid-command, its sandbox dies with it. The runner
// here is this test binary run again as a separate process, which the test then kills.
#[test]
fn ac2_killing_the_runner_kills_the_sandbox() {
    const TEST: &str = "ac2_killing_the_runner_kills_the_sandbox";
    if role().as_deref() == Some("runner") {
        let var = |name: &str| PathBuf::from(std::env::var_os(name).expect(name));
        let ids = SubordinateIds::for_current_user().expect("subordinate ids");
        let slot_index: u32 = std::env::var("SANDBOX_TEST_SLOT")
            .expect("slot")
            .parse()
            .expect("slot index");
        let config = SandboxConfig::new(
            ids.slot(slot_index).expect("slot ids"),
            var("SANDBOX_TEST_HOME"),
            PathBuf::from(env!("CARGO_BIN_EXE_savvagent-sandbox-helper")),
            var("SANDBOX_TEST_RUNTIME"),
        );
        let exec = Executor::new(config).expect("executor");
        let workspace = var("SANDBOX_TEST_WORKSPACE");
        let script = "setsid sh -c 'while :; do date +%s%N > tick; sleep 0.1; done' & sleep 300";
        let child = exec
            .spawn(
                &ExecRequest::new("sh", &workspace, Duration::from_secs(600)).args(["-c", script]),
            )
            .expect("spawn");
        let tick = workspace.join("tick");
        let started = Instant::now();
        while !tick.exists() {
            assert!(started.elapsed() < Duration::from_secs(30), "no tick");
            thread::sleep(Duration::from_millis(50));
        }
        println!("SANDBOX-RUNNING");
        // Hold the sandbox until the test kills this process.
        thread::sleep(Duration::from_secs(600));
        drop(child);
        return;
    }

    let slot_index = 29;
    let f = fixture(slot_index);
    let slot_uid = f.exec.config().slot.uid;
    let mut runner = Command::new(std::env::current_exe().expect("test binary"))
        .args(self_args(TEST))
        .env(ROLE_VAR, "runner")
        .env("SANDBOX_TEST_SLOT", slot_index.to_string())
        .env("SANDBOX_TEST_HOME", &f.exec.config().slot_home)
        .env("SANDBOX_TEST_RUNTIME", &f.exec.config().runtime_dir)
        .env("SANDBOX_TEST_WORKSPACE", &f.workspace)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start the stand-in runner");
    let runner_pid = runner.id();
    let mut lines = BufReader::new(runner.stdout.take().expect("stdout")).lines();
    let ready = lines.any(|l| l.is_ok_and(|l| l.contains("SANDBOX-RUNNING")));
    // The sandbox's outer process is the runner's child and leads its own process group.
    let sandbox = children_of(runner_pid);
    let _guard = KillGroups(sandbox.clone());
    assert!(ready, "the stand-in runner never started its sandbox");
    assert!(!sandbox.is_empty(), "no sandbox process under the runner");
    assert!(
        !live_processes_of(slot_uid).is_empty(),
        "nothing runs as the slot"
    );

    rustix::process::kill_process(
        rustix::process::Pid::from_child(&runner),
        rustix::process::Signal::KILL,
    )
    .expect("kill the runner");
    runner.wait().expect("reap the runner");

    let killed = Instant::now();
    loop {
        let left = live_processes_of(slot_uid);
        let outer_done = sandbox.iter().all(|&pid| is_gone_or_zombie(pid));
        if left.is_empty() && outer_done {
            break;
        }
        assert!(
            killed.elapsed() < Duration::from_secs(5),
            "still running 5 s after the runner died: slot processes {left:?}, sandbox {sandbox:?}"
        );
        thread::sleep(Duration::from_millis(50));
    }
    let tick = f.workspace.join("tick");
    let first = fs::read_to_string(&tick).unwrap_or_default();
    thread::sleep(Duration::from_millis(800));
    assert_eq!(first, fs::read_to_string(&tick).unwrap_or_default());
}

/// A world-writable tool directory with a world-writable file and a script: only the mount can
/// stop the slot writing to it.
fn tool_dir(f: &Fixture) -> PathBuf {
    let dir = f.root.join("tool");
    fs::create_dir_all(dir.join("bin")).expect("tool dir");
    let script = dir.join("bin").join("hello");
    write_script(&script, "#!/bin/sh\necho tool-ran\n");
    fs::write(dir.join("data"), "tool-data").expect("data");
    fs::set_permissions(dir.join("data"), fs::Permissions::from_mode(0o666)).expect("chmod data");
    for d in [&dir, &dir.join("bin")] {
        fs::set_permissions(d, fs::Permissions::from_mode(0o777)).expect("chmod dir");
    }
    dir
}

// RUN-28: a read-only exposure can be read and executed from, never written to, even where unix
// permissions would let the slot write; the same tree exposed writable can be.
#[test]
fn a_read_only_exposure_is_readable_and_executable_but_not_writable() {
    let f = fixture(36);
    let dir = tool_dir(&f);
    let d = dir.display().to_string();
    let script = format!(
        "cat '{d}/data'; echo; '{d}/bin/hello'; \
         echo x >> '{d}/data' && echo WROTE-FILE; \
         touch '{d}/new' && echo MADE-FILE; \
         mkdir '{d}/sub' && echo MADE-DIR; \
         grep -E \" {d} \" /proc/self/mounts"
    );
    let out = run(&f, &sh(&f, &script).expose_read_only(&dir));
    let text = stdout(&out);
    assert!(text.contains("tool-data"), "{text}");
    assert!(text.contains("tool-ran"), "{text}");
    for marker in ["WROTE-FILE", "MADE-FILE", "MADE-DIR"] {
        assert!(!text.contains(marker), "{marker}: {text}");
    }
    let mount = text
        .lines()
        .find(|l| l.contains(&format!(" {d} ")))
        .expect("the exposure is a mount");
    let options = mount.split_whitespace().nth(3).expect("mount options");
    for flag in ["ro", "nosuid", "nodev"] {
        assert!(options.split(',').any(|o| o == flag), "{flag}: {mount}");
    }
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("Read-only file system"),
        "the write failed on the mount, not on permissions"
    );
    assert_eq!(
        fs::read_to_string(dir.join("data")).expect("data"),
        "tool-data"
    );
    assert!(!dir.join("new").exists() && !dir.join("sub").exists());

    // The control: the same tree exposed writable is written to.
    let out = run(
        &f,
        &sh(&f, &format!("echo x >> '{d}/data' && echo WROTE-FILE")).expose(&dir),
    );
    assert!(stdout(&out).contains("WROTE-FILE"));
}

// RUN-28: a read-only exposure must be a canonical directory path, like a writable one.
#[test]
fn a_read_only_exposure_through_a_symlink_is_refused() {
    let f = fixture(37);
    let real = f.root.join("real-tool");
    fs::create_dir_all(real.join("bin")).expect("real");
    std::os::unix::fs::symlink(&real, f.root.join("tool-link")).expect("link");
    for path in [
        f.root.join("tool-link"),
        f.root.join("tool-link").join("bin"),
    ] {
        let req =
            ExecRequest::new("true", &f.workspace, Duration::from_secs(5)).expose_read_only(&path);
        assert!(
            matches!(f.exec.run(&req), Err(savvagent_sandbox::Error::Invalid(_))),
            "{}",
            path.display()
        );
    }
    let req = ExecRequest::new("true", &f.workspace, Duration::from_secs(5))
        .expose_read_only("relative/tool");
    assert!(f.exec.run(&req).is_err());
    // A directory holding a hidden one (here `/run`) would undo the hiding.
    let req = ExecRequest::new("true", &f.workspace, Duration::from_secs(5)).expose_read_only("/");
    assert!(
        matches!(f.exec.run(&req), Err(savvagent_sandbox::Error::Invalid(m)) if m.contains("hidden")),
    );
}
