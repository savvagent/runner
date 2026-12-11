//! `savvagent-sandbox-helper`: the code that runs inside the namespaces.
//!
//! The runner starts it through `unshare`, so it begins as namespace root: the runner's own uid on
//! the host, with capabilities over the new namespaces only. Its environment is fixed and minimal;
//! nothing the request chose reaches a process that runs with these privileges. Whatever the
//! subcommand, it first closes every descriptor above stderr it inherited. It has three
//! subcommands:
//!
//! - `init` is PID 1 of the sandbox. It brings `lo` up, covers the hidden paths with tmpfs,
//!   mounts the exposed trees back (the read-only ones without their submounts, remounted
//!   read-only, nosuid and nodev), holds the runner's lifeline (and exits when the runner dies),
//!   runs the egress bridge (`127.0.0.1:<port>` to the runner's
//!   proxy socket) and one bridge per loopback service (`127.0.0.1:<service port>` to its
//!   socket), starts `drop` with stdin inherited, reaps every process, and exits with the
//!   command's status (`128 + signal` when the command was killed by a signal). When it exits the
//!   kernel kills everything left in the PID namespace.
//! - `drop` is single-threaded, so the per-thread id syscalls apply to the whole process. It reads
//!   the environment block from the head of stdin byte by byte through the raw fd (no buffering,
//!   so the command's stdin starts exactly after the block), raises its OOM score to the maximum,
//!   drops every group, sets the gid and
//!   uid to the slot's, sets `no_new_privs` and a `022` umask, checks the drop took, sets the
//!   resource limits, and only then execs the command with that environment.
//! - `chown` runs [`crate::workspace::chown_tree`] for `prepare_workspace` and friends.
//!
//! Exit code 125 means the helper itself failed (its reason is on stderr); 127 means the command
//! could not be executed.

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::net::TcpListener;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::thread;

use rustix::fs::{CWD, Mode, OFlags};
use rustix::mount::{MountFlags, MoveMountFlags, OpenTreeFlags};

use crate::env::decode_block;
use crate::proxy::{LIFELINE_NAME, SOCKET_NAME};
use crate::relay::{Slot, relay};
use crate::service::socket_name;

pub(crate) const HELPER_FAILED: i32 = 125;
const EXEC_FAILED: i32 = 127;
/// The fixed `PATH` of every process that runs with namespace-root privileges.
pub(crate) const TRUSTED_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

#[derive(Debug, Default)]
struct Args {
    uid: Option<u32>,
    gid: Option<u32>,
    socket_dir: Option<PathBuf>,
    port: Option<u16>,
    services: Vec<u16>,
    ip: Option<PathBuf>,
    hide: Vec<PathBuf>,
    private: Vec<PathBuf>,
    expose: Vec<PathBuf>,
    expose_ro: Vec<PathBuf>,
    cwd: Option<PathBuf>,
    from: Option<(u32, u32)>,
    to: Option<(u32, u32)>,
    skip: Vec<String>,
    include_root: bool,
    refuse_hard_links: bool,
    root_group: Option<u32>,
    memory: Option<u64>,
    tasks: Option<u64>,
    cpu: Option<u64>,
    rest: Vec<OsString>,
}

fn parse_pair(s: &str) -> Option<(u32, u32)> {
    let (a, b) = s.split_once(':')?;
    Some((a.parse().ok()?, b.parse().ok()?))
}

fn parse(mut it: impl Iterator<Item = OsString>) -> Result<Args, String> {
    let mut a = Args::default();
    while let Some(flag) = it.next() {
        if flag == "--" {
            a.rest = it.collect();
            break;
        }
        let flag = flag.to_string_lossy().into_owned();
        match flag.as_str() {
            "--include-root" => {
                a.include_root = true;
                continue;
            }
            "--refuse-hard-links" => {
                a.refuse_hard_links = true;
                continue;
            }
            _ => {}
        }
        let value = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        let text = value.to_string_lossy().into_owned();
        let num = |t: &str| {
            t.parse::<u32>()
                .map_err(|_| format!("{flag}: not a number"))
        };
        let limit = |t: &str| {
            t.parse::<u64>()
                .map_err(|_| format!("{flag}: not a number"))
        };
        match flag.as_str() {
            "--uid" => a.uid = Some(num(&text)?),
            "--gid" => a.gid = Some(num(&text)?),
            "--port" => a.port = Some(text.parse().map_err(|_| "--port: not a port".to_string())?),
            "--service" => a.services.push(
                text.parse()
                    .map_err(|_| "--service: not a port".to_string())?,
            ),
            "--socket-dir" => a.socket_dir = Some(value.into()),
            "--ip" => a.ip = Some(value.into()),
            "--hide" => a.hide.push(value.into()),
            "--private" => a.private.push(value.into()),
            "--expose" => a.expose.push(value.into()),
            "--expose-ro" => a.expose_ro.push(value.into()),
            "--cwd" => a.cwd = Some(value.into()),
            "--from" => a.from = Some(parse_pair(&text).ok_or("--from: want uid:gid")?),
            "--to" => a.to = Some(parse_pair(&text).ok_or("--to: want uid:gid")?),
            "--skip" => a.skip.push(text),
            "--root-group" => a.root_group = Some(num(&text)?),
            "--memory" => a.memory = Some(limit(&text)?),
            "--tasks" => a.tasks = Some(limit(&text)?),
            "--cpu" => a.cpu = Some(limit(&text)?),
            other => return Err(format!("unknown flag {other}")),
        }
    }
    Ok(a)
}

fn req<T>(v: Option<T>, name: &str) -> Result<T, String> {
    v.ok_or_else(|| format!("missing {name}"))
}

/// Close every descriptor above stderr that the helper inherited.
///
/// `unshare` passes on whatever the runner left open without `O_CLOEXEC`, and a descriptor that
/// foreign code in the runner leaked (a state file, a socket) would otherwise reach the sandboxed
/// command through `init` and `drop`. The runner can't know what leaked, so the helper closes
/// everything past 0-2 itself, first thing in `main`: the process is still single-threaded and
/// owns no descriptor of its own, so nothing closed here is in use. Neither std nor rustix can
/// close a descriptor known only by number without `unsafe`, hence `nix`.
fn close_inherited_fds() -> Result<(), String> {
    let fds: Vec<i32> = std::fs::read_dir("/proc/self/fd")
        .map_err(|e| format!("list inherited descriptors: {e}"))?
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
        .filter(|&fd: &i32| fd > 2)
        .collect();
    for fd in fds {
        match nix::unistd::close(fd) {
            // The listing's own descriptor, already closed when the iterator was dropped.
            Ok(()) | Err(nix::errno::Errno::EBADF) => {}
            Err(e) => return Err(format!("close inherited descriptor {fd}: {e}")),
        }
    }
    Ok(())
}

/// Print a failure on stderr. Not `eprintln!`, which panics (exit 101 instead of 125) when the
/// runner that held the other end of the pipe is gone.
fn report(msg: &str) {
    let _ = writeln!(io::stderr(), "savvagent-sandbox-helper: {msg}");
}

/// Entry point of the helper binary; returns the process exit code.
pub fn main() -> i32 {
    if let Err(msg) = close_inherited_fds() {
        report(&msg);
        return HELPER_FAILED;
    }
    let mut args = std::env::args_os().skip(1);
    let sub = args.next().map(|s| s.to_string_lossy().into_owned());
    let result = parse(args).and_then(|a| match sub.as_deref() {
        Some("init") => init(a),
        Some("drop") => drop_and_exec(a),
        Some("chown") => chown(a),
        _ => Err("usage: savvagent-sandbox-helper init|drop|chown ...".to_string()),
    });
    match result {
        Ok(code) => code,
        Err(msg) => {
            report(&msg);
            HELPER_FAILED
        }
    }
}

fn chown(a: Args) -> Result<i32, String> {
    // The walk holds one descriptor per directory level of the pending work, and a slot can make
    // its tree as deep as it likes. Lift the soft descriptor limit to the hard one so a deep tree
    // doesn't hit EMFILE at the usual 1024. Best effort: if it fails, the walk still reports
    // EMFILE as an error rather than skipping anything.
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    let nofile = getrlimit(Resource::Nofile);
    let _ = setrlimit(
        Resource::Nofile,
        Rlimit {
            current: nofile.maximum,
            maximum: nofile.maximum,
        },
    );
    let root = a
        .rest
        .first()
        .map(PathBuf::from)
        .ok_or("chown needs a path")?;
    let skip: Vec<&str> = a.skip.iter().map(String::as_str).collect();
    crate::workspace::chown_tree(
        &root,
        req(a.from, "--from")?,
        req(a.to, "--to")?,
        &skip,
        a.include_root,
        a.refuse_hard_links,
    )
    .map_err(|e| format!("chown {}: {e}", root.display()))?;
    if let Some(gid) = a.root_group {
        rustix::fs::chownat(
            CWD,
            &root,
            None,
            Some(rustix::fs::Gid::from_raw(gid)),
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(os_err(format_args!("chgrp {}", root.display())))?;
    }
    Ok(0)
}

/// Open a directory as `O_PATH`, refusing a symlink anywhere in the path.
fn open_no_symlinks(path: &Path) -> Result<OwnedFd, String> {
    rustix::fs::openat2(
        CWD,
        path,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        rustix::fs::ResolveFlags::NO_SYMLINKS,
    )
    .map_err(os_err(format_args!(
        "open {} (symlinks refused)",
        path.display()
    )))
}

/// Remounts the bind mount at `path` read-only, nosuid and nodev. The flags the mount already has
/// are kept: in the sandbox's user namespace the kernel refuses to clear `noexec` or to change
/// the atime setting of a mount locked by the host's namespace, and a remount that names no
/// atime flag means `relatime`, so a `noatime` or `strictatime` mount must be named as such.
fn remount_read_only(path: &Path) -> Result<(), String> {
    use rustix::fs::StatVfsMountFlags as Has;
    let current = rustix::fs::statvfs(path)
        .map_err(os_err(format_args!("statvfs {}", path.display())))?
        .f_flag;
    let mut flags = MountFlags::BIND | MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV;
    for (has, keep) in [
        (Has::NOEXEC, MountFlags::NOEXEC),
        (Has::NOATIME, MountFlags::NOATIME),
        (Has::NODIRATIME, MountFlags::NODIRATIME),
    ] {
        if current.contains(has) {
            flags |= keep;
        }
    }
    if !current.intersects(Has::NOATIME | Has::RELATIME) {
        flags |= MountFlags::STRICTATIME;
    }
    rustix::mount::mount_remount(path, flags, c"")
        .map_err(os_err(format_args!("remount {} read-only", path.display())))
}

fn os_err(what: impl std::fmt::Display) -> impl FnOnce(rustix::io::Errno) -> String {
    move |e| format!("{what}: {e}")
}

fn init(a: Args) -> Result<i32, String> {
    let uid = req(a.uid, "--uid")?;
    let gid = req(a.gid, "--gid")?;
    let socket_dir = req(a.socket_dir, "--socket-dir")?;
    let port = req(a.port, "--port")?;
    let ip = req(a.ip, "--ip")?;
    let cwd = req(a.cwd, "--cwd")?;
    if a.rest.is_empty() {
        return Err("no command".into());
    }

    // Everything that will be hidden must be reachable first: the proxy socket's directory by fd
    // (connected through /proc/self/fd), the exposed trees as detached clones.
    let socket_dir_fd: OwnedFd = rustix::fs::open(
        &socket_dir,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(os_err(format_args!("open {}", socket_dir.display())))?;
    hold_lifeline(&socket_dir_fd)?;
    let mut exposes: Vec<(PathBuf, OwnedFd, bool)> = Vec::new();
    let all = a
        .expose
        .iter()
        .map(|p| (p, false))
        .chain(a.expose_ro.iter().map(|p| (p, true)));
    for (path, read_only) in all {
        // Every component must be a real directory: a symlinked parent (which a slot could plant
        // in a tree it writes) would otherwise mount some other runner directory back in. The
        // path is opened once with symlinks refused, and that descriptor is what gets cloned.
        let fd = open_no_symlinks(path)?;
        // A read-only tree comes without its submounts: the read-only remount below covers one
        // mount only, so a writable mount nested inside must not come along.
        let mut flags = OpenTreeFlags::OPEN_TREE_CLONE
            | OpenTreeFlags::OPEN_TREE_CLOEXEC
            | OpenTreeFlags::AT_EMPTY_PATH;
        if !read_only {
            flags |= OpenTreeFlags::AT_RECURSIVE;
        }
        let tree = rustix::mount::open_tree(&fd, c"", flags)
            .map_err(os_err(format_args!("clone mount of {}", path.display())))?;
        exposes.push((path.clone(), tree, read_only));
    }
    // Parents before children, so a nested expose lands on top of its parent's.
    exposes.sort_by_key(|(p, _, _)| p.as_os_str().len());

    let status = Command::new(&ip)
        .args(["link", "set", "lo", "up"])
        .env_clear()
        .env("PATH", TRUSTED_PATH)
        .stdin(Stdio::null())
        .status()
        .map_err(|e| format!("run {}: {e}", ip.display()))?;
    if !status.success() {
        return Err(format!("{} link set lo up failed: {status}", ip.display()));
    }

    let tmpfs = |path: &Path, mode: &std::ffi::CStr| -> Result<(), String> {
        if !path.exists() {
            return Ok(());
        }
        rustix::mount::mount(
            "tmpfs",
            path,
            "tmpfs",
            MountFlags::NOSUID | MountFlags::NODEV,
            mode,
        )
        .map_err(os_err(format_args!("mount tmpfs on {}", path.display())))
    };
    for path in &a.hide {
        tmpfs(path, c"mode=0755,size=1m,nr_inodes=4096")?;
    }
    for path in &a.private {
        tmpfs(path, c"mode=1777,size=1g,nr_inodes=262144")?;
    }
    // The parents recreated here (on the hide and private tmpfs mounts) must be traversable by
    // the slot, or it can't reach its cwd or home by absolute path. They would inherit the
    // runner's umask, which may well be 077; the command's own umask is set again below.
    rustix::process::umask(Mode::from_raw_mode(0o022));
    for (path, tree, read_only) in &exposes {
        std::fs::create_dir_all(path).map_err(|e| format!("create {}: {e}", path.display()))?;
        let target = open_no_symlinks(path)?;
        rustix::mount::move_mount(
            tree,
            c"",
            &target,
            c"",
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
        )
        .map_err(os_err(format_args!("mount {} back", path.display())))?;
        if *read_only {
            remount_read_only(path)?;
        }
    }

    // Nested user namespaces would let the slot become root of a namespace of its own: more
    // kernel surface, nothing a build needs. The limit is per user namespace, so this binds the
    // sandbox only.
    std::fs::write("/proc/sys/user/max_user_namespaces", "0")
        .map_err(|e| format!("limit nested user namespaces: {e}"))?;

    // The egress bridge, then one per loopback service, each to its socket in the runner's
    // private directory (reached through the descriptor opened before the mounts).
    let mut bridges = vec![(port, SOCKET_NAME.to_string())];
    bridges.extend(a.services.iter().map(|p| (*p, socket_name(*p))));
    for (port, socket) in bridges {
        let listener = TcpListener::bind(("127.0.0.1", port))
            .map_err(|e| format!("bind bridge on port {port}: {e}"))?;
        let upstream = PathBuf::from(format!(
            "/proc/self/fd/{}/{socket}",
            rustix::fd::AsRawFd::as_raw_fd(&socket_dir_fd)
        ));
        thread::Builder::new()
            .name("bridge".into())
            .spawn(move || bridge(listener, upstream))
            .map_err(|e| format!("start bridge: {e}"))?;
    }

    let mut cmd = Command::new("/proc/self/exe");
    cmd.arg("drop")
        .args(["--uid", &uid.to_string(), "--gid", &gid.to_string()]);
    for (flag, value) in [
        ("--memory", a.memory),
        ("--tasks", a.tasks),
        ("--cpu", a.cpu),
    ] {
        if let Some(n) = value {
            cmd.args([flag, &n.to_string()]);
        }
    }
    cmd.arg("--")
        .args(&a.rest)
        .current_dir(&cwd)
        .env_clear()
        .env("PATH", TRUSTED_PATH);
    let child = cmd.spawn().map_err(|e| format!("start the command: {e}"))?;
    let child_pid = rustix::process::Pid::from_child(&child);

    // As PID 1, reap every orphan; return when the command itself exits.
    loop {
        match rustix::process::wait(rustix::process::WaitOptions::empty()) {
            Ok(Some((pid, status))) if pid == child_pid => {
                if let Some(code) = status.exit_status() {
                    return Ok(code);
                }
                if let Some(sig) = status.terminating_signal() {
                    return Ok(128 + sig);
                }
                return Ok(HELPER_FAILED);
            }
            Ok(_) => continue,
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(format!("wait: {e}")),
        }
    }
}

/// Exit, and so take the whole PID namespace down, as soon as the runner process is gone (see
/// `EgressProxy::start`): the runner's end of the lifeline only ever closes, it never sends.
fn hold_lifeline(socket_dir: &OwnedFd) -> Result<(), String> {
    let path = PathBuf::from(format!(
        "/proc/self/fd/{}/{LIFELINE_NAME}",
        rustix::fd::AsRawFd::as_raw_fd(socket_dir)
    ));
    let mut lifeline =
        UnixStream::connect(&path).map_err(|e| format!("connect to the runner's lifeline: {e}"))?;
    thread::Builder::new()
        .name("lifeline".into())
        .spawn(move || {
            let mut byte = [0u8; 1];
            loop {
                match lifeline.read(&mut byte) {
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    _ => break,
                }
            }
            // Not `eprintln!`: stderr is a pipe to the runner, most likely dead by now, and
            // `eprintln!` panics on EPIPE, which would end this thread instead of the sandbox.
            let _ = writeln!(
                io::stderr(),
                "savvagent-sandbox-helper: the runner went away; stopping the sandbox"
            );
            std::process::exit(HELPER_FAILED);
        })
        .map_err(|e| format!("start the lifeline watch: {e}"))?;
    Ok(())
}

fn bridge(listener: TcpListener, upstream: PathBuf) {
    // This runs as the runner's uid on the host, so its threads count against the runner's
    // process limit: connections are capped and relays always end (see `relay`).
    let active = Arc::new(AtomicUsize::new(0));
    for conn in listener.incoming() {
        let Ok(conn) = conn else {
            thread::sleep(std::time::Duration::from_millis(50));
            continue;
        };
        let Some(slot) = Slot::take(&active) else {
            continue;
        };
        let upstream = upstream.clone();
        let _ = thread::Builder::new()
            .name("bridge-conn".into())
            .spawn(move || {
                let _slot = slot;
                if let Ok(server) = UnixStream::connect(&upstream) {
                    let _ = relay(conn, server);
                }
            });
    }
}

/// Unbuffered reads from fd 0, so nothing past the environment block is consumed.
struct RawStdin;

impl Read for RawStdin {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let stdin = io::stdin();
        Ok(rustix::io::read(stdin.as_fd(), buf)?)
    }
}

/// Set the command's rlimits (see `crate::limits`), soft and hard alike, so neither the command
/// nor anything it starts can raise them. Runs after the switch to the slot's uid, with no
/// capabilities left, so a limit can only be lowered: one above the hard limit the runner itself
/// runs under is clamped to that hard limit rather than failing every command.
fn apply_limits(a: &Args) -> Result<(), String> {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    let limits = [
        (Resource::Data, a.memory, "memory"),
        (Resource::Nproc, a.tasks, "tasks"),
        (Resource::Cpu, a.cpu, "cpu time"),
        // Always: a core file of a process holding the model API key would land in the slot's tree.
        (Resource::Core, Some(0), "core dumps"),
    ];
    for (resource, value, what) in limits {
        let Some(n) = value else { continue };
        let n = getrlimit(resource).maximum.map_or(n, |hard| n.min(hard));
        setrlimit(
            resource,
            Rlimit {
                current: Some(n),
                maximum: Some(n),
            },
        )
        .map_err(os_err(format_args!("limit {what}")))?;
    }
    Ok(())
}

fn drop_and_exec(a: Args) -> Result<i32, String> {
    let uid = req(a.uid, "--uid")?;
    let gid = req(a.gid, "--gid")?;
    let (program, args) = a.rest.split_first().ok_or("no command")?;
    let env = decode_block(&mut RawStdin).map_err(|e| format!("read the environment: {e}"))?;

    // Under memory pressure the kernel must kill sandboxed code before the runner: memory is
    // bounded per process only. Raising one's own score needs no privilege and is inherited, but
    // it has to happen before the uid switch, which makes `/proc/self` unwritable to the process.
    std::fs::write("/proc/self/oom_score_adj", "1000")
        .map_err(|e| format!("make the command the OOM killer's first choice: {e}"))?;
    rustix::thread::set_thread_groups(&[]).map_err(os_err("drop groups"))?;
    let g = rustix::fs::Gid::from_raw(gid);
    rustix::thread::set_thread_res_gid(g, g, g).map_err(os_err("set gid"))?;
    let u = rustix::fs::Uid::from_raw(uid);
    rustix::thread::set_thread_res_uid(u, u, u).map_err(os_err("set uid"))?;
    rustix::thread::set_no_new_privs(true).map_err(os_err("set no_new_privs"))?;
    // Whatever the runner's umask, files the slot creates must stay readable to the runner, which
    // stages and commits them after reclaiming the tree.
    rustix::process::umask(Mode::from_raw_mode(0o022));
    let groups = rustix::process::getgroups().map_err(os_err("read groups"))?;
    if !groups.is_empty() {
        return Err("supplementary groups survived the privilege drop".into());
    }
    if rustix::process::getuid().as_raw() != uid
        || rustix::process::geteuid().as_raw() != uid
        || rustix::process::getgid().as_raw() != gid
        || rustix::process::getegid().as_raw() != gid
    {
        return Err("the privilege drop did not take".into());
    }
    apply_limits(&a)?;

    let err = Command::new(program)
        .args(args)
        .env_clear()
        .envs(env)
        .exec();
    eprintln!(
        "savvagent-sandbox-helper: cannot execute {}: {err}",
        String::from_utf8_lossy(program.as_bytes())
    );
    Ok(EXEC_FAILED)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_init_arguments() {
        let a = parse(
            os(&[
                "--uid", "100", "--gid", "200", "--port", "3128", "--hide", "/home/r", "--expose",
                "/w", "--cwd", "/w", "--", "sh", "-c", "id",
            ])
            .into_iter(),
        )
        .expect("parse");
        assert_eq!((a.uid, a.gid, a.port), (Some(100), Some(200), Some(3128)));
        assert_eq!(a.hide, vec![PathBuf::from("/home/r")]);
        assert_eq!(a.expose, vec![PathBuf::from("/w")]);
        assert!(a.expose_ro.is_empty());
        assert_eq!(a.rest, os(&["sh", "-c", "id"]));
    }

    #[test]
    fn parses_read_only_exposures() {
        let a = parse(
            os(&[
                "--expose-ro",
                "/opt/tool",
                "--expose",
                "/w",
                "--expose-ro",
                "/opt/b",
                "--",
                "true",
            ])
            .into_iter(),
        )
        .expect("parse");
        assert_eq!(
            a.expose_ro,
            vec![PathBuf::from("/opt/tool"), PathBuf::from("/opt/b")]
        );
        assert_eq!(a.expose, vec![PathBuf::from("/w")]);
        assert!(parse(os(&["--expose-ro"]).into_iter()).is_err());
    }

    #[test]
    fn parses_service_flags() {
        let a = parse(os(&["--service", "3129", "--service", "4000", "--", "true"]).into_iter())
            .expect("parse");
        assert_eq!(a.services, vec![3129, 4000]);
        assert!(parse(os(&["--service", "x"]).into_iter()).is_err());
        assert!(parse(os(&["--service", "70000"]).into_iter()).is_err());
    }

    #[test]
    fn parses_limit_flags() {
        let a = parse(
            os(&[
                "--memory",
                "8589934592",
                "--tasks",
                "16",
                "--cpu",
                "2",
                "--",
                "true",
            ])
            .into_iter(),
        )
        .expect("parse");
        assert_eq!(
            (a.memory, a.tasks, a.cpu),
            (Some(8 << 30), Some(16), Some(2))
        );
        assert!(parse(os(&["--tasks", "-1"]).into_iter()).is_err());
    }

    #[test]
    fn rejects_unknown_and_incomplete_flags() {
        assert!(parse(os(&["--bogus", "1"]).into_iter()).is_err());
        assert!(parse(os(&["--uid"]).into_iter()).is_err());
        assert!(parse(os(&["--uid", "x"]).into_iter()).is_err());
        assert!(parse(os(&["--from", "1"]).into_iter()).is_err());
    }
}
