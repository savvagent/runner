//! The runner-side egress proxy: HTTP CONNECT on a unix socket, allowing only listed destinations.
//!
//! The sandbox's network namespace has nothing but loopback. Inside it, the helper bridges
//! `127.0.0.1:3128` to this proxy's unix socket (a path socket crosses network namespaces; nothing
//! else does). So every byte that leaves the sandbox passes through [`handle`], which resolves and
//! dials only `host:port` pairs the request's [`EgressAllowlist`] names.
//!
//! The socket lives in a fresh 0700 directory under the runner's runtime directory, so the slot
//! user can't reach it directly; the helper reaches it because it runs as namespace root, which is
//! the runner's uid on the host.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::egress::{EgressAllowlist, split_host_port};
use crate::error::{Error, Result};

pub(crate) const SOCKET_NAME: &str = "egress.sock";
const MAX_HEADER: usize = 8 * 1024;
const MAX_CONNECTIONS: usize = 256;
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Denied destinations kept for the caller; older ones are dropped past this many.
const MAX_DENIALS: usize = 100;

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

/// A running proxy. Dropping it stops accepting and removes its directory.
pub(crate) struct EgressProxy {
    dir: PathBuf,
    socket: PathBuf,
    stop: Arc<AtomicBool>,
    denials: Arc<Mutex<Vec<String>>>,
    thread: Option<JoinHandle<()>>,
}

/// Create a fresh 0700 directory under `parent` for one sandboxed command's private files.
pub(crate) fn private_dir(parent: &Path) -> Result<PathBuf> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let dir = parent.join(format!(
        "savvagent-sandbox-{}-{}-{nanos:x}",
        std::process::id(),
        NEXT_DIR.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|e| Error::path_io("create", &dir, e))?;
    Ok(dir)
}

impl EgressProxy {
    pub(crate) fn start(runtime_dir: &Path, allow: EgressAllowlist) -> Result<Self> {
        let dir = private_dir(runtime_dir)?;
        let socket = dir.join(SOCKET_NAME);
        let listener = UnixListener::bind(&socket).map_err(|e| {
            let _ = std::fs::remove_dir_all(&dir);
            Error::path_io("bind egress proxy socket", &socket, e)
        })?;
        let stop = Arc::new(AtomicBool::new(false));
        let denials = Arc::new(Mutex::new(Vec::new()));
        let thread = {
            let stop = Arc::clone(&stop);
            let denials = Arc::clone(&denials);
            let allow = Arc::new(allow);
            thread::Builder::new()
                .name("sandbox-egress".into())
                .spawn(move || accept_loop(listener, allow, stop, denials))
                .map_err(|e| Error::io("start the egress proxy thread", e))?
        };
        Ok(Self {
            dir,
            socket,
            stop,
            denials,
            thread: Some(thread),
        })
    }

    pub(crate) fn dir(&self) -> &Path {
        &self.dir
    }

    pub(crate) fn denials(&self) -> Vec<String> {
        self.denials.lock().map(|d| d.clone()).unwrap_or_default()
    }
}

impl Drop for EgressProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wake the blocking accept so the loop sees the flag.
        let _ = UnixStream::connect(&self.socket);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn accept_loop(
    listener: UnixListener,
    allow: Arc<EgressAllowlist>,
    stop: Arc<AtomicBool>,
    denials: Arc<Mutex<Vec<String>>>,
) {
    let active = Arc::new(AtomicUsize::new(0));
    for conn in listener.incoming() {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        let Ok(conn) = conn else { continue };
        if active.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
            continue; // dropping the stream refuses it
        }
        active.fetch_add(1, Ordering::SeqCst);
        let (allow, denials, active) = (
            Arc::clone(&allow),
            Arc::clone(&denials),
            Arc::clone(&active),
        );
        let spawned = thread::Builder::new()
            .name("sandbox-egress-conn".into())
            .spawn(move || {
                let _ = handle(conn, &allow, &denials);
                active.fetch_sub(1, Ordering::SeqCst);
            });
        if spawned.is_err() {
            // The closure (and its counter decrement) was dropped with the error.
            continue;
        }
    }
}

fn respond(conn: &mut UnixStream, status: &str) -> io::Result<()> {
    conn.write_all(
        format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes(),
    )
}

/// Read the request head; returns it and any bytes that followed it.
fn read_head(conn: &mut UnixStream) -> io::Result<Option<(String, Vec<u8>)>> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf.split_off(end + 4);
            return Ok(Some((String::from_utf8_lossy(&buf).into_owned(), rest)));
        }
        if buf.len() > MAX_HEADER {
            return Ok(None);
        }
        let n = conn.read(&mut chunk)?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn record_denial(denials: &Mutex<Vec<String>>, target: &str) {
    if let Ok(mut d) = denials.lock() {
        if d.len() >= MAX_DENIALS {
            d.remove(0);
        }
        d.push(target.chars().take(300).collect());
    }
}

fn handle(
    mut conn: UnixStream,
    allow: &EgressAllowlist,
    denials: &Mutex<Vec<String>>,
) -> io::Result<()> {
    conn.set_read_timeout(Some(HEADER_TIMEOUT))?;
    let Some((head, early)) = read_head(&mut conn)? else {
        return respond(&mut conn, "400 Bad Request");
    };
    let mut words = head.lines().next().unwrap_or_default().split_whitespace();
    let (method, target) = (
        words.next().unwrap_or_default(),
        words.next().unwrap_or_default(),
    );
    if method != "CONNECT" {
        record_denial(denials, &format!("{method} (only CONNECT is proxied)"));
        return respond(&mut conn, "405 Method Not Allowed");
    }
    let Some((host, port)) = split_host_port(target, None).filter(|(h, _)| !h.contains('*')) else {
        return respond(&mut conn, "400 Bad Request");
    };
    if !allow.allows(&host, port) {
        record_denial(denials, target);
        return respond(&mut conn, "403 Forbidden");
    }
    let upstream = (host.as_str(), port)
        .to_socket_addrs()
        .ok()
        .and_then(|addrs| {
            addrs
                .into_iter()
                .find_map(|a| TcpStream::connect_timeout(&a, CONNECT_TIMEOUT).ok())
        });
    let Some(mut upstream) = upstream else {
        return respond(&mut conn, "502 Bad Gateway");
    };
    conn.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")?;
    conn.set_read_timeout(None)?;
    upstream.write_all(&early)?;
    let mut to_upstream = (conn.try_clone()?, upstream.try_clone()?);
    let forward = thread::Builder::new()
        .name("sandbox-egress-up".into())
        .spawn(move || {
            let _ = io::copy(&mut to_upstream.0, &mut to_upstream.1);
            let _ = to_upstream.1.shutdown(Shutdown::Write);
        })?;
    let _ = io::copy(&mut upstream, &mut conn);
    let _ = conn.shutdown(Shutdown::Write);
    let _ = forward.join();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn echo_server() -> (u16, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let t = thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 5];
                if s.read_exact(&mut buf).is_ok() {
                    let _ = s.write_all(&buf);
                }
            }
        });
        (port, t)
    }

    fn connect(proxy: &EgressProxy, target: &str) -> (UnixStream, String) {
        let mut s = UnixStream::connect(proxy.dir().join(SOCKET_NAME)).expect("connect proxy");
        s.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
            .expect("write");
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        while !line.ends_with(b"\r\n\r\n") {
            if s.read(&mut byte).expect("read") == 0 {
                break;
            }
            line.push(byte[0]);
        }
        (s, String::from_utf8_lossy(&line).into_owned())
    }

    #[test]
    fn tunnels_to_allowed_destinations_only() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (port, server) = echo_server();
        let allow = EgressAllowlist::new()
            .allow(&format!("127.0.0.1:{port}"))
            .expect("rule");
        let proxy = EgressProxy::start(tmp.path(), allow).expect("start");

        let (mut s, head) = connect(&proxy, &format!("127.0.0.1:{port}"));
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        s.write_all(b"hello").expect("write");
        let mut buf = [0u8; 5];
        s.read_exact(&mut buf).expect("echo");
        assert_eq!(&buf, b"hello");
        server.join().expect("server");

        let (_s, head) = connect(&proxy, &format!("127.0.0.1:{}", port.wrapping_add(1)));
        assert!(head.starts_with("HTTP/1.1 403"), "{head}");
        let (_s, head) = connect(&proxy, "example.com:443");
        assert!(head.starts_with("HTTP/1.1 403"), "{head}");
        assert_eq!(proxy.denials().len(), 2);
    }

    #[test]
    fn refuses_plain_http_and_garbage() {
        let tmp = tempfile::tempdir().expect("tmp");
        let proxy = EgressProxy::start(tmp.path(), EgressAllowlist::new()).expect("start");
        let mut s = UnixStream::connect(proxy.dir().join(SOCKET_NAME)).expect("connect");
        s.write_all(b"GET http://example.com/ HTTP/1.1\r\n\r\n")
            .expect("write");
        let mut out = String::new();
        s.read_to_string(&mut out).expect("read");
        assert!(out.starts_with("HTTP/1.1 405"), "{out}");
    }

    #[test]
    fn socket_directory_is_private_and_removed_on_drop() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().expect("tmp");
        let proxy = EgressProxy::start(tmp.path(), EgressAllowlist::new()).expect("start");
        let dir = proxy.dir().to_path_buf();
        let mode = std::fs::metadata(&dir).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        drop(proxy);
        assert!(!dir.exists());
    }
}
