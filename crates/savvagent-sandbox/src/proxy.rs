//! The runner-side egress proxy: HTTP CONNECT on a unix socket, allowing only listed destinations.
//!
//! The sandbox's network namespace has nothing but loopback. Inside it, the helper bridges
//! `127.0.0.1:3128` to this proxy's unix socket (a path socket crosses network namespaces; nothing
//! else does). So every byte that leaves the sandbox passes through [`handle`], which resolves and
//! dials only `host:port` pairs the request's [`EgressAllowlist`] names.
//!
//! The same directory holds one socket per [`LoopbackService`] the request names
//! (`svc-<port>.sock`), bridged the same way from `127.0.0.1:<port>`; connections on it go to the
//! service instead of out.
//!
//! The socket lives in a fresh 0700 directory under the runner's runtime directory, so the slot
//! user can't reach it directly; the helper reaches it because it runs as namespace root, which is
//! the runner's uid on the host.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::egress::{EgressAllowlist, split_host_port};
use crate::error::{Error, Result};
use crate::relay::{Slot, relay};
use crate::service::{LoopbackService, socket_name};

pub(crate) const SOCKET_NAME: &str = "egress.sock";
/// The sandbox's PID 1 connects here and blocks reading; see [`EgressProxy::start`].
pub(crate) const LIFELINE_NAME: &str = "lifeline.sock";
const MAX_HEADER: usize = 8 * 1024;
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Denied destinations kept for the caller; older ones are dropped past this many.
const MAX_DENIALS: usize = 100;

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

/// Live connections by id: a clone of each stream, shut down when the proxy is dropped.
type Open = Arc<Mutex<HashMap<u64, UnixStream>>>;

/// A connection's entry in [`Open`], removed when the connection's thread ends.
struct Tracked {
    open: Open,
    id: u64,
}

impl Tracked {
    /// `None` if the connection can't be tracked; it is then refused, since dropping the proxy
    /// couldn't cut it off.
    fn new(open: &Open, conn: &UnixStream) -> Option<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let clone = conn.try_clone().ok()?;
        open.lock().ok()?.insert(id, clone);
        Some(Self {
            open: Arc::clone(open),
            id,
        })
    }
}

impl Drop for Tracked {
    fn drop(&mut self) {
        if let Ok(mut map) = self.open.lock() {
            map.remove(&self.id);
        }
    }
}

/// A running proxy. Dropping it stops accepting and removes its directory.
pub(crate) struct EgressProxy {
    dir: PathBuf,
    /// The egress socket, then one per service: each has an accept loop to wake on drop.
    sockets: Vec<PathBuf>,
    stop: Arc<AtomicBool>,
    denials: Arc<Mutex<Vec<String>>>,
    threads: Vec<JoinHandle<()>>,
    /// The connections being served, so dropping the proxy can cut them off.
    open: Open,
    /// Held, never accepted, for as long as the command may run.
    _lifeline: UnixListener,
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
    /// Start the proxy for one command, with a socket for each of `services` (by loopback port).
    pub(crate) fn start(
        runtime_dir: &Path,
        allow: EgressAllowlist,
        services: &[(u16, Arc<dyn LoopbackService>)],
    ) -> Result<Self> {
        let dir = private_dir(runtime_dir)?;
        let bind = |name: &str, what: &'static str| {
            let path = dir.join(name);
            UnixListener::bind(&path)
                .map(|l| (l, path.clone()))
                .map_err(|e| Error::path_io(what, &path, e))
        };
        let cleanup = |e: Error| {
            let _ = std::fs::remove_dir_all(&dir);
            e
        };
        let (listener, socket) = bind(SOCKET_NAME, "bind egress proxy socket").map_err(cleanup)?;
        // The sandbox must not outlive the runner process, even one killed with SIGKILL. The
        // sandbox's PID 1 connects to this socket and blocks reading from it. The runner never
        // accepts or writes, so the read returns only when this listener closes: the connection
        // still queued on it is then reset. The listener closes when the proxy is dropped or the
        // runner dies, and PID 1 then exits, which kills everything in its PID namespace. A pipe
        // inherited across exec would need `pre_exec` (unsafe) or a descriptor without
        // close-on-exec, which every other child started meanwhile would inherit too.
        let (lifeline, _) =
            bind(LIFELINE_NAME, "bind the sandbox lifeline socket").map_err(cleanup)?;
        let mut service_listeners = Vec::with_capacity(services.len());
        for (port, svc) in services {
            let (l, path) =
                bind(&socket_name(*port), "bind a loopback service socket").map_err(cleanup)?;
            service_listeners.push((l, path, Arc::clone(svc)));
        }
        let mut proxy = Self {
            dir,
            sockets: vec![socket],
            stop: Arc::new(AtomicBool::new(false)),
            denials: Arc::new(Mutex::new(Vec::new())),
            threads: Vec::new(),
            open: Arc::new(Mutex::new(HashMap::new())),
            _lifeline: lifeline,
        };
        // Each socket has its own connection cap, so idle egress tunnels can't crowd out a
        // service (the model endpoint) or the other way round.
        let egress = {
            let (stop, denials) = (Arc::clone(&proxy.stop), Arc::clone(&proxy.denials));
            let allow = Arc::new(allow);
            accept_loop(listener, stop, Arc::clone(&proxy.open), move |conn| {
                let _ = handle(conn, &allow, &denials);
            })
        };
        // On failure the proxy drops here, stopping whatever already started.
        proxy.threads.push(egress?);
        for (listener, path, svc) in service_listeners {
            proxy.sockets.push(path);
            let t = accept_loop(
                listener,
                Arc::clone(&proxy.stop),
                Arc::clone(&proxy.open),
                move |conn| svc.serve(conn),
            )?;
            proxy.threads.push(t);
        }
        Ok(proxy)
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
        // Wake each blocking accept so its loop sees the flag, and wait for the loops to end
        // before their sockets are removed.
        for socket in &self.sockets {
            let _ = UnixStream::connect(socket);
        }
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
        // Then cut off the connections still being served: their threads see EOF or a failed
        // write and end, instead of serving a sandbox that is gone.
        if let Ok(mut open) = self.open.lock() {
            for (_, conn) in open.drain() {
                let _ = conn.shutdown(std::net::Shutdown::Both);
            }
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Accept connections on `listener` until `stop`, giving each its own thread running `handle`,
/// within this socket's connection cap, and tracking each in `open`.
fn accept_loop(
    listener: UnixListener,
    stop: Arc<AtomicBool>,
    open: Open,
    handle: impl Fn(UnixStream) + Send + Sync + 'static,
) -> Result<JoinHandle<()>> {
    let handle = Arc::new(handle);
    let active = Arc::new(AtomicUsize::new(0));
    thread::Builder::new()
        .name("sandbox-proxy".into())
        .spawn(move || {
            for conn in listener.incoming() {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(conn) = conn else {
                    // A persistent error (EMFILE) must not become a busy loop.
                    thread::sleep(Duration::from_millis(50));
                    continue;
                };
                // Past the cap the stream is dropped, which refuses it.
                let Some(slot) = Slot::take(&active) else {
                    continue;
                };
                let handle = Arc::clone(&handle);
                let Some(tracked) = Tracked::new(&open, &conn) else {
                    continue;
                };
                // If the thread can't start, the closure (and with it the slot) is dropped.
                let _ = thread::Builder::new()
                    .name("sandbox-proxy-conn".into())
                    .spawn(move || {
                        let _slot = slot;
                        let _tracked = tracked;
                        handle(conn);
                    });
            }
        })
        .map_err(|e| Error::io("start a sandbox proxy thread", e))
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
        // The text came from inside the sandbox: keep it printable so it can't carry terminal
        // escapes into a log or UI.
        d.push(
            target
                .chars()
                .take(300)
                .map(|c| {
                    if c.is_ascii_graphic() || c == ' ' {
                        c
                    } else {
                        '?'
                    }
                })
                .collect(),
        );
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || a == 0
        || (a == 100 && (64..128).contains(&b)) // shared address space (CGNAT)
        || (a == 192 && b == 0 && ip.octets()[2] == 0) // IETF protocol assignments
        || (a == 198 && (b == 18 || b == 19)) // benchmarking
        || a >= 240)
}

/// Whether `ip` is a public unicast address, the only kind a name may resolve to.
pub(crate) fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_v4(v4);
            }
            let seg = v6.segments();
            let first = seg[0];
            !(v6.is_unspecified()
                || seg[..6] == [0; 6] // IPv4-compatible ::a.b.c.d (deprecated)
                || seg[..6] == [0x64, 0xff9b, 0, 0, 0, 0] // NAT64
                || first == 0x2002 // 6to4
                || (first == 0x2001 && seg[1] == 0) // Teredo
                || (first & 0xffc0) == 0xfec0 // site local
                || v6.is_loopback()
                || v6.is_multicast()
                || (first & 0xfe00) == 0xfc00 // unique local
                || (first & 0xffc0) == 0xfe80) // link local
        }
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
    // A name is only trusted to mean a public host: an allowed name (or a wildcard the sandbox can
    // mint subdomains under) that resolves to loopback, a private range or a metadata address
    // would otherwise reach the runner's own network. A literal address is dialled only when the
    // allowlist names that literal, so it needs no filter.
    let literal = host.parse::<IpAddr>().is_ok();
    let addrs: Vec<SocketAddr> = (host.as_str(), port)
        .to_socket_addrs()
        .map(|a| a.filter(|a| literal || is_public(a.ip())).collect())
        .unwrap_or_default();
    if addrs.is_empty() && !literal {
        let resolves = (host.as_str(), port)
            .to_socket_addrs()
            .is_ok_and(|mut a| a.next().is_some());
        if resolves {
            record_denial(
                denials,
                &format!("{target} (resolves to a non-public address)"),
            );
            return respond(&mut conn, "403 Forbidden");
        }
    }
    let upstream = addrs
        .iter()
        .find_map(|a| TcpStream::connect_timeout(a, CONNECT_TIMEOUT).ok());
    let Some(mut upstream) = upstream else {
        return respond(&mut conn, "502 Bad Gateway");
    };
    conn.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")?;
    conn.set_read_timeout(None)?;
    upstream.write_all(&early)?;
    relay(conn, upstream)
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
        let proxy = EgressProxy::start(tmp.path(), allow, &[]).expect("start");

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
    fn names_resolving_to_internal_addresses_are_refused() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (port, _server) = echo_server();
        let allow = EgressAllowlist::new()
            .allow(&format!("localhost:{port}"))
            .expect("rule");
        let proxy = EgressProxy::start(tmp.path(), allow, &[]).expect("start");
        let (_s, head) = connect(&proxy, &format!("localhost:{port}"));
        assert!(head.starts_with("HTTP/1.1 403"), "{head}");
        assert!(
            proxy.denials()[0].contains("non-public"),
            "{:?}",
            proxy.denials()
        );
    }

    #[test]
    fn classifies_addresses() {
        for internal in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:127.0.0.1",
            "224.0.0.1",
        ] {
            assert!(!is_public(internal.parse().expect("ip")), "{internal}");
        }
        for public in ["1.1.1.1", "140.82.112.3", "2606:4700::1111"] {
            assert!(is_public(public.parse().expect("ip")), "{public}");
        }
    }

    #[test]
    fn refuses_plain_http_and_garbage() {
        let tmp = tempfile::tempdir().expect("tmp");
        let proxy = EgressProxy::start(tmp.path(), EgressAllowlist::new(), &[]).expect("start");
        let mut s = UnixStream::connect(proxy.dir().join(SOCKET_NAME)).expect("connect");
        s.write_all(b"GET http://example.com/ HTTP/1.1\r\n\r\n")
            .expect("write");
        let mut out = String::new();
        s.read_to_string(&mut out).expect("read");
        assert!(out.starts_with("HTTP/1.1 405"), "{out}");
    }

    struct Echo;
    impl LoopbackService for Echo {
        fn serve(&self, mut conn: UnixStream) {
            let mut buf = [0u8; 4];
            if conn.read_exact(&mut buf).is_ok() {
                let _ = conn.write_all(&buf);
            }
        }
    }

    #[test]
    fn services_get_their_own_sockets() {
        let tmp = tempfile::tempdir().expect("tmp");
        let svc: Arc<dyn LoopbackService> = Arc::new(Echo);
        let proxy =
            EgressProxy::start(tmp.path(), EgressAllowlist::new(), &[(4000, svc)]).expect("start");
        let mut s = UnixStream::connect(proxy.dir().join("svc-4000.sock")).expect("connect");
        s.write_all(b"ping").expect("write");
        let mut buf = [0u8; 4];
        s.read_exact(&mut buf).expect("echo");
        assert_eq!(&buf, b"ping");
        let dir = proxy.dir().to_path_buf();
        drop(proxy);
        assert!(!dir.exists());
    }

    /// Reads until EOF, then reports that it ended.
    struct Waiter(Mutex<std::sync::mpsc::Sender<()>>);
    impl LoopbackService for Waiter {
        fn serve(&self, mut conn: UnixStream) {
            let mut sink = Vec::new();
            let _ = conn.read_to_end(&mut sink);
            if let Ok(tx) = self.0.lock() {
                let _ = tx.send(());
            }
        }
    }

    #[test]
    fn dropping_the_proxy_cuts_off_connections_being_served() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (tx, rx) = std::sync::mpsc::channel();
        let svc: Arc<dyn LoopbackService> = Arc::new(Waiter(Mutex::new(tx)));
        let proxy =
            EgressProxy::start(tmp.path(), EgressAllowlist::new(), &[(4000, svc)]).expect("start");
        // The client stays open: only the proxy's drop can end the service's read.
        let _client = UnixStream::connect(proxy.dir().join("svc-4000.sock")).expect("connect");
        thread::sleep(Duration::from_millis(100));
        assert!(rx.try_recv().is_err(), "still being served");
        drop(proxy);
        rx.recv_timeout(Duration::from_secs(5))
            .expect("the service's connection ended with the proxy");
    }

    #[test]
    fn socket_directory_is_private_and_removed_on_drop() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().expect("tmp");
        let proxy = EgressProxy::start(tmp.path(), EgressAllowlist::new(), &[]).expect("start");
        let dir = proxy.dir().to_path_buf();
        let mode = std::fs::metadata(&dir).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        drop(proxy);
        assert!(!dir.exists());
    }
}
