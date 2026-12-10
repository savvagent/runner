//! Byte relays shared by the egress proxy (runner side) and the bridge (inside the sandbox).
//!
//! A relay must never strand its threads: sandboxed code controls one end and can open
//! connections and leave them idle. So both directions get an idle timeout, and when the server
//! side ends (it closed, or the proxy refused) both sockets are shut down completely, which wakes
//! the thread still reading from the client. A client that half-closes only half-closes towards
//! the server, so request-then-wait protocols still work.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

/// How long a tunnel may sit with no traffic in one direction before it is torn down. Long enough
/// for a model API stream that pauses while the model thinks.
pub(crate) const IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// Connections relayed at once, per proxy or bridge. Past this, new ones are closed at once.
pub(crate) const MAX_CONNECTIONS: usize = 256;

pub(crate) trait Duplex: Read + Write + Send + Sized + 'static {
    fn duplicate(&self) -> io::Result<Self>;
    fn shut(&self, how: Shutdown);
    fn set_idle(&self, idle: Option<Duration>) -> io::Result<()>;
}

impl Duplex for TcpStream {
    fn duplicate(&self) -> io::Result<Self> {
        self.try_clone()
    }
    fn shut(&self, how: Shutdown) {
        let _ = self.shutdown(how);
    }
    fn set_idle(&self, idle: Option<Duration>) -> io::Result<()> {
        self.set_read_timeout(idle)?;
        self.set_write_timeout(idle)
    }
}

impl Duplex for UnixStream {
    fn duplicate(&self) -> io::Result<Self> {
        self.try_clone()
    }
    fn shut(&self, how: Shutdown) {
        let _ = self.shutdown(how);
    }
    fn set_idle(&self, idle: Option<Duration>) -> io::Result<()> {
        self.set_read_timeout(idle)?;
        self.set_write_timeout(idle)
    }
}

/// Relay between `client` and `server` until the server side ends, an idle timeout passes or an
/// error occurs. Blocks; spawns one thread for the client-to-server direction.
pub(crate) fn relay<C: Duplex, S: Duplex>(client: C, server: S) -> io::Result<()> {
    client.set_idle(Some(IDLE_TIMEOUT))?;
    server.set_idle(Some(IDLE_TIMEOUT))?;
    let (mut c_read, mut s_write) = (client.duplicate()?, server.duplicate()?);
    let up = thread::Builder::new()
        .name("relay-up".into())
        .spawn(move || {
            let _ = io::copy(&mut c_read, &mut s_write);
            s_write.shut(Shutdown::Write);
        })?;
    let (mut s_read, mut c_write) = (server, client);
    let _ = io::copy(&mut s_read, &mut c_write);
    c_write.shut(Shutdown::Both);
    s_read.shut(Shutdown::Both);
    let _ = up.join();
    Ok(())
}

/// Counts live connections against [`MAX_CONNECTIONS`]; the slot is given back on drop.
pub(crate) struct Slot(Arc<AtomicUsize>);

impl Slot {
    pub(crate) fn take(active: &Arc<AtomicUsize>) -> Option<Slot> {
        let mut n = active.load(Ordering::SeqCst);
        loop {
            if n >= MAX_CONNECTIONS {
                return None;
            }
            match active.compare_exchange(n, n + 1, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => return Some(Slot(Arc::clone(active))),
                Err(current) => n = current,
            }
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn a_closing_server_releases_an_idle_client() {
        let (client_inner, client_outer) = UnixStream::pair().expect("pair");
        let (server_inner, server_outer) = UnixStream::pair().expect("pair");
        let t = thread::spawn(move || relay(client_inner, server_inner));
        drop(server_outer); // the server hangs up; the client never sends anything
        let started = Instant::now();
        t.join().expect("join").expect("relay");
        assert!(started.elapsed() < Duration::from_secs(5));
        let mut buf = [0u8; 1];
        assert_eq!((&client_outer).read(&mut buf).expect("eof"), 0);
    }

    #[test]
    fn slots_are_capped_and_returned() {
        let active = Arc::new(AtomicUsize::new(0));
        let held: Vec<Slot> = (0..MAX_CONNECTIONS)
            .map(|_| Slot::take(&active).expect("slot"))
            .collect();
        assert!(Slot::take(&active).is_none());
        drop(held);
        assert!(Slot::take(&active).is_some());
    }
}
