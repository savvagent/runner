//! Runner-side services a sandboxed command reaches on a loopback port (RUN-16).
//!
//! The sandbox's network namespace has only loopback. For each service a request names, the
//! helper listens on `127.0.0.1:<port>` inside the sandbox and bridges every connection to a unix
//! socket in the command's private runner-side directory (the same path the egress bridge takes),
//! where the runner hands it to the service. The runner's model endpoint is one: the agent talks
//! to it instead of the model API, so the API key stays in the runner.

use std::os::unix::net::UnixStream;

/// A handler for connections a sandboxed command opens to a loopback port.
///
/// `serve` runs on its own thread, once per connection, and owns the stream; the bytes on it come
/// from sandboxed code and are untrusted. The number of connections served at once is capped per
/// command (the cap the egress proxy uses), and a service should bound how long it waits on the
/// stream, so that a stalled client can't hold a thread forever.
pub trait LoopbackService: Send + Sync + 'static {
    fn serve(&self, conn: UnixStream);
}

/// The socket a service's connections arrive on, in the command's private directory.
pub(crate) fn socket_name(port: u16) -> String {
    format!("svc-{port}.sock")
}
