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
/// The number of connections served at once is capped per service socket (the egress proxy has
/// its own cap), so a stalled client can hold at most its share of threads.
pub trait LoopbackService: Send + Sync + 'static {
    /// Serve one connection. It runs on its own thread and owns the stream. The bytes on it come
    /// from sandboxed code and are untrusted. It should:
    /// - bound how long it waits on the stream;
    /// - end when the peer closes, or when a read or write fails. When the sandboxed command's
    ///   proxy is dropped, the stream is shut down under it, so a service still serving a
    ///   finished command stops at its next read or write;
    /// - never panic while it holds a secret, and never write one to the stream.
    fn serve(&self, conn: UnixStream);
}

/// The socket a service's connections arrive on, in the command's private directory.
pub(crate) fn socket_name(port: u16) -> String {
    format!("svc-{port}.sock")
}
