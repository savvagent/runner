//! The pre-push secret scan, as deliver sees it.
//!
//! Every push is scanned first, and a finding or a scan error refuses it. The scanner itself is
//! RUN-16's (`savvagent_runner_prepare::scan_push`, which lists every object the push would send
//! and checks each one for registered secrets and token shapes); this trait is where it plugs in,
//! so this crate holds no second scanner. RUN-11 wires the implementation:
//!
//! ```ignore
//! struct PrepareScan<'a> { repo: &'a Path, run: &'a Run }
//! impl PushScan for PrepareScan<'_> {
//!     fn scan(&self, head: &str, exclude: &[&str]) -> Result<Vec<String>, String> {
//!         scan_push(self.repo, head, exclude, &|b| self.run.find_secret(b))
//!             .map(|found| found.iter().map(describe).collect())
//!             .map_err(|err| err.to_string())
//!     }
//! }
//! ```
//!
//! Deliver runs nothing in the sandbox between the scan and the push, and pushes exactly the SHA
//! it scanned, so what is pushed is what was scanned.

/// Checks what a push of `head` would send to a remote that already has `exclude` (full SHAs).
pub trait PushScan {
    /// `Ok` with no findings: push. `Ok` with findings (each one a description naming the object
    /// and the kind of secret, never the secret), or `Err` (the scan could not finish): don't.
    fn scan(&self, head: &str, exclude: &[&str]) -> Result<Vec<String>, String>;
}
