//! savvagent-runner's side of the Tower protocol (design §6.1, §11): an MCP client for
//! Savvagent's unified endpoint, the typed Tower and Tracker calls the runner makes, a dispatcher
//! that registers one agent identity per slot and claims work, a claim keeper that renews every
//! held claim, and restart recovery from a private state file.
//!
//! # Sessions
//!
//! The unified MCP host is stateless (no `Mcp-Session-Id`). Tower derives the caller's session
//! from the verified token alone: `client:<oauth client id>` for an OAuth client, otherwise
//! `token:<token id>`. The runner signs in as an OAuth client ([`oauth`], RUN-36: Tracker refuses
//! personal tokens), so its session is its client's, and it is the same session across access
//! token refreshes and restarts. That is what lets a restarted runner renew, fail or resume the
//! claims it held. A new client (a `login` that had to register again) starts a new session:
//! claims held under the old one can no longer be acted on.
//!
//! # Secrets
//!
//! The refresh token is read from the keyring ([`auth`]), never argv; access tokens live in
//! memory ([`oauth::Session`]). Every token is a [`Secret`]: no `Display`, no `Serialize`, a
//! redacted `Debug`. Claim tokens are written only to the 0600 state file ([`state`]).

pub mod auth;
pub mod backoff;
pub mod client;
pub mod dbus;
pub mod dispatch;
pub mod heartbeat;
pub mod keeper;
pub mod oauth;
pub mod recovery;
pub mod secret;
pub mod secret_service;
pub mod state;
#[cfg(feature = "testkit")]
pub mod testkit;
pub mod tower;
pub mod transport;
/// The build's version stamp (RUN-58): used by `build.rs`, and by the runner only for
/// [`version_stamp::is_commit`].
#[doc(hidden)]
pub mod version_stamp;

pub use client::{McpClient, McpError};
pub use dispatch::{ClaimHandle, DispatchConfig, DispatchError, Dispatcher, HandOff, Resolution};
pub use heartbeat::{BEAT_EVERY, Heartbeat, SlotBoard};
pub use keeper::{ClaimKeeper, LostReason, LostSignal};
pub use recovery::{RecoveryReport, recover};
pub use secret::Secret;
pub use tower::{
    AwaitDeploy, Beat, BeatSlot, ClaimRef, FailureKind, JobLogEntry, JobLogTail, ResolvedRepo,
    TokenInfo, TowerApi,
};
pub use transport::{Credentials, HttpTransport, Transport, TransportError};

/// The runner's version (RUN-58): the package version, with `+g` and the first 12 digits of the
/// commit it was built from when it was built in a git checkout (`0.1.0+g54a6570d1c83`), else the
/// package version alone. `--version`, the heartbeat, the MCP client info and every User-Agent
/// carry it.
pub const VERSION: &str = env!("SAVVAGENT_RUNNER_VERSION");

/// The full commit the runner was built from, or `None` when it was built outside a git
/// checkout.
pub const BUILD_COMMIT: Option<&str> = {
    let commit = env!("SAVVAGENT_RUNNER_BUILD_COMMIT");
    if commit.is_empty() {
        None
    } else {
        Some(commit)
    }
};

#[cfg(test)]
mod version_tests {
    use super::{BUILD_COMMIT, VERSION, version_stamp};

    #[test]
    fn version_is_the_stamp_of_the_build_commit() {
        assert_eq!(
            VERSION,
            version_stamp::version(env!("CARGO_PKG_VERSION"), BUILD_COMMIT)
        );
        if let Some(commit) = BUILD_COMMIT {
            assert!(version_stamp::is_commit(commit), "{commit}");
        }
    }

    /// Built in this repository's checkout (as every gate run is), the version carries the
    /// checkout's HEAD. Skipped only where git itself cannot read the checkout.
    #[test]
    fn version_carries_the_checkout_head() {
        let head = std::process::Command::new("git")
            .args(["-C", env!("CARGO_MANIFEST_DIR"), "rev-parse", "HEAD"])
            .output()
            .ok()
            .filter(|out| out.status.success())
            .and_then(|out| version_stamp::parse_commit(&out.stdout));
        let Some(head) = head else { return };
        assert_eq!(BUILD_COMMIT, Some(head.as_str()));
        assert_eq!(
            VERSION,
            format!("{}+g{}", env!("CARGO_PKG_VERSION"), &head[..12])
        );
    }
}
