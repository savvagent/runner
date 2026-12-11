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
pub mod dispatch;
pub mod heartbeat;
pub mod keeper;
pub mod oauth;
pub mod recovery;
pub mod secret;
pub mod state;
#[cfg(feature = "testkit")]
pub mod testkit;
pub mod tower;
pub mod transport;

pub use client::{McpClient, McpError};
pub use dispatch::{ClaimHandle, DispatchConfig, DispatchError, Dispatcher, HandOff, Resolution};
pub use keeper::{ClaimKeeper, LostReason, LostSignal};
pub use recovery::{RecoveryReport, recover};
pub use secret::Secret;
pub use heartbeat::{BEAT_EVERY, Heartbeat, SlotBoard};
pub use tower::{
    AwaitDeploy, Beat, BeatSlot, ClaimRef, FailureKind, JobLogEntry, JobLogTail, ResolvedRepo,
    TokenInfo, TowerApi,
};
pub use transport::{Credentials, HttpTransport, Transport, TransportError};
