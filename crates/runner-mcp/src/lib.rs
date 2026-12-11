//! savvagent-runner's side of the Tower protocol (design §6.1, §11): an MCP client for
//! Savvagent's unified endpoint, the typed Tower and Tracker calls the runner makes, a dispatcher
//! that registers one agent identity per slot and claims work, a claim keeper that renews every
//! held claim, and restart recovery from a private state file.
//!
//! # Sessions
//!
//! The unified MCP host is stateless (no `Mcp-Session-Id`). Tower derives the caller's session
//! from the verified token alone: `client:<oauth client id>` for an OAuth client, otherwise
//! `token:<token id>`. The runner authenticates with a bearer API token, so its session is the
//! token's, and it is the same session after a restart as long as the token is the same. That is
//! what lets a restarted runner renew, fail or resume the claims it held. Rotating the token
//! starts a new session: claims held under the old one can no longer be acted on.
//!
//! # Secrets
//!
//! The API token is read from `SAVVAGENT_TOKEN` or the keyring ([`auth`]), never argv. Every
//! token is a [`Secret`]: no `Display`, no `Serialize`, a redacted `Debug`. Claim tokens are
//! written only to the 0600 state file ([`state`]).

pub mod auth;
pub mod backoff;
pub mod client;
pub mod dispatch;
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
pub use tower::{AwaitDeploy, ClaimRef, FailureKind, TowerApi};
pub use transport::{Credentials, HttpTransport, Transport, TransportError};
