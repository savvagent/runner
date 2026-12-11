//! Savvagent's OAuth, from the runner's side (RUN-36): Tracker refuses personal tokens, so the
//! runner signs in as an OAuth public client.
//!
//! - [`discover`] reads the MCP endpoint's protected-resource metadata (RFC 9728) and its
//!   authorization server's metadata (RFC 8414). Nothing is hard-coded but the endpoint.
//! - [`register_client`] registers the runner once (RFC 7591) with a loopback redirect URI
//!   (RFC 8252) and no client secret.
//! - [`authorize_url`], [`Pkce`], [`LoopbackListener`] and [`parse_redirect`] carry the
//!   authorization code grant with PKCE S256 (RFC 7636), a random `state` and the endpoint as
//!   `resource` (RFC 8707).
//! - [`exchange_code`] and [`refresh`] call the token endpoint; [`Session`] keeps the access
//!   token in memory, refreshes it before it expires and after a 401, and hands a rotated refresh
//!   token to a [`RefreshStore`] before the new access token is used.
//!
//! Every token, code and verifier is a [`Secret`](crate::Secret), handed to a [`SecretSink`] (the
//! run store's redactor) as soon as it exists. Errors carry the server's OAuth `error` code at
//! most, never a body, a header or a URL with a query.

mod discovery;
mod http;
mod pkce;
mod redirect;
mod register;
mod session;
mod token;

pub use discovery::{ServerMetadata, discover, same_resource};
pub use http::client;
pub use pkce::{Pkce, base64url, random_secret};
pub use redirect::{LoopbackListener, authorize_url, parse_redirect};
pub use register::register_client;
pub use session::{RefreshStore, SecretSink, Session};
pub use token::{TokenSet, exchange_code, refresh};

/// The scopes the runner asks for: claiming and finishing jobs, reading repos, its agents'
/// messages, and Tracker notes, evidence, closes and follow-ups.
pub const SCOPES: [&str; 6] = [
    "jobs:read",
    "jobs:write",
    "repos:read",
    "messages",
    "tracker:read",
    "tracker:write",
];

/// The name the runner registers under.
pub const CLIENT_NAME: &str = "savvagent-runner";

/// The message every "sign in again" error ends with.
pub const LOGIN_HINT: &str = "run `savvagent-runner login` again";

/// Why an OAuth step failed. Never carries a token, a code, a response body or a header.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OAuthError {
    /// The server could not be reached, timed out, or answered 429 or 5xx: worth retrying.
    #[error("cannot reach {what}: {detail}")]
    Unreachable { what: &'static str, detail: String },
    /// The metadata is missing, malformed or does not describe the configured endpoint.
    #[error("OAuth discovery failed: {0}")]
    Discovery(String),
    /// Dynamic client registration failed.
    #[error("client registration failed: {0}")]
    Registration(String),
    /// The redirect carried an OAuth error (the user declined, or the server refused).
    #[error("the authorization server refused the sign-in ({0}); nothing was stored")]
    Denied(String),
    /// The redirect's `state` is not this login's.
    #[error("the redirect's state does not match this login; nothing was stored")]
    StateMismatch,
    /// The redirect is not one this login can use.
    #[error("the redirect is not valid: {0}; nothing was stored")]
    BadRedirect(String),
    /// The token endpoint refused a request for a reason other than a dead grant.
    #[error("the token endpoint refused the request ({0})")]
    TokenRefused(String),
    /// The refresh token is no longer good, or a rotated one could not be kept.
    #[error("the Savvagent session has ended ({0}): {LOGIN_HINT}")]
    LoginRequired(String),
    /// An answer that is not what OAuth promises.
    #[error("unexpected answer from {what}: {detail}")]
    Protocol { what: &'static str, detail: String },
    /// No redirect arrived in time.
    #[error("no redirect arrived within {0} seconds")]
    Timeout(u64),
    /// A local failure (a socket, `/dev/urandom`, the terminal).
    #[error("{0}")]
    Local(String),
}

impl OAuthError {
    /// Whether the same call may succeed later.
    pub fn is_transient(&self) -> bool {
        matches!(self, Self::Unreachable { .. })
    }
}
