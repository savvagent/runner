//! The runner's OAuth session: the access token lives in memory only, is refreshed before it
//! expires and after a 401, and a rotated refresh token is kept (in the keyring) before the new
//! access token is used.

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::Instant;

use super::{LOGIN_HINT, OAuthError, ServerMetadata, TokenSet};
use crate::Secret;
use crate::transport::{BoxFuture, Credentials, TransportError};

/// How long before its expiry an access token is replaced, at most.
const REFRESH_MARGIN: Duration = Duration::from_secs(60);

/// Where a rotated refresh token is kept. Blocking: it runs on a blocking thread.
pub trait RefreshStore: Send + Sync {
    /// Keeps `token` as the refresh token. The error is a message without the token.
    fn save(&self, token: &Secret) -> Result<(), String>;
}

/// Registers a secret with the redactor; `false` when it is too short to be redacted.
pub type SecretSink = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// The current access token and when to replace it (`None`: until a 401).
struct Current {
    access: Secret,
    refresh_at: Option<Instant>,
}

impl Current {
    fn fresh(&self, now: Instant) -> bool {
        self.refresh_at.is_none_or(|at| now < at)
    }
}

/// When a token issued at `now` that lives `lifetime` is replaced: [`REFRESH_MARGIN`] before it
/// expires, or after three quarters of a lifetime shorter than four margins.
fn refresh_at(now: Instant, lifetime: Option<Duration>) -> Option<Instant> {
    lifetime.map(|lifetime| now + lifetime - REFRESH_MARGIN.min(lifetime / 4))
}

/// The runner's session with Savvagent. A [`Credentials`] for the MCP transport.
///
/// A refresh runs in its own task, which the caller only awaits: a caller that is dropped (a
/// request raced against shutdown) cannot interrupt the exchange, the keyring write or the
/// switch to the new tokens, so a rotated refresh token is never lost and a spent one never
/// sent again. A session is used from within a tokio runtime.
pub struct Session {
    inner: Arc<Inner>,
}

struct Inner {
    http: reqwest::Client,
    meta: ServerMetadata,
    client_id: String,
    store: Arc<dyn RefreshStore>,
    sink: SecretSink,
    current: Mutex<Option<Current>>,
    /// The refresh token. Held across a whole refresh, so only one runs at a time.
    refresh: Arc<tokio::sync::Mutex<Secret>>,
    /// `Some(reason)` once the session has ended.
    ended: watch::Sender<Option<String>>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("issuer", &self.inner.meta.issuer.as_str())
            .finish_non_exhaustive()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

impl Session {
    /// A session for `client_id` holding `refresh_token`. No access token yet: the first
    /// [`Session::access_token`] (or [`Session::start`]) refreshes.
    pub fn new(
        meta: ServerMetadata,
        client_id: String,
        refresh_token: Secret,
        store: Arc<dyn RefreshStore>,
        sink: SecretSink,
    ) -> Result<Self, OAuthError> {
        Ok(Self {
            inner: Arc::new(Inner {
                http: super::client()?,
                meta,
                client_id,
                store,
                sink,
                current: Mutex::new(None),
                refresh: Arc::new(tokio::sync::Mutex::new(refresh_token)),
                ended: watch::channel(None).0,
            }),
        })
    }

    /// Gets the first access token, so a dead login is found before anything else is done.
    pub async fn start(&self) -> Result<(), OAuthError> {
        self.access_token().await.map(drop)
    }

    /// Why the session ended, once it has.
    pub fn ended(&self) -> Option<String> {
        self.inner.ended()
    }

    /// Completes, with the reason, when the session ends: the refresh token was refused or a
    /// rotated one could not be kept.
    pub fn login_required(&self) -> impl Future<Output = String> + Send + 'static {
        let mut rx = self.inner.ended.subscribe();
        async move {
            loop {
                if let Some(reason) = rx.borrow_and_update().clone() {
                    return reason;
                }
                if rx.changed().await.is_err() {
                    // The session is gone without ending: wait for ever, like a quiet signal.
                    std::future::pending::<()>().await;
                }
            }
        }
    }

    /// The access token to send now, refreshed first when it is about to expire.
    pub async fn access_token(&self) -> Result<Secret, OAuthError> {
        if let Some(reason) = self.ended() {
            return Err(OAuthError::LoginRequired(reason));
        }
        let seen = {
            let current = lock(&self.inner.current);
            match current.as_ref() {
                Some(c) if c.fresh(Instant::now()) => return Ok(c.access.clone()),
                Some(c) => Some(c.access.clone()),
                None => None,
            }
        };
        self.refresh_from(seen).await
    }

    /// Refreshes unless another caller already replaced `seen` (the token this caller has), in
    /// a task of its own.
    async fn refresh_from(&self, seen: Option<Secret>) -> Result<Secret, OAuthError> {
        let inner = Arc::clone(&self.inner);
        tokio::spawn(async move { inner.refresh_locked(seen).await })
            .await
            .unwrap_or_else(|_| Err(OAuthError::Local("the token refresh task failed".into())))
    }
}

impl Inner {
    fn ended(&self) -> Option<String> {
        self.ended.borrow().clone()
    }

    async fn refresh_locked(&self, seen: Option<Secret>) -> Result<Secret, OAuthError> {
        let mut refresh_token = Arc::clone(&self.refresh).lock_owned().await;
        if let Some(reason) = self.ended() {
            return Err(OAuthError::LoginRequired(reason));
        }
        {
            let current = lock(&self.current);
            if let Some(c) = current.as_ref()
                && Some(&c.access) != seen.as_ref()
                && c.fresh(Instant::now())
            {
                return Ok(c.access.clone());
            }
        }
        let issued = Instant::now();
        let set =
            match super::refresh(&self.http, &self.meta, &self.client_id, &refresh_token).await {
                Ok(set) => set,
                Err(OAuthError::LoginRequired(code)) => {
                    return Err(self.end(format!("the refresh token was refused ({code})")));
                }
                Err(err) => return Err(err),
            };
        let TokenSet {
            access_token,
            refresh_token: rotated,
            expires_in,
        } = set;
        if !(self.sink)(access_token.expose()) {
            return Err(self.end("an access token too short to be redacted was issued".into()));
        }
        if let Some(rotated) = rotated.filter(|r| *r != *refresh_token) {
            if !(self.sink)(rotated.expose()) {
                return Err(self.end("a refresh token too short to be redacted was issued".into()));
            }
            // Keep it before the new access token is used: the old one may be spent already.
            let store = Arc::clone(&self.store);
            let saving = rotated.clone();
            let saved = tokio::task::spawn_blocking(move || store.save(&saving))
                .await
                .unwrap_or_else(|_| Err("the keyring writer panicked".into()));
            // Spent or not, the old token is never sent again.
            *refresh_token = rotated;
            if let Err(why) = saved {
                return Err(self.end(format!(
                    "the rotated refresh token could not be kept: {why}"
                )));
            }
        }
        *lock(&self.current) = Some(Current {
            access: access_token.clone(),
            refresh_at: refresh_at(issued, expires_in),
        });
        Ok(access_token)
    }

    /// Ends the session with `reason` and returns the error that says so.
    fn end(&self, reason: String) -> OAuthError {
        tracing::error!(reason, "the Savvagent session has ended; {LOGIN_HINT}");
        *lock(&self.current) = None;
        self.ended.send_replace(Some(reason.clone()));
        OAuthError::LoginRequired(reason)
    }
}

fn transport_error(err: OAuthError) -> TransportError {
    match err {
        OAuthError::Unreachable { .. } => TransportError::Unreachable(err.to_string()),
        OAuthError::LoginRequired(_) => TransportError::LoginRequired(err.to_string()),
        other => TransportError::Protocol(other.to_string()),
    }
}

impl Credentials for Session {
    fn bearer(&self) -> BoxFuture<'_, Result<Secret, TransportError>> {
        Box::pin(async move { self.access_token().await.map_err(transport_error) })
    }

    fn rejected<'a>(&'a self, rejected: &'a Secret) -> BoxFuture<'a, Result<bool, TransportError>> {
        Box::pin(async move {
            let token = self
                .refresh_from(Some(rejected.clone()))
                .await
                .map_err(transport_error)?;
            Ok(token != *rejected)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::time::Instant;

    use super::{REFRESH_MARGIN, refresh_at};

    #[test]
    fn tokens_are_replaced_a_margin_before_expiry() {
        let now = Instant::now();
        assert_eq!(refresh_at(now, None), None);
        assert_eq!(
            refresh_at(now, Some(Duration::from_secs(3600))),
            Some(now + Duration::from_secs(3600) - REFRESH_MARGIN)
        );
        // A short lifetime keeps three quarters of it.
        assert_eq!(
            refresh_at(now, Some(Duration::from_secs(40))),
            Some(now + Duration::from_secs(30))
        );
        assert_eq!(refresh_at(now, Some(Duration::ZERO)), Some(now));
    }
}
