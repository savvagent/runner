//! The check before delivery (RUN-24, design §11): has someone asked for the job to be cancelled,
//! or has its issue changed since the claim?
//!
//! The blocking half asks (a [`RecheckRequest`]) and waits; the async half answers with
//! [`Rechecker::answer`], which reads `get_job` and, for a changed issue, Tracker's
//! `get_issue_context`. The changed bundle is parsed like the claim's ([`parse_issue`]), so its
//! key must still be the claim's and its checks valid.

use std::time::Duration;

use savvagent_runner_mcp::backoff::Backoff;
use savvagent_runner_mcp::keeper::{RENEW_EVERY, RETRY_INITIAL, RETRY_MAX};
use savvagent_runner_mcp::{McpError, TowerApi};
use serde_json::Value;
use tokio::sync::oneshot;
use tokio::time::Instant;

use crate::issue::{IssueInfo, parse_issue};
use crate::kinds::mcp_kind;

/// How many times each read is tried.
const ATTEMPTS: usize = 2;
/// How long the check right before the push keeps retrying a `get_job` that fails transiently
/// (unreachable, or retriable): one claim renewal interval, so a brief Tower outage does not
/// fail finished, verified work. The claim's TTL is far longer, so it is not lost meanwhile.
const LAST_PATIENCE: Duration = RENEW_EVERY;

/// What the slot does about the check.
#[derive(Debug)]
pub(crate) enum Recheck {
    /// Nothing to act on (or `get_job` could not be read: see [`Rechecker::answer`]).
    Proceed,
    /// A cancel was requested: stop, push nothing, and cancel the job.
    Cancel,
    /// The issue changed; this is its new context.
    Changed(Box<IssueInfo>),
    /// The issue changed and its new context is unusable: the runner's words for why.
    Unusable(String),
    /// What the slot had to read could not be read; `source` is the runner's fixed name for
    /// it (the job fails `runner error: <source>`).
    Unreadable { source: &'static str },
}

/// One question from the blocking half.
#[derive(Debug)]
pub(crate) struct RecheckRequest {
    /// The check right before the push: nothing after it can catch a cancel.
    pub last: bool,
    pub reply: oneshot::Sender<Recheck>,
}

/// The async half's state for one job's checks.
#[derive(Debug)]
pub(crate) struct Rechecker {
    pub job: String,
    pub key: String,
    pub repo: String,
    /// The `ticketChangedAt` whose context the slot already has: `None` until the slot has one
    /// (the claim's own, when the claim carried a change). A stale flag with the same value is
    /// not read again, so a flag Tower leaves set is acted on once per change.
    pub seen: Option<Option<String>>,
}

impl Rechecker {
    /// The answer to one request. A `get_job` that fails twice answers [`Recheck::Proceed`] at
    /// the check before verify (the check before the push reads it again). At the `last` one,
    /// a transient failure is retried on the claim keeper's backoff for [`LAST_PATIENCE`], and
    /// only a `get_job` still unreadable after that (or refused outright) answers
    /// [`Recheck::Unreadable`]: a cancel request is not skipped for a blip.
    pub async fn answer(&mut self, api: &TowerApi, last: bool) -> Recheck {
        let read = if last {
            patiently(LAST_PATIENCE, || api.get_job(&self.job)).await
        } else {
            twice(|| api.get_job(&self.job)).await
        };
        let job = match read {
            Ok(job) => job,
            Err(err) => {
                tracing::warn!(
                    job = %self.job,
                    kind = mcp_kind(&err),
                    last,
                    "cannot read the job before delivery"
                );
                return if last {
                    Recheck::Unreadable { source: "recheck" }
                } else {
                    Recheck::Proceed
                };
            }
        };
        if job.cancel_requested_at.is_some() {
            tracing::info!(job = %self.job, "a cancel was requested");
            return Recheck::Cancel;
        }
        let changed_at = job.ticket_changed_at;
        if !job.ticket_stale || self.seen.as_ref() == Some(&changed_at) {
            return Recheck::Proceed;
        }
        tracing::info!(job = %self.job, "the issue changed after the claim; reading it again");
        let context: Value = match twice(|| api.get_issue_context(&self.key)).await {
            Ok(context) => context,
            Err(err) => {
                tracing::warn!(
                    job = %self.job,
                    kind = mcp_kind(&err),
                    "cannot read the changed issue"
                );
                return Recheck::Unreadable {
                    source: "ticket changed",
                };
            }
        };
        match parse_issue(Some(&context), Some(&self.key), &self.repo) {
            Ok(info) => {
                self.seen = Some(changed_at);
                Recheck::Changed(Box::new(info))
            }
            Err(err) => Recheck::Unusable(format!("the issue changed and {err}")),
        }
    }
}

/// `call`, retried while it fails transiently ([`McpError::is_transient`]), waiting on a
/// backoff of [`RETRY_INITIAL`] doubling to [`RETRY_MAX`], until `patience` has run out: the
/// last try is made when it does. A failure that is not transient is answered at once.
async fn patiently<T, F, Fut>(patience: Duration, mut call: F) -> Result<T, McpError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, McpError>>,
{
    let deadline = Instant::now() + patience;
    let mut backoff = Backoff::new(RETRY_INITIAL, RETRY_MAX);
    loop {
        let err = match call().await {
            Ok(value) => return Ok(value),
            Err(err) => err,
        };
        let now = Instant::now();
        if !err.is_transient() || now >= deadline {
            return Err(err);
        }
        tracing::warn!(
            kind = mcp_kind(&err),
            "cannot read the job before the push; retrying"
        );
        tokio::time::sleep(backoff.next_delay().min(deadline - now)).await;
    }
}

/// `call`, once more when it fails.
async fn twice<T, F, Fut>(mut call: F) -> Result<T, McpError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, McpError>>,
{
    let mut result = call().await;
    for _ in 1..ATTEMPTS {
        if result.is_ok() {
            break;
        }
        result = call().await;
    }
    result
}
