//! A fake Savvagent MCP server for tests (feature `testkit`): an in-memory Tower with the claim
//! rules the runner relies on, a log of every call, knobs to make it unreachable or refuse, an
//! in-process [`Transport`] (for paused-time tests: no sockets) and the same handler served over
//! HTTP on 127.0.0.1 (for wire tests).
//!
//! The rules mirror Tower's (savvagent-services `tower-core/src/jobs.rs`): a claim's TTL is
//! clamped to 60..=3600 s (900 by default); renewing needs the claim's token and, when given, the
//! matching `expectedAttempts`, and can't revive an expired claim; `complete_job` and `fail_job`
//! accept an expired claim's token until someone reclaims the job; refusals are JSON-RPC errors
//! with `data.code` and `data.retriable`. Time is `tokio::time::Instant`, so expiry follows a
//! paused test clock.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::time::Instant;

use crate::transport::{BoxFuture, Transport, TransportError};

mod auth;
pub use auth::FakeAuthServer;

/// The failure kinds `fail_job` accepts.
const FAILURE_KINDS: [&str; 8] = [
    "CONTEXT_MISSING",
    "TOOL_ERROR",
    "HALLUCINATED_API",
    "INFINITE_LOOP",
    "SPEC_AMBIGUOUS",
    "GATE_FAILED",
    "BLOCKED_ON_HUMAN",
    "OTHER",
];

/// One message the fake was sent (a `tools/call`), or tried to be sent while unreachable.
#[derive(Debug, Clone)]
pub struct Call {
    pub tool: String,
    pub args: Value,
    pub at: Instant,
    /// False when the fake was unreachable and refused it.
    pub reached: bool,
}

/// A job's claim as the fake holds it.
#[derive(Debug, Clone)]
pub struct FakeClaim {
    pub attempts: i32,
    pub token: String,
    pub expires_at: Instant,
    pub agent: Option<String>,
}

#[derive(Debug, Clone)]
struct FakeJob {
    id: String,
    ticket: String,
    repo: String,
    status: &'static str,
    attempts: i32,
    claim: Option<FakeClaim>,
    failure: Option<(String, String)>,
    result: Option<String>,
    /// The token of the claim `fail_job` ended, and when: `append_job_log` takes it for 30
    /// minutes after.
    failed_claim: Option<(String, Instant)>,
    /// `cancelRequestedAt`, once someone asked for a cancel.
    cancel_requested_at: Option<String>,
    /// Ask for a cancel when `get_job` has been called this many times for the job.
    cancel_at_get_job: Option<usize>,
    /// Change the issue to this context when `get_job` has been called this many times.
    change_at_get_job: Option<(usize, Value)>,
    get_job_calls: usize,
    /// `(after, count)`: once `get_job` has been answered `after` times, the next `count`
    /// attempts of it fail as unreachable.
    get_job_outage: Option<(usize, usize)>,
    /// `ticketStale` and `ticketChangedAt`: the issue changed after the claim.
    ticket_stale: bool,
    ticket_changed_at: Option<String>,
    /// How many times the issue changed.
    ticket_changes: u32,
    /// `claim_jobs` answers no context and this `contextError`.
    context_error: Option<String>,
    /// The hold's reason while the job is held (SVC-310): `ready` omits it and `claim_jobs`
    /// refuses it `job_held`.
    held: Option<String>,
}

#[derive(Debug, Clone)]
struct FakeAgent {
    name: String,
    token: String,
    seen: Instant,
}

#[derive(Debug, Default)]
struct Inner {
    unreachable: bool,
    sse: bool,
    jobs: Vec<FakeJob>,
    agents: Vec<FakeAgent>,
    calls: Vec<Call>,
    refuse_renewals: HashMap<String, String>,
    refuse_claims: HashMap<String, String>,
    refuse_finishes: HashMap<String, String>,
    refuse_tools: HashMap<String, String>,
    omit_token: Vec<String>,
    rotate_tokens: bool,
    minted: u64,
    filed: u64,
    duplicate_titles: Vec<String>,
    /// (tool, argument) pairs the server has no such argument for: a call carrying one is
    /// answered as the MCP server answers arguments it cannot parse.
    unknown_arguments: Vec<(String, String)>,
    contexts: HashMap<String, Value>,
    /// `whoami`'s token scopes; `None` answers every scope the runner asks for.
    scopes: Option<Vec<String>>,
    /// `resolve_repo`'s registered repositories: (remote URL, slug, default branch).
    repos: Vec<(String, String, String)>,
    /// Every `runner_heartbeat` taken: the identity's name and the arguments, token removed.
    beats: Vec<(String, Value)>,
    /// Every escalation opened, in order.
    escalations: Vec<FakeEscalation>,
}

/// An escalation as the fake holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeEscalation {
    pub id: String,
    /// The issue it is on.
    pub key: String,
    /// `action` or `decision`.
    pub kind: String,
    /// `open`, `approved` (a person decided it) or `superseded`.
    pub status: &'static str,
}

fn escalation_json(e: &FakeEscalation) -> Value {
    json!({ "id": e.id, "kind": e.kind, "status": e.status })
}

/// The fake server.
#[derive(Debug, Default)]
pub struct FakeTower {
    inner: Mutex<Inner>,
}

type ToolResult = Result<Value, (String, bool)>;

fn refuse(code: &str) -> (String, bool) {
    (code.to_owned(), false)
}

/// Tracker's rules for an `escalate_issue` request (savvagent-services
/// `tracker-core/src/escalations.rs`, SVC-227), refused with `invalid_argument` as Tracker does:
/// a decision takes a reason and 0 or 2 to 5 distinct options (1 to 80 characters) and none of
/// `why`, `steps`, `check`, `cost`; an action takes a one-line title of 1 to 200 characters,
/// no options, and all four of those fields (`why` and `check` up to 4096 bytes, `cost` up to
/// 2048, 1 to 30 steps of 1 to 1000 characters).
/// Whether the fake Tower (like Tracker) accepts `escalate_issue` arguments `args`.
pub fn escalation_accepted(args: &Value) -> bool {
    check_escalation(args).is_ok()
}

fn check_escalation(args: &Value) -> Result<(), (String, bool)> {
    let bad = || refuse("invalid_argument");
    let text = |field: &str| args.get(field).and_then(Value::as_str).map(str::trim);
    let hidden = |t: &str| {
        t.chars().any(|c| {
            matches!(c, '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}')
        })
    };
    // Control characters: none in a one-line field, only line breaks and tabs in the others.
    let controls = |t: &str, multi: bool| {
        t.chars()
            .any(|c| c.is_control() && !(multi && (c == '\n' || c == '\t')))
    };
    if args.get("key").and_then(Value::as_str).is_none() {
        return Err(bad());
    }
    let reason = text("reason").filter(|r| !r.is_empty()).ok_or_else(bad)?;
    let options: Vec<&str> = match args.get("options") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(a)) => a
            .iter()
            .map(|o| o.as_str().map(str::trim).ok_or_else(bad))
            .collect::<Result<_, _>>()?,
        Some(_) => return Err(bad()),
    };
    match args.get("kind").and_then(Value::as_str) {
        None | Some("decision") => {
            if ["why", "steps", "check", "cost"]
                .iter()
                .any(|f| args.get(*f).is_some_and(|v| !v.is_null()))
            {
                return Err(bad());
            }
            if reason.len() > 16 * 1024 {
                return Err(bad());
            }
            if !options.is_empty() {
                let mut seen = std::collections::HashSet::new();
                let fine = (2..=5).contains(&options.len())
                    && options.iter().all(|o| {
                        (1..=80).contains(&o.chars().count())
                            && !controls(o, false)
                            && !hidden(o)
                            && seen.insert(
                                o.split_whitespace()
                                    .collect::<Vec<_>>()
                                    .join(" ")
                                    .to_lowercase(),
                            )
                    });
                if !fine {
                    return Err(bad());
                }
            }
            Ok(())
        }
        Some("action") => {
            if !options.is_empty()
                || reason.chars().count() > 200
                || controls(reason, false)
                || hidden(reason)
            {
                return Err(bad());
            }
            let required = |field: &str, max: usize| {
                text(field)
                    .filter(|t| !t.is_empty() && t.len() <= max && !controls(t, true))
                    .map(drop)
                    .ok_or_else(bad)
            };
            required("why", 4096)?;
            required("check", 4096)?;
            required("cost", 2048)?;
            let steps = args
                .get("steps")
                .and_then(Value::as_array)
                .filter(|s| (1..=30).contains(&s.len()))
                .ok_or_else(bad)?;
            let mut total = 0;
            for step in steps {
                let step = step.as_str().map(str::trim).ok_or_else(bad)?;
                if !(1..=1000).contains(&step.chars().count())
                    || hidden(step)
                    || controls(step, true)
                {
                    return Err(bad());
                }
                total += step.len();
            }
            if total > 16 * 1024 {
                return Err(bad());
            }
            Ok(())
        }
        Some(_) => Err(bad()),
    }
}

impl FakeTower {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Adds a pending job for issue `ticket` in `repo`.
    pub fn add_job(&self, id: &str, ticket: &str, repo: &str) {
        self.lock().jobs.push(FakeJob {
            id: id.to_owned(),
            ticket: ticket.to_owned(),
            repo: repo.to_owned(),
            status: "pending",
            attempts: 0,
            claim: None,
            failure: None,
            result: None,
            failed_claim: None,
            cancel_requested_at: None,
            cancel_at_get_job: None,
            change_at_get_job: None,
            get_job_calls: 0,
            get_job_outage: None,
            ticket_stale: false,
            ticket_changed_at: None,
            ticket_changes: 0,
            context_error: None,
            held: None,
        });
    }

    /// Holds `job` with `reason` (SVC-310): `ready` omits it and `claim_jobs` refuses it
    /// `job_held` until [`FakeTower::release_hold`].
    pub fn hold_job(&self, job: &str, reason: &str) {
        self.with_job(job, |j| j.held = Some(reason.to_owned()));
    }

    /// Releases `job`'s hold.
    pub fn release_hold(&self, job: &str) {
        self.with_job(job, |j| j.held = None);
    }

    /// Why `job` is held, or `None` when it is not.
    pub fn hold_of(&self, job: &str) -> Option<String> {
        self.lock()
            .jobs
            .iter()
            .find(|j| j.id == job)
            .and_then(|j| j.held.clone())
    }

    /// The job a created `file_issue` linked to issue `key` (`job-<key>`), if any.
    pub fn job_for_issue(&self, key: &str) -> Option<String> {
        self.lock()
            .jobs
            .iter()
            .find(|j| j.ticket == key)
            .map(|j| j.id.clone())
    }

    fn with_job(&self, job: &str, f: impl FnOnce(&mut FakeJob)) {
        let mut inner = self.lock();
        let found = inner.jobs.iter_mut().find(|j| j.id == job);
        f(found.expect("the fake has this job"));
    }

    /// Someone asks for `job` to be cancelled (`request_cancel`): `get_job` shows
    /// `cancelRequestedAt` and `cancel_job` is taken from its claim holder.
    pub fn request_cancel(&self, job: &str) {
        self.with_job(job, |j| {
            j.cancel_requested_at = Some("2026-12-11T12:00:00Z".to_owned());
        });
    }

    /// Asks for `job` to be cancelled just before the `n`th `get_job` of it is answered.
    pub fn request_cancel_at_get_job(&self, job: &str, n: usize) {
        self.with_job(job, |j| j.cancel_at_get_job = Some(n));
    }

    /// Once `get_job` of `job` has been answered `after` times, its next `count` attempts fail as
    /// unreachable (logged with `reached: false`); the rest of the fake stays reachable.
    pub fn get_job_unreachable_after(&self, job: &str, after: usize, count: usize) {
        self.with_job(job, |j| j.get_job_outage = Some((after, count)));
    }

    /// The issue of `job` changes after the claim: `get_issue_context` answers `context` from
    /// now on, and `get_job` shows `ticketStale` with a new `ticketChangedAt`.
    pub fn change_ticket(&self, job: &str, context: Value) {
        let mut inner = self.lock();
        inner.change_ticket(job, context);
    }

    /// Changes the issue of `job` to `context` (as [`FakeTower::change_ticket`]) just before
    /// the `n`th `get_job` of it is answered.
    pub fn change_ticket_at_get_job(&self, job: &str, n: usize, context: Value) {
        self.with_job(job, |j| j.change_at_get_job = Some((n, context)));
    }

    /// `claim_jobs` answers `job` with no context and `contextError` `error`.
    pub fn set_context_error(&self, job: &str, error: &str) {
        self.with_job(job, |j| j.context_error = Some(error.to_owned()));
    }

    /// While false, every message fails as unreachable (and is logged with `reached: false`).
    pub fn set_reachable(&self, reachable: bool) {
        self.lock().unreachable = !reachable;
    }

    /// Answer over HTTP as `text/event-stream` instead of JSON.
    pub fn answer_as_sse(&self, sse: bool) {
        self.lock().sse = sse;
    }

    /// Refuse every `renew_claim` of `job` with Tower code `code` (not retriable).
    pub fn refuse_renewals(&self, job: &str, code: &str) {
        self.lock()
            .refuse_renewals
            .insert(job.to_owned(), code.to_owned());
    }

    /// Refuse every `claim_jobs` naming `job` with Tower code `code` (not retriable).
    pub fn refuse_claims(&self, job: &str, code: &str) {
        self.lock()
            .refuse_claims
            .insert(job.to_owned(), code.to_owned());
    }

    /// Stop refusing claims of `job` (undoes [`FakeTower::refuse_claims`]).
    pub fn allow_claims(&self, job: &str) {
        self.lock().refuse_claims.remove(job);
    }

    /// Refuse every `complete_job` and `fail_job` of `job` with Tower code `code` (not
    /// retriable).
    pub fn refuse_finishes(&self, job: &str, code: &str) {
        self.lock()
            .refuse_finishes
            .insert(job.to_owned(), code.to_owned());
    }

    /// Refuse every call of tool `name` (for any job) with Tower code `code` (not retriable).
    pub fn refuse_tool(&self, name: &str, code: &str) {
        self.lock()
            .refuse_tools
            .insert(name.to_owned(), code.to_owned());
    }

    /// Stop refusing tool `name` (undoes [`FakeTower::refuse_tool`]).
    pub fn allow_tool(&self, name: &str) {
        self.lock().refuse_tools.remove(name);
    }

    /// Every escalation opened so far, in order, with its status now.
    pub fn escalations(&self) -> Vec<FakeEscalation> {
        self.lock().escalations.clone()
    }

    /// A person decides escalation `id` (records an action Done): it is no longer open.
    pub fn decide_escalation(&self, id: &str) {
        if let Some(e) = self.lock().escalations.iter_mut().find(|e| e.id == id) {
            e.status = "approved";
        }
    }

    /// Answer every successful `renew_claim` with a fresh `claimToken`, which replaces the old
    /// one (Tower may rotate a claim's token on renewal).
    pub fn rotate_tokens_on_renew(&self) {
        self.lock().rotate_tokens = true;
    }

    /// Answer a claim of `job` without its `claimToken`.
    pub fn omit_claim_token(&self, job: &str) {
        self.lock().omit_token.push(job.to_owned());
    }

    /// Have no argument `argument` on tool `name`, like a server from before it: a call that
    /// carries it is answered with a tool error saying it failed to deserialize the parameters,
    /// as Tower's MCP server answers an unknown field, and does nothing.
    pub fn without_argument(&self, name: &str, argument: &str) {
        self.lock()
            .unknown_arguments
            .push((name.to_owned(), argument.to_owned()));
    }

    /// Answer `file_issue` with `title` as a duplicate of an open issue.
    pub fn duplicate_title(&self, title: &str) {
        self.lock().duplicate_titles.push(title.to_owned());
    }

    /// Every `runner_heartbeat` the fake took, in order: the beating identity's name and the
    /// call's arguments without the agent token.
    pub fn beats(&self) -> Vec<(String, Value)> {
        self.lock().beats.clone()
    }

    /// The `append_job_log` calls for `job` that reached the fake, accepted or not.
    pub fn job_logs(&self, job: &str) -> Vec<Value> {
        self.calls_named("append_job_log")
            .into_iter()
            .filter(|c| c.args["job"] == job)
            .map(|c| c.args)
            .collect()
    }

    /// The context bundle `claim_jobs` returns for `job`, instead of the default
    /// `{"issue": {"key": <ticket>}}`.
    pub fn set_context(&self, job: &str, context: Value) {
        self.lock().contexts.insert(job.to_owned(), context);
    }

    /// Answer `whoami` with exactly these token scopes.
    pub fn set_scopes(&self, scopes: &[&str]) {
        self.lock().scopes = Some(scopes.iter().map(|s| (*s).to_owned()).collect());
    }

    /// Answer `resolve_repo` for `remote` with `slug` and `default_branch`.
    pub fn register_repo(&self, remote: &str, slug: &str, default_branch: &str) {
        self.lock().repos.push((
            remote.to_owned(),
            slug.to_owned(),
            default_branch.to_owned(),
        ));
    }

    /// Every `tools/call` so far, in order.
    pub fn calls(&self) -> Vec<Call> {
        self.lock().calls.clone()
    }

    /// The calls of one tool that reached the fake.
    pub fn calls_named(&self, tool: &str) -> Vec<Call> {
        self.calls()
            .into_iter()
            .filter(|c| c.tool == tool && c.reached)
            .collect()
    }

    /// The calls of one tool, reached or not.
    pub fn attempts_named(&self, tool: &str) -> Vec<Call> {
        self.calls()
            .into_iter()
            .filter(|c| c.tool == tool)
            .collect()
    }

    /// The job's live or lapsed claim.
    pub fn claim_of(&self, job: &str) -> Option<FakeClaim> {
        self.lock()
            .jobs
            .iter()
            .find(|j| j.id == job)
            .and_then(|j| j.claim.clone())
    }

    /// `pending`, `in-progress`, `awaiting-deploy`, `completed`, `failed` or `cancelled`.
    pub fn job_status(&self, job: &str) -> Option<&'static str> {
        self.lock()
            .jobs
            .iter()
            .find(|j| j.id == job)
            .map(|j| j.status)
    }

    /// A failed job's failure kind and error.
    pub fn failure_of(&self, job: &str) -> Option<(String, String)> {
        self.lock()
            .jobs
            .iter()
            .find(|j| j.id == job)
            .and_then(|j| j.failure.clone())
    }

    /// A completed job's result text.
    pub fn result_of(&self, job: &str) -> Option<String> {
        self.lock()
            .jobs
            .iter()
            .find(|j| j.id == job)
            .and_then(|j| j.result.clone())
    }

    /// An in-process transport to this fake: no sockets, so paused-time tests stay
    /// deterministic.
    pub fn transport(self: &Arc<Self>) -> Arc<dyn Transport> {
        Arc::new(InProcess(Arc::clone(self)))
    }

    /// Serves the fake over HTTP on 127.0.0.1 at `/mcp`, requiring `Authorization: Bearer
    /// <token>`. After [`FakeTower::answer_as_sse`], answers come as an SSE stream.
    pub async fn serve_http(
        self: &Arc<Self>,
        token: &str,
    ) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
        use axum::body::Bytes;
        use axum::http::{HeaderMap, StatusCode, header};
        use axum::response::IntoResponse;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let fake = Arc::clone(self);
        let expected = format!("Bearer {token}");
        let handler = move |headers: HeaderMap, body: Bytes| {
            let fake = Arc::clone(&fake);
            let expected = expected.clone();
            async move {
                let authorized = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    == Some(expected.as_str());
                if !authorized {
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                fake.answer_http(&body)
            }
        };
        let app = axum::Router::new().route("/mcp", axum::routing::post(handler));
        let task = tokio::spawn(async move {
            // The fake lives as long as the test; a serve error ends it.
            let _ = axum::serve(listener, app).await;
        });
        Ok((addr, task))
    }

    /// The HTTP answer to one authorized POST of `body` to `/mcp`.
    pub(crate) fn answer_http(&self, body: &[u8]) -> axum::response::Response {
        use axum::http::{StatusCode, header};
        use axum::response::{IntoResponse, Response};

        let Ok(message) = serde_json::from_slice::<Value>(body) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        match self.deliver(message) {
            Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
            Ok(None) => StatusCode::ACCEPTED.into_response(),
            Ok(Some(answer)) => {
                let sse = self.lock().sse;
                let (kind, body) = if sse {
                    (
                        "text/event-stream",
                        format!("event: message\ndata: {answer}\n\n"),
                    )
                } else {
                    ("application/json", answer.to_string())
                };
                Response::builder()
                    .header(header::CONTENT_TYPE, kind)
                    .body(axum::body::Body::from(body))
                    .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
            }
        }
    }

    /// One JSON-RPC message in, its answer out (`Ok(None)` for a notification).
    fn deliver(&self, message: Value) -> Result<Option<Value>, TransportError> {
        let method = message.get("method").and_then(Value::as_str).unwrap_or("");
        let id = message.get("id").cloned();
        let tool = (method == "tools/call").then(|| {
            (
                message["params"]["name"].as_str().unwrap_or("").to_owned(),
                message["params"]["arguments"].clone(),
            )
        });
        let mut inner = self.lock();
        let outage = tool.as_ref().is_some_and(|(name, args)| {
            name == "get_job"
                && inner
                    .jobs
                    .iter_mut()
                    .find(|j| args["job"] == j.id.as_str())
                    .is_some_and(|j| match &mut j.get_job_outage {
                        Some((after, count)) if *after == j.get_job_calls && *count > 0 => {
                            *count -= 1;
                            true
                        }
                        _ => false,
                    })
        });
        if inner.unreachable || outage {
            if let Some((tool, args)) = tool {
                inner.calls.push(Call {
                    tool,
                    args,
                    at: Instant::now(),
                    reached: false,
                });
            }
            return Err(TransportError::Unreachable("connection refused".into()));
        }
        let Some(id) = id else { return Ok(None) };
        let outcome = match (method, tool) {
            ("initialize", _) => Ok(json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "fake-tower", "version": "0"},
            })),
            ("tools/call", Some((tool, args))) => {
                inner.calls.push(Call {
                    tool: tool.clone(),
                    args: args.clone(),
                    at: Instant::now(),
                    reached: true,
                });
                let unknown = inner.unknown_arguments.iter().find(|(name, argument)| {
                    *name == tool && args.get(argument).is_some_and(|v| !v.is_null())
                });
                if let Some((_, argument)) = unknown {
                    // As Tower's MCP server answers it (RUN-66): a tool result with `isError`.
                    return Ok(Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "isError": true,
                            "content": [{
                                "type": "text",
                                "text": format!(
                                    "failed to deserialize parameters: unknown field \
                                     `{argument}`, expected one of `repo`, `title`"
                                ),
                            }],
                        },
                    })));
                }
                inner.call(&tool, &args).map(|value| {
                    json!({
                        "structuredContent": value,
                        "content": [{"type": "text", "text": value.to_string()}],
                    })
                })
            }
            _ => Err(("method_not_found".to_owned(), false)),
        };
        Ok(Some(match outcome {
            Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
            Err((code, retriable)) => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": -32602,
                    "message": format!("refused: {code}"),
                    "data": {"code": code, "retriable": retriable},
                },
            }),
        }))
    }
}

impl Inner {
    fn mint(&mut self, prefix: &str) -> String {
        self.minted += 1;
        format!("{prefix}fake{:016}", self.minted)
    }

    fn job_mut(&mut self, id: &str) -> Result<&mut FakeJob, (String, bool)> {
        self.jobs
            .iter_mut()
            .find(|j| j.id == id)
            .ok_or_else(|| refuse("job_not_found"))
    }

    /// Checks an `agentToken` argument, when one is given: it must be an identity's current
    /// token.
    fn check_agent(&mut self, args: &Value) -> Result<Option<String>, (String, bool)> {
        let Some(token) = args.get("agentToken").and_then(Value::as_str) else {
            return Ok(None);
        };
        let now = Instant::now();
        let agent = self
            .agents
            .iter_mut()
            .find(|a| a.token == token)
            .ok_or_else(|| refuse("invalid_agent_token"))?;
        agent.seen = now;
        Ok(Some(agent.name.clone()))
    }

    fn call(&mut self, tool: &str, args: &Value) -> ToolResult {
        if let Some(code) = self.refuse_tools.get(tool) {
            return Err(refuse(code));
        }
        match tool {
            "register_agent" => self.register_agent(args),
            "ready" => {
                self.check_agent(args)?;
                let repo = args.get("repo").and_then(Value::as_str);
                let now = Instant::now();
                let jobs: Vec<Value> = self
                    .jobs
                    .iter()
                    .filter(|j| repo.is_none_or(|r| r == j.repo))
                    .filter(|j| j.held.is_none())
                    .filter(|j| {
                        j.status == "pending"
                            || (j.status == "in-progress"
                                && j.claim.as_ref().is_some_and(|c| c.expires_at <= now))
                    })
                    .map(job_json)
                    .collect();
                Ok(json!({ "jobs": jobs }))
            }
            "claim_jobs" => self.claim_jobs(args),
            "renew_claim" => self.renew_claim(args),
            "complete_job" | "fail_job" => self.finish(tool, args),
            "repend_job" => self.repend(args),
            "get_job" => {
                let id = args["job"].as_str().unwrap_or("").to_owned();
                let job = self.job_mut(&id)?;
                job.get_job_calls += 1;
                if job.cancel_at_get_job == Some(job.get_job_calls) {
                    job.cancel_requested_at = Some("2026-12-11T12:00:00Z".to_owned());
                }
                let change = match &job.change_at_get_job {
                    Some((n, context)) if *n == job.get_job_calls => Some(context.clone()),
                    _ => None,
                };
                if let Some(context) = change {
                    self.change_ticket(&id, context);
                }
                Ok(json!({ "job": job_json(self.job_mut(&id)?) }))
            }
            "cancel_job" => self.cancel(args),
            "get_issue_context" => {
                let key = args["key"].as_str().unwrap_or("");
                let id = self
                    .jobs
                    .iter()
                    .find(|j| j.ticket == key)
                    .map(|j| j.id.clone())
                    .ok_or_else(|| refuse("issue_not_found"))?;
                Ok(self
                    .contexts
                    .get(&id)
                    .cloned()
                    .unwrap_or_else(|| json!({"issue": {"key": key}})))
            }
            "escalate_issue" => {
                check_escalation(args)?;
                let key = args["key"].as_str().unwrap_or("").to_owned();
                let opened = self.open_escalation(key, args);
                Ok(json!({ "escalation": opened, "notified": false }))
            }
            "supersede_escalation" => self.supersede_escalation(args),
            "list_escalations" => {
                let issue = args["issue"].as_str();
                let status = args["status"].as_str().unwrap_or("open");
                let rows: Vec<Value> = self
                    .escalations
                    .iter()
                    .filter(|e| issue.is_none_or(|k| k == e.key))
                    .filter(|e| status == "any" || status == e.status)
                    .map(|e| json!({ "escalation": escalation_json(e), "issue": {"key": e.key} }))
                    .collect();
                Ok(json!({ "escalations": rows, "next": null }))
            }
            "record_evidence" | "add_issue_note" => Ok(json!({ "ok": true })),
            "file_issue" => {
                self.filed += 1;
                let title = args["title"].as_str().unwrap_or("");
                if self.duplicate_titles.iter().any(|t| t == title) {
                    return Ok(json!({
                        "filed": {"result": "duplicate", "issue": {"key": "RUN-900"}},
                        "job": {"job": "linked"},
                    }));
                }
                let key = format!("RUN-{}", 900 + self.filed);
                // Like Tracker, a created issue gets a pending job, held when the request asks
                // (SVC-310: `hold.reason`, required and non-empty).
                let held = match args.get("hold") {
                    None | Some(Value::Null) => None,
                    Some(hold) => Some(
                        hold["reason"]
                            .as_str()
                            .map(str::trim)
                            .filter(|r| !r.is_empty())
                            .ok_or_else(|| refuse("invalid_argument"))?
                            .to_owned(),
                    ),
                };
                let repo = args["repo"].as_str().unwrap_or("").to_owned();
                let id = format!("job-{key}");
                self.jobs.push(FakeJob {
                    id: id.clone(),
                    ticket: key.clone(),
                    repo,
                    status: "pending",
                    attempts: 0,
                    claim: None,
                    failure: None,
                    result: None,
                    failed_claim: None,
                    cancel_requested_at: None,
                    cancel_at_get_job: None,
                    change_at_get_job: None,
                    get_job_calls: 0,
                    get_job_outage: None,
                    ticket_stale: false,
                    ticket_changed_at: None,
                    ticket_changes: 0,
                    context_error: None,
                    held,
                });
                Ok(json!({
                    "filed": {"result": "created", "issue": {"key": key}},
                    "job": {"job": "linked"},
                }))
            }
            "await_deploy" | "close_issue" => self.after_merge(tool, args),
            "runner_heartbeat" => self.runner_heartbeat(args),
            "append_job_log" => self.append_job_log(args),
            "whoami" => {
                let scopes = self.scopes.clone().unwrap_or_else(|| {
                    crate::oauth::SCOPES
                        .iter()
                        .map(|s| (*s).to_owned())
                        .collect()
                });
                Ok(json!({ "token": { "kind": "oauth", "scopes": scopes } }))
            }
            "resolve_repo" => {
                let remote = args["remote"].as_str().unwrap_or("");
                let (_, slug, branch) = self
                    .repos
                    .iter()
                    .find(|(r, _, _)| r == remote)
                    .ok_or_else(|| refuse("repo_not_found"))?;
                Ok(json!({ "repo": { "slug": slug, "defaultBranch": branch } }))
            }
            _ => Err(refuse("unknown_tool")),
        }
    }

    fn change_ticket(&mut self, job: &str, context: Value) {
        self.contexts.insert(job.to_owned(), context);
        if let Some(j) = self.jobs.iter_mut().find(|j| j.id == job) {
            j.ticket_changes += 1;
            j.ticket_stale = true;
            j.ticket_changed_at = Some(format!("2026-12-11T12:00:{:02}Z", j.ticket_changes));
        }
    }

    fn register_agent(&mut self, args: &Value) -> ToolResult {
        let name = args["name"].as_str().unwrap_or("");
        let valid = (1..=64).contains(&name.len())
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b'-'));
        if !valid {
            return Err(refuse("invalid_argument"));
        }
        let takeover = args["takeover"].as_bool().unwrap_or(false);
        let now = Instant::now();
        let token = self.mint("sav_agt_");
        let host = args.get("host").cloned().unwrap_or(Value::Null);
        match self
            .agents
            .iter_mut()
            .find(|a| a.name.eq_ignore_ascii_case(name))
        {
            Some(agent) => {
                if !takeover && now.duration_since(agent.seen) < Duration::from_secs(120) {
                    return Err(refuse("agent_in_use"));
                }
                agent.token = token.clone();
                agent.seen = now;
            }
            None => self.agents.push(FakeAgent {
                name: name.to_owned(),
                token: token.clone(),
                seen: now,
            }),
        }
        Ok(json!({ "agent": {"name": name, "host": host}, "agentToken": token }))
    }

    fn claim_jobs(&mut self, args: &Value) -> ToolResult {
        let agent = self.check_agent(args)?;
        let ids: Vec<String> = args["jobs"]
            .as_array()
            .map(|ids| {
                ids.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let ttl = args["ttl"].as_i64().unwrap_or(900).clamp(60, 3600);
        let now = Instant::now();
        for id in &ids {
            if let Some(code) = self.refuse_claims.get(id) {
                return Err(refuse(code));
            }
            let job = self.job_mut(id)?;
            if job.held.is_some() {
                return Err(refuse("job_held"));
            }
            let lapsed = job.claim.as_ref().is_some_and(|c| c.expires_at <= now);
            if !(job.status == "pending" || (job.status == "in-progress" && lapsed)) {
                return Err(refuse("already_claimed"));
            }
        }
        let mut out = Vec::new();
        for id in ids {
            let token = self.mint("sav_clm_");
            let omit = self.omit_token.contains(&id);
            let context = self.contexts.get(&id).cloned();
            let job = self.job_mut(&id)?;
            job.status = "in-progress";
            job.attempts += 1;
            job.claim = Some(FakeClaim {
                attempts: job.attempts,
                token: token.clone(),
                expires_at: now + Duration::from_secs(ttl.unsigned_abs()),
                agent: agent.clone(),
            });
            let mut value = job_json(job);
            if let Some(error) = &job.context_error {
                value["context"] = Value::Null;
                value["contextError"] = json!(error);
            } else {
                value["context"] = context.unwrap_or_else(|| json!({"issue": {"key": job.ticket}}));
            }
            if !omit {
                value["claimToken"] = json!(token);
            }
            out.push(value);
        }
        Ok(json!({ "jobs": out }))
    }

    /// The claim `args` acts for, checked like Tower: the token, and `expectedAttempts` when
    /// given. `allow_lapsed` accepts an expired claim nobody has reclaimed.
    fn held(&mut self, args: &Value, allow_lapsed: bool) -> Result<&mut FakeJob, (String, bool)> {
        let id = args["job"].as_str().unwrap_or("").to_owned();
        let now = Instant::now();
        if self
            .jobs
            .iter()
            .any(|j| j.id == id && j.status != "in-progress")
        {
            return Err(refuse("not_claim_holder"));
        }
        // A claim answered without its token (`omit_claim_token`) acts as one that has none.
        let tokenless = self.omit_token.contains(&id);
        let Some(job) = self.jobs.iter_mut().find(|j| j.id == id) else {
            return Err(refuse("job_not_found"));
        };
        let Some(claim) = job.claim.as_ref() else {
            return Err(refuse("not_claim_holder"));
        };
        if !tokenless && args["claimToken"].as_str() != Some(claim.token.as_str()) {
            return Err(refuse("not_claim_holder"));
        }
        let expected = args.get("expectedAttempts").and_then(Value::as_i64);
        if expected.is_some_and(|expected| expected != i64::from(claim.attempts)) {
            return Err(refuse("not_claim_holder"));
        }
        if !allow_lapsed && claim.expires_at <= now {
            return Err(refuse("not_claim_holder"));
        }
        Ok(job)
    }

    fn renew_claim(&mut self, args: &Value) -> ToolResult {
        self.check_agent(args)?;
        let id = args["job"].as_str().unwrap_or("");
        if let Some(code) = self.refuse_renewals.get(id) {
            return Err(refuse(code));
        }
        let ttl = args["ttl"].as_i64().unwrap_or(900).clamp(60, 3600);
        let now = Instant::now();
        let new_token = self.rotate_tokens.then(|| self.mint("sav_clm_"));
        let job = self.held(args, false)?;
        if let Some(claim) = job.claim.as_mut() {
            claim.expires_at = now + Duration::from_secs(ttl.unsigned_abs());
            if let Some(token) = &new_token {
                claim.token.clone_from(token);
            }
        }
        let mut answer = json!({ "job": job_json(job) });
        if let Some(token) = new_token {
            answer["claimToken"] = json!(token);
        }
        Ok(answer)
    }

    /// `await_deploy` and `close_issue` for the job of issue `key`, like Tracker: while the job
    /// is claimed only its token acts (`await_deploy` answers `held_by_other`, `close_issue`
    /// refuses `not_claim_holder`); either ends the claim.
    fn after_merge(&mut self, tool: &str, args: &Value) -> ToolResult {
        let key = args["key"].as_str().unwrap_or("");
        let token = args.get("claim_token").and_then(Value::as_str);
        let Some(job) = self.jobs.iter_mut().find(|j| j.ticket == key) else {
            return Err(refuse("issue_not_found"));
        };
        let holder = job
            .claim
            .as_ref()
            .is_none_or(|c| token == Some(c.token.as_str()));
        if tool == "await_deploy" {
            if !holder {
                return Ok(json!({"issue": {"key": key}, "job": {"job": "held_by_other"}}));
            }
            let answer = if job.status == "awaiting-deploy" {
                "already"
            } else {
                "moved"
            };
            job.status = "awaiting-deploy";
            job.claim = None;
            return Ok(json!({
                "issue": {"key": key, "status": "in_review"},
                "job": {"job": answer, "job_id": job.id},
                "open_actions": [],
            }));
        }
        if !holder {
            return Err(refuse("not_claim_holder"));
        }
        // Like Tracker: an open escalation blocks the close (`await_deploy` is not blocked).
        if self
            .escalations
            .iter()
            .any(|e| e.key == key && e.status == "open")
        {
            return Err(refuse("close_blocked"));
        }
        let Some(job) = self.jobs.iter_mut().find(|j| j.ticket == key) else {
            return Err(refuse("issue_not_found"));
        };
        job.status = "completed";
        job.claim = None;
        Ok(json!({"issue": {"key": key, "status": "closed"}}))
    }

    /// Opens an escalation of `args`' kind on `key` and answers it as Tracker does.
    fn open_escalation(&mut self, key: String, args: &Value) -> Value {
        let escalation = FakeEscalation {
            id: format!("00000000-0000-4000-8000-{:012}", self.escalations.len() + 1),
            key,
            kind: args["kind"].as_str().unwrap_or("decision").to_owned(),
            status: "open",
        };
        let answer = escalation_json(&escalation);
        self.escalations.push(escalation);
        answer
    }

    /// `supersede_escalation`, like Tracker: the open escalation `id` is closed as superseded
    /// and a new one opened on its issue, with the same shape rules as `escalate_issue`.
    fn supersede_escalation(&mut self, args: &Value) -> ToolResult {
        let id = args["id"].as_str().unwrap_or("");
        let Some(old) = self.escalations.iter().position(|e| e.id == id) else {
            return Err(refuse("escalation_not_found"));
        };
        if self.escalations[old].status != "open" {
            return Err(refuse("escalation_decided"));
        }
        let key = self.escalations[old].key.clone();
        let mut shaped = args.clone();
        if let Some(fields) = shaped.as_object_mut() {
            fields.remove("id");
            fields.insert("key".to_owned(), json!(key));
        }
        check_escalation(&shaped)?;
        self.escalations[old].status = "superseded";
        let superseded = escalation_json(&self.escalations[old]);
        let opened = self.open_escalation(key, &shaped);
        Ok(json!({ "superseded": superseded, "escalation": opened, "notified": false }))
    }

    /// `cancel_job` by the holder of a live claim, like Tower: refused `invalid_state` unless a
    /// cancel was requested. `refuse_finishes` refuses it too.
    fn cancel(&mut self, args: &Value) -> ToolResult {
        if let Some(code) = self.refuse_finishes.get(args["job"].as_str().unwrap_or("")) {
            return Err(refuse(code));
        }
        let job = self.held(args, false)?;
        if job.cancel_requested_at.is_none() {
            return Err(refuse("invalid_state"));
        }
        job.claim = None;
        job.status = "cancelled";
        Ok(json!({ "job": job_json(job) }))
    }

    /// `repend_job` by the holder of a live claim: the job is pending again, its attempts kept.
    /// `refuse_finishes` refuses it too.
    fn repend(&mut self, args: &Value) -> ToolResult {
        if let Some(code) = self.refuse_finishes.get(args["job"].as_str().unwrap_or("")) {
            return Err(refuse(code));
        }
        let job = self.held(args, false)?;
        job.claim = None;
        job.status = "pending";
        Ok(json!({ "job": job_json(job) }))
    }

    fn finish(&mut self, tool: &str, args: &Value) -> ToolResult {
        if let Some(code) = self.refuse_finishes.get(args["job"].as_str().unwrap_or("")) {
            return Err(refuse(code));
        }
        let kind = args.get("failureKind").and_then(Value::as_str);
        if tool == "fail_job" && kind.is_some_and(|k| !FAILURE_KINDS.contains(&k)) {
            return Err(refuse("invalid_argument"));
        }
        let job = self.held(args, true)?;
        let ended = job.claim.take().map(|claim| (claim.token, Instant::now()));
        if tool == "complete_job" {
            job.status = "completed";
            job.result = args["result"].as_str().map(str::to_owned);
        } else {
            job.status = "failed";
            job.failed_claim = ended;
            job.failure = Some((
                kind.unwrap_or("").to_owned(),
                args["error"].as_str().unwrap_or("").to_owned(),
            ));
        }
        Ok(json!({ "job": job_json(job) }))
    }
}

/// Whether `value` is a string of 1 to `max` bytes of `[A-Za-z0-9_.:-]` starting with an ASCII
/// letter or digit: Tower's phase and detector-hit shape (`lower` further asks for lowercase and
/// a leading letter, as `runner_heartbeat`'s slot phase does).
fn valid_label(value: &Value, max: usize, lower: bool) -> bool {
    let Some(text) = value.as_str() else {
        return false;
    };
    let first_ok = text.bytes().next().is_some_and(|b| {
        if lower {
            b.is_ascii_lowercase()
        } else {
            b.is_ascii_alphanumeric()
        }
    });
    first_ok
        && text.len() <= max
        && text.bytes().all(|b| {
            (if lower {
                b.is_ascii_lowercase() || b.is_ascii_digit()
            } else {
                b.is_ascii_alphanumeric()
            }) || b"_.:-".contains(&b)
        })
}

/// Whether `value` is a string of 1 to 64 bytes of the alphabet `extra` adds to `[A-Za-z0-9]`.
fn valid_name(value: &Value, extra: &[u8]) -> bool {
    value.as_str().is_some_and(|text| {
        (1..=64).contains(&text.len())
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
    })
}

impl Inner {
    /// `runner_heartbeat`, checked like Tower: a current agent token (required), `kind`
    /// `runner`, host and version in their alphabets, 1 to 64 slots with a valid phase.
    fn runner_heartbeat(&mut self, args: &Value) -> ToolResult {
        if args.get("agentToken").and_then(Value::as_str).is_none() {
            return Err(refuse("invalid_agent_token"));
        }
        let name = self.check_agent(args)?.unwrap_or_default();
        let slots = args["slots"].as_array().cloned().unwrap_or_default();
        let valid = args["kind"] == "runner"
            && valid_name(&args["host"], b"._@-")
            && valid_name(&args["version"], b"._+~-")
            && args["intervalSeconds"]
                .as_i64()
                .is_none_or(|s| (5..=300).contains(&s))
            && (1..=64).contains(&slots.len())
            && slots.iter().all(|slot| {
                valid_label(&slot["phase"], 32, true)
                    && (slot["job"].is_null() || slot["job"].as_str().is_some())
            });
        if !valid {
            return Err(refuse("invalid_argument"));
        }
        let mut beat = args.clone();
        if let Some(object) = beat.as_object_mut() {
            object.remove("agentToken");
        }
        self.beats.push((name.clone(), beat));
        Ok(json!({ "runner": { "agentName": name, "slotCount": slots.len() } }))
    }

    /// `append_job_log`, checked like Tower: the live claim's token, or the token of the claim
    /// `fail_job` ended within the last 30 minutes; at most 50 entries and 16 tails, each phase
    /// and hit in Tower's shape, at most 20 hits per entry.
    fn append_job_log(&mut self, args: &Value) -> ToolResult {
        let id = args["job"].as_str().unwrap_or("").to_owned();
        let token = args.get("claimToken").and_then(Value::as_str);
        let now = Instant::now();
        let job = self.job_mut(&id)?;
        let live = job.status == "in-progress"
            && job
                .claim
                .as_ref()
                .is_some_and(|c| Some(c.token.as_str()) == token);
        let after_fail = job.failed_claim.as_ref().is_some_and(|(t, at)| {
            Some(t.as_str()) == token && now.duration_since(*at) <= Duration::from_secs(1800)
        });
        if !(live || after_fail) {
            return Err(refuse("not_claim_holder"));
        }
        let entries = args["entries"].as_array().cloned().unwrap_or_default();
        let tails = args["tails"].as_array().cloned().unwrap_or_default();
        let valid = entries.len() <= 50
            && tails.len() <= 16
            && entries.iter().all(|e| {
                let hits = e["detectorHits"].as_array().cloned().unwrap_or_default();
                valid_label(&e["phase"], 64, false)
                    && hits.len() <= 20
                    && hits.iter().all(|h| valid_label(h, 64, false))
                    && e["note"].as_str().is_none_or(|n| n.chars().count() <= 500)
            })
            && tails.iter().all(|t| {
                valid_label(&t["phase"], 64, false)
                    && t["text"].as_str().is_some_and(|text| text.len() <= 1 << 20)
            });
        if !valid {
            return Err(refuse("invalid_argument"));
        }
        Ok(json!({ "log": { "job": id, "entries": entries.len(), "tails": [] } }))
    }
}

fn job_json(job: &FakeJob) -> Value {
    json!({
        "id": job.id,
        "attempts": job.attempts,
        "status": job.status,
        "ticketRef": job.ticket,
        "title": job.ticket,
        "ticketStale": job.ticket_stale,
        "ticketChangedAt": job.ticket_changed_at,
        "cancelRequestedAt": job.cancel_requested_at,
    })
}

struct InProcess(Arc<FakeTower>);

impl Transport for InProcess {
    fn send(&self, message: Value) -> BoxFuture<'_, Result<Option<Value>, TransportError>> {
        Box::pin(async move { self.0.deliver(message) })
    }
}
