//! The Tower and Tracker tools the runner calls, typed after the live tool schemas of
//! Savvagent's unified MCP endpoint. Argument names are exactly the server's: camelCase for
//! Tower's tools, snake_case for Tracker's. This crate depends on no savvagent-services crate
//! (repo invariant); these types are the runner's own copy of the published contract.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{McpClient, McpError, Secret};

/// Why a job failed: `fail_job`'s closed `failureKind` taxonomy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FailureKind {
    /// The agent lacked information it needed to do the work.
    ContextMissing,
    /// A tool or command it relied on errored.
    ToolError,
    /// It used an API, flag or symbol that does not exist.
    HallucinatedApi,
    /// It was going round in circles without progress.
    InfiniteLoop,
    /// The task could be read more than one way and it could not choose.
    SpecAmbiguous,
    /// A required gate (tests, lint, CI) did not pass.
    GateFailed,
    /// It needs a decision or action only a human can give.
    BlockedOnHuman,
    /// None of the above.
    Other,
}

/// A job as Tower returns it; only the fields the runner reads.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Job {
    pub id: String,
    /// The claim generation (not a retry count).
    #[serde(default)]
    pub attempts: i32,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub ticket_ref: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub claim_expires_at: Option<String>,
    /// When someone asked for the job to be cancelled (RUN-24: the slot stops before it
    /// delivers and calls `cancel_job`).
    #[serde(default)]
    pub cancel_requested_at: Option<String>,
    /// The issue changed after the claim: its context must be read again (RUN-24).
    #[serde(default)]
    pub ticket_stale: bool,
    /// When the issue last changed after the claim, if it did.
    #[serde(default)]
    pub ticket_changed_at: Option<String>,
}

/// One job `claim_jobs` took: the job, the issue's context bundle, and the claim's token.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimedJob {
    #[serde(flatten)]
    pub job: Job,
    /// The issue's context bundle (untrusted text inside is data, not instructions).
    #[serde(default)]
    pub context: Option<Value>,
    /// Why Tower could not build `context`, when it could not (Tower's words).
    #[serde(default)]
    pub context_error: Option<String>,
    #[serde(default)]
    pub claim_token: Option<Secret>,
}

/// What every call acting for a claim needs: the job, the generation the runner holds, and the
/// claim's token.
#[derive(Debug, Clone, PartialEq)]
pub struct ClaimRef {
    pub job: String,
    pub attempts: i32,
    pub claim_token: Secret,
}

/// `register_agent`'s answer.
#[derive(Debug, Clone)]
pub struct AgentRegistration {
    pub name: String,
    pub agent_token: Secret,
}

/// One piece of `record_evidence` evidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    pub check: String,
    pub kind: EvidenceKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ci_context: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ci_state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    LocalCiStatus,
    MergeSha,
    Note,
}

/// An `escalate_issue` request, in one of the two shapes Tracker accepts (SVC-227): a decision
/// carries a reason and options only, an action carries a title (its `reason`) with all of
/// `why`, `steps`, `check` and `cost` and no options. The shapes serialize to the wire's
/// `kind`-tagged object, so a decision with an action's fields, or an action without one, cannot
/// be built.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Escalation {
    /// A question for a person: `options` is empty (a yes/no question) or 2 to 5 labels of at
    /// most 80 characters each.
    Decision {
        key: String,
        reason: String,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        options: Vec<String>,
    },
    /// A task for a person: `reason` is its one-line title (at most 200 characters).
    Action {
        key: String,
        reason: String,
        why: String,
        steps: Vec<String>,
        check: String,
        cost: String,
    },
}

impl Escalation {
    /// A decision on issue `key`. A reason past Tracker's 16 KiB is cut.
    pub fn decision(
        key: impl Into<String>,
        reason: impl Into<String>,
        options: Vec<String>,
    ) -> Self {
        Self::Decision {
            key: key.into(),
            reason: clip_bytes(&reason.into(), MAX_DECISION_REASON_BYTES),
            options,
        }
    }

    /// An action on issue `key`: `title` is the one-line title, then everything a person needs.
    /// Text past Tracker's bounds is cut so the request is not refused for its length: the
    /// title (one line, at most [`MAX_ACTION_TITLE_CHARS`] characters), `why` and `check` (at
    /// most 4096 bytes), `cost` (2048), and at most 30 steps of 1000 characters.
    pub fn action(
        key: impl Into<String>,
        title: impl Into<String>,
        why: impl Into<String>,
        steps: Vec<String>,
        check: impl Into<String>,
        cost: impl Into<String>,
    ) -> Self {
        let title: String = title
            .into()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        Self::Action {
            key: key.into(),
            reason: clip_chars(&title, MAX_ACTION_TITLE_CHARS),
            why: clip_bytes(&why.into(), 4096),
            steps: clip_steps(&steps),
            check: clip_bytes(&check.into(), 4096),
            cost: clip_bytes(&cost.into(), 2048),
        }
    }

    /// The issue it is raised on.
    pub fn key(&self) -> &str {
        match self {
            Self::Decision { key, .. } | Self::Action { key, .. } => key,
        }
    }

    /// The decision's question, or the action's title.
    pub fn reason(&self) -> &str {
        match self {
            Self::Decision { reason, .. } | Self::Action { reason, .. } => reason,
        }
    }

    /// Which shape this is.
    pub fn kind(&self) -> EscalationKind {
        match self {
            Self::Decision { .. } => EscalationKind::Decision,
            Self::Action { .. } => EscalationKind::Action,
        }
    }

    /// A decision's options (none for an action).
    pub fn options(&self) -> &[String] {
        match self {
            Self::Decision { options, .. } => options,
            Self::Action { .. } => &[],
        }
    }

    /// An action's `why`.
    pub fn why(&self) -> Option<&str> {
        match self {
            Self::Action { why, .. } => Some(why),
            Self::Decision { .. } => None,
        }
    }

    /// An action's `steps`.
    pub fn steps(&self) -> Option<&[String]> {
        match self {
            Self::Action { steps, .. } => Some(steps),
            Self::Decision { .. } => None,
        }
    }

    /// An action's `check`.
    pub fn check(&self) -> Option<&str> {
        match self {
            Self::Action { check, .. } => Some(check),
            Self::Decision { .. } => None,
        }
    }

    /// An action's `cost`.
    pub fn cost(&self) -> Option<&str> {
        match self {
            Self::Action { cost, .. } => Some(cost),
            Self::Decision { .. } => None,
        }
    }
}

/// The escalation id in an `escalate_issue` or `supersede_escalation` answer, or a
/// `list_escalations` row: `escalation.id`, only when it is a UUID (it goes into `delivery.json`
/// and back to Tracker).
pub fn escalation_id(answer: &Value) -> Option<String> {
    let id = answer["escalation"]["id"].as_str()?;
    let uuid = id.len() == 36
        && id.char_indices().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_hexdigit(),
        });
    uuid.then(|| id.to_ascii_lowercase())
}

/// Longest decision reason Tracker takes, in bytes.
const MAX_DECISION_REASON_BYTES: usize = 16 * 1024;

/// An action's steps within Tracker's bounds: at most 30 non-blank steps of 1000 characters, and
/// 16 KiB together (the step that would pass it is cut to fit, the rest dropped).
fn clip_steps(steps: &[String]) -> Vec<String> {
    let mut left = 16 * 1024;
    let mut out = Vec::new();
    for step in steps
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .take(30)
    {
        let step = clip_bytes(&clip_chars(step, 1000), left);
        if step.is_empty() {
            break;
        }
        left -= step.len();
        out.push(step);
    }
    out
}

/// Longest action title Tracker takes, in characters.
pub const MAX_ACTION_TITLE_CHARS: usize = 200;

/// `text` cut to at most `max` characters, ending in an ellipsis when it was cut.
pub fn clip_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
    out.push('\u{2026}');
    out
}

/// `text` cut to at most `max` bytes (on a character boundary), ending in an ellipsis when cut.
fn clip_bytes(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    if max < '\u{2026}'.len_utf8() {
        return String::new();
    }
    let mut end = max - '\u{2026}'.len_utf8();
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}\u{2026}", &text[..end])
}

/// The two kinds of escalation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EscalationKind {
    Decision,
    Action,
}

/// A `file_issue` request (an issue, not an epic or chore: the runner files follow-ups).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NewIssue {
    pub title: String,
    #[serde(rename = "type")]
    pub issue_type: IssueType,
    pub priority: Priority,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_epic: Option<String>,
    pub repo: String,
    pub spec: IssueSpec,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub body: String,
    /// Files the issue held (SVC-310): its job is not ready, so nobody claims it, until a person
    /// releases the hold. `None` files it ready.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold: Option<Hold>,
}

/// A hold on a newly filed issue, with the runner's reason for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hold {
    pub reason: String,
}

/// The reason every follow-up the runner files is held for: it is an untriaged runner follow-up.
pub const FOLLOW_UP_HOLD_REASON: &str = "Untriaged runner follow-up: the runner filed it from an \
     agent's report, so it waits for a person to triage it before any job on it is claimed";

impl Hold {
    /// The hold on a follow-up the runner files ([`FOLLOW_UP_HOLD_REASON`]).
    pub fn untriaged_follow_up() -> Self {
        Self {
            reason: FOLLOW_UP_HOLD_REASON.to_owned(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueType {
    Defect,
    Feature,
    Task,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Priority {
    Urgent,
    High,
    Normal,
    Low,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IssueSpec {
    pub goal: String,
    pub acceptance_checks: Vec<Check>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub guardrails: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub non_goals: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Check {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub text: String,
}

/// One slot of a `runner_heartbeat`: the job it holds (`None` when idle) and its phase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BeatSlot {
    pub job: Option<String>,
    pub phase: String,
}

/// A `runner_heartbeat` beat, without the agent token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Beat {
    pub host: String,
    pub version: String,
    /// Seconds between beats: Tower calls the runner stale after two missed ones.
    pub interval_secs: u32,
    pub slots: Vec<BeatSlot>,
}

/// One `append_job_log` timeline entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JobLogEntry {
    pub phase: String,
    /// RFC 3339.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub at: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub detector_hits: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    /// Read only by owners and admins; the runner's own text, redacted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Output appended to one phase's tail by `append_job_log`: already redacted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JobLogTail {
    pub phase: String,
    pub text: String,
}

/// What `await_deploy` did with the issue's job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AwaitDeploy {
    /// The job is (now) awaiting its deploy and holds no claim.
    Moved,
    /// Another session's claim, or ours without its token: nothing moved.
    HeldByOther,
    /// The job had already finished, with this status.
    AlreadyFinished(String),
    /// An answer this runner doesn't know (`gone`, or a newer one).
    Other(String),
}

#[derive(Deserialize)]
struct AwaitDeployOut {
    job: AwaitDeployJob,
}

#[derive(Deserialize)]
struct AwaitDeployJob {
    job: String,
    #[serde(default)]
    status: Option<String>,
}

#[derive(Deserialize)]
struct JobsOut<T> {
    jobs: Vec<T>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct JobOut {
    job: Job,
    /// `renew_claim` only, when it bound a token to a pre-token claim.
    #[serde(default)]
    claim_token: Option<Secret>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RegisteredOut {
    agent: RegisteredAgent,
    agent_token: Secret,
}

#[derive(Deserialize)]
struct RegisteredAgent {
    name: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ClaimArgs<'a> {
    job: &'a str,
    expected_attempts: i32,
    #[serde(with = "crate::secret::expose")]
    claim_token: &'a Secret,
}

/// The typed calls. Cheap to share behind an `Arc`.
#[derive(Debug)]
pub struct TowerApi {
    client: McpClient,
}

impl TowerApi {
    pub fn new(client: McpClient) -> Self {
        Self { client }
    }

    async fn call<T: DeserializeOwned>(&self, tool: &str, args: Value) -> Result<T, McpError> {
        let value = self.client.call_tool(tool, args).await?;
        serde_json::from_value(value)
            .map_err(|err| McpError::Protocol(format!("{tool}: unexpected result: {err}")))
    }

    /// `register_agent`: create or resume the identity `name` on `host`. `takeover` resumes it
    /// even if another process presented its token in the last 120 s.
    pub async fn register_agent(
        &self,
        name: &str,
        host: &str,
        takeover: bool,
    ) -> Result<AgentRegistration, McpError> {
        let out: RegisteredOut = self
            .call(
                "register_agent",
                json!({ "name": name, "host": host, "takeover": takeover }),
            )
            .await?;
        Ok(AgentRegistration {
            name: out.agent.name,
            agent_token: out.agent_token,
        })
    }

    /// `ready` for one repo: the jobs claimable now, in the order to take them.
    pub async fn ready(&self, repo: &str, agent_token: &Secret) -> Result<Vec<Job>, McpError> {
        let out: JobsOut<Job> = self
            .call(
                "ready",
                json!({ "repo": repo, "agentToken": agent_token.expose() }),
            )
            .await?;
        Ok(out.jobs)
    }

    /// `claim_jobs` for `jobs` with `ttl` seconds, labelled `agent`.
    pub async fn claim_jobs(
        &self,
        jobs: &[&str],
        ttl: i64,
        agent: &str,
        agent_token: &Secret,
    ) -> Result<Vec<ClaimedJob>, McpError> {
        let out: JobsOut<ClaimedJob> = self
            .call(
                "claim_jobs",
                json!({
                    "jobs": jobs,
                    "ttl": ttl,
                    "agent": agent,
                    "agentToken": agent_token.expose(),
                }),
            )
            .await?;
        Ok(out.jobs)
    }

    /// `renew_claim` for `ttl` seconds from now. Returns the job and, when this renewal bound
    /// one, the claim's new token.
    pub async fn renew_claim(
        &self,
        claim: &ClaimRef,
        ttl: i64,
        agent_token: &Secret,
    ) -> Result<(Job, Option<Secret>), McpError> {
        let mut args = claim_args(claim);
        args["ttl"] = json!(ttl);
        args["agentToken"] = json!(agent_token.expose());
        let out: JobOut = self.call("renew_claim", args).await?;
        Ok((out.job, out.claim_token))
    }

    /// `complete_job` with a summary of what was done.
    pub async fn complete_job(&self, claim: &ClaimRef, result: &str) -> Result<Job, McpError> {
        let mut args = claim_args(claim);
        args["result"] = json!(result);
        let out: JobOut = self.call("complete_job", args).await?;
        Ok(out.job)
    }

    /// `fail_job` with its `failureKind` and the reason.
    pub async fn fail_job(
        &self,
        claim: &ClaimRef,
        kind: FailureKind,
        error: &str,
    ) -> Result<Job, McpError> {
        let mut args = claim_args(claim);
        args["failureKind"] = json!(kind);
        args["error"] = json!(error);
        let out: JobOut = self.call("fail_job", args).await?;
        Ok(out.job)
    }

    /// `repend_job` for a claim this runner holds: the job goes back to pending, claimable by
    /// anyone, with its attempt count kept (RUN-43). Only the job and the claim's token are sent:
    /// the tool takes no `expectedAttempts`. The answer is not read beyond success.
    pub async fn repend_job(&self, claim: &ClaimRef) -> Result<(), McpError> {
        let args = json!({
            "job": claim.job,
            "claimToken": claim.claim_token.expose(),
        });
        self.client.call_tool("repend_job", args).await.map(drop)
    }

    /// `fail_job` for a claim that came back without a token (Tower accepts that only for a
    /// claim that has none).
    pub async fn fail_job_without_token(
        &self,
        job: &str,
        attempts: i32,
        kind: FailureKind,
        error: &str,
    ) -> Result<Job, McpError> {
        let out: JobOut = self
            .call(
                "fail_job",
                json!({
                    "job": job,
                    "expectedAttempts": attempts,
                    "failureKind": kind,
                    "error": error,
                }),
            )
            .await?;
        Ok(out.job)
    }

    /// `cancel_job` for a claim this runner holds, after a cancel was requested (RUN-24). `note`
    /// is the runner's own text. The answer is not read beyond success.
    pub async fn cancel_job(&self, claim: &ClaimRef, note: &str) -> Result<(), McpError> {
        let mut args = claim_args(claim);
        args["note"] = json!(note);
        self.client.call_tool("cancel_job", args).await.map(drop)
    }

    /// Tracker's `get_issue_context` for issue `key`: the same bundle `claim_jobs` returns as a
    /// claim's `context` (untrusted text inside).
    pub async fn get_issue_context(&self, key: &str) -> Result<Value, McpError> {
        self.client
            .call_tool("get_issue_context", json!({ "key": key }))
            .await
    }

    /// `get_job`.
    pub async fn get_job(&self, job: &str) -> Result<Job, McpError> {
        let out: JobOut = self.call("get_job", json!({ "job": job })).await?;
        Ok(out.job)
    }

    /// Tracker's `record_evidence` on issue `key`, for the claim whose token is given.
    pub async fn record_evidence(
        &self,
        key: &str,
        evidence: &Evidence,
        claim_token: &Secret,
    ) -> Result<Value, McpError> {
        self.call(
            "record_evidence",
            json!({ "key": key, "evidence": evidence, "claim_token": claim_token.expose() }),
        )
        .await
    }

    /// Tracker's `escalate_issue`.
    pub async fn escalate_issue(&self, escalation: &Escalation) -> Result<Value, McpError> {
        self.call("escalate_issue", json!(escalation)).await
    }

    /// Tracker's `supersede_escalation`: closes the open escalation `id` this client raised and,
    /// in the same transaction, opens `escalation` in its place on the same issue (its `key` is
    /// not sent: the issue is the old one's). Read the new id with [`escalation_id`].
    pub async fn supersede_escalation(
        &self,
        id: &str,
        escalation: &Escalation,
    ) -> Result<Value, McpError> {
        let mut args = json!(escalation);
        if let Some(fields) = args.as_object_mut() {
            fields.remove("key");
            fields.insert("id".to_owned(), json!(id));
        }
        self.call("supersede_escalation", args).await
    }

    /// The ids of issue `key`'s open escalations (Tracker's `list_escalations`, first 200).
    pub async fn open_escalation_ids(&self, key: &str) -> Result<Vec<String>, McpError> {
        let out: Value = self
            .call(
                "list_escalations",
                json!({ "issue": key, "status": "open", "limit": 200 }),
            )
            .await?;
        Ok(out["escalations"]
            .as_array()
            .map(|rows| rows.iter().filter_map(escalation_id).collect())
            .unwrap_or_default())
    }

    /// Tracker's `add_issue_note`.
    pub async fn add_issue_note(&self, key: &str, text: &str) -> Result<Value, McpError> {
        self.call("add_issue_note", json!({ "key": key, "text": text }))
            .await
    }

    /// Tracker's `file_issue`.
    pub async fn file_issue(&self, issue: &NewIssue) -> Result<Value, McpError> {
        self.call("file_issue", json!(issue)).await
    }

    /// Tracker's `await_deploy`: hand a merged issue's job to whoever ships its deploy. The job
    /// then holds no claim. Tower confirms the issue's recorded merge SHAs itself; the runner
    /// never calls `confirm_merge_sha` (design §6.8).
    pub async fn await_deploy(
        &self,
        key: &str,
        claim_token: &Secret,
    ) -> Result<AwaitDeploy, McpError> {
        let out: AwaitDeployOut = self
            .call(
                "await_deploy",
                json!({ "key": key, "claim_token": claim_token.expose() }),
            )
            .await?;
        Ok(match out.job.job.as_str() {
            "moved" | "already" => AwaitDeploy::Moved,
            "held_by_other" => AwaitDeploy::HeldByOther,
            "already_finished" => AwaitDeploy::AlreadyFinished(out.job.status.unwrap_or_default()),
            other => AwaitDeploy::Other(other.chars().take(64).collect()),
        })
    }

    /// Tracker's `close_issue`, for the claim whose token is given.
    pub async fn close_issue(&self, key: &str, claim_token: &Secret) -> Result<Value, McpError> {
        self.call(
            "close_issue",
            json!({ "key": key, "claim_token": claim_token.expose() }),
        )
        .await
    }

    /// `runner_heartbeat` (RUN-44): the runner identity whose token is given beats with its
    /// host, version and slots. The answer is not read beyond success.
    pub async fn runner_heartbeat(
        &self,
        agent_token: &Secret,
        beat: &Beat,
    ) -> Result<(), McpError> {
        self.client
            .call_tool("runner_heartbeat", heartbeat_args(agent_token, beat))
            .await
            .map(drop)
    }

    /// `append_job_log` (RUN-44) for the claim given: timeline entries and phase tails. Tower
    /// takes it while the claim is live and for 30 minutes after this session's own
    /// `fail_job`. The answer is not read beyond success.
    pub async fn append_job_log(
        &self,
        claim: &ClaimRef,
        entries: &[JobLogEntry],
        tails: &[JobLogTail],
    ) -> Result<(), McpError> {
        self.client
            .call_tool("append_job_log", job_log_args(claim, entries, tails))
            .await
            .map(drop)
    }

    /// `whoami`: the scopes the session's token carries (`init` checks them, RUN-34).
    pub async fn whoami(&self) -> Result<TokenInfo, McpError> {
        let out: WhoamiOut = self.call("whoami", json!({})).await?;
        Ok(TokenInfo {
            scopes: out.token.scopes,
        })
    }

    /// `resolve_repo`: the registered repository a git remote URL refers to.
    pub async fn resolve_repo(&self, remote: &str) -> Result<ResolvedRepo, McpError> {
        let out: ResolveRepoOut = self
            .call("resolve_repo", json!({ "remote": remote }))
            .await?;
        Ok(out.repo)
    }
}

/// What `whoami` says about the session's token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenInfo {
    pub scopes: Vec<String>,
}

impl TokenInfo {
    /// The scopes of `needed` the token lacks, in `needed`'s order.
    pub fn missing<'a>(&self, needed: &[&'a str]) -> Vec<&'a str> {
        needed
            .iter()
            .copied()
            .filter(|scope| !self.scopes.iter().any(|s| s == scope))
            .collect()
    }
}

#[derive(Deserialize)]
struct WhoamiOut {
    token: WhoamiToken,
}

#[derive(Deserialize)]
struct WhoamiToken {
    #[serde(default)]
    scopes: Vec<String>,
}

/// A registered repository, as `resolve_repo` names it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedRepo {
    /// Its registered slug.
    pub slug: String,
    /// Its trunk.
    pub default_branch: String,
}

#[derive(Deserialize)]
struct ResolveRepoOut {
    repo: ResolvedRepo,
}

/// `runner_heartbeat`'s arguments: exactly the tool's (it refuses unknown ones).
fn heartbeat_args(agent_token: &Secret, beat: &Beat) -> Value {
    json!({
        "agentToken": agent_token.expose(),
        "kind": "runner",
        "host": beat.host,
        "version": beat.version,
        "intervalSeconds": beat.interval_secs,
        "slots": beat.slots,
    })
}

/// `append_job_log`'s arguments: exactly the tool's (it refuses unknown ones, so no
/// `expectedAttempts`); an empty list is left out.
fn job_log_args(claim: &ClaimRef, entries: &[JobLogEntry], tails: &[JobLogTail]) -> Value {
    let mut args = json!({ "job": claim.job, "claimToken": claim.claim_token.expose() });
    if !entries.is_empty() {
        args["entries"] = json!(entries);
    }
    if !tails.is_empty() {
        args["tails"] = json!(tails);
    }
    args
}

fn claim_args(claim: &ClaimRef) -> Value {
    json!(ClaimArgs {
        job: &claim.job,
        expected_attempts: claim.attempts,
        claim_token: &claim.claim_token,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{ClaimRef, ClaimedJob, FailureKind, ResolveRepoOut, TokenInfo, claim_args};
    use crate::Secret;

    #[test]
    fn missing_scopes_are_named_in_order() {
        let info = TokenInfo {
            scopes: vec!["jobs:read".into(), "messages".into(), "flags:read".into()],
        };
        assert_eq!(
            info.missing(&["jobs:read", "jobs:write", "messages", "tracker:write"]),
            ["jobs:write", "tracker:write"]
        );
        assert!(info.missing(&["jobs:read"]).is_empty());
    }

    #[test]
    fn a_resolved_repo_decodes_from_the_server_shape() {
        let out: ResolveRepoOut = serde_json::from_value(json!({
            "repo": {"slug": "runner", "defaultBranch": "main", "id": "x", "provider": "github"}
        }))
        .expect("decodes");
        assert_eq!(out.repo.slug, "runner");
        assert_eq!(out.repo.default_branch, "main");
    }

    #[test]
    fn failure_kinds_use_the_server_spelling() {
        let all = [
            (FailureKind::ContextMissing, "CONTEXT_MISSING"),
            (FailureKind::ToolError, "TOOL_ERROR"),
            (FailureKind::HallucinatedApi, "HALLUCINATED_API"),
            (FailureKind::InfiniteLoop, "INFINITE_LOOP"),
            (FailureKind::SpecAmbiguous, "SPEC_AMBIGUOUS"),
            (FailureKind::GateFailed, "GATE_FAILED"),
            (FailureKind::BlockedOnHuman, "BLOCKED_ON_HUMAN"),
            (FailureKind::Other, "OTHER"),
        ];
        for (kind, text) in all {
            assert_eq!(json!(kind), json!(text));
        }
    }

    #[test]
    fn claim_args_carry_generation_and_token() {
        let claim = ClaimRef {
            job: "job-1".into(),
            attempts: 2,
            claim_token: Secret::new("sav_clm_abcdefghijklmnop"),
        };
        assert_eq!(
            claim_args(&claim),
            json!({"job": "job-1", "expectedAttempts": 2, "claimToken": "sav_clm_abcdefghijklmnop"})
        );
    }

    #[test]
    fn telemetry_args_match_the_live_schemas() {
        use super::{Beat, BeatSlot, JobLogEntry, JobLogTail, heartbeat_args, job_log_args};
        let beat = Beat {
            host: "spad".into(),
            version: "0.1.0".into(),
            interval_secs: 30,
            slots: vec![
                BeatSlot {
                    job: Some("job-1".into()),
                    phase: "retrying:2".into(),
                },
                BeatSlot {
                    job: None,
                    phase: "idle".into(),
                },
            ],
        };
        assert_eq!(
            heartbeat_args(&Secret::new("sav_agt_abcdefghijklmnop"), &beat),
            json!({
                "agentToken": "sav_agt_abcdefghijklmnop", "kind": "runner", "host": "spad",
                "version": "0.1.0", "intervalSeconds": 30,
                "slots": [{"job": "job-1", "phase": "retrying:2"}, {"job": null, "phase": "idle"}],
            })
        );
        let claim = ClaimRef {
            job: "job-1".into(),
            attempts: 2,
            claim_token: Secret::new("sav_clm_abcdefghijklmnop"),
        };
        let entries = [
            JobLogEntry {
                phase: "working".into(),
                at: Some("2026-12-11T12:00:00Z".into()),
                detector_hits: vec![],
                outcome: Some("started".into()),
                note: None,
            },
            JobLogEntry {
                phase: "failed".into(),
                at: None,
                detector_hits: vec!["stall".into()],
                outcome: Some("failed".into()),
                note: Some("runner: failed: gate red".into()),
            },
        ];
        let tails = [JobLogTail {
            phase: "verifying".into(),
            text: "out".into(),
        }];
        assert_eq!(
            job_log_args(&claim, &entries, &tails),
            json!({
                "job": "job-1", "claimToken": "sav_clm_abcdefghijklmnop",
                "entries": [
                    {"phase": "working", "at": "2026-12-11T12:00:00Z", "outcome": "started"},
                    {"phase": "failed", "detectorHits": ["stall"], "outcome": "failed",
                     "note": "runner: failed: gate red"},
                ],
                "tails": [{"phase": "verifying", "text": "out"}],
            })
        );
    }

    #[test]
    fn a_claimed_job_decodes_from_the_server_shape() {
        let claimed: ClaimedJob = serde_json::from_value(json!({
            "id": "job-9", "attempts": 3, "status": "in-progress", "ticketRef": "RUN-9",
            "title": "RUN-9", "claimExpiresAt": "2026-12-10T19:00:00Z", "ticketStale": false,
            "metadata": {}, "context": {"issue": {"key": "RUN-9"}},
            "claimToken": "sav_clm_abcdefghijklmnop"
        }))
        .expect("decodes");
        assert_eq!(claimed.job.id, "job-9");
        assert_eq!(claimed.job.attempts, 3);
        assert_eq!(claimed.job.ticket_ref.as_deref(), Some("RUN-9"));
        assert_eq!(claimed.context, Some(json!({"issue": {"key": "RUN-9"}})));
        assert_eq!(
            claimed.claim_token.as_ref().map(Secret::expose),
            Some("sav_clm_abcdefghijklmnop")
        );
    }

    /// RUN-24: the fields the slot reads before it delivers, and a context Tower could not
    /// build.
    #[test]
    fn a_job_carries_its_cancel_request_and_ticket_change() {
        let claimed: ClaimedJob = serde_json::from_value(json!({
            "id": "job-9", "attempts": 1, "status": "in-progress",
            "cancelRequestedAt": "2026-12-11T12:00:00Z", "ticketStale": true,
            "ticketChangedAt": "2026-12-11T11:00:00Z",
            "context": null, "contextError": "issue not found"
        }))
        .expect("decodes");
        assert_eq!(
            claimed.job.cancel_requested_at.as_deref(),
            Some("2026-12-11T12:00:00Z")
        );
        assert!(claimed.job.ticket_stale);
        assert_eq!(
            claimed.job.ticket_changed_at.as_deref(),
            Some("2026-12-11T11:00:00Z")
        );
        assert_eq!(claimed.context, None);
        assert_eq!(claimed.context_error.as_deref(), Some("issue not found"));
    }
}
