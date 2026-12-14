//! The traits every coding-agent adapter implements (design §6.4).

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::mpsc::Receiver;
use std::time::Duration;

use savvagent_run_store::Run;
use savvagent_sandbox::ExecStatus;

use crate::event::AgentEvent;

/// Why an adapter call failed. Messages never carry the API key or the contract.
#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    /// The installed agent's version is outside the range this adapter was tested with, or its
    /// version can't be read.
    #[error("{agent} version {found} is not supported (supported: {supported})")]
    Version {
        agent: &'static str,
        found: String,
        supported: String,
    },
    /// The slot's uid cannot reach the agent's binary: `closed` is the first directory above it
    /// (or the binary itself) that other users cannot get through or run.
    #[error(
        "the slot user cannot read {} (on the way to {}): copy {agent} to a directory every user \
         can read (`savvagent-runner init --claude-dir`) or open that directory to others \
         (`chmod o+x`); the preflight failed with: {cause}",
        closed.display(),
        program.display()
    )]
    Unreachable {
        agent: &'static str,
        closed: std::path::PathBuf,
        program: std::path::PathBuf,
        /// What the preflight reported before the closed directory was found out.
        cause: String,
    },
    /// The request or the adapter's configuration can't be used.
    #[error("invalid configuration: {0}")]
    Invalid(String),
    /// The agent process could not be started or controlled.
    #[error("cannot {what}: {source}")]
    Launch {
        what: &'static str,
        #[source]
        source: savvagent_sandbox::Error,
    },
    /// An I/O failure talking to the agent process.
    #[error("cannot {what}: {source}")]
    Io {
        what: &'static str,
        #[source]
        source: std::io::Error,
    },
    /// `resume` was called while the agent is still running.
    #[error("the agent is still running")]
    Busy,
}

/// A model API key. It stays in the runner: the adapter's model endpoint adds it to the agent's
/// requests ([`crate::model_proxy`]), so it never enters the sandbox, argv or a log; `Debug` never
/// prints it.
#[derive(Clone)]
pub struct ApiKey(String);

/// Refuses an empty or whitespace-only credential, and one with a control character (it could
/// not travel in an environment variable or a header intact). `what` names it in the error.
fn checked(what: &str, value: String) -> Result<String, AgentError> {
    if value.trim().is_empty() || value.chars().any(char::is_control) {
        return Err(AgentError::Invalid(format!(
            "the {what} is empty or contains control characters"
        )));
    }
    Ok(value)
}

impl ApiKey {
    /// Refuses an empty or whitespace-only key, and one with a control character (it could not
    /// travel in an environment variable intact).
    pub fn new(key: impl Into<String>) -> Result<Self, AgentError> {
        checked("API key", key.into()).map(Self)
    }

    /// The key itself, for the runner-side model endpoint to send upstream.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ApiKey([REDACTED])")
    }
}

/// A Claude subscription's long-lived OAuth token, from `claude setup-token` (RUN-35). It is
/// kept exactly like an [`ApiKey`]: the model endpoint sends it upstream as a bearer token, and
/// the sandbox only ever sees the run's own token. `Debug` never prints it.
#[derive(Clone)]
pub struct OAuthToken(String);

impl OAuthToken {
    /// Refuses an empty or whitespace-only token, one with a control character, and one with
    /// any character a bearer token can't hold (RFC 6750 `b64token`: letters, digits and
    /// `-._~+/`, then optional `=` padding), such as a space or a quote from a mangled paste.
    pub fn new(token: impl Into<String>) -> Result<Self, AgentError> {
        let token = checked("OAuth token", token.into())?;
        let body = token.trim_end_matches('=');
        let ok = !body.is_empty()
            && body
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b));
        if !ok {
            return Err(AgentError::Invalid(
                "the OAuth token has characters a bearer token can't hold".into(),
            ));
        }
        Ok(Self(token))
    }

    /// The token itself, for the runner-side model endpoint to send upstream.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for OAuthToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OAuthToken([REDACTED])")
    }
}

/// What the runner's model endpoint authenticates to the model API with. An API key is
/// preferred when the operator has both: it carries a spend cap, and a subscription does not.
#[derive(Clone, Debug)]
pub enum ModelCredential {
    /// Sent as `x-api-key`.
    ApiKey(ApiKey),
    /// Sent as `authorization: Bearer`, with the OAuth `anthropic-beta` flag.
    OAuthToken(OAuthToken),
}

impl ModelCredential {
    /// The secret itself, for redaction and the runner-side model endpoint.
    pub fn expose(&self) -> &str {
        match self {
            Self::ApiKey(key) => key.expose(),
            Self::OAuthToken(token) => token.expose(),
        }
    }

    /// What kind of credential it is, for messages: never the value.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::ApiKey(_) => "Anthropic API key",
            Self::OAuthToken(_) => "Claude subscription OAuth token",
        }
    }
}

impl From<ApiKey> for ModelCredential {
    fn from(key: ApiKey) -> Self {
        Self::ApiKey(key)
    }
}

impl From<OAuthToken> for ModelCredential {
    fn from(token: OAuthToken) -> Self {
        Self::OAuthToken(token)
    }
}

/// What the runner's own check of the model credential found (RUN-43).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialCheck {
    /// The model API refused it: no job can succeed until the operator replaces it.
    Rejected,
    /// The model API took it.
    Accepted,
    /// No answer that says either way (another status, no answer, no check at all).
    Unknown,
}

/// What preflight found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdapterInfo {
    /// The adapter's id, as [`AgentAdapter::id`].
    pub id: &'static str,
    /// The installed agent's version.
    pub version: String,
}

/// One agent run on one job.
pub struct RunRequest {
    /// The job's worktree: the agent's working directory, handed to the slot beforehand.
    pub worktree: PathBuf,
    /// A directory for this job's agent state (its configuration and sessions), empty before the
    /// first start and kept until the job ends, so `resume` finds the session and nothing from an
    /// earlier job reaches this one. It must be the slot's and visible in the sandbox (under the
    /// slot's home).
    pub agent_home: PathBuf,
    /// The rendered `contract.md`, sent on the agent's stdin.
    pub contract: String,
    /// Wall-clock limit for each agent process; the sandbox is killed when it passes.
    pub timeout: Duration,
    /// Egress rules (package registries, the git remote), in
    /// [`savvagent_sandbox::EgressAllowlist`] syntax. The model API needs none: the agent reaches
    /// it through the runner's model endpoint.
    pub extra_egress: Vec<String>,
    /// Directories mounted read-only at the same path (a toolchain under the runner's home), on
    /// top of the agent's own install.
    pub extra_expose: Vec<PathBuf>,
    /// Variables the repository's commands need (`PATH` with a toolchain, `CARGO_HOME`), set
    /// beneath the adapter's own: a name the adapter sets itself keeps the adapter's value.
    /// Values are the operator's configuration, not secrets, but `Debug` prints names only.
    pub extra_env: Vec<(String, OsString)>,
    /// A spend cap the agent enforces on itself, if it supports one.
    pub max_budget_usd: Option<f64>,
    /// The run whose `transcript.jsonl` receives every raw line the agent writes, the text the
    /// events leave out. The adapter registers its API key with the run's redactor first.
    pub transcript: Option<Run>,
}

impl std::fmt::Debug for RunRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunRequest")
            .field("worktree", &self.worktree)
            .field("agent_home", &self.agent_home)
            .field("contract_bytes", &self.contract.len())
            .field("timeout", &self.timeout)
            .field("extra_egress", &self.extra_egress)
            .field("extra_expose", &self.extra_expose)
            .field(
                "extra_env",
                &self.extra_env.iter().map(|(n, _)| n).collect::<Vec<_>>(),
            )
            .field("max_budget_usd", &self.max_budget_usd)
            .field("transcript", &self.transcript.as_ref().map(Run::job))
            .finish()
    }
}

/// A coding agent the runner can drive.
pub trait AgentAdapter: Send + Sync {
    /// A stable id, such as `claude-code`.
    fn id(&self) -> &'static str;
    /// Check the agent is installed at a supported version and the host's configuration is safe
    /// to run it with, before claiming work for it. (Credentials are only checked to be present
    /// when the adapter is built; a wrong key shows up as the agent's first failure.)
    fn preflight(&self) -> Result<AdapterInfo, AgentError>;
    /// Start the agent on a job.
    fn start(&self, req: RunRequest) -> Result<Box<dyn AgentRun>, AgentError>;
    /// The runner's own check of the model credential, made outside any sandbox with a request
    /// nothing in a job shapes (RUN-43). Blocks for up to a network round trip. Ask only once a
    /// run is [`AgentRun::credential_suspected`]: it is what turns that suspicion into proof.
    /// The default checks nothing.
    fn check_credential(&self) -> CredentialCheck {
        CredentialCheck::Unknown
    }
}

/// A started agent.
pub trait AgentRun: Send {
    /// Every event of the run, across resumes, in order. Each agent process ends with one
    /// [`AgentEvent::Exit`]. The channel stays open for the life of the run.
    fn events(&self) -> &Receiver<AgentEvent>;
    /// Whether the run looks refused by the model API (a 401, RUN-43). Read once the agent has
    /// exited. Code in the sandbox can make it so (it chooses its requests, and can write to the
    /// agent's output), so it is only a suspicion: confirm it with
    /// [`AgentAdapter::check_credential`] before acting beyond this run. The default never
    /// suspects.
    fn credential_suspected(&self) -> bool {
        false
    }
    /// Continue the same session with a new message, once the agent has exited. The message is
    /// sent as is: build any message holding text the runner didn't write with
    /// [`contract::resume_message`](crate::contract::resume_message).
    fn resume(&mut self, message: &str) -> Result<(), AgentError>;
    /// Ask a running agent to stop (SIGTERM), without waiting for it. The caller waits for the
    /// process's [`AgentEvent::Exit`] for a grace period, then calls [`AgentRun::stop`]. The
    /// default asks nothing, so the grace period passes and `stop` kills.
    fn terminate(&mut self) -> Result<(), AgentError> {
        Ok(())
    }
    /// Kill the agent if it is running, and return how its last process ended.
    fn stop(&mut self) -> Result<ExecStatus, AgentError>;
}
