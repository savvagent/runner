//! What an agent run reports back while it works.

use std::path::PathBuf;

use serde::Serialize;
use time::OffsetDateTime;

/// One observation of a running agent, in the order the agent produced them.
///
/// Events carry no transcript text: a [`AgentEvent::Text`] has only its length, and a tool call
/// only its digest, the paths it names and (for a shell) its command. The raw stream goes to the
/// request's transcript sink instead.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AgentEvent {
    /// The model wrote text; `chars` is its length in characters.
    Text {
        #[serde(with = "time::serde::rfc3339")]
        at: OffsetDateTime,
        chars: u64,
    },
    /// The model called a tool.
    ToolCall {
        #[serde(with = "time::serde::rfc3339")]
        at: OffsetDateTime,
        /// The agent's id for this call; its [`AgentEvent::ToolResult`] carries the same one.
        id: String,
        tool: String,
        /// SHA-256 of the tool input as compact JSON with sorted keys, so repeats can be counted.
        #[serde(serialize_with = "hex32")]
        input_digest: [u8; 32],
        /// File paths the input names (`file_path`, `path`, `notebook_path`).
        paths: Vec<PathBuf>,
        /// The shell command, for a shell tool.
        command: Option<String>,
    },
    /// A tool call finished; `ok` is false when the tool reported an error.
    ToolResult {
        #[serde(with = "time::serde::rfc3339")]
        at: OffsetDateTime,
        /// The id of the [`AgentEvent::ToolCall`] this answers.
        id: String,
        ok: bool,
    },
    /// Token use and cost of one agent process, as the agent reported it when the process ended.
    /// Input tokens include cache reads and writes.
    Usage {
        #[serde(with = "time::serde::rfc3339")]
        at: OffsetDateTime,
        input_tokens: u64,
        output_tokens: u64,
        cost_usd: Option<f64>,
    },
    /// The agent process ended. `code` is `None` when it was killed (stop or timeout).
    Exit {
        #[serde(with = "time::serde::rfc3339")]
        at: OffsetDateTime,
        code: Option<i32>,
    },
}

impl AgentEvent {
    /// When the runner saw the event.
    pub fn at(&self) -> OffsetDateTime {
        match self {
            AgentEvent::Text { at, .. }
            | AgentEvent::ToolCall { at, .. }
            | AgentEvent::ToolResult { at, .. }
            | AgentEvent::Usage { at, .. }
            | AgentEvent::Exit { at, .. } => *at,
        }
    }
}

fn hex32<S: serde::Serializer>(bytes: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
    let mut out = String::with_capacity(64);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    s.serialize_str(&out)
}
