//! Fixed texts for errors that are logged. A `JoinError` carries a panic's message, and a
//! `DispatchError` text from the server or the transport: either can hold text an agent or a
//! remote party chose, so only a kind of failure is logged, never the error's own words.

use savvagent_runner_mcp::{DispatchError, LostReason, McpError};
use tokio::task::JoinError;

/// What became of a task, without a panic's message.
pub(crate) fn join_kind(err: &JoinError) -> &'static str {
    if err.is_panic() {
        "panicked"
    } else {
        "cancelled"
    }
}

/// Which kind of call failure `err` is, without the server's or the transport's words.
pub(crate) fn mcp_kind(err: &McpError) -> &'static str {
    match err {
        McpError::Unreachable(_) => "the endpoint is unreachable",
        McpError::Unauthorized(_) => "the endpoint refused the token",
        McpError::Rpc { .. } => "Tower refused the call",
        McpError::Tool { .. } => "the tool failed",
        McpError::Protocol(_) => "unexpected answer",
    }
}

/// Which kind of failure `err` is, without the server's or the transport's words.
pub(crate) fn dispatch_kind(err: &DispatchError) -> &'static str {
    match err {
        DispatchError::Mcp(err) => mcp_kind(err),
        DispatchError::State(_) => "the claims state file failed",
        DispatchError::UnknownSlot(_) => "unknown slot",
        DispatchError::NotHeld(_) => "no claim is held",
        DispatchError::ClaimingStopped => "claiming has stopped",
    }
}

/// Why a claim was lost, without Tower's message.
pub(crate) fn lost_kind(reason: &LostReason) -> &'static str {
    match reason {
        LostReason::Refused { .. } => "Tower said the claim is not ours",
        LostReason::Halted { .. } => "a renewal was refused",
        LostReason::Expired => "no renewal succeeded in time",
        LostReason::KeeperStopped => "the runner is stopping",
    }
}
