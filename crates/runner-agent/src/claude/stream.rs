//! Maps `claude -p --output-format stream-json --verbose` lines to [`AgentEvent`]s.
//!
//! Each stdout line is one JSON object with a `type`. The ones used here (checked against claude
//! 2.1.341 and recorded in `tests/fixtures/`):
//!
//! - `assistant`: `message.content[]` blocks; `text` becomes [`AgentEvent::Text`] and `tool_use`
//!   becomes [`AgentEvent::ToolCall`]. A message with several blocks arrives as several lines
//!   sharing one message id, each repeating the message's `usage`, so usage is not read here.
//! - `user`: `message.content[]` blocks of type `tool_result`, with `is_error` set on failure,
//!   become [`AgentEvent::ToolResult`].
//! - `result`: the process's totals (`usage`, `total_cost_usd`) become one [`AgentEvent::Usage`].
//!
//! A `result` whose `api_error_status` is 401, or whose `api_error_type` is
//! `authentication_error`, also says the model API may have refused the credential
//! ([`rejects_credential`], RUN-43): a suspicion only, since code in the sandbox can write such a
//! line too.
//!
//! Every other type (`system`, `rate_limit_event`, ...) and every unknown block is ignored, so a
//! new event kind in a supported version doesn't break a run.

use std::path::PathBuf;

use serde_json::Value;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use crate::event::AgentEvent;

/// Input fields that name a file.
const PATH_FIELDS: &[&str] = &["file_path", "path", "notebook_path"];
/// The tool whose `command` input is a shell command.
const SHELL_TOOL: &str = "Bash";

/// Map one stream line. `None` when the line is not a JSON object (the caller counts those);
/// otherwise the events it holds, possibly none.
pub fn map_line(line: &str, at: OffsetDateTime) -> Option<Vec<AgentEvent>> {
    let value: Value = serde_json::from_str(line).ok()?;
    let obj = value.as_object()?;
    let mut events = Vec::new();
    match obj.get("type").and_then(Value::as_str) {
        Some("assistant") => {
            for block in content_blocks(obj) {
                match block.get("type").and_then(Value::as_str) {
                    Some("text") => {
                        let text = block.get("text").and_then(Value::as_str).unwrap_or("");
                        events.push(AgentEvent::Text {
                            at,
                            chars: text.chars().count() as u64,
                        });
                    }
                    Some("tool_use") => events.push(tool_call(block, at)),
                    _ => {}
                }
            }
        }
        Some("user") => {
            for block in content_blocks(obj) {
                if block.get("type").and_then(Value::as_str) == Some("tool_result") {
                    let is_error = block
                        .get("is_error")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let id = str_field(block, "tool_use_id");
                    events.push(AgentEvent::ToolResult {
                        at,
                        id,
                        ok: !is_error,
                    });
                }
            }
        }
        Some("result") => {
            let usage = obj.get("usage");
            let n = |key: &str| {
                usage
                    .and_then(|u| u.get(key))
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
            };
            events.push(AgentEvent::Usage {
                at,
                input_tokens: n("input_tokens")
                    .saturating_add(n("cache_creation_input_tokens"))
                    .saturating_add(n("cache_read_input_tokens")),
                output_tokens: n("output_tokens"),
                cost_usd: obj
                    .get("total_cost_usd")
                    .and_then(Value::as_f64)
                    .filter(|c| c.is_finite()),
            });
        }
        _ => {}
    }
    Some(events)
}

/// Whether `line` is a `result` saying the model API refused the credential: `api_error_status`
/// 401, or `api_error_type` `authentication_error` (what claude 2.1.341 writes when the key or
/// token is invalid). Only those two fields are read, never the error's text. Anything in the
/// sandbox can write such a line, so a true answer is a suspicion to confirm, never proof.
pub fn rejects_credential(line: &str) -> bool {
    let Ok(value) = serde_json::from_str::<Value>(line) else {
        return false;
    };
    if value.get("type").and_then(Value::as_str) != Some("result") {
        return false;
    }
    let status = value.get("api_error_status").and_then(Value::as_u64);
    let kind = value.get("api_error_type").and_then(Value::as_str);
    status == Some(401) || kind == Some("authentication_error")
}

fn content_blocks(obj: &serde_json::Map<String, Value>) -> impl Iterator<Item = &Value> {
    obj.get("message")
        .and_then(|m| m.get("content"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

fn tool_call(block: &Value, at: OffsetDateTime) -> AgentEvent {
    let tool = str_field(block, "name");
    let input = block.get("input").cloned().unwrap_or(Value::Null);
    let paths = PATH_FIELDS
        .iter()
        .filter_map(|k| input.get(*k).and_then(Value::as_str))
        .map(PathBuf::from)
        .collect();
    let command = (tool == SHELL_TOOL)
        .then(|| input.get("command").and_then(Value::as_str))
        .flatten()
        .map(str::to_owned);
    AgentEvent::ToolCall {
        at,
        id: str_field(block, "id"),
        tool,
        input_digest: digest(&input),
        paths,
        command,
    }
}

fn str_field(block: &Value, key: &str) -> String {
    block
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned()
}

/// SHA-256 of `value` as compact JSON with object keys sorted, so the same input always gives the
/// same digest whatever order the agent wrote its keys in.
pub fn digest(value: &Value) -> [u8; 32] {
    let mut bytes = Vec::new();
    canonical(value, &mut bytes);
    Sha256::digest(&bytes).into()
}

fn canonical(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push(b'{');
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                canonical(&Value::String(key.clone()), out);
                out.push(b':');
                canonical(&map[key], out);
            }
            out.push(b'}');
        }
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                canonical(item, out);
            }
            out.push(b']');
        }
        // Scalars serialize the same whatever the map order; serializing a `Value` can't fail.
        scalar => out.extend(serde_json::to_vec(scalar).unwrap_or_default()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn digest_ignores_key_order() {
        let a: Value =
            serde_json::from_str(r#"{"b":1,"a":{"y":[1,2],"x":"s"}}"#).unwrap_or_default();
        let b: Value =
            serde_json::from_str(r#"{"a":{"x":"s","y":[1,2]},"b":1}"#).unwrap_or_default();
        assert_eq!(digest(&a), digest(&b));
        assert_ne!(digest(&a), digest(&json!({"b": 2})));
    }

    #[test]
    fn non_json_is_none_and_unknown_types_are_empty() {
        let at = OffsetDateTime::UNIX_EPOCH;
        assert_eq!(map_line("not json", at), None);
        assert_eq!(map_line("[1,2]", at), None);
        assert_eq!(map_line(r#"{"type":"rate_limit_event"}"#, at), Some(vec![]));
    }

    #[test]
    fn an_authentication_error_result_rejects_the_credential() {
        // The fields claude 2.1.341 wrote when the subscription token was invalid (RUN-43).
        let invalid = json!({
            "type": "result", "subtype": "success", "is_error": true,
            "api_error_status": 401, "api_error_type": "authentication_error",
            "terminal_reason": "api_error", "total_cost_usd": 0, "num_turns": 1,
            "result": "Failed to authenticate. API Error: 401 OAuth access token is invalid.",
        });
        assert!(rejects_credential(&invalid.to_string()));
        let by_type = json!({"type": "result", "api_error_type": "authentication_error"});
        assert!(rejects_credential(&by_type.to_string()));

        let success = json!({"type": "result", "is_error": false, "api_error_status": null});
        let overloaded = json!({"type": "result", "is_error": true, "api_error_status": 529,
            "api_error_type": "overloaded_error"});
        let not_a_result = json!({"type": "assistant", "api_error_status": 401});
        let forbidden = json!({"type": "result", "is_error": true, "api_error_status": 403,
            "api_error_type": "permission_error"});
        for line in [success, overloaded, not_a_result, forbidden] {
            assert!(!rejects_credential(&line.to_string()), "{line}");
        }
        assert!(!rejects_credential("not json \"api_error_status\":401"));
    }

    #[test]
    fn non_shell_tools_carry_no_command() {
        let at = OffsetDateTime::UNIX_EPOCH;
        let line = json!({"type": "assistant", "message": {"content": [
            {"type": "tool_use", "name": "Read", "input": {"command": "x", "file_path": "/w/a"}}
        ]}})
        .to_string();
        let events = map_line(&line, at).unwrap_or_default();
        assert!(matches!(
            &events[..],
            [AgentEvent::ToolCall { command: None, paths, .. }] if paths == &[PathBuf::from("/w/a")]
        ));
    }
}
