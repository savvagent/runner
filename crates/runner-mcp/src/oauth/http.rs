//! The HTTP client every OAuth call uses, the URL rule, and bounded JSON reads.

use std::time::Duration;

use reqwest::Url;
use serde_json::Value;

use super::OAuthError;

/// The largest OAuth answer read: metadata and token responses are small.
pub(super) const MAX_BODY: usize = 1024 * 1024;

/// A client that follows no redirect (a token request must reach the named endpoint only) and
/// gives up after 30 seconds.
pub fn client() -> Result<reqwest::Client, OAuthError> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .user_agent(concat!(
            "savvagent-runner/",
            env!("SAVVAGENT_RUNNER_VERSION")
        ))
        .build()
        .map_err(|err| OAuthError::Local(format!("http client: {err}")))
}

/// `url` when it is `https`, or, with `loopback_http` (the configured endpoint is itself plain
/// http to loopback: tests), `http` to a loopback host.
pub(super) fn check_url(url: &str, what: &str, loopback_http: bool) -> Result<Url, OAuthError> {
    let parsed = crate::transport::check_endpoint(url)
        .ok()
        .filter(|u| loopback_http || u.scheme() == "https")
        .ok_or_else(|| OAuthError::Discovery(format!("{what} is not an https URL")))?;
    if parsed.fragment().is_some() || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(OAuthError::Discovery(format!(
            "{what} carries a fragment or credentials"
        )));
    }
    Ok(parsed)
}

pub(super) fn unreachable(what: &'static str) -> impl FnOnce(reqwest::Error) -> OAuthError {
    // `without_url`: a URL may carry a query (the authorize URL's state); none here does, but
    // the rule is the transport's.
    move |err| OAuthError::Unreachable {
        what,
        detail: err.without_url().to_string(),
    }
}

/// The status and JSON body of `response`, read up to [`MAX_BODY`]. 429 and 5xx are
/// [`OAuthError::Unreachable`]. A body that is not JSON is `Value::Null`.
pub(super) async fn read_json(
    mut response: reqwest::Response,
    what: &'static str,
) -> Result<(u16, Value), OAuthError> {
    let status = response.status().as_u16();
    if status == 429 || (500..=599).contains(&status) {
        return Err(OAuthError::Unreachable {
            what,
            detail: format!("HTTP {status}"),
        });
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(unreachable(what))? {
        if body.len() + chunk.len() > MAX_BODY {
            return Err(OAuthError::Protocol {
                what,
                detail: format!("the answer is over {MAX_BODY} bytes"),
            });
        }
        body.extend_from_slice(&chunk);
    }
    Ok((status, serde_json::from_slice(&body).unwrap_or(Value::Null)))
}

/// The OAuth `error` code of an error body, reduced to `[a-z0-9_]` and 64 bytes: it is the only
/// part of a server's answer an error message repeats.
pub(super) fn error_code(body: &Value) -> String {
    let code: String = body
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_')
        .take(64)
        .collect();
    if code.is_empty() {
        "no error code".to_owned()
    } else {
        code
    }
}

/// A required string field of `body`.
pub(super) fn string_field<'a>(body: &'a Value, field: &str) -> Option<&'a str> {
    body.get(field)
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
}

#[cfg(test)]
mod tests {
    use super::{check_url, error_code};
    use serde_json::json;

    #[test]
    fn urls_must_be_https_or_loopback_and_carry_nothing_extra() {
        assert!(check_url("https://savvagent.com/oauth/token", "t", false).is_ok());
        assert!(check_url("http://127.0.0.1:9/oauth/token", "t", true).is_ok());
        // Plain http to loopback only when the endpoint itself is: never next to an https one.
        assert!(check_url("http://127.0.0.1:9/oauth/token", "t", false).is_err());
        assert!(check_url("http://savvagent.com/oauth/token", "t", true).is_err());
        assert!(check_url("https://u:p@savvagent.com/oauth/token", "t", false).is_err());
        assert!(check_url("https://savvagent.com/oauth/token#x", "t", false).is_err());
        assert!(check_url("javascript:alert(1)", "t", true).is_err());
    }

    #[test]
    fn error_codes_are_reduced_to_a_safe_word() {
        assert_eq!(
            error_code(&json!({"error": "invalid_grant"})),
            "invalid_grant"
        );
        assert_eq!(
            error_code(&json!({"error": "bad\u{1b}[31m code <script>"})),
            "bad31mcodescript"
        );
        assert_eq!(error_code(&json!({})), "no error code");
        assert_eq!(error_code(&json!({"error": "x".repeat(500)})).len(), 64);
    }
}
