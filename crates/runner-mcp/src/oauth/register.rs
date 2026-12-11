//! Dynamic client registration (RFC 7591): the runner as a public client with one loopback
//! redirect URI.

use reqwest::Url;
use serde_json::json;

use super::http::{read_json, string_field, unreachable};
use super::{CLIENT_NAME, OAuthError, SCOPES, ServerMetadata};

/// The longest client id accepted: it is kept in a file and shown in messages.
const MAX_CLIENT_ID: usize = 256;

/// Registers the runner with `redirect_uri` and returns its client id. A registration that
/// hands back a client secret is refused: the runner is a public client and keeps none.
pub async fn register_client(
    client: &reqwest::Client,
    meta: &ServerMetadata,
    redirect_uri: &Url,
) -> Result<String, OAuthError> {
    let what = "client registration";
    let body = json!({
            "client_name": CLIENT_NAME,
            "redirect_uris": [redirect_uri.as_str()],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
            "scope": SCOPES.join(" "),
    });
    let response = client
        .post(meta.registration_endpoint.clone())
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::ACCEPT, "application/json")
        .body(body.to_string())
        .send()
        .await
        .map_err(unreachable(what))?;
    let (status, body) = read_json(response, what).await?;
    if !(200..=299).contains(&status) {
        return Err(OAuthError::Registration(format!(
            "HTTP {status} ({})",
            super::http::error_code(&body)
        )));
    }
    if string_field(&body, "client_secret").is_some() {
        return Err(OAuthError::Registration(
            "the server issued a client secret; the runner registers as a public client".into(),
        ));
    }
    let id = string_field(&body, "client_id")
        .ok_or_else(|| OAuthError::Registration("the answer has no client_id".into()))?;
    if id.len() > MAX_CLIENT_ID || !id.chars().all(|c| c.is_ascii_graphic()) {
        return Err(OAuthError::Registration(
            "the client_id is too long or not printable".into(),
        ));
    }
    Ok(id.to_owned())
}
