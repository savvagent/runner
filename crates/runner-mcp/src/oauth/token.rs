//! The token endpoint: the code exchange at login, and refreshes.

use std::time::Duration;

use reqwest::Url;
use serde_json::Value;

use super::http::{error_code, read_json, string_field, unreachable};
use super::{OAuthError, ServerMetadata};
use crate::Secret;

/// The longest lifetime believed: anything longer is treated as this (a year).
const MAX_LIFETIME: u64 = 365 * 24 * 3600;
/// The longest token accepted.
const MAX_TOKEN: usize = 8 * 1024;

/// What the token endpoint issued.
#[derive(Debug, Clone)]
pub struct TokenSet {
    pub access_token: Secret,
    /// A new refresh token, when the server issued (or rotated) one.
    pub refresh_token: Option<Secret>,
    /// The access token's lifetime, when the server said.
    pub expires_in: Option<Duration>,
}

/// The refresh errors that mean the grant is dead: only a new login helps.
const DEAD_GRANT: [&str; 3] = ["invalid_grant", "invalid_client", "unauthorized_client"];

async fn post(
    client: &reqwest::Client,
    meta: &ServerMetadata,
    form: &[(&str, &str)],
    dead_grant_ends_session: bool,
) -> Result<TokenSet, OAuthError> {
    let what = "the token endpoint";
    let response = client
        .post(meta.token_endpoint.clone())
        .header(reqwest::header::ACCEPT, "application/json")
        .form(form)
        .send()
        .await
        .map_err(unreachable(what))?;
    let (status, body) = read_json(response, what).await?;
    if status != 200 {
        let code = error_code(&body);
        return Err(
            if dead_grant_ends_session && DEAD_GRANT.contains(&code.as_str()) {
                OAuthError::LoginRequired(code)
            } else {
                OAuthError::TokenRefused(format!("HTTP {status}, {code}"))
            },
        );
    }
    parse_token_set(&body)
}

fn parse_token_set(body: &Value) -> Result<TokenSet, OAuthError> {
    let bad = |detail: &str| OAuthError::Protocol {
        what: "the token endpoint",
        detail: detail.to_owned(),
    };
    if let Some(kind) = body.get("token_type")
        && !kind
            .as_str()
            .is_some_and(|k| k.eq_ignore_ascii_case("bearer"))
    {
        return Err(bad("the token is not a bearer token"));
    }
    let token = |field: &str| -> Result<Option<Secret>, OAuthError> {
        match string_field(body, field) {
            None => Ok(None),
            Some(t) if t.len() > MAX_TOKEN || !t.chars().all(|c| c.is_ascii_graphic()) => {
                Err(bad(&format!("the {field} is too long or not printable")))
            }
            Some(t) => Ok(Some(Secret::new(t))),
        }
    };
    let access_token = token("access_token")?.ok_or_else(|| bad("no access_token"))?;
    let refresh_token = token("refresh_token")?;
    let expires_in = body
        .get("expires_in")
        .and_then(Value::as_u64)
        .map(|s| Duration::from_secs(s.min(MAX_LIFETIME)));
    Ok(TokenSet {
        access_token,
        refresh_token,
        expires_in,
    })
}

/// Exchanges a login's authorization code (with its PKCE verifier) for tokens.
pub async fn exchange_code(
    client: &reqwest::Client,
    meta: &ServerMetadata,
    client_id: &str,
    code: &Secret,
    verifier: &Secret,
    redirect_uri: &Url,
) -> Result<TokenSet, OAuthError> {
    post(
        client,
        meta,
        &[
            ("grant_type", "authorization_code"),
            ("code", code.expose()),
            ("redirect_uri", redirect_uri.as_str()),
            ("client_id", client_id),
            ("code_verifier", verifier.expose()),
            ("resource", meta.resource.as_str()),
        ],
        false,
    )
    .await
}

/// A new access token (and maybe a rotated refresh token) for `refresh_token`. A dead grant
/// is [`OAuthError::LoginRequired`].
pub async fn refresh(
    client: &reqwest::Client,
    meta: &ServerMetadata,
    client_id: &str,
    refresh_token: &Secret,
) -> Result<TokenSet, OAuthError> {
    post(
        client,
        meta,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token.expose()),
            ("client_id", client_id),
            ("resource", meta.resource.as_str()),
        ],
        true,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::parse_token_set;
    use serde_json::json;

    #[test]
    fn token_sets_parse_and_check_their_type() {
        let set = parse_token_set(&json!({
            "access_token": "at-0123456789", "token_type": "Bearer",
            "refresh_token": "rt-0123456789", "expires_in": 3600,
        }))
        .expect("parses");
        assert_eq!(set.access_token.expose(), "at-0123456789");
        assert_eq!(
            set.refresh_token.expect("refresh").expose(),
            "rt-0123456789"
        );
        assert_eq!(set.expires_in.expect("lifetime").as_secs(), 3600);

        let bare = parse_token_set(&json!({"access_token": "at-0123456789"})).expect("parses");
        assert!(bare.refresh_token.is_none() && bare.expires_in.is_none());

        for body in [
            json!({"access_token": "at", "token_type": "mac"}),
            json!({"token_type": "bearer"}),
            json!({"access_token": "a b"}),
            json!({"access_token": "x".repeat(9000)}),
        ] {
            let err = parse_token_set(&body).expect_err("refused");
            assert!(!err.to_string().contains("xxxx"), "{err}");
        }
    }
}
