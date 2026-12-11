//! Discovery: the MCP endpoint's protected-resource metadata (RFC 9728) names its authorization
//! server, whose metadata (RFC 8414) names the endpoints a login uses.

use reqwest::Url;
use serde_json::Value;

use super::OAuthError;
use super::http::{check_url, read_json, string_field, unreachable};

/// What a login and a session need to know about Savvagent's authorization server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerMetadata {
    /// The authorization server's issuer identifier.
    pub issuer: Url,
    pub authorization_endpoint: Url,
    pub token_endpoint: Url,
    pub registration_endpoint: Url,
    /// The protected resource: the configured MCP endpoint, as `resource` (RFC 8707).
    pub resource: Url,
    /// The resource's `scopes_supported`, when it lists them.
    pub scopes_supported: Option<Vec<String>>,
    /// The server says its redirects carry `iss` (RFC 9207): one without it is refused.
    pub iss_required: bool,
}

/// Whether two URLs name the same resource: equal once parsed (scheme and host case, default
/// port), ignoring one trailing `/` on the path.
pub fn same_resource(a: &Url, b: &Url) -> bool {
    let path = |u: &Url| u.path().trim_end_matches('/').to_owned();
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
        && path(a) == path(b)
        && a.query() == b.query()
}

/// The well-known URLs for `base`: the path-inserted form (`/.well-known/<name><path>`) when
/// `base` has a path, then the bare one.
fn well_known(base: &Url, name: &str) -> Vec<Url> {
    let mut root = base.clone();
    root.set_query(None);
    root.set_fragment(None);
    let path = base.path().trim_end_matches('/').to_owned();
    let mut urls = Vec::with_capacity(2);
    if !path.is_empty() {
        let mut inserted = root.clone();
        inserted.set_path(&format!("/.well-known/{name}{path}"));
        urls.push(inserted);
    }
    root.set_path(&format!("/.well-known/{name}"));
    urls.push(root);
    urls
}

/// The first of `urls` that answers 200 with a JSON object. A 404 (or 400, 405, 410) moves on.
async fn fetch_first(
    client: &reqwest::Client,
    urls: &[Url],
    what: &'static str,
) -> Result<Value, OAuthError> {
    for url in urls {
        let response = client
            .get(url.clone())
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(unreachable(what))?;
        let (status, body) = read_json(response, what).await?;
        match status {
            200 if body.is_object() => return Ok(body),
            200 => {
                return Err(OAuthError::Discovery(format!(
                    "the {what} is not a JSON object"
                )));
            }
            400 | 404 | 405 | 410 => {}
            other => {
                return Err(OAuthError::Discovery(format!(
                    "the {what} answered HTTP {other}"
                )));
            }
        }
    }
    Err(OAuthError::Discovery(format!("no {what} was found")))
}

fn strings(body: &Value, field: &str) -> Option<Vec<String>> {
    body.get(field).and_then(Value::as_array).map(|items| {
        items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect()
    })
}

/// Requires `field`, when the metadata lists it, to include each of `needed`.
fn require_listed(body: &Value, field: &str, needed: &[&str]) -> Result<(), OAuthError> {
    if let Some(listed) = strings(body, field) {
        for need in needed {
            if !listed.iter().any(|l| l == need) {
                return Err(OAuthError::Discovery(format!(
                    "the authorization server's {field} does not include {need}"
                )));
            }
        }
    }
    Ok(())
}

/// Discovers the authorization server of `endpoint` (the configured MCP endpoint).
pub async fn discover(
    client: &reqwest::Client,
    endpoint: &str,
) -> Result<ServerMetadata, OAuthError> {
    let resource = crate::transport::check_endpoint(endpoint)
        .map_err(|_| OAuthError::Discovery("the endpoint is not an https URL".into()))?;
    // Plain http (to loopback) is for tests: then the server may be plain http too.
    let local = resource.scheme() == "http";
    let prm = fetch_first(
        client,
        &well_known(&resource, "oauth-protected-resource"),
        "protected-resource metadata",
    )
    .await?;
    let named = string_field(&prm, "resource")
        .and_then(|r| Url::parse(r).ok())
        .ok_or_else(|| OAuthError::Discovery("the resource metadata names no resource".into()))?;
    if !same_resource(&named, &resource) {
        return Err(OAuthError::Discovery(
            "the resource metadata describes another resource than the configured endpoint".into(),
        ));
    }
    let issuer_text = prm
        .get("authorization_servers")
        .and_then(Value::as_array)
        .and_then(|servers| servers.first())
        .and_then(Value::as_str)
        .ok_or_else(|| {
            OAuthError::Discovery("the resource metadata names no authorization server".into())
        })?;
    let issuer = check_url(issuer_text, "the authorization server", local)?;
    if issuer.query().is_some() {
        return Err(OAuthError::Discovery(
            "the authorization server's issuer has a query".into(),
        ));
    }

    let asm = fetch_first(
        client,
        &well_known(&issuer, "oauth-authorization-server"),
        "authorization server metadata",
    )
    .await?;
    let stated = string_field(&asm, "issuer")
        .and_then(|i| Url::parse(i).ok())
        .ok_or_else(|| OAuthError::Discovery("the server metadata names no issuer".into()))?;
    if !same_resource(&stated, &issuer) {
        return Err(OAuthError::Discovery(
            "the server metadata's issuer is not the authorization server it was fetched for"
                .into(),
        ));
    }
    let endpoint_of = |field: &str| -> Result<Url, OAuthError> {
        let text = string_field(&asm, field)
            .ok_or_else(|| OAuthError::Discovery(format!("the server metadata has no {field}")))?;
        check_url(text, field, local)
    };
    // PKCE S256 is required: an absent list means no PKCE (RFC 8414 §2).
    let methods = strings(&asm, "code_challenge_methods_supported").unwrap_or_default();
    if !methods.iter().any(|m| m == "S256") {
        return Err(OAuthError::Discovery(
            "the authorization server does not support PKCE S256".into(),
        ));
    }
    require_listed(&asm, "response_types_supported", &["code"])?;
    require_listed(
        &asm,
        "grant_types_supported",
        &["authorization_code", "refresh_token"],
    )?;
    // The runner is a public client: no secret. An absent list is not held against the server
    // (its default, client_secret_basic, says nothing of what registration allows).
    require_listed(&asm, "token_endpoint_auth_methods_supported", &["none"])?;
    Ok(ServerMetadata {
        authorization_endpoint: endpoint_of("authorization_endpoint")?,
        token_endpoint: endpoint_of("token_endpoint")?,
        registration_endpoint: endpoint_of("registration_endpoint")?,
        issuer,
        resource,
        scopes_supported: strings(&prm, "scopes_supported"),
        iss_required: asm
            .get("authorization_response_iss_parameter_supported")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    })
}

#[cfg(test)]
mod tests {
    use super::{same_resource, well_known};
    use reqwest::Url;

    fn url(s: &str) -> Url {
        Url::parse(s).expect("url")
    }

    #[test]
    fn well_known_inserts_the_path_then_falls_back_to_the_root() {
        let found = well_known(
            &url("https://mcp.savvagent.com/mcp"),
            "oauth-protected-resource",
        );
        assert_eq!(
            found,
            [
                url("https://mcp.savvagent.com/.well-known/oauth-protected-resource/mcp"),
                url("https://mcp.savvagent.com/.well-known/oauth-protected-resource"),
            ]
        );
        let bare = well_known(&url("https://savvagent.com"), "oauth-authorization-server");
        assert_eq!(
            bare,
            [url(
                "https://savvagent.com/.well-known/oauth-authorization-server"
            )]
        );
    }

    #[test]
    fn resources_compare_as_urls() {
        assert!(same_resource(
            &url("https://MCP.savvagent.com:443/mcp/"),
            &url("https://mcp.savvagent.com/mcp")
        ));
        assert!(!same_resource(
            &url("https://mcp.savvagent.com/other"),
            &url("https://mcp.savvagent.com/mcp")
        ));
        assert!(!same_resource(
            &url("http://mcp.savvagent.com/mcp"),
            &url("https://mcp.savvagent.com/mcp")
        ));
        assert!(!same_resource(
            &url("https://mcp.savvagent.com:8443/mcp"),
            &url("https://mcp.savvagent.com/mcp")
        ));
    }
}
