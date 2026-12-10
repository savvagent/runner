//! Where the runner's Savvagent API token comes from: the environment, else the desktop keyring.
//! Never argv (repo invariant): `secret-tool` is given only the lookup attributes, and the token
//! comes back on its stdout.

use std::io::Read as _;
use std::process::{Command, Stdio};

use crate::Secret;

/// The environment variable holding the token.
pub const TOKEN_ENV: &str = "SAVVAGENT_TOKEN";

/// The keyring attributes the token is stored under, for
/// `secret-tool store --label='savvagent-runner' service savvagent-runner kind api-token`.
pub const KEYRING_ATTRIBUTES: [&str; 4] = ["service", "savvagent-runner", "kind", "api-token"];

/// Why no token could be read. Never carries the token or the keyring's output.
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error(
        "no Savvagent API token: set {TOKEN_ENV}, or store one in the keyring with \
         `secret-tool store --label=savvagent-runner service savvagent-runner kind api-token`"
    )]
    Missing,
    #[error("the keyring lookup failed: {0}")]
    Keyring(String),
}

/// The API token: `SAVVAGENT_TOKEN`, else the keyring entry. Blank values count as unset.
pub fn api_token() -> Result<Secret, AuthError> {
    token_from(std::env::var(TOKEN_ENV).ok(), keyring_lookup)
}

/// The rule behind [`api_token`], with its two sources passed in.
pub fn token_from(
    env: Option<String>,
    keyring: impl FnOnce() -> Result<Option<String>, AuthError>,
) -> Result<Secret, AuthError> {
    if let Some(token) = env.map(|t| t.trim().to_owned()).filter(|t| !t.is_empty()) {
        return Ok(Secret::new(token));
    }
    match keyring()? {
        Some(token) => {
            let token = token.trim().to_owned();
            if token.is_empty() {
                Err(AuthError::Missing)
            } else {
                Ok(Secret::new(token))
            }
        }
        None => Err(AuthError::Missing),
    }
}

/// `secret-tool lookup service savvagent-runner kind api-token`. No `secret-tool` installed, or
/// no entry (a non-zero exit), is `Ok(None)`.
fn keyring_lookup() -> Result<Option<String>, AuthError> {
    let child = Command::new("secret-tool")
        .arg("lookup")
        .args(KEYRING_ATTRIBUTES)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let mut child = match child {
        Ok(child) => child,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(AuthError::Keyring(err.to_string())),
    };
    let mut out = String::new();
    if let Some(mut stdout) = child.stdout.take() {
        // A token is short; anything past 64 KiB is not one.
        stdout
            .by_ref()
            .take(64 * 1024)
            .read_to_string(&mut out)
            .map_err(|err| AuthError::Keyring(err.to_string()))?;
    }
    let status = child
        .wait()
        .map_err(|err| AuthError::Keyring(err.to_string()))?;
    Ok(status.success().then_some(out))
}

#[cfg(test)]
mod tests {
    use super::{AuthError, token_from};

    #[test]
    fn env_wins_over_the_keyring() {
        let token = token_from(Some("tok-12345678".into()), || {
            Err(AuthError::Keyring("not consulted".into()))
        })
        .expect("env token");
        assert_eq!(token.expose(), "tok-12345678");
    }

    #[test]
    fn blank_env_falls_back_to_the_keyring_and_trims() {
        let token =
            token_from(Some("  ".into()), || Ok(Some("kr-token-1\n".into()))).expect("keyring");
        assert_eq!(token.expose(), "kr-token-1");
    }

    #[test]
    fn missing_everywhere_names_both_sources() {
        let err = token_from(None, || Ok(None)).expect_err("no token");
        let message = err.to_string();
        assert!(message.contains("SAVVAGENT_TOKEN"), "{message}");
        assert!(message.contains("secret-tool"), "{message}");
        assert!(matches!(
            token_from(None, || Ok(Some("\n".into()))),
            Err(AuthError::Missing)
        ));
    }
}
