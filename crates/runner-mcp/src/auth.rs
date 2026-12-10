//! Where the runner's Savvagent API token comes from: the environment, else the desktop keyring.
//! Never argv (repo invariant): `secret-tool` is given only the lookup attributes, and the token
//! comes back on its stdout.

use std::io::Read as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::Secret;

/// The environment variable holding the token.
pub const TOKEN_ENV: &str = "SAVVAGENT_TOKEN";

/// The keyring attributes the token is stored under, for
/// `secret-tool store --label='savvagent-runner' service savvagent-runner kind api-token`.
pub const KEYRING_ATTRIBUTES: [&str; 4] = ["service", "savvagent-runner", "kind", "api-token"];

/// Where `secret-tool` is looked for. Fixed paths, not `PATH`: whatever answers gets to name
/// the token.
const SECRET_TOOL_PATHS: [&str; 2] = ["/usr/bin/secret-tool", "/bin/secret-tool"];

/// How long the keyring may take (a locked keyring can prompt, or hang).
const KEYRING_TIMEOUT: Duration = Duration::from_secs(10);

/// The most of `secret-tool`'s stdout read: a token is short.
const MAX_KEYRING_OUTPUT: u64 = 64 * 1024;

/// Why no token could be read. Never carries the token or the keyring's output.
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error(
        "no Savvagent API token: set {TOKEN_ENV}, or store one in the keyring with \
         `secret-tool store --label=savvagent-runner service savvagent-runner kind api-token`"
    )]
    Missing,
    #[error(
        "no {what}: set {env}, or store one in the keyring with \
         `secret-tool store --label=savvagent-runner service savvagent-runner kind {kind}`"
    )]
    MissingSecret {
        what: &'static str,
        env: &'static str,
        kind: &'static str,
    },
    #[error("the keyring lookup failed: {0}")]
    Keyring(String),
}

/// The API token: `SAVVAGENT_TOKEN`, else the keyring entry. Blank values count as unset.
pub fn api_token() -> Result<Secret, AuthError> {
    token_from(std::env::var(TOKEN_ENV).ok(), || {
        keyring_lookup("api-token")
    })
}

/// Another of the runner's secrets (the model API key, the GitHub token): the environment
/// variable `env`, else the keyring entry `service savvagent-runner kind <kind>`. `what` names it
/// in the error. Blank values count as unset.
pub fn secret(
    what: &'static str,
    env: &'static str,
    kind: &'static str,
) -> Result<Secret, AuthError> {
    token_from(std::env::var(env).ok(), || keyring_lookup(kind)).map_err(|err| match err {
        AuthError::Missing => AuthError::MissingSecret { what, env, kind },
        other => other,
    })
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

/// `secret-tool lookup service savvagent-runner kind <kind>`, killed after [`KEYRING_TIMEOUT`].
/// No `secret-tool` installed, or no entry (a non-zero exit), is `Ok(None)`.
fn keyring_lookup(kind: &str) -> Result<Option<String>, AuthError> {
    let Some(program) = SECRET_TOOL_PATHS.iter().find(|p| Path::new(p).is_file()) else {
        return Ok(None);
    };
    let mut child = Command::new(program)
        .arg("lookup")
        .args([
            KEYRING_ATTRIBUTES[0],
            KEYRING_ATTRIBUTES[1],
            KEYRING_ATTRIBUTES[2],
            kind,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| AuthError::Keyring(err.to_string()))?;
    // Read on a thread so the wait below can time out. The thread drops the pipe after the cap,
    // so a child writing more than that gets EPIPE instead of blocking.
    let reader = child.stdout.take().map(|stdout| {
        std::thread::spawn(move || {
            let mut out = String::new();
            let read = stdout.take(MAX_KEYRING_OUTPUT).read_to_string(&mut out);
            read.map(|_| out)
        })
    });
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() >= KEYRING_TIMEOUT => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(AuthError::Keyring(format!(
                    "secret-tool did not answer within {}s (is the keyring locked?)",
                    KEYRING_TIMEOUT.as_secs()
                )));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(err) => return Err(AuthError::Keyring(err.to_string())),
        }
    };
    let out = match reader.map(std::thread::JoinHandle::join) {
        Some(Ok(Ok(out))) => out,
        Some(Ok(Err(err))) => return Err(AuthError::Keyring(err.to_string())),
        Some(Err(_)) => return Err(AuthError::Keyring("the keyring reader panicked".into())),
        None => String::new(),
    };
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
