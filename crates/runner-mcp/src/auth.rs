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

/// The model API key's environment variable and keyring `kind`.
pub const ANTHROPIC_KEY_ENV: &str = "ANTHROPIC_API_KEY";
pub const ANTHROPIC_KEY_KIND: &str = "anthropic-api-key";
/// The GitHub token's environment variable and keyring `kind`.
pub const GITHUB_TOKEN_ENV: &str = "GH_TOKEN";
pub const GITHUB_TOKEN_KIND: &str = "github-token";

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
    secret_from(what, env, kind, std::env::var(env).ok(), || {
        keyring_lookup(kind)
    })
}

/// The rule behind [`secret`], with its two sources passed in.
pub fn secret_from(
    what: &'static str,
    env: &'static str,
    kind: &'static str,
    value: Option<String>,
    keyring: impl FnOnce() -> Result<Option<String>, AuthError>,
) -> Result<Secret, AuthError> {
    token_from(value, keyring).map_err(|err| match err {
        AuthError::Missing => AuthError::MissingSecret { what, env, kind },
        other => other,
    })
}

/// The model API key: `ANTHROPIC_API_KEY`, else the keyring entry `kind anthropic-api-key`.
pub fn anthropic_api_key() -> Result<Secret, AuthError> {
    secret("Anthropic API key", ANTHROPIC_KEY_ENV, ANTHROPIC_KEY_KIND)
}

/// The GitHub token: `GH_TOKEN`, else the keyring entry `kind github-token`.
pub fn github_token() -> Result<Secret, AuthError> {
    secret("GitHub token", GITHUB_TOKEN_ENV, GITHUB_TOKEN_KIND)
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

/// The only variables of the runner's own environment `secret-tool` gets.
const KEYRING_ENV_PASSED: [&str; 3] = ["DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "HOME"];

/// `program` with an environment built from nothing: the keyring helper needs only the session
/// bus, the runtime directory and `HOME`, and must not see the runner's other secrets (the
/// environment may hold the very tokens the keyring is meant to replace).
fn keyring_command(program: &str) -> Command {
    let mut command = Command::new(program);
    command.env_clear().env("PATH", "/usr/bin:/bin");
    for name in KEYRING_ENV_PASSED {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command
}

/// `secret-tool lookup service savvagent-runner kind <kind>`, killed after [`KEYRING_TIMEOUT`].
/// No `secret-tool` installed, or no entry (a non-zero exit), is `Ok(None)`. It runs with an
/// environment built from nothing ([`KEYRING_ENV_PASSED`] and a fixed `PATH`).
fn keyring_lookup(kind: &str) -> Result<Option<String>, AuthError> {
    let Some(program) = SECRET_TOOL_PATHS.iter().find(|p| Path::new(p).is_file()) else {
        return Ok(None);
    };
    let mut command = keyring_command(program);
    let mut child = command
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
    use super::{AuthError, KEYRING_ENV_PASSED, keyring_command, token_from};

    #[test]
    fn the_keyring_helper_gets_a_bare_environment() {
        let out = keyring_command("/usr/bin/env").output().expect("env runs");
        let text = String::from_utf8_lossy(&out.stdout);
        let names: Vec<&str> = text
            .lines()
            .filter_map(|line| line.split_once('=').map(|(name, _)| name))
            .collect();
        assert!(names.contains(&"PATH"), "{names:?}");
        for name in &names {
            assert!(
                *name == "PATH" || KEYRING_ENV_PASSED.contains(name),
                "{name} leaked into the keyring helper's environment"
            );
        }
        assert!(text.contains("PATH=/usr/bin:/bin"), "{text}");
    }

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
    fn other_secrets_follow_the_same_rule_and_name_their_kind() {
        use super::secret_from;
        let from_env = secret_from(
            "GitHub token",
            "GH_TOKEN",
            "github-token",
            Some("gh-env-1".into()),
            || Err(AuthError::Keyring("not consulted".into())),
        )
        .expect("env");
        assert_eq!(from_env.expose(), "gh-env-1");
        let from_keyring = secret_from("GitHub token", "GH_TOKEN", "github-token", None, || {
            Ok(Some("gh-kr-1\n".into()))
        })
        .expect("keyring");
        assert_eq!(from_keyring.expose(), "gh-kr-1");
        let err = secret_from(
            "Anthropic API key",
            "ANTHROPIC_API_KEY",
            "anthropic-api-key",
            None,
            || Ok(None),
        )
        .expect_err("missing");
        let message = err.to_string();
        assert!(message.contains("ANTHROPIC_API_KEY"), "{message}");
        assert!(message.contains("kind anthropic-api-key"), "{message}");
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
