//! The runner's secrets in the desktop keyring (and, for the model credentials and the GitHub
//! token, the environment). Never argv (repo invariant): `secret-tool` is given only the
//! attributes; a secret comes back on its stdout, or goes in on its stdin.
//!
//! Savvagent is reached only through the OAuth session `savvagent-runner login` set up (RUN-36):
//! its refresh token is the keyring entry `kind oauth-refresh-token`. A personal API token
//! (`SAVVAGENT_TOKEN`, or the old `kind api-token` entry) is no longer used, and `run` refuses
//! to start while one is set ([`legacy_token`]).

use std::io::Read as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::Secret;

/// The environment variable that held a personal API token before RUN-36.
pub const TOKEN_ENV: &str = "SAVVAGENT_TOKEN";
/// The keyring `kind` that held a personal API token before RUN-36.
pub const LEGACY_TOKEN_KIND: &str = "api-token";
/// The keyring `kind` of the OAuth refresh token `savvagent-runner login` stores.
pub const REFRESH_TOKEN_KIND: &str = "oauth-refresh-token";

/// The keyring attributes every entry is stored under, followed by its `kind`:
/// `secret-tool store --label=savvagent-runner service savvagent-runner kind <kind>`.
pub const KEYRING_ATTRIBUTES: [&str; 3] = ["service", "savvagent-runner", "kind"];
/// The label `login` stores the refresh token with.
const KEYRING_LABEL: &str = "--label=savvagent-runner";

/// The model API key's environment variable and keyring `kind`.
pub const ANTHROPIC_KEY_ENV: &str = "ANTHROPIC_API_KEY";
pub const ANTHROPIC_KEY_KIND: &str = "anthropic-api-key";
/// A Claude subscription's OAuth token (from `claude setup-token`, RUN-35): its environment
/// variable (the one `claude setup-token` names) and keyring `kind`. Used only when no API key is
/// set.
pub const CLAUDE_OAUTH_TOKEN_ENV: &str = "CLAUDE_CODE_OAUTH_TOKEN";
pub const CLAUDE_OAUTH_TOKEN_KIND: &str = "claude-oauth-token";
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
    /// Neither source had a value (reported as [`AuthError::MissingSecret`] by [`secret`]).
    #[error("no value in the environment or the keyring")]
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

/// The OAuth refresh token `savvagent-runner login` stored, from the keyring only. `None` when
/// there is none (or it is blank).
pub fn refresh_token() -> Result<Option<Secret>, AuthError> {
    Ok(keyring_lookup(REFRESH_TOKEN_KIND)?
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty())
        .map(Secret::new))
}

/// Where a personal API token is still set, if anywhere: `SAVVAGENT_TOKEN`, else the keyring's
/// `api-token` entry. `run` refuses to start while one is.
pub fn legacy_token() -> Result<Option<&'static str>, AuthError> {
    legacy_token_from(std::env::var(TOKEN_ENV).ok(), || {
        keyring_lookup(LEGACY_TOKEN_KIND)
    })
}

/// The rule behind [`legacy_token`], with its two sources passed in. Blank values count as
/// unset.
pub fn legacy_token_from(
    env: Option<String>,
    keyring: impl FnOnce() -> Result<Option<String>, AuthError>,
) -> Result<Option<&'static str>, AuthError> {
    let set = |v: Option<String>| v.is_some_and(|v| !v.trim().is_empty());
    if set(env) {
        return Ok(Some("the SAVVAGENT_TOKEN environment variable"));
    }
    Ok(set(keyring()?).then_some("the keyring entry `service savvagent-runner kind api-token`"))
}

/// Whether the keyring holds a non-blank entry `kind` (`init` asks before storing one, RUN-34).
/// No `secret-tool` installed is `false`. The value is read and dropped, never returned.
pub fn keyring_has(kind: &str) -> Result<bool, AuthError> {
    Ok(keyring_lookup(kind)?.is_some_and(|value| !value.trim().is_empty()))
}

/// Stores `secret` as the keyring entry `kind`, replacing any: `secret-tool store` with the value
/// on its stdin, never its argv.
pub fn keyring_store(kind: &str, secret: &Secret) -> Result<(), AuthError> {
    let Some(program) = SECRET_TOOL_PATHS.iter().find(|p| Path::new(p).is_file()) else {
        return Err(AuthError::Keyring(format!(
            "secret-tool is not installed (looked for {})",
            SECRET_TOOL_PATHS.join(" and ")
        )));
    };
    keyring_store_with(program, kind, secret, &crate::secret_service::diagnose)
}

/// The keyring error for `failure`, naming the cause when `diagnose` (the Secret Service's own
/// account of the default collection, RUN-62) can tell one: no default collection, or a locked
/// one no prompter can unlock. Both point at the command that fixes them.
fn keyring_failure(failure: &str, diagnose: &dyn Fn() -> Option<String>) -> AuthError {
    AuthError::Keyring(match diagnose() {
        Some(cause) => format!("{failure}: {cause}"),
        None => format!(
            "{failure}; is the keyring unlocked? On a host without a desktop, `{}` creates or \
             unlocks it",
            crate::secret_service::KEYRING_COMMAND
        ),
    })
}

/// [`keyring_store`] with `program` as `secret-tool`, and `diagnose` explaining a failure.
fn keyring_store_with(
    program: &str,
    kind: &str,
    secret: &Secret,
    diagnose: &dyn Fn() -> Option<String>,
) -> Result<(), AuthError> {
    let mut args = vec!["store", KEYRING_LABEL];
    args.extend(KEYRING_ATTRIBUTES);
    args.push(kind);
    // No trailing newline: secret-tool keeps whatever stdin holds.
    let (status, _) = match run_secret_tool(program, &args, Some(secret.expose().as_bytes())) {
        Err(SecretToolError::TimedOut(failure)) => return Err(keyring_failure(&failure, diagnose)),
        other => other?,
    };
    if status.success() {
        Ok(())
    } else {
        Err(keyring_failure(
            &format!("secret-tool store failed ({status})"),
            diagnose,
        ))
    }
}

/// The keyring as the session's [`RefreshStore`](crate::oauth::RefreshStore): a rotated refresh
/// token replaces the stored one.
#[derive(Debug, Clone, Copy, Default)]
pub struct KeyringRefreshStore;

impl crate::oauth::RefreshStore for KeyringRefreshStore {
    fn save(&self, token: &Secret) -> Result<(), String> {
        keyring_store(REFRESH_TOKEN_KIND, token).map_err(|err| err.to_string())
    }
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

/// A secret that may be absent: the environment variable `env`, else the keyring entry
/// `service savvagent-runner kind <kind>`; `None` when neither has a non-blank value.
pub fn optional_secret(env: &'static str, kind: &'static str) -> Result<Option<Secret>, AuthError> {
    optional_secret_from(std::env::var(env).ok(), || keyring_lookup(kind))
}

/// The rule behind [`optional_secret`], with its two sources passed in.
pub fn optional_secret_from(
    value: Option<String>,
    keyring: impl FnOnce() -> Result<Option<String>, AuthError>,
) -> Result<Option<Secret>, AuthError> {
    match token_from(value, keyring) {
        Ok(secret) => Ok(Some(secret)),
        Err(AuthError::Missing) => Ok(None),
        Err(other) => Err(other),
    }
}

/// The model API key, if set: `ANTHROPIC_API_KEY`, else the keyring entry
/// `kind anthropic-api-key`.
pub fn anthropic_api_key() -> Result<Option<Secret>, AuthError> {
    optional_secret(ANTHROPIC_KEY_ENV, ANTHROPIC_KEY_KIND)
}

/// A Claude subscription's OAuth token, if set: `CLAUDE_CODE_OAUTH_TOKEN`, else the keyring entry
/// `kind claude-oauth-token`.
pub fn claude_oauth_token() -> Result<Option<Secret>, AuthError> {
    optional_secret(CLAUDE_OAUTH_TOKEN_ENV, CLAUDE_OAUTH_TOKEN_KIND)
}

/// The GitHub token: `GH_TOKEN`, else the keyring entry `kind github-token`.
pub fn github_token() -> Result<Secret, AuthError> {
    secret("GitHub token", GITHUB_TOKEN_ENV, GITHUB_TOKEN_KIND)
}

/// The rule behind [`legacy_token`], with its two sources passed in.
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
///
/// A failed lookup is also what a keyring with no default collection, or a locked one no prompter
/// can unlock, looks like: when the Secret Service says that is the case, it is an error naming
/// the cause (RUN-62), not a missing entry.
fn keyring_lookup(kind: &str) -> Result<Option<String>, AuthError> {
    let Some(program) = SECRET_TOOL_PATHS.iter().find(|p| Path::new(p).is_file()) else {
        return Ok(None);
    };
    keyring_lookup_with(program, kind, &crate::secret_service::diagnose)
}

/// [`keyring_lookup`] with `program` as `secret-tool`, and `diagnose` explaining a failure.
fn keyring_lookup_with(
    program: &str,
    kind: &str,
    diagnose: &dyn Fn() -> Option<String>,
) -> Result<Option<String>, AuthError> {
    let mut args = vec!["lookup"];
    args.extend(KEYRING_ATTRIBUTES);
    args.push(kind);
    let (status, out) = match run_secret_tool(program, &args, None) {
        Err(SecretToolError::TimedOut(failure)) => return Err(keyring_failure(&failure, diagnose)),
        other => other?,
    };
    if status.success() {
        return Ok(Some(out));
    }
    match diagnose() {
        Some(cause) => Err(AuthError::Keyring(format!(
            "secret-tool lookup failed: {cause}"
        ))),
        None => Ok(None),
    }
}

/// Why `secret-tool` could not be run to completion.
enum SecretToolError {
    /// It did not answer in time (a locked keyring waiting on a prompter, say).
    TimedOut(String),
    Other(AuthError),
}

impl From<SecretToolError> for AuthError {
    fn from(err: SecretToolError) -> Self {
        match err {
            SecretToolError::TimedOut(why) => AuthError::Keyring(why),
            SecretToolError::Other(err) => err,
        }
    }
}

impl From<AuthError> for SecretToolError {
    fn from(err: AuthError) -> Self {
        SecretToolError::Other(err)
    }
}

/// Runs `program args`, writing `stdin` (then closing it) when given, and returns its exit
/// status and up to [`MAX_KEYRING_OUTPUT`] of its stdout. Killed after [`KEYRING_TIMEOUT`].
fn run_secret_tool(
    program: &str,
    args: &[&str],
    stdin: Option<&[u8]>,
) -> Result<(std::process::ExitStatus, String), SecretToolError> {
    let mut command = keyring_command(program);
    let mut child = command
        .args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| AuthError::Keyring(err.to_string()))?;
    if let (Some(bytes), Some(mut pipe)) = (stdin, child.stdin.take()) {
        // Written before the wait: a secret is far smaller than a pipe's buffer. Dropping the
        // pipe closes it, which is the end of the value.
        if let Err(err) = std::io::Write::write_all(&mut pipe, bytes) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(AuthError::Keyring(format!("cannot write to secret-tool: {err}")).into());
        }
    }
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
                return Err(SecretToolError::TimedOut(format!(
                    "secret-tool did not answer within {}s",
                    KEYRING_TIMEOUT.as_secs()
                )));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(err) => return Err(AuthError::Keyring(err.to_string()).into()),
        }
    };
    let out = match reader.map(std::thread::JoinHandle::join) {
        Some(Ok(Ok(out))) => out,
        Some(Ok(Err(err))) => return Err(AuthError::Keyring(err.to_string()).into()),
        Some(Err(_)) => return Err(AuthError::Keyring("the keyring reader panicked".into()).into()),
        None => String::new(),
    };
    Ok((status, out))
}

#[cfg(test)]
mod tests {
    use super::{AuthError, KEYRING_ENV_PASSED, keyring_command, legacy_token_from, token_from};
    use crate::Secret;
    use savvagent_test_support::write_script;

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
    fn an_optional_secret_is_none_only_when_missing() {
        use super::optional_secret_from;
        let env = optional_secret_from(Some("oat-env-1".into()), || {
            Err(AuthError::Keyring("not consulted".into()))
        })
        .expect("env");
        assert_eq!(env.expect("set").expose(), "oat-env-1");
        let keyring = optional_secret_from(Some(" ".into()), || Ok(Some("oat-kr-1\n".into())))
            .expect("keyring");
        assert_eq!(keyring.expect("set").expose(), "oat-kr-1");
        assert!(
            optional_secret_from(None, || Ok(None))
                .expect("ok")
                .is_none()
        );
        assert!(
            optional_secret_from(None, || Ok(Some("\n".into())))
                .expect("ok")
                .is_none()
        );
        // A keyring that fails is an error, not a missing secret.
        assert!(matches!(
            optional_secret_from(None, || Err(AuthError::Keyring("locked".into()))),
            Err(AuthError::Keyring(_))
        ));
    }

    #[test]
    fn missing_everywhere_is_missing() {
        assert!(matches!(
            token_from(None, || Ok(None)),
            Err(AuthError::Missing)
        ));
        assert!(matches!(
            token_from(None, || Ok(Some("\n".into()))),
            Err(AuthError::Missing)
        ));
    }

    #[test]
    fn a_personal_token_in_either_place_is_found() {
        let none = legacy_token_from(None, || Ok(None)).expect("ok");
        assert_eq!(none, None);
        let blank = legacy_token_from(Some(" ".into()), || Ok(Some("\n".into()))).expect("ok");
        assert_eq!(blank, None);
        let env = legacy_token_from(Some("sav_api_x".into()), || {
            Err(AuthError::Keyring("not consulted".into()))
        })
        .expect("ok");
        assert!(env.expect("found").contains("SAVVAGENT_TOKEN"));
        let keyring = legacy_token_from(None, || Ok(Some("sav_api_y".into()))).expect("ok");
        assert!(keyring.expect("found").contains("kind api-token"));
    }

    /// The value reaches `secret-tool store` on stdin, exactly, and its argv holds only the
    /// label and the attributes.
    #[test]
    fn a_stored_secret_goes_on_stdin_only() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let script = tmp.path().join("secret-tool");
        let args = tmp.path().join("args");
        let stdin = tmp.path().join("stdin");
        write_script(
            &script,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\ncat > '{}'\n",
                args.display(),
                stdin.display()
            ),
        );
        let secret = Secret::new("refresh-token-0123456789");
        super::keyring_store_with(
            script.to_str().expect("utf-8"),
            super::REFRESH_TOKEN_KIND,
            &secret,
            &|| panic!("a store that succeeds is not diagnosed"),
        )
        .expect("stores");
        assert_eq!(
            std::fs::read_to_string(&stdin).expect("stdin"),
            "refresh-token-0123456789"
        );
        let argv = std::fs::read_to_string(&args).expect("args");
        assert_eq!(
            argv,
            "store\n--label=savvagent-runner\nservice\nsavvagent-runner\nkind\noauth-refresh-token\n"
        );
        assert!(!argv.contains(secret.expose()));
    }

    #[test]
    fn a_failing_store_is_an_error_without_the_secret() {
        let secret = Secret::new("refresh-token-0123456789");
        let err = super::keyring_store_with("/bin/false", "oauth-refresh-token", &secret, &|| None)
            .expect_err("fails");
        assert!(!err.to_string().contains(secret.expose()), "{err}");
        // Without a known cause, the error still points at the command.
        assert!(
            err.to_string().contains("savvagent-runner keyring"),
            "{err}"
        );
    }

    /// A keyring with no default collection, or a locked one no prompter can unlock, is named as
    /// the cause of a failed store or lookup, with the command that fixes it (RUN-62 AC-4).
    #[test]
    fn a_failed_keyring_access_names_the_cause_and_the_command() {
        use crate::secret_service::{LOGIN_PATH, State, diagnosis};
        let secret = Secret::new("refresh-token-0123456789");
        for state in [
            State::NoDefault,
            State::Default {
                path: LOGIN_PATH.into(),
                locked: true,
            },
        ] {
            let cause = diagnosis(&state).expect("a cause");
            let diagnose = || diagnosis(&state);
            let stored =
                super::keyring_store_with("/bin/false", "github-token", &secret, &diagnose)
                    .expect_err("fails");
            let looked = super::keyring_lookup_with("/bin/false", "github-token", &diagnose)
                .expect_err("a lookup in a keyring that cannot answer is an error");
            for err in [stored, looked] {
                let text = err.to_string();
                assert!(text.contains(&cause), "{text}");
                assert!(text.contains("savvagent-runner keyring"), "{text}");
            }
        }
        // An unlocked keyring without the entry is a missing entry, not an error.
        let unlocked = State::Default {
            path: LOGIN_PATH.into(),
            locked: false,
        };
        assert!(
            super::keyring_lookup_with("/bin/false", "github-token", &|| diagnosis(&unlocked))
                .expect("ok")
                .is_none()
        );
    }
}
