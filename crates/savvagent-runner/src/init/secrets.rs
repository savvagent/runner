//! The two secrets `init` can put in the keyring (RUN-34 AC-3): the GitHub token, taken from
//! `gh auth token` when the keyring has none, and the model credential, read from a prompt with
//! echo off when neither an Anthropic API key nor a Claude subscription token (RUN-35, RUN-41)
//! is in the environment or the keyring. A secret only ever travels through a pipe (gh's stdout,
//! `secret-tool`'s stdin) or the terminal; it is registered with the run store's redactor before
//! anything else is done with it, and never printed.

use std::io::{self, BufRead as _, IsTerminal as _, Read as _};
use std::os::fd::AsFd as _;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use savvagent_runner_agent::{ApiKey, OAuthToken};
use savvagent_runner_mcp::Secret;
use savvagent_runner_mcp::auth::{
    self, ANTHROPIC_KEY_ENV, ANTHROPIC_KEY_KIND, CLAUDE_OAUTH_TOKEN_ENV, CLAUDE_OAUTH_TOKEN_KIND,
    GITHUB_TOKEN_KIND,
};
use savvagent_runner_mcp::oauth::SecretSink;

use super::Problem;

/// How long `gh auth token` may take (a locked keyring can prompt, or hang).
const GH_TIMEOUT: Duration = Duration::from_secs(30);
/// The most of gh's output read: a token is short.
const MAX_TOKEN: u64 = 4096;
/// The only variables gh gets: where its configuration and the keyring are. Not `GH_TOKEN` or
/// `GITHUB_TOKEN`: init wants the operator's stored login, not a variable that happens to be set.
const GH_ENV_PASSED: [&str; 5] = [
    "HOME",
    "XDG_CONFIG_HOME",
    "GH_CONFIG_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
    "XDG_RUNTIME_DIR",
];

/// The keyring as init uses it.
pub trait Keyring {
    /// Whether an entry `kind` is stored.
    fn has(&self, kind: &str) -> Result<bool, String>;
    /// Stores `secret` as entry `kind`.
    fn store(&self, kind: &str, secret: &Secret) -> Result<(), String>;
}

/// The desktop keyring, through `secret-tool`.
pub struct SystemKeyring;

impl Keyring for SystemKeyring {
    fn has(&self, kind: &str) -> Result<bool, String> {
        auth::keyring_has(kind).map_err(|e| e.to_string())
    }

    fn store(&self, kind: &str, secret: &Secret) -> Result<(), String> {
        auth::keyring_store(kind, secret).map_err(|e| e.to_string())
    }
}

/// `gh auth token --hostname github.com` with an environment built from [`GH_ENV_PASSED`] and a
/// fixed `PATH`.
fn gh_command(gh: &Path) -> Command {
    let mut command = Command::new(gh);
    command
        .args(["auth", "token", "--hostname", "github.com"])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("GH_NO_UPDATE_NOTIFIER", "1");
    for name in GH_ENV_PASSED {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command
}

/// The token gh is signed in to github.com with, from its stdout. The error never carries it.
pub fn gh_token(gh: &Path) -> Result<Secret, String> {
    let (status, text) = super::run_capped(gh_command(gh), GH_TIMEOUT, MAX_TOKEN)?;
    let token = text.trim();
    if !status.success() || token.is_empty() || token.chars().any(char::is_whitespace) {
        return Err("`gh auth token` gave no token: gh is not signed in to github.com".to_owned());
    }
    Ok(Secret::new(token))
}

/// Registers `secret` with the redactor; one too short to be redacted is refused.
fn guard(sink: &SecretSink, what: &str, secret: &Secret) -> Result<(), Problem> {
    if sink(secret.expose()) {
        Ok(())
    } else {
        Err(Problem {
            what: format!("the {what} is too short to be a real one (it could not be redacted)"),
            fix: format!("check the {what}; nothing was stored"),
        })
    }
}

fn keyring_problem(why: String) -> Problem {
    Problem {
        what: format!("the keyring could not be used ({why})"),
        fix: "unlock the desktop keyring (secret-tool must answer within 10 seconds), then run \
              `savvagent-runner init` again"
            .to_owned(),
    }
}

/// The GitHub token: kept when the keyring has one; else `fetch`ed (`gh auth token`) and stored.
/// Returns what was done, for the report.
pub fn ensure_github_token(
    keyring: &dyn Keyring,
    sink: &SecretSink,
    fetch: impl FnOnce() -> Result<Secret, String>,
) -> Result<String, Problem> {
    if keyring.has(GITHUB_TOKEN_KIND).map_err(keyring_problem)? {
        return Ok("GitHub token: already in the keyring".to_owned());
    }
    let token = fetch().map_err(|why| Problem {
        what: why,
        fix: "sign gh in with `gh auth login`, then run `savvagent-runner init` again".to_owned(),
    })?;
    guard(sink, "GitHub token", &token)?;
    keyring
        .store(GITHUB_TOKEN_KIND, &token)
        .map_err(keyring_problem)?;
    Ok(format!(
        "GitHub token: stored gh's token in the keyring (service savvagent-runner kind \
         {GITHUB_TOKEN_KIND}). It is your own gh login, which usually reaches every repository \
         you can; to give the runner a fine-grained token for its repositories instead, store \
         one over it with `secret-tool store --label=savvagent-runner service savvagent-runner \
         kind {GITHUB_TOKEN_KIND}`"
    ))
}

/// Which model credentials the runner's environment sets (non-blank), as `run` would read them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ModelEnv {
    /// `ANTHROPIC_API_KEY`.
    pub api_key: bool,
    /// `CLAUDE_CODE_OAUTH_TOKEN`.
    pub oauth_token: bool,
}

impl ModelEnv {
    /// From the process environment.
    pub fn from_env() -> Self {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// From `lookup`, a variable's value by name. Blank counts as unset, as in `run`.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Self {
        let set = |name| lookup(name).is_some_and(|v| !v.trim().is_empty());
        Self {
            api_key: set(ANTHROPIC_KEY_ENV),
            oauth_token: set(CLAUDE_OAUTH_TOKEN_ENV),
        }
    }
}

/// What an Anthropic API key starts with.
const API_KEY_PREFIX: &str = "sk-ant-api";
/// What a subscription token from `claude setup-token` starts with.
const OAUTH_TOKEN_PREFIX: &str = "sk-ant-oat";

/// The prompt's label.
pub const MODEL_PROMPT: &str = "Anthropic API key or Claude subscription token";

/// The model credential `run` will use, found in `run`'s order (RUN-35): an API key in the
/// environment or the keyring, else a subscription token in the environment or the keyring,
/// each left where it is. With neither, one is read with `prompt` (`None`: no terminal to ask
/// on) and stored as what it is: a value starting [`API_KEY_PREFIX`] as an API key, one starting
/// [`OAUTH_TOKEN_PREFIX`] as a subscription token, after the check `run` applies to that kind.
/// Anything else (another Anthropic credential, a token for some other service, a value with a
/// space in it) is refused, so it never sits in the keyring under the wrong name. Returns what
/// was done, for the report.
pub fn ensure_model_credential(
    keyring: &dyn Keyring,
    sink: &SecretSink,
    env: ModelEnv,
    prompt: impl FnOnce() -> io::Result<Option<String>>,
) -> Result<String, Problem> {
    if env.api_key {
        return Ok(format!(
            "model credential: {ANTHROPIC_KEY_ENV} is set, so `run` uses that API key while the \
             variable is set where it runs (the keyring keeps it out of the process environment: \
             `secret-tool store --label=savvagent-runner service savvagent-runner kind \
             {ANTHROPIC_KEY_KIND}`)"
        ));
    }
    if keyring.has(ANTHROPIC_KEY_KIND).map_err(keyring_problem)? {
        return Ok("model credential: an Anthropic API key, already in the keyring".to_owned());
    }
    if env.oauth_token {
        return Ok(format!(
            "model credential: {CLAUDE_OAUTH_TOKEN_ENV} is set, so `run` uses that Claude \
             subscription token while the variable is set where it runs and no API key is \
             (the keyring keeps it out of the process environment: `secret-tool store \
             --label=savvagent-runner service savvagent-runner kind {CLAUDE_OAUTH_TOKEN_KIND}`); \
             a subscription has no spend cap"
        ));
    }
    if keyring
        .has(CLAUDE_OAUTH_TOKEN_KIND)
        .map_err(keyring_problem)?
    {
        return Ok(
            "model credential: a Claude subscription token, already in the keyring \
                   (`run` uses it while no API key is set); a subscription has no spend cap"
                .to_owned(),
        );
    }
    let manual = format!(
        "store an Anthropic API key with `secret-tool store --label=savvagent-runner service \
         savvagent-runner kind {ANTHROPIC_KEY_KIND}`, or a Claude subscription token from \
         `claude setup-token` with `secret-tool store --label=savvagent-runner service \
         savvagent-runner kind {CLAUDE_OAUTH_TOKEN_KIND}` (each prompts for the value), or run \
         `savvagent-runner init` in a terminal"
    );
    let typed = prompt()
        .map_err(|err| Problem {
            what: format!("cannot read the model credential: {err}"),
            fix: manual.clone(),
        })?
        .ok_or_else(|| Problem {
            what: "no Anthropic API key or Claude subscription token, and no terminal to ask \
                   for one on"
                .to_owned(),
            fix: manual.clone(),
        })?;
    let value = Secret::new(typed.trim());
    let exposed = value.expose();
    let no_space = !exposed.chars().any(char::is_whitespace);
    let (what, kind) =
        if exposed.starts_with(API_KEY_PREFIX) && no_space && ApiKey::new(exposed).is_ok() {
            ("Anthropic API key", ANTHROPIC_KEY_KIND)
        } else if exposed.starts_with(OAUTH_TOKEN_PREFIX) && OAuthToken::new(exposed).is_ok() {
            ("Claude subscription token", CLAUDE_OAUTH_TOKEN_KIND)
        } else {
            return Err(Problem {
                what: format!(
                    "what was entered is neither an Anthropic API key (it starts \
                 `{API_KEY_PREFIX}`) nor a Claude subscription token from `claude setup-token` \
                 (it starts `{OAUTH_TOKEN_PREFIX}`); nothing was stored"
                ),
                fix: manual,
            });
        };
    guard(sink, what, &value)?;
    keyring.store(kind, &value).map_err(keyring_problem)?;
    Ok(format!(
        "model credential: stored the {what} in the keyring (service savvagent-runner kind \
         {kind})"
    ))
}

/// Restores the terminal's settings when dropped, even on a panic.
struct EchoOff {
    saved: rustix::termios::Termios,
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        let _ = rustix::termios::tcsetattr(
            io::stdin().as_fd(),
            rustix::termios::OptionalActions::Now,
            &self.saved,
        );
    }
}

/// Asks for `label` on stderr and reads one line from stdin with echo off. `None` when stdin is
/// not a terminal: init never reads a secret from a pipe it did not ask for. Signals from the
/// keyboard are off while it reads (a Ctrl-C would kill init before the terminal's settings are
/// restored, leaving echo off): a Ctrl-C arrives as a character instead, and cancels the prompt.
pub fn prompt_hidden(label: &str) -> io::Result<Option<String>> {
    use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};
    let stdin = io::stdin();
    if !stdin.is_terminal() {
        return Ok(None);
    }
    let saved = tcgetattr(stdin.as_fd()).map_err(io::Error::from)?;
    let mut quiet = saved.clone();
    quiet
        .local_modes
        .remove(LocalModes::ECHO | LocalModes::ISIG);
    tcsetattr(stdin.as_fd(), OptionalActions::Now, &quiet).map_err(io::Error::from)?;
    let restore = EchoOff { saved };
    eprint!("{label} (input hidden, Ctrl-C cancels): ");
    let mut line = String::new();
    let read = stdin.lock().take(MAX_TOKEN).read_line(&mut line);
    drop(restore);
    eprintln!();
    read?;
    if line.contains('\u{3}') {
        return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
    }
    Ok(Some(line))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::sync::{Arc, Mutex};

    use super::*;

    /// Writes `text` to `path` as an executable script from a child process, so this process never
    /// holds a write descriptor to it. Another test thread's fork could inherit one, and the
    /// script's exec would then fail with ETXTBSY until that child execs (RUN-37).
    fn write_script(path: &Path, text: &str) {
        use std::io::Write as _;
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
            .arg(path)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .expect("sh");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(text.as_bytes())
            .expect("write the script");
        assert!(
            child.wait().expect("sh").success(),
            "wrote {}",
            path.display()
        );
    }

    #[derive(Default)]
    struct Fake {
        stored: RefCell<Vec<(String, String)>>,
        present: Vec<&'static str>,
        locked: bool,
        /// Fails only for this kind.
        locked_on: Option<&'static str>,
    }

    impl Keyring for Fake {
        fn has(&self, kind: &str) -> Result<bool, String> {
            if self.locked || self.locked_on == Some(kind) {
                return Err("secret-tool did not answer".into());
            }
            Ok(self.present.contains(&kind) || self.stored.borrow().iter().any(|(k, _)| k == kind))
        }
        fn store(&self, kind: &str, secret: &Secret) -> Result<(), String> {
            self.stored
                .borrow_mut()
                .push((kind.to_owned(), secret.expose().to_owned()));
            Ok(())
        }
    }

    fn sink() -> (SecretSink, Arc<Mutex<Vec<String>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s = Arc::clone(&seen);
        let sink: SecretSink = Arc::new(move |secret: &str| {
            s.lock().expect("lock").push(secret.to_owned());
            secret.len() >= 8
        });
        (sink, seen)
    }

    /// RUN-34 AC-3: gh's token is stored only when the keyring has none, registered first.
    #[test]
    fn the_github_token_comes_from_gh_only_when_the_keyring_has_none() {
        let (sink, seen) = sink();
        let keyring = Fake::default();
        let done = ensure_github_token(&keyring, &sink, || Ok(Secret::new("fake-gh-token-0123")))
            .expect("stored");
        assert!(done.contains("stored gh's token"), "{done}");
        assert!(!done.contains("fake-gh-token"), "{done}");
        assert_eq!(
            keyring.stored.borrow().as_slice(),
            [(
                GITHUB_TOKEN_KIND.to_owned(),
                "fake-gh-token-0123".to_owned()
            )]
        );
        assert_eq!(
            seen.lock().expect("lock").as_slice(),
            ["fake-gh-token-0123"]
        );

        let done =
            ensure_github_token(&keyring, &sink, || panic!("gh is not asked")).expect("present");
        assert!(done.contains("already in the keyring"), "{done}");

        let err = ensure_github_token(&Fake::default(), &sink, || {
            Err("`gh auth token` gave no token: gh is not signed in to github.com".into())
        })
        .expect_err("gh not signed in");
        assert!(err.fix.contains("gh auth login"), "{}", err.fix);

        let short = Fake::default();
        let err =
            ensure_github_token(&short, &sink, || Ok(Secret::new("short"))).expect_err("short");
        assert!(err.what.contains("too short"), "{}", err.what);
        assert!(short.stored.borrow().is_empty(), "nothing stored");

        let locked = Fake {
            locked: true,
            ..Fake::default()
        };
        let err = ensure_github_token(&locked, &sink, || panic!("not asked")).expect_err("locked");
        assert!(err.fix.contains("unlock"), "{}", err.fix);
    }

    fn env(api_key: bool, oauth_token: bool) -> ModelEnv {
        ModelEnv {
            api_key,
            oauth_token,
        }
    }

    #[test]
    fn the_environment_counts_only_non_blank_values() {
        let lookup = |vars: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                vars.iter()
                    .find(|(n, _)| *n == name)
                    .map(|(_, v)| (*v).to_owned())
            }
        };
        assert_eq!(ModelEnv::from_lookup(lookup(&[])), env(false, false));
        assert_eq!(
            ModelEnv::from_lookup(lookup(&[
                ("ANTHROPIC_API_KEY", " \n"),
                ("CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat01-x"),
            ])),
            env(false, true)
        );
        assert_eq!(
            ModelEnv::from_lookup(lookup(&[("ANTHROPIC_API_KEY", "sk-ant-api03-x")])),
            env(true, false)
        );
    }

    /// RUN-41 AC-2: an API key in the environment or the keyring wins, as in `run`, whether or
    /// not a subscription token is also there, and nothing is asked or stored. The environment
    /// is looked at first, as `run` reads it first.
    #[test]
    fn an_api_key_anywhere_is_kept_without_a_prompt() {
        let (sink, _) = sink();
        for present in [
            vec![ANTHROPIC_KEY_KIND],
            vec![ANTHROPIC_KEY_KIND, CLAUDE_OAUTH_TOKEN_KIND],
        ] {
            let keyring = Fake {
                present,
                ..Fake::default()
            };
            let done = ensure_model_credential(&keyring, &sink, env(false, true), || {
                panic!("not prompted")
            })
            .expect("present");
            assert!(done.contains("API key, already in the keyring"), "{done}");
            assert!(keyring.stored.borrow().is_empty());
        }
        // The variable wins over the keyring entry, and the keyring isn't even asked.
        let locked = Fake {
            locked: true,
            ..Fake::default()
        };
        let done =
            ensure_model_credential(&locked, &sink, env(true, true), || panic!("not prompted"))
                .expect("env");
        assert!(done.contains("ANTHROPIC_API_KEY is set"), "{done}");
        assert!(done.contains("where it runs"), "{done}");
    }

    /// RUN-41 AC-1: with no API key, a subscription token in the environment or the keyring is
    /// what `run` will use, and init says so without asking.
    #[test]
    fn a_subscription_token_is_kept_without_a_prompt() {
        let (sink, _) = sink();
        let keyring = Fake {
            present: vec![CLAUDE_OAUTH_TOKEN_KIND],
            ..Fake::default()
        };
        let done = ensure_model_credential(&keyring, &sink, env(false, false), || {
            panic!("not prompted")
        })
        .expect("keyring");
        assert!(
            done.contains("Claude subscription token, already in the keyring"),
            "{done}"
        );
        assert!(done.contains("no spend cap"), "{done}");
        let empty = Fake::default();
        let done =
            ensure_model_credential(&empty, &sink, env(false, true), || panic!("not prompted"))
                .expect("env");
        assert!(done.contains("CLAUDE_CODE_OAUTH_TOKEN is set"), "{done}");
        assert!(empty.stored.borrow().is_empty());
    }

    /// RUN-41 AC-3 and AC-4: with neither, what is typed is stored as what it is, registered
    /// with the redactor first and never echoed in the report.
    #[test]
    fn the_prompt_stores_a_key_or_a_subscription_token_as_what_it_is() {
        for (typed, kind) in [
            ("sk-ant-api03-fake-key-0123456789\n", ANTHROPIC_KEY_KIND),
            (
                "sk-ant-oat01-fake-token-0123456789\n",
                CLAUDE_OAUTH_TOKEN_KIND,
            ),
        ] {
            let (sink, seen) = sink();
            let keyring = Fake::default();
            let done = ensure_model_credential(&keyring, &sink, env(false, false), || {
                Ok(Some(typed.into()))
            })
            .expect("stored");
            let value = typed.trim();
            assert!(!done.contains("sk-ant"), "{done}");
            assert!(done.contains(kind), "{done}");
            assert_eq!(
                keyring.stored.borrow().as_slice(),
                [(kind.to_owned(), value.to_owned())]
            );
            assert_eq!(seen.lock().expect("lock").as_slice(), [value]);
        }
    }

    /// RUN-41 AC-3: no terminal, a failed read, and anything that is not recognisably an API key
    /// or a subscription token are refused, storing nothing; the fix names both ways to store
    /// a credential, and no error repeats what was typed.
    #[test]
    fn anything_else_stores_nothing_and_names_both_options() {
        let (sink, seen) = sink();
        let none = Fake::default();
        let err = ensure_model_credential(&none, &sink, env(false, false), || Ok(None))
            .expect_err("no tty");
        for needle in [
            "kind anthropic-api-key",
            "kind claude-oauth-token",
            "claude setup-token",
        ] {
            assert!(err.fix.contains(needle), "{needle}: {}", err.fix);
        }
        assert!(err.what.contains("no terminal"), "{}", err.what);
        let err = ensure_model_credential(&none, &sink, env(false, false), || {
            Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"))
        })
        .expect_err("cancelled");
        assert!(err.what.contains("cannot read"), "{}", err.what);
        for typed in [
            "  \n",
            "sk-ant-admin01-fake-admin-key-0123\n",
            "sk-ant-ort01-fake-refresh-token-0123\n",
            "ghp_fakegithubtoken0123456789\n",
            "sk-ant-api03 with a space\n",
            "sk-ant-oat01 with a space\n",
            "sk-ant-oat01-\u{201c}quoted\u{201d}\n",
        ] {
            let err =
                ensure_model_credential(&none, &sink, env(false, false), || Ok(Some(typed.into())))
                    .expect_err("refused");
            assert!(
                err.what.contains("nothing was stored"),
                "{typed:?}: {}",
                err.what
            );
            assert!(
                !err.what.contains(typed.trim()) || typed.trim().is_empty(),
                "{}",
                err.what
            );
        }
        assert!(none.stored.borrow().is_empty());
        assert!(seen.lock().expect("lock").is_empty(), "nothing registered");
    }

    /// A keyring that fails, at either lookup, is reported with how to unlock it.
    #[test]
    fn a_locked_keyring_is_reported_at_either_lookup() {
        let (sink, _) = sink();
        for keyring in [
            Fake {
                locked: true,
                ..Fake::default()
            },
            Fake {
                locked_on: Some(CLAUDE_OAUTH_TOKEN_KIND),
                ..Fake::default()
            },
        ] {
            let err =
                ensure_model_credential(&keyring, &sink, env(false, false), || panic!("not asked"))
                    .expect_err("locked");
            assert!(err.fix.contains("unlock"), "{}", err.fix);
        }
    }

    #[test]
    fn gh_is_asked_with_a_bare_environment_and_its_token_read_from_stdout() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let env_out = tmp.path().join("env");
        let gh = tmp.path().join("gh");
        write_script(
            &gh,
            &format!(
                "#!/bin/sh\n[ \"$*\" = \"auth token --hostname github.com\" ] || exit 2\n\
                 env > '{}'\necho fake-gh-token-0123456789\n",
                env_out.display()
            ),
        );
        let token = gh_token(&gh).expect("token");
        assert_eq!(token.expose(), "fake-gh-token-0123456789");
        let env = std::fs::read_to_string(&env_out).expect("env");
        for line in env.lines() {
            let name = line.split_once('=').map_or(line, |(n, _)| n);
            assert!(
                matches!(
                    name,
                    "PATH" | "GH_NO_UPDATE_NOTIFIER" | "PWD" | "SHLVL" | "_"
                ) || GH_ENV_PASSED.contains(&name),
                "{name} leaked into gh's environment"
            );
        }

        write_script(&gh, "#!/bin/sh\necho 'not logged in' >&2\nexit 1\n");
        let err = gh_token(&gh).expect_err("not signed in");
        assert!(err.contains("not signed in"), "{err}");
    }

    #[test]
    fn no_terminal_means_no_prompt() {
        // Without a terminal on stdin (CI, `cargo test` under a pipe) init never reads a secret
        // from it. With one (a developer's shell) the prompt would wait for input, so the
        // assertion holds only for the non-terminal case, which is what CI runs.
        if !io::stdin().is_terminal() {
            assert!(prompt_hidden("Anthropic API key").expect("ok").is_none());
        }
    }
}
