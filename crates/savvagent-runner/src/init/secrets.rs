//! The two secrets `init` can put in the keyring (RUN-34 AC-3): the GitHub token, taken from
//! `gh auth token` when the keyring has none, and the Anthropic API key, read from a prompt with
//! echo off when neither the keyring nor `ANTHROPIC_API_KEY` has one. A secret only ever travels
//! through a pipe (gh's stdout, `secret-tool`'s stdin) or the terminal; it is registered with the
//! run store's redactor before anything else is done with it, and never printed.

use std::io::{self, BufRead as _, IsTerminal as _, Read as _};
use std::os::fd::AsFd as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use savvagent_runner_agent::ApiKey;
use savvagent_runner_mcp::Secret;
use savvagent_runner_mcp::auth::{self, ANTHROPIC_KEY_KIND, GITHUB_TOKEN_KIND};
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
        .env("GH_NO_UPDATE_NOTIFIER", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for name in GH_ENV_PASSED {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command
}

/// The token gh is signed in to github.com with, from its stdout. The error never carries it.
pub fn gh_token(gh: &Path) -> Result<Secret, String> {
    let mut child = gh_command(gh)
        .spawn()
        .map_err(|err| format!("cannot run {}: {err}", gh.display()))?;
    let reader = child.stdout.take().map(|out| {
        std::thread::spawn(move || {
            let mut text = String::new();
            out.take(MAX_TOKEN).read_to_string(&mut text).map(|_| text)
        })
    });
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() >= GH_TIMEOUT => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "`gh auth token` did not answer within {}s (is the keyring locked?)",
                    GH_TIMEOUT.as_secs()
                ));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(err) => return Err(err.to_string()),
        }
    };
    let text = match reader.map(std::thread::JoinHandle::join) {
        Some(Ok(Ok(text))) => text,
        _ => String::new(),
    };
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
         {GITHUB_TOKEN_KIND})"
    ))
}

/// The Anthropic API key: kept when the keyring has one; left where it is when only
/// `ANTHROPIC_API_KEY` is set (`env_set`); else read with `prompt` (`None`: no terminal to ask
/// on) and stored.
pub fn ensure_anthropic_key(
    keyring: &dyn Keyring,
    sink: &SecretSink,
    env_set: bool,
    prompt: impl FnOnce() -> io::Result<Option<String>>,
) -> Result<String, Problem> {
    if keyring.has(ANTHROPIC_KEY_KIND).map_err(keyring_problem)? {
        return Ok("Anthropic API key: already in the keyring".to_owned());
    }
    if env_set {
        return Ok(format!(
            "Anthropic API key: ANTHROPIC_API_KEY is set, so `run` reads it there (the keyring \
             keeps it out of the process environment: `secret-tool store \
             --label=savvagent-runner service savvagent-runner kind {ANTHROPIC_KEY_KIND}`)"
        ));
    }
    let manual = format!(
        "store it with `secret-tool store --label=savvagent-runner service savvagent-runner kind \
         {ANTHROPIC_KEY_KIND}` (it prompts for the value), or run `savvagent-runner init` in a \
         terminal"
    );
    let typed = prompt()
        .map_err(|err| Problem {
            what: format!("cannot read the Anthropic API key: {err}"),
            fix: manual.clone(),
        })?
        .ok_or_else(|| Problem {
            what: "no Anthropic API key, and no terminal to ask for one on".to_owned(),
            fix: manual.clone(),
        })?;
    let key = Secret::new(typed.trim());
    if ApiKey::new(key.expose()).is_err() {
        return Err(Problem {
            what: "the Anthropic API key entered is empty or has control characters".to_owned(),
            fix: manual,
        });
    }
    guard(sink, "Anthropic API key", &key)?;
    keyring
        .store(ANTHROPIC_KEY_KIND, &key)
        .map_err(keyring_problem)?;
    Ok(format!(
        "Anthropic API key: stored in the keyring (service savvagent-runner kind \
         {ANTHROPIC_KEY_KIND})"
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
/// not a terminal: init never reads a secret from a pipe it did not ask for.
pub fn prompt_hidden(label: &str) -> io::Result<Option<String>> {
    let stdin = io::stdin();
    if !stdin.is_terminal() {
        return Ok(None);
    }
    let saved = rustix::termios::tcgetattr(stdin.as_fd()).map_err(io::Error::from)?;
    let mut quiet = saved.clone();
    quiet.local_modes.remove(rustix::termios::LocalModes::ECHO);
    rustix::termios::tcsetattr(stdin.as_fd(), rustix::termios::OptionalActions::Now, &quiet)
        .map_err(io::Error::from)?;
    let _restore = EchoOff { saved };
    eprint!("{label} (input hidden): ");
    let mut line = String::new();
    stdin.lock().take(MAX_TOKEN).read_line(&mut line)?;
    eprintln!();
    Ok(Some(line))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Default)]
    struct Fake {
        stored: RefCell<Vec<(String, String)>>,
        present: Vec<&'static str>,
        locked: bool,
    }

    impl Keyring for Fake {
        fn has(&self, kind: &str) -> Result<bool, String> {
            if self.locked {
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

    /// RUN-34 AC-3: the key is prompted for only when missing everywhere.
    #[test]
    fn the_anthropic_key_is_prompted_for_only_when_missing() {
        let (sink, seen) = sink();
        let keyring = Fake {
            present: vec![ANTHROPIC_KEY_KIND],
            ..Fake::default()
        };
        let done = ensure_anthropic_key(&keyring, &sink, false, || panic!("not prompted"))
            .expect("present");
        assert!(done.contains("already in the keyring"), "{done}");

        let empty = Fake::default();
        let done =
            ensure_anthropic_key(&empty, &sink, true, || panic!("not prompted")).expect("env");
        assert!(done.contains("ANTHROPIC_API_KEY is set"), "{done}");
        assert!(empty.stored.borrow().is_empty());

        let done = ensure_anthropic_key(&empty, &sink, false, || {
            Ok(Some("sk-ant-fake-key-0123456789\n".into()))
        })
        .expect("prompted");
        assert!(!done.contains("sk-ant"), "{done}");
        assert_eq!(
            empty.stored.borrow().as_slice(),
            [(
                ANTHROPIC_KEY_KIND.to_owned(),
                "sk-ant-fake-key-0123456789".to_owned()
            )]
        );
        assert!(
            seen.lock()
                .expect("lock")
                .contains(&"sk-ant-fake-key-0123456789".to_owned())
        );

        let none = Fake::default();
        let err = ensure_anthropic_key(&none, &sink, false, || Ok(None)).expect_err("no tty");
        assert!(err.fix.contains("secret-tool store"), "{}", err.fix);
        let err = ensure_anthropic_key(&none, &sink, false, || Ok(Some("  \n".into())))
            .expect_err("blank");
        assert!(err.what.contains("empty"), "{}", err.what);
        assert!(none.stored.borrow().is_empty());
    }

    #[test]
    fn gh_is_asked_with_a_bare_environment_and_its_token_read_from_stdout() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let env_out = tmp.path().join("env");
        let gh = tmp.path().join("gh");
        std::fs::write(
            &gh,
            format!(
                "#!/bin/sh\n[ \"$*\" = \"auth token --hostname github.com\" ] || exit 2\n\
                 env > '{}'\necho fake-gh-token-0123456789\n",
                env_out.display()
            ),
        )
        .expect("write");
        std::fs::set_permissions(&gh, std::fs::Permissions::from_mode(0o755)).expect("chmod");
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

        std::fs::write(&gh, "#!/bin/sh\necho 'not logged in' >&2\nexit 1\n").expect("write");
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
