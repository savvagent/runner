//! `savvagent-runner keyring` (RUN-62): creates the login keyring when the keyring has no default
//! collection, and unlocks it when it is locked, through the Secret Service already running on
//! the session bus. For a host with no desktop, where no prompter can ask for the password: on
//! first setup, and after every reboot. The password is read from the terminal with echo off,
//! never from argv, the environment, a file or a pipe, and is never logged.

use savvagent_runner_mcp::Secret;
use savvagent_runner_mcp::secret_service::{self, KeyringError, Outcome};

use crate::init::secrets::prompt_hidden;

/// Reads one answer from the terminal. A stdin that is not a terminal is refused: the password is
/// never read from a pipe or a file.
fn ask_terminal(label: &str) -> Result<Secret, String> {
    match prompt_hidden(label) {
        Ok(Some(line)) => Ok(Secret::new(line)),
        Ok(None) => Err("the keyring password is read only from a terminal: run \
                         `savvagent-runner keyring` in one (ssh -t, say), not with stdin \
                         redirected"
            .to_owned()),
        Err(err) => Err(format!("cannot read the password: {err}")),
    }
}

/// What to tell the operator after `outcome`.
pub fn done(outcome: &Outcome) -> &'static str {
    match outcome {
        Outcome::Created => {
            "created the login keyring and made it the default; it is unlocked now. After a \
             reboot it starts locked: run `savvagent-runner keyring` again to unlock it"
        }
        Outcome::Unlocked => {
            "unlocked the login keyring. If the runner's service gave up meanwhile, start it \
             again: `systemctl --user restart savvagent-runner`"
        }
        Outcome::AlreadyUnlocked => "the login keyring is already unlocked; nothing to do",
    }
}

/// Creates or unlocks the keyring, asking the terminal for its password.
pub fn run() -> Result<&'static str, KeyringError> {
    let outcome = secret_service::create_or_unlock_session(&mut ask_terminal)?;
    Ok(done(&outcome))
}
