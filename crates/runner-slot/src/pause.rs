//! Repository pauses: a prepare failure that is the repository's or the host's, not the job's
//! (no or an invalid `runner.toml` on trunk, a failing bootstrap, a red baseline, the sandbox or
//! toolchain setup, a trunk that cannot be fetched), would fail every job of the repository the
//! same way. The job is handed back instead (`repend_job`), and no slot claims from that
//! repository again until its trunk moves or a back-off passes.
//!
//! The back-off starts at [`PAUSE_INITIAL`] and doubles with each pause in a row, up to
//! [`PAUSE_MAX`]; a job of the repository that gets past prepare resets it. While a repository
//! is paused, the runner fetches its trunk every [`TRUNK_POLL`]: a new commit lifts the pause at
//! once, so a fix on trunk is picked up without waiting the back-off out. At most one job is
//! claimed and handed back per pause, however many slots there are (a few more only when slots
//! claimed at the same moment, before the first failure was seen).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use savvagent_runner_mcp::Dispatcher;
use savvagent_runner_prepare::PrepareError;
use tokio::time::Instant;

/// The first pause of a repository.
pub const PAUSE_INITIAL: Duration = Duration::from_secs(15 * 60);
/// The longest pause.
pub const PAUSE_MAX: Duration = Duration::from_secs(4 * 60 * 60);
/// How often a paused repository's trunk is fetched to see whether it moved.
pub const TRUNK_POLL: Duration = Duration::from_secs(5 * 60);

/// Why a repository is paused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PauseCause {
    /// `.savvagent/runner.toml` is missing or invalid at the base commit.
    Config,
    /// A bootstrap command failed on the base commit.
    Bootstrap,
    /// The quick gate is red on the base commit beyond `gate.baseline_red_limit`.
    BaselineRed,
    /// The sandbox or the toolchain it is given could not be set up, or its baseline JUnit file
    /// is unusable.
    Sandbox,
    /// The trunk could not be fetched.
    Fetch,
}

impl PauseCause {
    /// The cause's name, for the log.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Config => "runner.toml missing or invalid",
            Self::Bootstrap => "bootstrap failed",
            Self::BaselineRed => "baseline red",
            Self::Sandbox => "sandbox setup failed",
            Self::Fetch => "trunk fetch failed",
        }
    }

    /// The reason on the phase note of a job handed back for it: the runner's own words.
    pub(crate) fn note(self) -> &'static str {
        match self {
            Self::Config => {
                "runner.toml on trunk is missing or invalid; the job is handed back and the repository paused"
            }
            Self::Bootstrap => {
                "the bootstrap failed on trunk; the job is handed back and the repository paused"
            }
            Self::BaselineRed => "main is red; the job is handed back and the repository paused",
            Self::Sandbox => {
                "the sandbox could not be set up; the job is handed back and the repository paused"
            }
            Self::Fetch => {
                "the trunk could not be fetched; the job is handed back and the repository paused"
            }
        }
    }

    /// The cause of a prepare failure that is the repository's or the host's, none for one that
    /// is the job's own (its branch name, the run record, a worktree path) or not clearly
    /// either (a git step other than the fetch).
    pub fn of(err: &PrepareError) -> Option<Self> {
        match err {
            PrepareError::CleanupFailed { error, .. } => Self::of(error),
            PrepareError::Config(_) => Some(Self::Config),
            PrepareError::Bootstrap { .. } => Some(Self::Bootstrap),
            PrepareError::BaselineRed { .. } => Some(Self::BaselineRed),
            PrepareError::Sandbox(_) | PrepareError::SandboxStart | PrepareError::Junit { .. } => {
                Some(Self::Sandbox)
            }
            PrepareError::Git {
                action: "fetch", ..
            } => Some(Self::Fetch),
            PrepareError::Git { .. }
            | PrepareError::InvalidInput { .. }
            | PrepareError::Store(_)
            | PrepareError::Io { .. } => None,
        }
    }
}

impl std::fmt::Display for PauseCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One repository's pause.
#[derive(Debug, Clone)]
struct Pause {
    /// The trunk commit it failed on, when it is known.
    base: Option<String>,
    /// Pauses in a row so far, less one: the back-off is `PAUSE_INITIAL << level`.
    level: u32,
    /// When it runs out.
    until: Instant,
    /// False once the trunk moved: the back-off level is kept for the next pause.
    active: bool,
}

/// Every repository's pause. The dispatcher is what slots claim through, so each change here is
/// passed on to it ([`Dispatcher::pause_repo`], [`Dispatcher::resume_repo`]).
#[derive(Debug, Default)]
pub(crate) struct RepoPauses {
    pauses: Mutex<HashMap<String, Pause>>,
}

impl RepoPauses {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Pause>> {
        self.pauses.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Pauses `repo` after a failure on trunk commit `base`. Returns the back-off when this
    /// starts a pause, none when the repository is already paused on the same commit (another
    /// slot's job failed the same way: one pause, and one log line, for both).
    pub(crate) fn pause(
        &self,
        dispatcher: &Dispatcher,
        repo: &str,
        base: Option<&str>,
    ) -> Option<Duration> {
        let now = Instant::now();
        let mut pauses = self.lock();
        let level = match pauses.get(repo) {
            Some(p) if p.active && p.until > now && p.base.as_deref() == base => return None,
            Some(p) => p.level.saturating_add(1),
            None => 0,
        };
        let backoff = backoff(level);
        let until = now + backoff;
        pauses.insert(
            repo.to_owned(),
            Pause {
                base: base.map(str::to_owned),
                level,
                until,
                active: true,
            },
        );
        dispatcher.pause_repo(repo, until);
        Some(backoff)
    }

    /// A job of `repo` got past prepare: the repository works, so its back-off starts over.
    pub(crate) fn clear(&self, dispatcher: &Dispatcher, repo: &str) {
        if self.lock().remove(repo).is_some() {
            dispatcher.resume_repo(repo);
        }
    }

    /// The repositories paused now, with the trunk commit each failed on.
    pub(crate) fn paused(&self) -> Vec<(String, Option<String>)> {
        let now = Instant::now();
        self.lock()
            .iter()
            .filter(|(_, p)| p.active && p.until > now)
            .map(|(repo, p)| (repo.clone(), p.base.clone()))
            .collect()
    }

    /// `repo`'s trunk is now at `head`: when that is not the commit its pause is for, the pause
    /// is lifted. True when it was.
    pub(crate) fn trunk_at(&self, dispatcher: &Dispatcher, repo: &str, head: &str) -> bool {
        let mut pauses = self.lock();
        let Some(pause) = pauses.get_mut(repo) else {
            return false;
        };
        if !pause.active || pause.base.as_deref() == Some(head) {
            return false;
        }
        pause.active = false;
        dispatcher.resume_repo(repo);
        true
    }
}

/// The back-off of the `level`th pause in a row (from 0).
fn backoff(level: u32) -> Duration {
    let factor = 1u32.checked_shl(level.min(16)).unwrap_or(u32::MAX);
    PAUSE_INITIAL.saturating_mul(factor).min(PAUSE_MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_back_off_doubles_up_to_its_cap() {
        assert_eq!(backoff(0), PAUSE_INITIAL);
        assert_eq!(backoff(1), PAUSE_INITIAL * 2);
        assert_eq!(backoff(2), PAUSE_INITIAL * 4);
        assert_eq!(backoff(4), PAUSE_MAX);
        assert_eq!(backoff(u32::MAX), PAUSE_MAX);
    }

    #[test]
    fn repository_failures_pause_and_job_failures_do_not() {
        let config = PrepareError::Config("x".to_owned());
        assert_eq!(PauseCause::of(&config), Some(PauseCause::Config));
        let red = PrepareError::BaselineRed {
            base: "a".repeat(40),
            limit: 0,
            failures: Default::default(),
        };
        assert_eq!(PauseCause::of(&red), Some(PauseCause::BaselineRed));
        let boot = PrepareError::Bootstrap {
            index: 0,
            status: "exit 1".to_owned(),
        };
        assert_eq!(PauseCause::of(&boot), Some(PauseCause::Bootstrap));
        assert_eq!(
            PauseCause::of(&PrepareError::SandboxStart),
            Some(PauseCause::Sandbox)
        );
        let fetch = PrepareError::Git {
            action: "fetch",
            detail: String::new(),
        };
        assert_eq!(PauseCause::of(&fetch), Some(PauseCause::Fetch));
        let wrapped = PrepareError::CleanupFailed {
            error: Box::new(boot),
            cleanup: Box::new(PrepareError::SandboxStart),
            worktree: "/w".into(),
            branch: "b".to_owned(),
        };
        assert_eq!(PauseCause::of(&wrapped), Some(PauseCause::Bootstrap));

        let branch = PrepareError::InvalidInput {
            what: "branch name",
            reason: "already exists".to_owned(),
        };
        assert_eq!(PauseCause::of(&branch), None);
        let add = PrepareError::Git {
            action: "worktree add",
            detail: String::new(),
        };
        assert_eq!(PauseCause::of(&add), None);
    }
}
