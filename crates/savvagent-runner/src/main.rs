//! `savvagent-runner`: takes Savvagent Tracker jobs and runs a headless coding agent on each one
//! in a sandbox, with the protocol, verification and done decision owned by code.
//!
//! `init` sets a host up from inside a repository's checkout (RUN-34); `login` signs the runner
//! in to Savvagent with OAuth, once per host; `run` takes jobs from Savvagent until SIGINT or
//! SIGTERM (see the README's "Running the runner"); `status`, `show <job>` and `logs <job>` read
//! the run store, so they work while it runs. `version` prints the version and the commit the
//! binary was built from, and with `--check` whether that commit is behind savvagent/runner `main`
//! (RUN-58). `keyring` creates or unlocks the login keyring on a host with no desktop (RUN-62).

mod checkout;
mod commands;
mod host_config;
mod init;
mod keyring;
mod log;
mod login;
mod run;
mod update_check;

use std::io::{self, IsTerminal as _, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{CommandFactory, Parser, Subcommand};
use savvagent_run_store::RunStore;
use time::OffsetDateTime;

use commands::CommandError;

/// Runs a headless coding agent on Savvagent Tracker jobs, one sandbox per job.
#[derive(Debug, Parser)]
#[command(name = "savvagent-runner", version = savvagent_runner_mcp::VERSION, about, long_about = None)]
struct Cli {
    /// The run store directory. Default: $XDG_DATA_HOME/savvagent-runner/runs, else
    /// ~/.local/share/savvagent-runner/runs.
    #[arg(long, global = true, value_name = "DIR")]
    runs_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// One line per job: issue, phase, elapsed time, retries and cost.
    Status,
    /// A job's phase timeline and detector hits.
    Show {
        /// The job id, for example job-42.
        job: String,
    },
    /// A job's raw events, as recorded.
    Logs {
        /// The job id, for example job-42.
        job: String,
    },
    /// Set this host up for the repository whose checkout this is run in: tools, commit identity,
    /// secrets, Savvagent sign-in, the runner's clone and the configuration, then check them.
    Init {
        /// The host configuration to write or add to. Default as for `run`.
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
        /// Sign in to Savvagent (when needed) by pasting the redirect URL, as `login --no-browser`.
        #[arg(long)]
        no_browser: bool,
        /// Copy the supported claude, mode 0755, to <DIR>/<version>/claude (a directory every
        /// user, so the slot's, can read) and set `claude` in the configuration to the copy. The
        /// original install is not changed. Without DIR: /opt/savvagent-runner/claude. Found
        /// afresh on every run, so rerun it after an upgrade. Refused when any directory from /
        /// down is a symlink, owned by another user than yours or root, or group- or
        /// world-writable without the sticky bit.
        #[arg(long, value_name = "DIR", num_args = 0..=1, default_missing_value = init::DEFAULT_CLAUDE_DIR)]
        claude_dir: Option<PathBuf>,
    },
    /// Sign the runner in to Savvagent (OAuth, in the browser): once per host.
    Login {
        /// The host configuration (its `endpoint` is signed in to). Default as for `run`.
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
        /// Print the sign-in URL and read the redirect URL pasted back, instead of opening a
        /// browser (the default when there is no display).
        #[arg(long)]
        no_browser: bool,
    },
    /// Create the login keyring when there is none, or unlock it when it is locked, asking for
    /// its password on this terminal: for a host with no desktop, on first setup and after each
    /// reboot. Talks to the Secret Service already running on the session bus; it never starts a
    /// keyring daemon of its own.
    Keyring,
    /// Take jobs from Savvagent and work them until SIGINT or SIGTERM.
    Run {
        /// The host configuration. Default: $XDG_CONFIG_HOME/savvagent-runner/config.toml, else
        /// ~/.config/savvagent-runner/config.toml.
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
        /// Take jobs from every configured repository. Without it, `run` takes jobs only from the
        /// repository whose checkout (or runner clone) it is started in.
        #[arg(long)]
        all: bool,
    },
    /// Print the version and the commit this binary was built from.
    Version {
        /// Also ask GitHub whether that commit is behind savvagent/runner main. Exits 0 when it
        /// is not, 1 when it is, 2 when that cannot be told (offline, or a local build).
        #[arg(long)]
        check: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    // With no command there is nothing to run, so show the help rather than doing nothing.
    let Some(command) = cli.command else {
        return match Cli::command().print_help() {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("savvagent-runner: cannot print help: {err}");
                ExitCode::FAILURE
            }
        };
    };
    if let Command::Version { check } = command {
        return version(check);
    }
    if let Command::Init {
        config,
        no_browser,
        claude_dir,
    } = command
    {
        return match init::run(config, cli.runs_dir, no_browser, claude_dir) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!(
                    "savvagent-runner: {}",
                    commands::printable(&err.to_string())
                );
                ExitCode::FAILURE
            }
        };
    }
    if let Command::Keyring = command {
        return match keyring::run() {
            Ok(done) => {
                println!("savvagent-runner: {done}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!(
                    "savvagent-runner: {}",
                    commands::printable(&err.to_string())
                );
                ExitCode::FAILURE
            }
        };
    }
    if let Command::Login { config, no_browser } = command {
        return match login::run(config, cli.runs_dir, no_browser) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!(
                    "savvagent-runner: {}",
                    commands::printable(&err.to_string())
                );
                ExitCode::FAILURE
            }
        };
    }
    if let Command::Run { config, all } = command {
        return match run::run(config, cli.runs_dir, all) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!(
                    "savvagent-runner: {}",
                    commands::printable(&err.to_string())
                );
                ExitCode::FAILURE
            }
        };
    }
    match run(cli.runs_dir, command) {
        Ok(()) => ExitCode::SUCCESS,
        // `savvagent-runner logs <job> | head` closing the pipe early is not an error.
        Err(CommandError::Io(err)) if err.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(err) => {
            // An error can carry text from the store (a path, a reason): escape it like output.
            eprintln!(
                "savvagent-runner: {}",
                commands::printable(&err.to_string())
            );
            ExitCode::FAILURE
        }
    }
}

/// `version [--check]`: reads no configuration, store or secret; only `--check` touches the
/// network, with one request bounded by [`update_check::TIMEOUT`].
fn version(check: bool) -> ExitCode {
    println!("savvagent-runner {}", savvagent_runner_mcp::VERSION);
    println!(
        "commit  {}",
        savvagent_runner_mcp::BUILD_COMMIT.unwrap_or("unknown (built outside a git checkout)")
    );
    if !check {
        return ExitCode::SUCCESS;
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("savvagent-runner: cannot start an async runtime: {err}");
            return ExitCode::from(2);
        }
    };
    let mut out = io::stdout().lock();
    match runtime.block_on(update_check::report(
        update_check::GITHUB_API,
        savvagent_runner_mcp::BUILD_COMMIT,
        update_check::TIMEOUT,
        &mut out,
    )) {
        Ok(code) => ExitCode::from(code),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => ExitCode::from(2),
        Err(err) => {
            eprintln!("savvagent-runner: cannot write the status: {err}");
            ExitCode::from(2)
        }
    }
}

fn run(runs_dir: Option<PathBuf>, command: Command) -> Result<(), CommandError> {
    let root = match runs_dir {
        Some(dir) => dir,
        None => RunStore::default_root()?,
    };
    let store = RunStore::open(root);
    let now = OffsetDateTime::now_utc();
    let to_terminal = io::stdout().is_terminal();
    let mut out = io::stdout().lock();
    match command {
        Command::Status => commands::status(&store, now, &mut out)?,
        Command::Show { job } => commands::show(&store, &job, now, &mut out)?,
        Command::Logs { job } => commands::logs(&store, &job, to_terminal, &mut out)?,
        // `main` handles `run` before this: it needs no store opened here and an async runtime.
        Command::Run { .. }
        | Command::Login { .. }
        | Command::Init { .. }
        | Command::Keyring
        | Command::Version { .. } => {
            unreachable!("run, login, init, keyring and version are dispatched in main")
        }
    }
    out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Cli;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    /// `init --claude-dir` alone takes the documented default; with a value, the operator's.
    #[test]
    fn init_claude_dir_defaults_to_the_documented_directory() {
        use clap::Parser as _;
        let dir = |args: &[&str]| match Cli::try_parse_from(args).expect("parses").command {
            Some(super::Command::Init { claude_dir, .. }) => claude_dir,
            other => panic!("{other:?}"),
        };
        assert_eq!(dir(&["savvagent-runner", "init"]), None);
        assert_eq!(
            dir(&["savvagent-runner", "init", "--claude-dir"]),
            Some(std::path::PathBuf::from("/opt/savvagent-runner/claude"))
        );
        assert_eq!(
            dir(&["savvagent-runner", "init", "--claude-dir", "/srv/claude"]),
            Some(std::path::PathBuf::from("/srv/claude"))
        );
    }
}
