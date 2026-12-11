//! `savvagent-runner`: takes Savvagent Tracker jobs and runs a headless coding agent on each one
//! in a sandbox, with the protocol, verification and done decision owned by code.
//!
//! `init` sets a host up from inside a repository's checkout (RUN-34); `login` signs the runner
//! in to Savvagent with OAuth, once per host; `run` takes jobs from
//! Savvagent until SIGINT or SIGTERM (see the README's "Running the runner"); `status`, `show <job>` and `logs <job>` read the run store, so they work while it
//! runs.

mod checkout;
mod commands;
mod host_config;
mod init;
mod log;
mod login;
mod run;

use std::io::{self, IsTerminal as _, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{CommandFactory, Parser, Subcommand};
use savvagent_run_store::RunStore;
use time::OffsetDateTime;

use commands::CommandError;

/// Runs a headless coding agent on Savvagent Tracker jobs, one sandbox per job.
#[derive(Debug, Parser)]
#[command(name = "savvagent-runner", version, about, long_about = None)]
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
    if let Command::Init { config, no_browser } = command {
        return match init::run(config, cli.runs_dir, no_browser) {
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
        Command::Run { .. } | Command::Login { .. } | Command::Init { .. } => {
            unreachable!("run, login and init are dispatched in main")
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
}
