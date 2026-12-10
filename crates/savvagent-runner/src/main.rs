//! `savvagent-runner`: takes Savvagent Tracker jobs and runs a headless coding agent on each one
//! in a sandbox, with the protocol, verification and done decision owned by code.
//!
//! This is the bootstrap binary: it only prints its version and help.

use std::process::ExitCode;

use clap::{CommandFactory, Parser};

/// Runs a headless coding agent on Savvagent Tracker jobs, one sandbox per job.
#[derive(Debug, Parser)]
#[command(name = "savvagent-runner", version, about, long_about = None)]
struct Cli {}

fn main() -> ExitCode {
    // With no arguments there is nothing to run yet, so show the help rather than doing nothing.
    if std::env::args_os().len() <= 1 {
        return match Cli::command().print_help() {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("savvagent-runner: cannot print help: {err}");
                ExitCode::FAILURE
            }
        };
    }
    let _cli = Cli::parse();
    ExitCode::SUCCESS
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
