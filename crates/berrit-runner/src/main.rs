//! Berrit CI runner binary.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use berrit_runner_core::RunnerName;
use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(name = "berrit-runner", version, about = "Berrit CI runner")]
struct Cli {
    /// Optional runner name validated against berrit-runner-core naming rules.
    #[arg(long)]
    name: Option<RunnerName>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Print runner version information.
    Version,
}

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Some(Command::Version) | None => {
            if let Some(name) = cli.name {
                println!("berrit-runner {} ({name})", env!("CARGO_PKG_VERSION"));
            } else {
                println!("berrit-runner {}", env!("CARGO_PKG_VERSION"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::error::ErrorKind;

    use super::*;

    #[test]
    fn cli_accepts_and_trims_valid_runner_name() {
        let cli = Cli::try_parse_from(["berrit-runner", "--name", "  venus-01  "]).unwrap();
        assert_eq!(cli.name.as_ref().map(RunnerName::as_str), Some("venus-01"));
    }

    #[test]
    fn cli_rejects_invalid_runner_name() {
        for bad in ["", "   ", "bad\nname"] {
            let err = Cli::try_parse_from(["berrit-runner", "--name", bad]).unwrap_err();
            assert_eq!(
                err.kind(),
                ErrorKind::ValueValidation,
                "expected RunnerName validation error for {bad:?}, got {err}"
            );
        }
    }
}
