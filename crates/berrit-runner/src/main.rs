//! Berrit CI runner binary entrypoint.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use anyhow::{Context as _, Result, bail};
use berrit_runner::cli::{
    Cli, Command, execute_fingerprint, execute_keygen, format_fingerprint_output,
    format_keygen_output,
};
use berrit_runner::client::install_crypto_provider;
use berrit_runner::config::{ConfigOverrides, FileConfig, LogFormat, RunnerConfig};
use berrit_runner::daemon::{self, DaemonExit};
use clap::Parser as _;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<()> {
    install_crypto_provider();

    let cli = Cli::parse();
    match cli.command {
        Command::Version => {
            println!("berrit-runner {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Command::Keygen(args) => {
            let info = execute_keygen(&args)?;
            let rendered = format_keygen_output(&info, args.json)?;
            print!("{rendered}");
            if args.json {
                println!();
            }
            Ok(())
        }
        Command::Fingerprint(args) => {
            let info = execute_fingerprint(&args)?;
            let rendered = format_fingerprint_output(&info, args.json)?;
            println!("{rendered}");
            Ok(())
        }
        Command::Run(args) => {
            let file_cfg = args
                .config
                .as_deref()
                .map(FileConfig::from_file)
                .transpose()
                .context("failed to load runner config file")?;
            let config = RunnerConfig::resolve(file_cfg, ConfigOverrides::from(args))
                .context("invalid runner configuration")?;
            init_tracing(config.log_format);
            match daemon::run(config).await? {
                DaemonExit::Shutdown | DaemonExit::EphemeralCompleted => Ok(()),
                DaemonExit::ServerRemoved => {
                    bail!("runner rejected or removed by Berrit server")
                }
            }
        }
    }
}

fn init_tracing(format: LogFormat) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr);
    match format {
        LogFormat::Pretty => {
            let _ = builder.pretty().try_init();
        }
        LogFormat::Json => {
            let _ = builder.json().try_init();
        }
        LogFormat::Compact => {
            let _ = builder.compact().try_init();
        }
    }
}
