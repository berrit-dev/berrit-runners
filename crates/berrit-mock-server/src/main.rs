//! CLI entrypoint for `berrit-mock-server`.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, PoisonError};

use anyhow::{Context as _, Result, bail};
use berrit_mock_server::{MockServerState, build_router};
use berrit_runner_core::crypto::RunnerPublicKeys;
use berrit_runner_core::protocol::{CacheScope, ServerUrl};
use clap::Parser;
use tokio::net::TcpListener;
use tracing::info;
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

#[derive(Debug, Parser)]
#[command(
    name = "berrit-mock-server",
    about = "Local mock Berrit server for NixOS VM integration tests"
)]
struct Args {
    /// Address and port to bind the HTTP server on.
    #[arg(long, default_value = "127.0.0.1:8080")]
    listen: SocketAddr,

    /// Base URL advertised in dispatched `Job.remote` fields (defaults to `http://<listen>`).
    #[arg(long)]
    base_url: Option<ServerUrl>,

    /// Directory holding bare Git repositories served over Smart HTTP.
    #[arg(long)]
    git_root: PathBuf,

    /// Bare repositories `<org>/<repo>` to initialize with an initial commit on startup.
    #[arg(long = "seed-repo")]
    seed_repos: Vec<CacheScope>,

    /// Initial runners to register on startup, formatted as `<uuid>:<ml_pub_path>:<ed_pub_path>`.
    #[arg(long = "runner")]
    runners: Vec<String>,
}

fn parse_runner_spec(spec: &str) -> Result<(Uuid, PathBuf, PathBuf)> {
    let mut parts = spec.splitn(3, ':');
    let Some(id_str) = parts.next() else {
        bail!("invalid --runner spec {spec:?}: missing UUID");
    };
    let Some(ml_path) = parts.next() else {
        bail!("invalid --runner spec {spec:?}: missing ML-DSA public key path");
    };
    let Some(ed_path) = parts.next() else {
        bail!("invalid --runner spec {spec:?}: missing Ed25519 public key path");
    };
    let id = Uuid::parse_str(id_str)
        .with_context(|| format!("invalid UUID in --runner spec {spec:?}"))?;
    if ml_path.is_empty() || ed_path.is_empty() {
        bail!("invalid --runner spec {spec:?}: key paths must not be empty");
    }
    Ok((id, PathBuf::from(ml_path), PathBuf::from(ed_path)))
}

#[tokio::main]
async fn main() -> Result<()> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .compact()
        .try_init();

    let args = Args::parse();
    let listener = TcpListener::bind(args.listen)
        .await
        .with_context(|| format!("failed to bind mock server on {}", args.listen))?;
    let bound_addr = listener.local_addr()?;

    let base_url = match args.base_url {
        Some(url) => url,
        None => format!("http://{bound_addr}")
            .parse::<ServerUrl>()
            .context("failed to construct default base URL")?,
    };

    let state = MockServerState::new(base_url.clone(), args.git_root)?;
    {
        let mut guard = state.lock().unwrap_or_else(PoisonError::into_inner);
        for scope in &args.seed_repos {
            guard.seed_repo(scope)?;
        }
        for spec in &args.runners {
            let (id, ml_path, ed_path) = parse_runner_spec(spec)?;
            let ml_pem = fs::read_to_string(&ml_path)
                .with_context(|| format!("failed to read {}", ml_path.display()))?;
            let ed_pem = fs::read_to_string(&ed_path)
                .with_context(|| format!("failed to read {}", ed_path.display()))?;
            let pub_keys = RunnerPublicKeys::from_pems(&ml_pem, &ed_pem)
                .with_context(|| format!("failed to parse public keys for runner {id}"))?;
            guard.register_runner(id, pub_keys);
        }
    }

    info!(listen = %bound_addr, base_url = %base_url, "berrit-mock-server listening");
    let router = build_router(Arc::clone(&state));
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("mock server failed")?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            let _ = sigterm.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_runner_spec_parses_valid_and_rejects_malformed() {
        let (id, ml, ed) = parse_runner_spec(
            "0193b4c8-7f2e-7a51-9c3d-5e6f70819201:/run/secrets/ml.pub:/run/secrets/ed.pub",
        )
        .unwrap();
        assert_eq!(
            id,
            Uuid::parse_str("0193b4c8-7f2e-7a51-9c3d-5e6f70819201").unwrap()
        );
        assert_eq!(ml, PathBuf::from("/run/secrets/ml.pub"));
        assert_eq!(ed, PathBuf::from("/run/secrets/ed.pub"));

        assert!(parse_runner_spec("not-a-uuid:/a:/b").is_err());
        assert!(parse_runner_spec("0193b4c8-7f2e-7a51-9c3d-5e6f70819201:/a").is_err());
        assert!(parse_runner_spec("0193b4c8-7f2e-7a51-9c3d-5e6f70819201::/b").is_err());
    }
}
