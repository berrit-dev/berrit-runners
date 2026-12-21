//! Typed HTTP client for Berrit's runner protocol and concurrency-safe [`SessionManager`].

use std::future::Future;
use std::sync::Once;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use berrit_runner_core::crypto::{Holder, RunnerKeypair};
use berrit_runner_core::protocol::{
    ErrorEnvelope, JobReport, JobState, JobStateResponse, Keep, NextResponse, ServerUrl,
    SessionAsk, SessionNonce, SessionProve, SessionToken, Timestamp,
};
use berrit_runner_core::state::{SessionAction, SessionState};
use reqwest::StatusCode;
use reqwest::header::{CONTENT_TYPE, RETRY_AFTER};
use reqwest::redirect::Policy;
use serde::de::DeserializeOwned;
use thiserror::Error;
use tokio::sync::Mutex;
use tracing::{debug, warn};
use uuid::Uuid;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const LONG_POLL_TIMEOUT_SLACK_SECS: u64 = 15;
const ERROR_EXCERPT_CHARS: usize = 200;
const MAX_HANDSHAKE_NONCE_RETRIES: usize = 2;
const HANDSHAKE_NONCE_RETRY_PAUSE: Duration = Duration::from_millis(200);

static CRYPTO_PROVIDER_INIT: Once = Once::new();

/// Installs `rustls::crypto::ring` as the process-wide default rustls crypto provider once.
///
/// Matches Berrit's `berrit-client` setup so `reqwest` with `rustls-no-provider` verifies TLS
/// against host CA stores and `SSL_CERT_FILE` on both NixOS and minimal OCI images.
pub fn install_crypto_provider() {
    CRYPTO_PROVIDER_INIT.call_once(|| {
        #[allow(
            deprecated,
            reason = "ring avoids aws-lc-rs CMake dependency, matching Berrit's rustls setup"
        )]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Errors returned by [`RunnerHttpClient`] and [`SessionManager`].
#[derive(Debug, Error)]
pub enum ClientError {
    #[error("failed to construct HTTP client: {0}")]
    Build(#[source] reqwest::Error),
    #[error("HTTP transport error: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("unauthenticated (401): {message}")]
    Unauthorized { message: String },
    #[error("request timeout (408): {message}")]
    RequestTimeout { message: String },
    #[error("conflict (409): {message}")]
    Conflict { message: String },
    #[error("rate limited (429, retry after {retry_after_secs}s): {message}")]
    TooManyRequests {
        retry_after_secs: u64,
        message: String,
    },
    #[error("not found (404): {message}")]
    NotFound { message: String },
    #[error("server rejected request ({status}): {message}")]
    ClientRejected {
        status: u16,
        code: Option<String>,
        message: String,
    },
    #[error("server error ({status}): {message}")]
    ServerError {
        status: u16,
        code: Option<String>,
        message: String,
    },
    #[error("failed to decode server JSON response (status {status}): {detail}")]
    Decode { status: u16, detail: String },
}

impl ClientError {
    /// Returns `true` for HTTP `401 Unauthorized`.
    #[must_use]
    pub const fn is_unauthorized(&self) -> bool {
        matches!(self, Self::Unauthorized { .. })
    }

    /// Returns `true` for HTTP `409 Conflict` (job cancelled or no longer owned by this runner).
    #[must_use]
    pub const fn is_conflict(&self) -> bool {
        matches!(self, Self::Conflict { .. })
    }

    /// Returns `true` for HTTP `404 Not Found`.
    #[must_use]
    pub const fn is_not_found(&self) -> bool {
        matches!(self, Self::NotFound { .. })
    }

    /// Returns `true` for network/timeout/TLS transport failures where the HTTP response was not
    /// received.
    #[must_use]
    pub const fn is_transport(&self) -> bool {
        matches!(self, Self::Transport(_))
    }

    /// Returns `true` for permanent 4xx refusals that retrying will not cure (such as a deleted
    /// runner or rejected keypair), excluding `401`, `408`, `409`, and `429`.
    #[must_use]
    pub const fn is_permanent_4xx(&self) -> bool {
        matches!(self, Self::NotFound { .. } | Self::ClientRejected { .. })
    }

    /// Returns the server's `Retry-After` delay in seconds for HTTP `429`.
    #[must_use]
    pub const fn retry_after_secs(&self) -> Option<u64> {
        match self {
            Self::TooManyRequests {
                retry_after_secs, ..
            } => Some(*retry_after_secs),
            _ => None,
        }
    }
}

/// Low-level HTTP client implementing all Berrit runner protocol endpoints.
#[derive(Debug, Clone)]
pub struct RunnerHttpClient {
    http: reqwest::Client,
    server_url: ServerUrl,
}

impl RunnerHttpClient {
    /// Creates a new [`RunnerHttpClient`] pointing at `server_url`.
    ///
    /// Installs the `ring` rustls crypto provider if not already installed, disables redirects so
    /// bearer credentials can never be forwarded to a third-party host, and sets connect/request
    /// timeouts.
    ///
    /// # Errors
    /// Returns [`ClientError::Build`] if the underlying `reqwest::Client` cannot be constructed.
    pub fn new(server_url: ServerUrl) -> Result<Self, ClientError> {
        install_crypto_provider();
        let http = reqwest::Client::builder()
            .redirect(Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .user_agent(build_user_agent(
                rustix::system::uname().nodename().to_bytes(),
            ))
            .build()
            .map_err(ClientError::Build)?;
        Ok(Self { http, server_url })
    }

    /// Returns the configured Berrit server URL.
    #[must_use]
    pub const fn server_url(&self) -> &ServerUrl {
        &self.server_url
    }

    /// `POST /api/v1/runners/{id}/session` with `{}`: requests a fresh one-minute signing nonce.
    ///
    /// # Errors
    /// Returns [`ClientError`] on network failure or non-2xx API response.
    pub async fn ask_nonce(&self, runner_id: Uuid) -> Result<SessionNonce, ClientError> {
        let url = self.server_url.runner_session_url(runner_id);
        let resp = self.http.post(url).json(&SessionAsk {}).send().await?;
        read_json(resp, 1).await
    }

    /// `POST /api/v1/runners/{id}/session` with `{nonce, ml_dsa_65, ed25519}`: earns a new
    /// session or renews an existing one.
    ///
    /// When `previous_bearer` is `Some`, attaches `Authorization: Bearer <previous_bearer>` (even
    /// if expired) so Berrit preserves running jobs on this runner instead of cold-starting.
    ///
    /// # Errors
    /// Returns [`ClientError`] on network failure, invalid signature/nonce, or non-2xx response.
    pub async fn prove_session(
        &self,
        runner_id: Uuid,
        prove: &SessionProve,
        previous_bearer: Option<&str>,
    ) -> Result<SessionToken, ClientError> {
        let url = self.server_url.runner_session_url(runner_id);
        let mut req = self.http.post(url).json(prove);
        if let Some(old_token) = previous_bearer {
            req = req.bearer_auth(old_token);
        }
        let resp = req.send().await?;
        read_json(resp, 1).await
    }

    /// `POST /api/v1/runners/{id}/next?timeout={timeout_secs}`: long-polls for the next job or
    /// receives the idle `Keep` list.
    ///
    /// # Errors
    /// Returns [`ClientError`] on network failure or non-2xx API response (including `401` and
    /// `429`).
    pub async fn poll_next(
        &self,
        runner_id: Uuid,
        bearer: &str,
        timeout_secs: u64,
    ) -> Result<NextResponse, ClientError> {
        let url = self.server_url.next_job_url(runner_id, Some(timeout_secs));
        let request_timeout = Duration::from_secs(timeout_secs + LONG_POLL_TIMEOUT_SLACK_SECS);
        let resp = self
            .http
            .post(url)
            .bearer_auth(bearer)
            .timeout(request_timeout)
            .send()
            .await?;
        read_json(resp, 25).await
    }

    /// `POST /api/v1/runners/{id}/heartbeat`: keeps the runner online and retrieves the `Keep`
    /// scope list.
    ///
    /// # Errors
    /// Returns [`ClientError`] on network failure or non-2xx API response.
    pub async fn heartbeat(&self, runner_id: Uuid, bearer: &str) -> Result<Keep, ClientError> {
        let url = self.server_url.heartbeat_url(runner_id);
        let resp = self.http.post(url).bearer_auth(bearer).send().await?;
        read_json(resp, 1).await
    }

    /// `GET /api/v1/jobs/{job_id}`: checks whether a running job has been cancelled.
    ///
    /// # Errors
    /// Returns [`ClientError`] on network failure or non-2xx API response.
    pub async fn job_state(&self, job_id: i64, bearer: &str) -> Result<JobState, ClientError> {
        let url = self.server_url.job_state_url(job_id);
        let resp = self.http.get(url).bearer_auth(bearer).send().await?;
        let standing: JobStateResponse = read_json(resp, 1).await?;
        Ok(standing.state)
    }

    /// `POST /api/v1/jobs/{job_id}/log`: appends raw masked bytes (`application/octet-stream`, at
    /// most 1 MiB).
    ///
    /// # Errors
    /// Returns [`ClientError::Conflict`] if the job is no longer running on this runner,
    /// [`ClientError::TooManyRequests`] if called sooner than once per second, or another
    /// [`ClientError`].
    pub async fn append_log(
        &self,
        job_id: i64,
        bearer: &str,
        chunk: Vec<u8>,
    ) -> Result<(), ClientError> {
        let url = self.server_url.job_log_url(job_id);
        let resp = self
            .http
            .post(url)
            .bearer_auth(bearer)
            .header(CONTENT_TYPE, "application/octet-stream")
            .body(chunk)
            .send()
            .await?;
        expect_no_content(resp, 1).await
    }

    /// `POST /api/v1/jobs/{job_id}/result`: reports terminal job outcome (`exit` or `error`) and
    /// optional final UTF-8 log tail (`<= 1 MiB`).
    ///
    /// # Errors
    /// Returns [`ClientError::Conflict`] if the job is no longer running on this runner, or
    /// another [`ClientError`].
    pub async fn report_result(
        &self,
        job_id: i64,
        bearer: &str,
        report: &JobReport,
    ) -> Result<(), ClientError> {
        let url = self.server_url.job_result_url(job_id);
        let resp = self
            .http
            .post(url)
            .bearer_auth(bearer)
            .json(report)
            .send()
            .await?;
        expect_no_content(resp, 1).await
    }

    /// `DELETE /api/v1/runners/{id}`: permanently removes this runner registration.
    ///
    /// # Errors
    /// Returns [`ClientError`] on network failure or non-2xx API response.
    pub async fn delete_runner(&self, runner_id: Uuid, bearer: &str) -> Result<(), ClientError> {
        let url = self.server_url.goodbye_url(runner_id);
        let resp = self.http.delete(url).bearer_auth(bearer).send().await?;
        expect_no_content(resp, 1).await
    }
}

struct SessionInner {
    state: SessionState,
    generation: u64,
}

enum RenewOutcome {
    Coalesced { token: String, generation: u64 },
    Handshaked { token: String, generation: u64 },
}

/// Concurrency-safe runner session manager backed by [`SessionState`].
///
/// Serializes all `/session` handshakes behind a `tokio::sync::Mutex` and tracks a monotonic
/// `generation` counter so concurrent job tasks encountering HTTP `401` coalesce onto a single
/// renewal without racing nonces on Berrit, while always sending the previous (even expired)
/// bearer token so running jobs are preserved.
pub struct SessionManager {
    http: RunnerHttpClient,
    runner_id: Uuid,
    keypair: RunnerKeypair,
    inner: Mutex<SessionInner>,
}

impl SessionManager {
    /// Creates a new [`SessionManager`] with no active session yet.
    #[must_use]
    pub fn new(http: RunnerHttpClient, runner_id: Uuid, keypair: RunnerKeypair) -> Self {
        Self {
            http,
            runner_id,
            keypair,
            inner: Mutex::new(SessionInner {
                state: SessionState::with_default_window(),
                generation: 0,
            }),
        }
    }

    /// Returns a reference to the underlying [`RunnerHttpClient`].
    #[must_use]
    pub const fn http(&self) -> &RunnerHttpClient {
        &self.http
    }

    /// Returns the managed runner UUID.
    #[must_use]
    pub const fn runner_id(&self) -> Uuid {
        self.runner_id
    }

    /// Forces a fresh cold-start handshake (without any bearer header), returning the new bearer
    /// token and generation.
    ///
    /// # Errors
    /// Returns [`ClientError`] if the nonce or proof request fails.
    pub async fn cold_start(&self) -> Result<(String, u64), ClientError> {
        let mut guard = self.inner.lock().await;
        guard.state.reset_for_cold_start();
        self.perform_handshake_locked(&mut guard, None).await
    }

    /// Returns a valid bearer token and its generation, proactively renewing (with the existing
    /// bearer) or cold-starting if needed.
    ///
    /// # Errors
    /// Returns [`ClientError`] if acquiring or renewing a session fails.
    pub async fn current_token(&self) -> Result<(String, u64), ClientError> {
        let mut guard = self.inner.lock().await;
        let now = current_timestamp();
        match guard.state.plan_session_request(now, false) {
            SessionAction::Valid => {
                if let Some(tok) = guard.state.active_bearer(now) {
                    return Ok((tok.to_owned(), guard.generation));
                }
                let prev = guard.state.renewal_bearer().map(str::to_owned);
                self.perform_handshake_locked(&mut guard, prev.as_deref())
                    .await
            }
            SessionAction::RenewWithBearer => {
                let prev = guard.state.renewal_bearer().map(str::to_owned);
                debug!(
                    runner_id = %self.runner_id,
                    "proactively renewing runner session before expiry"
                );
                self.perform_handshake_locked(&mut guard, prev.as_deref())
                    .await
            }
            SessionAction::ColdStartNoBearer => {
                self.perform_handshake_locked(&mut guard, None).await
            }
        }
    }

    /// Handles HTTP `401 Unauthorized` encountered while using `failed_generation`.
    ///
    /// If another concurrent task has already renewed the session (`generation >
    /// failed_generation`) and the current bearer is still non-expired, returns the already-renewed
    /// token immediately without issuing a duplicate `/session` handshake. Otherwise renews while
    /// sending the previous/expired bearer token so Berrit preserves all running jobs.
    ///
    /// # Errors
    /// Returns [`ClientError`] if the renewal handshake fails (retaining the previous bearer so a
    /// subsequent retry still renews instead of accidentally cold-starting).
    pub async fn renew_after_unauthorized(
        &self,
        failed_generation: u64,
    ) -> Result<(String, u64), ClientError> {
        match self
            .renew_after_unauthorized_outcome(failed_generation)
            .await?
        {
            RenewOutcome::Coalesced { token, generation }
            | RenewOutcome::Handshaked { token, generation } => Ok((token, generation)),
        }
    }

    /// Forces a real session renewal when `failed_generation` itself returned `401 Unauthorized`
    /// (for example after a coalesced pre-existing generation turned out to be server-revoked),
    /// unless a newer active generation has already been installed since `failed_generation`.
    ///
    /// # Errors
    /// Returns [`ClientError`] if the renewal handshake fails.
    pub async fn force_renew(&self, failed_generation: u64) -> Result<(String, u64), ClientError> {
        let mut guard = self.inner.lock().await;
        if guard.generation > failed_generation
            && let Some(active) = guard.state.active_bearer(current_timestamp())
        {
            return Ok((active.to_owned(), guard.generation));
        }
        self.renew_locked(&mut guard).await
    }

    async fn renew_after_unauthorized_outcome(
        &self,
        failed_generation: u64,
    ) -> Result<RenewOutcome, ClientError> {
        let mut guard = self.inner.lock().await;
        if guard.generation > failed_generation
            && let Some(active) = guard.state.active_bearer(current_timestamp())
        {
            return Ok(RenewOutcome::Coalesced {
                token: active.to_owned(),
                generation: guard.generation,
            });
        }
        let (token, generation) = self.renew_locked(&mut guard).await?;
        Ok(RenewOutcome::Handshaked { token, generation })
    }

    async fn renew_locked(&self, guard: &mut SessionInner) -> Result<(String, u64), ClientError> {
        let prev = match guard.state.on_unauthorized() {
            SessionAction::RenewWithBearer => guard.state.renewal_bearer().map(str::to_owned),
            SessionAction::ColdStartNoBearer | SessionAction::Valid => None,
        };
        warn!(
            runner_id = %self.runner_id,
            has_previous_bearer = prev.is_some(),
            "received 401 unauthorized; renewing runner session"
        );
        self.perform_handshake_locked(guard, prev.as_deref()).await
    }

    /// Notifies the session state machine that a `/next` long-poll lost its transport connection.
    ///
    /// When `running_jobs == 0`, clears the retained session so the next call performs a cold
    /// start (returning any lost-in-transit job immediately). When `running_jobs > 0`, preserves
    /// the session so running jobs are NOT aborted.
    pub async fn handle_lost_poll(&self, running_jobs: usize) -> bool {
        let mut guard = self.inner.lock().await;
        guard.state.on_lost_poll(running_jobs)
    }

    /// Executes an authenticated runner API call, automatically performing serialized session
    /// renewal (preserving running jobs) if Berrit responds with `401 Unauthorized`.
    ///
    /// If a coalesced pre-existing generation (`generation > failed_generation`, returned without
    /// a fresh handshake) also yields `401`, performs one forced handshake on that generation via
    /// [`Self::force_renew`] and retries once before returning the error.
    ///
    /// # Errors
    /// Returns [`ClientError`] if session acquisition, renewal, or the API call fails.
    pub async fn call_with_session<T, F, Fut>(&self, mut op: F) -> Result<T, ClientError>
    where
        F: FnMut(String) -> Fut,
        Fut: Future<Output = Result<T, ClientError>>,
    {
        let (token, generation) = self.current_token().await?;
        match op(token).await {
            Err(ClientError::Unauthorized { .. }) => {
                match self.renew_after_unauthorized_outcome(generation).await? {
                    RenewOutcome::Handshaked { token: fresh, .. } => op(fresh).await,
                    RenewOutcome::Coalesced {
                        token: coalesced_token,
                        generation: coalesced_gen,
                    } => match op(coalesced_token).await {
                        Err(ClientError::Unauthorized { .. }) => {
                            let (forced_token, _) = self.force_renew(coalesced_gen).await?;
                            op(forced_token).await
                        }
                        other => other,
                    },
                }
            }
            other => other,
        }
    }

    async fn perform_handshake_locked(
        &self,
        guard: &mut SessionInner,
        previous_bearer: Option<&str>,
    ) -> Result<(String, u64), ClientError> {
        let mut attempt: usize = 0;
        loop {
            // `404 Not Found` (runner removed) or transport failures on `ask_nonce` propagate
            // immediately without retrying.
            let nonce_resp = self.http.ask_nonce(self.runner_id).await?;
            let prove =
                self.keypair
                    .sign_session(Holder::Runner, self.runner_id, &nonce_resp.nonce);
            match self
                .http
                .prove_session(self.runner_id, &prove, previous_bearer)
                .await
            {
                Ok(session_token) => {
                    let token_str = session_token.token().to_owned();
                    guard.state.install(session_token);
                    guard.generation = guard.generation.saturating_add(1);
                    return Ok((token_str, guard.generation));
                }
                Err(err @ ClientError::Unauthorized { .. })
                    if attempt < MAX_HANDSHAKE_NONCE_RETRIES =>
                {
                    attempt += 1;
                    warn!(
                        runner_id = %self.runner_id,
                        attempt,
                        error = %err,
                        "session proof returned 401; retrying with fresh signing nonce"
                    );
                    tokio::time::sleep(HANDSHAKE_NONCE_RETRY_PAUSE).await;
                }
                Err(err) => return Err(err),
            }
        }
    }
}

/// Returns the current wall-clock UTC [`Timestamp`].
#[must_use]
pub fn current_timestamp() -> Timestamp {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO);
    let secs = i64::try_from(dur.as_secs()).unwrap_or(Timestamp::MAX_UNIX_SECS);
    Timestamp::from_unix_secs_nanos(secs, dur.subsec_nanos())
        .or_else(|_| Timestamp::from_unix_secs(0))
        .unwrap_or_else(|_| {
            Timestamp::from_unix_secs(0).unwrap_or_else(|_| {
                #[allow(clippy::panic)]
                {
                    unreachable!("unix epoch 0 is always a valid RFC 3339 timestamp")
                }
            })
        })
}

async fn read_json<T: DeserializeOwned>(
    resp: reqwest::Response,
    default_retry_after: u64,
) -> Result<T, ClientError> {
    let status = resp.status();
    let retry_after = parse_retry_after(&resp, default_retry_after);
    let body = resp.text().await?;
    if !status.is_success() {
        return Err(classify_error(status, &body, retry_after));
    }
    serde_json::from_str(&body).map_err(|err| ClientError::Decode {
        status: status.as_u16(),
        detail: err.to_string(),
    })
}

async fn expect_no_content(
    resp: reqwest::Response,
    default_retry_after: u64,
) -> Result<(), ClientError> {
    let status = resp.status();
    let retry_after = parse_retry_after(&resp, default_retry_after);
    let body = resp.text().await?;
    if status.is_success() {
        Ok(())
    } else {
        Err(classify_error(status, &body, retry_after))
    }
}

fn parse_retry_after(resp: &reqwest::Response, default_secs: u64) -> u64 {
    resp.headers()
        .get(RETRY_AFTER)
        .and_then(|val| val.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(default_secs)
}

fn classify_error(status: StatusCode, body: &str, retry_after_secs: u64) -> ClientError {
    let (code, message) = match serde_json::from_str::<ErrorEnvelope>(body) {
        Ok(env) => (Some(env.error.code), sanitize_excerpt(&env.error.message)),
        Err(_) => (None, sanitize_excerpt(body)),
    };

    match status {
        StatusCode::UNAUTHORIZED => ClientError::Unauthorized { message },
        StatusCode::REQUEST_TIMEOUT => ClientError::RequestTimeout { message },
        StatusCode::CONFLICT => ClientError::Conflict { message },
        StatusCode::TOO_MANY_REQUESTS => ClientError::TooManyRequests {
            retry_after_secs,
            message,
        },
        StatusCode::NOT_FOUND => ClientError::NotFound { message },
        s if s.is_client_error() => ClientError::ClientRejected {
            status: s.as_u16(),
            code,
            message,
        },
        s => ClientError::ServerError {
            status: s.as_u16(),
            code,
            message,
        },
    }
}

fn sanitize_excerpt(raw: &str) -> String {
    raw.lines()
        .next()
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_control())
        .take(ERROR_EXCERPT_CHARS)
        .collect()
}

fn build_user_agent(host: &[u8]) -> String {
    let host: String = host
        .iter()
        .filter(|b| b.is_ascii_graphic())
        .map(|&b| char::from(b))
        .collect();
    format!("berrit-runner/{} ({host})", env!("CARGO_PKG_VERSION"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_agent_strips_non_graphic_bytes() {
        let ua = build_user_agent(b"host\x07\n 01");
        assert!(ua.starts_with("berrit-runner/"));
        assert!(ua.ends_with("(host01)"));
        assert!(reqwest::header::HeaderValue::from_str(&ua).is_ok());
    }

    #[test]
    fn classify_error_parses_berrit_envelope_and_statuses() {
        let err = classify_error(
            StatusCode::UNAUTHORIZED,
            r#"{"error":{"code":"unauthenticated","message":"session expired"}}"#,
            1,
        );
        assert!(err.is_unauthorized());
        assert!(err.to_string().contains("session expired"));

        let conflict = classify_error(
            StatusCode::CONFLICT,
            r#"{"error":{"code":"conflict","message":"job cancelled"}}"#,
            1,
        );
        assert!(conflict.is_conflict());

        let rate = classify_error(StatusCode::TOO_MANY_REQUESTS, "slow down", 17);
        assert_eq!(rate.retry_after_secs(), Some(17));

        let timeout = classify_error(StatusCode::REQUEST_TIMEOUT, "proxy timeout", 1);
        assert!(matches!(timeout, ClientError::RequestTimeout { .. }));
        assert!(!timeout.is_permanent_4xx());
        assert!(!timeout.is_unauthorized());
        assert!(!timeout.is_not_found());
    }
}
