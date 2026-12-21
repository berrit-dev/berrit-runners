//! Local HTTP mock Berrit server with real ML-DSA-65 + Ed25519 session verification and
//! `git-http-backend` Smart HTTP support for NixOS VM and integration testing.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, bail};
use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, post};
use berrit_runner_core::crypto::{Holder, RunnerPublicKeys};
use berrit_runner_core::protocol::{
    CacheScope, CacheSpec, CommitId, ErrorDetail, ErrorEnvelope, Job, JobOutcome, JobReport,
    JobState, JobStateResponse, Keep, MAX_POLL_TIMEOUT_SECS, NextResponse, RepoPath, ServerUrl,
    SessionNonce, SessionProve, SessionToken, Timestamp, Trigger,
};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt as _;
use tokio::process::Command as TokioCommand;
use tokio::sync::Notify;
use tracing::{info, warn};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Shared mutable state backing the mock Berrit HTTP server.
pub struct MockServerState {
    base_url: ServerUrl,
    git_root: PathBuf,
    git_http_backend: PathBuf,
    repos: BTreeMap<String, CommitId>,
    runners: BTreeMap<Uuid, RunnerRecord>,
    tokens: HashMap<String, TokenEntry>,
    jobs: BTreeMap<i64, JobRecord>,
    expected_git_credentials: HashMap<String, HashSet<String>>,
    git_requests: usize,
    nonce_seq: u64,
    token_seq: u64,
    next_job_id: i64,
    notify: Arc<Notify>,
}

struct RunnerRecord {
    public_keys: RunnerPublicKeys,
    next_queue: VecDeque<Job>,
    keep_scopes: Vec<CacheScope>,
    issued_nonces: HashSet<String>,
    used_nonces: HashSet<String>,
    handshakes: usize,
    heartbeats: usize,
    next_calls: usize,
    delete_calls: usize,
    deleted: bool,
}

struct TokenEntry {
    runner_id: Uuid,
    active: bool,
}

struct JobRecord {
    state: JobState,
    streamed_log: Vec<u8>,
    result: Option<JobReport>,
}

/// Request body for `POST /_test/runners`.
#[derive(Debug, Clone, Deserialize)]
pub struct RegisterRunnerRequest {
    pub id: Uuid,
    pub ml_dsa_65_pem: String,
    pub ed25519_pem: String,
}

/// Response body from `POST /_test/runners`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegisterRunnerResponse {
    pub id: Uuid,
    pub fingerprint: String,
}

/// Request body for `POST /_test/jobs`.
#[derive(Debug, Clone, Deserialize)]
pub struct EnqueueJobRequest {
    pub runner_id: Uuid,
    #[serde(default)]
    pub id: Option<i64>,
    pub repo: CacheScope,
    #[serde(default)]
    pub commit: Option<CommitId>,
    pub run: String,
    #[serde(default = "default_check_name")]
    pub check: String,
    #[serde(default = "default_trigger")]
    pub trigger: Trigger,
    #[serde(default = "default_timeout")]
    pub timeout: u64,
    #[serde(default)]
    pub cache_paths: Vec<RepoPath>,
    #[serde(default)]
    pub keep_scopes: Option<Vec<CacheScope>>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub oidc_token: Option<String>,
    #[serde(default)]
    pub credential: Option<String>,
}

fn default_check_name() -> String {
    "test".to_owned()
}

const fn default_trigger() -> Trigger {
    Trigger::Push
}

const fn default_timeout() -> u64 {
    60
}

/// Response body from `POST /_test/jobs`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnqueueJobResponse {
    pub id: i64,
    pub commit: CommitId,
}

/// Snapshot of a registered runner returned by `GET /_test/status`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnerStatusSnapshot {
    pub fingerprint: String,
    pub handshakes: usize,
    pub heartbeats: usize,
    pub next_calls: usize,
    pub delete_calls: usize,
    pub queued_jobs: usize,
}

/// Snapshot of a job returned by `GET /_test/status`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JobStatusSnapshot {
    pub state: JobState,
    pub exit: Option<i32>,
    pub error: Option<String>,
    pub streamed_log: String,
    pub result_log: Option<String>,
    pub combined_log: String,
}

/// Full server state snapshot returned by `GET /_test/status`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StatusSnapshot {
    pub repos: BTreeMap<String, String>,
    pub runners: BTreeMap<String, RunnerStatusSnapshot>,
    pub jobs: BTreeMap<String, JobStatusSnapshot>,
    pub git_requests: usize,
}

impl MockServerState {
    /// Initializes mock server state, locating `git-http-backend` from the installed `git` binary.
    ///
    /// # Errors
    /// Returns an error if `git_root` cannot be created or `git-http-backend` cannot be located.
    pub fn new(base_url: ServerUrl, git_root: PathBuf) -> Result<Arc<Mutex<Self>>> {
        fs::create_dir_all(&git_root)
            .with_context(|| format!("failed to create git root {}", git_root.display()))?;
        let git_http_backend = locate_git_http_backend()?;

        Ok(Arc::new(Mutex::new(Self {
            base_url,
            git_root,
            git_http_backend,
            repos: BTreeMap::new(),
            runners: BTreeMap::new(),
            tokens: HashMap::new(),
            jobs: BTreeMap::new(),
            expected_git_credentials: HashMap::new(),
            git_requests: 0,
            nonce_seq: 0,
            token_seq: 0,
            next_job_id: 1,
            notify: Arc::new(Notify::new()),
        })))
    }

    /// Registers (or updates) a runner with its hybrid ML-DSA-65 + Ed25519 public keys.
    pub fn register_runner(&mut self, id: Uuid, public_keys: RunnerPublicKeys) -> String {
        let fingerprint = public_keys.fingerprint().to_owned();
        if let Some(existing) = self.runners.get_mut(&id) {
            existing.public_keys = public_keys;
            existing.deleted = false;
        } else {
            self.runners.insert(
                id,
                RunnerRecord {
                    public_keys,
                    next_queue: VecDeque::new(),
                    keep_scopes: Vec::new(),
                    issued_nonces: HashSet::new(),
                    used_nonces: HashSet::new(),
                    handshakes: 0,
                    heartbeats: 0,
                    next_calls: 0,
                    delete_calls: 0,
                    deleted: false,
                },
            );
        }
        info!(runner_id = %id, fingerprint = %fingerprint, "registered mock runner");
        fingerprint
    }

    /// Creates (or loads) a bare Git repository `<git_root>/<org>/<repo>.git` with an initial
    /// commit on `refs/heads/main`, recording its HEAD [`CommitId`].
    ///
    /// # Errors
    /// Returns an error if Git commands fail or the commit ID cannot be parsed.
    pub fn seed_repo(&mut self, scope: &CacheScope) -> Result<CommitId> {
        let commit = ensure_seeded_bare_repo(&self.git_root, scope)?;
        self.repos.insert(scope.as_str().to_owned(), commit.clone());
        info!(repo = %scope, commit = %commit, "seeded bare git repository");
        Ok(commit)
    }

    /// Returns a serializable snapshot of all repos, runners, jobs, and Git fetch statistics.
    #[must_use]
    pub fn snapshot(&self) -> StatusSnapshot {
        let repos = self
            .repos
            .iter()
            .map(|(name, commit)| (name.clone(), commit.as_str().to_owned()))
            .collect();

        let runners = self
            .runners
            .iter()
            .map(|(id, rec)| {
                (
                    id.to_string(),
                    RunnerStatusSnapshot {
                        fingerprint: rec.public_keys.fingerprint().to_owned(),
                        handshakes: rec.handshakes,
                        heartbeats: rec.heartbeats,
                        next_calls: rec.next_calls,
                        delete_calls: rec.delete_calls,
                        queued_jobs: rec.next_queue.len(),
                    },
                )
            })
            .collect();

        let jobs = self
            .jobs
            .iter()
            .map(|(id, rec)| {
                let streamed_log = String::from_utf8_lossy(&rec.streamed_log).into_owned();
                let (exit, error, result_log) = match &rec.result {
                    Some(report) => {
                        let (exit, error) = match report.outcome() {
                            JobOutcome::Exit(code) => (Some(*code), None),
                            JobOutcome::Error(summary) => (None, Some(summary.as_str().to_owned())),
                        };
                        (exit, error, report.log().map(str::to_owned))
                    }
                    None => (None, None, None),
                };
                let mut combined_log = streamed_log.clone();
                if let Some(ref tail) = result_log {
                    combined_log.push_str(tail);
                }
                (
                    id.to_string(),
                    JobStatusSnapshot {
                        state: rec.state,
                        exit,
                        error,
                        streamed_log,
                        result_log,
                        combined_log,
                    },
                )
            })
            .collect();

        StatusSnapshot {
            repos,
            runners,
            jobs,
            git_requests: self.git_requests,
        }
    }
}

/// Builds the Axum router serving Berrit's runner API, Git Smart HTTP, and `/_test/*` admin
/// endpoints.
pub fn build_router(state: Arc<Mutex<MockServerState>>) -> Router {
    Router::new()
        .route("/_test/health", get(handle_health))
        .route("/_test/runners", post(handle_test_register_runner))
        .route("/_test/jobs", post(handle_test_enqueue_job))
        .route("/_test/status", get(handle_test_status))
        .route("/api/v1/runners/{id}/session", post(handle_session))
        .route("/api/v1/runners/{id}/next", post(handle_next))
        .route("/api/v1/runners/{id}/heartbeat", post(handle_heartbeat))
        .route("/api/v1/runners/{id}", delete(handle_delete_runner))
        .route("/api/v1/jobs/{id}", get(handle_job_state))
        .route("/api/v1/jobs/{id}/log", post(handle_append_log))
        .route("/api/v1/jobs/{id}/result", post(handle_report_result))
        .route("/git/{org}/{repo}/{*rest}", any(handle_git_http))
        .with_state(state)
}

fn lock_state(state: &Mutex<MockServerState>) -> std::sync::MutexGuard<'_, MockServerState> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

fn api_error(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        Json(ErrorEnvelope {
            error: ErrorDetail {
                code: code.to_owned(),
                message: message.to_owned(),
            },
        }),
    )
        .into_response()
}

fn extract_bearer(headers: &HeaderMap) -> Option<String> {
    headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::to_owned)
}

fn verify_active_session(
    state: &MockServerState,
    headers: &HeaderMap,
    expected_runner: Option<Uuid>,
) -> Result<Uuid, Response> {
    let Some(token) = extract_bearer(headers) else {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "missing bearer token",
        ));
    };
    let Some(entry) = state.tokens.get(&token) else {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "unknown session token",
        ));
    };
    if !entry.active {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "session expired",
        ));
    }
    if state
        .runners
        .get(&entry.runner_id)
        .is_none_or(|r| r.deleted)
    {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "runner has been deleted",
        ));
    }
    if let Some(expected) = expected_runner
        && entry.runner_id != expected
    {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "session token belongs to a different runner",
        ));
    }
    Ok(entry.runner_id)
}

fn future_timestamp(offset_secs: i64) -> Timestamp {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_i64, |d| i64::try_from(d.as_secs()).unwrap_or(0));
    Timestamp::from_unix_secs(now.saturating_add(offset_secs)).unwrap_or_else(|_| {
        Timestamp::from_unix_secs(0).unwrap_or_else(|_| {
            #[allow(clippy::panic)]
            {
                unreachable!("unix epoch 0 is always valid")
            }
        })
    })
}

async fn handle_health() -> &'static str {
    "ok"
}

async fn handle_test_register_runner(
    State(state): State<Arc<Mutex<MockServerState>>>,
    Json(req): Json<RegisterRunnerRequest>,
) -> Response {
    let public_keys = match RunnerPublicKeys::from_pems(&req.ml_dsa_65_pem, &req.ed25519_pem) {
        Ok(keys) => keys,
        Err(err) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "invalid_keys",
                &format!("failed to parse public keys: {err}"),
            );
        }
    };
    let mut guard = lock_state(&state);
    let fingerprint = guard.register_runner(req.id, public_keys);
    Json(RegisterRunnerResponse {
        id: req.id,
        fingerprint,
    })
    .into_response()
}

async fn handle_test_enqueue_job(
    State(state): State<Arc<Mutex<MockServerState>>>,
    Json(req): Json<EnqueueJobRequest>,
) -> Response {
    let mut guard = lock_state(&state);
    if guard.runners.get(&req.runner_id).is_none_or(|r| r.deleted) {
        return api_error(
            StatusCode::NOT_FOUND,
            "not_found",
            "runner is not registered",
        );
    }

    let commit = match req.commit {
        Some(c) => c,
        None => match guard.repos.get(req.repo.as_str()).cloned() {
            Some(c) => c,
            None => {
                return api_error(
                    StatusCode::BAD_REQUEST,
                    "unknown_repo",
                    "commit omitted and repository has not been seeded",
                );
            }
        },
    };

    let job_id = if let Some(id) = req.id {
        if id >= guard.next_job_id {
            guard.next_job_id = id.saturating_add(1);
        }
        id
    } else {
        let id = guard.next_job_id;
        guard.next_job_id = guard.next_job_id.saturating_add(1);
        id
    };

    let credential = req
        .credential
        .unwrap_or_else(|| format!("berrit_mock_cred_{job_id}"));
    let oidc_token = req
        .oidc_token
        .unwrap_or_else(|| format!("eyJ_mock_oidc_token_{job_id}"));
    let remote = format!("{}/git/{}", guard.base_url, req.repo);

    guard
        .expected_git_credentials
        .entry(req.repo.as_str().to_owned())
        .or_default()
        .insert(credential.clone());

    let job = Job {
        id: job_id,
        repo: req.repo.clone(),
        remote,
        fetch: "refs/heads/main".to_owned(),
        credential: Zeroizing::new(credential),
        commit: commit.clone(),
        check: req.check,
        run: req.run,
        trigger: req.trigger,
        timeout: req.timeout,
        change: 1,
        target: "main".to_owned(),
        labels: BTreeSet::new(),
        cache: CacheSpec {
            scope: req.repo,
            paths: req.cache_paths,
        },
        env: req.env,
        oidc_token: Zeroizing::new(oidc_token),
    };

    guard.jobs.insert(
        job_id,
        JobRecord {
            state: JobState::Wanted,
            streamed_log: Vec::new(),
            result: None,
        },
    );

    if let Some(runner) = guard.runners.get_mut(&req.runner_id) {
        if let Some(keep) = req.keep_scopes {
            runner.keep_scopes = keep;
        }
        runner.next_queue.push_back(job);
    }
    let notify = Arc::clone(&guard.notify);
    drop(guard);
    notify.notify_waiters();

    info!(job_id, runner_id = %req.runner_id, commit = %commit, "enqueued mock job");
    Json(EnqueueJobResponse { id: job_id, commit }).into_response()
}

async fn handle_test_status(State(state): State<Arc<Mutex<MockServerState>>>) -> Response {
    let snapshot = lock_state(&state).snapshot();
    Json(snapshot).into_response()
}

#[derive(Deserialize)]
struct RawSessionBody {
    nonce: Option<String>,
    ml_dsa_65: Option<String>,
    ed25519: Option<String>,
}

async fn handle_session(
    State(state): State<Arc<Mutex<MockServerState>>>,
    AxumPath(id): AxumPath<Uuid>,
    Json(body): Json<RawSessionBody>,
) -> Response {
    let mut guard = lock_state(&state);
    let Some(is_deleted) = guard.runners.get(&id).map(|r| r.deleted) else {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown runner");
    };

    match (body.nonce, body.ml_dsa_65, body.ed25519) {
        (None, None, None) => {
            if is_deleted {
                return api_error(StatusCode::NOT_FOUND, "not_found", "runner deleted");
            }
            guard.nonce_seq = guard.nonce_seq.saturating_add(1);
            let nonce = format!("mock-nonce-{:08}", guard.nonce_seq);
            if let Some(runner) = guard.runners.get_mut(&id) {
                runner.issued_nonces.insert(nonce.clone());
            }
            let until = future_timestamp(60);
            Json(SessionNonce { nonce, until }).into_response()
        }
        (Some(nonce), Some(ml_dsa_65), Some(ed25519)) => {
            if is_deleted {
                return api_error(
                    StatusCode::UNAUTHORIZED,
                    "unauthenticated",
                    "runner has been deleted",
                );
            }
            let verify_res = {
                let Some(runner) = guard.runners.get_mut(&id) else {
                    return api_error(StatusCode::NOT_FOUND, "not_found", "unknown runner");
                };
                if !runner.issued_nonces.contains(&nonce)
                    || !runner.used_nonces.insert(nonce.clone())
                {
                    return api_error(
                        StatusCode::UNAUTHORIZED,
                        "unauthenticated",
                        "nonce unknown or already used",
                    );
                }
                let prove = SessionProve {
                    nonce,
                    ml_dsa_65,
                    ed25519,
                };
                runner
                    .public_keys
                    .verify_session(Holder::Runner, id, &prove)
            };
            if let Err(err) = verify_res {
                return api_error(
                    StatusCode::UNAUTHORIZED,
                    "unauthenticated",
                    &format!("signature verification failed: {err}"),
                );
            }

            guard.token_seq = guard.token_seq.saturating_add(1);
            let token = format!("mock-session-{:08}", guard.token_seq);
            guard.tokens.insert(
                token.clone(),
                TokenEntry {
                    runner_id: id,
                    active: true,
                },
            );
            if let Some(runner) = guard.runners.get_mut(&id) {
                runner.handshakes = runner.handshakes.saturating_add(1);
            }
            let until = future_timestamp(3600);
            info!(runner_id = %id, "verified hybrid ML-DSA-65 + Ed25519 runner session");
            Json(SessionToken::new(token, until)).into_response()
        }
        _ => api_error(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "incomplete session proof",
        ),
    }
}

#[derive(Deserialize)]
struct NextQuery {
    timeout: Option<u64>,
}

async fn handle_next(
    State(state): State<Arc<Mutex<MockServerState>>>,
    AxumPath(id): AxumPath<Uuid>,
    Query(query): Query<NextQuery>,
    headers: HeaderMap,
) -> Response {
    let (notify, initial_job) = {
        let mut guard = lock_state(&state);
        if !guard.runners.contains_key(&id) {
            return api_error(StatusCode::NOT_FOUND, "not_found", "unknown runner");
        }
        if let Err(resp) = verify_active_session(&guard, &headers, Some(id)) {
            return resp;
        }
        let notify = Arc::clone(&guard.notify);
        let popped = if let Some(runner) = guard.runners.get_mut(&id) {
            runner.next_calls = runner.next_calls.saturating_add(1);
            runner.next_queue.pop_front()
        } else {
            None
        };
        if let Some(ref job) = popped
            && let Some(rec) = guard.jobs.get_mut(&job.id)
        {
            rec.state = JobState::Running;
        }
        (notify, popped)
    };

    if let Some(job) = initial_job {
        return Json(NextResponse::Job(Box::new(job))).into_response();
    }

    let wait_secs = query.timeout.unwrap_or(1).min(MAX_POLL_TIMEOUT_SECS);
    if wait_secs > 0 {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(wait_secs);
        loop {
            let notified = notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            {
                let mut guard = lock_state(&state);
                if guard.runners.get(&id).is_none_or(|r| r.deleted) {
                    return api_error(
                        StatusCode::UNAUTHORIZED,
                        "unauthenticated",
                        "runner has been deleted",
                    );
                }
                let popped = guard
                    .runners
                    .get_mut(&id)
                    .and_then(|r| r.next_queue.pop_front());
                if let Some(job) = popped {
                    if let Some(rec) = guard.jobs.get_mut(&job.id) {
                        rec.state = JobState::Running;
                    }
                    return Json(NextResponse::Job(Box::new(job))).into_response();
                }
            }

            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            if tokio::time::timeout(remaining, notified).await.is_err() {
                break;
            }
        }
    }

    let keep = {
        let guard = lock_state(&state);
        guard
            .runners
            .get(&id)
            .map(|r| r.keep_scopes.clone())
            .unwrap_or_default()
    };
    Json(NextResponse::Keep(Keep { keep })).into_response()
}

async fn handle_heartbeat(
    State(state): State<Arc<Mutex<MockServerState>>>,
    AxumPath(id): AxumPath<Uuid>,
    headers: HeaderMap,
) -> Response {
    let mut guard = lock_state(&state);
    if !guard.runners.contains_key(&id) {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown runner");
    }
    if let Err(resp) = verify_active_session(&guard, &headers, Some(id)) {
        return resp;
    }
    let keep = if let Some(runner) = guard.runners.get_mut(&id) {
        runner.heartbeats = runner.heartbeats.saturating_add(1);
        runner.keep_scopes.clone()
    } else {
        Vec::new()
    };
    Json(Keep { keep }).into_response()
}

async fn handle_delete_runner(
    State(state): State<Arc<Mutex<MockServerState>>>,
    AxumPath(id): AxumPath<Uuid>,
    headers: HeaderMap,
) -> Response {
    let mut guard = lock_state(&state);
    if !guard.runners.contains_key(&id) {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown runner");
    }
    if let Err(resp) = verify_active_session(&guard, &headers, Some(id)) {
        return resp;
    }
    if let Some(runner) = guard.runners.get_mut(&id) {
        runner.delete_calls = runner.delete_calls.saturating_add(1);
        runner.deleted = true;
        runner.issued_nonces.clear();
    }
    for entry in guard.tokens.values_mut() {
        if entry.runner_id == id {
            entry.active = false;
        }
    }
    let notify = Arc::clone(&guard.notify);
    drop(guard);
    notify.notify_waiters();
    StatusCode::NO_CONTENT.into_response()
}

async fn handle_job_state(
    State(state): State<Arc<Mutex<MockServerState>>>,
    AxumPath(job_id): AxumPath<i64>,
    headers: HeaderMap,
) -> Response {
    let guard = lock_state(&state);
    if let Err(resp) = verify_active_session(&guard, &headers, None) {
        return resp;
    }
    let st = guard
        .jobs
        .get(&job_id)
        .map_or(JobState::Cancelled, |rec| rec.state);
    Json(JobStateResponse { state: st }).into_response()
}

async fn handle_append_log(
    State(state): State<Arc<Mutex<MockServerState>>>,
    AxumPath(job_id): AxumPath<i64>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mut guard = lock_state(&state);
    if let Err(resp) = verify_active_session(&guard, &headers, None) {
        return resp;
    }
    let Some(rec) = guard.jobs.get_mut(&job_id) else {
        return api_error(StatusCode::CONFLICT, "conflict", "unknown job");
    };
    if rec.state != JobState::Running {
        return api_error(StatusCode::CONFLICT, "conflict", "job is not running");
    }
    rec.streamed_log.extend_from_slice(&body);
    StatusCode::NO_CONTENT.into_response()
}

async fn handle_report_result(
    State(state): State<Arc<Mutex<MockServerState>>>,
    AxumPath(job_id): AxumPath<i64>,
    headers: HeaderMap,
    Json(report): Json<JobReport>,
) -> Response {
    let mut guard = lock_state(&state);
    if let Err(resp) = verify_active_session(&guard, &headers, None) {
        return resp;
    }
    let Some(rec) = guard.jobs.get_mut(&job_id) else {
        return api_error(StatusCode::CONFLICT, "conflict", "unknown job");
    };
    if rec.state != JobState::Running {
        return api_error(StatusCode::CONFLICT, "conflict", "job is not running");
    }
    rec.state = JobState::Ended;
    info!(job_id, outcome = ?report.outcome(), "recorded mock job result");
    rec.result = Some(report);
    StatusCode::NO_CONTENT.into_response()
}

/// Real Git Smart HTTP handler backed by `git-http-backend`, verifying `Authorization: Bearer`.
async fn handle_git_http(
    State(state): State<Arc<Mutex<MockServerState>>>,
    method: Method,
    AxumPath((org, repo, rest)): AxumPath<(String, String, String)>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    let (repos_root, backend) = {
        let mut guard = lock_state(&state);
        let repo_key = format!("{org}/{repo}");
        let authorized = extract_bearer(&headers).is_some_and(|cred| {
            guard
                .expected_git_credentials
                .get(&repo_key)
                .is_some_and(|valid| valid.contains(&cred))
        });
        if !authorized {
            warn!(repo = %repo_key, "rejected unauthorized git smart http request");
            return (StatusCode::UNAUTHORIZED, "unauthorized git fetch").into_response();
        }
        guard.git_requests = guard.git_requests.saturating_add(1);
        (guard.git_root.clone(), guard.git_http_backend.clone())
    };

    let path_info = format!("/{org}/{repo}.git/{rest}");
    let query = uri.query().unwrap_or("");
    let content_type = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let git_protocol = headers
        .get("git-protocol")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let mut cmd = TokioCommand::new(&backend);
    cmd.env("GIT_PROJECT_ROOT", &repos_root)
        .env("GIT_HTTP_EXPORT_ALL", "1")
        .env("PATH_INFO", &path_info)
        .env("REQUEST_METHOD", method.as_str())
        .env("QUERY_STRING", query)
        .env("CONTENT_TYPE", content_type)
        .env("CONTENT_LENGTH", body.len().to_string())
        .env("REMOTE_USER", "berrit-runner")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if !git_protocol.is_empty() {
        cmd.env("HTTP_GIT_PROTOCOL", git_protocol);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to spawn git-http-backend: {err}"),
            )
                .into_response();
        }
    };
    let stdin = child.stdin.take();
    let write_stdin = async move {
        if let Some(mut writer) = stdin {
            let _ = writer.write_all(&body).await;
            let _ = writer.shutdown().await;
        }
    };
    let ((), wait_res) = tokio::join!(write_stdin, child.wait_with_output());
    let output = match wait_res {
        Ok(out) => out,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed waiting for git-http-backend: {err}"),
            )
                .into_response();
        }
    };
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("git-http-backend failed: {stderr}"),
        )
            .into_response();
    }

    parse_cgi_response(&output.stdout)
}

fn parse_cgi_response(raw: &[u8]) -> Response {
    let (hdr_bytes, resp_body) = if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        (&raw[..pos], raw[pos + 4..].to_vec())
    } else if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
        (&raw[..pos], raw[pos + 2..].to_vec())
    } else {
        (raw, Vec::new())
    };

    let mut status = StatusCode::OK;
    let mut resp_headers = HeaderMap::new();
    for line in String::from_utf8_lossy(hdr_bytes).lines() {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim();
            let v = v.trim();
            if k.eq_ignore_ascii_case("status") {
                if let Some(code_str) = v.split_whitespace().next()
                    && let Ok(code) = code_str.parse::<u16>()
                    && let Ok(sc) = StatusCode::from_u16(code)
                {
                    status = sc;
                }
            } else if let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                resp_headers.insert(name, val);
            }
        }
    }

    (status, resp_headers, resp_body).into_response()
}

fn locate_git_http_backend() -> Result<PathBuf> {
    let out = StdCommand::new("git")
        .arg("--exec-path")
        .output()
        .context("failed to execute `git --exec-path`")?;
    if !out.status.success() {
        bail!(
            "`git --exec-path` failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let exec_path = String::from_utf8(out.stdout).context("`git --exec-path` is not UTF-8")?;
    let backend = PathBuf::from(exec_path.trim()).join("git-http-backend");
    if !backend.is_file() {
        bail!("git-http-backend not found at {}", backend.display());
    }
    Ok(backend)
}

fn run_git(dir: &Path, args: &[&str]) -> Result<String> {
    let out = StdCommand::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(args)
        .output()
        .with_context(|| format!("failed to run git {args:?}"))?;
    if !out.status.success() {
        bail!(
            "git {:?} failed: stdout={} stderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    String::from_utf8(out.stdout).context("git output is not UTF-8")
}

fn ensure_seeded_bare_repo(git_root: &Path, scope: &CacheScope) -> Result<CommitId> {
    let bare = git_root
        .join(scope.org())
        .join(format!("{}.git", scope.repo()));

    if !bare.join("HEAD").is_file() {
        fs::create_dir_all(&bare)
            .with_context(|| format!("failed to create bare repo dir {}", bare.display()))?;
        run_git(&bare, &["init", "--quiet", "--bare"])?;
        run_git(&bare, &["config", "http.uploadpack", "true"])?;

        let scratch = git_root.join(format!(
            ".seed-{}-{}-{}",
            scope.org(),
            scope.repo(),
            std::process::id()
        ));
        if scratch.exists() {
            let _ = fs::remove_dir_all(&scratch);
        }
        fs::create_dir_all(&scratch)
            .with_context(|| format!("failed to create scratch dir {}", scratch.display()))?;

        let seed_res = (|| -> Result<()> {
            run_git(&scratch, &["init", "--quiet"])?;
            fs::write(scratch.join("hello.txt"), "hello-from-mock-repo\n")?;
            fs::write(scratch.join("README.md"), "Berrit mock test repository\n")?;
            run_git(&scratch, &["add", "."])?;
            run_git(
                &scratch,
                &[
                    "-c",
                    "user.name=BerritTest",
                    "-c",
                    "user.email=test@berrit.local",
                    "-c",
                    "commit.gpgsign=false",
                    "commit",
                    "--quiet",
                    "-m",
                    "initial demo commit",
                ],
            )?;
            let bare_str = bare
                .to_str()
                .with_context(|| format!("non-UTF-8 path {}", bare.display()))?;
            run_git(
                &scratch,
                &["push", "--quiet", bare_str, "HEAD:refs/heads/main"],
            )?;
            Ok(())
        })();
        let _ = fs::remove_dir_all(&scratch);
        seed_res?;
    }

    let head = run_git(&bare, &["rev-parse", "refs/heads/main"])?;
    head.trim()
        .parse::<CommitId>()
        .context("failed to parse seeded repo HEAD commit")
}

#[cfg(test)]
mod tests {
    use berrit_runner_core::crypto::RunnerKeypair;
    use tempfile::tempdir;
    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn mock_server_verifies_pq_ed25519_session_and_dispatches_jobs() {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();

        let dir = tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url: ServerUrl = format!("http://{addr}").parse().unwrap();

        let state = MockServerState::new(base_url.clone(), dir.path().to_path_buf()).unwrap();
        let scope: CacheScope = "acme/demo".parse().unwrap();
        let seeded_commit = lock_state(&state).seed_repo(&scope).unwrap();

        let router = build_router(Arc::clone(&state));
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let client = reqwest::Client::new();
        let health = client
            .get(format!("{base_url}/_test/health"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(health, "ok");

        let kp = RunnerKeypair::from_seeds([0x11; 32], [0x22; 32]);
        let pub_keys = kp.public_keys().unwrap();
        let runner_id = Uuid::parse_str("0193b4c8-7f2e-7a51-9c3d-5e6f70819201").unwrap();

        let reg: RegisterRunnerResponse = client
            .post(format!("{base_url}/_test/runners"))
            .json(&serde_json::json!({
                "id": runner_id,
                "ml_dsa_65_pem": pub_keys.ml_dsa_65_pem(),
                "ed25519_pem": pub_keys.ed25519_pem(),
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(reg.id, runner_id);
        assert_eq!(reg.fingerprint, pub_keys.fingerprint());

        let nonce: SessionNonce = client
            .post(base_url.runner_session_url(runner_id))
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let prove = kp.sign_session(Holder::Runner, runner_id, &nonce.nonce);
        let session: SessionToken = client
            .post(base_url.runner_session_url(runner_id))
            .json(&prove)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();

        let enqueued: EnqueueJobResponse = client
            .post(format!("{base_url}/_test/jobs"))
            .json(&serde_json::json!({
                "runner_id": runner_id,
                "repo": "acme/demo",
                "run": "echo ok",
                "credential": "cred-123"
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(enqueued.commit, seeded_commit);

        let next: NextResponse = client
            .post(base_url.next_job_url(runner_id, Some(1)))
            .bearer_auth(session.token())
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let NextResponse::Job(job) = next else {
            panic!("expected job from /next");
        };
        assert_eq!(job.id, enqueued.id);

        client
            .post(base_url.job_log_url(job.id))
            .bearer_auth(session.token())
            .body(b"streamed-line\n".to_vec())
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        let report = JobReport::exit(0, Some("final-tail\n".to_owned())).unwrap();
        client
            .post(base_url.job_result_url(job.id))
            .bearer_auth(session.token())
            .json(&report)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        let status: StatusSnapshot = client
            .get(format!("{base_url}/_test/status"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let job_snap = status.jobs.get(&job.id.to_string()).unwrap();
        assert_eq!(job_snap.state, JobState::Ended);
        assert_eq!(job_snap.exit, Some(0));
        assert_eq!(job_snap.combined_log, "streamed-line\nfinal-tail\n");

        // Verify Git Smart HTTP enforces Bearer credential and only counts authorized fetches.
        let unauth = client
            .get(format!(
                "{base_url}/git/acme/demo/info/refs?service=git-upload-pack"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        let after_unauth: StatusSnapshot = client
            .get(format!("{base_url}/_test/status"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(after_unauth.git_requests, 0);

        let authed = client
            .get(format!(
                "{base_url}/git/acme/demo/info/refs?service=git-upload-pack"
            ))
            .bearer_auth("cred-123")
            .send()
            .await
            .unwrap();
        assert_eq!(authed.status(), StatusCode::OK);

        let after_authed: StatusSnapshot = client
            .get(format!("{base_url}/_test/status"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(after_authed.git_requests, 1);

        server.abort();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn delete_runner_revokes_session_and_rejects_new_handshakes() {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();

        let dir = tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url: ServerUrl = format!("http://{addr}").parse().unwrap();

        let state = MockServerState::new(base_url.clone(), dir.path().to_path_buf()).unwrap();
        let router = build_router(Arc::clone(&state));
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let client = reqwest::Client::new();
        let kp = RunnerKeypair::from_seeds([0x33; 32], [0x44; 32]);
        let pub_keys = kp.public_keys().unwrap();
        let runner_id = Uuid::parse_str("0193b4c8-7f2e-7a51-9c3d-5e6f70819209").unwrap();

        client
            .post(format!("{base_url}/_test/runners"))
            .json(&serde_json::json!({
                "id": runner_id,
                "ml_dsa_65_pem": pub_keys.ml_dsa_65_pem(),
                "ed25519_pem": pub_keys.ed25519_pem(),
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        let nonce: SessionNonce = client
            .post(base_url.runner_session_url(runner_id))
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let prove = kp.sign_session(Holder::Runner, runner_id, &nonce.nonce);
        let session: SessionToken = client
            .post(base_url.runner_session_url(runner_id))
            .json(&prove)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();

        // Issue a second nonce before deletion so we can verify prove is rejected (401) afterwards.
        let pre_delete_nonce: SessionNonce = client
            .post(base_url.runner_session_url(runner_id))
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();

        let hb_before = client
            .post(base_url.heartbeat_url(runner_id))
            .bearer_auth(session.token())
            .send()
            .await
            .unwrap();
        assert_eq!(hb_before.status(), StatusCode::OK);

        // DELETE /api/v1/runners/{id} succeeds with 204 No Content and revokes active tokens.
        let del_resp = client
            .delete(base_url.goodbye_url(runner_id))
            .bearer_auth(session.token())
            .send()
            .await
            .unwrap();
        assert_eq!(del_resp.status(), StatusCode::NO_CONTENT);

        // Previously active session token is revoked (401) across authenticated endpoints.
        let hb_after = client
            .post(base_url.heartbeat_url(runner_id))
            .bearer_auth(session.token())
            .send()
            .await
            .unwrap();
        assert_eq!(hb_after.status(), StatusCode::UNAUTHORIZED);

        let next_after = client
            .post(base_url.next_job_url(runner_id, Some(0)))
            .bearer_auth(session.token())
            .send()
            .await
            .unwrap();
        assert_eq!(next_after.status(), StatusCode::UNAUTHORIZED);

        let del_again = client
            .delete(base_url.goodbye_url(runner_id))
            .bearer_auth(session.token())
            .send()
            .await
            .unwrap();
        assert_eq!(del_again.status(), StatusCode::UNAUTHORIZED);

        let job_state_after = client
            .get(base_url.job_state_url(1))
            .bearer_auth(session.token())
            .send()
            .await
            .unwrap();
        assert_eq!(job_state_after.status(), StatusCode::UNAUTHORIZED);

        // New session handshakes are refused: 404 on ask_nonce, 401 on prove.
        let ask_after = client
            .post(base_url.runner_session_url(runner_id))
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(ask_after.status(), StatusCode::NOT_FOUND);

        let late_prove = kp.sign_session(Holder::Runner, runner_id, &pre_delete_nonce.nonce);
        let prove_after = client
            .post(base_url.runner_session_url(runner_id))
            .json(&late_prove)
            .send()
            .await
            .unwrap();
        assert_eq!(prove_after.status(), StatusCode::UNAUTHORIZED);

        // /_test/status preserves the runner record and counters (delete_calls == 1).
        let status: StatusSnapshot = client
            .get(format!("{base_url}/_test/status"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let runner_snap = status.runners.get(&runner_id.to_string()).unwrap();
        assert_eq!(runner_snap.delete_calls, 1);
        assert_eq!(runner_snap.handshakes, 1);
        assert_eq!(runner_snap.heartbeats, 1);

        server.abort();
    }
}
