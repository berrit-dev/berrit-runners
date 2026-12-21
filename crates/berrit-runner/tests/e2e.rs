//! Comprehensive end-to-end integration tests for `berrit-runner` against an in-process mock
//! Berrit server with real ML-DSA-65 + Ed25519 signature verification and real Git Smart HTTP
//! (`git-http-backend`) over localhost.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, post};
use berrit_runner::cli::KeyInfoOutput;
use berrit_runner::config::{
    BubblewrapSettings, IsolationModeKind, IsolationSettings, LogFormat, RunnerConfig,
};
use berrit_runner::daemon::{self, DaemonExit};
use berrit_runner_core::cache::scope_root_dir;
use berrit_runner_core::crypto::{Holder, RunnerPublicKeys};
use berrit_runner_core::execution::BARE_SHELL_NOTICE;
use berrit_runner_core::protocol::{
    CacheScope, CacheSpec, Capacity, CommitId, ErrorDetail, ErrorEnvelope, Job, JobOutcome,
    JobReport, JobState, JobStateResponse, Keep, NextResponse, RepoPath, ServerUrl, SessionNonce,
    SessionProve, SessionToken, Timestamp, Trigger,
};
use rustix::process::{Pid, test_kill_process};
use serde::Deserialize;
use tempfile::TempDir;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::process::Command as TokioCommand;
use tokio::sync::{Barrier, Notify, oneshot};
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Debug, Clone)]
struct HandshakeRecord {
    renewing: bool,
    had_bearer: bool,
}

#[derive(Debug, Clone)]
enum NextAction {
    Job(Box<Job>),
    RateLimit(u64),
}

struct MockBerritState {
    runner_id: Uuid,
    public_keys: RunnerPublicKeys,
    git_repos_root: PathBuf,
    git_http_backend: PathBuf,
    nonce_seq: u64,
    token_seq: u64,
    active_tokens: HashSet<String>,
    expired_tokens: HashSet<String>,
    issued_nonces: HashSet<String>,
    used_nonces: HashSet<String>,
    handshakes: Vec<HandshakeRecord>,
    next_queue: VecDeque<NextAction>,
    next_calls: usize,
    keep_scopes: Vec<CacheScope>,
    job_states: HashMap<i64, JobState>,
    force_409_on_log: HashSet<i64>,
    force_429_log_once: HashSet<i64>,
    expire_session_on_first_log: HashSet<i64>,
    job_logs: HashMap<i64, Vec<u8>>,
    job_results: HashMap<i64, JobReport>,
    git_auth_headers: Vec<Option<String>>,
    expected_git_credentials: HashMap<String, HashSet<String>>,
    delete_runner_calls: usize,
    heartbeats: usize,
    unauthorized_log_responses: usize,
    coalesce_401_barrier: Option<(Arc<Barrier>, usize)>,
    event_notify: Arc<Notify>,
}

impl MockBerritState {
    fn new(
        runner_id: Uuid,
        public_keys: RunnerPublicKeys,
        git_repos_root: PathBuf,
    ) -> Arc<Mutex<Self>> {
        let git_http_backend = locate_git_http_backend();
        Arc::new(Mutex::new(Self {
            runner_id,
            public_keys,
            git_repos_root,
            git_http_backend,
            nonce_seq: 0,
            token_seq: 0,
            active_tokens: HashSet::new(),
            expired_tokens: HashSet::new(),
            issued_nonces: HashSet::new(),
            used_nonces: HashSet::new(),
            handshakes: Vec::new(),
            next_queue: VecDeque::new(),
            next_calls: 0,
            keep_scopes: Vec::new(),
            job_states: HashMap::new(),
            force_409_on_log: HashSet::new(),
            force_429_log_once: HashSet::new(),
            expire_session_on_first_log: HashSet::new(),
            job_logs: HashMap::new(),
            job_results: HashMap::new(),
            git_auth_headers: Vec::new(),
            expected_git_credentials: HashMap::new(),
            delete_runner_calls: 0,
            heartbeats: 0,
            unauthorized_log_responses: 0,
            coalesce_401_barrier: None,
            event_notify: Arc::new(Notify::new()),
        }))
    }

    fn enqueue_job(&mut self, job: Job) {
        self.expected_git_credentials
            .entry(job.repo.as_str().to_owned())
            .or_default()
            .insert((*job.credential).clone());
        self.job_states.insert(job.id, JobState::Wanted);
        self.next_queue.push_back(NextAction::Job(Box::new(job)));
    }

    fn expire_all_active_sessions(&mut self) {
        for tok in self.active_tokens.drain() {
            self.expired_tokens.insert(tok);
        }
    }

    fn combined_job_log(&self, job_id: i64) -> String {
        let mut bytes = self.job_logs.get(&job_id).cloned().unwrap_or_default();
        if let Some(report) = self.job_results.get(&job_id)
            && let Some(tail) = report.log()
        {
            bytes.extend_from_slice(tail.as_bytes());
        }
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

struct MockServer {
    base_url: ServerUrl,
    state: Arc<Mutex<MockBerritState>>,
    notify: Arc<Notify>,
    _server_task: tokio::task::JoinHandle<()>,
}

impl MockServer {
    async fn start(
        runner_id: Uuid,
        public_keys: RunnerPublicKeys,
        git_repos_root: PathBuf,
    ) -> Self {
        let state = MockBerritState::new(runner_id, public_keys, git_repos_root);
        let notify = Arc::clone(&state.lock().unwrap().event_notify);
        let router = Router::new()
            .route("/api/v1/runners/{id}/session", post(handle_session))
            .route("/api/v1/runners/{id}/next", post(handle_next))
            .route("/api/v1/runners/{id}/heartbeat", post(handle_heartbeat))
            .route("/api/v1/runners/{id}", delete(handle_delete_runner))
            .route("/api/v1/jobs/{id}", get(handle_job_state))
            .route("/api/v1/jobs/{id}/log", post(handle_append_log))
            .route("/api/v1/jobs/{id}/result", post(handle_report_result))
            .route("/git/{org}/{repo}/{*rest}", any(handle_git_http))
            .with_state(Arc::clone(&state));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        Self {
            base_url: format!("http://{addr}").parse().unwrap(),
            state,
            notify,
            _server_task: server_task,
        }
    }

    async fn wait_for_result(&self, job_id: i64, timeout: Duration) -> JobReport {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(report) = self.state.lock().unwrap().job_results.get(&job_id).cloned() {
                return report;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for job {job_id} result"
            );
            let _ = tokio::time::timeout(
                remaining.min(Duration::from_millis(100)),
                self.notify.notified(),
            )
            .await;
        }
    }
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

fn check_active_session(state: &MockBerritState, headers: &HeaderMap) -> Result<(), Response> {
    let Some(token) = extract_bearer(headers) else {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "missing bearer token",
        ));
    };
    if state.active_tokens.contains(&token) {
        Ok(())
    } else {
        Err(api_error(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "session expired or unknown",
        ))
    }
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .try_into()
        .unwrap()
}

#[derive(Deserialize)]
struct RawSessionBody {
    nonce: Option<String>,
    ml_dsa_65: Option<String>,
    ed25519: Option<String>,
}

async fn handle_session(
    State(state): State<Arc<Mutex<MockBerritState>>>,
    AxumPath(id): AxumPath<Uuid>,
    headers: HeaderMap,
    Json(body): Json<RawSessionBody>,
) -> Response {
    let mut guard = state.lock().unwrap();
    if id != guard.runner_id {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown runner");
    }

    match (body.nonce, body.ml_dsa_65, body.ed25519) {
        (None, None, None) => {
            guard.nonce_seq += 1;
            let nonce = format!("mock-nonce-{:08}", guard.nonce_seq);
            guard.issued_nonces.insert(nonce.clone());
            let until = Timestamp::from_unix_secs(now_unix_secs() + 60).unwrap();
            Json(SessionNonce { nonce, until }).into_response()
        }
        (Some(nonce), Some(ml_dsa_65), Some(ed25519)) => {
            if !guard.issued_nonces.contains(&nonce) || !guard.used_nonces.insert(nonce.clone()) {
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
            if let Err(err) = guard.public_keys.verify_session(Holder::Runner, id, &prove) {
                return api_error(
                    StatusCode::UNAUTHORIZED,
                    "unauthenticated",
                    &format!("signature verification failed: {err}"),
                );
            }

            let prev = extract_bearer(&headers);
            let renewing = prev.as_deref().is_some_and(|tok| {
                guard.active_tokens.contains(tok) || guard.expired_tokens.contains(tok)
            });
            guard.handshakes.push(HandshakeRecord {
                renewing,
                had_bearer: prev.is_some(),
            });

            // A cold start (not renewing) simulates Berrit cancelling/re-queueing prior jobs.
            if !renewing {
                for state in guard.job_states.values_mut() {
                    if *state == JobState::Running {
                        *state = JobState::Cancelled;
                    }
                }
            }

            guard.token_seq += 1;
            let token = format!("mock-session-{:08}", guard.token_seq);
            guard.active_tokens.insert(token.clone());
            let until = Timestamp::from_unix_secs(now_unix_secs() + 3600).unwrap();
            guard.event_notify.notify_waiters();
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
    State(state): State<Arc<Mutex<MockBerritState>>>,
    AxumPath(id): AxumPath<Uuid>,
    Query(query): Query<NextQuery>,
    headers: HeaderMap,
) -> Response {
    let action = {
        let mut guard = state.lock().unwrap();
        if id != guard.runner_id {
            return api_error(StatusCode::NOT_FOUND, "not_found", "unknown runner");
        }
        if let Err(resp) = check_active_session(&guard, &headers) {
            return resp;
        }
        guard.next_calls += 1;
        guard.event_notify.notify_waiters();
        let next_action = guard.next_queue.pop_front();
        if let Some(NextAction::Job(ref job)) = next_action {
            guard.job_states.insert(job.id, JobState::Running);
        }
        next_action
    };

    match action {
        Some(NextAction::Job(job)) => Json(NextResponse::Job(job)).into_response(),
        Some(NextAction::RateLimit(secs)) => (
            StatusCode::TOO_MANY_REQUESTS,
            [(RETRY_AFTER, secs.to_string())],
            Json(ErrorEnvelope {
                error: ErrorDetail {
                    code: "too_many_requests".to_owned(),
                    message: "poll already active".to_owned(),
                },
            }),
        )
            .into_response(),
        None => {
            // Brief wait so idle loops don't spin aggressively while still responsive to shutdown.
            let wait = Duration::from_millis((query.timeout.unwrap_or(1).min(1)) * 150);
            tokio::time::sleep(wait).await;
            let keep = state.lock().unwrap().keep_scopes.clone();
            Json(NextResponse::Keep(Keep { keep })).into_response()
        }
    }
}

async fn handle_heartbeat(
    State(state): State<Arc<Mutex<MockBerritState>>>,
    AxumPath(id): AxumPath<Uuid>,
    headers: HeaderMap,
) -> Response {
    let mut guard = state.lock().unwrap();
    if id != guard.runner_id {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown runner");
    }
    if let Err(resp) = check_active_session(&guard, &headers) {
        return resp;
    }
    guard.heartbeats += 1;
    let keep = guard.keep_scopes.clone();
    guard.event_notify.notify_waiters();
    Json(Keep { keep }).into_response()
}

async fn handle_delete_runner(
    State(state): State<Arc<Mutex<MockBerritState>>>,
    AxumPath(id): AxumPath<Uuid>,
    headers: HeaderMap,
) -> Response {
    let mut guard = state.lock().unwrap();
    if id != guard.runner_id {
        return api_error(StatusCode::NOT_FOUND, "not_found", "unknown runner");
    }
    if let Err(resp) = check_active_session(&guard, &headers) {
        return resp;
    }
    guard.delete_runner_calls += 1;
    guard.event_notify.notify_waiters();
    StatusCode::NO_CONTENT.into_response()
}

async fn handle_job_state(
    State(state): State<Arc<Mutex<MockBerritState>>>,
    AxumPath(job_id): AxumPath<i64>,
    headers: HeaderMap,
) -> Response {
    let guard = state.lock().unwrap();
    if let Err(resp) = check_active_session(&guard, &headers) {
        return resp;
    }
    let st = guard
        .job_states
        .get(&job_id)
        .copied()
        .unwrap_or(JobState::Cancelled);
    Json(JobStateResponse { state: st }).into_response()
}

async fn handle_append_log(
    State(state): State<Arc<Mutex<MockBerritState>>>,
    AxumPath(job_id): AxumPath<i64>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let barrier_and_err = {
        let mut guard = state.lock().unwrap();
        if guard.expire_session_on_first_log.remove(&job_id) {
            guard.expire_all_active_sessions();
        }
        if let Err(resp) = check_active_session(&guard, &headers) {
            guard.unauthorized_log_responses += 1;
            let barrier = if let Some((b, remaining)) = guard.coalesce_401_barrier.as_mut() {
                let b_clone = Arc::clone(b);
                *remaining = remaining.saturating_sub(1);
                if *remaining == 0 {
                    guard.coalesce_401_barrier = None;
                }
                Some(b_clone)
            } else {
                None
            };
            Some((barrier, resp))
        } else {
            None
        }
    };
    if let Some((barrier, resp)) = barrier_and_err {
        if let Some(b) = barrier {
            let _ = tokio::time::timeout(Duration::from_secs(5), b.wait()).await;
        }
        return resp;
    }

    let mut guard = state.lock().unwrap();
    if guard.force_409_on_log.contains(&job_id)
        || guard.job_states.get(&job_id) != Some(&JobState::Running)
    {
        return api_error(StatusCode::CONFLICT, "conflict", "job is not running");
    }
    if guard.force_429_log_once.remove(&job_id) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(RETRY_AFTER, "1".to_owned())],
            Json(ErrorEnvelope {
                error: ErrorDetail {
                    code: "too_many_requests".to_owned(),
                    message: "slow down".to_owned(),
                },
            }),
        )
            .into_response();
    }
    guard
        .job_logs
        .entry(job_id)
        .or_default()
        .extend_from_slice(&body);
    guard.event_notify.notify_waiters();
    StatusCode::NO_CONTENT.into_response()
}

async fn handle_report_result(
    State(state): State<Arc<Mutex<MockBerritState>>>,
    AxumPath(job_id): AxumPath<i64>,
    headers: HeaderMap,
    Json(report): Json<JobReport>,
) -> Response {
    let mut guard = state.lock().unwrap();
    if let Err(resp) = check_active_session(&guard, &headers) {
        return resp;
    }
    if guard.job_states.get(&job_id) != Some(&JobState::Running) {
        return api_error(StatusCode::CONFLICT, "conflict", "job is not running");
    }
    guard.job_states.insert(job_id, JobState::Ended);
    guard.job_results.insert(job_id, report);
    guard.event_notify.notify_waiters();
    StatusCode::NO_CONTENT.into_response()
}

/// Real Git Smart HTTP handler backed by `git-http-backend`, verifying `Authorization: Bearer`.
async fn handle_git_http(
    State(state): State<Arc<Mutex<MockBerritState>>>,
    method: Method,
    AxumPath((org, repo, rest)): AxumPath<(String, String, String)>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    body: Bytes,
) -> Response {
    let (repos_root, backend) = {
        let mut guard = state.lock().unwrap();
        let auth = headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        guard.git_auth_headers.push(auth.clone());

        let repo_key = format!("{org}/{repo}");
        let authorized = auth
            .as_deref()
            .and_then(|h| h.strip_prefix("Bearer "))
            .is_some_and(|cred| {
                guard
                    .expected_git_credentials
                    .get(&repo_key)
                    .is_some_and(|valid| valid.contains(cred))
            });
        if !authorized {
            return (StatusCode::UNAUTHORIZED, "unauthorized git fetch").into_response();
        }
        (guard.git_repos_root.clone(), guard.git_http_backend.clone())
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

    let mut child = cmd.spawn().unwrap();
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(&body).await;
    }
    let output = child.wait_with_output().await.unwrap();
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("git-http-backend failed: {stderr}"),
        )
            .into_response();
    }

    let raw = output.stdout;
    let (hdr_bytes, resp_body) = if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        (&raw[..pos], raw[pos + 4..].to_vec())
    } else if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
        (&raw[..pos], raw[pos + 2..].to_vec())
    } else {
        (raw.as_slice(), Vec::new())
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
                axum::http::header::HeaderName::from_bytes(k.as_bytes()),
                axum::http::header::HeaderValue::from_str(v),
            ) {
                resp_headers.insert(name, val);
            }
        }
    }

    (status, resp_headers, resp_body).into_response()
}

fn locate_git_http_backend() -> PathBuf {
    let out = StdCommand::new("git")
        .arg("--exec-path")
        .output()
        .expect("git must be installed for e2e tests");
    assert!(out.status.success());
    let exec_path = String::from_utf8(out.stdout).unwrap();
    let backend = PathBuf::from(exec_path.trim()).join("git-http-backend");
    assert!(
        backend.is_file(),
        "git-http-backend not found at {}",
        backend.display()
    );
    backend
}

fn run_git_test(dir: &Path, args: &[&str]) -> String {
    let out = StdCommand::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: stdout={} stderr={}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

/// Creates a real bare Git repository (SHA-1 or SHA-256) under `<repos_root>/<org>/<repo>.git`
/// with one commit per `(filename, content)` pair pushed to `refs/heads/main`, returning all
/// commit IDs in order.
fn create_git_repo(
    repos_root: &Path,
    org: &str,
    repo: &str,
    sha256: bool,
    commits: &[(&str, &str)],
) -> Vec<CommitId> {
    let bare = repos_root.join(org).join(format!("{repo}.git"));
    fs::create_dir_all(&bare).unwrap();
    if sha256 {
        run_git_test(
            &bare,
            &["init", "--quiet", "--bare", "--object-format=sha256"],
        );
    } else {
        run_git_test(&bare, &["init", "--quiet", "--bare"]);
    }
    run_git_test(&bare, &["config", "http.uploadpack", "true"]);

    let scratch = TempDir::new().unwrap();
    if sha256 {
        run_git_test(
            scratch.path(),
            &["init", "--quiet", "--object-format=sha256"],
        );
    } else {
        run_git_test(scratch.path(), &["init", "--quiet"]);
    }

    let mut commit_ids = Vec::new();
    for (idx, (file_name, content)) in commits.iter().enumerate() {
        let path = scratch.path().join(file_name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, content).unwrap();
        run_git_test(scratch.path(), &["add", "."]);
        run_git_test(
            scratch.path(),
            &[
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "--quiet",
                "-m",
                &format!("commit {idx}"),
            ],
        );
        let sha = run_git_test(scratch.path(), &["rev-parse", "HEAD"]);
        commit_ids.push(sha.trim().parse().unwrap());
    }
    run_git_test(
        scratch.path(),
        &[
            "push",
            "--quiet",
            bare.to_str().unwrap(),
            "HEAD:refs/heads/main",
        ],
    );
    commit_ids
}

fn generate_keys_via_cli(dir: &Path) -> KeyInfoOutput {
    let out = StdCommand::new(env!("CARGO_BIN_EXE_berrit-runner"))
        .args(["keygen", "--output-dir"])
        .arg(dir)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

struct TestEnv {
    _dir: TempDir,
    runner_id: Uuid,
    key_dir: PathBuf,
    state_dir: PathBuf,
    repos_root: PathBuf,
    server: MockServer,
}

impl TestEnv {
    async fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let key_dir = dir.path().join("keys");
        let state_dir = dir.path().join("state");
        let repos_root = dir.path().join("repos");
        fs::create_dir_all(&repos_root).unwrap();

        let key_info = generate_keys_via_cli(&key_dir);
        let pub_keys =
            RunnerPublicKeys::from_pems(&key_info.keys.ml_dsa_65, &key_info.keys.ed25519).unwrap();
        let runner_id = Uuid::parse_str("0193b4c8-7f2e-7a51-9c3d-5e6f70819203").unwrap();
        let server = MockServer::start(runner_id, pub_keys, repos_root.clone()).await;

        Self {
            _dir: dir,
            runner_id,
            key_dir,
            state_dir,
            repos_root,
            server,
        }
    }

    fn base_config(&self) -> RunnerConfig {
        RunnerConfig {
            server_url: self.server.base_url.clone(),
            runner_id: self.runner_id,
            ml_dsa_key_file: self.key_dir.join("ml.key"),
            ed25519_key_file: self.key_dir.join("ed.key"),
            state_dir: self.state_dir.clone(),
            capacity: Capacity::ONE,
            ephemeral: false,
            heartbeat_secs: 1,
            poll_timeout_secs: 1,
            cache_max_bytes: 50 * 1024 * 1024,
            cache_max_age_secs: 3600,
            unregister_on_shutdown: false,
            shutdown_grace_secs: 5,
            log_format: LogFormat::Compact,
            isolation: IsolationSettings::default(),
        }
    }

    fn make_job(&self, id: i64, repo: &str, commit: CommitId, run: &str, trigger: Trigger) -> Job {
        let scope: CacheScope = repo.parse().unwrap();
        Job {
            id,
            repo: scope.clone(),
            remote: format!("{}/git/{repo}", self.server.base_url),
            fetch: "refs/heads/main".to_owned(),
            credential: Zeroizing::new(format!("berrit_job_cred_{id}_secret")),
            commit,
            check: "test".to_owned(),
            run: run.to_owned(),
            trigger,
            timeout: 30,
            change: 1,
            target: "main".to_owned(),
            labels: BTreeSet::new(),
            cache: CacheSpec {
                scope,
                paths: Vec::new(),
            },
            env: BTreeMap::new(),
            oidc_token: Zeroizing::new(format!("eyJ_oidc_secret_token_{id}_xyz")),
        }
    }
}

fn process_is_alive(pid: i32) -> bool {
    Pid::from_raw(pid).is_some_and(|p| test_kill_process(p).is_ok())
}

async fn wait_for_pid_file(path: &Path, timeout: Duration) -> i32 {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Ok(raw) = fs::read_to_string(path)
            && let Ok(pid) = raw.trim().parse::<i32>()
        {
            return pid;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for pid file {}",
            path.display()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_until_dead(pid: i32, timeout: Duration) {
    let deadline = tokio::time::Instant::now() + timeout;
    while process_is_alive(pid) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "grandchild pid {pid} is still alive after kill"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_until<F>(timeout: Duration, description: &str, mut predicate: F)
where
    F: FnMut() -> bool,
{
    let deadline = tokio::time::Instant::now() + timeout;
    while !predicate() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for: {description}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn e2e_full_lifecycle_keygen_sha1_checkout_stream_and_exit_zero() {
    let env = TestEnv::new().await;
    let commits = create_git_repo(
        &env.repos_root,
        "acme",
        "api",
        false,
        &[("hello.txt", "world-from-sha1\n")],
    );

    let job = env.make_job(
        101,
        "acme/api",
        commits[0].clone(),
        "cat hello.txt && echo stderr-line >&2",
        Trigger::Push,
    );
    let expected_auth = format!("Bearer {}", *job.credential);
    env.server.state.lock().unwrap().enqueue_job(job);

    let (tx, rx) = oneshot::channel();
    let cfg = env.base_config();
    let daemon_handle = tokio::spawn(async move {
        daemon::run_with_shutdown(cfg, async {
            let _ = rx.await;
        })
        .await
    });

    let report = env
        .server
        .wait_for_result(101, Duration::from_secs(15))
        .await;
    assert_eq!(report.outcome(), &JobOutcome::Exit(0));

    let _ = tx.send(());
    let exit = daemon_handle.await.unwrap().unwrap();
    assert_eq!(exit, DaemonExit::Shutdown);

    let guard = env.server.state.lock().unwrap();
    let full_log = guard.combined_job_log(101);
    assert!(full_log.contains("##[group]Checkout"), "{full_log}");
    assert!(full_log.contains("##[endgroup]"), "{full_log}");
    assert!(full_log.contains(BARE_SHELL_NOTICE), "{full_log}");
    assert!(full_log.contains("world-from-sha1"), "{full_log}");
    assert!(full_log.contains("stderr-line"), "{full_log}");
    assert!(
        !guard.git_auth_headers.is_empty()
            && guard
                .git_auth_headers
                .iter()
                .all(|h| h.as_deref() == Some(expected_auth.as_str())),
        "all git HTTP fetches must carry Bearer credential: {:?}",
        guard.git_auth_headers
    );
    assert_eq!(
        guard.delete_runner_calls, 0,
        "persistent runner must NOT call DELETE /runners/{{id}} on default shutdown"
    );
}

#[tokio::test]
async fn e2e_sha256_repo_release_trigger_behind_branch_tip_and_env_isolation() {
    let env = TestEnv::new().await;
    let commits = create_git_repo(
        &env.repos_root,
        "acme",
        "sha256-svc",
        true,
        &[("version.txt", "v1-release\n"), ("version.txt", "v2-tip\n")],
    );
    assert_eq!(commits[0].as_str().len(), 64);

    // Release trigger asks for `commits[0]` (behind `refs/heads/main` tip `commits[1]`).
    let mut job = env.make_job(
        202,
        "acme/sha256-svc",
        commits[0].clone(),
        "printf 'VER=%s\\nHEAD=%s\\nSVC=%s\\nENV=%s\\nCMT=%s\\nPREV=%s\\nOIDC_LEN=%s\\nHOST_VAR=%s\\n' \
            \"$(cat version.txt)\" \"$(git rev-parse HEAD)\" \
            \"$BERRIT_SERVICE\" \"$BERRIT_ENVIRONMENT\" \"$BERRIT_COMMIT\" \"$BERRIT_PREVIOUS\" \
            \"${#BERRIT_OIDC_TOKEN}\" \"${CARGO_MANIFEST_DIR:-unset}\" && \
         env | grep -q 'berrit_job_cred_202_secret' && echo CRED_LEAKED || echo CRED_ABSENT",
        Trigger::Release,
    );
    job.env
        .insert("BERRIT_SERVICE".to_owned(), "payments".to_owned());
    job.env
        .insert("BERRIT_ENVIRONMENT".to_owned(), "prod".to_owned());
    job.env
        .insert("BERRIT_COMMIT".to_owned(), commits[0].as_str().to_owned());
    job.env
        .insert("BERRIT_PREVIOUS".to_owned(), "none".to_owned());
    let expected_oidc_len = job.oidc_token.len();

    env.server.state.lock().unwrap().enqueue_job(job);

    let (tx, rx) = oneshot::channel();
    let cfg = env.base_config();
    let daemon_handle = tokio::spawn(async move {
        daemon::run_with_shutdown(cfg, async {
            let _ = rx.await;
        })
        .await
    });

    let report = env
        .server
        .wait_for_result(202, Duration::from_secs(15))
        .await;
    assert_eq!(report.outcome(), &JobOutcome::Exit(0));

    let _ = tx.send(());
    let _ = daemon_handle.await.unwrap().unwrap();

    let log = env.server.state.lock().unwrap().combined_job_log(202);
    assert!(
        log.contains("VER=v1-release"),
        "must check out commit behind tip, not FETCH_HEAD: {log}"
    );
    assert!(!log.contains("v2-tip"), "{log}");
    assert!(log.contains(&format!("HEAD={}", commits[0])), "{log}");
    assert!(log.contains("SVC=payments"), "{log}");
    assert!(log.contains("ENV=prod"), "{log}");
    assert!(log.contains(&format!("CMT={}", commits[0])), "{log}");
    assert!(log.contains("PREV=none"), "{log}");
    assert!(
        log.contains(&format!("OIDC_LEN={expected_oidc_len}")),
        "{log}"
    );
    assert!(
        log.contains("HOST_VAR=unset"),
        "non-allowlisted host env must be stripped: {log}"
    );
    assert!(
        log.contains("CRED_ABSENT"),
        "git credential must never enter job env: {log}"
    );
    assert!(!log.contains("CRED_LEAKED"), "{log}");
}

#[tokio::test]
async fn e2e_expired_session_401_renewal_preserves_running_job_and_handles_429_log() {
    let env = TestEnv::new().await;
    let commits = create_git_repo(
        &env.repos_root,
        "acme",
        "renew",
        false,
        &[("README.md", "ok\n")],
    );

    let job = env.make_job(
        303,
        "acme/renew",
        commits[0].clone(),
        "echo chunk-one && sleep 2 && echo chunk-two",
        Trigger::Push,
    );
    {
        let mut guard = env.server.state.lock().unwrap();
        guard.enqueue_job(job);
        guard.expire_session_on_first_log.insert(303);
        guard.force_429_log_once.insert(303);
    }

    let (tx, rx) = oneshot::channel();
    let cfg = env.base_config();
    let daemon_handle = tokio::spawn(async move {
        daemon::run_with_shutdown(cfg, async {
            let _ = rx.await;
        })
        .await
    });

    let report = env
        .server
        .wait_for_result(303, Duration::from_secs(20))
        .await;
    assert_eq!(report.outcome(), &JobOutcome::Exit(0));

    let _ = tx.send(());
    let _ = daemon_handle.await.unwrap().unwrap();

    let guard = env.server.state.lock().unwrap();
    assert!(
        guard.handshakes.len() >= 2,
        "expected initial handshake + renewal: {:?}",
        guard.handshakes
    );
    assert!(
        !guard.handshakes[0].renewing,
        "first handshake must be cold start"
    );
    assert!(
        guard.handshakes[1..]
            .iter()
            .any(|h| h.renewing && h.had_bearer),
        "401 renewal MUST send old/expired bearer so running job is preserved: {:?}",
        guard.handshakes
    );
    let log = guard.combined_job_log(303);
    assert!(
        log.contains("chunk-one"),
        "429 requeue must not drop bytes: {log}"
    );
    assert!(log.contains("chunk-two"), "{log}");
}

#[tokio::test]
async fn e2e_secret_masking_across_chunks_and_cr_lines() {
    let env = TestEnv::new().await;
    let commits = create_git_repo(&env.repos_root, "acme", "mask", false, &[("f.txt", "x\n")]);

    let mut job = env.make_job(
        404,
        "acme/mask",
        commits[0].clone(),
        // Print OIDC token split across timed chunks AND inside a `\r`-delimited line.
        "tok=\"$BERRIT_OIDC_TOKEN\"; \
         half=$(( ${#tok} / 2 )); \
         p1=$(printf '%s' \"$tok\" | cut -c1-$half); \
         p2=$(printf '%s' \"$tok\" | cut -c$((half + 1))-); \
         printf 'split:%s' \"$p1\"; sleep 1; printf '%s\\n' \"$p2\"; \
         printf 'progress\\rsecret=%s\\rdone\\n' \"$tok\"",
        Trigger::Push,
    );
    job.oidc_token = Zeroizing::new("eyJ_SUPER_SECRET_OIDC_TOKEN_9876543210".to_owned());
    let raw_oidc = (*job.oidc_token).clone();
    let raw_cred = (*job.credential).clone();
    env.server.state.lock().unwrap().enqueue_job(job);

    let (tx, rx) = oneshot::channel();
    let cfg = env.base_config();
    let daemon_handle = tokio::spawn(async move {
        daemon::run_with_shutdown(cfg, async {
            let _ = rx.await;
        })
        .await
    });

    let report = env
        .server
        .wait_for_result(404, Duration::from_secs(15))
        .await;
    assert_eq!(report.outcome(), &JobOutcome::Exit(0));

    let _ = tx.send(());
    let _ = daemon_handle.await.unwrap().unwrap();

    let guard = env.server.state.lock().unwrap();
    let streamed = String::from_utf8_lossy(guard.job_logs.get(&404).map_or(&[][..], Vec::as_slice));
    let result_log = report.log().unwrap_or("");
    let combined = guard.combined_job_log(404);

    assert!(
        !streamed.contains(&raw_oidc),
        "raw OIDC leaked in /log: {streamed}"
    );
    assert!(
        !result_log.contains(&raw_oidc),
        "raw OIDC leaked in /result: {result_log}"
    );
    assert!(
        !combined.contains(&raw_oidc),
        "raw OIDC leaked across boundary: {combined}"
    );
    assert!(!combined.contains(&raw_cred), "raw cred leaked: {combined}");
    assert!(
        combined.contains("split:***"),
        "split secret must be masked to ***: {combined}"
    );
    assert!(
        combined.contains("secret=***"),
        "CR-line secret must be masked to ***: {combined}"
    );
}

#[tokio::test]
async fn e2e_cancellation_via_job_state_kills_grandchild_and_skips_result() {
    let env = TestEnv::new().await;
    let commits = create_git_repo(
        &env.repos_root,
        "acme",
        "cancel-poll",
        false,
        &[("f.txt", "x\n")],
    );

    let pid_file = env.state_dir.join("grandchild-poll.pid");
    let run_cmd = format!("sleep 120 & echo $! > '{}' && wait", pid_file.display());
    let job = env.make_job(
        505,
        "acme/cancel-poll",
        commits[0].clone(),
        &run_cmd,
        Trigger::Push,
    );
    env.server.state.lock().unwrap().enqueue_job(job);

    let (tx, rx) = oneshot::channel();
    let cfg = env.base_config();
    let daemon_handle = tokio::spawn(async move {
        daemon::run_with_shutdown(cfg, async {
            let _ = rx.await;
        })
        .await
    });

    let grandchild_pid = wait_for_pid_file(&pid_file, Duration::from_secs(10)).await;
    assert!(process_is_alive(grandchild_pid));

    // Flip job state to Cancelled; runner polls GET /jobs/505 every heartbeat_secs (1s).
    env.server
        .state
        .lock()
        .unwrap()
        .job_states
        .insert(505, JobState::Cancelled);

    wait_until_dead(grandchild_pid, Duration::from_secs(10)).await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    let _ = tx.send(());
    let _ = daemon_handle.await.unwrap().unwrap();

    assert!(
        !env.server
            .state
            .lock()
            .unwrap()
            .job_results
            .contains_key(&505),
        "cancelled job must skip POST /jobs/{{id}}/result"
    );
}

#[tokio::test]
async fn e2e_cancellation_via_log_409_kills_grandchild_and_skips_result() {
    let env = TestEnv::new().await;
    let commits = create_git_repo(
        &env.repos_root,
        "acme",
        "cancel-409",
        false,
        &[("f.txt", "x\n")],
    );

    let pid_file = env.state_dir.join("grandchild-409.pid");
    let run_cmd = format!(
        "sleep 120 & echo $! > '{}' && while true; do echo trigger-log-post; sleep 0.25; done",
        pid_file.display()
    );
    let job = env.make_job(
        506,
        "acme/cancel-409",
        commits[0].clone(),
        &run_cmd,
        Trigger::Push,
    );
    env.server.state.lock().unwrap().enqueue_job(job);

    let (tx, rx) = oneshot::channel();
    let mut cfg = env.base_config();
    // Make GET /jobs/{id} cadence long (30s) so cancellation MUST come from 409 on POST /log!
    cfg.heartbeat_secs = 30;
    let daemon_handle = tokio::spawn(async move {
        daemon::run_with_shutdown(cfg, async {
            let _ = rx.await;
        })
        .await
    });

    let grandchild_pid = wait_for_pid_file(&pid_file, Duration::from_secs(10)).await;
    assert!(process_is_alive(grandchild_pid));

    // Inject 409 Conflict on the next POST /jobs/506/log once the grandchild is confirmed running.
    env.server
        .state
        .lock()
        .unwrap()
        .force_409_on_log
        .insert(506);

    wait_until_dead(grandchild_pid, Duration::from_secs(8)).await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    let _ = tx.send(());
    let _ = daemon_handle.await.unwrap().unwrap();

    assert!(
        !env.server
            .state
            .lock()
            .unwrap()
            .job_results
            .contains_key(&506),
        "409-cancelled job must skip POST /jobs/{{id}}/result"
    );
}

#[tokio::test]
async fn e2e_timeout_kills_grandchild_tree_and_reports_error() {
    let env = TestEnv::new().await;
    let commits = create_git_repo(
        &env.repos_root,
        "acme",
        "timeout",
        false,
        &[("f.txt", "x\n")],
    );

    let pid_file = env.state_dir.join("grandchild-timeout.pid");
    let run_cmd = format!(
        "sleep 120 & echo $! > '{}' && echo starting-long-job && wait",
        pid_file.display()
    );
    let mut job = env.make_job(
        606,
        "acme/timeout",
        commits[0].clone(),
        &run_cmd,
        Trigger::Push,
    );
    job.timeout = 2;
    env.server.state.lock().unwrap().enqueue_job(job);

    let (tx, rx) = oneshot::channel();
    let cfg = env.base_config();
    let daemon_handle = tokio::spawn(async move {
        daemon::run_with_shutdown(cfg, async {
            let _ = rx.await;
        })
        .await
    });

    let grandchild_pid = wait_for_pid_file(&pid_file, Duration::from_secs(10)).await;
    let report = env
        .server
        .wait_for_result(606, Duration::from_secs(15))
        .await;
    wait_until_dead(grandchild_pid, Duration::from_secs(5)).await;

    let _ = tx.send(());
    let _ = daemon_handle.await.unwrap().unwrap();

    match report.outcome() {
        JobOutcome::Error(summary) => {
            assert!(
                summary.as_str().contains("timed out"),
                "expected timeout error summary, got: {summary}"
            );
        }
        other @ JobOutcome::Exit(_) => {
            panic!("expected JobOutcome::Error for timeout, got {other:?}")
        }
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn e2e_cache_restore_save_on_nonzero_exit_symlink_defense_and_keep_eviction() {
    let env = TestEnv::new().await;
    let commits_a = create_git_repo(
        &env.repos_root,
        "acme",
        "cache-a",
        false,
        &[("f.txt", "a\n")],
    );
    let commits_b = create_git_repo(
        &env.repos_root,
        "acme",
        "cache-b",
        false,
        &[("f.txt", "b\n")],
    );

    let host_secret_dir = TempDir::new().unwrap();
    let host_secret_file = host_secret_dir.path().join("secret.txt");
    fs::write(&host_secret_file, "HOST_SECRET_SHOULD_NEVER_BE_CACHED").unwrap();

    let cache_paths: Vec<RepoPath> = vec!["target".parse().unwrap(), "evil_link".parse().unwrap()];

    // Job 1: populates `target/data.txt` (large enough to exceed budget later) and exits 42!
    let mut job1 = env.make_job(
        701,
        "acme/cache-a",
        commits_a[0].clone(),
        "mkdir -p target && printf 'cached-from-nonzero-exit' > target/data.txt && exit 42",
        Trigger::Push,
    );
    job1.cache.paths = cache_paths.clone();

    // Job 2: verifies `target/data.txt` was restored even though Job 1 exited 42, then replaces
    // `evil_link` with a symlink pointing outside checkout -> save must refuse to copy it!
    let mut job2 = env.make_job(
        702,
        "acme/cache-a",
        commits_a[0].clone(),
        &format!(
            "echo RESTORED=$(cat target/data.txt) && ln -s '{}' evil_link",
            host_secret_file.display()
        ),
        Trigger::Push,
    );
    job2.cache.paths = cache_paths.clone();

    // Job 3: runs on `acme/cache-b` with a larger payload while `keep` protects `acme/cache-b`
    // and budget forces eviction of `acme/cache-a`!
    let mut job3 = env.make_job(
        703,
        "acme/cache-b",
        commits_b[0].clone(),
        "mkdir -p target && dd if=/dev/zero of=target/big.bin bs=1024 count=40 2>/dev/null",
        Trigger::Push,
    );
    job3.cache.paths = vec!["target".parse().unwrap()];

    {
        let mut guard = env.server.state.lock().unwrap();
        // Keep `acme/cache-a` warm across jobs 1 & 2, then drop it from `keep` before job 3.
        guard.keep_scopes = vec![
            "acme/cache-a".parse().unwrap(),
            "acme/cache-b".parse().unwrap(),
        ];
        guard.enqueue_job(job1);
        guard.enqueue_job(job2);
    }

    let (tx, rx) = oneshot::channel();
    let mut cfg = env.base_config();
    // Small budget so once `acme/cache-a` leaves `keep`, it is evicted while kept `acme/cache-b` stays.
    cfg.cache_max_bytes = 1024;
    let daemon_handle = tokio::spawn(async move {
        daemon::run_with_shutdown(cfg, async {
            let _ = rx.await;
        })
        .await
    });

    let r1 = env
        .server
        .wait_for_result(701, Duration::from_secs(15))
        .await;
    assert_eq!(r1.outcome(), &JobOutcome::Exit(42));

    let r2 = env
        .server
        .wait_for_result(702, Duration::from_secs(15))
        .await;
    assert_eq!(r2.outcome(), &JobOutcome::Exit(0));

    let log2 = env.server.state.lock().unwrap().combined_job_log(702);
    assert!(
        log2.contains("RESTORED=cached-from-nonzero-exit"),
        "cache must be saved on non-zero exit and restored to next job: {log2}"
    );
    assert!(log2.contains("##[group]Restore cache"), "{log2}");
    // Verify `evil_link` was NEVER saved into the cache directory!
    let evil_cached = env.state_dir.join("caches/acme/cache-a/cache/evil_link");
    assert!(
        fs::symlink_metadata(&evil_cached).is_err(),
        "escaping symlink must never be copied into cache"
    );

    // Drop `acme/cache-a` from Berrit's `keep` list and run job 3 on `acme/cache-b`.
    {
        let mut guard = env.server.state.lock().unwrap();
        guard.keep_scopes = vec!["acme/cache-b".parse().unwrap()];
        guard.enqueue_job(job3);
    }

    let r3 = env
        .server
        .wait_for_result(703, Duration::from_secs(15))
        .await;
    assert_eq!(r3.outcome(), &JobOutcome::Exit(0));

    // Wait via deadline polling until the next heartbeat/idle poll delivers the updated `keep`
    // list and evicts the over-budget non-kept scope `acme/cache-a`.
    let scope_a: CacheScope = "acme/cache-a".parse().unwrap();
    let scope_b: CacheScope = "acme/cache-b".parse().unwrap();
    wait_until(
        Duration::from_secs(15),
        "eviction of non-kept acme/cache-a caches and bare git scope",
        || {
            !scope_root_dir(&env.state_dir.join("caches"), &scope_a).exists()
                && !scope_root_dir(&env.state_dir.join("scopes"), &scope_a).exists()
        },
    )
    .await;

    let _ = tx.send(());
    let _ = daemon_handle.await.unwrap().unwrap();

    assert!(
        !scope_root_dir(&env.state_dir.join("caches"), &scope_a).exists(),
        "non-kept scope acme/cache-a must be evicted when over budget"
    );
    assert!(
        !scope_root_dir(&env.state_dir.join("scopes"), &scope_a).exists(),
        "non-kept bare git scope acme/cache-a must be evicted when over budget"
    );
    assert!(
        scope_root_dir(&env.state_dir.join("caches"), &scope_b).exists(),
        "kept scope acme/cache-b must survive eviction even when over budget"
    );
}

#[tokio::test]
async fn e2e_ephemeral_runner_exits_cleanly_after_one_job() {
    let env = TestEnv::new().await;
    let commits = create_git_repo(&env.repos_root, "acme", "eph", false, &[("f.txt", "eph\n")]);

    let job1 = env.make_job(
        801,
        "acme/eph",
        commits[0].clone(),
        "echo one-shot",
        Trigger::Push,
    );
    let job2 = env.make_job(
        802,
        "acme/eph",
        commits[0].clone(),
        "echo never-run",
        Trigger::Push,
    );
    {
        let mut guard = env.server.state.lock().unwrap();
        guard.enqueue_job(job1);
        guard.enqueue_job(job2);
    }

    let mut cfg = env.base_config();
    cfg.ephemeral = true;
    cfg.capacity = Capacity::ONE;
    cfg.unregister_on_shutdown = true;

    let exit = tokio::time::timeout(
        Duration::from_secs(15),
        daemon::run_with_shutdown(cfg, std::future::pending()),
    )
    .await
    .expect("ephemeral runner must exit cleanly on its own after 1 job")
    .unwrap();

    assert_eq!(exit, DaemonExit::EphemeralCompleted);

    let guard = env.server.state.lock().unwrap();
    assert_eq!(
        guard.next_calls, 1,
        "ephemeral runner must NEVER poll /next a second time"
    );
    assert_eq!(
        guard.job_results.get(&801).map(JobReport::outcome),
        Some(&JobOutcome::Exit(0))
    );
    assert!(!guard.job_results.contains_key(&802));
}

#[tokio::test]
async fn e2e_concurrent_capacity_two_same_repo() {
    let env = TestEnv::new().await;
    let commits = create_git_repo(
        &env.repos_root,
        "acme",
        "shared",
        false,
        &[("data.txt", "concurrent-ok\n")],
    );

    // Synchronization barrier: job 901 creates `ready-1` and waits for `ready-2`, while job 902
    // creates `ready-2` and waits for `ready-1`. Neither can complete unless BOTH run simultaneously!
    let ready1 = env.state_dir.join("ready-1");
    let ready2 = env.state_dir.join("ready-2");
    let cmd1 = format!(
        "touch '{}' && i=0; while [ ! -e '{}' ] && [ $i -lt 100 ]; do sleep 0.05; i=$((i+1)); done; [ -e '{}' ] && cat data.txt",
        ready1.display(),
        ready2.display(),
        ready2.display()
    );
    let cmd2 = format!(
        "touch '{}' && i=0; while [ ! -e '{}' ] && [ $i -lt 100 ]; do sleep 0.05; i=$((i+1)); done; [ -e '{}' ] && cat data.txt",
        ready2.display(),
        ready1.display(),
        ready1.display()
    );

    let mut job1 = env.make_job(901, "acme/shared", commits[0].clone(), &cmd1, Trigger::Push);
    let mut job2 = env.make_job(902, "acme/shared", commits[0].clone(), &cmd2, Trigger::Push);
    job1.cache.paths = vec!["build".parse().unwrap()];
    job2.cache.paths = vec!["build".parse().unwrap()];
    {
        let mut guard = env.server.state.lock().unwrap();
        guard.enqueue_job(job1);
        guard.enqueue_job(job2);
    }

    let (tx, rx) = oneshot::channel();
    let mut cfg = env.base_config();
    cfg.capacity = Capacity::new(2).unwrap();
    let daemon_handle = tokio::spawn(async move {
        daemon::run_with_shutdown(cfg, async {
            let _ = rx.await;
        })
        .await
    });

    let r1 = env
        .server
        .wait_for_result(901, Duration::from_secs(15))
        .await;
    let r2 = env
        .server
        .wait_for_result(902, Duration::from_secs(15))
        .await;
    assert_eq!(r1.outcome(), &JobOutcome::Exit(0));
    assert_eq!(r2.outcome(), &JobOutcome::Exit(0));

    let _ = tx.send(());
    let _ = daemon_handle.await.unwrap().unwrap();
}

fn bwrap_user_namespaces_available() -> bool {
    StdCommand::new("bwrap")
        .args([
            "--ro-bind",
            "/",
            "/",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--unshare-pid",
            "--unshare-uts",
            "--unshare-ipc",
            "--",
            "/bin/sh",
            "-c",
            "true",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn find_bwrap_cmdline_for_workdir(marker: &str) -> Option<Vec<String>> {
    let entries = fs::read_dir("/proc").ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid_str) = name.to_str() else {
            continue;
        };
        if !pid_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(raw) = fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        if raw.is_empty() {
            continue;
        }
        let args: Vec<String> = raw
            .split(|&b| b == 0)
            .filter(|part| !part.is_empty())
            .map(|part| String::from_utf8_lossy(part).into_owned())
            .collect();
        if args.first().is_some_and(|p| p.ends_with("bwrap"))
            && args.iter().any(|a| a.contains(marker))
        {
            return Some(args);
        }
    }
    None
}

#[tokio::test]
async fn e2e_bubblewrap_isolation_and_cmdline_redaction() {
    if !bwrap_user_namespaces_available() {
        eprintln!("skipping bubblewrap e2e test: user namespaces unavailable in this sandbox");
        return;
    }

    let env = TestEnv::new().await;
    let commits = create_git_repo(
        &env.repos_root,
        "acme",
        "sandbox",
        false,
        &[("ok.txt", "inside-bwrap\n")],
    );

    let mut job = env.make_job(
        1001,
        "acme/sandbox",
        commits[0].clone(),
        "printf 'CONTENT=%s\\nOIDC_LEN=%s\\nHOST_VAR=%s\\n' \
            \"$(cat ok.txt)\" \"${#BERRIT_OIDC_TOKEN}\" \"${CARGO_MANIFEST_DIR:-unset}\" && sleep 2",
        Trigger::Push,
    );
    job.oidc_token = Zeroizing::new("eyJ_BWRAP_CMDLINE_MUST_NOT_SEE_THIS".to_owned());
    let oidc_secret = (*job.oidc_token).clone();
    let oidc_len = oidc_secret.len();
    env.server.state.lock().unwrap().enqueue_job(job);

    let (tx, rx) = oneshot::channel();
    let mut cfg = env.base_config();
    cfg.isolation = IsolationSettings {
        mode: IsolationModeKind::Bubblewrap,
        bubblewrap: BubblewrapSettings {
            bind_nix_store: Path::new("/nix/store").exists(),
            bind_nix_daemon: false,
            share_net: true,
            use_nixos_defaults: true,
            extra_ro_binds: Vec::new(),
        },
    };
    let daemon_handle = tokio::spawn(async move {
        daemon::run_with_shutdown(cfg, async {
            let _ = rx.await;
        })
        .await
    });

    // Observe the live `bwrap` process in `/proc` and assert its cmdline holds zero secrets!
    let mut observed_cmdline = None;
    let probe_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < probe_deadline {
        if let Some(cmdline) = find_bwrap_cmdline_for_workdir("job-1001-") {
            observed_cmdline = Some(cmdline);
            break;
        }
        if env
            .server
            .state
            .lock()
            .unwrap()
            .job_results
            .contains_key(&1001)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let report = env
        .server
        .wait_for_result(1001, Duration::from_secs(15))
        .await;
    assert_eq!(report.outcome(), &JobOutcome::Exit(0));

    let _ = tx.send(());
    let _ = daemon_handle.await.unwrap().unwrap();

    let log = env.server.state.lock().unwrap().combined_job_log(1001);
    assert!(log.contains("CONTENT=inside-bwrap"), "{log}");
    assert!(log.contains(&format!("OIDC_LEN={oidc_len}")), "{log}");
    assert!(log.contains("HOST_VAR=unset"), "{log}");

    let cmdline = observed_cmdline.expect("expected to observe live bwrap process in /proc");
    assert!(
        cmdline.iter().any(|a| a == "--args"),
        "bwrap must receive env via --args <fd>: {cmdline:?}"
    );
    assert!(
        !cmdline.iter().any(|a| a == "--setenv" || a == "--clearenv"),
        "bwrap cmdline must never contain --setenv/--clearenv: {cmdline:?}"
    );
    assert!(
        cmdline.iter().all(|a| !a.contains(&oidc_secret)),
        "bwrap cmdline must never expose BERRIT_OIDC_TOKEN: {cmdline:?}"
    );
}

#[test]
fn e2e_cli_keygen_if_missing_fingerprint_and_version() {
    let bin = env!("CARGO_BIN_EXE_berrit-runner");

    let ver = StdCommand::new(bin).arg("version").output().unwrap();
    assert!(ver.status.success());
    assert!(String::from_utf8_lossy(&ver.stdout).starts_with("berrit-runner "));

    let ver_flag = StdCommand::new(bin).arg("--version").output().unwrap();
    assert!(ver_flag.status.success());

    let dir = TempDir::new().unwrap();
    let key_dir = dir.path().join("runner-keys");

    // 1. Fresh keygen with --json.
    let gen1 = StdCommand::new(bin)
        .args(["keygen", "--output-dir"])
        .arg(&key_dir)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        gen1.status.success(),
        "keygen stderr: {}",
        String::from_utf8_lossy(&gen1.stderr)
    );
    let info1: KeyInfoOutput = serde_json::from_slice(&gen1.stdout).unwrap();
    assert!(info1.fingerprint.starts_with("SHA256:"));
    assert!(
        info1
            .keys
            .ml_dsa_65
            .starts_with("-----BEGIN PUBLIC KEY-----")
    );
    assert!(info1.keys.ed25519.starts_with("-----BEGIN PUBLIC KEY-----"));

    // Verify strict permissions: 0700 dir, 0600 private keys, 0644 public keys.
    assert_eq!(fs::metadata(&key_dir).unwrap().mode() & 0o777, 0o700);
    assert_eq!(
        fs::metadata(key_dir.join("ml.key")).unwrap().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(key_dir.join("ed.key")).unwrap().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(key_dir.join("ml.pub")).unwrap().mode() & 0o777,
        0o644
    );
    assert_eq!(
        fs::metadata(key_dir.join("ed.pub")).unwrap().mode() & 0o777,
        0o644
    );

    // 2. Re-running without --force or --if-missing fails.
    let fail = StdCommand::new(bin)
        .args(["keygen", "--output-dir"])
        .arg(&key_dir)
        .output()
        .unwrap();
    assert!(!fail.status.success());

    // 3. Re-running with --if-missing succeeds idempotently with identical fingerprint & keys.
    let gen2 = StdCommand::new(bin)
        .args(["keygen", "--output-dir"])
        .arg(&key_dir)
        .args(["--if-missing", "--json"])
        .output()
        .unwrap();
    assert!(gen2.status.success());
    let info2: KeyInfoOutput = serde_json::from_slice(&gen2.stdout).unwrap();
    assert_eq!(info1, info2);

    // 4. `fingerprint` CLI matches for private keys (plain and --json).
    let fp_plain = StdCommand::new(bin)
        .args(["fingerprint", "--ml-dsa-key"])
        .arg(key_dir.join("ml.key"))
        .arg("--ed25519-key")
        .arg(key_dir.join("ed.key"))
        .output()
        .unwrap();
    assert!(fp_plain.status.success());
    assert_eq!(
        String::from_utf8_lossy(&fp_plain.stdout).trim(),
        info1.fingerprint
    );

    let fp_json = StdCommand::new(bin)
        .args(["fingerprint", "--ml-dsa-key"])
        .arg(key_dir.join("ml.key"))
        .arg("--ed25519-key")
        .arg(key_dir.join("ed.key"))
        .arg("--json")
        .output()
        .unwrap();
    assert!(fp_json.status.success());
    let info3: KeyInfoOutput = serde_json::from_slice(&fp_json.stdout).unwrap();
    assert_eq!(info3, info1);
}

#[tokio::test]
async fn e2e_unregister_on_shutdown_and_next_429_retry_after() {
    let env = TestEnv::new().await;
    let commits = create_git_repo(
        &env.repos_root,
        "acme",
        "backoff",
        false,
        &[("f.txt", "ok\n")],
    );

    let job = env.make_job(
        1101,
        "acme/backoff",
        commits[0].clone(),
        "echo after-rate-limit",
        Trigger::Push,
    );
    {
        let mut guard = env.server.state.lock().unwrap();
        guard.next_queue.push_back(NextAction::RateLimit(1));
        guard.enqueue_job(job);
    }

    let (tx, rx) = oneshot::channel();
    let mut cfg = env.base_config();
    cfg.unregister_on_shutdown = true;
    let daemon_handle = tokio::spawn(async move {
        daemon::run_with_shutdown(cfg, async {
            let _ = rx.await;
        })
        .await
    });

    let report = env
        .server
        .wait_for_result(1101, Duration::from_secs(15))
        .await;
    assert_eq!(report.outcome(), &JobOutcome::Exit(0));

    let _ = tx.send(());
    let exit = daemon_handle.await.unwrap().unwrap();
    assert_eq!(exit, DaemonExit::Shutdown);

    let guard = env.server.state.lock().unwrap();
    assert_eq!(
        guard.delete_runner_calls, 1,
        "unregister_on_shutdown=true must call DELETE /runners/{{id}} once on shutdown"
    );
    assert!(guard.combined_job_log(1101).contains("after-rate-limit"));
}

#[tokio::test]
async fn e2e_bubblewrap_git_log_and_status_via_bare_objects_ro_bind() {
    if !bwrap_user_namespaces_available() {
        eprintln!("skipping bubblewrap git e2e test: user namespaces unavailable in this sandbox");
        return;
    }

    let env = TestEnv::new().await;
    let commits = create_git_repo(
        &env.repos_root,
        "acme",
        "bwrap-git",
        false,
        &[("first.txt", "one\n"), ("second.txt", "two\n")],
    );

    let job = env.make_job(
        1201,
        "acme/bwrap-git",
        commits[1].clone(),
        "git status --short && \
         printf 'HEAD=%s\\n' \"$(git rev-parse HEAD)\" && \
         git log --format='MSG:%s' -n 2 && \
         alt=$(cat .git/objects/info/alternates) && \
         if touch \"$alt/ro-probe\" 2>/dev/null; then echo ALT_WRITABLE; exit 1; else echo ALT_READONLY; fi",
        Trigger::Push,
    );
    env.server.state.lock().unwrap().enqueue_job(job);

    let (tx, rx) = oneshot::channel();
    let mut cfg = env.base_config();
    cfg.isolation = IsolationSettings {
        mode: IsolationModeKind::Bubblewrap,
        bubblewrap: BubblewrapSettings {
            bind_nix_store: Path::new("/nix/store").exists(),
            bind_nix_daemon: false,
            share_net: true,
            use_nixos_defaults: true,
            extra_ro_binds: Vec::new(),
        },
    };
    let daemon_handle = tokio::spawn(async move {
        daemon::run_with_shutdown(cfg, async {
            let _ = rx.await;
        })
        .await
    });

    let report = env
        .server
        .wait_for_result(1201, Duration::from_secs(15))
        .await;
    assert_eq!(report.outcome(), &JobOutcome::Exit(0));

    let _ = tx.send(());
    let _ = daemon_handle.await.unwrap().unwrap();

    let log = env.server.state.lock().unwrap().combined_job_log(1201);
    assert!(log.contains(&format!("HEAD={}", commits[1])), "{log}");
    assert!(log.contains("MSG:commit 1"), "{log}");
    assert!(log.contains("MSG:commit 0"), "{log}");
    assert!(log.contains("ALT_READONLY"), "{log}");
    assert!(!log.contains("ALT_WRITABLE"), "{log}");
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn e2e_readonly_0555_workdir_and_cache_cleanup_plus_startup_sweep() {
    let env = TestEnv::new().await;
    let commits_a = create_git_repo(
        &env.repos_root,
        "acme",
        "ro-clean",
        false,
        &[("f.txt", "ro\n")],
    );
    let commits_b = create_git_repo(
        &env.repos_root,
        "acme",
        "ro-keep",
        false,
        &[("f.txt", "keep\n")],
    );

    // Seed a stale `0555` job workspace BEFORE daemon startup to verify startup sweep cleans it.
    let stale_ro_dir = env.state_dir.join("work/job-9999-stale/repo/locked");
    fs::create_dir_all(&stale_ro_dir).unwrap();
    let stale_ro_file = stale_ro_dir.join("data.txt");
    fs::write(&stale_ro_file, "stale").unwrap();
    fs::set_permissions(&stale_ro_file, fs::Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(&stale_ro_dir, fs::Permissions::from_mode(0o555)).unwrap();

    // Job 1 creates 0555 directories and 0444 files in both workdir and cached `target/`.
    let mut job1 = env.make_job(
        1301,
        "acme/ro-clean",
        commits_a[0].clone(),
        "mkdir -p ro_work/sub target/ro_cache && \
         printf 'work-ro' > ro_work/sub/file.txt && \
         printf 'cache-ro' > target/ro_cache/item.txt && \
         chmod 0444 ro_work/sub/file.txt target/ro_cache/item.txt && \
         chmod 0555 ro_work/sub ro_work target/ro_cache",
        Trigger::Push,
    );
    job1.cache.paths = vec!["target".parse().unwrap()];

    {
        let mut guard = env.server.state.lock().unwrap();
        guard.keep_scopes = vec![
            "acme/ro-clean".parse().unwrap(),
            "acme/ro-keep".parse().unwrap(),
        ];
        guard.enqueue_job(job1);
    }

    let (tx, rx) = oneshot::channel();
    let mut cfg = env.base_config();
    cfg.cache_max_bytes = 512;
    let daemon_handle = tokio::spawn(async move {
        daemon::run_with_shutdown(cfg, async {
            let _ = rx.await;
        })
        .await
    });

    let r1 = env
        .server
        .wait_for_result(1301, Duration::from_secs(15))
        .await;
    assert_eq!(r1.outcome(), &JobOutcome::Exit(0));

    // Startup sweep removed the stale dir AND post-job cleanup removed job 1301's 0555 workdir.
    assert!(
        !env.state_dir.join("work/job-9999-stale").exists(),
        "startup sweep must remove stale 0555 job-* workdir"
    );
    wait_until(
        Duration::from_secs(10),
        "removal of job 1301 0555 workdir",
        || {
            fs::read_dir(env.state_dir.join("work"))
                .ok()
                .is_none_or(|entries| {
                    entries
                        .flatten()
                        .all(|e| !e.file_name().to_string_lossy().starts_with("job-"))
                })
        },
    )
    .await;

    // Manually chmod the saved cache directory to 0555, drop `acme/ro-clean` from `keep`, and run
    // a second job over budget so eviction MUST force-remove the 0555 cache tree cleanly.
    let scope_a: CacheScope = "acme/ro-clean".parse().unwrap();
    let cached_ro_dir =
        scope_root_dir(&env.state_dir.join("caches"), &scope_a).join("cache/target/ro_cache");
    let cached_ro_file = cached_ro_dir.join("item.txt");
    fs::set_permissions(&cached_ro_file, fs::Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(&cached_ro_dir, fs::Permissions::from_mode(0o555)).unwrap();

    let mut job2 = env.make_job(
        1302,
        "acme/ro-keep",
        commits_b[0].clone(),
        "mkdir -p target && dd if=/dev/zero of=target/pad.bin bs=1024 count=8 2>/dev/null",
        Trigger::Push,
    );
    job2.cache.paths = vec!["target".parse().unwrap()];
    {
        let mut guard = env.server.state.lock().unwrap();
        guard.keep_scopes = vec!["acme/ro-keep".parse().unwrap()];
        guard.enqueue_job(job2);
    }

    let r2 = env
        .server
        .wait_for_result(1302, Duration::from_secs(15))
        .await;
    assert_eq!(r2.outcome(), &JobOutcome::Exit(0));

    wait_until(
        Duration::from_secs(15),
        "eviction of 0555 acme/ro-clean cache and git scope",
        || {
            !scope_root_dir(&env.state_dir.join("caches"), &scope_a).exists()
                && !scope_root_dir(&env.state_dir.join("scopes"), &scope_a).exists()
        },
    )
    .await;

    let _ = tx.send(());
    let _ = daemon_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn e2e_top_level_fifo_cache_save_preserves_prior_cache_and_siblings() {
    let env = TestEnv::new().await;
    let commits = create_git_repo(
        &env.repos_root,
        "acme",
        "fifo-e2e",
        false,
        &[("f.txt", "ok\n")],
    );
    let paths: Vec<RepoPath> = vec!["maybe_fifo".parse().unwrap(), "good".parse().unwrap()];

    // Job 1 seeds a valid cached regular file at `maybe_fifo` and `good/item.txt`.
    let mut job1 = env.make_job(
        1401,
        "acme/fifo-e2e",
        commits[0].clone(),
        "mkdir -p good && printf 'prior-valid-cache' > maybe_fifo && printf 'good-v1' > good/item.txt",
        Trigger::Push,
    );
    job1.cache.paths = paths.clone();

    // Job 2 replaces `maybe_fifo` with a real FIFO and updates `good/item.txt`.
    let mut job2 = env.make_job(
        1402,
        "acme/fifo-e2e",
        commits[0].clone(),
        "rm -f maybe_fifo && mkfifo maybe_fifo && printf 'good-v2' > good/item.txt",
        Trigger::Push,
    );
    job2.cache.paths = paths.clone();

    // Job 3 restores into a fresh checkout and inspects both entries.
    let mut job3 = env.make_job(
        1403,
        "acme/fifo-e2e",
        commits[0].clone(),
        "printf 'PRIOR=%s\\nGOOD=%s\\n' \"$(cat maybe_fifo)\" \"$(cat good/item.txt)\"",
        Trigger::Push,
    );
    job3.cache.paths = paths;

    {
        let mut guard = env.server.state.lock().unwrap();
        guard.keep_scopes = vec!["acme/fifo-e2e".parse().unwrap()];
        guard.enqueue_job(job1);
        guard.enqueue_job(job2);
        guard.enqueue_job(job3);
    }

    let (tx, rx) = oneshot::channel();
    let cfg = env.base_config();
    let daemon_handle = tokio::spawn(async move {
        daemon::run_with_shutdown(cfg, async {
            let _ = rx.await;
        })
        .await
    });

    assert_eq!(
        env.server
            .wait_for_result(1401, Duration::from_secs(15))
            .await
            .outcome(),
        &JobOutcome::Exit(0)
    );
    assert_eq!(
        env.server
            .wait_for_result(1402, Duration::from_secs(15))
            .await
            .outcome(),
        &JobOutcome::Exit(0)
    );
    assert_eq!(
        env.server
            .wait_for_result(1403, Duration::from_secs(15))
            .await
            .outcome(),
        &JobOutcome::Exit(0)
    );

    let _ = tx.send(());
    let _ = daemon_handle.await.unwrap().unwrap();

    let log3 = env.server.state.lock().unwrap().combined_job_log(1403);
    assert!(
        log3.contains("PRIOR=prior-valid-cache"),
        "top-level FIFO save must NOT delete prior valid cached entry: {log3}"
    );
    assert!(
        log3.contains("GOOD=good-v2"),
        "top-level FIFO save must NOT abort remaining cache.paths: {log3}"
    );
}

#[tokio::test]
async fn e2e_cache_blocks_chained_dangling_and_sibling_git_symlink_escapes() {
    let env = TestEnv::new().await;
    let commits = create_git_repo(
        &env.repos_root,
        "acme",
        "sym-escape",
        false,
        &[("f.txt", "ok\n")],
    );

    let mut job1 = env.make_job(
        1501,
        "acme/sym-escape",
        commits[0].clone(),
        "mkdir -p target/bin target/pkg target/a/b/c && \
         printf 'safe-tool-ok' > target/pkg/tool && \
         ln -s ../pkg/tool target/bin/tool && \
         ln -s ../../.. target/a/b/c/up && \
         ln -s a/b/c/up/../../../../../etc/passwd target/chain && \
         ln -s missing/../../.git/HEAD target/dangling && \
         ln -s ../.git/HEAD target/git_head && \
         ln -s ../../.git/hooks/post-checkout target/bin/git_hook",
        Trigger::Push,
    );
    job1.cache.paths = vec!["target".parse().unwrap()];

    let mut job2 = env.make_job(
        1502,
        "acme/sym-escape",
        commits[0].clone(),
        "printf 'TOOL=%s\\n' \"$(cat target/bin/tool)\" && \
         for p in target/a/b/c/up target/chain target/dangling target/git_head target/bin/git_hook; do \
           if [ -L \"$p\" ] || [ -e \"$p\" ]; then echo \"LEAKED:$p\"; exit 1; fi; \
         done && echo ALL_ESCAPES_BLOCKED",
        Trigger::Push,
    );
    job2.cache.paths = vec!["target".parse().unwrap()];

    {
        let mut guard = env.server.state.lock().unwrap();
        guard.keep_scopes = vec!["acme/sym-escape".parse().unwrap()];
        guard.enqueue_job(job1);
        guard.enqueue_job(job2);
    }

    let (tx, rx) = oneshot::channel();
    let cfg = env.base_config();
    let daemon_handle = tokio::spawn(async move {
        daemon::run_with_shutdown(cfg, async {
            let _ = rx.await;
        })
        .await
    });

    assert_eq!(
        env.server
            .wait_for_result(1501, Duration::from_secs(15))
            .await
            .outcome(),
        &JobOutcome::Exit(0)
    );
    assert_eq!(
        env.server
            .wait_for_result(1502, Duration::from_secs(15))
            .await
            .outcome(),
        &JobOutcome::Exit(0)
    );

    let _ = tx.send(());
    let _ = daemon_handle.await.unwrap().unwrap();

    let log2 = env.server.state.lock().unwrap().combined_job_log(1502);
    assert!(log2.contains("TOOL=safe-tool-ok"), "{log2}");
    assert!(log2.contains("ALL_ESCAPES_BLOCKED"), "{log2}");
    assert!(!log2.contains("LEAKED:"), "{log2}");

    let cache_target = env.state_dir.join("caches/acme/sym-escape/cache/target");
    for forbidden in ["a/b/c/up", "chain", "dangling", "git_head", "bin/git_hook"] {
        assert!(
            fs::symlink_metadata(cache_target.join(forbidden)).is_err(),
            "forbidden symlink `{forbidden}` must not exist in cache store"
        );
    }
}

#[tokio::test]
async fn e2e_symlinked_state_dir_checkout_cache_restore_and_save() {
    let env = TestEnv::new().await;
    let commits = create_git_repo(
        &env.repos_root,
        "acme",
        "sym-state",
        false,
        &[("hello.txt", "hi-sym\n")],
    );

    let real_state = env.state_dir.join("real-target");
    let linked_state = env.state_dir.join("linked-state");
    fs::create_dir_all(&real_state).unwrap();
    symlink(&real_state, &linked_state).unwrap();

    let mut job1 = env.make_job(
        1601,
        "acme/sym-state",
        commits[0].clone(),
        "mkdir -p target && printf 'from-symlinked-state' > target/val.txt",
        Trigger::Push,
    );
    job1.cache.paths = vec!["target".parse().unwrap()];

    let mut job2 = env.make_job(
        1602,
        "acme/sym-state",
        commits[0].clone(),
        "printf 'VAL=%s\\nHEAD=%s\\n' \"$(cat target/val.txt)\" \"$(git rev-parse HEAD)\"",
        Trigger::Push,
    );
    job2.cache.paths = vec!["target".parse().unwrap()];

    {
        let mut guard = env.server.state.lock().unwrap();
        guard.keep_scopes = vec!["acme/sym-state".parse().unwrap()];
        guard.enqueue_job(job1);
        guard.enqueue_job(job2);
    }

    let (tx, rx) = oneshot::channel();
    let mut cfg = env.base_config();
    cfg.state_dir = linked_state;
    let daemon_handle = tokio::spawn(async move {
        daemon::run_with_shutdown(cfg, async {
            let _ = rx.await;
        })
        .await
    });

    assert_eq!(
        env.server
            .wait_for_result(1601, Duration::from_secs(15))
            .await
            .outcome(),
        &JobOutcome::Exit(0)
    );
    assert_eq!(
        env.server
            .wait_for_result(1602, Duration::from_secs(15))
            .await
            .outcome(),
        &JobOutcome::Exit(0)
    );

    let _ = tx.send(());
    let _ = daemon_handle.await.unwrap().unwrap();

    let log2 = env.server.state.lock().unwrap().combined_job_log(1602);
    assert!(log2.contains("VAL=from-symlinked-state"), "{log2}");
    assert!(log2.contains(&format!("HEAD={}", commits[0])), "{log2}");
}

#[tokio::test]
async fn e2e_malicious_git_remote_and_fetch_rejected_safely() {
    let env = TestEnv::new().await;
    let commits = create_git_repo(
        &env.repos_root,
        "acme",
        "safe-git",
        false,
        &[("ok.txt", "safe\n")],
    );
    let pwn_marker = env.state_dir.join("should-never-be-created");

    let bad_remotes = [
        format!("ext::sh -c 'touch {}'", pwn_marker.display()),
        "file:///etc/passwd".to_owned(),
        "-u/tmp/evil".to_owned(),
        format!(
            "http://user:pass@{}/git/acme/safe-git",
            env.server
                .base_url
                .as_str()
                .strip_prefix("http://")
                .unwrap()
        ),
    ];
    let bad_fetches = [
        "--upload-pack=evil",
        "+refs/heads/main:refs/heads/pwned",
        "refs/heads/*",
        "refs/heads/a..b",
    ];

    let mut bad_ids = Vec::new();
    let mut next_id = 1701_i64;
    {
        let mut guard = env.server.state.lock().unwrap();
        for remote in bad_remotes {
            let mut job = env.make_job(
                next_id,
                "acme/safe-git",
                commits[0].clone(),
                "echo should-never-run",
                Trigger::Push,
            );
            job.remote = remote;
            guard.enqueue_job(job);
            bad_ids.push(next_id);
            next_id += 1;
        }
        for fetch in bad_fetches {
            let mut job = env.make_job(
                next_id,
                "acme/safe-git",
                commits[0].clone(),
                "echo should-never-run",
                Trigger::Push,
            );
            job.fetch = fetch.to_owned();
            guard.enqueue_job(job);
            bad_ids.push(next_id);
            next_id += 1;
        }
        // Enqueue a valid job afterward to verify runner remains healthy.
        let good_job = env.make_job(
            next_id,
            "acme/safe-git",
            commits[0].clone(),
            "cat ok.txt",
            Trigger::Push,
        );
        guard.enqueue_job(good_job);
    }

    let (tx, rx) = oneshot::channel();
    let cfg = env.base_config();
    let daemon_handle = tokio::spawn(async move {
        daemon::run_with_shutdown(cfg, async {
            let _ = rx.await;
        })
        .await
    });

    for id in bad_ids {
        let report = env
            .server
            .wait_for_result(id, Duration::from_secs(15))
            .await;
        match report.outcome() {
            JobOutcome::Error(summary) => {
                assert!(
                    summary.as_str().contains("invalid git argument"),
                    "malicious job {id} expected invalid git argument error, got: {summary}"
                );
            }
            other @ JobOutcome::Exit(_) => {
                panic!("malicious job {id} must report error, got {other:?}")
            }
        }
    }

    let good_report = env
        .server
        .wait_for_result(next_id, Duration::from_secs(15))
        .await;
    assert_eq!(good_report.outcome(), &JobOutcome::Exit(0));

    let _ = tx.send(());
    let _ = daemon_handle.await.unwrap().unwrap();

    assert!(
        !pwn_marker.exists(),
        "ext:: remote must never be executed by git"
    );
    assert!(
        env.server
            .state
            .lock()
            .unwrap()
            .combined_job_log(next_id)
            .contains("safe")
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn e2e_concurrent_multi_job_401_renewal_coalesces_single_handshake() {
    let env = TestEnv::new().await;
    let commits = create_git_repo(
        &env.repos_root,
        "acme",
        "coalesce",
        false,
        &[("f.txt", "ok\n")],
    );

    let ready1 = env.state_dir.join("c401-ready-1");
    let ready2 = env.state_dir.join("c401-ready-2");
    let go_flag = env.state_dir.join("c401-go");
    let done_flag = env.state_dir.join("c401-done");

    let mk_cmd = |ready: &Path, label: &str| {
        format!(
            "touch '{}' && \
             i=0; while [ ! -e '{}' ] && [ $i -lt 300 ]; do sleep 0.05; i=$((i+1)); done && \
             printf '%s ================================================\\n' '{label}' && \
             i=0; while [ ! -e '{}' ] && [ $i -lt 300 ]; do sleep 0.05; i=$((i+1)); done",
            ready.display(),
            go_flag.display(),
            done_flag.display()
        )
    };

    let job1 = env.make_job(
        1801,
        "acme/coalesce",
        commits[0].clone(),
        &mk_cmd(&ready1, "after-expire-1801"),
        Trigger::Push,
    );
    let job2 = env.make_job(
        1802,
        "acme/coalesce",
        commits[0].clone(),
        &mk_cmd(&ready2, "after-expire-1802"),
        Trigger::Push,
    );
    {
        let mut guard = env.server.state.lock().unwrap();
        guard.enqueue_job(job1);
        guard.enqueue_job(job2);
    }

    let (tx, rx) = oneshot::channel();
    let mut cfg = env.base_config();
    cfg.capacity = Capacity::new(2).unwrap();
    // Long heartbeat so ONLY the two concurrent job `/log` calls trigger 401.
    cfg.heartbeat_secs = 30;
    let daemon_handle = tokio::spawn(async move {
        daemon::run_with_shutdown(cfg, async {
            let _ = rx.await;
        })
        .await
    });

    // Wait until BOTH jobs are executing and have flushed their initial checkout chunk under
    // generation 1 (so capacity=2 is full and no `/next` poll is active).
    wait_until(
        Duration::from_secs(15),
        "both concurrent jobs ready with initial log flushed",
        || {
            if !ready1.exists() || !ready2.exists() {
                return false;
            }
            let guard = env.server.state.lock().unwrap();
            guard.job_logs.get(&1801).is_some_and(|v| !v.is_empty())
                && guard.job_logs.get(&1802).is_some_and(|v| !v.is_empty())
        },
    )
    .await;

    // Expire the active session and arm a 2-party barrier on 401 `/log` responses so both job
    // tasks receive 401 at the exact same instant and enter `SessionManager::renew_after_unauthorized`
    // concurrently.
    {
        let mut guard = env.server.state.lock().unwrap();
        guard.expire_all_active_sessions();
        guard.coalesce_401_barrier = Some((Arc::new(Barrier::new(2)), 2));
    }
    fs::write(&go_flag, "go").unwrap();

    // Wait until both jobs' post-expiry log chunks land after coalesced renewal.
    wait_until(
        Duration::from_secs(15),
        "both jobs deliver post-401 log chunks after coalesced renewal",
        || {
            let guard = env.server.state.lock().unwrap();
            guard.combined_job_log(1801).contains("after-expire-1801")
                && guard.combined_job_log(1802).contains("after-expire-1802")
        },
    )
    .await;
    fs::write(&done_flag, "done").unwrap();

    assert_eq!(
        env.server
            .wait_for_result(1801, Duration::from_secs(15))
            .await
            .outcome(),
        &JobOutcome::Exit(0)
    );
    assert_eq!(
        env.server
            .wait_for_result(1802, Duration::from_secs(15))
            .await
            .outcome(),
        &JobOutcome::Exit(0)
    );

    let _ = tx.send(());
    let _ = daemon_handle.await.unwrap().unwrap();

    let guard = env.server.state.lock().unwrap();
    assert_eq!(
        guard.unauthorized_log_responses, 2,
        "both concurrent jobs must encounter 401 on /log"
    );
    assert_eq!(
        guard.handshakes.len(),
        2,
        "concurrent 401s MUST coalesce into exactly one renewal handshake (1 cold start + 1 renewal): {:?}",
        guard.handshakes
    );
    assert!(!guard.handshakes[0].renewing);
    assert!(
        guard.handshakes[1].renewing && guard.handshakes[1].had_bearer,
        "coalesced renewal must send previous/expired bearer to preserve both running jobs: {:?}",
        guard.handshakes
    );
}
