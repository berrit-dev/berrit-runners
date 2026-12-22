//! Job workspace isolation, subprocess execution, masked log streaming, cancellation, and timeout
//! enforcement.

use std::collections::BTreeMap;
use std::fs;
use std::future::Future;
use std::io;
use std::os::fd::{AsRawFd as _, BorrowedFd};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use berrit_runner_core::execution::{
    BWRAP_GIT_OBJECTS_MOUNT, IsolationMode, RepoRootFiles, build_execution_command, build_job_env,
    detect_repo_env,
};
use berrit_runner_core::mask::SecretMasker;
use berrit_runner_core::protocol::{ErrorSummary, Job, JobReport, JobState, MIN_LOG_INTERVAL_SECS};
use berrit_runner_core::retry_backoff_secs;
use berrit_runner_core::state::LogBatcher;
use rustix::fs::OFlags;
use rustix::io::FdFlags;
use rustix::pipe::PipeFlags;
use rustix::process::{Pid, Signal, WaitId, WaitIdOptions};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::unix::pipe::{Receiver as PipeReceiver, Sender as PipeSender};
use tokio::process::Command;
use tokio::sync::watch;
use tokio::time::{Instant, MissedTickBehavior};
use tracing::{debug, error, info, warn};
use zeroize::Zeroizing;

use crate::cache_fs::{ActiveScopeGuard, CacheStore, ensure_dir_0700_sync, remove_dir_all_force};
use crate::client::{ClientError, SessionManager};
use crate::config::{IsolationModeKind, RunnerConfig};
use crate::git::GitEngine;

const MAX_RESULT_REPORT_BACKOFF_SECS: u64 = 30;
const POST_TIMEOUT_RESULT_WINDOW_SECS: u64 = 15;
const CACHE_CANCEL_WAIT_SECS: u64 = 5;
const MAX_CONSECUTIVE_LOG_FLUSH_FAILURES: usize = 3;
const POST_KILL_DRAIN_SECS: u64 = 2;
const POST_EXIT_PIPE_DRAIN_SECS: u64 = 5;
const FINAL_LOG_DRAIN_TIMEOUT_SECS: u64 = 15;
const IN_FLIGHT_LOG_SETTLE_TIMEOUT_SECS: u64 = 5;
const MAX_BUFFERED_LOG_BYTES: usize = 8 * 1024 * 1024;

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// Outcome of executing a single CI job on this runner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobExecutionOutcome {
    Exited(i32),
    TimedOut,
    Cancelled,
    ErrorReported,
    AbortedForShutdown,
}

/// Shared runtime services used to execute jobs concurrently.
#[derive(Clone)]
pub struct JobExecutor {
    config: Arc<RunnerConfig>,
    session: Arc<SessionManager>,
    git: GitEngine,
    cache: CacheStore,
}

impl JobExecutor {
    /// Constructs a new [`JobExecutor`].
    #[must_use]
    pub const fn new(
        config: Arc<RunnerConfig>,
        session: Arc<SessionManager>,
        git: GitEngine,
        cache: CacheStore,
    ) -> Self {
        Self {
            config,
            session,
            git,
            cache,
        }
    }

    /// Executes `job` end-to-end: creates a fresh `0700` job directory (deterministic
    /// `<state_dir>/work/slot-<slot_idx>` in `ProcessGroup` mode; unique
    /// `<state_dir>/work/job-<id>-<rand>` in `Bubblewrap` mode, where it is mounted at
    /// `/workspace`), checks out `job.commit`, restores workspace caches, detects the repository
    /// environment, runs the command inside the configured isolation backend, streams masked logs,
    /// enforces cancellation and timeout, saves caches regardless of exit code, cleans up the
    /// workspace before returning (and thus strictly before `SlotTracker::finish_job` releases
    /// `slot_idx`), and reports the terminal result.
    ///
    /// `active_guard` must be acquired BEFORE spawning the job task and is held for the entire job
    /// lifetime so cache/git eviction can never race with this job.
    #[allow(clippy::too_many_lines)]
    pub async fn execute(
        &self,
        job: Job,
        slot_idx: usize,
        mut force_abort_rx: watch::Receiver<bool>,
        _active_guard: ActiveScopeGuard,
    ) -> JobExecutionOutcome {
        let start = Instant::now();
        let deadline = start + Duration::from_secs(job.timeout);

        let mut masker = SecretMasker::new([
            job.oidc_token.as_bytes().to_vec(),
            job.credential.as_bytes().to_vec(),
        ]);
        let mut batcher = LogBatcher::new();
        let mut next_log_send_at = start;

        let work_strategy = match self.config.isolation.mode {
            IsolationModeKind::ProcessGroup => WorkDirStrategy::Slot(slot_idx),
            IsolationModeKind::Bubblewrap => WorkDirStrategy::PerJob(job.id),
        };
        let state_dir = self.config.state_dir.clone();
        let work_res =
            tokio::task::spawn_blocking(move || JobWorkDir::create(&state_dir, work_strategy))
                .await
                .map_err(|err| io::Error::other(err.to_string()))
                .and_then(|res| res);
        let work = match work_res {
            Ok(w) => w,
            Err(err) => {
                let msg = mask_string(&job, &format!("failed to create job workspace: {err}"));
                let send_res = self
                    .send_result_with_retry(
                        job.id,
                        &build_error_report(&msg, None),
                        deadline,
                        &mut force_abort_rx,
                    )
                    .await;
                return match send_res {
                    ResultSendOutcome::AbortedForShutdown => {
                        JobExecutionOutcome::AbortedForShutdown
                    }
                    ResultSendOutcome::Sent => JobExecutionOutcome::ErrorReported,
                    ResultSendOutcome::Failed => {
                        error!(
                            job_id = job.id,
                            "failed to report job workspace creation error to Berrit"
                        );
                        JobExecutionOutcome::ErrorReported
                    }
                };
            }
        };

        info!(
            job_id = job.id,
            repo = %job.repo,
            check = %job.check,
            trigger = %job.trigger,
            commit = %job.commit,
            "starting job"
        );

        // 1. Checkout phase (polling `GET /jobs/{id}` periodically so cancellation aborts slow
        //    checkouts promptly).
        push_masked(&mut masker, &mut batcher, b"##[group]Checkout\n");
        let checkout_res = self
            .run_checkout_with_cancel_poll(
                &job,
                &work.repo_dir,
                &work.home_dir,
                start,
                deadline,
                &mut force_abort_rx,
            )
            .await;
        let bare_objects = match checkout_res {
            CheckoutSelect::Done(Ok(out)) => {
                // `out.masked_log` is already masked, and pushing through `masker` guarantees
                // boundary safety with surrounding lines too.
                push_masked(&mut masker, &mut batcher, &out.masked_log);
                push_masked(&mut masker, &mut batcher, b"##[endgroup]\n");
                out.bare_objects
            }
            CheckoutSelect::Done(Err(err)) => {
                let err_text = mask_string(&job, &format!("checkout failed: {err}"));
                push_masked(
                    &mut masker,
                    &mut batcher,
                    format!("{err_text}\n##[endgroup]\n").as_bytes(),
                );
                let outcome = self
                    .finish_and_report_error(
                        job.id,
                        &err_text,
                        JobExecutionOutcome::ErrorReported,
                        &mut masker,
                        &mut batcher,
                        start,
                        deadline,
                        &mut next_log_send_at,
                        &mut force_abort_rx,
                    )
                    .await;
                work.cleanup().await;
                return outcome;
            }
            CheckoutSelect::TimedOut => {
                let msg = format!("job timed out after {}s during checkout", job.timeout);
                push_masked(
                    &mut masker,
                    &mut batcher,
                    format!("{msg}\n##[endgroup]\n").as_bytes(),
                );
                let outcome = self
                    .finish_and_report_error(
                        job.id,
                        &msg,
                        JobExecutionOutcome::TimedOut,
                        &mut masker,
                        &mut batcher,
                        start,
                        deadline,
                        &mut next_log_send_at,
                        &mut force_abort_rx,
                    )
                    .await;
                work.cleanup().await;
                return outcome;
            }
            CheckoutSelect::Cancelled => {
                info!(
                    job_id = job.id,
                    "job cancelled during checkout; skipped result report"
                );
                work.cleanup().await;
                return JobExecutionOutcome::Cancelled;
            }
            CheckoutSelect::Aborted => {
                work.cleanup().await;
                return JobExecutionOutcome::AbortedForShutdown;
            }
        };

        // 2. Cache restore phase (cancelling & awaiting the blocking worker before cleanup).
        if !job.cache.paths.is_empty() {
            push_masked(&mut masker, &mut batcher, b"##[group]Restore cache\n");
            let restore_select = self
                .run_cache_restore(&job, &work.repo_dir, deadline, &mut force_abort_rx)
                .await;
            match restore_select {
                RestoreSelect::Done(Ok(report)) => {
                    if report.processed.is_empty() && report.skipped.is_empty() {
                        push_masked(
                            &mut masker,
                            &mut batcher,
                            b"cache miss (no prior entries)\n",
                        );
                    } else {
                        for p in &report.processed {
                            push_masked(
                                &mut masker,
                                &mut batcher,
                                format!("restored {p}\n").as_bytes(),
                            );
                        }
                        for (p, reason) in &report.skipped {
                            push_masked(
                                &mut masker,
                                &mut batcher,
                                format!("skipped {p}: {reason}\n").as_bytes(),
                            );
                        }
                    }
                }
                RestoreSelect::Done(Err(err)) => {
                    warn!(job_id = job.id, error = %err, "cache restore failed; continuing");
                    push_masked(
                        &mut masker,
                        &mut batcher,
                        format!("cache restore warning: {err}\n").as_bytes(),
                    );
                }
                RestoreSelect::TimedOut => {
                    let msg = format!("job timed out after {}s during cache restore", job.timeout);
                    push_masked(
                        &mut masker,
                        &mut batcher,
                        format!("{msg}\n##[endgroup]\n").as_bytes(),
                    );
                    let outcome = self
                        .finish_and_report_error(
                            job.id,
                            &msg,
                            JobExecutionOutcome::TimedOut,
                            &mut masker,
                            &mut batcher,
                            start,
                            deadline,
                            &mut next_log_send_at,
                            &mut force_abort_rx,
                        )
                        .await;
                    work.cleanup().await;
                    return outcome;
                }
                RestoreSelect::Aborted => {
                    work.cleanup().await;
                    return JobExecutionOutcome::AbortedForShutdown;
                }
            }
            push_masked(&mut masker, &mut batcher, b"##[endgroup]\n");
        }

        // 3. Repository environment detection.
        let repo_env = detect_repo_env(RepoRootFiles {
            has_envrc: work.repo_dir.join(".envrc").exists(),
            has_devenv_nix: work.repo_dir.join("devenv.nix").exists(),
            has_flake_nix: work.repo_dir.join("flake.nix").exists(),
        });
        if let Some(notice) = repo_env.notice() {
            push_masked(&mut masker, &mut batcher, format!("{notice}\n").as_bytes());
        }

        // 4. Construct scrubbed environment & command specification (filtering relative/empty
        //    PATH segments so neither `bwrap` nor `ProcessGroup` mode can search `repo_dir`).
        let mut host_env: BTreeMap<String, String> = std::env::vars().collect();
        sanitize_host_path(&mut host_env);
        let mut isolation = self.config.isolation.to_core_mode(true);
        let mut extra_env = BTreeMap::new();
        configure_isolation_and_env(&mut isolation, &mut extra_env, &work, &bare_objects);
        let job_env = build_job_env(&host_env, &extra_env, &job);
        let workdir_str = work.repo_dir.to_string_lossy().into_owned();
        let spec =
            match build_execution_command(&isolation, repo_env, &workdir_str, &job.run, &job_env) {
                Ok(spec) => spec,
                Err(err) => {
                    let msg =
                        mask_string(&job, &format!("failed to build execution command: {err}"));
                    push_masked(&mut masker, &mut batcher, format!("{msg}\n").as_bytes());
                    let outcome = self
                        .finish_and_report_error(
                            job.id,
                            &msg,
                            JobExecutionOutcome::ErrorReported,
                            &mut masker,
                            &mut batcher,
                            start,
                            deadline,
                            &mut next_log_send_at,
                            &mut force_abort_rx,
                        )
                        .await;
                    work.cleanup().await;
                    return outcome;
                }
            };

        // Rewrite `.git/objects/info/alternates` to the fixed in-sandbox mountpoint after all host
        // `git` checkout operations have completed and immediately before spawning `bwrap`, so
        // sandboxed Git commands resolve objects via `/run/berrit-git-objects` without exposing
        // the host `state_dir` path.
        if matches!(isolation, IsolationMode::Bubblewrap(_))
            && let Err(err) = rewrite_bwrap_git_alternates(&work.repo_dir).await
        {
            let msg = mask_string(
                &job,
                &format!("failed to rewrite bubblewrap git alternates: {err}"),
            );
            push_masked(&mut masker, &mut batcher, format!("{msg}\n").as_bytes());
            let outcome = self
                .finish_and_report_error(
                    job.id,
                    &msg,
                    JobExecutionOutcome::ErrorReported,
                    &mut masker,
                    &mut batcher,
                    start,
                    deadline,
                    &mut next_log_send_at,
                    &mut force_abort_rx,
                )
                .await;
            work.cleanup().await;
            return outcome;
        }

        // 5. Spawn isolated process group (+ optional bwrap --args <fd>).
        let mut spawned = match spawn_isolated_command(&spec, &work.repo_dir, &host_env) {
            Ok(s) => s,
            Err(err) => {
                let msg = mask_string(
                    &job,
                    &format!("failed to spawn command `{}`: {err}", spec.program),
                );
                push_masked(&mut masker, &mut batcher, format!("{msg}\n").as_bytes());
                let outcome = self
                    .finish_and_report_error(
                        job.id,
                        &msg,
                        JobExecutionOutcome::ErrorReported,
                        &mut masker,
                        &mut batcher,
                        start,
                        deadline,
                        &mut next_log_send_at,
                        &mut force_abort_rx,
                    )
                    .await;
                work.cleanup().await;
                return outcome;
            }
        };

        // 6. Stream output, monitor cancellation & timeout, wait for completion.
        let run_result = self
            .monitor_running_job(
                &job,
                &mut spawned,
                &mut masker,
                &mut batcher,
                start,
                deadline,
                &mut next_log_send_at,
                &mut force_abort_rx,
            )
            .await;

        // Reap bwrap args writer task if still running.
        if let Some(writer) = spawned.bwrap_writer.take() {
            writer.abort();
            let _ = writer.await;
        }

        // 7. Handle terminal state.
        let outcome = match run_result {
            RunResult::Cancelled => {
                info!(job_id = job.id, "job cancelled; skipped result report");
                JobExecutionOutcome::Cancelled
            }
            RunResult::AbortedForShutdown => {
                info!(
                    job_id = job.id,
                    "job killed due to runner shutdown grace expiry"
                );
                JobExecutionOutcome::AbortedForShutdown
            }
            RunResult::Exited(code) => {
                if !self
                    .save_job_caches(&job, &work.repo_dir, &mut force_abort_rx)
                    .await
                {
                    work.cleanup().await;
                    return JobExecutionOutcome::AbortedForShutdown;
                }
                match finish_and_drain_logs(
                    &self.session,
                    job.id,
                    &mut masker,
                    &mut batcher,
                    start,
                    &mut next_log_send_at,
                    &mut force_abort_rx,
                )
                .await
                {
                    DrainLogsOutcome::Ready(final_log) => {
                        let report = build_exit_report(code, final_log);
                        match self
                            .send_result_with_retry(job.id, &report, deadline, &mut force_abort_rx)
                            .await
                        {
                            ResultSendOutcome::AbortedForShutdown => {
                                JobExecutionOutcome::AbortedForShutdown
                            }
                            ResultSendOutcome::Sent => {
                                info!(
                                    job_id = job.id,
                                    exit_code = code,
                                    "job finished and reported"
                                );
                                JobExecutionOutcome::Exited(code)
                            }
                            ResultSendOutcome::Failed => {
                                error!(
                                    job_id = job.id,
                                    exit_code = code,
                                    "job finished but failed to report result to Berrit"
                                );
                                JobExecutionOutcome::Exited(code)
                            }
                        }
                    }
                    DrainLogsOutcome::Cancelled => {
                        info!(
                            job_id = job.id,
                            "job became conflicted during final log flush; skipped result report"
                        );
                        JobExecutionOutcome::Cancelled
                    }
                    DrainLogsOutcome::AbortedForShutdown => JobExecutionOutcome::AbortedForShutdown,
                }
            }
            RunResult::TimedOut => {
                let msg = format!("job timed out after {}s", job.timeout);
                push_masked(&mut masker, &mut batcher, format!("\n{msg}\n").as_bytes());
                if !self
                    .save_job_caches(&job, &work.repo_dir, &mut force_abort_rx)
                    .await
                {
                    work.cleanup().await;
                    return JobExecutionOutcome::AbortedForShutdown;
                }
                match finish_and_drain_logs(
                    &self.session,
                    job.id,
                    &mut masker,
                    &mut batcher,
                    start,
                    &mut next_log_send_at,
                    &mut force_abort_rx,
                )
                .await
                {
                    DrainLogsOutcome::Ready(final_log) => {
                        let report = build_error_report(&msg, final_log);
                        match self
                            .send_result_with_retry(job.id, &report, deadline, &mut force_abort_rx)
                            .await
                        {
                            ResultSendOutcome::AbortedForShutdown => {
                                JobExecutionOutcome::AbortedForShutdown
                            }
                            ResultSendOutcome::Sent => {
                                info!(
                                    job_id = job.id,
                                    timeout_secs = job.timeout,
                                    "job timed out and reported"
                                );
                                JobExecutionOutcome::TimedOut
                            }
                            ResultSendOutcome::Failed => {
                                error!(
                                    job_id = job.id,
                                    timeout_secs = job.timeout,
                                    "job timed out but failed to report result to Berrit"
                                );
                                JobExecutionOutcome::TimedOut
                            }
                        }
                    }
                    DrainLogsOutcome::Cancelled => JobExecutionOutcome::Cancelled,
                    DrainLogsOutcome::AbortedForShutdown => JobExecutionOutcome::AbortedForShutdown,
                }
            }
        };

        work.cleanup().await;
        outcome
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_and_report_error(
        &self,
        job_id: i64,
        err_msg: &str,
        non_aborted_outcome: JobExecutionOutcome,
        masker: &mut SecretMasker,
        batcher: &mut LogBatcher,
        start: Instant,
        deadline: Instant,
        next_log_send_at: &mut Instant,
        force_abort_rx: &mut watch::Receiver<bool>,
    ) -> JobExecutionOutcome {
        match finish_and_drain_logs(
            &self.session,
            job_id,
            masker,
            batcher,
            start,
            next_log_send_at,
            force_abort_rx,
        )
        .await
        {
            DrainLogsOutcome::Ready(final_log) => {
                let report = build_error_report(err_msg, final_log);
                match self
                    .send_result_with_retry(job_id, &report, deadline, force_abort_rx)
                    .await
                {
                    ResultSendOutcome::AbortedForShutdown => {
                        JobExecutionOutcome::AbortedForShutdown
                    }
                    ResultSendOutcome::Sent => non_aborted_outcome,
                    ResultSendOutcome::Failed => {
                        error!(
                            job_id,
                            outcome = ?non_aborted_outcome,
                            "failed to report terminal job error result to Berrit"
                        );
                        non_aborted_outcome
                    }
                }
            }
            DrainLogsOutcome::Cancelled => JobExecutionOutcome::Cancelled,
            DrainLogsOutcome::AbortedForShutdown => JobExecutionOutcome::AbortedForShutdown,
        }
    }

    async fn run_checkout_with_cancel_poll(
        &self,
        job: &Job,
        repo_dir: &Path,
        home_dir: &Path,
        start: Instant,
        deadline: Instant,
        force_abort_rx: &mut watch::Receiver<bool>,
    ) -> CheckoutSelect {
        let checkout_fut = self.git.checkout(job, repo_dir, home_dir);
        tokio::pin!(checkout_fut);

        let cancel_period = Duration::from_secs(self.config.heartbeat_secs);
        let mut cancel_ticker = tokio::time::interval_at(start + cancel_period, cancel_period);
        cancel_ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut cancel_poll_fut: Option<BoxFuture<Result<JobState, ClientError>>> = None;

        loop {
            tokio::select! {
                res = &mut checkout_fut => return CheckoutSelect::Done(res),
                () = tokio::time::sleep_until(deadline) => return CheckoutSelect::TimedOut,
                () = wait_for_force_abort(force_abort_rx) => return CheckoutSelect::Aborted,
                _ = cancel_ticker.tick(), if cancel_poll_fut.is_none() => {
                    let session = Arc::clone(&self.session);
                    let job_id = job.id;
                    cancel_poll_fut = Some(Box::pin(async move {
                        let http = session.http().clone();
                        session
                            .call_with_session(|tok| {
                                let http = http.clone();
                                async move { http.job_state(job_id, &tok).await }
                            })
                            .await
                    }));
                }
                state_res = async {
                    if let Some(fut) = cancel_poll_fut.as_mut() {
                        fut.await
                    } else {
                        std::future::pending().await
                    }
                }, if cancel_poll_fut.is_some() => {
                    cancel_poll_fut = None;
                    if is_job_stopped(&state_res) {
                        info!(
                            job_id = job.id,
                            state = ?state_res,
                            "job cancelled during checkout; aborting git"
                        );
                        return CheckoutSelect::Cancelled;
                    }
                    if let Err(err) = state_res {
                        warn!(
                            job_id = job.id,
                            error = %err,
                            "failed to poll GET /jobs/{{id}} during checkout"
                        );
                    }
                }
            }
        }
    }

    async fn run_cache_restore(
        &self,
        job: &Job,
        repo_dir: &Path,
        deadline: Instant,
        force_abort_rx: &mut watch::Receiver<bool>,
    ) -> RestoreSelect {
        let start_fut = self
            .cache
            .start_restore(&job.cache.scope, &job.cache.paths, repo_dir);
        let task_opt = tokio::select! {
            res = start_fut => res,
            () = tokio::time::sleep_until(deadline) => return RestoreSelect::TimedOut,
            () = wait_for_force_abort(force_abort_rx) => return RestoreSelect::Aborted,
        };
        let Some(mut task) = task_opt else {
            return RestoreSelect::Done(Ok(crate::cache_fs::CachePassReport::default()));
        };

        tokio::select! {
            res = task.wait_mut() => RestoreSelect::Done(res),
            () = tokio::time::sleep_until(deadline) => {
                task.request_cancel();
                let finished_cleanly = tokio::select! {
                    _ = task.wait_mut() => true,
                    () = wait_for_force_abort(force_abort_rx) => false,
                };
                if !finished_cleanly {
                    task.cancel_and_wait(Duration::from_secs(CACHE_CANCEL_WAIT_SECS))
                        .await;
                    return RestoreSelect::Aborted;
                }
                RestoreSelect::TimedOut
            }
            () = wait_for_force_abort(force_abort_rx) => {
                task.cancel_and_wait(Duration::from_secs(CACHE_CANCEL_WAIT_SECS))
                    .await;
                RestoreSelect::Aborted
            }
        }
    }

    async fn save_job_caches(
        &self,
        job: &Job,
        repo_dir: &Path,
        force_abort_rx: &mut watch::Receiver<bool>,
    ) -> bool {
        if *force_abort_rx.borrow() {
            return false;
        }
        if job.cache.paths.is_empty() {
            return true;
        }
        let start_fut = self
            .cache
            .start_save(&job.cache.scope, &job.cache.paths, repo_dir);
        let task_opt = tokio::select! {
            res = start_fut => res,
            () = wait_for_force_abort(force_abort_rx) => {
                warn!(job_id = job.id, "aborting post-job cache save before start due to forced shutdown");
                return false;
            }
        };
        let Some(mut task) = task_opt else {
            return true;
        };

        tokio::select! {
            res = task.wait_mut() => {
                match res {
                    Ok(report) => {
                        debug!(
                            job_id = job.id,
                            saved = report.processed.len(),
                            skipped = report.skipped.len(),
                            "saved job workspace caches"
                        );
                    }
                    Err(err) => {
                        warn!(job_id = job.id, error = %err, "failed to save job workspace caches");
                    }
                }
                true
            }
            () = wait_for_force_abort(force_abort_rx) => {
                warn!(job_id = job.id, "aborting post-job cache save due to forced shutdown");
                task.cancel_and_wait(Duration::from_secs(CACHE_CANCEL_WAIT_SECS))
                    .await;
                false
            }
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn monitor_running_job(
        &self,
        job: &Job,
        spawned: &mut SpawnedProcess,
        masker: &mut SecretMasker,
        batcher: &mut LogBatcher,
        start: Instant,
        deadline: Instant,
        next_log_send_at: &mut Instant,
        force_abort_rx: &mut watch::Receiver<bool>,
    ) -> RunResult {
        let cancel_period = Duration::from_secs(self.config.heartbeat_secs);
        let mut cancel_ticker = tokio::time::interval_at(start + cancel_period, cancel_period);
        cancel_ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

        let mut read_buf = vec![0u8; 16 * 1024];
        let mut pipe_eof = false;
        let mut exit_code: Option<i32> = None;
        let mut post_exit_drain_deadline: Option<Instant> = None;
        let mut log_post_fut: Option<BoxFuture<Result<(), ClientError>>> = None;
        let mut cancel_poll_fut: Option<BoxFuture<Result<JobState, ClientError>>> = None;
        let mut child_zombie_fut: Option<BoxFuture<io::Result<()>>> = spawned
            .pgid
            .map(|pid| Box::pin(wait_for_zombie(pid)) as BoxFuture<io::Result<()>>);

        loop {
            if exit_code.is_some() && pipe_eof && log_post_fut.is_none() {
                return RunResult::Exited(exit_code.unwrap_or(1));
            }

            let now = Instant::now();

            // Launch next log POST if cadence permits and nothing is in flight.
            if log_post_fut.is_none()
                && !batcher.has_in_flight()
                && batcher.buffered_len() > 0
                && now >= *next_log_send_at
            {
                let now_secs = elapsed_secs_clamped(start, batcher.next_allowed_send_secs());
                if let Some(chunk) = batcher.take_chunk(now_secs) {
                    let session = Arc::clone(&self.session);
                    let job_id = job.id;
                    log_post_fut = Some(Box::pin(async move {
                        let http = session.http().clone();
                        session
                            .call_with_session(|tok| {
                                let http = http.clone();
                                let chunk = chunk.clone();
                                async move { http.append_log(job_id, &tok, chunk).await }
                            })
                            .await
                    }));
                }
            }

            let want_log_timer = log_post_fut.is_none()
                && !batcher.has_in_flight()
                && batcher.buffered_len() > 0
                && now < *next_log_send_at;
            let log_timer_target = *next_log_send_at;
            let allow_pipe_read = !pipe_eof && batcher.total_pending_len() < MAX_BUFFERED_LOG_BYTES;

            tokio::select! {
                read_res = spawned.output_rx.read(&mut read_buf), if allow_pipe_read => {
                    match read_res {
                        Ok(0) => {
                            pipe_eof = true;
                        }
                        Ok(n) => {
                            push_masked(masker, batcher, &read_buf[..n]);
                        }
                        Err(err) => {
                            warn!(job_id = job.id, error = %err, "error reading job output pipe");
                            pipe_eof = true;
                        }
                    }
                }

                zombie_res = async {
                    if let Some(fut) = child_zombie_fut.as_mut() {
                        fut.await
                    } else {
                        std::future::pending().await
                    }
                }, if exit_code.is_none() && child_zombie_fut.is_some() => {
                    child_zombie_fut = None;
                    match zombie_res {
                        Ok(()) => {
                            // Kill any residual grandchildren in the job's process group WHILE the
                            // child is still an unreaped zombie holding its PID/PGID, completely
                            // eliminating any PID/PGID reuse hazard!
                            if !spawned.already_reaped {
                                kill_pgid_sigkill(spawned.pgid.take());
                            }
                            let code = match spawned.child.wait().await {
                                Ok(status) => {
                                    spawned.already_reaped = true;
                                    exit_status_to_code(status)
                                }
                                Err(err) => {
                                    warn!(job_id = job.id, error = %err, "error reaping exited job child");
                                    spawned.already_reaped = true;
                                    1
                                }
                            };
                            exit_code = Some(code);
                            post_exit_drain_deadline =
                                Some(Instant::now() + Duration::from_secs(POST_EXIT_PIPE_DRAIN_SECS));
                        }
                        Err(err) => {
                            warn!(
                                job_id = job.id,
                                error = %err,
                                "waitid failed waiting for job exit; falling back to child.wait()"
                            );
                        }
                    }
                }

                wait_res = spawned.child.wait(), if exit_code.is_none() && child_zombie_fut.is_none() => {
                    spawned.already_reaped = true;
                    spawned.pgid = None;
                    let code = match wait_res {
                        Ok(status) => exit_status_to_code(status),
                        Err(err) => {
                            warn!(job_id = job.id, error = %err, "error waiting for job child");
                            1
                        }
                    };
                    exit_code = Some(code);
                    post_exit_drain_deadline =
                        Some(Instant::now() + Duration::from_secs(POST_EXIT_PIPE_DRAIN_SECS));
                }

                () = async {
                    if let Some(drain_at) = post_exit_drain_deadline {
                        tokio::time::sleep_until(drain_at).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                }, if !pipe_eof && post_exit_drain_deadline.is_some() => {
                    warn!(
                        job_id = job.id,
                        grace_secs = POST_EXIT_PIPE_DRAIN_SECS,
                        "post-exit pipe drain grace elapsed; closing job output pipe"
                    );
                    pipe_eof = true;
                }

                post_res = async {
                    if let Some(fut) = log_post_fut.as_mut() {
                        fut.await
                    } else {
                        std::future::pending().await
                    }
                }, if log_post_fut.is_some() => {
                    log_post_fut = None;
                    let now_secs = start.elapsed().as_secs();
                    match post_res {
                        Ok(()) => {
                            let _ = batcher.ack_sent(now_secs);
                            *next_log_send_at = Instant::now() + Duration::from_secs(MIN_LOG_INTERVAL_SECS);
                        }
                        Err(ClientError::Conflict { .. } | ClientError::NotFound { .. }) => {
                            warn!(job_id = job.id, "POST /log returned conflict/not-found; killing job");
                            kill_and_reap(
                                &mut spawned.pgid,
                                &mut spawned.child,
                                &mut spawned.already_reaped,
                            )
                            .await;
                            return RunResult::Cancelled;
                        }
                        Err(ClientError::TooManyRequests { retry_after_secs, .. }) => {
                            let wait = retry_after_secs.max(MIN_LOG_INTERVAL_SECS);
                            let _ = batcher.requeue_on_rate_limit(now_secs, wait);
                            *next_log_send_at = Instant::now() + Duration::from_secs(wait);
                        }
                        Err(err) => {
                            warn!(job_id = job.id, error = %err, "failed to append job log chunk; requeueing");
                            let _ = batcher.requeue_on_error(now_secs);
                            *next_log_send_at = Instant::now() + Duration::from_secs(MIN_LOG_INTERVAL_SECS);
                        }
                    }
                }

                () = tokio::time::sleep_until(log_timer_target), if want_log_timer => {}

                _ = cancel_ticker.tick(), if cancel_poll_fut.is_none() => {
                    let session = Arc::clone(&self.session);
                    let job_id = job.id;
                    cancel_poll_fut = Some(Box::pin(async move {
                        let http = session.http().clone();
                        session
                            .call_with_session(|tok| {
                                let http = http.clone();
                                async move { http.job_state(job_id, &tok).await }
                            })
                            .await
                    }));
                }

                state_res = async {
                    if let Some(fut) = cancel_poll_fut.as_mut() {
                        fut.await
                    } else {
                        std::future::pending().await
                    }
                }, if cancel_poll_fut.is_some() => {
                    cancel_poll_fut = None;
                    if is_job_stopped(&state_res) {
                        info!(
                            job_id = job.id,
                            state = ?state_res,
                            "job cancelled or no longer active on server; killing process group"
                        );
                        kill_and_reap(
                            &mut spawned.pgid,
                            &mut spawned.child,
                            &mut spawned.already_reaped,
                        )
                        .await;
                        return RunResult::Cancelled;
                    }
                    if let Err(err) = state_res {
                        warn!(job_id = job.id, error = %err, "failed to poll GET /jobs/{{id}}");
                    }
                }

                () = tokio::time::sleep_until(deadline) => {
                    warn!(job_id = job.id, timeout_secs = job.timeout, "job exceeded timeout; killing process group");
                    kill_and_reap(
                        &mut spawned.pgid,
                        &mut spawned.child,
                        &mut spawned.already_reaped,
                    )
                    .await;
                    drain_pipe_bounded(&mut spawned.output_rx, masker, batcher).await;
                    // Settle any in-flight log POST within a bounded window so `batcher` is clean
                    // before final flush without blocking forced shutdown.
                    if let Some(fut) = log_post_fut.take() {
                        let now_secs = start.elapsed().as_secs();
                        let settle_deadline =
                            Instant::now() + Duration::from_secs(IN_FLIGHT_LOG_SETTLE_TIMEOUT_SECS);
                        tokio::select! {
                            res = fut => match res {
                                Ok(()) => {
                                    let _ = batcher.ack_sent(now_secs);
                                    *next_log_send_at = Instant::now() + Duration::from_secs(MIN_LOG_INTERVAL_SECS);
                                }
                                Err(ClientError::Conflict { .. } | ClientError::NotFound { .. }) => return RunResult::Cancelled,
                                Err(ClientError::TooManyRequests { retry_after_secs, .. }) => {
                                    let wait = retry_after_secs.max(MIN_LOG_INTERVAL_SECS);
                                    let _ = batcher.requeue_on_rate_limit(now_secs, wait);
                                    *next_log_send_at = Instant::now() + Duration::from_secs(wait);
                                }
                                Err(_) => {
                                    let _ = batcher.requeue_on_error(now_secs);
                                    *next_log_send_at = Instant::now() + Duration::from_secs(MIN_LOG_INTERVAL_SECS);
                                }
                            },
                            () = tokio::time::sleep_until(settle_deadline) => {
                                let _ = batcher.requeue_on_error(now_secs);
                            }
                            () = wait_for_force_abort(force_abort_rx) => {
                                return RunResult::AbortedForShutdown;
                            }
                        }
                    }
                    return RunResult::TimedOut;
                }

                () = wait_for_force_abort(force_abort_rx) => {
                    kill_and_reap(
                        &mut spawned.pgid,
                        &mut spawned.child,
                        &mut spawned.already_reaped,
                    )
                    .await;
                    return RunResult::AbortedForShutdown;
                }
            }
        }
    }

    async fn send_result_with_retry(
        &self,
        job_id: i64,
        report: &JobReport,
        deadline: Instant,
        force_abort_rx: &mut watch::Receiver<bool>,
    ) -> ResultSendOutcome {
        let report_deadline =
            deadline.max(Instant::now() + Duration::from_secs(POST_TIMEOUT_RESULT_WINDOW_SECS));
        let mut attempt: u32 = 0;

        loop {
            if *force_abort_rx.borrow() {
                return ResultSendOutcome::AbortedForShutdown;
            }
            let http = self.session.http().clone();
            let call_fut = self.session.call_with_session(|tok| {
                let http = http.clone();
                async move { http.report_result(job_id, &tok, report).await }
            });
            let res = tokio::select! {
                res = call_fut => res,
                () = wait_for_force_abort(force_abort_rx) => {
                    return ResultSendOutcome::AbortedForShutdown;
                }
            };
            match res {
                Ok(()) => return ResultSendOutcome::Sent,
                Err(ClientError::Conflict { .. }) => {
                    // Late result for a cancelled or reassigned job: Berrit intentionally rejects
                    // with 409 and ignores it.
                    debug!(job_id, "POST /result returned 409 conflict; ignoring");
                    return ResultSendOutcome::Sent;
                }
                Err(err) if err.is_permanent_4xx() => {
                    warn!(job_id, error = %err, "POST /result permanently rejected");
                    return ResultSendOutcome::Failed;
                }
                Err(err) => {
                    let now = Instant::now();
                    if now >= report_deadline {
                        error!(
                            job_id,
                            attempts = attempt + 1,
                            error = %err,
                            "exhausted POST /result retry window; failed to report job result"
                        );
                        return ResultSendOutcome::Failed;
                    }
                    let delay_secs = err.retry_after_secs().map_or_else(
                        || {
                            u64::from(retry_backoff_secs(attempt))
                                .min(MAX_RESULT_REPORT_BACKOFF_SECS)
                        },
                        |secs| secs.max(1),
                    );
                    let sleep_until = (now + Duration::from_secs(delay_secs)).min(report_deadline);
                    warn!(
                        job_id,
                        attempt = attempt + 1,
                        delay_secs,
                        error = %err,
                        "transient failure posting job result; retrying"
                    );
                    attempt = attempt.saturating_add(1);
                    tokio::select! {
                        () = tokio::time::sleep_until(sleep_until) => {}
                        () = wait_for_force_abort(force_abort_rx) => {
                            return ResultSendOutcome::AbortedForShutdown;
                        }
                    }
                }
            }
        }
    }
}

fn configure_isolation_and_env(
    isolation: &mut IsolationMode,
    extra_env: &mut BTreeMap<String, String>,
    work: &JobWorkDir,
    bare_objects: &Path,
) {
    match isolation {
        IsolationMode::ProcessGroup => {
            extra_env.insert(
                "HOME".to_owned(),
                work.home_dir.to_string_lossy().into_owned(),
            );
            extra_env.insert(
                "TMPDIR".to_owned(),
                work.tmp_dir.to_string_lossy().into_owned(),
            );
        }
        IsolationMode::Bubblewrap(bwrap_cfg) => {
            // Mount this job's canonical bare mirror `objects/` read-only at the fixed
            // `/run/berrit-git-objects` sandbox mountpoint so workdir alternates resolve for
            // `git log`, `git status`, `git diff`, and Nix git flakes inside bwrap without
            // exposing the host `state_dir` or colliding with reserved sandbox mountpoints.
            bwrap_cfg.git_objects_ro_bind = Some(bare_objects.to_string_lossy().into_owned());
            // Inside bwrap, `--tmpfs /tmp` provides a fresh private writable directory;
            // `<job_dir>/home` is intentionally outside the sandbox mount namespace.
            extra_env.insert("HOME".to_owned(), "/tmp".to_owned());
            extra_env.insert("TMPDIR".to_owned(), "/tmp".to_owned());
        }
    }
}

async fn rewrite_bwrap_git_alternates(repo_dir: &Path) -> io::Result<()> {
    let alternates_path = repo_dir.join(".git/objects/info/alternates");
    let body = format!("{BWRAP_GIT_OBJECTS_MOUNT}\n");
    tokio::fs::write(&alternates_path, body.as_bytes()).await
}

enum CheckoutSelect {
    Done(Result<crate::git::CheckoutOutput, crate::git::GitError>),
    TimedOut,
    Cancelled,
    Aborted,
}

fn is_job_stopped(state_res: &Result<JobState, ClientError>) -> bool {
    matches!(
        state_res,
        Ok(JobState::Cancelled | JobState::Ended)
            | Err(ClientError::Conflict { .. } | ClientError::NotFound { .. })
    )
}

enum RestoreSelect {
    Done(Result<crate::cache_fs::CachePassReport, crate::cache_fs::CacheError>),
    TimedOut,
    Aborted,
}

enum DrainLogsOutcome {
    Ready(Option<String>),
    Cancelled,
    AbortedForShutdown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResultSendOutcome {
    Sent,
    Failed,
    AbortedForShutdown,
}

enum RunResult {
    Exited(i32),
    TimedOut,
    Cancelled,
    AbortedForShutdown,
}

struct SpawnedProcess {
    child: tokio::process::Child,
    pgid: Option<Pid>,
    already_reaped: bool,
    output_rx: PipeReceiver,
    bwrap_writer: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for SpawnedProcess {
    fn drop(&mut self) {
        if let Some(writer) = self.bwrap_writer.take() {
            writer.abort();
        }
        kill_group_and_reap_sync(&mut self.pgid, &mut self.child, &mut self.already_reaped);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorkDirStrategy {
    /// Deterministic slot directory (`<state_dir>/work/slot-<N>`) for `ProcessGroup` mode so
    /// build tools observe a stable checkout path across jobs while still wiping state per job.
    Slot(usize),
    /// Per-job unique host directory (`<state_dir>/work/job-<id>-<rand>`) for `Bubblewrap` mode
    /// (always bind-mounted at `/workspace` inside the sandbox).
    PerJob(i64),
}

/// Fresh `0700` per-job directory containing `repo/`, `home/`, and `tmp/`, automatically cleaned
/// up on drop or explicit async `cleanup()`.
struct JobWorkDir {
    root: PathBuf,
    repo_dir: PathBuf,
    home_dir: PathBuf,
    tmp_dir: PathBuf,
    cleaned: bool,
}

impl JobWorkDir {
    fn create(state_dir: &Path, strategy: WorkDirStrategy) -> io::Result<Self> {
        let work_base = state_dir.join("work");
        ensure_dir_0700_sync(&work_base)?;
        let canonical_base = fs::canonicalize(&work_base)?;

        let root = match strategy {
            WorkDirStrategy::Slot(slot_idx) => {
                let slot_root = canonical_base.join(format!("slot-{slot_idx}"));
                // Remove any pre-existing stale directory, file, or symlink at `slot-<N>` without
                // following symlinks before creating a fresh exclusive `0700` slot workspace.
                remove_dir_all_force(&slot_root)?;
                slot_root
            }
            WorkDirStrategy::PerJob(job_id) => {
                let mut rand_bytes = [0u8; 8];
                getrandom::fill(&mut rand_bytes)
                    .map_err(|err| io::Error::other(err.to_string()))?;
                let mut suffix = String::with_capacity(16);
                for b in rand_bytes {
                    use std::fmt::Write as _;
                    let _ = write!(&mut suffix, "{b:02x}");
                }
                canonical_base.join(format!("job-{job_id}-{suffix}"))
            }
        };
        fs::create_dir(&root)?;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;

        let repo_dir = root.join("repo");
        let home_dir = root.join("home");
        let tmp_dir = root.join("tmp");
        for dir in [&repo_dir, &home_dir, &tmp_dir] {
            fs::create_dir(dir)?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }

        Ok(Self {
            root,
            repo_dir,
            home_dir,
            tmp_dir,
            cleaned: false,
        })
    }

    async fn cleanup(mut self) {
        self.cleaned = true;
        let root = self.root.clone();
        match tokio::task::spawn_blocking(move || remove_dir_all_force(&root)).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                warn!(
                    path = %self.root.display(),
                    error = %err,
                    "failed to remove job workspace directory"
                );
            }
            Err(err) => {
                warn!(
                    path = %self.root.display(),
                    error = %err,
                    "job workspace cleanup task panicked"
                );
            }
        }
    }
}

impl Drop for JobWorkDir {
    fn drop(&mut self) {
        if !self.cleaned
            && let Err(err) = remove_dir_all_force(&self.root)
        {
            warn!(
                path = %self.root.display(),
                error = %err,
                "failed to remove job workspace directory on drop"
            );
        }
    }
}

struct SpawnGuard {
    child: Option<tokio::process::Child>,
    pgid: Option<Pid>,
    bwrap_writer: Option<tokio::task::JoinHandle<()>>,
}

impl SpawnGuard {
    fn new(child: tokio::process::Child) -> Self {
        let pgid = child
            .id()
            .and_then(|pid| i32::try_from(pid).ok())
            .and_then(Pid::from_raw);
        Self {
            child: Some(child),
            pgid,
            bwrap_writer: None,
        }
    }

    fn set_bwrap_writer(&mut self, writer: Option<tokio::task::JoinHandle<()>>) {
        self.bwrap_writer = writer;
    }

    fn into_spawned(mut self, output_rx: PipeReceiver) -> io::Result<SpawnedProcess> {
        let child = self
            .child
            .take()
            .ok_or_else(|| io::Error::other("spawned child missing from SpawnGuard"))?;
        let pgid = self.pgid.take();
        let bwrap_writer = self.bwrap_writer.take();
        Ok(SpawnedProcess {
            child,
            pgid,
            already_reaped: false,
            output_rx,
            bwrap_writer,
        })
    }
}

impl Drop for SpawnGuard {
    fn drop(&mut self) {
        if let Some(writer) = self.bwrap_writer.take() {
            writer.abort();
        }
        if let Some(mut child) = self.child.take() {
            let mut already_reaped = false;
            kill_group_and_reap_sync(&mut self.pgid, &mut child, &mut already_reaped);
        }
    }
}

fn spawn_isolated_command(
    spec: &berrit_runner_core::execution::CommandSpec,
    repo_dir: &Path,
    host_env: &BTreeMap<String, String>,
) -> io::Result<SpawnedProcess> {
    // Combined stdout + stderr pipe preserving exact chronological arrival order.
    let (out_read, out_write) =
        rustix::pipe::pipe_with(PipeFlags::CLOEXEC).map_err(io::Error::from)?;
    rustix::fs::fcntl_setfl(&out_read, OFlags::NONBLOCK).map_err(io::Error::from)?;
    let out_write_err = out_write.try_clone()?;

    // Optional anonymous pipe for `bwrap --args <fd>` so `BERRIT_OIDC_TOKEN` and all `--setenv`
    // variables never appear on `/proc/<pid>/cmdline` and never leak to concurrent sibling jobs.
    let bwrap_pipe = if spec.bwrap_fd_args.is_some() {
        let (args_read, args_write) =
            rustix::pipe::pipe_with(PipeFlags::CLOEXEC).map_err(io::Error::from)?;
        Some((args_read, args_write))
    } else {
        None
    };

    let program = resolve_program(&spec.program, host_env)?;
    let mut child_env = spec.env.clone();
    sanitize_host_path(&mut child_env);
    let mut cmd = Command::new(&program);
    cmd.current_dir(repo_dir)
        .env_clear()
        .envs(&child_env)
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_write))
        .stderr(Stdio::from(out_write_err));

    let raw_bwrap_read_fd = bwrap_pipe.as_ref().map(|(r, _)| r.as_raw_fd());
    if let Some(fd_num) = raw_bwrap_read_fd {
        // `--args <fd>` MUST precede `spec.args` so `bwrap` processes `--clearenv`/`--setenv`
        // before `-- <inner program>`.
        cmd.arg("--args").arg(fd_num.to_string());
    }
    cmd.args(&spec.args);

    // SAFETY: `pre_exec` runs strictly between `fork` and `exec` in the child process and invokes
    // only async-signal-safe syscalls (`setsid` and `fcntl(F_SETFD)`). `raw_bwrap_read_fd`, when
    // `Some`, refers to `args_read` kept alive across `cmd.spawn()`.
    unsafe {
        cmd.pre_exec(move || {
            rustix::process::setsid().map_err(io::Error::from)?;
            if let Some(fd_num) = raw_bwrap_read_fd {
                let borrowed = BorrowedFd::borrow_raw(fd_num);
                rustix::io::fcntl_setfd(borrowed, FdFlags::empty()).map_err(io::Error::from)?;
            }
            Ok(())
        });
    }

    // Wrap the freshly spawned child immediately so any subsequent fd/pipe setup failure kills
    // `-pgid` and reaps instead of leaking an orphan process group.
    let mut guard = SpawnGuard::new(cmd.spawn()?);

    // Drop `args_read` immediately in parent and stream `bwrap_fd_args` asynchronously so payloads
    // larger than the OS pipe buffer never deadlock.
    let bwrap_writer = match (bwrap_pipe, spec.bwrap_fd_args.clone()) {
        (Some((args_read, args_write)), Some(fd_args)) => {
            drop(args_read);
            rustix::fs::fcntl_setfl(&args_write, OFlags::NONBLOCK).map_err(io::Error::from)?;
            let mut sender = PipeSender::from_owned_fd(args_write)?;
            Some(tokio::spawn(async move {
                let bytes: Zeroizing<Vec<u8>> = fd_args;
                let _ = sender.write_all(&bytes).await;
                let _ = sender.shutdown().await;
            }))
        }
        _ => None,
    };
    guard.set_bwrap_writer(bwrap_writer);

    let output_rx = PipeReceiver::from_owned_fd(out_read)?;
    guard.into_spawned(output_rx)
}

/// Filters `path_var` down to strictly non-empty absolute directory segments so neither `git`,
/// `bwrap`, nor `ProcessGroup` mode can ever resolve binaries relative to `repo_dir`.
pub(crate) fn sanitize_absolute_path_env(path_var: &str) -> Option<String> {
    let absolute_dirs: Vec<PathBuf> = std::env::split_paths(path_var)
        .filter(|dir| !dir.as_os_str().is_empty() && dir.is_absolute())
        .collect();
    if absolute_dirs.is_empty() {
        return None;
    }
    std::env::join_paths(absolute_dirs)
        .ok()
        .and_then(|s| s.into_string().ok())
}

fn sanitize_host_path(env: &mut BTreeMap<String, String>) {
    if let Some(raw_path) = env.remove("PATH")
        && let Some(clean) = sanitize_absolute_path_env(&raw_path)
    {
        env.insert("PATH".to_owned(), clean);
    }
}

fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|meta| meta.is_file() && (meta.permissions().mode() & 0o111) != 0)
}

fn resolve_program(program: &str, host_env: &BTreeMap<String, String>) -> io::Result<PathBuf> {
    if program.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "program name must not be empty",
        ));
    }
    let as_path = Path::new(program);
    if as_path.is_absolute() {
        if is_executable_file(as_path) {
            return Ok(as_path.to_path_buf());
        }
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("absolute executable `{program}` not found or not executable"),
        ));
    }
    if program.contains('/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to execute relative program path `{program}`"),
        ));
    }
    if let Some(path_var) = host_env.get("PATH") {
        for dir in std::env::split_paths(path_var) {
            if dir.as_os_str().is_empty() || !dir.is_absolute() {
                continue;
            }
            let candidate = dir.join(program);
            if candidate.is_absolute() && is_executable_file(&candidate) {
                return Ok(candidate);
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!(
            "could not resolve `{program}` to an absolute executable in PATH (relative and empty PATH segments are ignored)"
        ),
    ))
}

/// Waits asynchronously until child `pid` has exited (entered zombie state) WITHOUT reaping it,
/// so the caller can safely kill its entire process group while `pid`/`pgid` remain reserved by
/// the zombie before calling `child.wait().await`.
pub(crate) async fn wait_for_zombie(pid: Pid) -> io::Result<()> {
    let mut sigchld = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::child())?;
    loop {
        match rustix::process::waitid(
            WaitId::Pid(pid),
            WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG,
        ) {
            Ok(Some(_)) => return Ok(()),
            Ok(None) => {
                if sigchld.recv().await.is_none() {
                    return Err(io::Error::other("SIGCHLD signal stream closed"));
                }
            }
            Err(rustix::io::Errno::INTR) => {}
            Err(err) => return Err(io::Error::from(err)),
        }
    }
}

/// Synchronously kills `-pgid` and reaps `child` through `tokio::process::Child::try_wait()`
/// (after `waitid(EXITED | NOWAIT)` guarantees the child is a zombie), safe to invoke from `Drop`
/// without PID/PGID reuse or Tokio `OrphanQueue` leaks.
pub(crate) fn kill_group_and_reap_sync(
    pgid: &mut Option<Pid>,
    child: &mut tokio::process::Child,
    already_reaped: &mut bool,
) {
    if *already_reaped {
        *pgid = None;
        return;
    }
    if let Some(pid) = pgid.take() {
        let _ = rustix::process::kill_process_group(pid, Signal::KILL);
        let _ = child.start_kill();
        loop {
            match rustix::process::waitid(
                WaitId::Pid(pid),
                WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
            ) {
                Ok(_) => {
                    // Kill any straggling descendants while the zombie still holds PID/PGID.
                    let _ = rustix::process::kill_process_group(pid, Signal::KILL);
                    break;
                }
                Err(rustix::io::Errno::INTR) => {}
                Err(_) => break,
            }
        }
        let _ = child.try_wait();
    } else {
        let _ = child.start_kill();
        let _ = child.try_wait();
    }
    *already_reaped = true;
}

fn kill_pgid_sigkill(pgid: Option<Pid>) {
    if let Some(pid) = pgid {
        let _ = rustix::process::kill_process_group(pid, Signal::KILL);
    }
}

async fn kill_and_reap(
    pgid: &mut Option<Pid>,
    child: &mut tokio::process::Child,
    already_reaped: &mut bool,
) {
    if *already_reaped {
        *pgid = None;
        return;
    }
    kill_pgid_sigkill(pgid.take());
    let _ = child.start_kill();
    let _ = child.wait().await;
    *already_reaped = true;
}

async fn drain_pipe_bounded(
    rx: &mut PipeReceiver,
    masker: &mut SecretMasker,
    batcher: &mut LogBatcher,
) {
    let mut buf = vec![0u8; 16 * 1024];
    let deadline = Instant::now() + Duration::from_secs(POST_KILL_DRAIN_SECS);
    while batcher.total_pending_len() < MAX_BUFFERED_LOG_BYTES {
        match tokio::time::timeout_at(deadline, rx.read(&mut buf)).await {
            Ok(Ok(0) | Err(_)) | Err(_) => break,
            Ok(Ok(n)) => push_masked(masker, batcher, &buf[..n]),
        }
    }
}

/// Keeps only the latest `max_bytes` tail if a burst slightly exceeded the buffered log cap.
fn cap_batcher_tail(batcher: &mut LogBatcher, max_bytes: usize) {
    if batcher.has_in_flight() || batcher.total_pending_len() <= max_bytes {
        return;
    }
    let mut all = Vec::with_capacity(batcher.total_pending_len());
    let mut now_secs = batcher.next_allowed_send_secs();
    while let Some(chunk) = batcher.take_chunk(now_secs) {
        all.extend_from_slice(&chunk);
        let _ = batcher.ack_sent(now_secs);
        now_secs = batcher.next_allowed_send_secs();
    }
    let cut = all.len().saturating_sub(max_bytes);
    let mut bounded = LogBatcher::new();
    bounded.push(&all[cut..]);
    *batcher = bounded;
}

/// Calls `masker.finish()`, enforces the [`MAX_BUFFERED_LOG_BYTES`] tail bound, flushes any excess
/// bytes beyond 1 MiB through `POST /jobs/{id}/log` respecting rate limits, bounded teardown
/// timeout, and `force_abort_rx`, and returns [`DrainLogsOutcome::Ready`] with the final UTF-8
/// log tail (`<= 1 MiB`) ready for `POST /jobs/{id}/result`.
async fn finish_and_drain_logs(
    session: &Arc<SessionManager>,
    job_id: i64,
    masker: &mut SecretMasker,
    batcher: &mut LogBatcher,
    start: Instant,
    next_log_send_at: &mut Instant,
    force_abort_rx: &mut watch::Receiver<bool>,
) -> DrainLogsOutcome {
    if *force_abort_rx.borrow() {
        return DrainLogsOutcome::AbortedForShutdown;
    }
    let tail = masker.finish();
    if !tail.is_empty() {
        batcher.push(&tail);
    }
    cap_batcher_tail(batcher, MAX_BUFFERED_LOG_BYTES);

    let drain_deadline = Instant::now() + Duration::from_secs(FINAL_LOG_DRAIN_TIMEOUT_SECS);
    let mut consecutive_failures = 0usize;
    while batcher.has_overflow_before_result() {
        if *force_abort_rx.borrow() {
            return DrainLogsOutcome::AbortedForShutdown;
        }
        let now = Instant::now();
        if now >= drain_deadline {
            warn!(
                job_id,
                remaining_bytes = batcher.total_pending_len(),
                "final log drain timeout elapsed; truncating to final result tail"
            );
            break;
        }
        if now < *next_log_send_at {
            tokio::select! {
                () = tokio::time::sleep_until(*next_log_send_at) => {}
                () = tokio::time::sleep_until(drain_deadline) => break,
                () = wait_for_force_abort(force_abort_rx) => {
                    return DrainLogsOutcome::AbortedForShutdown;
                }
            }
        }
        let now_secs = elapsed_secs_clamped(start, batcher.next_allowed_send_secs());
        let Some(chunk) = batcher.take_chunk(now_secs) else {
            break;
        };
        let http = session.http().clone();
        let send_fut = session.call_with_session(|tok| {
            let http = http.clone();
            let chunk = chunk.clone();
            async move { http.append_log(job_id, &tok, chunk).await }
        });
        let res = tokio::select! {
            res = send_fut => res,
            () = tokio::time::sleep_until(drain_deadline) => {
                let _ = batcher.requeue_on_error(now_secs);
                break;
            }
            () = wait_for_force_abort(force_abort_rx) => {
                return DrainLogsOutcome::AbortedForShutdown;
            }
        };
        match res {
            Ok(()) => {
                consecutive_failures = 0;
                let _ = batcher.ack_sent(now_secs);
                *next_log_send_at = Instant::now() + Duration::from_secs(MIN_LOG_INTERVAL_SECS);
            }
            Err(ClientError::Conflict { .. } | ClientError::NotFound { .. }) => {
                return DrainLogsOutcome::Cancelled;
            }
            Err(ClientError::TooManyRequests {
                retry_after_secs, ..
            }) => {
                let wait = retry_after_secs.max(MIN_LOG_INTERVAL_SECS);
                let _ = batcher.requeue_on_rate_limit(now_secs, wait);
                *next_log_send_at = Instant::now() + Duration::from_secs(wait);
            }
            Err(err) => {
                consecutive_failures += 1;
                warn!(job_id, error = %err, "failed to flush overflow log chunk before result");
                let _ = batcher.requeue_on_error(now_secs);
                *next_log_send_at = Instant::now() + Duration::from_secs(MIN_LOG_INTERVAL_SECS);
                if consecutive_failures >= MAX_CONSECUTIVE_LOG_FLUSH_FAILURES {
                    break;
                }
            }
        }
    }

    DrainLogsOutcome::Ready(batcher.take_final_result_log())
}

async fn wait_for_force_abort(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
    std::future::pending::<()>().await;
}

fn push_masked(masker: &mut SecretMasker, batcher: &mut LogBatcher, raw: &[u8]) {
    let sanitized = masker.push(raw);
    if !sanitized.is_empty() {
        batcher.push(&sanitized);
    }
}

fn mask_string(job: &Job, raw: &str) -> String {
    let mut masker = SecretMasker::new([
        job.oidc_token.as_bytes().to_vec(),
        job.credential.as_bytes().to_vec(),
    ]);
    let mut out = masker.push(raw.as_bytes());
    out.extend_from_slice(&masker.finish());
    String::from_utf8_lossy(&out).into_owned()
}

fn elapsed_secs_clamped(start: Instant, min_secs: u64) -> u64 {
    start.elapsed().as_secs().max(min_secs)
}

fn exit_status_to_code(status: std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        code
    } else if let Some(sig) = status.signal() {
        128 + sig
    } else {
        1
    }
}

fn build_exit_report(exit: i32, log: Option<String>) -> JobReport {
    JobReport::exit(exit, log).unwrap_or_else(|_| {
        // Fallback unreachable when `log` came from `LogBatcher::take_final_result_log()`, which
        // guarantees `len <= MAX_LOG_CHUNK_BYTES`.
        JobReport::exit(exit, None).unwrap_or_else(|_| {
            #[allow(clippy::panic)]
            {
                unreachable!("JobReport::exit with None log always succeeds")
            }
        })
    })
}

fn build_error_report(message: &str, log: Option<String>) -> JobReport {
    let summary = ErrorSummary::from_lossy(message);
    JobReport::error(summary.clone(), log).unwrap_or_else(|_| {
        JobReport::error(summary, None).unwrap_or_else(|_| {
            #[allow(clippy::panic)]
            {
                unreachable!("JobReport::error with None log always succeeds")
            }
        })
    })
}

#[cfg(test)]
mod tests {
    use berrit_runner_core::execution::{BWRAP_WORKDIR_MOUNT, BubblewrapConfig, RepoEnv};
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn bubblewrap_configuration_uses_fixed_git_objects_mount_including_under_workspace() {
        let dir = tempdir().unwrap();
        let work = JobWorkDir::create(dir.path(), WorkDirStrategy::PerJob(42)).unwrap();

        for host_bare_objects in [
            "/var/lib/berrit/scopes/acme/web/repo-sha1.git/objects",
            "/workspace/state/scopes/acme/web/repo-sha1.git/objects",
            "/dev/shm/state/scopes/acme/web/repo-sha1.git/objects",
        ] {
            let bare_objects = Path::new(host_bare_objects);
            let mut isolation = IsolationMode::Bubblewrap(BubblewrapConfig::default());
            let mut extra_env = BTreeMap::new();
            configure_isolation_and_env(&mut isolation, &mut extra_env, &work, bare_objects);

            let IsolationMode::Bubblewrap(ref cfg) = isolation else {
                panic!("expected Bubblewrap isolation");
            };
            assert!(
                !cfg.extra_ro_binds.iter().any(|p| p == host_bare_objects),
                "bare_objects must not be pushed into extra_ro_binds"
            );
            assert_eq!(cfg.git_objects_ro_bind.as_deref(), Some(host_bare_objects));
            assert_eq!(extra_env.get("HOME").map(String::as_str), Some("/tmp"));
            assert_eq!(extra_env.get("TMPDIR").map(String::as_str), Some("/tmp"));

            let workdir_str = work.repo_dir.to_string_lossy().into_owned();
            let spec = build_execution_command(
                &isolation,
                RepoEnv::BareShell,
                &workdir_str,
                "git rev-parse HEAD",
                &extra_env,
            )
            .expect("bwrap command must succeed for canonical host bare_objects under any prefix");
            assert!(
                spec.args.windows(3).any(|w| {
                    w[0] == "--ro-bind"
                        && w[1] == host_bare_objects
                        && w[2] == BWRAP_GIT_OBJECTS_MOUNT
                }),
                "missing fixed git objects mount in {:?}",
                spec.args
            );
            assert!(
                spec.args.windows(3).any(|w| w[0] == "--bind"
                    && w[1] == workdir_str
                    && w[2] == BWRAP_WORKDIR_MOUNT),
                "missing /workspace workdir bind in {:?}",
                spec.args
            );
        }
    }

    #[tokio::test]
    async fn rewrite_bwrap_git_alternates_replaces_host_path_with_fixed_mount() {
        let dir = tempdir().unwrap();
        let alt_dir = dir.path().join(".git/objects/info");
        fs::create_dir_all(&alt_dir).unwrap();
        let alt_file = alt_dir.join("alternates");
        fs::write(
            &alt_file,
            "/workspace/state/scopes/acme/web/repo-sha1.git/objects\n",
        )
        .unwrap();

        rewrite_bwrap_git_alternates(dir.path()).await.unwrap();
        assert_eq!(
            fs::read_to_string(&alt_file).unwrap(),
            format!("{BWRAP_GIT_OBJECTS_MOUNT}\n")
        );
    }

    #[test]
    fn job_workdir_slot_strategy_replaces_stale_readonly_and_symlinks_safely() {
        let state = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let outside_keep = outside.path().join("must-survive.txt");
        fs::write(&outside_keep, "untouched").unwrap();

        let work_base = state.path().join("work");
        fs::create_dir_all(&work_base).unwrap();
        let slot_path = work_base.join("slot-0");

        // 1. Pre-existing symlink at `work/slot-0` must be unlinked without following it.
        std::os::unix::fs::symlink(outside.path(), &slot_path).unwrap();
        {
            let work = JobWorkDir::create(state.path(), WorkDirStrategy::Slot(0)).unwrap();
            assert_eq!(
                work.root.file_name().and_then(|n| n.to_str()),
                Some("slot-0")
            );
            assert!(
                !fs::symlink_metadata(&work.root)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            for d in [&work.root, &work.repo_dir, &work.home_dir, &work.tmp_dir] {
                assert_eq!(fs::metadata(d).unwrap().permissions().mode() & 0o777, 0o700);
            }
            assert_eq!(fs::read_to_string(&outside_keep).unwrap(), "untouched");
        }
        // Drop cleaned up `slot-0`.
        assert!(fs::symlink_metadata(&slot_path).is_err());

        // 2. Stale read-only 0555/0444 tree at `work/slot-0` must be wiped before fresh creation.
        let stale_sub = slot_path.join("repo/locked");
        fs::create_dir_all(&stale_sub).unwrap();
        let stale_file = stale_sub.join("old.txt");
        fs::write(&stale_file, "stale-data").unwrap();
        fs::set_permissions(&stale_file, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&stale_sub, fs::Permissions::from_mode(0o555)).unwrap();
        fs::set_permissions(&slot_path, fs::Permissions::from_mode(0o555)).unwrap();

        let work = JobWorkDir::create(state.path(), WorkDirStrategy::Slot(0)).unwrap();
        assert!(!work.repo_dir.join("locked").exists());
        assert_eq!(
            fs::metadata(&work.root).unwrap().permissions().mode() & 0o777,
            0o700
        );
        drop(work);
        assert!(fs::symlink_metadata(&slot_path).is_err());

        // 3. PerJob strategy creates unique `job-<id>-<hex>` directory.
        let per_job = JobWorkDir::create(state.path(), WorkDirStrategy::PerJob(42)).unwrap();
        let name = per_job.root.file_name().unwrap().to_string_lossy();
        assert!(name.starts_with("job-42-"), "got {name}");
    }

    #[test]
    fn resolve_program_rejects_relative_and_empty_path_segments_and_fails_closed() {
        let dir = tempdir().unwrap();
        let d1 = dir.path().join("noexec");
        let d2 = dir.path().join("exec");
        fs::create_dir_all(&d1).unwrap();
        fs::create_dir_all(&d2).unwrap();

        let non_exec = d1.join("tool");
        fs::write(&non_exec, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).unwrap();

        let real_exec = d2.join("tool");
        fs::write(&real_exec, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&real_exec, fs::Permissions::from_mode(0o755)).unwrap();

        // Leading empty segment, `.`, `./bin`, `bin`, and non-executable dir are all skipped.
        let mut env = BTreeMap::new();
        let raw_path = format!(":.:./bin:bin:{}:{}:", d1.display(), d2.display());
        env.insert("PATH".to_owned(), raw_path.clone());
        assert_eq!(resolve_program("tool", &env).unwrap(), real_exec);

        // `sanitize_absolute_path_env` strips every empty/relative segment cleanly.
        assert_eq!(
            sanitize_absolute_path_env(&raw_path).as_deref(),
            Some(format!("{}:{}", d1.display(), d2.display()).as_str())
        );
        assert_eq!(sanitize_absolute_path_env(":.:./bin:bin:"), None);

        // Relative program paths and relative-only PATH must fail closed (never execute `<repo>/bin/bwrap`).
        assert!(resolve_program("./tool", &env).is_err());
        assert!(resolve_program("bin/bwrap", &env).is_err());
        assert!(resolve_program("", &env).is_err());

        let mut rel_only = BTreeMap::new();
        rel_only.insert("PATH".to_owned(), ".:./bin:bin:".to_owned());
        assert!(resolve_program("bwrap", &rel_only).is_err());
        assert!(resolve_program("bwrap", &BTreeMap::new()).is_err());
    }

    #[test]
    fn is_job_stopped_detects_cancelled_ended_conflict_and_not_found() {
        assert!(!is_job_stopped(&Ok(JobState::Running)));
        assert!(!is_job_stopped(&Ok(JobState::Wanted)));
        assert!(is_job_stopped(&Ok(JobState::Cancelled)));
        assert!(is_job_stopped(&Ok(JobState::Ended)));
        assert!(is_job_stopped(&Err(ClientError::Conflict {
            message: "conflict".to_owned()
        })));
        assert!(is_job_stopped(&Err(ClientError::NotFound {
            message: "gone".to_owned()
        })));
        assert!(!is_job_stopped(&Err(ClientError::ServerError {
            status: 503,
            code: None,
            message: "unavailable".to_owned()
        })));
    }

    #[test]
    fn cap_batcher_tail_keeps_exact_latest_bytes() {
        let mut batcher = LogBatcher::new();
        batcher.push(b"0123456789abcdef");
        cap_batcher_tail(&mut batcher, 6);
        assert_eq!(batcher.total_pending_len(), 6);
        assert_eq!(batcher.take_final_result_log().as_deref(), Some("abcdef"));
    }
}
