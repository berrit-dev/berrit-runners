//! Main runner daemon loop coordinating sessions, concurrency slots, heartbeats, cache eviction,
//! single-flight `/next` polling, ephemeral completion, and graceful shutdown.

use std::collections::HashMap;
use std::fs;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result};
use berrit_runner_core::protocol::{CacheScope, Keep, NextResponse};
use berrit_runner_core::retry_backoff_secs;
use berrit_runner_core::state::SlotTracker;
use tokio::sync::watch;
use tokio::task::{Id as TaskId, JoinError, JoinSet};
use tokio::time::{Instant, MissedTickBehavior};
use tracing::{error, info, warn};

use crate::cache_fs::{CacheStore, ScopeLocks, ensure_dir_0700, remove_dir_all_force};
use crate::client::{ClientError, RunnerHttpClient, SessionManager};
use crate::config::RunnerConfig;
use crate::executor::{JobExecutionOutcome, JobExecutor};
use crate::git::GitEngine;

const FORCED_TEARDOWN_WAIT_SECS: u64 = 10;

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// Why the runner daemon exited cleanly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonExit {
    /// Graceful `SIGTERM`/`SIGINT` (or test shutdown trigger).
    Shutdown,
    /// Ephemeral runner completed its single job and exited cleanly.
    EphemeralCompleted,
    /// Runner registration was permanently rejected or removed by Berrit (`404`/`4xx`).
    ServerRemoved,
}

/// Runs the runner daemon until `SIGTERM` or `SIGINT`, ephemeral job completion, or permanent
/// server refusal.
///
/// # Errors
/// Returns an error if keypair loading, HTTP client setup, or startup handshake fails permanently.
pub async fn run(config: RunnerConfig) -> Result<DaemonExit> {
    run_with_shutdown(config, os_shutdown_signal()).await
}

/// Runs the runner daemon until `shutdown` resolves, an ephemeral runner finishes its single job,
/// or Berrit permanently rejects the runner.
///
/// # Errors
/// Returns an error if keypair loading, HTTP client setup, state directory initialization, or
/// initial startup authentication fails permanently.
#[allow(clippy::too_many_lines)]
pub async fn run_with_shutdown<F>(config: RunnerConfig, shutdown: F) -> Result<DaemonExit>
where
    F: Future<Output = ()>,
{
    let keypair = config
        .load_keypair()
        .context("failed to load runner keypair")?;
    let fingerprint = keypair
        .fingerprint()
        .context("failed to compute runner keypair fingerprint")?;

    ensure_dir_0700(&config.state_dir)
        .await
        .with_context(|| format!("failed to create state_dir {}", config.state_dir.display()))?;
    for sub in ["work", "scopes", "caches"] {
        let sub_dir = config.state_dir.join(sub);
        ensure_dir_0700(&sub_dir).await.with_context(|| {
            format!("failed to create state subdirectory {}", sub_dir.display())
        })?;
    }

    // Sweep any stale `<state_dir>/work/job-*` and `<state_dir>/work/slot-*` directories left
    // behind by a prior crash before starting any new jobs.
    sweep_stale_workdirs(&config.state_dir).await;

    let http = RunnerHttpClient::new(config.server_url.clone())
        .context("failed to initialize Berrit HTTP client")?;
    let session = Arc::new(SessionManager::new(http, config.runner_id, keypair));

    let locks = Arc::new(ScopeLocks::new());
    let git = GitEngine::new(&config.state_dir, Arc::clone(&locks));
    let cache = CacheStore::new(&config.state_dir, Arc::clone(&locks));
    let config = Arc::new(config);
    let executor = JobExecutor::new(
        Arc::clone(&config),
        Arc::clone(&session),
        git,
        cache.clone(),
    );

    let mut slots = SlotTracker::new(config.capacity, config.ephemeral)
        .context("invalid runner capacity/ephemeral configuration")?;

    info!(
        runner_id = %config.runner_id,
        server_url = %config.server_url,
        fingerprint = %fingerprint,
        capacity = config.capacity.get(),
        ephemeral = config.ephemeral,
        isolation = %config.isolation.mode,
        "starting berrit-runner daemon"
    );

    if config.server_url.as_str().starts_with("http://")
        && !is_loopback_http(config.server_url.as_str())
    {
        warn!(
            server_url = %config.server_url,
            "using plaintext http:// to a non-loopback server; prefer https://"
        );
    }

    tokio::pin!(shutdown);

    // 1. Cold-start session handshake with bounded exponential retry on transient errors.
    if !establish_initial_session(&session, &mut shutdown).await? {
        return Ok(DaemonExit::Shutdown);
    }

    let mut latest_keep: Vec<CacheScope> = Vec::new();

    // 2. Initial heartbeat to advertise online status and retrieve initial `keep` scopes.
    match perform_heartbeat(&session).await {
        Ok(keep) => {
            latest_keep = keep.keep;
            run_cache_eviction(&cache, &config, &latest_keep).await;
        }
        Err(err) if err.is_permanent_4xx() => {
            return Err(err).context("runner rejected during initial heartbeat");
        }
        Err(err) => {
            warn!(error = %err, "initial heartbeat failed transiently; continuing");
        }
    }

    let (force_abort_tx, force_abort_rx) = watch::channel(false);
    let mut job_tasks: JoinSet<(i64, JobExecutionOutcome)> = JoinSet::new();
    let mut task_jobs: HashMap<TaskId, i64> = HashMap::new();

    let mut poll_fut: Option<BoxFuture<Result<NextResponse, ClientError>>> = None;
    let mut next_poll_at = Instant::now();
    let mut poll_error_attempt: u32 = 0;

    let hb_period = Duration::from_secs(config.heartbeat_secs);
    let mut hb_ticker = tokio::time::interval_at(Instant::now() + hb_period, hb_period);
    hb_ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut hb_fut: Option<BoxFuture<Result<Keep, ClientError>>> = None;

    let mut exit_reason = DaemonExit::Shutdown;

    loop {
        if slots.should_exit() {
            if slots.is_ephemeral_completed() {
                exit_reason = DaemonExit::EphemeralCompleted;
            }
            break;
        }

        let now = Instant::now();
        let can_poll_now = poll_fut.is_none() && slots.can_poll();

        // Start a single-flight `/next` long-poll only when slots permit and backoff has elapsed.
        if can_poll_now && now >= next_poll_at && slots.begin_poll().is_ok() {
            let session = Arc::clone(&session);
            let runner_id = config.runner_id;
            let poll_timeout = config.poll_timeout_secs;
            poll_fut = Some(Box::pin(async move {
                let http = session.http().clone();
                session
                    .call_with_session(|tok| {
                        let http = http.clone();
                        async move { http.poll_next(runner_id, &tok, poll_timeout).await }
                    })
                    .await
            }));
        }

        let want_poll_timer = poll_fut.is_none() && slots.can_poll() && now < next_poll_at;
        let poll_timer_target = next_poll_at;

        tokio::select! {
            () = &mut shutdown => {
                info!(runner_id = %config.runner_id, "shutdown signal received; stopping new polls");
                slots.request_shutdown();
                if poll_fut.take().is_some() {
                    let _ = slots.poll_failed();
                }
                exit_reason = DaemonExit::Shutdown;
                break;
            }

            poll_res = async {
                if let Some(fut) = poll_fut.as_mut() {
                    fut.await
                } else {
                    std::future::pending().await
                }
            }, if poll_fut.is_some() => {
                poll_fut = None;
                match poll_res {
                    Ok(NextResponse::Job(job)) => {
                        poll_error_attempt = 0;
                        let job_id = job.id;
                        match slots.poll_returned_job(job_id) {
                            Ok(slot_idx) => {
                                // Mark both repo and cache scopes active BEFORE spawning the task
                                // so eviction can never race between spawn and execution start.
                                let active_guard = locks.mark_active(&[
                                    job.repo.clone(),
                                    job.cache.scope.clone(),
                                ]);
                                let exec = executor.clone();
                                let abort_rx = force_abort_rx.clone();
                                let handle = job_tasks.spawn(async move {
                                    let outcome = Box::pin(exec.execute(
                                        *job,
                                        slot_idx,
                                        abort_rx,
                                        active_guard,
                                    ))
                                    .await;
                                    (job_id, outcome)
                                });
                                task_jobs.insert(handle.id(), job_id);
                            }
                            Err(err) => {
                                error!(job_id, error = %err, "slot tracker rejected received job");
                            }
                        }
                    }
                    Ok(NextResponse::Keep(keep)) => {
                        poll_error_attempt = 0;
                        let _ = slots.poll_returned_idle();
                        latest_keep = keep.keep;
                        run_cache_eviction(&cache, &config, &latest_keep).await;
                    }
                    Err(ClientError::TooManyRequests { retry_after_secs, message }) => {
                        let _ = slots.poll_failed();
                        let delay = retry_after_secs.max(1);
                        warn!(delay_secs = delay, message = %message, "POST /next rate limited");
                        next_poll_at = Instant::now() + Duration::from_secs(delay);
                    }
                    Err(err) if err.is_not_found() || err.is_unauthorized() || err.is_permanent_4xx() => {
                        let _ = slots.poll_failed();
                        error!(error = %err, "runner permanently rejected on POST /next; stopping");
                        slots.request_shutdown();
                        exit_reason = DaemonExit::ServerRemoved;
                        break;
                    }
                    Err(err) => {
                        let _ = slots.poll_failed();
                        if err.is_transport() {
                            let reset = session.handle_lost_poll(slots.running_count()).await;
                            warn!(
                                error = %err,
                                running_jobs = slots.running_count(),
                                cold_start_next = reset,
                                "POST /next lost transport connection"
                            );
                        } else {
                            warn!(error = %err, "POST /next failed transiently");
                        }
                        let delay = u64::from(retry_backoff_secs(poll_error_attempt));
                        poll_error_attempt = poll_error_attempt.saturating_add(1);
                        next_poll_at = Instant::now() + Duration::from_secs(delay);
                    }
                }
            }

            () = tokio::time::sleep_until(poll_timer_target), if want_poll_timer => {}

            Some(joined) = job_tasks.join_next_with_id(), if !job_tasks.is_empty() => {
                handle_joined_job(joined, &mut task_jobs, &mut slots, false);
                run_cache_eviction(&cache, &config, &latest_keep).await;
            }

            _ = hb_ticker.tick(), if hb_fut.is_none() => {
                let session = Arc::clone(&session);
                hb_fut = Some(Box::pin(async move { perform_heartbeat(&session).await }));
            }

            hb_res = async {
                if let Some(fut) = hb_fut.as_mut() {
                    fut.await
                } else {
                    std::future::pending().await
                }
            }, if hb_fut.is_some() => {
                hb_fut = None;
                match hb_res {
                    Ok(keep) => {
                        latest_keep = keep.keep;
                        run_cache_eviction(&cache, &config, &latest_keep).await;
                    }
                    Err(err) if err.is_not_found() || err.is_unauthorized() || err.is_permanent_4xx() => {
                        error!(error = %err, "runner permanently rejected on heartbeat; stopping");
                        slots.request_shutdown();
                        if poll_fut.take().is_some() {
                            let _ = slots.poll_failed();
                        }
                        exit_reason = DaemonExit::ServerRemoved;
                        break;
                    }
                    Err(err) => {
                        warn!(error = %err, "heartbeat failed transiently");
                    }
                }
            }
        }
    }

    // 3. Graceful drain of any still-running jobs up to `shutdown_grace_secs`, continuing to
    //    heartbeat while draining so jobs lasting > 120 s are not marked silent by Berrit.
    if !job_tasks.is_empty() {
        let grace = Duration::from_secs(config.shutdown_grace_secs);
        let grace_deadline = Instant::now() + grace;
        let mut keep_heartbeating = exit_reason != DaemonExit::ServerRemoved;
        if !keep_heartbeating {
            hb_fut = None;
        }
        info!(
            running_jobs = job_tasks.len(),
            grace_secs = config.shutdown_grace_secs,
            "waiting for running jobs to finish before exit"
        );
        while !job_tasks.is_empty() && Instant::now() < grace_deadline {
            tokio::select! {
                () = tokio::time::sleep_until(grace_deadline) => {
                    break;
                }
                Some(joined) = job_tasks.join_next_with_id() => {
                    handle_joined_job(joined, &mut task_jobs, &mut slots, true);
                }
                _ = hb_ticker.tick(), if keep_heartbeating && hb_fut.is_none() => {
                    let session = Arc::clone(&session);
                    hb_fut = Some(Box::pin(async move { perform_heartbeat(&session).await }));
                }
                hb_res = async {
                    if let Some(fut) = hb_fut.as_mut() {
                        fut.await
                    } else {
                        std::future::pending().await
                    }
                }, if hb_fut.is_some() => {
                    hb_fut = None;
                    match hb_res {
                        Ok(_) => {}
                        Err(err) if err.is_not_found() || err.is_unauthorized() || err.is_permanent_4xx() => {
                            warn!(error = %err, "runner rejected on heartbeat during shutdown drain");
                            keep_heartbeating = false;
                            exit_reason = DaemonExit::ServerRemoved;
                        }
                        Err(err) => {
                            warn!(error = %err, "heartbeat failed transiently during shutdown drain");
                        }
                    }
                }
            }
        }

        if !job_tasks.is_empty() {
            warn!(
                remaining_jobs = job_tasks.len(),
                "shutdown grace period elapsed; killing remaining job process groups"
            );
            let _ = force_abort_tx.send(true);
            let forced =
                tokio::time::timeout(Duration::from_secs(FORCED_TEARDOWN_WAIT_SECS), async {
                    while let Some(joined) = job_tasks.join_next_with_id().await {
                        handle_joined_job(joined, &mut task_jobs, &mut slots, true);
                    }
                })
                .await;
            if forced.is_err() && !job_tasks.is_empty() {
                warn!(
                    remaining_jobs = job_tasks.len(),
                    "timed out waiting for forced job teardown; aborting remaining tasks"
                );
                job_tasks.abort_all();
                while let Some(joined) = job_tasks.join_next_with_id().await {
                    handle_joined_job(joined, &mut task_jobs, &mut slots, true);
                }
            }
        }
    }

    // 4. Optional `DELETE /runners/{id}` ONLY when explicitly configured (or ephemeral interrupted
    //    before completing its single job).
    if config.unregister_on_shutdown
        && !slots.is_ephemeral_completed()
        && exit_reason != DaemonExit::ServerRemoved
    {
        info!(runner_id = %config.runner_id, "unregistering runner via DELETE /runners/{{id}}");
        let http = session.http().clone();
        let runner_id = config.runner_id;
        match session
            .call_with_session(|tok| {
                let http = http.clone();
                async move { http.delete_runner(runner_id, &tok).await }
            })
            .await
        {
            Ok(()) => {
                info!(runner_id = %config.runner_id, "runner unregistered cleanly");
            }
            Err(ClientError::Unauthorized { .. } | ClientError::NotFound { .. }) => {
                info!(runner_id = %config.runner_id, "runner already removed on server");
            }
            Err(err) => {
                warn!(runner_id = %config.runner_id, error = %err, "failed to unregister runner on shutdown");
            }
        }
    }

    info!(runner_id = %config.runner_id, reason = ?exit_reason, "berrit-runner exited cleanly");
    Ok(exit_reason)
}

fn handle_joined_job(
    joined: Result<(TaskId, (i64, JobExecutionOutcome)), JoinError>,
    task_jobs: &mut HashMap<TaskId, i64>,
    slots: &mut SlotTracker,
    during_shutdown: bool,
) {
    match joined {
        Ok((task_id, (job_id, outcome))) => {
            task_jobs.remove(&task_id);
            let _ = slots.finish_job(job_id);
            if during_shutdown {
                info!(job_id, outcome = ?outcome, "running job drained during shutdown");
            } else {
                info!(
                    job_id,
                    outcome = ?outcome,
                    running_jobs = slots.running_count(),
                    "job slot freed"
                );
            }
        }
        Err(err) => {
            if let Some(job_id) = task_jobs.remove(&err.id()) {
                let _ = slots.finish_job(job_id);
                error!(
                    job_id,
                    error = %err,
                    running_jobs = slots.running_count(),
                    "job task panicked or was aborted; freed runner slot"
                );
            } else {
                error!(error = %err, "job task panicked unexpectedly");
            }
        }
    }
}

async fn sweep_stale_workdirs(state_dir: &Path) {
    let work_base = state_dir.join("work");
    match tokio::task::spawn_blocking(move || sweep_stale_workdirs_sync(&work_base)).await {
        Ok(removed) if removed > 0 => {
            info!(removed, "swept stale job workspaces on startup");
        }
        Ok(_) => {}
        Err(err) => {
            warn!(error = %err, "startup work directory sweep task panicked");
        }
    }
}

fn sweep_stale_workdirs_sync(work_base: &Path) -> usize {
    let Ok(meta) = fs::symlink_metadata(work_base) else {
        return 0;
    };
    if !meta.file_type().is_dir() {
        return 0;
    }
    let entries = match fs::read_dir(work_base) {
        Ok(entries) => entries,
        Err(err) => {
            warn!(path = %work_base.display(), error = %err, "failed to read work directory during startup sweep");
            return 0;
        }
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with("job-") && !name_str.starts_with("slot-") {
            continue;
        }
        let path = entry.path();
        match remove_dir_all_force(&path) {
            Ok(()) => {
                removed += 1;
            }
            Err(err) => {
                warn!(
                    path = %path.display(),
                    error = %err,
                    "failed to remove stale job workspace during startup sweep"
                );
            }
        }
    }
    removed
}

async fn establish_initial_session<F>(
    session: &SessionManager,
    shutdown: &mut Pin<&mut F>,
) -> Result<bool>
where
    F: Future<Output = ()>,
{
    let mut attempt: u32 = 0;
    loop {
        let res = tokio::select! {
            () = &mut *shutdown => return Ok(false),
            res = session.cold_start() => res,
        };
        match res {
            Ok(_) => return Ok(true),
            Err(err) if err.is_permanent_4xx() || err.is_unauthorized() => {
                return Err(err).context("Berrit permanently rejected runner authentication");
            }
            Err(err) => {
                let delay = err
                    .retry_after_secs()
                    .unwrap_or_else(|| u64::from(retry_backoff_secs(attempt)));
                warn!(
                    attempt = attempt + 1,
                    delay_secs = delay,
                    error = %err,
                    "initial runner session handshake failed transiently; retrying"
                );
                attempt = attempt.saturating_add(1);
                tokio::select! {
                    () = &mut *shutdown => return Ok(false),
                    () = tokio::time::sleep(Duration::from_secs(delay)) => {}
                }
            }
        }
    }
}

async fn perform_heartbeat(session: &SessionManager) -> Result<Keep, ClientError> {
    let http = session.http().clone();
    let runner_id = session.runner_id();
    session
        .call_with_session(|tok| {
            let http = http.clone();
            async move { http.heartbeat(runner_id, &tok).await }
        })
        .await
}

async fn run_cache_eviction(cache: &CacheStore, config: &RunnerConfig, keep: &[CacheScope]) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0);
    match cache
        .evict(keep, config.cache_max_bytes, config.cache_max_age_secs, now)
        .await
    {
        Ok(evicted) if !evicted.is_empty() => {
            info!(count = evicted.len(), scopes = ?evicted, "evicted unused cache scopes");
        }
        Ok(_) => {}
        Err(err) => {
            warn!(error = %err, "cache eviction pass failed");
        }
    }
}

fn is_loopback_http(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    authority == "localhost"
        || authority.starts_with("localhost:")
        || authority == "127.0.0.1"
        || authority.starts_with("127.0.0.1:")
        || authority == "[::1]"
        || authority.starts_with("[::1]:")
}

async fn os_shutdown_signal() {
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
    use std::os::unix::fs::PermissionsExt as _;

    use berrit_runner_core::protocol::Capacity;
    use tempfile::tempdir;

    use super::*;

    #[tokio::test]
    async fn panicked_job_task_frees_slot_tracker_slot() {
        let mut slots = SlotTracker::new(Capacity::ONE, false).unwrap();
        slots.begin_poll().unwrap();
        assert_eq!(slots.poll_returned_job(77), Ok(0));
        assert_eq!(slots.slot_of(77), Some(0));
        assert_eq!(slots.running_count(), 1);
        assert!(!slots.can_poll());

        let mut job_tasks: JoinSet<(i64, JobExecutionOutcome)> = JoinSet::new();
        let mut task_jobs: HashMap<TaskId, i64> = HashMap::new();
        let handle = job_tasks.spawn(async move {
            #[allow(clippy::panic)]
            {
                panic!("simulated unexpected job task panic");
            }
        });
        task_jobs.insert(handle.id(), 77);

        let joined = job_tasks.join_next_with_id().await.unwrap();
        assert!(joined.is_err());
        handle_joined_job(joined, &mut task_jobs, &mut slots, false);

        assert_eq!(slots.running_count(), 0);
        assert_eq!(slots.slot_of(77), None);
        assert!(slots.can_poll());
        assert!(task_jobs.is_empty());
    }

    #[test]
    fn startup_sweep_removes_stale_readonly_job_and_slot_workdirs() {
        let dir = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let outside_keep = outside.path().join("must-survive.txt");
        fs::write(&outside_keep, "keep").unwrap();

        let work_dir = dir.path().join("work");
        let stale_job = work_dir.join("job-42-deadbeef/repo/ro");
        let stale_slot = work_dir.join("slot-0/repo/ro");
        let keep = work_dir.join("other-metadata");
        fs::create_dir_all(&stale_job).unwrap();
        fs::create_dir_all(&stale_slot).unwrap();
        fs::create_dir_all(&keep).unwrap();

        for ro_dir in [&stale_job, &stale_slot] {
            let ro_file = ro_dir.join("file.txt");
            fs::write(&ro_file, "readonly").unwrap();
            fs::set_permissions(&ro_file, fs::Permissions::from_mode(0o444)).unwrap();
            fs::set_permissions(ro_dir, fs::Permissions::from_mode(0o555)).unwrap();
        }
        std::os::unix::fs::symlink(outside.path(), work_dir.join("slot-1")).unwrap();

        let removed = sweep_stale_workdirs_sync(&work_dir);
        assert_eq!(removed, 3);
        assert!(!work_dir.join("job-42-deadbeef").exists());
        assert!(!work_dir.join("slot-0").exists());
        assert!(fs::symlink_metadata(work_dir.join("slot-1")).is_err());
        assert!(keep.exists());
        assert_eq!(fs::read_to_string(&outside_keep).unwrap(), "keep");
    }
}
