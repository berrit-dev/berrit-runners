//! Scoped workspace cache restore/save with symlink-escape defense and `keep`-list eviction.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _, symlink};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use berrit_runner_core::cache::{
    ScopeUsage, check_path_containment, checkout_entry_path, plan_evictions, plan_stale_evictions,
    scope_cache_dir, scope_root_dir,
};
use berrit_runner_core::protocol::{CacheScope, RepoPath};
use rustix::fs::OFlags;
use thiserror::Error;
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};
use tracing::warn;

const LAST_USED_MARKER: &str = ".last_used";
const MAX_SYMLINK_HOPS: usize = 32;
const MAX_SYMLINK_STEPS: usize = 4096;
const FILE_COPY_BUF_BYTES: usize = 64 * 1024;
const COPY_FILE_RANGE_CHUNK_BYTES: usize = 4 * 1024 * 1024;

/// Errors returned by [`CacheStore`] operations.
#[derive(Debug, Error)]
pub enum CacheError {
    #[error("cache path `{path}` failed symlink/containment check: {reason}")]
    SymlinkEscape { path: String, reason: &'static str },
    #[error("cache filesystem error ({context}): {source}")]
    Io {
        context: &'static str,
        #[source]
        source: io::Error,
    },
    #[error("blocking cache task panicked: {0}")]
    Join(#[from] tokio::task::JoinError),
    #[error("cache operation cancelled")]
    Cancelled,
}

/// Summary of a cache restore or save pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CachePassReport {
    pub processed: Vec<RepoPath>,
    pub skipped: Vec<(RepoPath, String)>,
}

/// Shared per-scope async mutex registry and active-job scope tracker.
///
/// Ensures:
/// - Concurrent jobs (`capacity > 1`) targeting the same `<org>/<repo>` serialize bare Git
///   fetches and cache restores/saves cleanly.
/// - Eviction never deletes a scope currently in use by any active job.
#[derive(Debug, Default)]
pub struct ScopeLocks {
    locks: StdMutex<HashMap<CacheScope, Arc<AsyncMutex<()>>>>,
    active: StdMutex<HashMap<CacheScope, usize>>,
}

/// RAII guard marking a [`CacheScope`] as active while a job runs so eviction never drops it.
#[derive(Debug)]
pub struct ActiveScopeGuard {
    locks: Arc<ScopeLocks>,
    scopes: Vec<CacheScope>,
}

impl Drop for ActiveScopeGuard {
    fn drop(&mut self) {
        let mut active = self
            .locks
            .active
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for scope in &self.scopes {
            if let Some(count) = active.get_mut(scope) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    active.remove(scope);
                }
            }
        }
    }
}

impl ScopeLocks {
    /// Creates an empty [`ScopeLocks`] registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn get_mutex(&self, scope: &CacheScope) -> Arc<AsyncMutex<()>> {
        let mut map = self.locks.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(map.entry(scope.clone()).or_default())
    }

    /// Acquires the exclusive async lock for `scope`.
    pub async fn lock(&self, scope: &CacheScope) -> OwnedMutexGuard<()> {
        self.get_mutex(scope).lock_owned().await
    }

    /// Attempts to acquire the exclusive lock for `scope` without waiting.
    #[must_use]
    pub fn try_lock(&self, scope: &CacheScope) -> Option<OwnedMutexGuard<()>> {
        self.get_mutex(scope).try_lock_owned().ok()
    }

    /// Marks one or more scopes as actively used by a running job until the returned guard drops.
    #[must_use]
    pub fn mark_active(self: &Arc<Self>, scopes: &[CacheScope]) -> ActiveScopeGuard {
        let unique: Vec<CacheScope> = scopes
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        {
            let mut active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
            for scope in &unique {
                *active.entry(scope.clone()).or_insert(0) += 1;
            }
        }
        ActiveScopeGuard {
            locks: Arc::clone(self),
            scopes: unique,
        }
    }

    /// Returns all scopes currently held by at least one active job.
    #[must_use]
    pub fn active_scopes(&self) -> Vec<CacheScope> {
        let active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        active.keys().cloned().collect()
    }

    /// Returns `true` if `scope` is currently held by at least one active job.
    #[must_use]
    pub fn is_active(&self, scope: &CacheScope) -> bool {
        let active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        active.get(scope).is_some_and(|&count| count > 0)
    }

    /// Returns `true` if any active job currently holds a scope under organization `org`.
    #[must_use]
    pub fn has_active_org(&self, org: &str) -> bool {
        let active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        active
            .iter()
            .any(|(scope, &count)| count > 0 && scope.org() == org)
    }
}

/// Handle to a running blocking cache copy task carrying its cooperative cancellation flag and
/// [`tokio::task::JoinHandle`].
///
/// The per-scope [`OwnedMutexGuard`] lives inside the blocking closure until the worker finishes,
/// guaranteeing that awaiting or cancelling this handle never races with `work.cleanup()` or a
/// subsequent job on the same scope.
pub struct CacheTaskHandle {
    handle: tokio::task::JoinHandle<Result<CachePassReport, CacheError>>,
    cancel: Arc<AtomicBool>,
}

impl CacheTaskHandle {
    /// Signals the blocking cache worker to abort at its next worklist or file-chunk boundary.
    pub fn request_cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }

    /// Awaits completion of the blocking cache worker without consuming `self` (usable inside
    /// `tokio::select!`).
    ///
    /// # Errors
    /// Returns [`CacheError::Join`] if the worker panicked, [`CacheError::Cancelled`] if
    /// cancelled, or [`CacheError::Io`] on filesystem failure.
    pub async fn wait_mut(&mut self) -> Result<CachePassReport, CacheError> {
        (&mut self.handle).await?
    }

    /// Awaits completion of the blocking cache worker, consuming the handle.
    ///
    /// # Errors
    /// Returns [`CacheError`] if the worker panicked, was cancelled, or failed on I/O.
    pub async fn join(self) -> Result<CachePassReport, CacheError> {
        self.handle.await?
    }

    /// Signals cancellation and waits up to `timeout` for the blocking worker to stop and drop
    /// its scope lock before returning.
    pub async fn cancel_and_wait(self, timeout: Duration) {
        self.request_cancel();
        let _ = tokio::time::timeout(timeout, self.handle).await;
    }
}

/// Manages scoped workspace caches beneath `<state_dir>/caches/<org>/<repo>/` and coordinates
/// budget/age eviction across both `<state_dir>/caches` and `<state_dir>/scopes`.
#[derive(Debug, Clone)]
pub struct CacheStore {
    caches_dir: PathBuf,
    scopes_dir: PathBuf,
    locks: Arc<ScopeLocks>,
}

impl CacheStore {
    /// Creates a new [`CacheStore`] anchored at `state_dir`.
    #[must_use]
    pub fn new(state_dir: &Path, locks: Arc<ScopeLocks>) -> Self {
        Self {
            caches_dir: state_dir.join("caches"),
            scopes_dir: state_dir.join("scopes"),
            locks,
        }
    }

    /// Acquires the exclusive per-scope lock and launches a cancellable blocking restore task
    /// that retains the lock guard until the blocking worker finishes.
    ///
    /// Returns `None` immediately when `paths` is empty.
    pub async fn start_restore(
        &self,
        scope: &CacheScope,
        paths: &[RepoPath],
        workdir: &Path,
    ) -> Option<CacheTaskHandle> {
        if paths.is_empty() {
            return None;
        }

        let guard = self.locks.lock(scope).await;
        let caches_dir = self.caches_dir.clone();
        let scope = scope.clone();
        let paths = paths.to_vec();
        let workdir = workdir.to_path_buf();
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_flag = Arc::clone(&cancel);

        let handle = tokio::task::spawn_blocking(move || {
            let _guard = guard;
            restore_blocking(&caches_dir, &scope, &paths, &workdir, &cancel_flag)
        });
        Some(CacheTaskHandle { handle, cancel })
    }

    /// Acquires the exclusive per-scope lock and launches a cancellable blocking save task that
    /// retains the lock guard until the blocking worker finishes (including staging cleanup).
    ///
    /// Returns `None` immediately when `paths` is empty.
    pub async fn start_save(
        &self,
        scope: &CacheScope,
        paths: &[RepoPath],
        workdir: &Path,
    ) -> Option<CacheTaskHandle> {
        if paths.is_empty() {
            return None;
        }

        let guard = self.locks.lock(scope).await;
        let caches_dir = self.caches_dir.clone();
        let scope = scope.clone();
        let paths = paths.to_vec();
        let workdir = workdir.to_path_buf();
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_flag = Arc::clone(&cancel);

        let handle = tokio::task::spawn_blocking(move || {
            let _guard = guard;
            save_blocking(&caches_dir, &scope, &paths, &workdir, &cancel_flag)
        });
        Some(CacheTaskHandle { handle, cancel })
    }

    /// Restores cached `paths` for `scope` into `workdir`, rejecting any symlink escape before
    /// reading or writing.
    ///
    /// # Errors
    /// Returns [`CacheError::Io`] or [`CacheError::Join`] on unexpected filesystem errors.
    /// Individual unsafe paths (e.g. symlink escapes) are skipped and recorded in
    /// [`CachePassReport::skipped`].
    pub async fn restore(
        &self,
        scope: &CacheScope,
        paths: &[RepoPath],
        workdir: &Path,
    ) -> Result<CachePassReport, CacheError> {
        match self.start_restore(scope, paths, workdir).await {
            Some(task) => task.join().await,
            None => Ok(CachePassReport::default()),
        }
    }

    /// Saves `paths` from `workdir` into `scope`'s cache directory regardless of job exit code,
    /// rejecting any symlink escape before reading or writing.
    ///
    /// # Errors
    /// Returns [`CacheError::Io`] or [`CacheError::Join`] on unexpected filesystem errors.
    /// Individual unsafe paths are skipped and recorded in [`CachePassReport::skipped`].
    pub async fn save(
        &self,
        scope: &CacheScope,
        paths: &[RepoPath],
        workdir: &Path,
    ) -> Result<CachePassReport, CacheError> {
        match self.start_save(scope, paths, workdir).await {
            Some(task) => task.join().await,
            None => Ok(CachePassReport::default()),
        }
    }

    /// Scans all scopes under `<state_dir>/caches` and `<state_dir>/scopes`, computes usage and
    /// recency, and deletes scopes selected by [`plan_stale_evictions`] and [`plan_evictions`]
    /// while respecting `keep` and active jobs.
    ///
    /// # Errors
    /// Returns [`CacheError`] if scanning fails.
    pub async fn evict(
        &self,
        keep: &[CacheScope],
        budget_bytes: u64,
        max_age_secs: i64,
        now_unix_secs: i64,
    ) -> Result<Vec<CacheScope>, CacheError> {
        let mut effective_keep: Vec<CacheScope> = keep.to_vec();
        effective_keep.extend(self.locks.active_scopes());

        let caches_dir = self.caches_dir.clone();
        let scopes_dir = self.scopes_dir.clone();
        let usages =
            tokio::task::spawn_blocking(move || scan_scope_usages(&caches_dir, &scopes_dir))
                .await??;

        let stale = plan_stale_evictions(&usages, &effective_keep, now_unix_secs, max_age_secs);
        let stale_set: BTreeSet<CacheScope> = stale.iter().cloned().collect();
        let remaining: Vec<ScopeUsage> = usages
            .into_iter()
            .filter(|u| !stale_set.contains(&u.scope))
            .collect();
        let over_budget = plan_evictions(&remaining, &effective_keep, budget_bytes);

        let mut candidates = stale;
        candidates.extend(over_budget);

        let mut evicted = Vec::new();
        for scope in candidates {
            let Some(guard) = self.locks.try_lock(&scope) else {
                continue;
            };
            // Re-check active state AFTER acquiring the per-scope lock to close the TOCTOU window
            // between scanning scopes and a newly spawned job marking the scope active.
            if self.locks.is_active(&scope) {
                continue;
            }
            let cache_scope_root = scope_root_dir(&self.caches_dir, &scope);
            let git_scope_root = scope_root_dir(&self.scopes_dir, &scope);
            let caches_base = self.caches_dir.clone();
            let scopes_base = self.scopes_dir.clone();
            let scope_clone = scope.clone();
            let locks = Arc::clone(&self.locks);
            let removed = tokio::task::spawn_blocking(move || {
                let _guard = guard;
                let mut ok = true;
                if fs::symlink_metadata(&cache_scope_root).is_ok()
                    && let Err(err) = remove_dir_all_force(&cache_scope_root)
                {
                    warn!(scope = %scope_clone, error = %err, "failed to remove evicted cache scope");
                    ok = false;
                }
                if fs::symlink_metadata(&git_scope_root).is_ok()
                    && let Err(err) = remove_dir_all_force(&git_scope_root)
                {
                    warn!(scope = %scope_clone, error = %err, "failed to remove evicted git scope");
                    ok = false;
                }
                if !locks.has_active_org(scope_clone.org()) {
                    remove_empty_org_dir(&caches_base, scope_clone.org());
                    remove_empty_org_dir(&scopes_base, scope_clone.org());
                }
                ok
            })
            .await?;
            if removed {
                evicted.push(scope);
            }
        }

        Ok(evicted)
    }
}

enum RemoveWork {
    Enter(PathBuf),
    RemoveDir(PathBuf),
}

/// Recursively removes `path` (file, symlink, FIFO, or directory tree) without ever following
/// symlinks, ensuring owner `u+rwx` (`0o700`) on directories before descending and unlinking so
/// read-only (`0555`/`0444`) job artifacts and caches are always cleaned up completely.
///
/// Uses an explicit heap worklist so deeply nested trees cannot overflow the thread stack.
///
/// # Errors
/// Returns any underlying `io::Error` other than `ErrorKind::NotFound`.
pub fn remove_dir_all_force(path: &Path) -> io::Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };

    if !meta.file_type().is_dir() {
        return match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        };
    }

    let mut stack = vec![RemoveWork::Enter(path.to_path_buf())];
    while let Some(item) = stack.pop() {
        match item {
            RemoveWork::Enter(dir) => {
                let dir_meta = match fs::symlink_metadata(&dir) {
                    Ok(meta) => meta,
                    Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                    Err(err) => return Err(err),
                };
                if !dir_meta.file_type().is_dir() {
                    match fs::remove_file(&dir) {
                        Ok(()) => {}
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                        Err(err) => return Err(err),
                    }
                    continue;
                }
                let mode = dir_meta.permissions().mode() & 0o777;
                if (mode & 0o700) != 0o700 {
                    fs::set_permissions(&dir, fs::Permissions::from_mode(mode | 0o700))?;
                }
                stack.push(RemoveWork::RemoveDir(dir.clone()));
                for entry in fs::read_dir(&dir)? {
                    let entry = entry?;
                    let child_path = entry.path();
                    let child_meta = match fs::symlink_metadata(&child_path) {
                        Ok(meta) => meta,
                        Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                        Err(err) => return Err(err),
                    };
                    if child_meta.file_type().is_dir() {
                        stack.push(RemoveWork::Enter(child_path));
                    } else {
                        match fs::remove_file(&child_path) {
                            Ok(()) => {}
                            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                            Err(err) => return Err(err),
                        }
                    }
                }
            }
            RemoveWork::RemoveDir(dir) => match fs::remove_dir(&dir) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(err),
            },
        }
    }

    Ok(())
}

/// Ensures `path` exists as a directory with strict owner-only `0700` permissions.
pub(crate) fn ensure_dir_0700_sync(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

/// Ensures `base`, `base/<org>`, and `base/<org>/<repo>` all exist with strict `0700` permissions.
pub(crate) fn ensure_scope_dirs_0700_sync(base: &Path, scope: &CacheScope) -> io::Result<PathBuf> {
    ensure_dir_0700_sync(base)?;
    let org_dir = base.join(scope.org());
    ensure_dir_0700_sync(&org_dir)?;
    let repo_dir = scope_root_dir(base, scope);
    ensure_dir_0700_sync(&repo_dir)?;
    Ok(repo_dir)
}

fn ensure_dir_chain_0700_sync(base: &Path, target: &Path) -> io::Result<()> {
    ensure_dir_0700_sync(base)?;
    if let Ok(rel) = target.strip_prefix(base) {
        let mut cur = base.to_path_buf();
        for comp in rel.components() {
            if let Component::Normal(seg) = comp {
                cur.push(seg);
                ensure_dir_0700_sync(&cur)?;
            }
        }
        Ok(())
    } else {
        ensure_dir_0700_sync(target)
    }
}

/// Async counterpart of [`ensure_dir_0700_sync`].
pub(crate) async fn ensure_dir_0700(path: &Path) -> io::Result<()> {
    tokio::fs::create_dir_all(path).await?;
    tokio::fs::set_permissions(path, fs::Permissions::from_mode(0o700)).await
}

/// Async counterpart of [`ensure_scope_dirs_0700_sync`].
pub(crate) async fn ensure_scope_dirs_0700(base: &Path, scope: &CacheScope) -> io::Result<PathBuf> {
    ensure_dir_0700(base).await?;
    let org_dir = base.join(scope.org());
    ensure_dir_0700(&org_dir).await?;
    let repo_dir = scope_root_dir(base, scope);
    ensure_dir_0700(&repo_dir).await?;
    Ok(repo_dir)
}

/// Updates `<scope_dir>/.last_used` so eviction tracks exact recency across both git and cache
/// operations.
///
/// # Errors
/// Returns an `io::Error` if writing the marker fails.
pub async fn touch_last_used(scope_dir: &Path) -> io::Result<()> {
    ensure_dir_0700(scope_dir).await?;
    let marker = scope_dir.join(LAST_USED_MARKER);
    let now = current_unix_secs().to_string();
    tokio::fs::write(&marker, now.as_bytes()).await
}

fn touch_last_used_sync(scope_dir: &Path) -> io::Result<()> {
    ensure_dir_0700_sync(scope_dir)?;
    let marker = scope_dir.join(LAST_USED_MARKER);
    let now = current_unix_secs().to_string();
    fs::write(&marker, now.as_bytes())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CopyMode {
    /// Saving from job workdir into runner cache: preserve read-only file/dir modes (`0444`,
    /// `0555`) while ensuring owner read (`0400` on files, `0500` on dirs) so future restores can
    /// read everything back cleanly.
    SaveToCache,
    /// Restoring from runner cache into job workdir: preserve exact source permissions (`0444`
    /// files and `0555` directories stay read-only).
    RestoreToWorkdir,
}

enum CopyWork {
    Copy {
        src: PathBuf,
        dst: PathBuf,
        is_root: bool,
    },
    SetDirPerms {
        dst: PathBuf,
        mode: u32,
    },
}

fn restore_blocking(
    caches_dir: &Path,
    scope: &CacheScope,
    paths: &[RepoPath],
    workdir: &Path,
    cancel: &AtomicBool,
) -> Result<CachePassReport, CacheError> {
    let mut report = CachePassReport::default();
    let canonical_workdir = fs::canonicalize(workdir).map_err(|source| CacheError::Io {
        context: "canonicalize workdir before cache restore",
        source,
    })?;
    let cache_root = scope_cache_dir(caches_dir, scope);
    if !cache_root.exists() {
        return Ok(report);
    }
    let canonical_cache_root = fs::canonicalize(&cache_root).map_err(|source| CacheError::Io {
        context: "canonicalize cache root before restore",
        source,
    })?;

    for repo_path in paths {
        if cancel.load(Ordering::Relaxed) {
            return Err(CacheError::Cancelled);
        }
        let src = match validate_no_symlink_components(&canonical_cache_root, repo_path) {
            Ok(p) => p,
            Err(err) => {
                report.skipped.push((repo_path.clone(), err.to_string()));
                continue;
            }
        };
        let src_meta = match fs::symlink_metadata(&src) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(source) => {
                return Err(CacheError::Io {
                    context: "lstat cached source before restore",
                    source,
                });
            }
        };
        let src_ft = src_meta.file_type();
        if src_ft.is_symlink() {
            report.skipped.push((
                repo_path.clone(),
                "cached source path is a symlink".to_owned(),
            ));
            continue;
        }
        if !src_ft.is_file() && !src_ft.is_dir() {
            warn!(
                scope = %scope,
                path = %repo_path,
                "skipping special (non-file, non-directory) cached source path during restore"
            );
            report.skipped.push((
                repo_path.clone(),
                "cached source path is a special file".to_owned(),
            ));
            continue;
        }

        let dst = match validate_no_symlink_components(&canonical_workdir, repo_path) {
            Ok(p) => p,
            Err(err) => {
                report.skipped.push((repo_path.clone(), err.to_string()));
                continue;
            }
        };

        if let Ok(meta) = fs::symlink_metadata(&dst) {
            if meta.file_type().is_symlink() {
                report.skipped.push((
                    repo_path.clone(),
                    "destination path is a symlink".to_owned(),
                ));
                continue;
            }
            remove_dir_all_force(&dst).map_err(|source| CacheError::Io {
                context: "remove existing workdir path before restore",
                source,
            })?;
        }

        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(|source| CacheError::Io {
                context: "create parent dirs in workdir before restore",
                source,
            })?;
        }

        if copy_entry_safe(&src, &dst, &src, CopyMode::RestoreToWorkdir, cancel)? {
            report.processed.push(repo_path.clone());
        } else {
            report.skipped.push((
                repo_path.clone(),
                "cached source entry skipped during safe copy".to_owned(),
            ));
        }
    }

    if let Err(err) = touch_last_used_sync(&scope_root_dir(caches_dir, scope)) {
        warn!(scope = %scope, error = %err, "failed to update cache .last_used marker after restore");
    }
    Ok(report)
}

#[allow(clippy::too_many_lines)]
fn save_blocking(
    caches_dir: &Path,
    scope: &CacheScope,
    paths: &[RepoPath],
    workdir: &Path,
    cancel: &AtomicBool,
) -> Result<CachePassReport, CacheError> {
    let mut report = CachePassReport::default();
    let canonical_workdir = fs::canonicalize(workdir).map_err(|source| CacheError::Io {
        context: "canonicalize workdir before cache save",
        source,
    })?;
    let scope_root =
        ensure_scope_dirs_0700_sync(caches_dir, scope).map_err(|source| CacheError::Io {
            context: "create 0700 cache scope directories before save",
            source,
        })?;
    let cache_root = scope_cache_dir(caches_dir, scope);
    ensure_dir_0700_sync(&cache_root).map_err(|source| CacheError::Io {
        context: "create 0700 cache root before save",
        source,
    })?;
    let canonical_cache_root = fs::canonicalize(&cache_root).map_err(|source| CacheError::Io {
        context: "canonicalize cache root before save",
        source,
    })?;

    for repo_path in paths {
        if cancel.load(Ordering::Relaxed) {
            return Err(CacheError::Cancelled);
        }
        let src = match validate_no_symlink_components(&canonical_workdir, repo_path) {
            Ok(p) => p,
            Err(err) => {
                warn!(
                    scope = %scope,
                    path = %repo_path,
                    error = %err,
                    "refusing to save cache path due to symlink/containment violation"
                );
                report.skipped.push((repo_path.clone(), err.to_string()));
                continue;
            }
        };

        let dst = match validate_no_symlink_components(&canonical_cache_root, repo_path) {
            Ok(p) => p,
            Err(err) => {
                warn!(
                    scope = %scope,
                    path = %repo_path,
                    error = %err,
                    "cache destination failed symlink/containment check"
                );
                report.skipped.push((repo_path.clone(), err.to_string()));
                continue;
            }
        };

        let src_meta = match fs::symlink_metadata(&src) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                // Path does not exist in checkout after job: clear stale cached entry.
                remove_path_if_exists(&dst)?;
                continue;
            }
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                warn!(
                    scope = %scope,
                    path = %repo_path,
                    error = %err,
                    "skipping unreadable cache path during save"
                );
                report.skipped.push((repo_path.clone(), err.to_string()));
                continue;
            }
            Err(source) => {
                return Err(CacheError::Io {
                    context: "lstat workdir cache source",
                    source,
                });
            }
        };

        let src_ft = src_meta.file_type();
        if src_ft.is_symlink() {
            report.skipped.push((
                repo_path.clone(),
                "source cache path is a symlink".to_owned(),
            ));
            continue;
        }
        if !src_ft.is_file() && !src_ft.is_dir() {
            warn!(
                scope = %scope,
                path = %repo_path,
                "skipping special (non-file, non-directory) top-level cache path"
            );
            report.skipped.push((
                repo_path.clone(),
                "source cache path is a special file (FIFO, socket, or device)".to_owned(),
            ));
            continue;
        }

        let Some(dst_parent) = dst.parent() else {
            continue;
        };
        ensure_dir_chain_0700_sync(&canonical_cache_root, dst_parent).map_err(|source| {
            CacheError::Io {
                context: "create 0700 cache entry parent directory",
                source,
            }
        })?;

        let stage_path = make_staging_path(dst_parent)?;
        let copied = match copy_entry_safe(&src, &stage_path, &src, CopyMode::SaveToCache, cancel) {
            Ok(copied) => copied,
            Err(err) => {
                if let Err(clean_err) = remove_dir_all_force(&stage_path) {
                    warn!(
                        path = %stage_path.display(),
                        error = %clean_err,
                        "failed to clean up staging path after copy error"
                    );
                }
                return Err(err);
            }
        };
        if !copied {
            if let Err(clean_err) = remove_dir_all_force(&stage_path) {
                warn!(
                    path = %stage_path.display(),
                    error = %clean_err,
                    "failed to clean up unused staging path"
                );
            }
            report.skipped.push((
                repo_path.clone(),
                "source cache entry was skipped during safe copy".to_owned(),
            ));
            continue;
        }

        if cancel.load(Ordering::Relaxed) {
            let _ = remove_dir_all_force(&stage_path);
            return Err(CacheError::Cancelled);
        }

        remove_path_if_exists(&dst)?;
        if let Err(source) = fs::rename(&stage_path, &dst) {
            if let Err(clean_err) = remove_dir_all_force(&stage_path) {
                warn!(
                    path = %stage_path.display(),
                    error = %clean_err,
                    "failed to clean up staging path after rename error"
                );
            }
            return Err(CacheError::Io {
                context: "commit staged cache entry",
                source,
            });
        }

        report.processed.push(repo_path.clone());
    }

    if let Err(err) = touch_last_used_sync(&scope_root) {
        warn!(scope = %scope, error = %err, "failed to update cache .last_used marker after save");
    }
    Ok(report)
}

/// Verifies that no existing path component along `repo_path` beneath `canonical_root` is a
/// symlink and that both the joined path and every existing prefix resolve strictly inside
/// `canonical_root`.
fn validate_no_symlink_components(
    canonical_root: &Path,
    repo_path: &RepoPath,
) -> Result<PathBuf, CacheError> {
    let target = checkout_entry_path(canonical_root, repo_path);
    if !check_path_containment(canonical_root, &target) {
        return Err(CacheError::SymlinkEscape {
            path: repo_path.as_str().to_owned(),
            reason: "path escapes root containment",
        });
    }

    let mut cur = canonical_root.to_path_buf();
    for seg in repo_path.segments() {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CacheError::SymlinkEscape {
                        path: repo_path.as_str().to_owned(),
                        reason: "symlink component encountered along cached path",
                    });
                }
                let resolved = fs::canonicalize(&cur).map_err(|source| CacheError::Io {
                    context: "canonicalize path component",
                    source,
                })?;
                if !check_path_containment(canonical_root, &resolved) {
                    return Err(CacheError::SymlinkEscape {
                        path: repo_path.as_str().to_owned(),
                        reason: "resolved path escapes checkout root",
                    });
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                break;
            }
            Err(source) => {
                return Err(CacheError::Io {
                    context: "lstat path component",
                    source,
                });
            }
        }
    }

    Ok(target)
}

/// Iteratively copies a regular file, directory tree, or verified internal relative symlink from
/// `root_src` to `root_dst` without ever following symlinks outside `canonical_entry_root`.
///
/// Uses an explicit heap worklist (never call-stack recursion) so deeply nested trees cannot
/// overflow the blocking thread stack, checks `cancel` cooperatively on every worklist item and
/// file chunk, and skips `PermissionDenied` entries gracefully with a warning.
///
/// Returns `Ok(true)` if `root_dst` was created, or `Ok(false)` if `root_src` was skipped (e.g.
/// special file, rejected symlink, unreadable entry, or file swapped before open).
#[allow(clippy::too_many_lines)]
fn copy_entry_safe(
    root_src: &Path,
    root_dst: &Path,
    canonical_entry_root: &Path,
    copy_mode: CopyMode,
    cancel: &AtomicBool,
) -> Result<bool, CacheError> {
    let mut stack = vec![CopyWork::Copy {
        src: root_src.to_path_buf(),
        dst: root_dst.to_path_buf(),
        is_root: true,
    }];
    let mut copy_buf = Vec::new();
    let mut root_created = false;

    while let Some(item) = stack.pop() {
        if cancel.load(Ordering::Relaxed) {
            return Err(CacheError::Cancelled);
        }
        match item {
            CopyWork::SetDirPerms { dst, mode } => {
                if let Err(err) = fs::set_permissions(&dst, fs::Permissions::from_mode(mode)) {
                    warn!(
                        path = %dst.display(),
                        error = %err,
                        "failed to set copied directory permissions"
                    );
                }
            }
            CopyWork::Copy { src, dst, is_root } => {
                let meta = match fs::symlink_metadata(&src) {
                    Ok(meta) => meta,
                    Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                        warn!(
                            src = %src.display(),
                            error = %err,
                            "skipping unreadable entry during cache copy"
                        );
                        continue;
                    }
                    Err(source) => {
                        return Err(CacheError::Io {
                            context: "lstat entry during safe copy",
                            source,
                        });
                    }
                };
                let file_type = meta.file_type();

                let created = if file_type.is_symlink() {
                    copy_safe_relative_symlink(&src, &dst, canonical_entry_root)?
                } else if file_type.is_dir() {
                    let read_dir = match fs::read_dir(&src) {
                        Ok(rd) => rd,
                        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                            warn!(
                                src = %src.display(),
                                error = %err,
                                "skipping unreadable directory during cache copy"
                            );
                            continue;
                        }
                        Err(source) => {
                            return Err(CacheError::Io {
                                context: "read directory during safe copy",
                                source,
                            });
                        }
                    };

                    let mut children = Vec::new();
                    for entry in read_dir {
                        if cancel.load(Ordering::Relaxed) {
                            return Err(CacheError::Cancelled);
                        }
                        match entry {
                            Ok(entry) => {
                                children.push((entry.path(), dst.join(entry.file_name())));
                            }
                            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                                warn!(
                                    src = %src.display(),
                                    error = %err,
                                    "skipping unreadable directory entry during cache copy"
                                );
                            }
                            Err(source) => {
                                return Err(CacheError::Io {
                                    context: "enumerate directory entry during safe copy",
                                    source,
                                });
                            }
                        }
                    }

                    fs::create_dir(&dst).map_err(|source| CacheError::Io {
                        context: "create directory during safe copy",
                        source,
                    })?;
                    fs::set_permissions(&dst, fs::Permissions::from_mode(0o700)).map_err(
                        |source| CacheError::Io {
                            context: "set temporary 0700 directory permissions during safe copy",
                            source,
                        },
                    )?;

                    let raw_mode = meta.permissions().mode() & 0o777;
                    let final_mode = match copy_mode {
                        CopyMode::SaveToCache => raw_mode | 0o500,
                        CopyMode::RestoreToWorkdir => raw_mode,
                    };
                    stack.push(CopyWork::SetDirPerms {
                        dst,
                        mode: final_mode,
                    });
                    for (child_src, child_dst) in children {
                        stack.push(CopyWork::Copy {
                            src: child_src,
                            dst: child_dst,
                            is_root: false,
                        });
                    }
                    true
                } else if file_type.is_file() {
                    copy_regular_file_nofollow(
                        &src,
                        &dst,
                        meta.permissions().mode() & 0o777,
                        copy_mode,
                        cancel,
                        &mut copy_buf,
                    )?
                } else {
                    // Special files (FIFOs, sockets, device nodes) are intentionally skipped.
                    false
                };

                if is_root && created {
                    root_created = true;
                }
            }
        }
    }

    Ok(root_created)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KernelCopyOutcome {
    Complete,
    Fallback,
}

fn try_ficlone(reader: &File, writer: &File) -> bool {
    rustix::fs::ioctl_ficlone(writer, reader).is_ok()
}

fn copy_via_copy_file_range(
    reader: &File,
    writer: &File,
    expected_len: u64,
    cancel: &AtomicBool,
) -> Result<KernelCopyOutcome, CacheError> {
    let mut total_copied: u64 = 0;
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(CacheError::Cancelled);
        }
        match rustix::fs::copy_file_range(reader, None, writer, None, COPY_FILE_RANGE_CHUNK_BYTES) {
            Ok(0) => {
                if total_copied == 0 && expected_len > 0 {
                    return Ok(KernelCopyOutcome::Fallback);
                }
                return Ok(KernelCopyOutcome::Complete);
            }
            Ok(n) => {
                total_copied = total_copied.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
            }
            Err(rustix::io::Errno::INTR) => {}
            Err(
                rustix::io::Errno::XDEV
                | rustix::io::Errno::OPNOTSUPP
                | rustix::io::Errno::NOSYS
                | rustix::io::Errno::INVAL
                | rustix::io::Errno::PERM
                | rustix::io::Errno::ACCESS,
            ) => {
                return Ok(KernelCopyOutcome::Fallback);
            }
            Err(err) => {
                return Err(CacheError::Io {
                    context: "copy file range",
                    source: io::Error::from(err),
                });
            }
        }
    }
}

fn copy_via_buffered_io(
    reader: &mut File,
    writer: &mut File,
    cancel: &AtomicBool,
    copy_buf: &mut Vec<u8>,
) -> Result<(), CacheError> {
    if copy_buf.len() < FILE_COPY_BUF_BYTES {
        copy_buf.resize(FILE_COPY_BUF_BYTES, 0);
    }
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(CacheError::Cancelled);
        }
        let n = match reader.read(copy_buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(source) => {
                return Err(CacheError::Io {
                    context: "read source file bytes",
                    source,
                });
            }
        };
        writer
            .write_all(&copy_buf[..n])
            .map_err(|source| CacheError::Io {
                context: "write destination file bytes",
                source,
            })?;
    }
    Ok(())
}

fn copy_regular_file_nofollow(
    src: &Path,
    dst: &Path,
    mode: u32,
    copy_mode: CopyMode,
    cancel: &AtomicBool,
    copy_buf: &mut Vec<u8>,
) -> Result<bool, CacheError> {
    #[allow(clippy::cast_possible_wrap)]
    let open_flags = (OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32;
    let mut reader = match OpenOptions::new()
        .read(true)
        .custom_flags(open_flags)
        .open(src)
    {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            warn!(
                src = %src.display(),
                error = %err,
                "skipping unreadable file during cache copy"
            );
            return Ok(false);
        }
        Err(err)
            if matches!(
                err.raw_os_error(),
                Some(code)
                    if code == rustix::io::Errno::LOOP.raw_os_error()
                        || code == rustix::io::Errno::NXIO.raw_os_error()
            ) =>
        {
            warn!(
                src = %src.display(),
                error = %err,
                "skipping file replaced with symlink or special file prior to O_NOFOLLOW open"
            );
            return Ok(false);
        }
        Err(source) => {
            return Err(CacheError::Io {
                context: "open source file with O_NOFOLLOW | O_NONBLOCK",
                source,
            });
        }
    };

    let opened_meta = reader.metadata().map_err(|source| CacheError::Io {
        context: "fstat opened source file",
        source,
    })?;
    if !opened_meta.file_type().is_file() {
        warn!(
            src = %src.display(),
            "skipping non-regular file detected via post-open fstat"
        );
        return Ok(false);
    }

    if cancel.load(Ordering::Relaxed) {
        return Err(CacheError::Cancelled);
    }

    let mut writer = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dst)
        .map_err(|source| CacheError::Io {
            context: "create destination file during safe copy",
            source,
        })?;

    if cancel.load(Ordering::Relaxed) {
        drop(writer);
        let _ = fs::remove_file(dst);
        return Err(CacheError::Cancelled);
    }

    // Fast copy hierarchy on the already-verified file descriptors (zero path TOCTOU):
    // 1. CoW reflink (`FICLONE`, O(1) on btrfs/xfs/bcachefs),
    // 2. Chunked in-kernel `copy_file_range` (4 MiB chunks with cooperative cancel checks),
    // 3. 64 KiB buffered `read`/`write_all` fallback.
    let copy_res = if try_ficlone(&reader, &writer) {
        Ok(())
    } else {
        match copy_via_copy_file_range(&reader, &writer, opened_meta.len(), cancel) {
            Ok(KernelCopyOutcome::Complete) => Ok(()),
            Ok(KernelCopyOutcome::Fallback) => {
                copy_via_buffered_io(&mut reader, &mut writer, cancel, copy_buf)
            }
            Err(err) => Err(err),
        }
    };
    if let Err(err) = copy_res {
        drop(writer);
        let _ = fs::remove_file(dst);
        return Err(err);
    }

    let final_mode = match copy_mode {
        CopyMode::SaveToCache => mode | 0o400,
        CopyMode::RestoreToWorkdir => mode,
    };
    if let Err(err) = File::set_permissions(&writer, fs::Permissions::from_mode(final_mode)) {
        warn!(path = %dst.display(), error = %err, "failed to set copied file permissions");
    }
    if let Ok(modified) = opened_meta.modified()
        && let Err(err) = writer.set_times(fs::FileTimes::new().set_modified(modified))
    {
        warn!(path = %dst.display(), error = %err, "failed to preserve copied file mtime");
    }
    Ok(true)
}

enum PathStep {
    CurDir,
    ParentDir,
    Normal(OsString),
}

fn push_relative_steps_front(
    queue: &mut VecDeque<PathStep>,
    target: &Path,
) -> Result<(), &'static str> {
    if target.as_os_str().is_empty() {
        return Err("empty symlink target");
    }
    if target.as_os_str().as_encoded_bytes().contains(&0) {
        return Err("symlink target contains NUL byte");
    }
    if target.is_absolute() {
        return Err("absolute symlink target");
    }
    let mut steps = Vec::new();
    for comp in target.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => {
                return Err("absolute symlink target");
            }
            Component::CurDir => steps.push(PathStep::CurDir),
            Component::ParentDir => steps.push(PathStep::ParentDir),
            Component::Normal(seg) => steps.push(PathStep::Normal(seg.to_os_string())),
        }
    }
    for step in steps.into_iter().rev() {
        queue.push_front(step);
    }
    Ok(())
}

/// Validates a relative symlink at `link_abs` step-by-step against the real filesystem, ensuring
/// every hop (up to [`MAX_SYMLINK_HOPS`]) and every intermediate component stays within
/// `canonical_entry_root`, dangling targets only append normal components without `..`, and the
/// final resolved path lies strictly inside `canonical_entry_root`.
fn validate_symlink_within_entry_root(
    canonical_entry_root: &Path,
    link_abs: &Path,
) -> Result<PathBuf, &'static str> {
    let initial_target = fs::read_link(link_abs).map_err(|_| "failed to read symlink target")?;
    let rel_link = link_abs
        .strip_prefix(canonical_entry_root)
        .map_err(|_| "symlink path outside cached entry root")?;

    let mut cur_components: Vec<OsString> = rel_link
        .parent()
        .map(|parent| {
            parent
                .components()
                .filter_map(|c| match c {
                    Component::Normal(seg) => Some(seg.to_os_string()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();

    let mut queue = VecDeque::new();
    push_relative_steps_front(&mut queue, &initial_target)?;

    let mut hops: usize = 0;
    let mut steps: usize = 0;
    let mut dangling_tail = false;

    while let Some(step) = queue.pop_front() {
        steps += 1;
        if steps > MAX_SYMLINK_STEPS {
            return Err("symlink resolution step limit exceeded");
        }
        match step {
            PathStep::CurDir => {}
            PathStep::ParentDir => {
                if dangling_tail {
                    return Err("`..` traversal after non-existent symlink component");
                }
                if cur_components.pop().is_none() {
                    return Err("symlink traversal escapes cached entry root");
                }
            }
            PathStep::Normal(seg) => {
                if dangling_tail {
                    cur_components.push(seg);
                    continue;
                }
                let mut probe = canonical_entry_root.to_path_buf();
                for existing in &cur_components {
                    probe.push(existing);
                }
                probe.push(&seg);
                match fs::symlink_metadata(&probe) {
                    Ok(meta) => {
                        let ft = meta.file_type();
                        if ft.is_symlink() {
                            hops += 1;
                            if hops > MAX_SYMLINK_HOPS {
                                return Err("symlink hop limit exceeded (possible cycle)");
                            }
                            let next_target = fs::read_link(&probe)
                                .map_err(|_| "failed to read chained symlink target")?;
                            push_relative_steps_front(&mut queue, &next_target)?;
                        } else if ft.is_dir() || queue.is_empty() {
                            cur_components.push(seg);
                        } else {
                            return Err("symlink traverses through non-directory component");
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        dangling_tail = true;
                        cur_components.push(seg);
                    }
                    Err(_) => {
                        return Err("cannot inspect intermediate symlink component");
                    }
                }
            }
        }
    }

    if cur_components.is_empty() {
        return Err("symlink resolves to cached entry root itself");
    }

    let mut resolved = canonical_entry_root.to_path_buf();
    for seg in &cur_components {
        resolved.push(seg);
    }
    if !check_path_containment(canonical_entry_root, &resolved) {
        return Err("resolved symlink fails strict cached entry containment");
    }

    Ok(initial_target)
}

/// Preserves harmless relative internal symlinks (e.g. `node_modules/.bin/*`) while strictly
/// dropping any absolute symlink, escaping symlink chain, cycle, unreadable intermediate path, or
/// symlink whose resolved destination escapes `canonical_entry_root`.
fn copy_safe_relative_symlink(
    src: &Path,
    dst: &Path,
    canonical_entry_root: &Path,
) -> Result<bool, CacheError> {
    let link_target = match validate_symlink_within_entry_root(canonical_entry_root, src) {
        Ok(target) => target,
        Err(reason) => {
            warn!(
                src = %src.display(),
                entry_root = %canonical_entry_root.display(),
                reason,
                "skipping unsafe symlink in cached entry"
            );
            return Ok(false);
        }
    };
    symlink(&link_target, dst).map_err(|source| CacheError::Io {
        context: "recreate internal relative symlink",
        source,
    })?;
    Ok(true)
}

fn make_staging_path(parent: &Path) -> Result<PathBuf, CacheError> {
    let mut rand_bytes = [0u8; 8];
    getrandom::fill(&mut rand_bytes).map_err(|err| CacheError::Io {
        context: "generate staging suffix",
        source: io::Error::other(err.to_string()),
    })?;
    let mut suffix = String::with_capacity(16);
    for b in rand_bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut suffix, "{b:02x}");
    }
    Ok(parent.join(format!(".cache-stage-{suffix}")))
}

fn remove_path_if_exists(path: &Path) -> Result<(), CacheError> {
    remove_dir_all_force(path).map_err(|source| CacheError::Io {
        context: "remove existing cache path",
        source,
    })
}

fn scan_scope_usages(caches_dir: &Path, scopes_dir: &Path) -> Result<Vec<ScopeUsage>, CacheError> {
    let mut by_scope: BTreeMap<CacheScope, (u64, i64)> = BTreeMap::new();

    for base in [caches_dir, scopes_dir] {
        if !base.is_dir() {
            continue;
        }
        let org_entries = fs::read_dir(base).map_err(|source| CacheError::Io {
            context: "read scopes base directory",
            source,
        })?;
        for org_entry in org_entries.flatten() {
            let Ok(ft) = org_entry.file_type() else {
                continue;
            };
            if !ft.is_dir() {
                continue;
            }
            let Some(org_name) = org_entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Ok(repo_entries) = fs::read_dir(org_entry.path()) else {
                continue;
            };
            for repo_entry in repo_entries.flatten() {
                let Ok(rft) = repo_entry.file_type() else {
                    continue;
                };
                if !rft.is_dir() {
                    continue;
                }
                let Some(repo_name) = repo_entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                let Ok(scope) = CacheScope::new(&org_name, &repo_name) else {
                    continue;
                };
                let path = repo_entry.path();
                let bytes = dir_size_nofollow(&path);
                let last_used = read_scope_last_used(&path);
                by_scope
                    .entry(scope)
                    .and_modify(|(b, t)| {
                        *b = b.saturating_add(bytes);
                        if last_used > *t {
                            *t = last_used;
                        }
                    })
                    .or_insert((bytes, last_used));
            }
        }
    }

    Ok(by_scope
        .into_iter()
        .map(|(scope, (bytes, last_used_unix_secs))| ScopeUsage {
            scope,
            bytes,
            last_used_unix_secs,
        })
        .collect())
}

fn dir_size_nofollow(path: &Path) -> u64 {
    let mut total: u64 = 0;
    let mut stack = vec![path.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(meta) = fs::symlink_metadata(&cur) else {
            continue;
        };
        let ft = meta.file_type();
        if ft.is_symlink() || ft.is_file() {
            total = total.saturating_add(meta.len());
        } else if ft.is_dir()
            && let Ok(entries) = fs::read_dir(&cur)
        {
            for entry in entries.flatten() {
                stack.push(entry.path());
            }
        }
    }
    total
}

fn read_scope_last_used(scope_dir: &Path) -> i64 {
    let marker = scope_dir.join(LAST_USED_MARKER);
    if let Ok(raw) = fs::read_to_string(&marker)
        && let Ok(ts) = raw.trim().parse::<i64>()
    {
        return ts;
    }
    let meta = fs::symlink_metadata(&marker).or_else(|_| fs::symlink_metadata(scope_dir));
    meta.ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

fn remove_empty_org_dir(base: &Path, org: &str) {
    let org_dir = base.join(org);
    if let Ok(mut entries) = fs::read_dir(&org_dir)
        && entries.next().is_none()
    {
        let _ = fs::remove_dir(&org_dir);
    }
}

fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[tokio::test]
    async fn save_and_restore_block_symlink_escape_and_preserve_internal_links() {
        let state = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let outside_secret = outside.path().join("host-secret.txt");
        fs::write(&outside_secret, "TOP_SECRET_HOST_DATA").unwrap();

        let locks = Arc::new(ScopeLocks::new());
        let store = CacheStore::new(state.path(), Arc::clone(&locks));
        let scope: CacheScope = "acme/web".parse().unwrap();

        // Job 1 creates:
        // - valid `target/build.out`
        // - valid internal relative symlink `target/latest -> build.out`
        // - escaping symlink inside dir `target/escape -> <outside_secret>`
        // - top-level escaping symlink `evil -> <outside>`
        let work1 = tempdir().unwrap();
        fs::create_dir_all(work1.path().join("target")).unwrap();
        fs::write(work1.path().join("target/build.out"), "artifact-v1").unwrap();
        symlink("build.out", work1.path().join("target/latest")).unwrap();
        symlink(&outside_secret, work1.path().join("target/escape")).unwrap();
        symlink(outside.path(), work1.path().join("evil")).unwrap();

        let paths: Vec<RepoPath> = vec!["target".parse().unwrap(), "evil".parse().unwrap()];
        let save_report = store.save(&scope, &paths, work1.path()).await.unwrap();
        assert_eq!(
            save_report.processed,
            vec!["target".parse::<RepoPath>().unwrap()]
        );
        assert_eq!(save_report.skipped.len(), 1);
        assert_eq!(save_report.skipped[0].0.as_str(), "evil");

        // Job 2 restores into a fresh checkout.
        let work2 = tempdir().unwrap();
        let restore_report = store.restore(&scope, &paths, work2.path()).await.unwrap();
        assert_eq!(
            restore_report.processed,
            vec!["target".parse::<RepoPath>().unwrap()]
        );
        assert_eq!(
            fs::read_to_string(work2.path().join("target/build.out")).unwrap(),
            "artifact-v1"
        );
        assert_eq!(
            fs::read_to_string(work2.path().join("target/latest")).unwrap(),
            "artifact-v1"
        );
        assert!(
            fs::symlink_metadata(work2.path().join("target/escape")).is_err(),
            "escaping symlink inside directory must never be copied"
        );

        // Job 3 has a symlink checked in at `target` pointing outside: restore must refuse to write through it!
        let work3 = tempdir().unwrap();
        symlink(outside.path(), work3.path().join("target")).unwrap();
        let restore3 = store
            .restore(&scope, &["target".parse().unwrap()], work3.path())
            .await
            .unwrap();
        assert_eq!(restore3.processed, Vec::new());
        assert_eq!(restore3.skipped.len(), 1);
        assert!(
            !outside.path().join("build.out").exists(),
            "restore must never write through a checkout symlink into host filesystem"
        );
    }

    #[tokio::test]
    async fn eviction_respects_keep_list_budget_and_stale_age() {
        let state = tempdir().unwrap();
        let locks = Arc::new(ScopeLocks::new());
        let store = CacheStore::new(state.path(), Arc::clone(&locks));

        let s_kept: CacheScope = "acme/kept".parse().unwrap();
        let s_old: CacheScope = "acme/old".parse().unwrap();
        let s_fresh: CacheScope = "acme/fresh".parse().unwrap();

        for (scope, size, ts) in [
            (&s_kept, 200usize, 10i64),
            (&s_old, 200usize, 20i64),
            (&s_fresh, 200usize, 990i64),
        ] {
            let cache_dir = scope_cache_dir(&state.path().join("caches"), scope);
            let git_dir = scope_root_dir(&state.path().join("scopes"), scope).join("repo-sha1.git");
            fs::create_dir_all(&cache_dir).unwrap();
            fs::create_dir_all(&git_dir).unwrap();
            fs::write(cache_dir.join("blob.bin"), vec![b'x'; size]).unwrap();
            fs::write(git_dir.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
            fs::write(
                scope_root_dir(&state.path().join("caches"), scope).join(LAST_USED_MARKER),
                ts.to_string(),
            )
            .unwrap();
            fs::write(
                scope_root_dir(&state.path().join("scopes"), scope).join(LAST_USED_MARKER),
                ts.to_string(),
            )
            .unwrap();
        }

        // Budget forces eviction of oldest non-kept scope (`acme/old`), sparing `acme/kept` & `acme/fresh`.
        let evicted = store
            .evict(std::slice::from_ref(&s_kept), 480, 10_000, 1000)
            .await
            .unwrap();
        assert_eq!(evicted, vec![s_old.clone()]);
        assert!(scope_root_dir(&state.path().join("caches"), &s_kept).exists());
        assert!(!scope_root_dir(&state.path().join("caches"), &s_old).exists());
        assert!(!scope_root_dir(&state.path().join("scopes"), &s_old).exists());
        assert!(scope_root_dir(&state.path().join("caches"), &s_fresh).exists());
    }

    #[tokio::test]
    async fn symlink_chain_dangling_and_sibling_git_escapes_are_rejected() {
        let state = tempdir().unwrap();
        let locks = Arc::new(ScopeLocks::new());
        let store = CacheStore::new(state.path(), Arc::clone(&locks));
        let scope: CacheScope = "acme/chain".parse().unwrap();

        let work1 = tempdir().unwrap();
        let target = work1.path().join("target");
        fs::create_dir_all(work1.path().join(".git/hooks")).unwrap();
        fs::write(work1.path().join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::create_dir_all(target.join("d1/d2/d3/d4")).unwrap();
        fs::create_dir_all(target.join("bin")).unwrap();
        fs::create_dir_all(target.join("pkg/bin")).unwrap();
        fs::write(target.join("pkg/bin/tool"), "#!/bin/sh\necho ok\n").unwrap();

        // Legitimate internal symlinks (including `..` staying strictly inside `target/` and
        // dangling target with normal components only).
        symlink("../pkg/bin/tool", target.join("bin/tool")).unwrap();
        symlink("pkg/bin/future-tool", target.join("bin/dangling-ok")).unwrap();

        // Adversarial symlinks:
        // 1. Entry-root self-pointer + chained dangling `..` escape outside entry root.
        symlink("../../../..", target.join("d1/d2/d3/d4/up")).unwrap();
        symlink(
            "d1/d2/d3/d4/up/../../../../../tmp/pwned",
            target.join("chain-escape"),
        )
        .unwrap();
        // 2. Sibling escape pointing into workdir `.git/` (inside workdir, outside `target/`!).
        symlink("../.git/HEAD", target.join("git-escape")).unwrap();
        symlink(
            "../../.git/hooks/post-checkout",
            target.join("bin/git-hook-escape"),
        )
        .unwrap();
        // 3. Symlink cycle (`ELOOP`).
        symlink("cycle-b", target.join("cycle-a")).unwrap();
        symlink("cycle-a", target.join("cycle-b")).unwrap();
        // 4. Dangling `..` after non-existent component.
        symlink("missing/../pkg/bin/tool", target.join("dangling-dotdot")).unwrap();
        // 5. Unreadable intermediate directory (`PermissionDenied`).
        let locked_dir = target.join("locked");
        fs::create_dir(&locked_dir).unwrap();
        fs::write(locked_dir.join("inner"), "x").unwrap();
        fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o000)).unwrap();
        symlink("locked/inner", target.join("unreadable-escape")).unwrap();

        // Wait: `copy_entry_safe` reads `locked` if it stays 0000; test validator directly on
        // `unreadable-escape` before restoring perms so `save` can walk `target/`.
        let canonical_target = fs::canonicalize(&target).unwrap();
        assert!(
            validate_symlink_within_entry_root(
                &canonical_target,
                &canonical_target.join("unreadable-escape")
            )
            .is_err(),
            "unreadable intermediate directory must be rejected"
        );
        fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_dir_all(&locked_dir).unwrap();
        fs::remove_file(target.join("unreadable-escape")).unwrap();

        let paths: Vec<RepoPath> = vec!["target".parse().unwrap()];
        let save_report = store.save(&scope, &paths, work1.path()).await.unwrap();
        assert_eq!(save_report.processed, paths);

        let work2 = tempdir().unwrap();
        let restore_report = store.restore(&scope, &paths, work2.path()).await.unwrap();
        assert_eq!(restore_report.processed, paths);

        // Legitimate internal relative links survive intact.
        assert_eq!(
            fs::read_to_string(work2.path().join("target/bin/tool")).unwrap(),
            "#!/bin/sh\necho ok\n"
        );
        assert!(fs::symlink_metadata(work2.path().join("target/bin/dangling-ok")).is_ok());

        // Every single adversarial symlink MUST be dropped.
        for bad in [
            "target/d1/d2/d3/d4/up",
            "target/chain-escape",
            "target/git-escape",
            "target/bin/git-hook-escape",
            "target/cycle-a",
            "target/cycle-b",
            "target/dangling-dotdot",
        ] {
            assert!(
                fs::symlink_metadata(work2.path().join(bad)).is_err(),
                "adversarial symlink `{bad}` must never be saved or restored"
            );
        }
    }

    #[tokio::test]
    async fn symlinked_state_dir_and_top_level_fifo_work_cleanly() {
        let base = tempdir().unwrap();
        let real_state = base.path().join("real-state");
        let linked_state = base.path().join("linked-state");
        fs::create_dir_all(&real_state).unwrap();
        symlink(&real_state, &linked_state).unwrap();

        let locks = Arc::new(ScopeLocks::new());
        let store = CacheStore::new(&linked_state, Arc::clone(&locks));
        let scope: CacheScope = "acme/fifo".parse().unwrap();
        let paths: Vec<RepoPath> = vec!["my_fifo".parse().unwrap(), "good".parse().unwrap()];

        // First save a valid regular file at `my_fifo` so we verify a subsequent top-level FIFO
        // does NOT delete the prior cached entry!
        let work0 = tempdir().unwrap();
        fs::write(work0.path().join("my_fifo"), "prior-cached-value").unwrap();
        fs::create_dir_all(work0.path().join("good")).unwrap();
        fs::write(work0.path().join("good/data.txt"), "v0").unwrap();
        let seed_report = store.save(&scope, &paths, work0.path()).await.unwrap();
        assert_eq!(seed_report.processed, paths);

        let work1 = tempdir().unwrap();
        let fifo_path = work1.path().join("my_fifo");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo_path,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
            0,
        )
        .unwrap();
        fs::create_dir_all(work1.path().join("good")).unwrap();
        fs::write(work1.path().join("good/data.txt"), "preserved-ok").unwrap();

        let save_report = store.save(&scope, &paths, work1.path()).await.unwrap();
        assert_eq!(
            save_report.processed,
            vec!["good".parse::<RepoPath>().unwrap()]
        );
        assert_eq!(save_report.skipped.len(), 1);
        assert_eq!(save_report.skipped[0].0.as_str(), "my_fifo");

        let work2 = tempdir().unwrap();
        let restore_report = store.restore(&scope, &paths, work2.path()).await.unwrap();
        assert_eq!(restore_report.processed, paths);
        assert_eq!(
            fs::read_to_string(work2.path().join("my_fifo")).unwrap(),
            "prior-cached-value"
        );
        assert_eq!(
            fs::read_to_string(work2.path().join("good/data.txt")).unwrap(),
            "preserved-ok"
        );
    }

    #[test]
    fn remove_dir_all_force_handles_readonly_trees_and_never_follows_symlinks() {
        let dir = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let outside_file = outside.path().join("must-survive.txt");
        fs::write(&outside_file, "keep-me").unwrap();

        let root = dir.path().join("readonly-tree");
        let sub = root.join("sub");
        fs::create_dir_all(&sub).unwrap();
        let file = sub.join("immutable.txt");
        fs::write(&file, "locked-data").unwrap();
        symlink(outside.path(), sub.join("link-to-outside")).unwrap();

        fs::set_permissions(&file, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o555)).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o555)).unwrap();

        remove_dir_all_force(&root).unwrap();
        assert!(fs::symlink_metadata(&root).is_err());
        assert_eq!(fs::read_to_string(&outside_file).unwrap(), "keep-me");
    }

    #[tokio::test]
    async fn scope_locks_is_active_protects_scope_from_eviction() {
        let state = tempdir().unwrap();
        let locks = Arc::new(ScopeLocks::new());
        let store = CacheStore::new(state.path(), Arc::clone(&locks));
        let scope: CacheScope = "acme/active".parse().unwrap();

        let cache_dir = scope_cache_dir(&state.path().join("caches"), &scope);
        fs::create_dir_all(&cache_dir).unwrap();
        fs::write(cache_dir.join("data.bin"), vec![b'a'; 512]).unwrap();
        fs::write(
            scope_root_dir(&state.path().join("caches"), &scope).join(LAST_USED_MARKER),
            "10",
        )
        .unwrap();

        assert!(!locks.is_active(&scope));
        let guard = locks.mark_active(std::slice::from_ref(&scope));
        assert!(locks.is_active(&scope));

        let evicted = store.evict(&[], 0, 1, 10_000).await.unwrap();
        assert_eq!(evicted, Vec::new());
        assert!(scope_root_dir(&state.path().join("caches"), &scope).exists());

        drop(guard);
        assert!(!locks.is_active(&scope));
    }

    #[tokio::test]
    async fn deep_tree_zero_mode_skip_0444_preserve_and_0700_state_dirs() {
        let state = tempdir().unwrap();
        let locks = Arc::new(ScopeLocks::new());
        let store = CacheStore::new(state.path(), Arc::clone(&locks));
        let scope: CacheScope = "acme/deep".parse().unwrap();

        let work1 = tempdir().unwrap();
        let target = work1.path().join("target");
        // 600-deep nested directory tree (well beyond safe debug-stack recursion depth, yet
        // safely below Linux PATH_MAX = 4096 bytes).
        let mut deep = target.clone();
        for _ in 0..600 {
            deep.push("d");
        }
        fs::create_dir_all(&deep).unwrap();
        fs::write(deep.join("leaf.txt"), "deep-leaf-ok").unwrap();

        // Read-only Go-style module artifact (`0555` dir + `0444` file).
        let ro_dir = target.join("mod");
        fs::create_dir_all(&ro_dir).unwrap();
        let ro_file = ro_dir.join("pkg.go");
        fs::write(&ro_file, "package mod\n").unwrap();
        fs::set_permissions(&ro_file, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).unwrap();

        // Unreadable `0000` subdir and `0000` file inside `target/` must be skipped gracefully
        // WITHOUT aborting remaining entries or sibling `cache.paths`!
        let zero_dir = target.join("locked_dir");
        fs::create_dir_all(&zero_dir).unwrap();
        fs::write(zero_dir.join("hidden.txt"), "nope").unwrap();
        fs::set_permissions(&zero_dir, fs::Permissions::from_mode(0o000)).unwrap();

        let zero_file = target.join("locked_file.txt");
        fs::write(&zero_file, "nope").unwrap();
        fs::set_permissions(&zero_file, fs::Permissions::from_mode(0o000)).unwrap();

        let sibling = work1.path().join("sibling");
        fs::create_dir_all(&sibling).unwrap();
        fs::write(sibling.join("ok.txt"), "sibling-preserved").unwrap();

        let paths: Vec<RepoPath> = vec!["target".parse().unwrap(), "sibling".parse().unwrap()];
        let save_report = store.save(&scope, &paths, work1.path()).await.unwrap();
        assert_eq!(save_report.processed, paths);

        // Verify `0700` on caches base, org, repo, and cache root dirs.
        let caches_dir = state.path().join("caches");
        let org_dir = caches_dir.join("acme");
        let repo_dir = org_dir.join("deep");
        let cache_root = repo_dir.join("cache");
        for dir in [&caches_dir, &org_dir, &repo_dir, &cache_root] {
            assert_eq!(
                fs::metadata(dir).unwrap().permissions().mode() & 0o777,
                0o700,
                "directory {} must be 0700",
                dir.display()
            );
        }

        // Verify iterative `dir_size_nofollow` handles 600-deep tree without stack overflow.
        assert!(dir_size_nofollow(&cache_root) > 0);

        // Restore into a fresh checkout and check deep leaf, `0444`/`0555` preservation, skip of
        // `0000` entries, and sibling path.
        let work2 = tempdir().unwrap();
        let restore_report = store.restore(&scope, &paths, work2.path()).await.unwrap();
        assert_eq!(restore_report.processed, paths);

        let mut restored_deep = work2.path().join("target");
        for _ in 0..600 {
            restored_deep.push("d");
        }
        assert_eq!(
            fs::read_to_string(restored_deep.join("leaf.txt")).unwrap(),
            "deep-leaf-ok"
        );
        assert_eq!(
            fs::metadata(work2.path().join("target/mod/pkg.go"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o444,
            "0444 file mode must be preserved across save and restore"
        );
        assert_eq!(
            fs::metadata(work2.path().join("target/mod"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o555,
            "0555 directory mode must be preserved across save and restore"
        );
        assert!(fs::symlink_metadata(work2.path().join("target/locked_dir")).is_err());
        assert!(fs::symlink_metadata(work2.path().join("target/locked_file.txt")).is_err());
        assert_eq!(
            fs::read_to_string(work2.path().join("sibling/ok.txt")).unwrap(),
            "sibling-preserved"
        );

        // Clean up read-only / 0000 trees using `remove_dir_all_force` before TempDir drops.
        remove_dir_all_force(work1.path()).unwrap();
        remove_dir_all_force(work2.path()).unwrap();
        remove_dir_all_force(state.path()).unwrap();
    }

    #[tokio::test]
    async fn evict_skips_removing_empty_org_dir_when_sibling_scope_is_active() {
        let state = tempdir().unwrap();
        let locks = Arc::new(ScopeLocks::new());
        let store = CacheStore::new(state.path(), Arc::clone(&locks));

        let old_scope: CacheScope = "acme/old".parse().unwrap();
        let active_sibling: CacheScope = "acme/new".parse().unwrap();

        let cache_dir = scope_cache_dir(&state.path().join("caches"), &old_scope);
        fs::create_dir_all(&cache_dir).unwrap();
        fs::write(cache_dir.join("blob.bin"), vec![b'x'; 256]).unwrap();
        fs::write(
            scope_root_dir(&state.path().join("caches"), &old_scope).join(LAST_USED_MARKER),
            "10",
        )
        .unwrap();

        assert!(!locks.has_active_org("acme"));
        let _active_guard = locks.mark_active(std::slice::from_ref(&active_sibling));
        assert!(locks.has_active_org("acme"));
        assert!(!locks.has_active_org("other"));

        let evicted = store.evict(&[], 0, 1, 10_000).await.unwrap();
        assert_eq!(evicted, vec![old_scope.clone()]);
        assert!(!scope_root_dir(&state.path().join("caches"), &old_scope).exists());
        assert!(
            state.path().join("caches/acme").exists(),
            "org dir must NOT be removed while a sibling scope under the same org is active"
        );
    }

    #[tokio::test]
    async fn cancelled_cache_save_stops_promptly_and_cleans_staging() {
        let state = tempdir().unwrap();
        let locks = Arc::new(ScopeLocks::new());
        let store = CacheStore::new(state.path(), Arc::clone(&locks));
        let scope: CacheScope = "acme/cancel-save".parse().unwrap();

        let work = tempdir().unwrap();
        let target = work.path().join("target");
        fs::create_dir_all(&target).unwrap();
        for i in 0..200 {
            fs::write(target.join(format!("f-{i}.bin")), vec![b'z'; 4096]).unwrap();
        }
        let paths: Vec<RepoPath> = vec!["target".parse().unwrap()];

        let task = store
            .start_save(&scope, &paths, work.path())
            .await
            .expect("non-empty paths spawn task");
        task.request_cancel();
        let res = task.join().await;
        assert!(
            matches!(res, Err(CacheError::Cancelled) | Ok(_)),
            "expected Cancelled or completed before flag observed, got {res:?}"
        );
        // Scope lock must now be released and no stray `.cache-stage-*` entries may remain.
        assert!(locks.try_lock(&scope).is_some());
        let cache_root = scope_cache_dir(&state.path().join("caches"), &scope);
        if let Ok(entries) = fs::read_dir(&cache_root) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                assert!(
                    !name.to_string_lossy().starts_with(".cache-stage-"),
                    "stray staging entry left behind: {}",
                    name.to_string_lossy()
                );
            }
        }
    }

    fn set_file_mtime(path: &Path, unix_secs: u64) {
        let file = OpenOptions::new().write(true).open(path).unwrap();
        let ts = UNIX_EPOCH + Duration::from_secs(unix_secs);
        file.set_times(fs::FileTimes::new().set_modified(ts))
            .unwrap();
    }

    fn file_mtime_secs(path: &Path) -> u64 {
        fs::metadata(path)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    #[tokio::test]
    async fn save_and_restore_preserve_mtime_modes_and_multichunk_contents() {
        let state = tempdir().unwrap();
        let locks = Arc::new(ScopeLocks::new());
        let store = CacheStore::new(state.path(), Arc::clone(&locks));
        let scope: CacheScope = "acme/fast-io".parse().unwrap();

        let work1 = tempdir().unwrap();
        let target = work1.path().join("target");
        fs::create_dir_all(&target).unwrap();

        // 1. Empty 0-byte file with historical mtime & 0644 mode.
        let empty_path = target.join("empty.bin");
        fs::write(&empty_path, b"").unwrap();
        set_file_mtime(&empty_path, 1_650_000_123);
        fs::set_permissions(&empty_path, fs::Permissions::from_mode(0o644)).unwrap();

        // 2. Small read-only 0444 file with historical mtime.
        let ro_path = target.join("readonly.txt");
        fs::write(&ro_path, b"immutable-artifact").unwrap();
        set_file_mtime(&ro_path, 1_700_000_000);
        fs::set_permissions(&ro_path, fs::Permissions::from_mode(0o444)).unwrap();

        // 3. Executable 0755 file with historical mtime.
        let exec_path = target.join("tool.bin");
        fs::write(&exec_path, b"#!/bin/sh\necho ok\n").unwrap();
        set_file_mtime(&exec_path, 1_680_123_456);
        fs::set_permissions(&exec_path, fs::Permissions::from_mode(0o755)).unwrap();

        // 4. Multi-chunk (> 4 MiB) file exercising multiple `copy_file_range` iterations.
        let large_len = COPY_FILE_RANGE_CHUNK_BYTES + 1024 * 1024 + 137;
        let large_bytes: Vec<u8> = (0..large_len)
            .map(|i| u8::try_from((i.wrapping_mul(31) ^ (i >> 7)) & 0xFF).unwrap())
            .collect();
        let large_path = target.join("large.bin");
        fs::write(&large_path, &large_bytes).unwrap();
        set_file_mtime(&large_path, 1_600_500_042);
        fs::set_permissions(&large_path, fs::Permissions::from_mode(0o644)).unwrap();

        let paths: Vec<RepoPath> = vec!["target".parse().unwrap()];
        let save_report = store.save(&scope, &paths, work1.path()).await.unwrap();
        assert_eq!(save_report.processed, paths);
        assert_eq!(save_report.skipped, Vec::new());

        let work2 = tempdir().unwrap();
        let restore_report = store.restore(&scope, &paths, work2.path()).await.unwrap();
        assert_eq!(restore_report.processed, paths);
        assert_eq!(restore_report.skipped, Vec::new());

        let r_empty = work2.path().join("target/empty.bin");
        let r_ro = work2.path().join("target/readonly.txt");
        let r_exec = work2.path().join("target/tool.bin");
        let r_large = work2.path().join("target/large.bin");

        assert_eq!(fs::read(&r_empty).unwrap(), b"");
        assert_eq!(file_mtime_secs(&r_empty), 1_650_000_123);
        assert_eq!(
            fs::metadata(&r_empty).unwrap().permissions().mode() & 0o777,
            0o644
        );

        assert_eq!(fs::read(&r_ro).unwrap(), b"immutable-artifact");
        assert_eq!(file_mtime_secs(&r_ro), 1_700_000_000);
        assert_eq!(
            fs::metadata(&r_ro).unwrap().permissions().mode() & 0o777,
            0o444
        );

        assert_eq!(fs::read(&r_exec).unwrap(), b"#!/bin/sh\necho ok\n");
        assert_eq!(file_mtime_secs(&r_exec), 1_680_123_456);
        assert_eq!(
            fs::metadata(&r_exec).unwrap().permissions().mode() & 0o777,
            0o755
        );

        assert_eq!(fs::read(&r_large).unwrap(), large_bytes);
        assert_eq!(file_mtime_secs(&r_large), 1_600_500_042);
        assert_eq!(
            fs::metadata(&r_large).unwrap().permissions().mode() & 0o777,
            0o644
        );

        remove_dir_all_force(work1.path()).unwrap();
        remove_dir_all_force(work2.path()).unwrap();
        remove_dir_all_force(state.path()).unwrap();
    }

    #[test]
    fn copy_file_range_and_buffered_helpers_copy_multichunk_and_respect_cancellation() {
        let dir = tempdir().unwrap();
        let src_path = dir.path().join("src.bin");
        let data_len = COPY_FILE_RANGE_CHUNK_BYTES + 256 * 1024 + 19;
        let data: Vec<u8> = (0..data_len)
            .map(|i| u8::try_from((i.wrapping_mul(17) + 3) & 0xFF).unwrap())
            .collect();
        fs::write(&src_path, &data).unwrap();

        // 1. Direct `copy_via_copy_file_range` (with seamless fallback if FS returns Fallback).
        let dst_range = dir.path().join("dst-range.bin");
        let mut reader = File::open(&src_path).unwrap();
        let mut writer = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dst_range)
            .unwrap();
        let cancel = AtomicBool::new(false);
        let outcome =
            copy_via_copy_file_range(&reader, &writer, data.len() as u64, &cancel).unwrap();
        if outcome == KernelCopyOutcome::Fallback {
            let mut buf = Vec::new();
            copy_via_buffered_io(&mut reader, &mut writer, &cancel, &mut buf).unwrap();
        }
        drop(writer);
        assert_eq!(fs::read(&dst_range).unwrap(), data);

        // 2. Direct `copy_via_buffered_io` across multiple 64 KiB chunks.
        let small_src = dir.path().join("small-src.bin");
        let small_data: Vec<u8> = (0..(FILE_COPY_BUF_BYTES * 2 + 511))
            .map(|i| u8::try_from(i & 0xFF).unwrap())
            .collect();
        fs::write(&small_src, &small_data).unwrap();
        let dst_buf = dir.path().join("dst-buf.bin");
        let mut reader = File::open(&small_src).unwrap();
        let mut writer = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dst_buf)
            .unwrap();
        let mut copy_buf = Vec::new();
        copy_via_buffered_io(&mut reader, &mut writer, &cancel, &mut copy_buf).unwrap();
        drop(writer);
        assert_eq!(fs::read(&dst_buf).unwrap(), small_data);

        // 3. Cooperative cancellation aborts both helpers and unlinks dst in `copy_regular_file_nofollow`.
        let cancelled = AtomicBool::new(true);
        let dst_cancelled = dir.path().join("dst-cancelled.bin");
        let res = copy_regular_file_nofollow(
            &small_src,
            &dst_cancelled,
            0o644,
            CopyMode::SaveToCache,
            &cancelled,
            &mut copy_buf,
        );
        assert!(matches!(res, Err(CacheError::Cancelled)));
        assert!(fs::symlink_metadata(&dst_cancelled).is_err());

        let reader = File::open(&small_src).unwrap();
        let dst_c2 = dir.path().join("dst-c2.bin");
        let writer = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dst_c2)
            .unwrap();
        assert!(matches!(
            copy_via_copy_file_range(&reader, &writer, small_data.len() as u64, &cancelled),
            Err(CacheError::Cancelled)
        ));
        let mut reader_b = File::open(&small_src).unwrap();
        let mut writer_b = writer;
        assert!(matches!(
            copy_via_buffered_io(&mut reader_b, &mut writer_b, &cancelled, &mut copy_buf),
            Err(CacheError::Cancelled)
        ));
    }

    mod prop_tests {
        use proptest::prelude::*;

        use super::*;

        proptest! {
            #[test]
            fn copy_regular_file_roundtrip_preserves_bytes_modes_and_mtime(
                size in prop_oneof![Just(0usize), 1usize..=256, 257usize..=8192],
                seed in any::<u8>(),
                mode in prop::sample::select(vec![0o444u32, 0o600, 0o644, 0o755]),
                mtime_secs in 1_000_000_000u64..=1_750_000_000u64,
            ) {
                let dir = tempdir().unwrap();
                let src = dir.path().join("src.bin");
                let cached = dir.path().join("cached.bin");
                let restored = dir.path().join("restored.bin");

                let payload: Vec<u8> = (0..size)
                    .map(|i| seed.wrapping_add(u8::try_from(i & 0xFF).unwrap()))
                    .collect();
                fs::write(&src, &payload).unwrap();
                set_file_mtime(&src, mtime_secs);
                fs::set_permissions(&src, fs::Permissions::from_mode(mode)).unwrap();

                let cancel = AtomicBool::new(false);
                let mut copy_buf = Vec::new();
                let saved = copy_regular_file_nofollow(
                    &src,
                    &cached,
                    mode,
                    CopyMode::SaveToCache,
                    &cancel,
                    &mut copy_buf,
                )
                .unwrap();
                prop_assert!(saved);

                let cached_mode = fs::metadata(&cached).unwrap().permissions().mode() & 0o777;
                prop_assert_eq!(cached_mode, mode | 0o400);
                prop_assert_eq!(file_mtime_secs(&cached), mtime_secs);

                let did_restore = copy_regular_file_nofollow(
                    &cached,
                    &restored,
                    mode,
                    CopyMode::RestoreToWorkdir,
                    &cancel,
                    &mut copy_buf,
                )
                .unwrap();
                prop_assert!(did_restore);

                prop_assert_eq!(fs::read(&restored).unwrap(), payload);
                prop_assert_eq!(
                    fs::metadata(&restored).unwrap().permissions().mode() & 0o777,
                    mode
                );
                prop_assert_eq!(file_mtime_secs(&restored), mtime_secs);
            }
        }
    }
}
