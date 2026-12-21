//! Per-scope bare Git mirror management and hardened detached checkout engine (SHA-1 & SHA-256).

use std::collections::BTreeMap;
use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use berrit_runner_core::cache::scope_root_dir;
use berrit_runner_core::execution::{ExecutionError, build_git_fetch_env, git_init_args};
use berrit_runner_core::mask::SecretMasker;
use berrit_runner_core::protocol::{Job, ProtocolError, ServerUrl};
use rustix::process::{Pid, Signal};
use thiserror::Error;
use tokio::fs;
use tokio::io::AsyncReadExt as _;
use tokio::process::Command;

use crate::cache_fs::{ScopeLocks, ensure_dir_0700, ensure_scope_dirs_0700, touch_last_used};
use crate::executor::{kill_group_and_reap_sync, sanitize_absolute_path_env, wait_for_zombie};

/// Base configuration flags prepended before every `git` subcommand so background auto-maintenance
/// and auto-GC never spawn detached processes or prune objects needed by active workdirs.
const GIT_BASE_ARGS: &[&str] = &["-c", "maintenance.auto=false", "-c", "gc.auto=0"];

/// Host environment variables forwarded to `git` for executable lookup and TLS root verification.
const GIT_PASSTHROUGH_ENV: &[&str] = &[
    "PATH",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "NIX_SSL_CERT_FILE",
    "CURL_CA_BUNDLE",
    "LANG",
    "LC_ALL",
];

/// Errors returned by [`GitEngine::checkout`]. All error messages are guaranteed secret-masked.
#[derive(Debug, Error)]
pub enum GitError {
    #[error("invalid git fetch configuration: {0}")]
    InvalidConfig(#[from] ExecutionError),
    #[error("invalid git argument `{field}`: {reason}")]
    InvalidArgument {
        field: &'static str,
        reason: &'static str,
    },
    #[error("git filesystem error ({context}): {source}")]
    Io {
        context: &'static str,
        #[source]
        source: std::io::Error,
    },
    #[error("git `{step}` failed (exit {code:?}): {output}")]
    CommandFailed {
        step: &'static str,
        code: Option<i32>,
        output: String,
    },
    #[error("HEAD commit mismatch after checkout: expected {expected}, got {actual}")]
    CommitMismatch { expected: String, actual: String },
}

/// Result of a successful Git checkout, carrying masked diagnostic bytes suitable for job logs
/// and the canonical path to the bare mirror's `objects/` directory for read-only sandbox mounts.
#[derive(Debug, Clone)]
pub struct CheckoutOutput {
    pub masked_log: Vec<u8>,
    pub bare_objects: PathBuf,
}

/// Manages per-scope bare Git mirrors under `<state_dir>/scopes/<org>/<repo>/repo-<sha1|sha256>.git`
/// and performs hardened, detached checkouts into fresh job workdirs.
#[derive(Debug, Clone)]
pub struct GitEngine {
    scopes_dir: PathBuf,
    locks: Arc<ScopeLocks>,
}

impl GitEngine {
    /// Creates a new [`GitEngine`] storing per-scope bare repos beneath `<state_dir>/scopes`.
    #[must_use]
    pub fn new(state_dir: &Path, locks: Arc<ScopeLocks>) -> Self {
        Self {
            scopes_dir: state_dir.join("scopes"),
            locks,
        }
    }

    /// Returns the bare repository directory path for `job`.
    #[must_use]
    pub fn bare_repo_path(&self, job: &Job) -> PathBuf {
        scope_root_dir(&self.scopes_dir, &job.repo)
            .join(format!("repo-{}.git", job.commit.object_format()))
    }

    /// Fetches `job.fetch` from `job.remote` into the per-scope bare mirror, links alternates
    /// into `workdir`, checks out `--detach <job.commit>` (never `FETCH_HEAD`), and verifies
    /// `git rev-parse HEAD == job.commit`.
    ///
    /// All git stdout/stderr output and error messages are masked through [`SecretMasker`] using
    /// `[job.oidc_token, job.credential]`.
    ///
    /// # Errors
    /// Returns [`GitError`] if fetching, checkout, or commit verification fails.
    pub async fn checkout(
        &self,
        job: &Job,
        workdir: &Path,
        private_home: &Path,
    ) -> Result<CheckoutOutput, GitError> {
        let remote = validate_git_remote(&job.remote)?;
        validate_git_fetch(&job.fetch)?;

        let fetch_env = build_git_fetch_env(&job.credential)?;
        let base_env = build_base_git_env(private_home);
        let mut full_fetch_env = base_env.clone();
        full_fetch_env.extend(fetch_env);

        let mut log_buf = Vec::new();
        let bare_objects = self
            .update_bare_mirror(
                job,
                remote.as_str(),
                &base_env,
                &full_fetch_env,
                &mut log_buf,
            )
            .await?;

        // Initialize fresh workdir with matching object format (SHA-1 or SHA-256).
        let mut init_args: Vec<String> = git_init_args(&job.commit, false)
            .into_iter()
            .map(str::to_owned)
            .collect();
        init_args.push(workdir.to_string_lossy().into_owned());
        let out = run_git(&init_args, &base_env, job, "init-workdir").await?;
        out.extend_log(&mut log_buf);

        // Point workdir alternates to the bare mirror's `objects` directory.
        let alternates_path = workdir.join(".git/objects/info/alternates");
        if let Some(parent) = alternates_path.parent() {
            fs::create_dir_all(parent)
                .await
                .map_err(|source| GitError::Io {
                    context: "create .git/objects/info",
                    source,
                })?;
        }
        let alternates_body = format!("{}\n", bare_objects.display());
        fs::write(&alternates_path, alternates_body.as_bytes())
            .await
            .map_err(|source| GitError::Io {
                context: "write git alternates",
                source,
            })?;

        // Checkout detached at the exact commit (NEVER `FETCH_HEAD`!).
        let checkout_args = vec![
            "-C".to_owned(),
            workdir.to_string_lossy().into_owned(),
            "-c".to_owned(),
            "core.hooksPath=/dev/null".to_owned(),
            "checkout".to_owned(),
            "--quiet".to_owned(),
            "--detach".to_owned(),
            job.commit.as_str().to_owned(),
        ];
        let out = run_git(&checkout_args, &base_env, job, "checkout").await?;
        out.extend_log(&mut log_buf);

        // Strictly verify checked-out HEAD equals `job.commit` using stdout only (immune to stderr
        // warnings).
        let rev_args = vec![
            "-C".to_owned(),
            workdir.to_string_lossy().into_owned(),
            "rev-parse".to_owned(),
            "--verify".to_owned(),
            "HEAD".to_owned(),
        ];
        let rev_out = run_git(&rev_args, &base_env, job, "rev-parse").await?;
        let actual = String::from_utf8_lossy(&rev_out.stdout)
            .trim()
            .to_ascii_lowercase();
        if actual != job.commit.as_str() {
            return Err(GitError::CommitMismatch {
                expected: job.commit.as_str().to_owned(),
                actual,
            });
        }

        let summary = format!(
            "checked out {} ({}) at {}\n",
            job.repo,
            job.commit.object_format(),
            job.commit
        );
        log_buf.extend_from_slice(summary.as_bytes());

        Ok(CheckoutOutput {
            masked_log: mask_bytes(job, &log_buf),
            bare_objects,
        })
    }

    async fn update_bare_mirror(
        &self,
        job: &Job,
        remote: &str,
        base_env: &BTreeMap<String, String>,
        full_fetch_env: &BTreeMap<String, String>,
        log_buf: &mut Vec<u8>,
    ) -> Result<PathBuf, GitError> {
        let bare_dir = self.bare_repo_path(job);
        let _scope_guard = self.locks.lock(&job.repo).await;

        let scope_dir = ensure_scope_dirs_0700(&self.scopes_dir, &job.repo)
            .await
            .map_err(|source| GitError::Io {
                context: "create 0700 bare repo scope directory",
                source,
            })?;

        if !bare_dir.join("HEAD").is_file() {
            let mut args: Vec<String> = git_init_args(&job.commit, true)
                .into_iter()
                .map(str::to_owned)
                .collect();
            args.push(bare_dir.to_string_lossy().into_owned());
            let out = run_git(&args, base_env, job, "init-bare").await?;
            out.extend_log(log_buf);
        }
        ensure_dir_0700(&bare_dir)
            .await
            .map_err(|source| GitError::Io {
                context: "set 0700 permissions on bare repo directory",
                source,
            })?;

        let fetch_args = vec![
            "-C".to_owned(),
            bare_dir.to_string_lossy().into_owned(),
            "fetch".to_owned(),
            "--quiet".to_owned(),
            "--no-tags".to_owned(),
            "--".to_owned(),
            remote.to_owned(),
            job.fetch.clone(),
        ];
        let out = run_git(&fetch_args, full_fetch_env, job, "fetch").await?;
        out.extend_log(log_buf);

        // Pin `job.commit` under a bounded `refs/berrit/warm/*` ref while holding the scope lock
        // so subsequent `fetch-pack` runs advertise warm `have` commits and objects are never
        // treated as unreachable.
        let warm_ref = warm_ref_name(&job.target, &job.fetch);
        let pin_args = vec![
            "-C".to_owned(),
            bare_dir.to_string_lossy().into_owned(),
            "update-ref".to_owned(),
            "--no-deref".to_owned(),
            warm_ref,
            job.commit.as_str().to_owned(),
        ];
        let out = run_git(&pin_args, base_env, job, "pin-warm-ref").await?;
        out.extend_log(log_buf);

        let _ = touch_last_used(&scope_dir).await;

        let canonical_objects =
            fs::canonicalize(bare_dir.join("objects"))
                .await
                .map_err(|source| GitError::Io {
                    context: "canonicalize bare repo objects path",
                    source,
                })?;
        Ok(canonical_objects)
    }
}

fn validate_git_remote(value: &str) -> Result<ServerUrl, GitError> {
    if value.is_empty() {
        return Err(GitError::InvalidArgument {
            field: "remote",
            reason: "must not be empty",
        });
    }
    if value.starts_with('-') {
        return Err(GitError::InvalidArgument {
            field: "remote",
            reason: "must not start with `-`",
        });
    }
    value.parse::<ServerUrl>().map_err(|err| {
        let reason = match err {
            ProtocolError::InvalidServerUrl { reason, .. } => reason,
            _ => "must be a valid http:// or https:// URL",
        };
        GitError::InvalidArgument {
            field: "remote",
            reason,
        }
    })
}

fn validate_git_fetch(value: &str) -> Result<(), GitError> {
    if value.is_empty() {
        return Err(GitError::InvalidArgument {
            field: "fetch",
            reason: "must not be empty",
        });
    }
    if value.starts_with('-') {
        return Err(GitError::InvalidArgument {
            field: "fetch",
            reason: "must not start with `-`",
        });
    }
    if value.starts_with('+') {
        return Err(GitError::InvalidArgument {
            field: "fetch",
            reason: "must not start with `+`",
        });
    }
    if value.contains(':') {
        return Err(GitError::InvalidArgument {
            field: "fetch",
            reason: "must not contain `:`",
        });
    }
    if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(GitError::InvalidArgument {
            field: "fetch",
            reason: "must not contain whitespace or control characters",
        });
    }
    if value.contains('*') || value.contains('?') || value.contains('[') {
        return Err(GitError::InvalidArgument {
            field: "fetch",
            reason: "must not contain glob characters",
        });
    }
    if value.contains("..") {
        return Err(GitError::InvalidArgument {
            field: "fetch",
            reason: "must not contain `..`",
        });
    }
    if value.contains("@{") {
        return Err(GitError::InvalidArgument {
            field: "fetch",
            reason: "must not contain `@{`",
        });
    }
    if value.contains('\\') {
        return Err(GitError::InvalidArgument {
            field: "fetch",
            reason: "must not contain `\\`",
        });
    }
    Ok(())
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// Builds a strictly valid, single-component Git ref under `refs/berrit/warm/` from `target`
/// (falling back to `fetch` when `target` is empty). Using a single flat component prevents any
/// directory/file ref conflict (e.g. `release` vs `release/v1`) and guarantees `git check-ref-format`
/// validity for arbitrary target names.
fn warm_ref_name(target: &str, fetch: &str) -> String {
    let key = if target.is_empty() { fetch } else { target };
    let mut prefix = String::with_capacity(48);
    let mut prev_dash = false;
    for ch in key.chars() {
        if prefix.len() >= 48 {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            prefix.push(ch);
            prev_dash = false;
        } else if !prev_dash && !prefix.is_empty() {
            prefix.push('-');
            prev_dash = true;
        }
    }
    while prefix.ends_with('-') {
        prefix.pop();
    }
    if prefix.is_empty() {
        prefix.push_str("target");
    }
    let hash = fnv1a_64(key.as_bytes());
    format!("refs/berrit/warm/{prefix}-{hash:016x}")
}

fn build_base_git_env(private_home: &Path) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for &key in GIT_PASSTHROUGH_ENV {
        if let Ok(val) = std::env::var(key) {
            if key == "PATH" {
                if let Some(clean) = sanitize_absolute_path_env(&val) {
                    env.insert(key.to_owned(), clean);
                }
            } else {
                env.insert(key.to_owned(), val);
            }
        }
    }
    env.insert(
        "HOME".to_owned(),
        private_home.to_string_lossy().into_owned(),
    );
    env.insert("GIT_CONFIG_NOSYSTEM".to_owned(), "1".to_owned());
    env.insert("GIT_CONFIG_GLOBAL".to_owned(), "/dev/null".to_owned());
    env.insert("GIT_TERMINAL_PROMPT".to_owned(), "0".to_owned());
    env.insert("GIT_ALLOW_PROTOCOL".to_owned(), "http:https".to_owned());
    env.insert("GIT_PROTOCOL_FROM_USER".to_owned(), "0".to_owned());
    env
}

struct GitCommandOutput {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

impl GitCommandOutput {
    fn extend_log(&self, dst: &mut Vec<u8>) {
        dst.extend_from_slice(&self.stdout);
        dst.extend_from_slice(&self.stderr);
    }
}

struct GitChild {
    child: tokio::process::Child,
    pgid: Option<Pid>,
    already_reaped: bool,
}

impl GitChild {
    async fn wait_kill_group_and_reap(&mut self) -> io::Result<std::process::ExitStatus> {
        if let Some(pid) = self.pgid {
            match wait_for_zombie(pid).await {
                Ok(()) => {
                    if !self.already_reaped {
                        let _ = rustix::process::kill_process_group(pid, Signal::KILL);
                        self.pgid = None;
                    }
                }
                Err(_) => {
                    // Do not prematurely kill a running child or risk PID reuse after `wait()`.
                    self.pgid = None;
                }
            }
        }
        let status = self.child.wait().await?;
        self.already_reaped = true;
        Ok(status)
    }
}

impl Drop for GitChild {
    fn drop(&mut self) {
        kill_group_and_reap_sync(&mut self.pgid, &mut self.child, &mut self.already_reaped);
    }
}

async fn read_pipe<R: tokio::io::AsyncRead + Unpin>(mut pipe: Option<R>) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    if let Some(ref mut reader) = pipe {
        reader.read_to_end(&mut buf).await?;
    }
    Ok(buf)
}

async fn run_git(
    args: &[String],
    env: &BTreeMap<String, String>,
    job: &Job,
    step: &'static str,
) -> Result<GitCommandOutput, GitError> {
    let git_bin = resolve_git_binary(env)?;
    let mut cmd = Command::new(git_bin);
    cmd.args(GIT_BASE_ARGS)
        .args(args)
        .env_clear()
        .envs(env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(false);

    // SAFETY: `pre_exec` runs strictly between `fork` and `exec` in the child process and calls
    // only the async-signal-safe `setsid(2)` syscall so `git` and all helper subprocesses
    // (`git-remote-https`, `git-index-pack`) belong to an isolated process group.
    unsafe {
        cmd.pre_exec(|| {
            rustix::process::setsid().map_err(io::Error::from)?;
            Ok(())
        });
    }

    let child = cmd.spawn().map_err(|source| GitError::Io {
        context: "spawn git",
        source,
    })?;
    let pgid = child
        .id()
        .and_then(|pid| i32::try_from(pid).ok())
        .and_then(Pid::from_raw);
    let mut git_child = GitChild {
        child,
        pgid,
        already_reaped: false,
    };

    let stdout_pipe = git_child.child.stdout.take();
    let stderr_pipe = git_child.child.stderr.take();
    let (stdout_res, stderr_res, status_res) = tokio::join!(
        read_pipe(stdout_pipe),
        read_pipe(stderr_pipe),
        git_child.wait_kill_group_and_reap(),
    );

    let raw_stdout = stdout_res.map_err(|source| GitError::Io {
        context: "read git stdout",
        source,
    })?;
    let raw_stderr = stderr_res.map_err(|source| GitError::Io {
        context: "read git stderr",
        source,
    })?;
    let status = status_res.map_err(|source| GitError::Io {
        context: "wait for git",
        source,
    })?;

    let masked_stdout = mask_bytes(job, &raw_stdout);
    let masked_stderr = mask_bytes(job, &raw_stderr);

    if !status.success() {
        let mut combined = Vec::with_capacity(masked_stdout.len() + masked_stderr.len());
        combined.extend_from_slice(&masked_stdout);
        combined.extend_from_slice(&masked_stderr);
        let text = String::from_utf8_lossy(&combined).trim().to_owned();
        return Err(GitError::CommandFailed {
            step,
            code: status.code(),
            output: text,
        });
    }

    Ok(GitCommandOutput {
        stdout: masked_stdout,
        stderr: masked_stderr,
    })
}

fn is_executable_file(path: &Path) -> bool {
    std::fs::metadata(path)
        .is_ok_and(|meta| meta.is_file() && (meta.permissions().mode() & 0o111) != 0)
}

fn resolve_git_binary(env: &BTreeMap<String, String>) -> Result<PathBuf, GitError> {
    if let Some(path_var) = env.get("PATH") {
        for dir in std::env::split_paths(path_var) {
            if dir.as_os_str().is_empty() || !dir.is_absolute() {
                continue;
            }
            let candidate = dir.join("git");
            if candidate.is_absolute() && is_executable_file(&candidate) {
                return Ok(candidate);
            }
        }
    }
    Err(GitError::Io {
        context: "resolve git binary in PATH",
        source: io::Error::new(
            io::ErrorKind::NotFound,
            "could not resolve `git` to an absolute executable in PATH (relative and empty PATH segments are ignored)",
        ),
    })
}

fn mask_bytes(job: &Job, raw: &[u8]) -> Vec<u8> {
    let mut masker = SecretMasker::new([
        job.oidc_token.as_bytes().to_vec(),
        job.credential.as_bytes().to_vec(),
    ]);
    let mut out = masker.push(raw);
    out.extend_from_slice(&masker.finish());
    out
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn validate_git_remote_allows_only_strict_http_and_https_urls() {
        assert!(validate_git_remote("https://app.berrit.dev/git/acme/web").is_ok());
        assert!(validate_git_remote("https://app.berrit.dev/git/acme/web.git").is_ok());
        assert!(validate_git_remote("http://127.0.0.1:41234/git/acme/api").is_ok());
        assert!(validate_git_remote("https://[::1]:8443/git/acme/api").is_ok());

        for bad in [
            "",
            "-u/tmp/evil",
            "file:///etc/passwd",
            "ext::sh -c id",
            "ssh://git@example.com/acme/web.git",
            "git://example.com/acme/web.git",
            "https://user:pass@app.berrit.dev/git/acme/web",
            "https://user@app.berrit.dev/git/acme/web",
            "https://app.berrit.dev/git/acme/web?foo=bar",
            "https://app.berrit.dev/git/acme/web#frag",
            "https://app.berrit.dev/git/acme/web\n",
            "https://app.berrit.dev/git/acme/ web",
            "https://app.berrit.dev/git/../secret",
        ] {
            assert!(
                validate_git_remote(bad).is_err(),
                "remote `{bad}` must be rejected"
            );
        }
    }

    #[test]
    fn validate_git_fetch_rejects_refspecs_globs_options_and_control_chars() {
        assert!(validate_git_fetch("refs/heads/main").is_ok());
        assert!(validate_git_fetch("refs/changes/42/1").is_ok());
        assert!(validate_git_fetch("0123456789abcdef0123456789abcdef01234567").is_ok());

        for bad in [
            "",
            "--upload-pack=evil",
            "-n",
            "+refs/heads/main",
            "+refs/heads/main:refs/heads/pwned",
            ":refs/heads/main",
            "refs/heads/main:refs/heads/other",
            "refs/heads/*",
            "refs/heads/v?",
            "refs/heads/[ab]",
            "refs/heads/a..b",
            "HEAD@{0}",
            "refs\\heads\\main",
            "refs/heads/a b",
            "refs/heads/a\nb",
            "refs/heads/a\0b",
        ] {
            assert!(
                validate_git_fetch(bad).is_err(),
                "fetch `{bad}` must be rejected"
            );
        }
    }

    #[test]
    fn base_git_env_locks_protocols_to_http_and_https() {
        let env = build_base_git_env(Path::new("/tmp/home"));
        assert_eq!(
            env.get("GIT_ALLOW_PROTOCOL").map(String::as_str),
            Some("http:https")
        );
        assert_eq!(
            env.get("GIT_PROTOCOL_FROM_USER").map(String::as_str),
            Some("0")
        );
        assert_eq!(
            env.get("GIT_TERMINAL_PROMPT").map(String::as_str),
            Some("0")
        );
        assert_eq!(
            env.get("GIT_CONFIG_NOSYSTEM").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            env.get("GIT_CONFIG_GLOBAL").map(String::as_str),
            Some("/dev/null")
        );
    }

    #[test]
    fn resolve_git_binary_skips_non_executable_and_relative_segments_and_fails_closed() {
        let dir = tempdir().unwrap();
        let d1 = dir.path().join("noexec");
        let d2 = dir.path().join("exec");
        std::fs::create_dir_all(&d1).unwrap();
        std::fs::create_dir_all(&d2).unwrap();

        let fake_non_exec = d1.join("git");
        std::fs::write(&fake_non_exec, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&fake_non_exec, std::fs::Permissions::from_mode(0o644)).unwrap();

        let real_exec = d2.join("git");
        std::fs::write(&real_exec, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&real_exec, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut env = BTreeMap::new();
        let path_val = format!(":.:./bin:bin:{}:{}", d1.display(), d2.display());
        env.insert("PATH".to_owned(), path_val);
        assert_eq!(resolve_git_binary(&env).unwrap(), real_exec);

        // Relative-only or empty PATH must fail closed (never fall back to bare `"git"`).
        let mut bad_env = BTreeMap::new();
        bad_env.insert("PATH".to_owned(), ".:./bin::relative/dir".to_owned());
        assert!(resolve_git_binary(&bad_env).is_err());

        let empty_env = BTreeMap::new();
        assert!(resolve_git_binary(&empty_env).is_err());
    }

    #[test]
    fn git_base_args_disable_auto_maintenance_and_gc_and_warm_ref_is_valid() {
        assert_eq!(
            GIT_BASE_ARGS,
            &["-c", "maintenance.auto=false", "-c", "gc.auto=0"]
        );

        let refs = [
            warm_ref_name("main", "refs/heads/main"),
            warm_ref_name("release", "refs/heads/release"),
            warm_ref_name("release/v1.0", "refs/heads/release/v1.0"),
            warm_ref_name("feat/../evil.lock", "refs/heads/main"),
            warm_ref_name("", "refs/changes/42/1"),
            warm_ref_name("---...---", "refs/heads/main"),
        ];
        // All distinct targets produce distinct flat single-component refs under `refs/berrit/warm/`.
        let unique: std::collections::BTreeSet<&str> = refs.iter().map(String::as_str).collect();
        assert_eq!(unique.len(), refs.len());
        for r in &refs {
            let suffix = r
                .strip_prefix("refs/berrit/warm/")
                .expect("warm ref must start with refs/berrit/warm/");
            assert_ne!(suffix, "");
            assert!(!suffix.contains('/'));
            assert!(!suffix.contains(".."));
            assert!(
                !Path::new(suffix)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("lock"))
            );
            assert!(
                suffix
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
                "unexpected char in warm ref {r}"
            );
        }
    }
}
