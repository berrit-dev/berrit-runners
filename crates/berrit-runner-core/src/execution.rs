//! Pure job environment, repository environment detection, isolation command construction,
//! and Git fetch/init argument builders (zero IO).

use std::collections::BTreeMap;
use std::fmt;

use thiserror::Error;
use zeroize::Zeroizing;

use crate::protocol::{CommitId, GitObjectFormat, Job};

/// Exact notice emitted before running a check in a bare shell when the repository provides
/// neither `.envrc`, `devenv.nix`, nor `flake.nix` (`run-a-runner.md`).
pub const BARE_SHELL_NOTICE: &str =
    "berrit: the repository names no environment: an .envrc, a devenv.nix or a flake.nix is wanted";

/// Safe host environment variables permitted to pass through into a job's base environment.
///
/// Host credentials, cloud tokens, SSH variables, dynamic loader variables (`LD_*`), and
/// `GIT_CONFIG_*` variables are excluded.
pub const BASE_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "LANG",
    "LC_ALL",
    "TZ",
    "TERM",
    "SSL_CERT_FILE",
    "NIX_SSL_CERT_FILE",
    "NIX_REMOTE",
    "NIX_PATH",
    "NIX_CONF_DIR",
];

/// Standard read-only host paths mounted by [`BubblewrapConfig::nixos_default`] so sandboxed
/// NixOS jobs have `/bin/sh`, `/usr/bin/env`, TLS certificates, DNS, NSS, Nix configuration,
/// and `/run/current-system/sw`.
pub const NIXOS_DEFAULT_RO_BINDS: &[&str] = &[
    "/bin",
    "/usr",
    "/etc/ssl",
    "/etc/static",
    "/etc/nix",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/nsswitch.conf",
    "/etc/passwd",
    "/etc/group",
    "/run/current-system/sw",
];

/// Errors returned when validating execution paths, credentials, or environment variables.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ExecutionError {
    #[error("invalid execution path {path:?}: {reason}")]
    InvalidPath { path: String, reason: &'static str },
    #[error("invalid git fetch credential: {reason}")]
    InvalidCredential { reason: &'static str },
    #[error("invalid environment entry {key:?}: {reason}")]
    InvalidEnvEntry { key: String, reason: &'static str },
}

/// Detected repository root environment files used to choose [`RepoEnv`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct RepoRootFiles {
    pub has_envrc: bool,
    pub has_devenv_nix: bool,
    pub has_flake_nix: bool,
}

/// Repository environment entry strategy in Berrit precedence order:
/// `.envrc` (`Direnv`) > `devenv.nix` (`Devenv`) > `flake.nix` (`Flake`) > `BareShell`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RepoEnv {
    Direnv,
    Devenv,
    Flake,
    BareShell,
}

impl RepoEnv {
    /// Detects the repository environment according to Berrit's exact precedence rules.
    #[must_use]
    pub const fn detect(has_envrc: bool, has_devenv_nix: bool, has_flake_nix: bool) -> Self {
        if has_envrc {
            Self::Direnv
        } else if has_devenv_nix {
            Self::Devenv
        } else if has_flake_nix {
            Self::Flake
        } else {
            Self::BareShell
        }
    }

    /// Returns the optional notice line to emit to the job log before executing the command.
    #[must_use]
    pub const fn notice(self) -> Option<&'static str> {
        match self {
            Self::BareShell => Some(BARE_SHELL_NOTICE),
            Self::Direnv | Self::Devenv | Self::Flake => None,
        }
    }

    /// Builds the direct command argv for entering this repository environment and running
    /// `run_command` via `sh -c`, passing `run_command` as an argv parameter (never interpolated).
    #[must_use]
    pub fn command(self, run_command: &str) -> CommandSpec {
        match self {
            Self::Direnv => CommandSpec {
                program: "sh".to_owned(),
                args: vec![
                    "-c".to_owned(),
                    "direnv allow . && exec direnv exec . sh -c \"$1\"".to_owned(),
                    "sh".to_owned(),
                    run_command.to_owned(),
                ],
                env: BTreeMap::new(),
                bwrap_fd_args: None,
            },
            Self::Devenv => CommandSpec {
                program: "devenv".to_owned(),
                args: vec![
                    "shell".to_owned(),
                    "--".to_owned(),
                    "sh".to_owned(),
                    "-c".to_owned(),
                    run_command.to_owned(),
                ],
                env: BTreeMap::new(),
                bwrap_fd_args: None,
            },
            Self::Flake => CommandSpec {
                program: "nix".to_owned(),
                args: vec![
                    "develop".to_owned(),
                    "-c".to_owned(),
                    "sh".to_owned(),
                    "-c".to_owned(),
                    run_command.to_owned(),
                ],
                env: BTreeMap::new(),
                bwrap_fd_args: None,
            },
            Self::BareShell => CommandSpec {
                program: "sh".to_owned(),
                args: vec!["-c".to_owned(), run_command.to_owned()],
                env: BTreeMap::new(),
                bwrap_fd_args: None,
            },
        }
    }
}

/// Detects [`RepoEnv`] from [`RepoRootFiles`] in Berrit precedence order.
#[must_use]
pub const fn detect_repo_env(files: RepoRootFiles) -> RepoEnv {
    RepoEnv::detect(files.has_envrc, files.has_devenv_nix, files.has_flake_nix)
}

/// Executable program, argument vector, explicit child process environment, and optional
/// Bubblewrap `--args <fd>` payload (without spawning any OS process).
///
/// For [`IsolationMode::ProcessGroup`], `env` holds the scrubbed job environment to apply after
/// `env_clear()` and `bwrap_fd_args` is `None`.
///
/// For [`IsolationMode::Bubblewrap`], `env` is empty so `bwrap` itself runs with a clean host
/// environment, `args` contains only non-secret sandbox flags/mounts plus `--` and the inner
/// command (keeping `BERRIT_OIDC_TOKEN` and all `--setenv` variables off `/proc/<pid>/cmdline`),
/// and `bwrap_fd_args` holds `Some(...)` with NUL-separated `--clearenv` and `--setenv <k> <v>`
/// arguments in a [`Zeroizing<Vec<u8>>`] buffer. Callers prepend `--args <fd>` before `args` and
/// feed `bwrap_fd_args` via an anonymous pipe or `memfd`.
///
/// [`fmt::Debug`] redacts `BERRIT_OIDC_TOKEN` in `env` and renders `bwrap_fd_args` as
/// `Some("<redacted>")` / `None`.
#[derive(Clone, PartialEq, Eq)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub bwrap_fd_args: Option<Zeroizing<Vec<u8>>>,
}

struct RedactedEnv<'a>(&'a BTreeMap<String, String>);

impl fmt::Debug for RedactedEnv<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut map = f.debug_map();
        for (k, v) in self.0 {
            if k == "BERRIT_OIDC_TOKEN" {
                map.entry(k, &"<redacted>");
            } else {
                map.entry(k, v);
            }
        }
        map.finish()
    }
}

impl fmt::Debug for CommandSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let fd_args_display = self.bwrap_fd_args.as_ref().map(|_| "<redacted>");
        f.debug_struct("CommandSpec")
            .field("program", &self.program)
            .field("args", &self.args)
            .field("env", &RedactedEnv(&self.env))
            .field("bwrap_fd_args", &fd_args_display)
            .finish()
    }
}

/// Configuration for Linux Bubblewrap (`bwrap`) sandbox isolation.
///
/// [`Default`] constructs a minimal Nix-capable sandbox mounting `/proc`, `/dev`, `/tmp`,
/// `/nix/store` (read-only), and `/nix/var/nix/daemon-socket` (read-write) with shared host
/// networking and an empty `extra_ro_binds` list. Host OS paths such as `/bin`, `/etc/ssl`, and
/// `/run/current-system/sw` are not mounted by [`Default`]; callers targeting a NixOS host should
/// use [`Self::nixos_default`] or populate `extra_ro_binds` explicitly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BubblewrapConfig {
    /// Mount `/nix/store` read-only inside the sandbox.
    pub bind_nix_store: bool,
    /// Bind-mount `/nix/var/nix/daemon-socket` for Nix daemon access inside the sandbox.
    pub bind_nix_daemon: bool,
    /// Additional host paths mounted read-only at the same path inside the sandbox.
    pub extra_ro_binds: Vec<String>,
    /// Share the host network namespace (default `true`: checks may fetch or talk to clouds/OIDC).
    pub share_net: bool,
}

impl Default for BubblewrapConfig {
    fn default() -> Self {
        Self {
            bind_nix_store: true,
            bind_nix_daemon: true,
            extra_ro_binds: Vec::new(),
            share_net: true,
        }
    }
}

impl BubblewrapConfig {
    /// Constructs a NixOS-ready Bubblewrap configuration mounting `/nix/store`, the Nix daemon
    /// socket, and [`NIXOS_DEFAULT_RO_BINDS`] read-only, while keeping `extra_ro_binds` mutable
    /// for host-specific customization.
    #[must_use]
    pub fn nixos_default() -> Self {
        Self {
            bind_nix_store: true,
            bind_nix_daemon: true,
            extra_ro_binds: NIXOS_DEFAULT_RO_BINDS
                .iter()
                .map(|&path| path.to_owned())
                .collect(),
            share_net: true,
        }
    }
}

/// Job process isolation backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IsolationMode {
    /// Run directly inside an isolated process group / session (`setsid`).
    ProcessGroup,
    /// Run inside a Linux Bubblewrap (`bwrap`) namespace sandbox.
    Bubblewrap(BubblewrapConfig),
}

fn is_valid_env_key(key: &str) -> bool {
    !key.is_empty() && !key.contains('=') && !key.contains('\0')
}

fn is_valid_job_env_key(key: &str) -> bool {
    key.len() > "BERRIT_".len()
        && key.starts_with("BERRIT_")
        && key != "BERRIT_OIDC_TOKEN"
        && is_valid_env_key(key)
}

fn validate_absolute_path(path: &str) -> Result<(), ExecutionError> {
    let err = |reason: &'static str| ExecutionError::InvalidPath {
        path: path.to_owned(),
        reason,
    };
    if path.is_empty() {
        return Err(err("path must not be empty"));
    }
    if path.contains('\0') {
        return Err(err("path must not contain NUL bytes"));
    }
    let Some(rest) = path.strip_prefix('/') else {
        return Err(err("path must be absolute (start with `/`)"));
    };
    if rest.is_empty() {
        return Err(err("path must not be root `/`"));
    }
    for seg in rest.split('/') {
        if seg.is_empty() {
            return Err(err("path must not contain empty or trailing `/` segments"));
        }
        if seg == "." {
            return Err(err("path must not contain `.` components"));
        }
        if seg == ".." {
            return Err(err("path must not contain `..` traversal components"));
        }
    }
    Ok(())
}

fn validate_bwrap_ro_bind(path: &str) -> Result<(), ExecutionError> {
    validate_absolute_path(path)?;
    if path == "/proc"
        || path.starts_with("/proc/")
        || path == "/dev"
        || path.starts_with("/dev/")
        || path == "/tmp"
    {
        return Err(ExecutionError::InvalidPath {
            path: path.to_owned(),
            reason: "extra_ro_binds must not target reserved sandbox mountpoints (`/`, `/proc`, `/dev`, `/tmp`)",
        });
    }
    Ok(())
}

fn validate_env_map(env: &BTreeMap<String, String>) -> Result<(), ExecutionError> {
    for (k, v) in env {
        if !is_valid_env_key(k) {
            return Err(ExecutionError::InvalidEnvEntry {
                key: k.clone(),
                reason: "key must be non-empty and must not contain `=` or NUL",
            });
        }
        if v.contains('\0') {
            return Err(ExecutionError::InvalidEnvEntry {
                key: k.clone(),
                reason: "value must not contain NUL bytes",
            });
        }
    }
    Ok(())
}

/// Builds the job subprocess environment by layering:
/// 1. Allowlisted base variables from `host_env` ([`BASE_ENV_ALLOWLIST`]),
/// 2. Valid job-specific `BERRIT_*` variables from `job.env` (excluding `BERRIT_OIDC_TOKEN`;
///    non-`BERRIT_*` keys such as `LD_PRELOAD`, `PATH`, `HOME`, `TMPDIR`, `GIT_CONFIG_*`, `ENV`,
///    and `BASH_ENV` are ignored),
/// 3. Runner-supplied `extra_env` (such as job-private `HOME`, `TMPDIR`, `PATH`), validated for
///    key safety and applied after `job.env` so `job.env` can never clobber runner-owned variables
///    (while `extra_env` can never override `BERRIT_OIDC_TOKEN`),
/// 4. `BERRIT_OIDC_TOKEN` (inserted last so nothing can override it).
///
/// `job.credential` is strictly for Git fetch and is never injected into the job environment.
#[must_use]
pub fn build_job_env(
    host_env: &BTreeMap<String, String>,
    extra_env: &BTreeMap<String, String>,
    job: &Job,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();

    for &key in BASE_ENV_ALLOWLIST {
        if let Some(val) = host_env.get(key)
            && !val.contains('\0')
        {
            env.insert(key.to_owned(), val.clone());
        }
    }
    for (k, v) in &job.env {
        if is_valid_job_env_key(k) && !v.contains('\0') {
            env.insert(k.clone(), v.clone());
        }
    }
    for (k, v) in extra_env {
        if is_valid_env_key(k) && k != "BERRIT_OIDC_TOKEN" && !v.contains('\0') {
            env.insert(k.clone(), v.clone());
        }
    }
    env.insert("BERRIT_OIDC_TOKEN".to_owned(), (*job.oidc_token).clone());
    env
}

/// Builds the full [`CommandSpec`] for running `run_command` in `workdir` under `isolation`,
/// `repo_env`, and the scrubbed `job_env`.
///
/// For [`IsolationMode::Bubblewrap`], `job_env` is serialized as NUL-separated `--clearenv` and
/// `--setenv <k> <v>` arguments into [`CommandSpec::bwrap_fd_args`] (zeroized on drop) while
/// returning an empty [`CommandSpec::env`] and keeping all `--clearenv` / `--setenv` arguments
/// out of [`CommandSpec::args`]. This keeps `BERRIT_OIDC_TOKEN` and all job environment variables
/// off `bwrap`'s `/proc/<pid>/cmdline` and ensures `bwrap` itself runs with a clean host
/// environment.
///
/// # Errors
/// Returns [`ExecutionError::InvalidPath`] if `workdir` or any `extra_ro_binds` entry is empty,
/// non-absolute, root (`/`), contains empty/trailing `/` segments, contains `.` or `..`
/// components, or contains NUL bytes, or if any `extra_ro_binds` entry targets reserved sandbox
/// mountpoints (`/proc`, `/proc/*`, `/dev`, `/dev/*`, or `/tmp`); returns
/// [`ExecutionError::InvalidEnvEntry`] if any `job_env` key is empty or contains `=`/`\0`, or
/// any value contains `\0`.
pub fn build_execution_command(
    isolation: &IsolationMode,
    repo_env: RepoEnv,
    workdir: &str,
    run_command: &str,
    job_env: &BTreeMap<String, String>,
) -> Result<CommandSpec, ExecutionError> {
    validate_absolute_path(workdir)?;
    validate_env_map(job_env)?;

    let mut inner = repo_env.command(run_command);
    match isolation {
        IsolationMode::ProcessGroup => {
            inner.env = job_env.clone();
            inner.bwrap_fd_args = None;
            Ok(inner)
        }
        IsolationMode::Bubblewrap(cfg) => {
            for ro_path in &cfg.extra_ro_binds {
                validate_bwrap_ro_bind(ro_path)?;
            }

            let mut args = vec![
                "--die-with-parent".to_owned(),
                "--new-session".to_owned(),
                "--unshare-pid".to_owned(),
                "--unshare-uts".to_owned(),
                "--unshare-ipc".to_owned(),
            ];
            if !cfg.share_net {
                args.push("--unshare-net".to_owned());
            }
            // Emit non-`/tmp/` read-only host binds BEFORE `--proc`, `--dev`, `--tmpfs /tmp`,
            // `/nix/*`, and `--bind <workdir>` so an extra bind can never overmount the sandbox's
            // `/proc`, `/dev`, `/tmp`, Nix mounts, or job workdir.
            for ro_path in cfg
                .extra_ro_binds
                .iter()
                .filter(|path| !path.starts_with("/tmp/"))
            {
                args.extend(["--ro-bind".to_owned(), ro_path.clone(), ro_path.clone()]);
            }
            args.extend([
                "--proc".to_owned(),
                "/proc".to_owned(),
                "--dev".to_owned(),
                "/dev".to_owned(),
                "--tmpfs".to_owned(),
                "/tmp".to_owned(),
            ]);
            // Emit strict `/tmp/*` read-only subpaths (e.g. a runner whose state_dir lives under
            // `/tmp` during tests or ephemeral runs) AFTER `--tmpfs /tmp` so the fresh `/tmp`
            // tmpfs does not shadow them, while still placing them BEFORE Nix mounts and
            // `--bind <workdir>`. Exact `/tmp` is already rejected by `validate_bwrap_ro_bind`.
            for ro_path in cfg
                .extra_ro_binds
                .iter()
                .filter(|path| path.starts_with("/tmp/"))
            {
                args.extend(["--ro-bind".to_owned(), ro_path.clone(), ro_path.clone()]);
            }
            if cfg.bind_nix_store {
                args.extend([
                    "--ro-bind".to_owned(),
                    "/nix/store".to_owned(),
                    "/nix/store".to_owned(),
                ]);
            }
            if cfg.bind_nix_daemon {
                args.extend([
                    "--bind".to_owned(),
                    "/nix/var/nix/daemon-socket".to_owned(),
                    "/nix/var/nix/daemon-socket".to_owned(),
                ]);
            }
            args.extend([
                "--bind".to_owned(),
                workdir.to_owned(),
                workdir.to_owned(),
                "--chdir".to_owned(),
                workdir.to_owned(),
                "--".to_owned(),
            ]);
            args.push(inner.program);
            args.extend(inner.args);

            let fd_args_len = b"--clearenv\0".len()
                + job_env
                    .iter()
                    .map(|(k, v)| b"--setenv\0".len() + k.len() + 1 + v.len() + 1)
                    .sum::<usize>();
            let mut fd_args = Zeroizing::new(Vec::with_capacity(fd_args_len));
            fd_args.extend_from_slice(b"--clearenv\0");
            for (k, v) in job_env {
                fd_args.extend_from_slice(b"--setenv\0");
                fd_args.extend_from_slice(k.as_bytes());
                fd_args.push(0);
                fd_args.extend_from_slice(v.as_bytes());
                fd_args.push(0);
            }

            Ok(CommandSpec {
                program: "bwrap".to_owned(),
                args,
                env: BTreeMap::new(),
                bwrap_fd_args: Some(fd_args),
            })
        }
    }
}

/// Builds the hardened Git fetch environment passing the job bearer credential via `GIT_CONFIG_*`
/// (never on the command line), disabling system/global Git config and terminal prompts, and
/// disabling HTTP redirects so the bearer credential is never forwarded to a third-party host.
///
/// # Errors
/// Returns [`ExecutionError::InvalidCredential`] if `credential` is empty or contains whitespace
/// or control characters (such as `\r`, `\n`, or `\0`).
pub fn build_git_fetch_env(credential: &str) -> Result<BTreeMap<String, String>, ExecutionError> {
    if credential.is_empty() {
        return Err(ExecutionError::InvalidCredential {
            reason: "credential must not be empty",
        });
    }
    if credential
        .chars()
        .any(|c| c.is_whitespace() || c.is_ascii_control() || c.is_control())
    {
        return Err(ExecutionError::InvalidCredential {
            reason: "credential must not contain whitespace or control characters",
        });
    }

    let mut env = BTreeMap::new();
    env.insert("GIT_CONFIG_NOSYSTEM".to_owned(), "1".to_owned());
    env.insert("GIT_CONFIG_GLOBAL".to_owned(), "/dev/null".to_owned());
    env.insert("GIT_TERMINAL_PROMPT".to_owned(), "0".to_owned());
    env.insert("GIT_CONFIG_COUNT".to_owned(), "2".to_owned());
    env.insert("GIT_CONFIG_KEY_0".to_owned(), "http.extraHeader".to_owned());
    env.insert(
        "GIT_CONFIG_VALUE_0".to_owned(),
        format!("Authorization: Bearer {credential}"),
    );
    env.insert(
        "GIT_CONFIG_KEY_1".to_owned(),
        "http.followRedirects".to_owned(),
    );
    env.insert("GIT_CONFIG_VALUE_1".to_owned(), "false".to_owned());
    Ok(env)
}

/// Builds the `git init` argument list for a repository holding `commit`.
///
/// Includes `--object-format=sha256` whenever `commit.object_format() == GitObjectFormat::Sha256`.
#[must_use]
pub fn git_init_args(commit: &CommitId, bare: bool) -> Vec<&'static str> {
    let mut args = vec!["init", "--quiet"];
    if bare {
        args.push("--bare");
    }
    if commit.object_format() == GitObjectFormat::Sha256 {
        args.push("--object-format=sha256");
    }
    args
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::collection::btree_map;
    use proptest::prelude::*;

    use super::*;
    use crate::protocol::{CacheSpec, Trigger};

    fn split_nul_args(bytes: &[u8]) -> Vec<&str> {
        let body = bytes
            .strip_suffix(b"\0")
            .expect("bwrap --args payload must end with a trailing NUL byte");
        body.split(|&b| b == 0)
            .map(|part| std::str::from_utf8(part).expect("bwrap --args token must be valid UTF-8"))
            .collect()
    }

    fn expected_bwrap_fd_args(env: &BTreeMap<String, String>) -> Vec<&str> {
        let mut out = Vec::with_capacity(1 + env.len() * 3);
        out.push("--clearenv");
        for (k, v) in env {
            out.push("--setenv");
            out.push(k.as_str());
            out.push(v.as_str());
        }
        out
    }

    fn make_job(credential: &str, oidc_token: &str, env: BTreeMap<String, String>) -> Job {
        Job {
            id: 1,
            repo: "acme/web".parse().unwrap(),
            remote: "https://app.berrit.dev/git/acme/web".to_owned(),
            fetch: "refs/heads/main".to_owned(),
            credential: Zeroizing::new(credential.to_owned()),
            commit: "0123456789abcdef0123456789abcdef01234567".parse().unwrap(),
            check: "test".to_owned(),
            run: "just check".to_owned(),
            trigger: Trigger::Push,
            timeout: 600,
            change: 1,
            target: "main".to_owned(),
            labels: BTreeSet::new(),
            cache: CacheSpec {
                scope: "acme/web".parse().unwrap(),
                paths: Vec::new(),
            },
            env,
            oidc_token: Zeroizing::new(oidc_token.to_owned()),
        }
    }

    #[test]
    fn repo_env_precedence_matches_berrit_spec() {
        assert_eq!(RepoEnv::detect(true, true, true), RepoEnv::Direnv);
        assert_eq!(RepoEnv::detect(true, false, false), RepoEnv::Direnv);
        assert_eq!(RepoEnv::detect(false, true, true), RepoEnv::Devenv);
        assert_eq!(RepoEnv::detect(false, true, false), RepoEnv::Devenv);
        assert_eq!(RepoEnv::detect(false, false, true), RepoEnv::Flake);
        assert_eq!(RepoEnv::detect(false, false, false), RepoEnv::BareShell);

        assert_eq!(RepoEnv::BareShell.notice(), Some(BARE_SHELL_NOTICE));
        assert_eq!(RepoEnv::Direnv.notice(), None);
        assert_eq!(RepoEnv::Devenv.notice(), None);
        assert_eq!(RepoEnv::Flake.notice(), None);
    }

    #[test]
    fn build_job_env_restricts_job_env_to_berrit_prefix_and_protects_runner_vars() {
        let mut host = BTreeMap::new();
        host.insert("PATH".to_owned(), "/usr/bin:/bin".to_owned());
        host.insert("LD_PRELOAD".to_owned(), "/evil/host.so".to_owned());

        let mut extra = BTreeMap::new();
        extra.insert("HOME".to_owned(), "/work/job-1/home".to_owned());
        extra.insert("TMPDIR".to_owned(), "/work/job-1/tmp".to_owned());
        extra.insert("BERRIT_RUNNER_OWNED".to_owned(), "runner-val".to_owned());
        extra.insert("BERRIT_OIDC_TOKEN".to_owned(), "extra-override".to_owned());
        extra.insert(String::new(), "empty-key".to_owned());
        extra.insert("BAD=KEY".to_owned(), "eq-key".to_owned());
        extra.insert("BAD\0KEY".to_owned(), "nul-key".to_owned());
        extra.insert("BAD_VAL".to_owned(), "has\0nul".to_owned());

        let mut j_env = BTreeMap::new();
        j_env.insert("BERRIT_SERVICE".to_owned(), "api".to_owned());
        j_env.insert("BERRIT_ENVIRONMENT".to_owned(), "production".to_owned());
        j_env.insert("BERRIT_RUNNER_OWNED".to_owned(), "job-clobber".to_owned());
        j_env.insert("BERRIT_OIDC_TOKEN".to_owned(), "job-override".to_owned());
        j_env.insert("BERRIT_".to_owned(), "bare-prefix".to_owned());
        j_env.insert("BERRIT_BAD=KEY".to_owned(), "eq".to_owned());
        j_env.insert("BERRIT_BAD\0KEY".to_owned(), "nul".to_owned());
        j_env.insert("BERRIT_BAD_VAL".to_owned(), "x\0y".to_owned());
        for forbidden in [
            "LD_PRELOAD",
            "PATH",
            "HOME",
            "TMPDIR",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_KEY_0",
            "ENV",
            "BASH_ENV",
        ] {
            j_env.insert(forbidden.to_owned(), "evil".to_owned());
        }

        let job = make_job("berrit_job_secret", "real-oidc-jwt", j_env);
        let out = build_job_env(&host, &extra, &job);

        assert_eq!(out.get("PATH").map(String::as_str), Some("/usr/bin:/bin"));
        assert_eq!(
            out.get("HOME").map(String::as_str),
            Some("/work/job-1/home")
        );
        assert_eq!(
            out.get("TMPDIR").map(String::as_str),
            Some("/work/job-1/tmp")
        );
        assert_eq!(out.get("BERRIT_SERVICE").map(String::as_str), Some("api"));
        assert_eq!(
            out.get("BERRIT_ENVIRONMENT").map(String::as_str),
            Some("production")
        );
        assert_eq!(
            out.get("BERRIT_RUNNER_OWNED").map(String::as_str),
            Some("runner-val")
        );
        assert_eq!(
            out.get("BERRIT_OIDC_TOKEN").map(String::as_str),
            Some("real-oidc-jwt")
        );

        for rejected in [
            "LD_PRELOAD",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_KEY_0",
            "ENV",
            "BASH_ENV",
            "BERRIT_",
            "BERRIT_BAD=KEY",
            "BERRIT_BAD\0KEY",
            "BERRIT_BAD_VAL",
            "",
            "BAD=KEY",
            "BAD\0KEY",
            "BAD_VAL",
        ] {
            assert!(!out.contains_key(rejected), "{rejected:?} must be excluded");
        }
    }

    #[test]
    fn bwrap_command_isolates_env_and_supports_nixos_default() {
        let oidc_token = "eyJ_jwt_secret_token";
        let credential = "berrit_job_secret_cred";
        let mut raw_job_env = BTreeMap::new();
        raw_job_env.insert("BERRIT_SERVICE".to_owned(), "api".to_owned());
        raw_job_env.insert("BERRIT_EMPTY".to_owned(), String::new());
        let mut extra = BTreeMap::new();
        extra.insert("HOME".to_owned(), "/work/home".to_owned());
        let job = make_job(credential, oidc_token, raw_job_env);
        let job_env = build_job_env(&BTreeMap::new(), &extra, &job);

        let cfg = BubblewrapConfig {
            extra_ro_binds: vec!["/etc/ssl".to_owned()],
            ..BubblewrapConfig::default()
        };
        assert!(cfg.share_net);
        let cmd = build_execution_command(
            &IsolationMode::Bubblewrap(cfg),
            RepoEnv::Devenv,
            "/var/lib/berrit/jobs/7",
            "just check && echo 'ok'",
            &job_env,
        )
        .unwrap();
        assert_eq!(cmd.program, "bwrap");
        assert!(cmd.env.is_empty(), "bwrap outer env must be clean");
        assert!(cmd.args.contains(&"--die-with-parent".to_owned()));
        assert!(cmd.args.contains(&"--new-session".to_owned()));
        assert!(cmd.args.contains(&"--unshare-pid".to_owned()));
        assert!(cmd.args.contains(&"--unshare-uts".to_owned()));
        assert!(cmd.args.contains(&"--unshare-ipc".to_owned()));
        assert!(!cmd.args.contains(&"--unshare-net".to_owned()));
        assert!(
            !cmd.args
                .iter()
                .any(|a| a == "--clearenv" || a == "--setenv"),
            "bwrap argv must never contain --clearenv or --setenv"
        );
        assert!(
            cmd.args
                .iter()
                .all(|a| !a.contains(oidc_token) && !a.contains(credential)),
            "bwrap argv must never contain oidc_token or credential"
        );

        let sep = cmd.args.iter().position(|a| a == "--").unwrap();
        assert_eq!(
            &cmd.args[sep - 2..sep],
            &["--chdir", "/var/lib/berrit/jobs/7"]
        );
        assert_eq!(
            &cmd.args[sep + 1..],
            &[
                "devenv",
                "shell",
                "--",
                "sh",
                "-c",
                "just check && echo 'ok'"
            ]
        );

        let fd_args = cmd
            .bwrap_fd_args
            .as_deref()
            .expect("bwrap_fd_args must be populated for Bubblewrap");
        assert_eq!(
            split_nul_args(fd_args),
            vec![
                "--clearenv",
                "--setenv",
                "BERRIT_EMPTY",
                "",
                "--setenv",
                "BERRIT_OIDC_TOKEN",
                oidc_token,
                "--setenv",
                "BERRIT_SERVICE",
                "api",
                "--setenv",
                "HOME",
                "/work/home",
            ]
        );
    }

    #[test]
    fn bwrap_empty_env_optional_flags_and_process_group_isolation() {
        let oidc_token = "eyJ_jwt_secret_token";
        let credential = "berrit_job_secret_cred";
        let mut raw_job_env = BTreeMap::new();
        raw_job_env.insert("BERRIT_SERVICE".to_owned(), "api".to_owned());
        let job = make_job(credential, oidc_token, raw_job_env);
        let job_env = build_job_env(&BTreeMap::new(), &BTreeMap::new(), &job);

        // Empty job_env still emits `--clearenv\0` via bwrap_fd_args.
        let empty_env_cmd = build_execution_command(
            &IsolationMode::Bubblewrap(BubblewrapConfig::default()),
            RepoEnv::BareShell,
            "/tmp/job",
            "true",
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(
            split_nul_args(empty_env_cmd.bwrap_fd_args.as_deref().unwrap()),
            vec!["--clearenv"]
        );

        let direct = build_execution_command(
            &IsolationMode::ProcessGroup,
            RepoEnv::BareShell,
            "/var/lib/berrit/jobs/7",
            "echo hi",
            &job_env,
        )
        .unwrap();
        assert_eq!(direct.env, job_env);
        assert!(direct.bwrap_fd_args.is_none());
        assert!(
            direct
                .args
                .iter()
                .all(|a| !a.contains(oidc_token) && !a.contains(credential)),
            "ProcessGroup argv must never contain oidc_token or credential"
        );

        let no_net = BubblewrapConfig {
            share_net: false,
            bind_nix_store: false,
            bind_nix_daemon: false,
            extra_ro_binds: Vec::new(),
        };
        let cmd_no_net = build_execution_command(
            &IsolationMode::Bubblewrap(no_net),
            RepoEnv::Flake,
            "/tmp/job",
            "cargo test",
            &job_env,
        )
        .unwrap();
        assert!(cmd_no_net.args.contains(&"--unshare-net".to_owned()));
        assert!(!cmd_no_net.args.contains(&"/nix/store".to_owned()));
        assert!(
            !cmd_no_net
                .args
                .contains(&"/nix/var/nix/daemon-socket".to_owned())
        );
        assert!(cmd_no_net.env.is_empty());
        assert!(
            !cmd_no_net
                .args
                .iter()
                .any(|a| a == "--clearenv" || a == "--setenv")
        );
        assert_eq!(
            split_nul_args(cmd_no_net.bwrap_fd_args.as_deref().unwrap()),
            expected_bwrap_fd_args(&job_env)
        );
    }

    #[test]
    fn bwrap_nixos_default_mounts_standard_system_paths() {
        let mut job_env = BTreeMap::new();
        job_env.insert("BERRIT_OIDC_TOKEN".to_owned(), "jwt-token".to_owned());

        let nixos = BubblewrapConfig::nixos_default();
        assert!(nixos.bind_nix_store);
        assert!(nixos.bind_nix_daemon);
        assert!(nixos.share_net);
        assert!(nixos.extra_ro_binds.iter().any(|p| p == "/etc/ssl"));
        assert!(
            nixos
                .extra_ro_binds
                .iter()
                .any(|p| p == "/run/current-system/sw")
        );
        let nixos_cmd = build_execution_command(
            &IsolationMode::Bubblewrap(nixos),
            RepoEnv::Flake,
            "/tmp/job",
            "cargo test",
            &job_env,
        )
        .unwrap();
        assert!(nixos_cmd.args.contains(&"/etc/ssl".to_owned()));
        assert!(nixos_cmd.env.is_empty());
        assert!(
            !nixos_cmd
                .args
                .iter()
                .any(|a| a == "--clearenv" || a == "--setenv")
        );
        assert!(nixos_cmd.args.iter().all(|a| !a.contains("jwt-token")));
        assert_eq!(
            split_nul_args(nixos_cmd.bwrap_fd_args.as_deref().unwrap()),
            expected_bwrap_fd_args(&job_env)
        );
    }

    #[test]
    fn command_spec_debug_redacts_secrets_and_fd_args() {
        let oidc_token = "eyJ_super_secret_oidc_token_12345";
        let credential = "berrit_job_secret_98765";
        let mut raw_job_env = BTreeMap::new();
        raw_job_env.insert("BERRIT_SERVICE".to_owned(), "api".to_owned());
        let mut extra = BTreeMap::new();
        extra.insert("HOME".to_owned(), "/work/home".to_owned());
        let job = make_job(credential, oidc_token, raw_job_env);
        let job_env = build_job_env(&BTreeMap::new(), &extra, &job);

        let direct = build_execution_command(
            &IsolationMode::ProcessGroup,
            RepoEnv::BareShell,
            "/work/job",
            "cargo test",
            &job_env,
        )
        .unwrap();
        let direct_dbg = format!("{direct:?}");
        let direct_pretty = format!("{direct:#?}");
        assert!(!direct_dbg.contains(oidc_token));
        assert!(!direct_pretty.contains(oidc_token));
        assert!(!direct_dbg.contains(credential));
        assert!(direct_dbg.contains("\"BERRIT_OIDC_TOKEN\": \"<redacted>\""));
        assert!(direct_dbg.contains("\"BERRIT_SERVICE\": \"api\""));
        assert!(direct_dbg.contains("\"HOME\": \"/work/home\""));
        assert!(direct_dbg.contains("bwrap_fd_args: None"));

        let bwrap = build_execution_command(
            &IsolationMode::Bubblewrap(BubblewrapConfig::default()),
            RepoEnv::Devenv,
            "/work/job",
            "cargo test",
            &job_env,
        )
        .unwrap();
        let bwrap_dbg = format!("{bwrap:?}");
        let bwrap_pretty = format!("{bwrap:#?}");
        assert!(!bwrap_dbg.contains(oidc_token));
        assert!(!bwrap_pretty.contains(oidc_token));
        assert!(!bwrap_dbg.contains(credential));
        assert!(!bwrap_dbg.contains("--clearenv"));
        assert!(!bwrap_dbg.contains("--setenv"));
        assert!(bwrap_dbg.contains("env: {}"));
        assert!(bwrap_dbg.contains("bwrap_fd_args: Some(\"<redacted>\")"));
    }

    #[test]
    fn build_execution_command_rejects_invalid_paths_and_env_entries() {
        let mut job_env = BTreeMap::new();
        job_env.insert("BERRIT_OIDC_TOKEN".to_owned(), "jwt-token".to_owned());

        for bad_path in [
            "",
            "relative/dir",
            "/",
            "//",
            "///",
            "/.",
            "/a/./b",
            "/a//b",
            "/tmp/",
            "/tmp/../etc",
            "/tmp/job\0bad",
            "..",
        ] {
            assert!(
                matches!(
                    build_execution_command(
                        &IsolationMode::ProcessGroup,
                        RepoEnv::BareShell,
                        bad_path,
                        "true",
                        &job_env,
                    ),
                    Err(ExecutionError::InvalidPath { .. })
                ),
                "workdir {bad_path:?} should be rejected"
            );
            assert!(
                matches!(
                    build_execution_command(
                        &IsolationMode::Bubblewrap(BubblewrapConfig {
                            extra_ro_binds: vec![bad_path.to_owned()],
                            ..BubblewrapConfig::default()
                        }),
                        RepoEnv::BareShell,
                        "/tmp/job",
                        "true",
                        &job_env,
                    ),
                    Err(ExecutionError::InvalidPath { .. })
                ),
                "ro-bind {bad_path:?} should be rejected"
            );
        }

        for (bad_k, bad_v) in [("", "v"), ("A=B", "v"), ("A\0B", "v"), ("OK", "v\0bad")] {
            let mut bad_env = BTreeMap::new();
            bad_env.insert(bad_k.to_owned(), bad_v.to_owned());
            assert!(matches!(
                build_execution_command(
                    &IsolationMode::Bubblewrap(BubblewrapConfig::default()),
                    RepoEnv::BareShell,
                    "/tmp/job",
                    "true",
                    &bad_env,
                ),
                Err(ExecutionError::InvalidEnvEntry { .. })
            ));
        }
    }

    #[test]
    fn bwrap_rejects_reserved_mounts_and_allows_safe_subpaths() {
        let mut job_env = BTreeMap::new();
        job_env.insert("BERRIT_OIDC_TOKEN".to_owned(), "jwt-token".to_owned());

        for reserved_bind in [
            "/",
            "/proc",
            "/proc/self",
            "/proc/1/environ",
            "/dev",
            "/dev/null",
            "/dev/shm",
            "/tmp",
        ] {
            assert!(
                matches!(
                    build_execution_command(
                        &IsolationMode::Bubblewrap(BubblewrapConfig {
                            extra_ro_binds: vec![reserved_bind.to_owned()],
                            ..BubblewrapConfig::default()
                        }),
                        RepoEnv::BareShell,
                        "/tmp/job",
                        "true",
                        &job_env,
                    ),
                    Err(ExecutionError::InvalidPath { .. })
                ),
                "reserved ro-bind {reserved_bind:?} should be rejected"
            );
        }

        // Prefix lookalikes, hidden path segments, and strict `/tmp/*` subpaths are allowed.
        for allowed_bind in [
            "/procfs",
            "/device",
            "/tmpfs",
            "/tmp/runner-state/git/acme/web/objects",
            "/var/lib/berrit/.hidden",
        ] {
            assert!(
                build_execution_command(
                    &IsolationMode::Bubblewrap(BubblewrapConfig {
                        extra_ro_binds: vec![allowed_bind.to_owned()],
                        ..BubblewrapConfig::default()
                    }),
                    RepoEnv::BareShell,
                    "/var/lib/berrit/.work",
                    "true",
                    &job_env,
                )
                .is_ok(),
                "valid ro-bind {allowed_bind:?} should be accepted"
            );
        }
    }

    fn find_pair(args: &[String], flag: &str, value: &str) -> Option<usize> {
        args.windows(2)
            .position(|pair| pair[0] == flag && pair[1] == value)
    }

    fn find_triple(args: &[String], flag: &str, src: &str, dst: &str) -> Option<usize> {
        args.windows(3)
            .position(|triple| triple[0] == flag && triple[1] == src && triple[2] == dst)
    }

    #[test]
    fn bwrap_mount_ordering_protects_sandbox_mounts_and_workdir() {
        let mut job_env = BTreeMap::new();
        job_env.insert("BERRIT_OIDC_TOKEN".to_owned(), "jwt-token".to_owned());

        let workdir = "/var/lib/berrit/work/job-42";
        let tmp_objects = "/tmp/runner-state/git/acme/web/objects";
        let cfg = BubblewrapConfig {
            bind_nix_store: true,
            bind_nix_daemon: true,
            extra_ro_binds: vec![
                "/etc/ssl".to_owned(),
                "/nix".to_owned(),
                tmp_objects.to_owned(),
                "/bin".to_owned(),
            ],
            share_net: true,
        };
        let cmd = build_execution_command(
            &IsolationMode::Bubblewrap(cfg),
            RepoEnv::BareShell,
            workdir,
            "true",
            &job_env,
        )
        .unwrap();

        let sep = cmd.args.iter().position(|a| a == "--").unwrap();
        let bwrap_args = &cmd.args[..sep];

        let etc_idx = find_triple(bwrap_args, "--ro-bind", "/etc/ssl", "/etc/ssl").unwrap();
        let nix_idx = find_triple(bwrap_args, "--ro-bind", "/nix", "/nix").unwrap();
        let bin_idx = find_triple(bwrap_args, "--ro-bind", "/bin", "/bin").unwrap();
        let proc_idx = find_pair(bwrap_args, "--proc", "/proc").unwrap();
        let dev_idx = find_pair(bwrap_args, "--dev", "/dev").unwrap();
        let tmp_idx = find_pair(bwrap_args, "--tmpfs", "/tmp").unwrap();
        let tmp_obj_idx = find_triple(bwrap_args, "--ro-bind", tmp_objects, tmp_objects).unwrap();
        let nix_store_idx =
            find_triple(bwrap_args, "--ro-bind", "/nix/store", "/nix/store").unwrap();
        let nix_daemon_idx = find_triple(
            bwrap_args,
            "--bind",
            "/nix/var/nix/daemon-socket",
            "/nix/var/nix/daemon-socket",
        )
        .unwrap();
        let workdir_bind_idx = find_triple(bwrap_args, "--bind", workdir, workdir).unwrap();
        let chdir_idx = find_pair(bwrap_args, "--chdir", workdir).unwrap();

        assert!(etc_idx < nix_idx && nix_idx < bin_idx);
        assert!(bin_idx < proc_idx);
        assert!(proc_idx < dev_idx && dev_idx < tmp_idx);
        assert!(tmp_idx < tmp_obj_idx);
        assert!(tmp_obj_idx < nix_store_idx);
        assert!(nix_store_idx < nix_daemon_idx);
        assert!(nix_daemon_idx < workdir_bind_idx);
        assert!(workdir_bind_idx < chdir_idx);
    }

    #[test]
    fn git_fetch_env_hardens_config_and_rejects_invalid_credentials() {
        let env = build_git_fetch_env("berrit_job_tok").unwrap();
        assert_eq!(
            env.get("GIT_CONFIG_NOSYSTEM").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            env.get("GIT_CONFIG_GLOBAL").map(String::as_str),
            Some("/dev/null")
        );
        assert_eq!(
            env.get("GIT_TERMINAL_PROMPT").map(String::as_str),
            Some("0")
        );
        assert_eq!(env.get("GIT_CONFIG_COUNT").map(String::as_str), Some("2"));
        assert_eq!(
            env.get("GIT_CONFIG_KEY_0").map(String::as_str),
            Some("http.extraHeader")
        );
        assert_eq!(
            env.get("GIT_CONFIG_VALUE_0").map(String::as_str),
            Some("Authorization: Bearer berrit_job_tok")
        );
        assert_eq!(
            env.get("GIT_CONFIG_KEY_1").map(String::as_str),
            Some("http.followRedirects")
        );
        assert_eq!(
            env.get("GIT_CONFIG_VALUE_1").map(String::as_str),
            Some("false")
        );

        for bad in [
            "",
            "tok with space",
            "tok\r\nX-Injected: 1",
            "tok\nline",
            "tok\r",
            "tok\0nul",
            "tok\tTab",
            "tok\x1fctl",
            "tok\x7fdel",
        ] {
            assert!(
                matches!(
                    build_git_fetch_env(bad),
                    Err(ExecutionError::InvalidCredential { .. })
                ),
                "credential {bad:?} should be rejected"
            );
        }

        let sha1: CommitId = "0123456789abcdef0123456789abcdef01234567".parse().unwrap();
        let sha256: CommitId = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            .parse()
            .unwrap();
        assert_eq!(
            git_init_args(&sha1, true),
            vec!["init", "--quiet", "--bare"]
        );
        assert_eq!(git_init_args(&sha1, false), vec!["init", "--quiet"]);
        assert_eq!(
            git_init_args(&sha256, true),
            vec!["init", "--quiet", "--bare", "--object-format=sha256"]
        );
        assert_eq!(
            git_init_args(&sha256, false),
            vec!["init", "--quiet", "--object-format=sha256"]
        );
    }

    proptest! {
        #[test]
        fn build_job_env_scrubs_host_secrets_restricts_job_env_and_protects_oidc_token(
            host_secret in "[A-Za-z0-9_]{8,32}",
            path_val in "[/a-z0-9:]{4,24}",
            job_env in btree_map("[A-Z_]{3,20}", "[a-z0-9_]{1,16}", 0..8),
            override_attempt in "[a-z0-9]{4,16}",
            oidc_token in "eyJ[A-Za-z0-9._-]{12,40}",
            credential in "berrit_job_[A-Za-z0-9_-]{16,32}",
        ) {
            let mut host = BTreeMap::new();
            host.insert("PATH".to_owned(), path_val.clone());
            host.insert("AWS_SECRET_ACCESS_KEY".to_owned(), host_secret.clone());
            host.insert("BERRIT_SESSION".to_owned(), host_secret.clone());
            host.insert("BERRIT_OIDC_TOKEN".to_owned(), override_attempt.clone());
            host.insert("GIT_CONFIG_VALUE_0".to_owned(), format!("Authorization: Bearer {credential}"));

            let mut extra = BTreeMap::new();
            extra.insert("HOME".to_owned(), "/work/job".to_owned());
            extra.insert("TMPDIR".to_owned(), "/work/tmp".to_owned());
            extra.insert("BERRIT_OIDC_TOKEN".to_owned(), override_attempt.clone());

            let mut j_env = job_env;
            j_env.insert("BERRIT_OIDC_TOKEN".to_owned(), override_attempt.clone());
            j_env.insert("LD_PRELOAD".to_owned(), "/tmp/evil.so".to_owned());
            j_env.insert("HOME".to_owned(), "/evil/home".to_owned());
            j_env.insert("PATH".to_owned(), "/evil/bin".to_owned());
            j_env.insert("BERRIT_SERVICE".to_owned(), "web".to_owned());
            let job = make_job(&credential, &oidc_token, j_env);

            let out = build_job_env(&host, &extra, &job);
            prop_assert_eq!(out.get("PATH").map(String::as_str), Some(path_val.as_str()));
            prop_assert_eq!(out.get("HOME").map(String::as_str), Some("/work/job"));
            prop_assert_eq!(out.get("TMPDIR").map(String::as_str), Some("/work/tmp"));
            prop_assert_eq!(out.get("BERRIT_SERVICE").map(String::as_str), Some("web"));
            prop_assert!(!out.contains_key("LD_PRELOAD"));
            prop_assert!(!out.contains_key("AWS_SECRET_ACCESS_KEY"));
            prop_assert!(!out.contains_key("BERRIT_SESSION"));
            prop_assert!(!out.contains_key("GIT_CONFIG_VALUE_0"));
            prop_assert_eq!(out.get("BERRIT_OIDC_TOKEN").map(String::as_str), Some(oidc_token.as_str()));
            prop_assert!(out.values().all(|v| v != &credential));
            for k in out.keys() {
                let allowed = BASE_ENV_ALLOWLIST.contains(&k.as_str())
                    || extra.contains_key(k)
                    || k == "BERRIT_OIDC_TOKEN"
                    || (k.starts_with("BERRIT_") && k.len() > "BERRIT_".len());
                prop_assert!(allowed, "unexpected env key {:?}", k);
            }
        }

        #[test]
        fn repo_env_detect_and_command_preserve_arbitrary_run_command(
            has_envrc in any::<bool>(),
            has_devenv in any::<bool>(),
            has_flake in any::<bool>(),
            run_cmd in ".{1,60}",
            share_net in any::<bool>(),
            oidc_token in "eyJ[A-Za-z0-9._-]{16,40}",
            credential in "berrit_job_[A-Za-z0-9_-]{16,32}",
            extra_vars in btree_map("BERRIT_[A-Z0-9_]{1,12}", "[a-z0-9_]{0,16}", 0..6),
        ) {
            prop_assume!(
                !run_cmd.contains(&oidc_token)
                    && !run_cmd.contains(&credential)
                    && run_cmd != "--clearenv"
                    && run_cmd != "--setenv"
            );

            let env = detect_repo_env(RepoRootFiles {
                has_envrc,
                has_devenv_nix: has_devenv,
                has_flake_nix: has_flake,
            });
            if has_envrc {
                prop_assert_eq!(env, RepoEnv::Direnv);
            } else if has_devenv {
                prop_assert_eq!(env, RepoEnv::Devenv);
            } else if has_flake {
                prop_assert_eq!(env, RepoEnv::Flake);
            } else {
                prop_assert_eq!(env, RepoEnv::BareShell);
            }

            let mut host = BTreeMap::new();
            host.insert("PATH".to_owned(), "/usr/bin:/bin".to_owned());
            let mut extra = BTreeMap::new();
            extra.insert("HOME".to_owned(), "/work/home".to_owned());
            let job = make_job(&credential, &oidc_token, extra_vars);
            let job_env = build_job_env(&host, &extra, &job);

            let direct = build_execution_command(
                &IsolationMode::ProcessGroup,
                env,
                "/work",
                &run_cmd,
                &job_env,
            )
            .unwrap();
            prop_assert_eq!(direct.args.last().map(String::as_str), Some(run_cmd.as_str()));
            prop_assert_eq!(&direct.env, &job_env);
            prop_assert!(direct.bwrap_fd_args.is_none());
            prop_assert!(
                direct
                    .args
                    .iter()
                    .all(|a| !a.contains(&oidc_token) && !a.contains(&credential))
            );
            let direct_dbg = format!("{direct:?}");
            prop_assert!(!direct_dbg.contains(&oidc_token));
            prop_assert!(!direct_dbg.contains(&credential));
            prop_assert!(direct_dbg.contains("\"BERRIT_OIDC_TOKEN\": \"<redacted>\""));
            prop_assert!(direct_dbg.contains("bwrap_fd_args: None"));

            let bwrap = build_execution_command(
                &IsolationMode::Bubblewrap(BubblewrapConfig {
                    share_net,
                    ..BubblewrapConfig::default()
                }),
                env,
                "/work",
                &run_cmd,
                &job_env,
            )
            .unwrap();
            prop_assert_eq!(&bwrap.program, "bwrap");
            prop_assert!(bwrap.env.is_empty());
            prop_assert!(!bwrap.args.iter().any(|a| a == "--clearenv" || a == "--setenv"));
            prop_assert!(
                bwrap
                    .args
                    .iter()
                    .all(|a| !a.contains(&oidc_token) && !a.contains(&credential))
            );
            prop_assert_eq!(bwrap.args.last().map(String::as_str), Some(run_cmd.as_str()));
            prop_assert_eq!(bwrap.args.contains(&"--unshare-net".to_owned()), !share_net);
            let fd_args = bwrap.bwrap_fd_args.as_deref().unwrap();
            prop_assert_eq!(split_nul_args(fd_args), expected_bwrap_fd_args(&job_env));
            let bwrap_dbg = format!("{bwrap:?}");
            prop_assert!(!bwrap_dbg.contains(&oidc_token));
            prop_assert!(!bwrap_dbg.contains(&credential));
            prop_assert!(bwrap_dbg.contains("bwrap_fd_args: Some(\"<redacted>\")"));
        }

        #[test]
        fn bwrap_path_validation_and_mount_ordering_invariants(
            workdir in prop_oneof![
                Just("/".to_owned()),
                Just("/.".to_owned()),
                Just("///".to_owned()),
                Just("/a//b".to_owned()),
                Just("/a/./b".to_owned()),
                Just("/a/../b".to_owned()),
                Just("/tmp/".to_owned()),
                Just("relative/work".to_owned()),
                "/[a-z0-9_.-]{1,8}(/[a-z0-9_.-]{1,8}){0,3}",
            ],
            extra_ro_binds in prop::collection::vec(
                prop_oneof![
                    Just("/".to_owned()),
                    Just("/.".to_owned()),
                    Just("///".to_owned()),
                    Just("/proc".to_owned()),
                    Just("/proc/self".to_owned()),
                    Just("/dev".to_owned()),
                    Just("/dev/null".to_owned()),
                    Just("/tmp".to_owned()),
                    Just("/tmp/".to_owned()),
                    Just("/tmp/state/objects".to_owned()),
                    Just("/etc/ssl".to_owned()),
                    Just("/nix".to_owned()),
                    "/[a-z0-9_.-]{1,8}(/[a-z0-9_.-]{1,8}){0,3}",
                ],
                0..6,
            ),
        ) {
            let is_valid_abs = |p: &str| {
                !p.is_empty()
                    && !p.contains('\0')
                    && p.strip_prefix('/').is_some_and(|rest| {
                        !rest.is_empty()
                            && rest.split('/').all(|seg| !matches!(seg, "" | "." | ".."))
                    })
            };
            let is_valid_ro = |p: &str| {
                is_valid_abs(p)
                    && p != "/proc"
                    && !p.starts_with("/proc/")
                    && p != "/dev"
                    && !p.starts_with("/dev/")
                    && p != "/tmp"
            };

            let expected_ok =
                is_valid_abs(&workdir) && extra_ro_binds.iter().all(|p| is_valid_ro(p));
            let res = build_execution_command(
                &IsolationMode::Bubblewrap(BubblewrapConfig {
                    extra_ro_binds: extra_ro_binds.clone(),
                    ..BubblewrapConfig::default()
                }),
                RepoEnv::BareShell,
                &workdir,
                "true",
                &BTreeMap::new(),
            );

            match res {
                Ok(cmd) => {
                    prop_assert!(expected_ok, "accepted invalid workdir={workdir:?} binds={extra_ro_binds:?}");
                    let sep = cmd.args.iter().position(|a| a == "--").unwrap();
                    let bwrap_args = &cmd.args[..sep];
                    let proc_idx = find_pair(bwrap_args, "--proc", "/proc").unwrap();
                    let dev_idx = find_pair(bwrap_args, "--dev", "/dev").unwrap();
                    let tmp_idx = find_pair(bwrap_args, "--tmpfs", "/tmp").unwrap();
                    let nix_store_idx = bwrap_args
                        .windows(3)
                        .rposition(|w| {
                            w[0] == "--ro-bind" && w[1] == "/nix/store" && w[2] == "/nix/store"
                        })
                        .unwrap();
                    let workdir_idx = bwrap_args
                        .windows(3)
                        .rposition(|w| w[0] == "--bind" && w[1] == workdir && w[2] == workdir)
                        .unwrap();

                    prop_assert!(proc_idx < dev_idx && dev_idx < tmp_idx);
                    prop_assert!(tmp_idx < nix_store_idx && nix_store_idx < workdir_idx);
                    for ro in &extra_ro_binds {
                        if ro.starts_with("/tmp/") {
                            let idx = find_triple(bwrap_args, "--ro-bind", ro, ro).unwrap();
                            prop_assert!(tmp_idx < idx && idx < nix_store_idx);
                        } else {
                            let idx = find_triple(bwrap_args, "--ro-bind", ro, ro).unwrap();
                            prop_assert!(idx < proc_idx);
                        }
                    }
                }
                Err(ExecutionError::InvalidPath { .. }) => {
                    prop_assert!(!expected_ok, "rejected valid workdir={workdir:?} binds={extra_ro_binds:?}");
                }
                Err(other) => prop_assert!(false, "unexpected error: {other:?}"),
            }
        }
    }
}
