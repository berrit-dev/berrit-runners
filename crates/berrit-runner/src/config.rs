//! Configuration schema, TOML loading, CLI/environment merging, and startup validation.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use berrit_runner_core::cache::STALE_CACHE_SECS;
use berrit_runner_core::crypto::{CryptoError, RunnerKeypair};
use berrit_runner_core::execution::{
    BubblewrapConfig, ExecutionError, IsolationMode, NIXOS_DEFAULT_RO_BINDS, validate_bwrap_ro_bind,
};
use berrit_runner_core::protocol::{
    Capacity, DEFAULT_HEARTBEAT_SECS, MAX_POLL_TIMEOUT_SECS, ServerUrl,
};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Default maximum disk space used by cached scopes (50 GiB).
pub const DEFAULT_CACHE_MAX_BYTES: u64 = 50 * 1024 * 1024 * 1024;

/// Default graceful shutdown timeout waiting for active jobs before force-killing (30 s).
pub const DEFAULT_SHUTDOWN_GRACE_SECS: u64 = 30;

/// Minimum allowed heartbeat interval in seconds.
pub const MIN_HEARTBEAT_SECS: u64 = 1;

/// Maximum allowed heartbeat interval in seconds (well below Berrit's 120 s silent timeout).
pub const MAX_HEARTBEAT_SECS: u64 = 30;

/// Structured log output format for `tracing-subscriber`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Pretty,
    Json,
    Compact,
}

impl fmt::Display for LogFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Pretty => "pretty",
            Self::Json => "json",
            Self::Compact => "compact",
        })
    }
}

/// Configured isolation backend selector.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum IsolationModeKind {
    #[default]
    ProcessGroup,
    Bubblewrap,
}

impl fmt::Display for IsolationModeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ProcessGroup => "process-group",
            Self::Bubblewrap => "bubblewrap",
        })
    }
}

impl FromStr for IsolationModeKind {
    type Err = ConfigError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "process-group" => Ok(Self::ProcessGroup),
            "bubblewrap" => Ok(Self::Bubblewrap),
            other => Err(ConfigError::InvalidIsolationMode {
                value: other.to_owned(),
            }),
        }
    }
}

/// Bubblewrap sandbox configuration loaded from TOML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)]
pub struct BubblewrapSettings {
    #[serde(default = "default_true")]
    pub bind_nix_store: bool,
    #[serde(default = "default_true")]
    pub bind_nix_daemon: bool,
    #[serde(default = "default_true")]
    pub share_net: bool,
    #[serde(default = "default_true")]
    pub use_nixos_defaults: bool,
    #[serde(default)]
    pub extra_ro_binds: Vec<String>,
}

const fn default_true() -> bool {
    true
}

impl Default for BubblewrapSettings {
    fn default() -> Self {
        Self {
            bind_nix_store: true,
            bind_nix_daemon: true,
            share_net: true,
            use_nixos_defaults: true,
            extra_ro_binds: Vec::new(),
        }
    }
}

impl BubblewrapSettings {
    /// Converts settings into [`berrit_runner_core::execution::BubblewrapConfig`].
    ///
    /// When `filter_missing_defaults` is `true`, built-in [`NIXOS_DEFAULT_RO_BINDS`] entries,
    /// `/nix/store`, and `/nix/var/nix/daemon-socket` that do not exist on this host are omitted
    /// so `--isolation bubblewrap` degrades gracefully on minimal, single-user Nix, or non-NixOS
    /// hosts, while explicitly configured `extra_ro_binds` are always preserved.
    #[must_use]
    pub fn to_core_config(&self, filter_missing_defaults: bool) -> BubblewrapConfig {
        self.to_core_config_with_exists(filter_missing_defaults, Path::exists)
    }

    fn to_core_config_with_exists(
        &self,
        filter_missing_defaults: bool,
        path_exists: impl Fn(&Path) -> bool,
    ) -> BubblewrapConfig {
        let mut seen = BTreeSet::new();
        let mut extra_ro_binds = Vec::new();

        if self.use_nixos_defaults {
            for &path in NIXOS_DEFAULT_RO_BINDS {
                if (!filter_missing_defaults || path_exists(Path::new(path)))
                    && seen.insert(path.to_owned())
                {
                    extra_ro_binds.push(path.to_owned());
                }
            }
        }

        for path in &self.extra_ro_binds {
            if seen.insert(path.clone()) {
                extra_ro_binds.push(path.clone());
            }
        }

        let bind_nix_store = self.bind_nix_store
            && (!filter_missing_defaults || path_exists(Path::new("/nix/store")));
        let bind_nix_daemon = self.bind_nix_daemon
            && (!filter_missing_defaults || path_exists(Path::new("/nix/var/nix/daemon-socket")));

        BubblewrapConfig {
            bind_nix_store,
            bind_nix_daemon,
            extra_ro_binds,
            git_objects_ro_bind: None,
            share_net: self.share_net,
        }
    }
}

/// Isolation configuration section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IsolationSettings {
    #[serde(default)]
    pub mode: IsolationModeKind,
    #[serde(default)]
    pub bubblewrap: BubblewrapSettings,
}

impl IsolationSettings {
    /// Converts these settings into [`IsolationMode`] ready for `build_execution_command`.
    #[must_use]
    pub fn to_core_mode(&self, filter_missing_defaults: bool) -> IsolationMode {
        match self.mode {
            IsolationModeKind::ProcessGroup => IsolationMode::ProcessGroup,
            IsolationModeKind::Bubblewrap => {
                IsolationMode::Bubblewrap(self.bubblewrap.to_core_config(filter_missing_defaults))
            }
        }
    }
}

/// Errors produced while loading or validating runner configuration.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    ReadConfig {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse TOML config {path}: {source}")]
    ParseConfig {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    #[error("missing required configuration field `{field}`")]
    MissingField { field: &'static str },
    #[error("specify exactly one of `runner_id` or `runner_id_file`, not both")]
    ConflictingRunnerId,
    #[error("specify one of `runner_id` or `runner_id_file`")]
    MissingRunnerId,
    #[error("failed to read runner_id_file {path}: {source}")]
    ReadRunnerIdFile {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid UUID in runner_id_file {path}: {source}")]
    InvalidRunnerIdFile {
        path: PathBuf,
        #[source]
        source: uuid::Error,
    },
    #[error("ephemeral runner requires capacity = 1 (got {capacity})")]
    EphemeralCapacityInvalid { capacity: u8 },
    #[error("heartbeat_secs must be in {MIN_HEARTBEAT_SECS}..={MAX_HEARTBEAT_SECS} (got {value})")]
    InvalidHeartbeatSecs { value: u64 },
    #[error("poll_timeout_secs must be in 0..={MAX_POLL_TIMEOUT_SECS} (got {value})")]
    InvalidPollTimeoutSecs { value: u64 },
    #[error("cache_max_age_secs must be non-negative (got {value})")]
    InvalidCacheMaxAgeSecs { value: i64 },
    #[error("invalid isolation mode {value:?}: expected `process-group` or `bubblewrap`")]
    InvalidIsolationMode { value: String },
    #[error("invalid bubblewrap extra_ro_binds path {path:?}: {reason}")]
    InvalidBindPath { path: String, reason: &'static str },
    #[error("failed to resolve current working directory: {0}")]
    CurrentDir(#[source] std::io::Error),
    #[error("failed to read key file {path}: {source}")]
    ReadKeyFile {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to load runner keypair: {0}")]
    InvalidKeypair(#[from] CryptoError),
}

/// Raw TOML configuration file structure (all fields optional so CLI/env may supply them).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    pub server_url: Option<ServerUrl>,
    pub runner_id: Option<Uuid>,
    pub runner_id_file: Option<PathBuf>,
    pub ml_dsa_key_file: Option<PathBuf>,
    pub ed25519_key_file: Option<PathBuf>,
    pub state_dir: Option<PathBuf>,
    pub capacity: Option<Capacity>,
    pub ephemeral: Option<bool>,
    pub heartbeat_secs: Option<u64>,
    pub poll_timeout_secs: Option<u64>,
    pub cache_max_bytes: Option<u64>,
    pub cache_max_age_secs: Option<i64>,
    pub unregister_on_shutdown: Option<bool>,
    pub shutdown_grace_secs: Option<u64>,
    pub log_format: Option<LogFormat>,
    pub isolation: Option<IsolationSettings>,
}

impl FileConfig {
    /// Parses a TOML configuration file from disk.
    ///
    /// # Errors
    /// Returns [`ConfigError::ReadConfig`] or [`ConfigError::ParseConfig`].
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let raw = fs::read_to_string(path).map_err(|source| ConfigError::ReadConfig {
            path: path.to_path_buf(),
            source,
        })?;
        toml::from_str(&raw).map_err(|source| ConfigError::ParseConfig {
            path: path.to_path_buf(),
            source,
        })
    }
}

/// CLI and environment variable overrides applied on top of [`FileConfig`].
#[derive(Debug, Clone, Default)]
pub struct ConfigOverrides {
    pub server_url: Option<ServerUrl>,
    pub runner_id: Option<Uuid>,
    pub runner_id_file: Option<PathBuf>,
    pub ml_dsa_key_file: Option<PathBuf>,
    pub ed25519_key_file: Option<PathBuf>,
    pub state_dir: Option<PathBuf>,
    pub capacity: Option<Capacity>,
    pub ephemeral: Option<bool>,
    pub heartbeat_secs: Option<u64>,
    pub poll_timeout_secs: Option<u64>,
    pub cache_max_bytes: Option<u64>,
    pub cache_max_age_secs: Option<i64>,
    pub isolation: Option<IsolationModeKind>,
    pub unregister_on_shutdown: Option<bool>,
    pub shutdown_grace_secs: Option<u64>,
    pub log_format: Option<LogFormat>,
}

/// Fully validated, ready-to-run daemon configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerConfig {
    pub server_url: ServerUrl,
    pub runner_id: Uuid,
    pub ml_dsa_key_file: PathBuf,
    pub ed25519_key_file: PathBuf,
    pub state_dir: PathBuf,
    pub capacity: Capacity,
    pub ephemeral: bool,
    pub heartbeat_secs: u64,
    pub poll_timeout_secs: u64,
    pub cache_max_bytes: u64,
    pub cache_max_age_secs: i64,
    pub unregister_on_shutdown: bool,
    pub shutdown_grace_secs: u64,
    pub log_format: LogFormat,
    pub isolation: IsolationSettings,
}

impl RunnerConfig {
    /// Merges optional TOML file configuration with CLI/environment overrides and validates all
    /// invariants.
    ///
    /// # Errors
    /// Returns [`ConfigError`] when any required field is missing, conflicting, unreadable, or
    /// outside protocol bounds.
    pub fn resolve(
        file: Option<FileConfig>,
        overrides: ConfigOverrides,
    ) -> Result<Self, ConfigError> {
        let file = file.unwrap_or_default();
        let runner_id = resolve_runner_id(&file, &overrides)?;

        let server_url =
            overrides
                .server_url
                .or(file.server_url)
                .ok_or(ConfigError::MissingField {
                    field: "server_url",
                })?;
        let ml_dsa_key_file = overrides.ml_dsa_key_file.or(file.ml_dsa_key_file).ok_or(
            ConfigError::MissingField {
                field: "ml_dsa_key_file",
            },
        )?;
        let ed25519_key_file = overrides.ed25519_key_file.or(file.ed25519_key_file).ok_or(
            ConfigError::MissingField {
                field: "ed25519_key_file",
            },
        )?;
        let state_dir = resolve_state_dir(overrides.state_dir.or(file.state_dir))?;

        let capacity = overrides
            .capacity
            .or(file.capacity)
            .unwrap_or(Capacity::ONE);
        let ephemeral = overrides.ephemeral.or(file.ephemeral).unwrap_or(false);
        if ephemeral && capacity.get() != 1 {
            return Err(ConfigError::EphemeralCapacityInvalid {
                capacity: capacity.get(),
            });
        }

        let heartbeat_secs = overrides
            .heartbeat_secs
            .or(file.heartbeat_secs)
            .unwrap_or(DEFAULT_HEARTBEAT_SECS);
        if !(MIN_HEARTBEAT_SECS..=MAX_HEARTBEAT_SECS).contains(&heartbeat_secs) {
            return Err(ConfigError::InvalidHeartbeatSecs {
                value: heartbeat_secs,
            });
        }

        let poll_timeout_secs = overrides
            .poll_timeout_secs
            .or(file.poll_timeout_secs)
            .unwrap_or(MAX_POLL_TIMEOUT_SECS);
        if poll_timeout_secs > MAX_POLL_TIMEOUT_SECS {
            return Err(ConfigError::InvalidPollTimeoutSecs {
                value: poll_timeout_secs,
            });
        }

        let cache_max_bytes = overrides
            .cache_max_bytes
            .or(file.cache_max_bytes)
            .unwrap_or(DEFAULT_CACHE_MAX_BYTES);
        let cache_max_age_secs = overrides
            .cache_max_age_secs
            .or(file.cache_max_age_secs)
            .unwrap_or(STALE_CACHE_SECS);
        if cache_max_age_secs < 0 {
            return Err(ConfigError::InvalidCacheMaxAgeSecs {
                value: cache_max_age_secs,
            });
        }

        // Persistent runners MUST NOT unregister on restart/nixos-rebuild switch by default;
        // ephemeral runners default to unregistering on shutdown unless overridden.
        let unregister_on_shutdown = overrides
            .unregister_on_shutdown
            .or(file.unregister_on_shutdown)
            .unwrap_or(ephemeral);

        let shutdown_grace_secs = overrides
            .shutdown_grace_secs
            .or(file.shutdown_grace_secs)
            .unwrap_or(DEFAULT_SHUTDOWN_GRACE_SECS);
        let log_format = overrides.log_format.or(file.log_format).unwrap_or_default();

        let mut isolation = file.isolation.unwrap_or_default();
        if let Some(mode) = overrides.isolation {
            isolation.mode = mode;
        }
        for ro_path in &isolation.bubblewrap.extra_ro_binds {
            validate_bind_path(ro_path)?;
        }

        Ok(Self {
            server_url,
            runner_id,
            ml_dsa_key_file,
            ed25519_key_file,
            state_dir,
            capacity,
            ephemeral,
            heartbeat_secs,
            poll_timeout_secs,
            cache_max_bytes,
            cache_max_age_secs,
            unregister_on_shutdown,
            shutdown_grace_secs,
            log_format,
            isolation,
        })
    }

    /// Loads and validates the hybrid ML-DSA-65 + Ed25519 private keypair from disk.
    ///
    /// # Errors
    /// Returns [`ConfigError::ReadKeyFile`] or [`ConfigError::InvalidKeypair`].
    pub fn load_keypair(&self) -> Result<RunnerKeypair, ConfigError> {
        load_keypair_files(&self.ml_dsa_key_file, &self.ed25519_key_file)
    }
}

/// Loads a hybrid [`RunnerKeypair`] from `ml_path` and `ed_path`, holding PEM text in zeroized
/// buffers.
///
/// # Errors
/// Returns [`ConfigError::ReadKeyFile`] or [`ConfigError::InvalidKeypair`].
pub fn load_keypair_files(ml_path: &Path, ed_path: &Path) -> Result<RunnerKeypair, ConfigError> {
    let ml_pem =
        Zeroizing::new(
            fs::read_to_string(ml_path).map_err(|source| ConfigError::ReadKeyFile {
                path: ml_path.to_path_buf(),
                source,
            })?,
        );
    let ed_pem =
        Zeroizing::new(
            fs::read_to_string(ed_path).map_err(|source| ConfigError::ReadKeyFile {
                path: ed_path.to_path_buf(),
                source,
            })?,
        );
    Ok(RunnerKeypair::from_private_pems(&ml_pem, &ed_pem)?)
}

fn resolve_runner_id(file: &FileConfig, overrides: &ConfigOverrides) -> Result<Uuid, ConfigError> {
    if file.runner_id.is_some() && file.runner_id_file.is_some() {
        return Err(ConfigError::ConflictingRunnerId);
    }
    if overrides.runner_id.is_some() && overrides.runner_id_file.is_some() {
        return Err(ConfigError::ConflictingRunnerId);
    }

    if let Some(id) = overrides.runner_id {
        Ok(id)
    } else if let Some(path) = overrides.runner_id_file.as_deref() {
        read_runner_id_file(path)
    } else if let Some(id) = file.runner_id {
        Ok(id)
    } else if let Some(path) = file.runner_id_file.as_deref() {
        read_runner_id_file(path)
    } else {
        Err(ConfigError::MissingRunnerId)
    }
}

fn resolve_state_dir(raw: Option<PathBuf>) -> Result<PathBuf, ConfigError> {
    let raw_state_dir = raw.ok_or(ConfigError::MissingField { field: "state_dir" })?;
    if raw_state_dir.is_absolute() {
        Ok(raw_state_dir)
    } else {
        Ok(std::env::current_dir()
            .map_err(ConfigError::CurrentDir)?
            .join(raw_state_dir))
    }
}

fn read_runner_id_file(path: &Path) -> Result<Uuid, ConfigError> {
    let raw = fs::read_to_string(path).map_err(|source| ConfigError::ReadRunnerIdFile {
        path: path.to_path_buf(),
        source,
    })?;
    Uuid::parse_str(raw.trim()).map_err(|source| ConfigError::InvalidRunnerIdFile {
        path: path.to_path_buf(),
        source,
    })
}

fn validate_bind_path(path: &str) -> Result<(), ConfigError> {
    validate_bwrap_ro_bind(path).map_err(|err| match err {
        ExecutionError::InvalidPath { path, reason } => {
            ConfigError::InvalidBindPath { path, reason }
        }
        ExecutionError::InvalidCredential { reason }
        | ExecutionError::InvalidEnvEntry { reason, .. } => ConfigError::InvalidBindPath {
            path: path.to_owned(),
            reason,
        },
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use tempfile::tempdir;

    use super::*;

    fn base_file_config() -> FileConfig {
        FileConfig {
            server_url: Some("https://app.berrit.dev".parse().unwrap()),
            runner_id: Some(Uuid::nil()),
            runner_id_file: None,
            ml_dsa_key_file: Some(PathBuf::from("/etc/berrit/ml.key")),
            ed25519_key_file: Some(PathBuf::from("/etc/berrit/ed.key")),
            state_dir: Some(PathBuf::from("/var/lib/berrit-runner")),
            capacity: None,
            ephemeral: None,
            heartbeat_secs: None,
            poll_timeout_secs: None,
            cache_max_bytes: None,
            cache_max_age_secs: None,
            unregister_on_shutdown: None,
            shutdown_grace_secs: None,
            log_format: None,
            isolation: None,
        }
    }

    #[test]
    fn persistent_defaults_do_not_unregister_ephemeral_defaults_do() {
        let persistent =
            RunnerConfig::resolve(Some(base_file_config()), ConfigOverrides::default()).unwrap();
        assert!(!persistent.ephemeral);
        assert!(!persistent.unregister_on_shutdown);
        assert_eq!(persistent.capacity, Capacity::ONE);
        assert_eq!(persistent.heartbeat_secs, DEFAULT_HEARTBEAT_SECS);
        assert_eq!(persistent.poll_timeout_secs, MAX_POLL_TIMEOUT_SECS);
        assert_eq!(persistent.cache_max_bytes, DEFAULT_CACHE_MAX_BYTES);
        assert_eq!(persistent.isolation.mode, IsolationModeKind::ProcessGroup);

        let mut eph_file = base_file_config();
        eph_file.ephemeral = Some(true);
        let ephemeral = RunnerConfig::resolve(Some(eph_file), ConfigOverrides::default()).unwrap();
        assert!(ephemeral.ephemeral);
        assert!(ephemeral.unregister_on_shutdown);

        // Explicit override wins over ephemeral default.
        let overrides = ConfigOverrides {
            ephemeral: Some(true),
            unregister_on_shutdown: Some(false),
            ..ConfigOverrides::default()
        };
        let overridden = RunnerConfig::resolve(Some(base_file_config()), overrides).unwrap();
        assert!(overridden.ephemeral);
        assert!(!overridden.unregister_on_shutdown);
    }

    #[test]
    fn runner_id_file_reads_trimmed_uuid_and_rejects_conflicts() {
        let dir = tempdir().unwrap();
        let id = Uuid::parse_str("0193b4c8-7f2e-7a51-9c3d-5e6f70819203").unwrap();
        let id_file = dir.path().join("runner-id");
        fs::write(&id_file, format!("  {id}\n")).unwrap();

        let mut cfg = base_file_config();
        cfg.runner_id = None;
        cfg.runner_id_file = Some(id_file.clone());
        let resolved = RunnerConfig::resolve(Some(cfg), ConfigOverrides::default()).unwrap();
        assert_eq!(resolved.runner_id, id);

        // Both set in TOML -> error.
        let mut both = base_file_config();
        both.runner_id_file = Some(id_file.clone());
        assert!(matches!(
            RunnerConfig::resolve(Some(both), ConfigOverrides::default()),
            Err(ConfigError::ConflictingRunnerId)
        ));

        // Both set in overrides -> error.
        let bad_overrides = ConfigOverrides {
            runner_id: Some(id),
            runner_id_file: Some(id_file),
            ..ConfigOverrides::default()
        };
        assert!(matches!(
            RunnerConfig::resolve(Some(base_file_config()), bad_overrides),
            Err(ConfigError::ConflictingRunnerId)
        ));

        // Neither set -> error.
        let mut missing = base_file_config();
        missing.runner_id = None;
        assert!(matches!(
            RunnerConfig::resolve(Some(missing), ConfigOverrides::default()),
            Err(ConfigError::MissingRunnerId)
        ));
    }

    #[test]
    fn validates_bounds_and_toml_isolation_section() {
        let mut bad_eph = base_file_config();
        bad_eph.ephemeral = Some(true);
        bad_eph.capacity = Some(Capacity::new(2).unwrap());
        assert!(matches!(
            RunnerConfig::resolve(Some(bad_eph), ConfigOverrides::default()),
            Err(ConfigError::EphemeralCapacityInvalid { capacity: 2 })
        ));

        for hb in [0, 31] {
            let mut cfg = base_file_config();
            cfg.heartbeat_secs = Some(hb);
            assert!(matches!(
                RunnerConfig::resolve(Some(cfg), ConfigOverrides::default()),
                Err(ConfigError::InvalidHeartbeatSecs { value }) if value == hb
            ));
        }

        let mut bad_poll = base_file_config();
        bad_poll.poll_timeout_secs = Some(26);
        assert!(matches!(
            RunnerConfig::resolve(Some(bad_poll), ConfigOverrides::default()),
            Err(ConfigError::InvalidPollTimeoutSecs { value: 26 })
        ));

        let dir = tempdir().unwrap();
        let toml_path = dir.path().join("runner.toml");
        fs::write(
            &toml_path,
            r#"
server_url = "http://127.0.0.1:4000"
runner_id = "0193b4c8-7f2e-7a51-9c3d-5e6f70819203"
ml_dsa_key_file = "/tmp/ml.key"
ed25519_key_file = "/tmp/ed.key"
state_dir = "/tmp/state"
capacity = 4
heartbeat_secs = 10
poll_timeout_secs = 20
log_format = "json"

[isolation]
mode = "bubblewrap"

[isolation.bubblewrap]
bind_nix_store = true
bind_nix_daemon = false
share_net = false
use_nixos_defaults = false
extra_ro_binds = ["/etc/ssl", "/bin"]
"#,
        )
        .unwrap();

        let loaded = FileConfig::from_file(&toml_path).unwrap();
        let resolved = RunnerConfig::resolve(Some(loaded), ConfigOverrides::default()).unwrap();
        assert_eq!(resolved.capacity.get(), 4);
        assert_eq!(resolved.log_format, LogFormat::Json);
        assert_eq!(resolved.isolation.mode, IsolationModeKind::Bubblewrap);
        let core_iso = resolved.isolation.to_core_mode(false);
        assert_eq!(
            core_iso,
            IsolationMode::Bubblewrap(BubblewrapConfig {
                bind_nix_store: true,
                bind_nix_daemon: false,
                share_net: false,
                extra_ro_binds: vec!["/etc/ssl".to_owned(), "/bin".to_owned()],
                git_objects_ro_bind: None,
            })
        );
    }

    #[test]
    fn bubblewrap_filter_missing_defaults_gates_nix_mounts_on_host_existence() {
        let settings = BubblewrapSettings {
            bind_nix_store: true,
            bind_nix_daemon: true,
            share_net: true,
            use_nixos_defaults: true,
            extra_ro_binds: vec!["/custom/always-kept".to_owned()],
        };

        // `filter_missing_defaults = false` preserves configured booleans and all NixOS defaults.
        let exact = settings.to_core_config_with_exists(false, |_| false);
        assert!(exact.bind_nix_store);
        assert!(exact.bind_nix_daemon);
        assert!(exact.extra_ro_binds.contains(&"/bin".to_owned()));
        assert!(
            exact
                .extra_ro_binds
                .contains(&"/custom/always-kept".to_owned())
        );

        // Non-NixOS / minimal OCI host with neither `/nix/store` nor daemon socket.
        let non_nix = settings.to_core_config_with_exists(true, |p| {
            p == Path::new("/bin") || p == Path::new("/etc/ssl")
        });
        assert!(!non_nix.bind_nix_store);
        assert!(!non_nix.bind_nix_daemon);
        assert_eq!(
            non_nix.extra_ro_binds,
            vec![
                "/bin".to_owned(),
                "/etc/ssl".to_owned(),
                "/custom/always-kept".to_owned(),
            ]
        );

        // Single-user Nix host: `/nix/store` exists, daemon socket does not.
        let single_user_nix =
            settings.to_core_config_with_exists(true, |p| p == Path::new("/nix/store"));
        assert!(single_user_nix.bind_nix_store);
        assert!(!single_user_nix.bind_nix_daemon);
        assert!(single_user_nix.git_objects_ro_bind.is_none());
    }

    #[test]
    fn extra_ro_binds_validation_rejects_reserved_and_malformed_paths_on_load() {
        for bad_path in [
            "",
            "relative/path",
            "/",
            "//",
            "/etc/ssl/",
            "/etc//ssl",
            "/etc/./ssl",
            "/etc/../secret",
            "/opt/bad\0path",
            "/opt/bad\npath",
            "/opt/bad\rpath",
            "/opt/bad\tpath",
            "/opt/bad\x1fpath",
            "/opt/bad\x7fpath",
            "/proc",
            "/proc/self",
            "/dev",
            "/dev/shm",
            "/tmp",
            "/workspace",
            "/workspace/shared",
            "/run/berrit-git-objects",
            "/run/berrit-git-objects/sub",
            "/nix/store",
            "/nix/store/abc-foo",
            "/nix/var/nix/daemon-socket",
            "/nix/var/nix/daemon-socket/socket",
        ] {
            let mut file = base_file_config();
            file.isolation = Some(IsolationSettings {
                mode: IsolationModeKind::Bubblewrap,
                bubblewrap: BubblewrapSettings {
                    extra_ro_binds: vec![bad_path.to_owned()],
                    ..BubblewrapSettings::default()
                },
            });
            assert!(
                matches!(
                    RunnerConfig::resolve(Some(file), ConfigOverrides::default()),
                    Err(ConfigError::InvalidBindPath { .. })
                ),
                "extra_ro_binds path {bad_path:?} must be rejected on startup"
            );
        }

        for ok_path in [
            "/opt/tools",
            "/workspace2",
            "/tmp/shared",
            "/run/berrit-git-objects2",
            "/run/current-system/sw",
            "/nix",
            "/nix/store-extra",
            "/etc/ssl",
        ] {
            let mut file = base_file_config();
            file.isolation = Some(IsolationSettings {
                mode: IsolationModeKind::Bubblewrap,
                bubblewrap: BubblewrapSettings {
                    extra_ro_binds: vec![ok_path.to_owned()],
                    ..BubblewrapSettings::default()
                },
            });
            assert!(
                RunnerConfig::resolve(Some(file), ConfigOverrides::default()).is_ok(),
                "valid extra_ro_binds path {ok_path:?} should be accepted"
            );
        }

        // External TOML cannot inject internal `git_objects_ro_bind` (`deny_unknown_fields`).
        let dir = tempdir().unwrap();
        let toml_path = dir.path().join("inject.toml");
        fs::write(
            &toml_path,
            r#"
[isolation]
mode = "bubblewrap"

[isolation.bubblewrap]
git_objects_ro_bind = "/etc"
"#,
        )
        .unwrap();
        assert!(matches!(
            FileConfig::from_file(&toml_path),
            Err(ConfigError::ParseConfig { .. })
        ));
    }

    proptest! {
        #[test]
        fn resolve_enforces_heartbeat_poll_and_ephemeral_invariants(
            cap_raw in 1u8..=100,
            ephemeral in any::<bool>(),
            heartbeat_secs in 0u64..=60,
            poll_timeout_secs in 0u64..=40,
            explicit_unreg in prop::option::of(any::<bool>()),
        ) {
            let mut file = base_file_config();
            file.capacity = Some(Capacity::new(cap_raw).unwrap());
            file.ephemeral = Some(ephemeral);
            file.heartbeat_secs = Some(heartbeat_secs);
            file.poll_timeout_secs = Some(poll_timeout_secs);
            file.unregister_on_shutdown = explicit_unreg;

            let res = RunnerConfig::resolve(Some(file), ConfigOverrides::default());
            let valid = (!ephemeral || cap_raw == 1)
                && (MIN_HEARTBEAT_SECS..=MAX_HEARTBEAT_SECS).contains(&heartbeat_secs)
                && poll_timeout_secs <= MAX_POLL_TIMEOUT_SECS;

            prop_assert_eq!(res.is_ok(), valid);
            if let Ok(cfg) = res {
                prop_assert_eq!(
                    cfg.unregister_on_shutdown,
                    explicit_unreg.unwrap_or(ephemeral)
                );
                prop_assert!(cfg.state_dir.is_absolute());
            }
        }
    }
}
