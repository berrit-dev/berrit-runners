//! Command-line interface parsing and key management commands (`keygen`, `fingerprint`, `version`).

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use berrit_runner_core::crypto::{RunnerKeypair, RunnerPublicKeys};
use berrit_runner_core::protocol::{Capacity, RunnerKeysPayload, ServerUrl};
use clap::{Args, Parser, Subcommand};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::{ConfigOverrides, IsolationModeKind, LogFormat, load_keypair_files};

/// Top-level CLI for `berrit-runner`.
#[derive(Debug, Parser)]
#[command(
    name = "berrit-runner",
    version,
    about = "Self-hosted CI runner for Berrit"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

/// Supported CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the Berrit runner daemon.
    Run(RunArgs),
    /// Generate a hybrid ML-DSA-65 + Ed25519 runner keypair.
    Keygen(KeygenArgs),
    /// Compute the SHA-256 fingerprint and public keys for an existing keypair.
    Fingerprint(FingerprintArgs),
    /// Print runner version information.
    Version,
}

/// Arguments for `berrit-runner run`.
#[derive(Debug, Clone, Args)]
pub struct RunArgs {
    /// Path to an optional TOML configuration file.
    #[arg(long, short = 'c', env = "BERRIT_CONFIG")]
    pub config: Option<PathBuf>,

    /// Berrit server base URL (e.g. `https://app.berrit.dev`).
    #[arg(long, env = "BERRIT_SERVER_URL")]
    pub server_url: Option<ServerUrl>,

    /// Registered runner UUID (mutually exclusive with `--runner-id-file`).
    #[arg(long, env = "BERRIT_RUNNER_ID")]
    pub runner_id: Option<Uuid>,

    /// Path to a file containing the registered runner UUID (trimmed).
    #[arg(long, env = "BERRIT_RUNNER_ID_FILE")]
    pub runner_id_file: Option<PathBuf>,

    /// Path to the ML-DSA-65 PKCS#8 private key PEM file.
    #[arg(long, env = "BERRIT_ML_DSA_KEY_FILE")]
    pub ml_dsa_key_file: Option<PathBuf>,

    /// Path to the Ed25519 PKCS#8 private key PEM file.
    #[arg(long, env = "BERRIT_ED25519_KEY_FILE")]
    pub ed25519_key_file: Option<PathBuf>,

    /// Directory holding bare Git mirrors, workspace caches, and ephemeral job workdirs.
    #[arg(long, env = "BERRIT_STATE_DIR")]
    pub state_dir: Option<PathBuf>,

    /// Concurrent job capacity (`1..=100`).
    #[arg(long, env = "BERRIT_CAPACITY")]
    pub capacity: Option<Capacity>,

    /// Run a single job and exit cleanly (requires `capacity = 1`).
    #[arg(
        long,
        env = "BERRIT_EPHEMERAL",
        num_args = 0..=1,
        default_missing_value = "true"
    )]
    pub ephemeral: Option<bool>,

    /// Heartbeat and cancellation-poll cadence in seconds (`1..=30`).
    #[arg(long, env = "BERRIT_HEARTBEAT_SECS")]
    pub heartbeat_secs: Option<u64>,

    /// Long-poll wait timeout for `POST /runners/{id}/next` in seconds (`0..=25`).
    #[arg(long, env = "BERRIT_POLL_TIMEOUT_SECS")]
    pub poll_timeout_secs: Option<u64>,

    /// Maximum combined disk bytes retained across cached repository scopes.
    #[arg(long, env = "BERRIT_CACHE_MAX_BYTES")]
    pub cache_max_bytes: Option<u64>,

    /// Maximum age in seconds for cached repository scopes outside Berrit's `keep` list.
    #[arg(long, env = "BERRIT_CACHE_MAX_AGE_SECS")]
    pub cache_max_age_secs: Option<i64>,

    /// Job isolation backend (`process-group` or `bubblewrap`).
    #[arg(long, env = "BERRIT_ISOLATION", value_enum)]
    pub isolation: Option<IsolationModeKind>,

    /// Call `DELETE /runners/{id}` on graceful shutdown (default: `false` for persistent, `true` for ephemeral).
    #[arg(
        long,
        env = "BERRIT_UNREGISTER_ON_SHUTDOWN",
        num_args = 0..=1,
        default_missing_value = "true"
    )]
    pub unregister_on_shutdown: Option<bool>,

    /// Seconds to wait for running jobs to finish on `SIGTERM`/`SIGINT` before killing them.
    #[arg(long, env = "BERRIT_SHUTDOWN_GRACE_SECS")]
    pub shutdown_grace_secs: Option<u64>,

    /// Structured log format (`pretty`, `json`, or `compact`).
    #[arg(long, env = "BERRIT_LOG_FORMAT", value_enum)]
    pub log_format: Option<LogFormat>,
}

impl From<RunArgs> for ConfigOverrides {
    fn from(args: RunArgs) -> Self {
        Self {
            server_url: args.server_url,
            runner_id: args.runner_id,
            runner_id_file: args.runner_id_file,
            ml_dsa_key_file: args.ml_dsa_key_file,
            ed25519_key_file: args.ed25519_key_file,
            state_dir: args.state_dir,
            capacity: args.capacity,
            ephemeral: args.ephemeral,
            heartbeat_secs: args.heartbeat_secs,
            poll_timeout_secs: args.poll_timeout_secs,
            cache_max_bytes: args.cache_max_bytes,
            cache_max_age_secs: args.cache_max_age_secs,
            isolation: args.isolation,
            unregister_on_shutdown: args.unregister_on_shutdown,
            shutdown_grace_secs: args.shutdown_grace_secs,
            log_format: args.log_format,
        }
    }
}

/// Arguments for `berrit-runner keygen`.
#[derive(Debug, Clone, Args)]
pub struct KeygenArgs {
    /// Directory in which to create `ml.key`, `ed.key`, `ml.pub`, and `ed.pub`.
    #[arg(long)]
    pub output_dir: PathBuf,

    /// Overwrite existing keys if present.
    #[arg(long, conflicts_with = "if_missing")]
    pub force: bool,

    /// Idempotently reuse existing keys if already present and print their public keys/fingerprint.
    #[arg(long, conflicts_with = "force")]
    pub if_missing: bool,

    /// Emit JSON (`{"fingerprint": "...", "keys": {"ml_dsa_65": "...", "ed25519": "..."}}`).
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `berrit-runner fingerprint`.
#[derive(Debug, Clone, Args)]
pub struct FingerprintArgs {
    /// Path to the ML-DSA-65 key PEM (private PKCS#8 or public SPKI).
    #[arg(long)]
    pub ml_dsa_key: PathBuf,

    /// Path to the Ed25519 key PEM (private PKCS#8 or public SPKI).
    #[arg(long)]
    pub ed25519_key: PathBuf,

    /// Emit JSON (`{"fingerprint": "...", "keys": {"ml_dsa_65": "...", "ed25519": "..."}}`).
    #[arg(long)]
    pub json: bool,
}

/// Structured output emitted by `keygen` and `fingerprint`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyInfoOutput {
    pub fingerprint: String,
    pub keys: RunnerKeysPayload,
}

/// Generates (or idempotently loads under `--if-missing`) a hybrid ML-DSA-65 + Ed25519 keypair.
///
/// Creates `output_dir` with mode `0700`, writes `ml.key` and `ed.key` atomically with mode
/// `0600` (never world-readable at any point), and writes `ml.pub` and `ed.pub` with mode `0644`.
///
/// # Errors
/// Returns an error if key files already exist without `--force`/`--if-missing`, if only one half
/// of a keypair exists under `--if-missing`, or on any OS/crypto failure.
pub fn execute_keygen(args: &KeygenArgs) -> Result<KeyInfoOutput> {
    fs::create_dir_all(&args.output_dir).with_context(|| {
        format!(
            "failed to create key output directory {}",
            args.output_dir.display()
        )
    })?;
    fs::set_permissions(&args.output_dir, fs::Permissions::from_mode(0o700)).with_context(
        || {
            format!(
                "failed to set 0700 permissions on {}",
                args.output_dir.display()
            )
        },
    )?;

    let ml_key_path = args.output_dir.join("ml.key");
    let ed_key_path = args.output_dir.join("ed.key");
    let ml_pub_path = args.output_dir.join("ml.pub");
    let ed_pub_path = args.output_dir.join("ed.pub");

    let ml_exists = fs::symlink_metadata(&ml_key_path).is_ok();
    let ed_exists = fs::symlink_metadata(&ed_key_path).is_ok();

    let keypair = if args.if_missing {
        match (ml_exists, ed_exists) {
            (true, true) => load_keypair_files(&ml_key_path, &ed_key_path)
                .context("failed to load existing keypair under --if-missing")?,
            (false, false) => generate_and_write_private_keys(&ml_key_path, &ed_key_path)?,
            _ => bail!(
                "partial keypair in {} (ml.key exists={ml_exists}, ed.key exists={ed_exists}); pass --force to regenerate both keys",
                args.output_dir.display()
            ),
        }
    } else {
        if !args.force && (ml_exists || ed_exists) {
            bail!(
                "key files already exist in {}; pass --force to overwrite or --if-missing to reuse",
                args.output_dir.display()
            );
        }
        generate_and_write_private_keys(&ml_key_path, &ed_key_path)?
    };

    let public_keys = keypair
        .public_keys()
        .context("failed to derive public keys from runner keypair")?;

    write_file_atomic(&ml_pub_path, public_keys.ml_dsa_65_pem().as_bytes(), 0o644)?;
    write_file_atomic(&ed_pub_path, public_keys.ed25519_pem().as_bytes(), 0o644)?;

    Ok(KeyInfoOutput {
        fingerprint: public_keys.fingerprint().to_owned(),
        keys: public_keys.payload().clone(),
    })
}

/// Computes the fingerprint and normalized public keys from a pair of private or public PEM files.
///
/// # Errors
/// Returns an error if either file cannot be read or parsed as a valid ML-DSA-65 / Ed25519 key.
pub fn execute_fingerprint(args: &FingerprintArgs) -> Result<KeyInfoOutput> {
    let ml_raw =
        Zeroizing::new(fs::read_to_string(&args.ml_dsa_key).with_context(|| {
            format!("failed to read ML-DSA-65 key {}", args.ml_dsa_key.display())
        })?);
    let ed_raw =
        Zeroizing::new(fs::read_to_string(&args.ed25519_key).with_context(|| {
            format!("failed to read Ed25519 key {}", args.ed25519_key.display())
        })?);

    let public_keys = if ml_raw.contains("BEGIN PUBLIC KEY") && ed_raw.contains("BEGIN PUBLIC KEY")
    {
        RunnerPublicKeys::from_pems(&ml_raw, &ed_raw)
            .context("failed to parse runner public key PEMs")?
    } else {
        let kp = RunnerKeypair::from_private_pems(&ml_raw, &ed_raw)
            .context("failed to parse runner private key PEMs")?;
        kp.public_keys()
            .context("failed to derive public keys from private keypair")?
    };

    Ok(KeyInfoOutput {
        fingerprint: public_keys.fingerprint().to_owned(),
        keys: public_keys.payload().clone(),
    })
}

/// Formats [`KeyInfoOutput`] for `keygen` stdout output (either JSON or human-readable PEMs +
/// fingerprint).
///
/// # Errors
/// Returns an error if JSON serialization fails.
pub fn format_keygen_output(info: &KeyInfoOutput, json: bool) -> Result<String> {
    if json {
        Ok(serde_json::to_string_pretty(info)?)
    } else {
        Ok(format!(
            "{}{}{}\n",
            info.keys.ml_dsa_65, info.keys.ed25519, info.fingerprint
        ))
    }
}

/// Formats [`KeyInfoOutput`] for `fingerprint` stdout output.
///
/// # Errors
/// Returns an error if JSON serialization fails.
pub fn format_fingerprint_output(info: &KeyInfoOutput, json: bool) -> Result<String> {
    if json {
        Ok(serde_json::to_string_pretty(info)?)
    } else {
        Ok(info.fingerprint.clone())
    }
}

fn generate_and_write_private_keys(ml_path: &Path, ed_path: &Path) -> Result<RunnerKeypair> {
    let mut ml_seed = Zeroizing::new([0u8; 32]);
    let mut ed_seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *ml_seed).context("OS CSPRNG failed for ML-DSA-65 seed")?;
    getrandom::fill(&mut *ed_seed).context("OS CSPRNG failed for Ed25519 seed")?;

    let kp = RunnerKeypair::from_seeds(*ml_seed, *ed_seed);

    let (ml_priv, ed_priv) = kp
        .to_private_pems()
        .context("failed to encode private keys as PKCS#8 PEM")?;

    write_file_atomic(ml_path, ml_priv.as_bytes(), 0o600)?;
    write_file_atomic(ed_path, ed_priv.as_bytes(), 0o600)?;
    Ok(kp)
}

/// Writes `bytes` to `path` atomically via a same-directory temporary file created with exact
/// Unix permissions `mode` (never exposing a private key with relaxed permissions even briefly).
fn write_file_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let parent = path
        .parent()
        .with_context(|| format!("path has no parent directory: {}", path.display()))?;
    let name = path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .with_context(|| format!("invalid file name: {}", path.display()))?;

    let mut rand_bytes = [0u8; 12];
    getrandom::fill(&mut rand_bytes).context("OS CSPRNG failed for temp filename")?;
    let mut suffix = String::with_capacity(24);
    for b in rand_bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut suffix, "{b:02x}");
    }
    let tmp_path = parent.join(format!(".{name}.tmp-{suffix}"));

    let write_res = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp_path)
            .with_context(|| format!("failed to create temp file {}", tmp_path.display()))?;
        file.set_permissions(fs::Permissions::from_mode(mode))
            .with_context(|| {
                format!(
                    "failed to set mode {mode:o} on temp file {}",
                    tmp_path.display()
                )
            })?;
        file.write_all(bytes)
            .with_context(|| format!("failed to write {}", tmp_path.display()))?;
        file.sync_all()
            .with_context(|| format!("failed to sync {}", tmp_path.display()))?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| {
            format!(
                "failed to atomically move {} to {}",
                tmp_path.display(),
                path.display()
            )
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt as _;

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn cli_parses_run_overrides_and_booleans() {
        let cli = Cli::try_parse_from([
            "berrit-runner",
            "run",
            "--server-url",
            "http://127.0.0.1:4000",
            "--runner-id",
            "0193b4c8-7f2e-7a51-9c3d-5e6f70819203",
            "--ml-dsa-key-file",
            "/tmp/ml.key",
            "--ed25519-key-file",
            "/tmp/ed.key",
            "--state-dir",
            "/tmp/state",
            "--capacity",
            "1",
            "--ephemeral",
            "--unregister-on-shutdown=false",
            "--isolation",
            "bubblewrap",
            "--log-format",
            "json",
        ])
        .unwrap();

        let Command::Run(args) = cli.command else {
            panic!("expected Run command");
        };
        assert_eq!(args.ephemeral, Some(true));
        assert_eq!(args.unregister_on_shutdown, Some(false));
        assert_eq!(args.isolation, Some(IsolationModeKind::Bubblewrap));
        assert_eq!(args.log_format, Some(LogFormat::Json));
    }

    #[test]
    fn keygen_sets_strict_permissions_and_if_missing_is_idempotent() {
        let dir = tempdir().unwrap();
        let key_dir = dir.path().join("keys");

        let first = execute_keygen(&KeygenArgs {
            output_dir: key_dir.clone(),
            force: false,
            if_missing: false,
            json: true,
        })
        .unwrap();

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

        // Without --force or --if-missing, refuses to overwrite.
        assert!(
            execute_keygen(&KeygenArgs {
                output_dir: key_dir.clone(),
                force: false,
                if_missing: false,
                json: false,
            })
            .is_err()
        );

        // --if-missing preserves identical keys and fingerprint.
        let second = execute_keygen(&KeygenArgs {
            output_dir: key_dir.clone(),
            force: false,
            if_missing: true,
            json: false,
        })
        .unwrap();
        assert_eq!(first, second);

        // Fingerprint matches for both private and public key paths.
        let fp_priv = execute_fingerprint(&FingerprintArgs {
            ml_dsa_key: key_dir.join("ml.key"),
            ed25519_key: key_dir.join("ed.key"),
            json: true,
        })
        .unwrap();
        let fp_pub = execute_fingerprint(&FingerprintArgs {
            ml_dsa_key: key_dir.join("ml.pub"),
            ed25519_key: key_dir.join("ed.pub"),
            json: false,
        })
        .unwrap();
        assert_eq!(fp_priv, first);
        assert_eq!(fp_pub, first);

        // --force generates new keys with a different fingerprint.
        let third = execute_keygen(&KeygenArgs {
            output_dir: key_dir,
            force: true,
            if_missing: false,
            json: false,
        })
        .unwrap();
        assert_ne!(third.fingerprint, first.fingerprint);
    }

    #[test]
    fn keygen_detects_dangling_symlink_without_force() {
        let dir = tempdir().unwrap();
        let key_dir = dir.path().join("keys");
        fs::create_dir_all(&key_dir).unwrap();
        std::os::unix::fs::symlink(dir.path().join("does-not-exist"), key_dir.join("ml.key"))
            .unwrap();

        // Dangling symlink must be detected as an existing entry without `--force`.
        assert!(
            execute_keygen(&KeygenArgs {
                output_dir: key_dir.clone(),
                force: false,
                if_missing: false,
                json: false,
            })
            .is_err()
        );

        // With `--force`, atomic rename replaces the dangling symlink cleanly.
        let generated = execute_keygen(&KeygenArgs {
            output_dir: key_dir.clone(),
            force: true,
            if_missing: false,
            json: false,
        })
        .unwrap();
        assert!(generated.fingerprint.starts_with("SHA256:"));
        assert!(
            !fs::symlink_metadata(key_dir.join("ml.key"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }
}
