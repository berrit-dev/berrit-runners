//! Workspace automation tasks for `berrit-runners`.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::os::unix::fs::symlink;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
use serde_json::{Map, Value};

const PINNED_INPUTS: [&str; 2] = ["nixpkgs", "rust-overlay"];
const DEFAULT_PROPTEST_CASES: &str = "1000";
const DEFAULT_FUZZ_SECONDS: u64 = 60;
const DEFAULT_FUZZ_CHECK_RUNS: u64 = 256;
const DEFAULT_FUZZ_CHECK_SECONDS: u64 = 5;
const KANI_VERSION: &str = "0.68.0";
const DEFAULT_KANI_MAX_MEM_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const FUZZ_CURVE25519_SERIAL_FLAG: &str = r#"--cfg curve25519_dalek_backend="serial""#;

#[derive(Debug, Parser)]
#[command(name = "xtask", about = "Workspace automation for berrit-runners")]
struct Cli {
    #[command(subcommand)]
    command: Task,
}

#[derive(Debug, Subcommand)]
enum Task {
    /// Run all repository checks (pins, fmt, deny, machete, clippy, nextest, fuzz build & smoke check when nightly is available).
    Check,
    /// Run workspace tests via cargo-nextest (respects `PROPTEST_CASES` and `NEXTEST_PROFILE`).
    Test(TestArgs),
    /// Verify flake.lock and devenv.lock pin identical nixpkgs and rust-overlay revisions.
    CheckPins,
    /// Build, run, or merge libFuzzer targets under fuzz/.
    Fuzz(FuzzArgs),
    /// Run Kani bounded model checking harnesses.
    Kani(KaniArgs),
}

#[derive(Debug, Args)]
struct TestArgs {
    /// Additional arguments forwarded to `cargo nextest run`.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    extra: Vec<String>,
}

#[derive(Debug, Args)]
struct FuzzArgs {
    /// Format-check, build, and run a bounded live libFuzzer smoke pass for fuzz targets.
    #[arg(long, conflicts_with_all = ["merge", "seconds"])]
    check: bool,
    /// Minimize local corpus under fuzz/corpus/ with newly found corpus inputs.
    #[arg(long, conflicts_with_all = ["check", "seconds"])]
    merge: bool,
    /// Maximum runtime in seconds per fuzz target (must be > 0; default 60).
    #[arg(long, value_name = "SECONDS")]
    seconds: Option<u64>,
    /// Specific fuzz target to build, run, or merge (defaults to all targets).
    target: Option<String>,
}

#[derive(Debug, Args)]
struct KaniArgs {
    /// Workspace package containing Kani harnesses.
    #[arg(short, long, default_value = "berrit-runner-core")]
    package: String,
    /// Optional single Kani harness name to verify.
    #[arg(long)]
    harness: Option<String>,
    /// Additional arguments forwarded to `cargo kani`.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    extra: Vec<String>,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let root = workspace_root()?;

    match cli.command {
        Task::Check => run_check(&root),
        Task::Test(args) => run_test(&root, &args),
        Task::CheckPins => check_pins(&root),
        Task::Fuzz(args) => run_fuzz(&root, &args),
        Task::Kani(args) => run_kani(&root, &args),
    }
}

fn workspace_root() -> Result<PathBuf> {
    let manifest_dir = env::var_os("CARGO_MANIFEST_DIR")
        .filter(|v| !v.is_empty())
        .map_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")), PathBuf::from);
    workspace_root_from_manifest_dir(&manifest_dir)
}

fn workspace_root_from_manifest_dir(manifest_dir: &Path) -> Result<PathBuf> {
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .with_context(|| {
            format!(
                "failed to locate workspace root from CARGO_MANIFEST_DIR ({})",
                manifest_dir.display()
            )
        })
}

fn run_check(root: &Path) -> Result<()> {
    eprintln!("==> check-pins");
    check_pins(root)?;

    eprintln!("==> cargo fmt --all -- --check");
    run_cmd(
        Command::new("cargo")
            .args(["fmt", "--all", "--", "--check"])
            .current_dir(root),
        "cargo fmt --all -- --check",
    )?;

    eprintln!("==> cargo fmt --manifest-path fuzz/Cargo.toml --all -- --check");
    run_cmd(
        Command::new("cargo")
            .args([
                "fmt",
                "--manifest-path",
                "fuzz/Cargo.toml",
                "--all",
                "--",
                "--check",
            ])
            .current_dir(root),
        "cargo fmt --manifest-path fuzz/Cargo.toml --all -- --check",
    )?;

    eprintln!("==> cargo deny check");
    run_cmd(
        Command::new("cargo")
            .args(["deny", "check"])
            .current_dir(root),
        "cargo deny check",
    )?;

    eprintln!("==> cargo machete crates fuzz");
    run_cmd(
        Command::new("cargo")
            .args(["machete", "crates", "fuzz"])
            .current_dir(root),
        "cargo machete crates fuzz",
    )?;

    eprintln!("==> cargo clippy --workspace --all-targets -- -D warnings");
    run_cmd(
        Command::new("cargo")
            .args([
                "clippy",
                "--workspace",
                "--all-targets",
                "--",
                "-D",
                "warnings",
            ])
            .current_dir(root),
        "cargo clippy",
    )?;

    eprintln!("==> cargo nextest run --workspace");
    run_nextest(root, &[])?;

    if should_run_fuzz_check(root) {
        eprintln!("==> cargo xtask fuzz --check");
        run_fuzz(
            root,
            &FuzzArgs {
                check: true,
                merge: false,
                seconds: None,
                target: None,
            },
        )?;
    }

    Ok(())
}

fn should_run_fuzz_check(root: &Path) -> bool {
    env::var_os("BERRIT_NIGHTLY_BIN").is_some_and(|v| !v.is_empty())
        && root.join("fuzz/Cargo.toml").is_file()
}

fn run_test(root: &Path, args: &TestArgs) -> Result<()> {
    run_nextest(root, &args.extra)
}

fn run_nextest(root: &Path, extra: &[String]) -> Result<()> {
    let mut cmd = Command::new("cargo");
    cmd.args(["nextest", "run", "--workspace"])
        .args(extra)
        .current_dir(root);

    let proptest_cases = env::var("PROPTEST_CASES")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_PROPTEST_CASES.to_owned());
    cmd.env("PROPTEST_CASES", proptest_cases);

    if let Ok(profile) = env::var("NEXTEST_PROFILE")
        && !profile.is_empty()
    {
        cmd.env("NEXTEST_PROFILE", profile);
    }

    run_cmd(&mut cmd, "cargo nextest run --workspace")
}

fn check_pins(root: &Path) -> Result<()> {
    let flake_path = root.join("flake.lock");
    let devenv_path = root.join("devenv.lock");
    let flake_raw = fs::read_to_string(&flake_path)
        .with_context(|| format!("failed to read {}", flake_path.display()))?;
    let devenv_raw = fs::read_to_string(&devenv_path)
        .with_context(|| format!("failed to read {}", devenv_path.display()))?;
    verify_lock_pins(&flake_raw, &devenv_raw)
}

fn verify_lock_pins(flake_raw: &str, devenv_raw: &str) -> Result<()> {
    let flake: Value = serde_json::from_str(flake_raw).context("failed to parse flake.lock")?;
    let devenv: Value = serde_json::from_str(devenv_raw).context("failed to parse devenv.lock")?;

    for input in PINNED_INPUTS {
        let flake_node = resolve_lock_node(&flake, "flake.lock", input)?;
        let devenv_node = resolve_lock_node(&devenv, "devenv.lock", input)?;

        let flake_rev = locked_field(flake_node, "flake.lock", input, "rev")?;
        let devenv_rev = locked_field(devenv_node, "devenv.lock", input, "rev")?;
        if flake_rev != devenv_rev {
            bail!(
                "pin mismatch for `{input}` rev: flake.lock has {flake_rev}, devenv.lock has {devenv_rev}"
            );
        }

        let flake_hash = locked_field(flake_node, "flake.lock", input, "narHash")?;
        let devenv_hash = locked_field(devenv_node, "devenv.lock", input, "narHash")?;
        if flake_hash != devenv_hash {
            bail!(
                "pin mismatch for `{input}` narHash: flake.lock has {flake_hash}, devenv.lock has {devenv_hash}"
            );
        }
    }

    Ok(())
}

fn resolve_lock_node<'a>(doc: &'a Value, file: &str, input: &str) -> Result<&'a Value> {
    let root_name = doc
        .get("root")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .with_context(|| format!("{file} is missing non-empty `root` node name"))?;
    let nodes = doc
        .get("nodes")
        .and_then(Value::as_object)
        .with_context(|| format!("{file} is missing `nodes` object"))?;

    let target_name = follow_input_path(nodes, root_name, root_name, &[input], file, 0)?;
    nodes
        .get(target_name)
        .with_context(|| format!("{file} resolved `{input}` to missing node `{target_name}`"))
}

fn follow_input_path<'a>(
    nodes: &'a Map<String, Value>,
    root_name: &'a str,
    start_node: &'a str,
    path: &[&str],
    file: &str,
    depth: usize,
) -> Result<&'a str> {
    const MAX_FOLLOWS_DEPTH: usize = 32;
    if depth > MAX_FOLLOWS_DEPTH {
        bail!(
            "{file} exceeded maximum input follows depth while resolving `{}`",
            path.join("/")
        );
    }

    let mut current = start_node;
    for segment in path {
        let edge = nodes
            .get(current)
            .and_then(|node| node.get("inputs"))
            .and_then(|inputs| inputs.get(*segment))
            .with_context(|| format!("{file} node `{current}` is missing input `{segment}`"))?;

        match edge {
            Value::String(next) if !next.is_empty() => {
                current = next.as_str();
            }
            Value::Array(follows) if !follows.is_empty() => {
                let segments: Vec<&str> = follows
                    .iter()
                    .map(|value| {
                        value.as_str().filter(|s| !s.is_empty()).with_context(|| {
                            format!(
                                "{file} node `{current}` input `{segment}` has invalid follows segment"
                            )
                        })
                    })
                    .collect::<Result<_>>()?;
                current =
                    follow_input_path(nodes, root_name, root_name, &segments, file, depth + 1)?;
            }
            _ => {
                bail!("{file} node `{current}` input `{segment}` has unsupported reference");
            }
        }
    }

    Ok(current)
}

fn locked_field<'a>(node: &'a Value, file: &str, input: &str, field: &str) -> Result<&'a str> {
    node.get("locked")
        .and_then(|locked| locked.get(field))
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .with_context(|| format!("{file} resolved input `{input}` is missing locked.{field}"))
}

fn run_fuzz(root: &Path, args: &FuzzArgs) -> Result<()> {
    let fuzz_dir = root.join("fuzz");
    fs::copy(root.join("Cargo.lock"), fuzz_dir.join("Cargo.lock"))
        .context("failed to sync root Cargo.lock to fuzz/Cargo.lock")?;

    let nightly_bin = nightly_bin_dir()?;

    if args.check {
        return check_fuzz_targets(root, &fuzz_dir, &nightly_bin, args.target.as_deref());
    }

    let known = list_fuzz_targets(&fuzz_dir, &nightly_bin)?;
    let targets = match &args.target {
        Some(target) => {
            ensure_known_target(target, &known)?;
            vec![target.clone()]
        }
        None => known,
    };

    if targets.is_empty() {
        bail!("no fuzz targets found under {}", fuzz_dir.display());
    }

    if args.merge {
        return merge_fuzz_corpora(root, &fuzz_dir, &nightly_bin, &targets);
    }

    let seconds = args.seconds.unwrap_or(DEFAULT_FUZZ_SECONDS);
    if seconds == 0 {
        bail!("--seconds must be greater than 0 (libFuzzer treats 0 as unbounded)");
    }

    // Build all requested targets first so compile errors fail immediately rather than as findings.
    for target in &targets {
        let mut build = nightly_cargo_fuzz(&fuzz_dir, &nightly_bin)?;
        build.args(["build", "--target-dir", "../target/fuzz", target]);
        run_cmd(&mut build, &format!("cargo fuzz build {target}"))?;
    }

    let mut failed = Vec::new();
    for target in &targets {
        let found = root.join("target/fuzz/corpus").join(target);
        let local_corpus = fuzz_dir.join("corpus").join(target);
        fs::create_dir_all(&found)
            .with_context(|| format!("failed to create {}", found.display()))?;
        fs::create_dir_all(&local_corpus)
            .with_context(|| format!("failed to create {}", local_corpus.display()))?;

        let mut run = nightly_cargo_fuzz(&fuzz_dir, &nightly_bin)?;
        run.args(["run", "--target-dir", "../target/fuzz", target])
            .arg(&found)
            .arg(&local_corpus)
            .args([
                "--",
                &format!("-max_total_time={seconds}"),
                "-timeout=10",
                "-rss_limit_mb=2048",
            ]);

        strip_cargo_run_env(&mut run);
        let status = run
            .status()
            .with_context(|| format!("failed to launch cargo fuzz run {target}"))?;
        if !status.success() {
            failed.push(target.clone());
        }
    }

    if !failed.is_empty() {
        bail!(
            "fuzz targets failed ({}); inspect fuzz/artifacts",
            failed.join(", ")
        );
    }

    Ok(())
}

fn check_fuzz_targets(
    root: &Path,
    fuzz_dir: &Path,
    nightly_bin: &Path,
    requested_target: Option<&str>,
) -> Result<()> {
    run_cmd(
        Command::new("cargo")
            .args([
                "fmt",
                "--manifest-path",
                "fuzz/Cargo.toml",
                "--all",
                "--",
                "--check",
            ])
            .current_dir(root),
        "cargo fmt (fuzz)",
    )?;

    let known = list_fuzz_targets(fuzz_dir, nightly_bin)?;
    let targets = match requested_target {
        Some(target) => {
            ensure_known_target(target, &known)?;
            vec![target.to_owned()]
        }
        None => known,
    };
    if targets.is_empty() {
        bail!("no fuzz targets found under {}", fuzz_dir.display());
    }

    let mut build = nightly_cargo_fuzz(fuzz_dir, nightly_bin)?;
    build.args(["build", "--target-dir", "../target/fuzz"]);
    if let Some(target) = requested_target {
        build.arg(target);
    }
    run_cmd(&mut build, "cargo fuzz build")?;

    let check_corpus_root = root.join("target/fuzz/check-corpus");
    for target in &targets {
        let scratch = check_corpus_root.join(target);
        if scratch.exists() {
            fs::remove_dir_all(&scratch)
                .with_context(|| format!("failed to clean {}", scratch.display()))?;
        }
        fs::create_dir_all(&scratch)
            .with_context(|| format!("failed to create {}", scratch.display()))?;

        let local_corpus = fuzz_dir.join("corpus").join(target);
        let optional_corpus = if dir_has_seed_files(&local_corpus)? {
            Some(local_corpus.as_path())
        } else {
            None
        };

        let mut smoke = nightly_cargo_fuzz(fuzz_dir, nightly_bin)?;
        smoke.args(build_fuzz_check_args(target, &scratch, optional_corpus));
        run_cmd(&mut smoke, &format!("cargo fuzz check {target}"))?;

        fs::remove_dir_all(&scratch)
            .with_context(|| format!("failed to clean {}", scratch.display()))?;
    }
    let _ = fs::remove_dir(&check_corpus_root);

    Ok(())
}

fn merge_fuzz_corpora(
    root: &Path,
    fuzz_dir: &Path,
    nightly_bin: &Path,
    targets: &[String],
) -> Result<()> {
    for target in targets {
        let merged = root.join("target/fuzz/merged").join(target);
        let found = root.join("target/fuzz/corpus").join(target);
        let local_corpus = fuzz_dir.join("corpus").join(target);

        if merged.exists() {
            fs::remove_dir_all(&merged)
                .with_context(|| format!("failed to clean {}", merged.display()))?;
        }
        fs::create_dir_all(&merged)
            .with_context(|| format!("failed to create {}", merged.display()))?;
        fs::create_dir_all(&found)
            .with_context(|| format!("failed to create {}", found.display()))?;
        fs::create_dir_all(&local_corpus)
            .with_context(|| format!("failed to create {}", local_corpus.display()))?;

        let mut cmd = nightly_cargo_fuzz(fuzz_dir, nightly_bin)?;
        cmd.args(["run", "--target-dir", "../target/fuzz", target])
            .arg(&merged)
            .arg(&local_corpus)
            .arg(&found)
            .args([
                "--",
                "-set_cover_merge=1",
                "-timeout=10",
                "-rss_limit_mb=2048",
            ]);
        run_cmd(&mut cmd, &format!("cargo fuzz merge {target}"))?;

        replace_dir_safely(&merged, &local_corpus)?;
        fs::remove_dir_all(&merged)
            .with_context(|| format!("failed to clean {}", merged.display()))?;
    }
    Ok(())
}

/// Replaces `dst` with a copy of `src` by staging on `dst`'s filesystem first and swapping
/// via same-directory renames so `dst` is never deleted before the replacement is complete
/// and cross-device (`EXDEV`) renames cannot occur.
fn replace_dir_safely(src: &Path, dst: &Path) -> Result<()> {
    if !src.is_dir() {
        bail!("source directory does not exist: {}", src.display());
    }
    let parent = dst
        .parent()
        .with_context(|| format!("destination has no parent directory: {}", dst.display()))?;
    let name = dst
        .file_name()
        .and_then(OsStr::to_str)
        .with_context(|| format!("destination has invalid directory name: {}", dst.display()))?;
    fs::create_dir_all(parent).with_context(|| format!("failed to create {}", parent.display()))?;

    let pid = std::process::id();
    let staged = parent.join(format!(".{name}.merge-new-{pid}"));
    let backup = parent.join(format!(".{name}.merge-old-{pid}"));

    if staged.exists() {
        fs::remove_dir_all(&staged)
            .with_context(|| format!("failed to clean {}", staged.display()))?;
    }
    if backup.exists() {
        fs::remove_dir_all(&backup)
            .with_context(|| format!("failed to clean {}", backup.display()))?;
    }

    if let Err(err) = copy_dir_recursive(src, &staged) {
        let _ = fs::remove_dir_all(&staged);
        return Err(err);
    }

    let had_existing = dst.exists();
    if had_existing && let Err(err) = fs::rename(dst, &backup) {
        let _ = fs::remove_dir_all(&staged);
        return Err(err).with_context(|| {
            format!(
                "failed to move existing {} to {}",
                dst.display(),
                backup.display()
            )
        });
    }

    if let Err(err) = fs::rename(&staged, dst) {
        if had_existing {
            let _ = fs::rename(&backup, dst);
        }
        let _ = fs::remove_dir_all(&staged);
        return Err(err).with_context(|| {
            format!(
                "failed to move staged {} to {}",
                staged.display(),
                dst.display()
            )
        });
    }

    if had_existing {
        fs::remove_dir_all(&backup)
            .with_context(|| format!("failed to remove backup {}", backup.display()))?;
    }

    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst).with_context(|| format!("failed to create {}", dst.display()))?;
    for entry in fs::read_dir(src).with_context(|| format!("failed to read {}", src.display()))? {
        let entry = entry.with_context(|| format!("failed to enumerate {}", src.display()))?;
        let file_type = entry
            .file_type()
            .with_context(|| format!("failed to stat {}", entry.path().display()))?;
        let target = dst.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir_recursive(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), &target).with_context(|| {
                format!(
                    "failed to copy {} to {}",
                    entry.path().display(),
                    target.display()
                )
            })?;
        }
    }
    Ok(())
}

fn nightly_bin_dir() -> Result<PathBuf> {
    let raw = env::var_os("BERRIT_NIGHTLY_BIN")
        .filter(|v| !v.is_empty())
        .context("BERRIT_NIGHTLY_BIN is not set; run inside `devenv shell` or `nix develop`")?;
    let path = PathBuf::from(raw);
    if !path.is_dir() {
        bail!(
            "BERRIT_NIGHTLY_BIN does not point to a directory: {}",
            path.display()
        );
    }
    Ok(path)
}

fn nightly_cargo_fuzz(fuzz_dir: &Path, nightly_bin: &Path) -> Result<Command> {
    let path = prepend_to_path(nightly_bin)?;
    let nightly_cargo = nightly_bin.join("cargo");
    let rustflags = append_fuzz_rustflags(env::var_os("RUSTFLAGS").as_deref());
    let mut cmd = Command::new("cargo-fuzz");
    cmd.arg("fuzz")
        .current_dir(fuzz_dir)
        .env("PATH", path)
        .env("CARGO", nightly_cargo)
        .env("RUSTFLAGS", rustflags)
        .env_remove("RUSTC")
        .env_remove("RUSTDOC")
        .env_remove("RUSTUP_TOOLCHAIN");
    Ok(cmd)
}

fn append_fuzz_rustflags(existing: Option<&OsStr>) -> OsString {
    let mut flags = OsString::new();
    if let Some(current) = existing
        && !current.is_empty()
    {
        flags.push(current);
        flags.push(" ");
    }
    flags.push(FUZZ_CURVE25519_SERIAL_FLAG);
    flags
}

fn list_fuzz_targets(fuzz_dir: &Path, nightly_bin: &Path) -> Result<Vec<String>> {
    let mut cmd = nightly_cargo_fuzz(fuzz_dir, nightly_bin)?;
    strip_cargo_run_env(&mut cmd);
    cmd.arg("list")
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    let output = cmd.output().context("failed to run `cargo fuzz list`")?;
    if !output.status.success() {
        bail!("`cargo fuzz list` exited with status {}", output.status);
    }
    let stdout =
        String::from_utf8(output.stdout).context("`cargo fuzz list` output is not UTF-8")?;
    Ok(stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(ToOwned::to_owned)
        .collect())
}

fn ensure_known_target(target: &str, known: &[String]) -> Result<()> {
    if known.iter().any(|candidate| candidate == target) {
        Ok(())
    } else {
        bail!(
            "unknown fuzz target `{target}`; available targets: {}",
            known.join(", ")
        );
    }
}

fn build_fuzz_check_args(
    target: &str,
    scratch_dir: &Path,
    local_corpus_dir: Option<&Path>,
) -> Vec<OsString> {
    let mut args = vec![
        OsString::from("run"),
        OsString::from("--target-dir"),
        OsString::from("../target/fuzz"),
        OsString::from(target),
        scratch_dir.as_os_str().to_os_string(),
    ];
    if let Some(local_corpus) = local_corpus_dir {
        args.push(local_corpus.as_os_str().to_os_string());
    }
    // Disable libFuzzer's slow length ramp-up (`-len_control=0`) so `Arbitrary`-derived targets
    // requiring >= 16-32 bytes (e.g. `u128` UUIDs) actually execute during a 256-run smoke pass
    // from an empty scratch corpus.
    args.extend([
        OsString::from("--"),
        OsString::from(format!("-runs={DEFAULT_FUZZ_CHECK_RUNS}")),
        OsString::from(format!("-max_total_time={DEFAULT_FUZZ_CHECK_SECONDS}")),
        OsString::from("-len_control=0"),
        OsString::from("-timeout=10"),
        OsString::from("-rss_limit_mb=2048"),
    ]);
    args
}

fn dir_has_seed_files(dir: &Path) -> Result<bool> {
    if !dir.is_dir() {
        return Ok(false);
    }
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(err).with_context(|| {
                format!("failed to read fuzz corpus directory {}", dir.display())
            });
        }
    };
    for entry in entries {
        let entry = entry.with_context(|| {
            format!(
                "failed to enumerate fuzz corpus directory {}",
                dir.display()
            )
        })?;
        if entry.file_name().as_encoded_bytes().starts_with(b".") {
            continue;
        }
        let file_type = entry
            .file_type()
            .with_context(|| format!("failed to inspect {}", entry.path().display()))?;
        if !file_type.is_file() {
            continue;
        }
        let metadata = entry
            .metadata()
            .with_context(|| format!("failed to stat {}", entry.path().display()))?;
        if metadata.len() > 0 {
            return Ok(true);
        }
    }
    Ok(false)
}

fn absolutize_from(base: &Path, path: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    };
    let mut cleaned = PathBuf::new();
    for comp in joined.components() {
        if comp != Component::CurDir {
            cleaned.push(comp.as_os_str());
        }
    }
    if cleaned.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        cleaned
    }
}

fn resolve_kani_home(
    root: &Path,
    cwd: &Path,
    berrit_kani_home: Option<&OsStr>,
    devenv_state: Option<&OsStr>,
) -> PathBuf {
    if let Some(dir) = berrit_kani_home.filter(|v| !v.is_empty()) {
        return absolutize_from(cwd, Path::new(dir));
    }
    if let Some(state) = devenv_state.filter(|v| !v.is_empty()) {
        return absolutize_from(cwd, Path::new(state)).join("kani");
    }
    absolutize_from(cwd, &root.join("target/kani-home"))
}

fn parse_max_mem_bytes(raw: Option<&OsStr>) -> Result<Option<u64>> {
    let Some(value) = raw.filter(|v| !v.is_empty()) else {
        return Ok(Some(DEFAULT_KANI_MAX_MEM_BYTES));
    };
    let text = value
        .to_str()
        .context("BERRIT_KANI_MAX_MEM_BYTES must be valid UTF-8")?;
    let bytes: u64 = text.parse().with_context(|| {
        format!(
            "invalid BERRIT_KANI_MAX_MEM_BYTES value `{text}` (expected unsigned integer bytes)"
        )
    })?;
    if bytes == 0 {
        Ok(None)
    } else {
        Ok(Some(bytes))
    }
}

fn clamp_rlimit(cur: Rlimit, requested_soft: u64) -> Rlimit {
    let clamped_soft = match cur.maximum {
        Some(hard) => requested_soft.min(hard),
        None => requested_soft,
    };
    Rlimit {
        current: Some(clamped_soft),
        maximum: cur.maximum,
    }
}

fn apply_as_rlimit(requested_soft: u64) -> Result<()> {
    let current = getrlimit(Resource::As);
    let target = clamp_rlimit(current, requested_soft);
    setrlimit(Resource::As, target)
        .with_context(|| format!("failed to set RLIMIT_AS to {target:?}"))?;
    Ok(())
}

/// Normalizes `<install_marker>/toolchain` to a relative symlink pointing into
/// `<kani_home>/rustup/toolchains/<dir>` so cached Kani installations remain
/// relocatable and satisfy `berrit-runner`'s relative-symlink cache containment checks.
///
/// Repairs missing or broken `toolchain` symlinks when `<kani_home>/rustup/toolchains/`
/// contains a matching toolchain directory; removes unrepairable dangling symlinks so
/// `cargo kani setup` never fails with `EEXIST`; leaves non-symlink paths and valid
/// external symlinks untouched.
fn ensure_relative_kani_toolchain_symlink(kani_home: &Path, install_marker: &Path) -> Result<()> {
    if !install_marker.is_dir() {
        return Ok(());
    }
    let Ok(marker_rel) = install_marker.strip_prefix(kani_home) else {
        return Ok(());
    };
    let depth = marker_rel.components().count();
    if depth == 0 {
        return Ok(());
    }

    let toolchains_dir = kani_home.join("rustup").join("toolchains");
    let link_path = install_marker.join("toolchain");

    let (is_existing_symlink, target_dir_name) = match fs::symlink_metadata(&link_path) {
        Ok(meta) if !meta.file_type().is_symlink() => return Ok(()),
        Ok(_) => {
            let current_target = fs::read_link(&link_path)
                .with_context(|| format!("failed to read symlink {}", link_path.display()))?;
            if current_target.is_relative() && link_path.is_dir() {
                return Ok(());
            }
            let extracted =
                extract_toolchain_dir_name(&current_target, &toolchains_dir).filter(|dir_name| {
                    if link_path.is_dir() {
                        true
                    } else {
                        read_authoritative_toolchain_version(install_marker)
                            .is_none_or(|expected| dir_name == OsStr::new(&expected))
                    }
                });
            let dir_name = if let Some(dir_name) = extracted {
                Some(dir_name)
            } else if link_path.is_dir() {
                return Ok(());
            } else {
                find_toolchain_dir_name(install_marker, &toolchains_dir)?
            };
            (true, dir_name)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => (
            false,
            find_toolchain_dir_name(install_marker, &toolchains_dir)?,
        ),
        Err(err) => {
            return Err(err).with_context(|| format!("failed to inspect {}", link_path.display()));
        }
    };

    let Some(dir_name) = target_dir_name else {
        if is_existing_symlink && !link_path.exists() {
            fs::remove_file(&link_path).with_context(|| {
                format!("failed to remove dangling symlink {}", link_path.display())
            })?;
        }
        return Ok(());
    };

    let mut rel_target = PathBuf::new();
    for _ in 0..depth {
        rel_target.push("..");
    }
    rel_target.push("rustup");
    rel_target.push("toolchains");
    rel_target.push(&dir_name);

    replace_symlink_atomically(&rel_target, &link_path)
}

fn single_normal_component(path: &Path) -> Option<&OsStr> {
    let mut comps = path.components();
    let Component::Normal(seg) = comps.next()? else {
        return None;
    };
    if comps.next().is_some() {
        return None;
    }
    Some(seg)
}

fn extract_toolchain_dir_name(target: &Path, toolchains_dir: &Path) -> Option<OsString> {
    if !target.is_absolute() {
        return None;
    }
    if let Ok(rel) = target.strip_prefix(toolchains_dir)
        && let Some(seg) = single_normal_component(rel)
        && toolchains_dir.join(seg).is_dir()
    {
        return Some(seg.to_os_string());
    }
    if let Ok(canon_toolchains) = fs::canonicalize(toolchains_dir) {
        if let Ok(rel) = target.strip_prefix(&canon_toolchains)
            && let Some(seg) = single_normal_component(rel)
            && toolchains_dir.join(seg).is_dir()
        {
            return Some(seg.to_os_string());
        }
        if let Ok(canon_target) = fs::canonicalize(target)
            && let Ok(rel) = canon_target.strip_prefix(&canon_toolchains)
            && let Some(seg) = single_normal_component(rel)
            && toolchains_dir.join(seg).is_dir()
        {
            return Some(seg.to_os_string());
        }
    }
    // Handle relocated absolute symlinks of the form `<old_kani_home>/rustup/toolchains/<dir>`.
    let comps: Vec<&OsStr> = target
        .components()
        .filter_map(|c| match c {
            Component::Normal(seg) => Some(seg),
            _ => None,
        })
        .collect();
    if comps.len() >= 3
        && comps[comps.len() - 3] == OsStr::new("rustup")
        && comps[comps.len() - 2] == OsStr::new("toolchains")
    {
        let candidate = comps[comps.len() - 1];
        if toolchains_dir.join(candidate).is_dir() {
            return Some(candidate.to_os_string());
        }
    }
    None
}

fn read_authoritative_toolchain_version(install_marker: &Path) -> Option<String> {
    let raw = fs::read_to_string(install_marker.join("rust-toolchain-version")).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn find_toolchain_dir_name(
    install_marker: &Path,
    toolchains_dir: &Path,
) -> Result<Option<OsString>> {
    if !toolchains_dir.is_dir() {
        return Ok(None);
    }

    if let Some(expected) = read_authoritative_toolchain_version(install_marker) {
        if let Some(seg) = single_normal_component(Path::new(&expected))
            && toolchains_dir.join(seg).is_dir()
        {
            return Ok(Some(seg.to_os_string()));
        }
        return Ok(None);
    }

    let mut dirs = Vec::new();
    for entry in fs::read_dir(toolchains_dir)
        .with_context(|| format!("failed to read {}", toolchains_dir.display()))?
    {
        let entry =
            entry.with_context(|| format!("failed to enumerate {}", toolchains_dir.display()))?;
        if entry.path().is_dir() {
            dirs.push(entry.file_name());
        }
    }
    dirs.sort();

    let mut nightly: Vec<OsString> = dirs
        .iter()
        .filter(|name| name.to_str().is_some_and(|s| s.starts_with("nightly-")))
        .cloned()
        .collect();
    if nightly.len() == 1 {
        return Ok(nightly.pop());
    }
    if dirs.len() == 1 {
        return Ok(dirs.pop());
    }
    Ok(None)
}

fn replace_symlink_atomically(target: &Path, link_path: &Path) -> Result<()> {
    static SYMLINK_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    let parent = link_path
        .parent()
        .with_context(|| format!("symlink has no parent directory: {}", link_path.display()))?;
    let seq = SYMLINK_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_link = parent.join(format!(".toolchain.tmp-{}-{seq}", std::process::id()));
    let _ = fs::remove_file(&tmp_link);

    symlink(target, &tmp_link).with_context(|| {
        format!(
            "failed to create symlink {} -> {}",
            tmp_link.display(),
            target.display()
        )
    })?;
    if let Err(err) = fs::rename(&tmp_link, link_path) {
        let _ = fs::remove_file(&tmp_link);
        return Err(err).with_context(|| {
            format!(
                "failed to atomically replace symlink {} with {}",
                link_path.display(),
                target.display()
            )
        });
    }
    Ok(())
}

fn run_kani(root: &Path, args: &KaniArgs) -> Result<()> {
    let max_mem_bytes = parse_max_mem_bytes(env::var_os("BERRIT_KANI_MAX_MEM_BYTES").as_deref())?;
    let cwd = env::current_dir().context("failed to determine current working directory")?;
    let kani_home = resolve_kani_home(
        root,
        &cwd,
        env::var_os("BERRIT_KANI_HOME").as_deref(),
        env::var_os("DEVENV_STATE").as_deref(),
    );
    let rustup_home = kani_home.join("rustup");
    let kani_bin = kani_home.join("bin");
    let path = prepend_to_path(&kani_bin)?;

    let install_marker = kani_home.join(format!("kani-{KANI_VERSION}"));
    ensure_relative_kani_toolchain_symlink(&kani_home, &install_marker)?;

    if !is_kani_installed(&kani_bin, &install_marker) {
        fs::create_dir_all(&kani_home)
            .with_context(|| format!("failed to create {}", kani_home.display()))?;

        let mut install = kani_cargo_command(root, &kani_home, &rustup_home, &path);
        install
            .args(["install", "--locked", "--root"])
            .arg(&kani_home)
            .arg(format!("kani-verifier@{KANI_VERSION}"));
        run_cmd(&mut install, "cargo install kani-verifier")?;

        let mut rustup = Command::new("rustup");
        rustup
            .args(["set", "profile", "minimal"])
            .current_dir(root)
            .env("KANI_HOME", &kani_home)
            .env("RUSTUP_HOME", &rustup_home)
            .env("PATH", &path)
            .env("NIX_LD_USE_RESPONSE_FILE", "0")
            .env_remove("RUSTUP_TOOLCHAIN");
        run_cmd(&mut rustup, "rustup set profile minimal")?;

        let mut setup = kani_cargo_command(root, &kani_home, &rustup_home, &path);
        setup.args(["kani", "setup"]);
        run_cmd(&mut setup, "cargo kani setup")?;

        ensure_relative_kani_toolchain_symlink(&kani_home, &install_marker)?;
    }

    if let Some(limit_bytes) = max_mem_bytes {
        apply_as_rlimit(limit_bytes)?;
    }

    let mut cmd = kani_cargo_command(root, &kani_home, &rustup_home, &path);
    cmd.args(["kani", "-p", &args.package]);
    if let Some(harness) = &args.harness {
        cmd.args(["--harness", harness]);
    }
    cmd.args(&args.extra);
    run_cmd(&mut cmd, "cargo kani")
}

fn is_kani_installed(kani_bin: &Path, install_marker: &Path) -> bool {
    kani_bin.join("cargo-kani").is_file() && install_marker.join("toolchain").exists()
}

fn kani_cargo_command(root: &Path, kani_home: &Path, rustup_home: &Path, path: &OsStr) -> Command {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root)
        .env("KANI_HOME", kani_home)
        .env("RUSTUP_HOME", rustup_home)
        .env("PATH", path)
        .env("NIX_LD_USE_RESPONSE_FILE", "0")
        .env_remove("CARGO")
        .env_remove("RUSTC")
        .env_remove("RUSTDOC")
        .env_remove("RUSTUP_TOOLCHAIN");
    cmd
}

fn prepend_to_path(dir: &Path) -> Result<OsString> {
    let mut entries = vec![dir.to_path_buf()];
    if let Some(existing) = env::var_os("PATH") {
        entries.extend(env::split_paths(&existing));
    }
    env::join_paths(entries).context("failed to construct PATH")
}

/// Strips `cargo run`-injected package metadata environment variables so child
/// cargo subcommands (such as `cargo machete`) do not misdetect themselves as
/// running under `cargo run` for their own crate.
fn strip_cargo_run_env(cmd: &mut Command) {
    for (key, _) in env::vars_os() {
        let Some(name) = key.to_str() else {
            continue;
        };
        if name.starts_with("CARGO_PKG_")
            || matches!(
                name,
                "CARGO_BIN_NAME"
                    | "CARGO_CRATE_NAME"
                    | "CARGO_MANIFEST_DIR"
                    | "CARGO_MANIFEST_PATH"
                    | "CARGO_PRIMARY_PACKAGE"
            )
        {
            cmd.env_remove(name);
        }
    }
}

fn run_cmd(cmd: &mut Command, label: &str) -> Result<()> {
    strip_cargo_run_env(cmd);
    let status = cmd
        .status()
        .with_context(|| format!("failed to spawn `{label}`"))?;
    if !status.success() {
        bail!("`{label}` failed with exit status {status}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_LOCK: &str = r#"{
      "root": "root",
      "nodes": {
        "root": {
          "inputs": {
            "nixpkgs": "nixpkgs",
            "rust-overlay": "rust-overlay"
          }
        },
        "nixpkgs": {
          "locked": {
            "rev": "1c89083e451e891152365b799595cf7790a43325",
            "narHash": "sha256-Y1CiZ4SoBUjLQyQM/pY+rS2dXD3CHLPstF0lmOc73D4="
          }
        },
        "rust-overlay": {
          "locked": {
            "rev": "6ecf534a7c16e7c969f26838fdd8c93597ae93f3",
            "narHash": "sha256-+sgVNI2c67di+XIeMaz5KSei4T65kX68s5Nl0E5Gzbc="
          }
        }
      }
    }"#;

    #[test]
    fn workspace_root_resolves_two_levels_up() {
        let root = workspace_root_from_manifest_dir(Path::new("/work/repo/crates/xtask")).unwrap();
        assert_eq!(root, Path::new("/work/repo"));
        assert!(workspace_root_from_manifest_dir(Path::new("/")).is_err());
    }

    #[test]
    fn verify_lock_pins_accepts_matching_locks() {
        assert!(verify_lock_pins(SAMPLE_LOCK, SAMPLE_LOCK).is_ok());
    }

    #[test]
    fn verify_lock_pins_resolves_suffixed_nodes_and_follows_arrays() {
        let indirection_lock = r#"{
          "root": "custom_root",
          "nodes": {
            "custom_root": {
              "inputs": {
                "devenv": "devenv",
                "nixpkgs": "nixpkgs_2",
                "rust-overlay": ["devenv", "rust-overlay"]
              }
            },
            "devenv": {
              "inputs": {
                "rust-overlay": "rust-overlay_3"
              }
            },
            "nixpkgs": {
              "locked": {
                "rev": "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
                "narHash": "sha256-WRONGHASHWRONGHASHWRONGHASHWRONGHASHWRONGH="
              }
            },
            "nixpkgs_2": {
              "locked": {
                "rev": "1c89083e451e891152365b799595cf7790a43325",
                "narHash": "sha256-Y1CiZ4SoBUjLQyQM/pY+rS2dXD3CHLPstF0lmOc73D4="
              }
            },
            "rust-overlay_3": {
              "locked": {
                "rev": "6ecf534a7c16e7c969f26838fdd8c93597ae93f3",
                "narHash": "sha256-+sgVNI2c67di+XIeMaz5KSei4T65kX68s5Nl0E5Gzbc="
              }
            }
          }
        }"#;
        assert!(verify_lock_pins(SAMPLE_LOCK, indirection_lock).is_ok());
    }

    #[test]
    fn verify_lock_pins_rejects_mismatched_rev() {
        let changed = SAMPLE_LOCK.replace(
            "1c89083e451e891152365b799595cf7790a43325",
            "0000000000000000000000000000000000000000",
        );
        let err = verify_lock_pins(SAMPLE_LOCK, &changed).unwrap_err();
        assert!(err.to_string().contains("nixpkgs"));
        assert!(err.to_string().contains("rev"));
    }

    #[test]
    fn verify_lock_pins_rejects_mismatched_nar_hash() {
        let changed = SAMPLE_LOCK.replace(
            "sha256-+sgVNI2c67di+XIeMaz5KSei4T65kX68s5Nl0E5Gzbc=",
            "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        );
        let err = verify_lock_pins(SAMPLE_LOCK, &changed).unwrap_err();
        assert!(err.to_string().contains("rust-overlay"));
        assert!(err.to_string().contains("narHash"));
    }

    #[test]
    fn verify_lock_pins_rejects_cyclic_follows() {
        let cyclic = r#"{
          "root": "root",
          "nodes": {
            "root": {
              "inputs": {
                "nixpkgs": ["nixpkgs"],
                "rust-overlay": "rust-overlay"
              }
            },
            "rust-overlay": {
              "locked": {
                "rev": "6ecf534a7c16e7c969f26838fdd8c93597ae93f3",
                "narHash": "sha256-+sgVNI2c67di+XIeMaz5KSei4T65kX68s5Nl0E5Gzbc="
              }
            }
          }
        }"#;
        let err = verify_lock_pins(SAMPLE_LOCK, cyclic).unwrap_err();
        assert!(err.to_string().contains("follows depth"));
    }

    #[test]
    fn replace_dir_safely_swaps_and_preserves_on_error() {
        let base = env::temp_dir().join(format!("xtask-replace-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let src = base.join("merged");
        let dst = base.join("corpus/smoke");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&dst).unwrap();
        fs::write(dst.join("old"), b"old-data").unwrap();
        fs::write(src.join("new"), b"new-data").unwrap();

        // Missing source must leave dst intact.
        assert!(replace_dir_safely(&base.join("missing"), &dst).is_err());
        assert_eq!(fs::read(dst.join("old")).unwrap(), b"old-data");

        // Valid replacement swaps contents and leaves no staging directories behind.
        replace_dir_safely(&src, &dst).unwrap();
        assert!(!dst.join("old").exists());
        assert_eq!(fs::read(dst.join("new")).unwrap(), b"new-data");
        let siblings: Vec<_> = fs::read_dir(base.join("corpus"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(siblings, vec![OsString::from("smoke")]);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn append_fuzz_rustflags_preserves_existing_flags() {
        assert_eq!(
            append_fuzz_rustflags(None),
            OsString::from(FUZZ_CURVE25519_SERIAL_FLAG)
        );
        assert_eq!(
            append_fuzz_rustflags(Some(OsStr::new(""))),
            OsString::from(FUZZ_CURVE25519_SERIAL_FLAG)
        );
        assert_eq!(
            append_fuzz_rustflags(Some(OsStr::new("-C target-cpu=native"))),
            OsString::from(format!(
                "-C target-cpu=native {FUZZ_CURVE25519_SERIAL_FLAG}"
            ))
        );
    }

    #[test]
    fn is_kani_installed_requires_binary_and_toolchain() {
        let base = env::temp_dir().join(format!("xtask-kani-marker-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let kani_bin = base.join("bin");
        let install_marker = base.join("kani-0.68.0");
        fs::create_dir_all(&kani_bin).unwrap();
        fs::create_dir_all(&install_marker).unwrap();

        assert!(!is_kani_installed(&kani_bin, &install_marker));

        fs::write(kani_bin.join("cargo-kani"), b"stub").unwrap();
        assert!(!is_kani_installed(&kani_bin, &install_marker));

        fs::create_dir_all(install_marker.join("toolchain")).unwrap();
        assert!(is_kani_installed(&kani_bin, &install_marker));

        fs::remove_file(kani_bin.join("cargo-kani")).unwrap();
        assert!(!is_kani_installed(&kani_bin, &install_marker));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn resolve_kani_home_follows_precedence_and_ignores_empty() {
        let root = Path::new("/work/repo");
        let cwd = Path::new("/work/repo/crates/xtask");
        assert_eq!(
            resolve_kani_home(
                root,
                cwd,
                Some(OsStr::new("/custom/kani")),
                Some(OsStr::new("/state")),
            ),
            PathBuf::from("/custom/kani")
        );
        assert_eq!(
            resolve_kani_home(root, cwd, Some(OsStr::new("")), Some(OsStr::new("/state"))),
            PathBuf::from("/state/kani")
        );
        assert_eq!(
            resolve_kani_home(root, cwd, None, Some(OsStr::new("/state"))),
            PathBuf::from("/state/kani")
        );
        assert_eq!(
            resolve_kani_home(root, cwd, Some(OsStr::new("")), Some(OsStr::new(""))),
            PathBuf::from("/work/repo/target/kani-home")
        );
        assert_eq!(
            resolve_kani_home(root, cwd, None, None),
            PathBuf::from("/work/repo/target/kani-home")
        );
    }

    #[test]
    fn resolve_kani_home_absolutizes_relative_overrides() {
        let root = Path::new("/work/repo");
        let subdir = Path::new("/work/repo/crates/xtask");

        assert_eq!(
            resolve_kani_home(root, root, Some(OsStr::new(".kani-cache")), None),
            PathBuf::from("/work/repo/.kani-cache")
        );
        assert_eq!(
            resolve_kani_home(root, subdir, Some(OsStr::new("./.kani-cache")), None),
            PathBuf::from("/work/repo/crates/xtask/.kani-cache")
        );
        assert_eq!(
            resolve_kani_home(root, root, None, Some(OsStr::new(".devenv/state"))),
            PathBuf::from("/work/repo/.devenv/state/kani")
        );
        assert_eq!(
            resolve_kani_home(root, subdir, None, Some(OsStr::new("./state"))),
            PathBuf::from("/work/repo/crates/xtask/state/kani")
        );
    }

    #[test]
    fn ensure_relative_kani_toolchain_symlink_normalizes_repairs_and_preserves() {
        let base = env::temp_dir().join(format!("xtask-kani-symlink-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        let kani_home = base.join("kani-cache");
        let kani_bin = kani_home.join("bin");
        let install_marker = kani_home.join(format!("kani-{KANI_VERSION}"));
        let tc_name = "nightly-2026-08-21-x86_64-unknown-linux-gnu";
        let tc_dir = kani_home.join("rustup/toolchains").join(tc_name);
        let expected_rel = PathBuf::from(format!("../rustup/toolchains/{tc_name}"));

        // Missing install_marker is a no-op.
        ensure_relative_kani_toolchain_symlink(&kani_home, &install_marker).unwrap();

        fs::create_dir_all(&kani_bin).unwrap();
        fs::create_dir_all(&install_marker).unwrap();
        fs::create_dir_all(&tc_dir).unwrap();
        fs::write(kani_bin.join("cargo-kani"), b"stub").unwrap();

        // 1. Absolute symlink inside kani_home/rustup/toolchains is converted to relative.
        let link = install_marker.join("toolchain");
        symlink(&tc_dir, &link).unwrap();
        ensure_relative_kani_toolchain_symlink(&kani_home, &install_marker).unwrap();
        assert_eq!(fs::read_link(&link).unwrap(), expected_rel);
        assert!(is_kani_installed(&kani_bin, &install_marker));

        // 2. Existing valid relative symlink is preserved intact.
        ensure_relative_kani_toolchain_symlink(&kani_home, &install_marker).unwrap();
        assert_eq!(fs::read_link(&link).unwrap(), expected_rel);
        assert!(is_kani_installed(&kani_bin, &install_marker));

        // 3. Missing symlink is repaired from rustup/toolchains/.
        fs::remove_file(&link).unwrap();
        assert!(!is_kani_installed(&kani_bin, &install_marker));
        ensure_relative_kani_toolchain_symlink(&kani_home, &install_marker).unwrap();
        assert_eq!(fs::read_link(&link).unwrap(), expected_rel);
        assert!(is_kani_installed(&kani_bin, &install_marker));

        // 4. Relocated / broken absolute symlink is repaired to relative target.
        fs::remove_file(&link).unwrap();
        symlink(
            format!("/old-workspace/.kani-cache/rustup/toolchains/{tc_name}"),
            &link,
        )
        .unwrap();
        assert!(!is_kani_installed(&kani_bin, &install_marker));
        ensure_relative_kani_toolchain_symlink(&kani_home, &install_marker).unwrap();
        assert_eq!(fs::read_link(&link).unwrap(), expected_rel);
        assert!(is_kani_installed(&kani_bin, &install_marker));

        // 5. With multiple toolchains, rust-toolchain-version disambiguates repair.
        let other_tc =
            kani_home.join("rustup/toolchains/nightly-2026-01-01-x86_64-unknown-linux-gnu");
        fs::create_dir_all(&other_tc).unwrap();
        fs::write(
            install_marker.join("rust-toolchain-version"),
            format!("{tc_name}\n"),
        )
        .unwrap();
        fs::remove_file(&link).unwrap();
        ensure_relative_kani_toolchain_symlink(&kani_home, &install_marker).unwrap();
        assert_eq!(fs::read_link(&link).unwrap(), expected_rel);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn ensure_relative_kani_toolchain_symlink_removes_unrepairable_dangling_symlink() {
        let base = env::temp_dir().join(format!(
            "xtask-kani-dangling-symlink-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);

        let kani_home = base.join("kani-cache");
        let install_marker = kani_home.join(format!("kani-{KANI_VERSION}"));
        let link = install_marker.join("toolchain");
        fs::create_dir_all(&install_marker).unwrap();

        // Missing rustup/toolchains/ with dangling relative symlink removes link so setup won't EEXIST.
        symlink("../rustup/toolchains/nightly-missing", &link).unwrap();
        assert!(fs::symlink_metadata(&link).is_ok());
        assert!(!link.exists());
        ensure_relative_kani_toolchain_symlink(&kani_home, &install_marker).unwrap();
        assert_eq!(
            fs::symlink_metadata(&link).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );

        // Empty rustup/toolchains/ with dangling absolute symlink removes link as well.
        fs::create_dir_all(kani_home.join("rustup/toolchains")).unwrap();
        symlink(
            "/old-workspace/.kani-cache/rustup/toolchains/missing",
            &link,
        )
        .unwrap();
        ensure_relative_kani_toolchain_symlink(&kani_home, &install_marker).unwrap();
        assert_eq!(
            fs::symlink_metadata(&link).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );

        // Valid external symlink pointing to an existing directory is preserved untouched.
        let external = base.join("external-toolchain");
        fs::create_dir_all(&external).unwrap();
        symlink(&external, &link).unwrap();
        ensure_relative_kani_toolchain_symlink(&kani_home, &install_marker).unwrap();
        assert_eq!(fs::read_link(&link).unwrap(), external);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn find_toolchain_dir_name_treats_rust_toolchain_version_as_authoritative() {
        let base = env::temp_dir().join(format!(
            "xtask-kani-authoritative-version-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);

        let kani_home = base.join("kani-cache");
        let install_marker = kani_home.join(format!("kani-{KANI_VERSION}"));
        let toolchains_dir = kani_home.join("rustup/toolchains");
        let existing_tc = "nightly-2026-08-21-x86_64-unknown-linux-gnu";
        let link = install_marker.join("toolchain");

        fs::create_dir_all(&install_marker).unwrap();
        fs::create_dir_all(toolchains_dir.join(existing_tc)).unwrap();
        fs::write(
            install_marker.join("rust-toolchain-version"),
            "nightly-2026-09-01\n",
        )
        .unwrap();

        // Authoritative rust-toolchain-version must not fall back to unrelated nightly-* dirs.
        assert_eq!(
            find_toolchain_dir_name(&install_marker, &toolchains_dir).unwrap(),
            None
        );

        // With no symlink present, ensure_relative_kani_toolchain_symlink leaves it absent.
        ensure_relative_kani_toolchain_symlink(&kani_home, &install_marker).unwrap();
        assert_eq!(
            fs::symlink_metadata(&link).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );

        // With a dangling symlink pointing to a missing target, it is cleanly removed.
        symlink("../rustup/toolchains/nightly-2026-09-01", &link).unwrap();
        ensure_relative_kani_toolchain_symlink(&kani_home, &install_marker).unwrap();
        assert_eq!(
            fs::symlink_metadata(&link).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );

        // With a broken relocated symlink pointing to the unrelated toolchain, it is also removed
        // rather than repointed against the authoritative rust-toolchain-version.
        symlink(
            format!("/old-workspace/.kani-cache/rustup/toolchains/{existing_tc}"),
            &link,
        )
        .unwrap();
        ensure_relative_kani_toolchain_symlink(&kani_home, &install_marker).unwrap();
        assert_eq!(
            fs::symlink_metadata(&link).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn build_fuzz_check_args_with_and_without_local_corpus() {
        let scratch = Path::new("/work/repo/target/fuzz/check-corpus/protocol_json");
        let local = Path::new("/work/repo/fuzz/corpus/protocol_json");

        assert_eq!(
            build_fuzz_check_args("protocol_json", scratch, None),
            vec![
                OsString::from("run"),
                OsString::from("--target-dir"),
                OsString::from("../target/fuzz"),
                OsString::from("protocol_json"),
                OsString::from(scratch),
                OsString::from("--"),
                OsString::from(format!("-runs={DEFAULT_FUZZ_CHECK_RUNS}")),
                OsString::from(format!("-max_total_time={DEFAULT_FUZZ_CHECK_SECONDS}")),
                OsString::from("-len_control=0"),
                OsString::from("-timeout=10"),
                OsString::from("-rss_limit_mb=2048"),
            ]
        );

        assert_eq!(
            build_fuzz_check_args("protocol_json", scratch, Some(local)),
            vec![
                OsString::from("run"),
                OsString::from("--target-dir"),
                OsString::from("../target/fuzz"),
                OsString::from("protocol_json"),
                OsString::from(scratch),
                OsString::from(local),
                OsString::from("--"),
                OsString::from(format!("-runs={DEFAULT_FUZZ_CHECK_RUNS}")),
                OsString::from(format!("-max_total_time={DEFAULT_FUZZ_CHECK_SECONDS}")),
                OsString::from("-len_control=0"),
                OsString::from("-timeout=10"),
                OsString::from("-rss_limit_mb=2048"),
            ]
        );
    }

    #[test]
    fn dir_has_seed_files_detects_non_empty_regular_seeds() {
        let base = env::temp_dir().join(format!("xtask-corpus-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        // Missing directory returns false.
        assert!(!dir_has_seed_files(&base.join("missing")).unwrap());

        // Non-directory path returns false.
        fs::create_dir_all(&base).unwrap();
        let file_path = base.join("not-a-dir");
        fs::write(&file_path, b"data").unwrap();
        assert!(!dir_has_seed_files(&file_path).unwrap());

        // Empty directory returns false.
        let corpus = base.join("target");
        fs::create_dir_all(&corpus).unwrap();
        assert!(!dir_has_seed_files(&corpus).unwrap());

        // Directory containing only subdirectories returns false.
        fs::create_dir_all(corpus.join("nested")).unwrap();
        assert!(!dir_has_seed_files(&corpus).unwrap());

        // Dot-prefixed files (empty or non-empty) are ignored.
        fs::write(corpus.join(".gitkeep"), b"").unwrap();
        assert!(!dir_has_seed_files(&corpus).unwrap());
        fs::write(corpus.join(".gitkeep"), b"keep").unwrap();
        fs::write(corpus.join(".DS_Store"), b"mac").unwrap();
        assert!(!dir_has_seed_files(&corpus).unwrap());

        // Zero-byte regular files are ignored by libFuzzer.
        fs::write(corpus.join("empty-seed"), b"").unwrap();
        assert!(!dir_has_seed_files(&corpus).unwrap());

        // Directory with at least one >=1-byte non-dotfile seed returns true.
        fs::write(corpus.join("seed-1"), b"x").unwrap();
        assert!(dir_has_seed_files(&corpus).unwrap());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn parse_max_mem_bytes_handles_default_zero_custom_and_invalid() {
        assert_eq!(
            parse_max_mem_bytes(None).unwrap(),
            Some(DEFAULT_KANI_MAX_MEM_BYTES)
        );
        assert_eq!(
            parse_max_mem_bytes(Some(OsStr::new(""))).unwrap(),
            Some(DEFAULT_KANI_MAX_MEM_BYTES)
        );
        assert_eq!(parse_max_mem_bytes(Some(OsStr::new("0"))).unwrap(), None);
        assert_eq!(
            parse_max_mem_bytes(Some(OsStr::new("4294967296"))).unwrap(),
            Some(4_294_967_296)
        );
        assert!(parse_max_mem_bytes(Some(OsStr::new("-1"))).is_err());
        assert!(parse_max_mem_bytes(Some(OsStr::new("8G"))).is_err());
        assert!(parse_max_mem_bytes(Some(OsStr::new("not-a-number"))).is_err());
    }

    #[test]
    fn clamp_rlimit_never_exceeds_hard_limit() {
        let eight_gib = DEFAULT_KANI_MAX_MEM_BYTES;
        let four_gib = 4 * 1024 * 1024 * 1024;
        let sixteen_gib = 16 * 1024 * 1024 * 1024;

        // Unlimited hard limit applies requested soft limit and preserves unlimited hard limit.
        assert_eq!(
            clamp_rlimit(
                Rlimit {
                    current: None,
                    maximum: None,
                },
                eight_gib,
            ),
            Rlimit {
                current: Some(eight_gib),
                maximum: None,
            }
        );

        // Higher hard limit applies requested soft limit and preserves hard limit.
        assert_eq!(
            clamp_rlimit(
                Rlimit {
                    current: Some(sixteen_gib),
                    maximum: Some(sixteen_gib),
                },
                eight_gib,
            ),
            Rlimit {
                current: Some(eight_gib),
                maximum: Some(sixteen_gib),
            }
        );

        // Stricter hard limit clamps soft limit down so setrlimit never fails.
        assert_eq!(
            clamp_rlimit(
                Rlimit {
                    current: Some(four_gib),
                    maximum: Some(four_gib),
                },
                eight_gib,
            ),
            Rlimit {
                current: Some(four_gib),
                maximum: Some(four_gib),
            }
        );
    }
}
