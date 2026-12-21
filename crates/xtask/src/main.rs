//! Workspace automation tasks for `berrit-runners`.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use serde_json::{Map, Value};

const PINNED_INPUTS: [&str; 2] = ["nixpkgs", "rust-overlay"];
const DEFAULT_PROPTEST_CASES: &str = "1000";
const DEFAULT_FUZZ_SECONDS: u64 = 60;
const KANI_VERSION: &str = "0.68.0";
const FUZZ_CURVE25519_SERIAL_FLAG: &str = r#"--cfg curve25519_dalek_backend="serial""#;

#[derive(Debug, Parser)]
#[command(name = "xtask", about = "Workspace automation for berrit-runners")]
struct Cli {
    #[command(subcommand)]
    command: Task,
}

#[derive(Debug, Subcommand)]
enum Task {
    /// Run all repository checks (pins, fmt, deny, machete, clippy, nextest, fuzz build when nightly is available, actionlint).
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
    /// Format-check and build fuzz targets without running them.
    #[arg(long, conflicts_with_all = ["merge", "seconds"])]
    check: bool,
    /// Minimize committed corpus with newly found corpus inputs.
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

    eprintln!("==> actionlint");
    run_actionlint(root)?;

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

fn run_actionlint(root: &Path) -> Result<()> {
    let workflows_dir = root.join(".github/workflows");
    if !workflows_dir.is_dir() {
        bail!(
            "workflows directory does not exist: {}",
            workflows_dir.display()
        );
    }

    let mut workflows: Vec<PathBuf> = fs::read_dir(&workflows_dir)
        .with_context(|| format!("failed to read {}", workflows_dir.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("failed to enumerate {}", workflows_dir.display()))?
        .into_iter()
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_file()
                && matches!(
                    path.extension().and_then(OsStr::to_str),
                    Some("yml" | "yaml")
                )
        })
        .collect();
    workflows.sort();

    if workflows.is_empty() {
        bail!("no workflow files found in {}", workflows_dir.display());
    }

    let mut cmd = Command::new("actionlint");
    for candidate in [".github/actionlint.yaml", ".github/actionlint.yml"] {
        let config_path = root.join(candidate);
        if config_path.is_file() {
            cmd.arg("-config-file").arg(&config_path);
            break;
        }
    }
    cmd.args(&workflows).current_dir(root);
    run_cmd(&mut cmd, "actionlint")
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

        let mut cmd = nightly_cargo_fuzz(&fuzz_dir, &nightly_bin)?;
        cmd.args(["build", "--target-dir", "../target/fuzz"]);
        if let Some(target) = &args.target {
            let known = list_fuzz_targets(&fuzz_dir, &nightly_bin)?;
            ensure_known_target(target, &known)?;
            cmd.arg(target);
        }
        return run_cmd(&mut cmd, "cargo fuzz build");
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
        let committed = fuzz_dir.join("corpus").join(target);
        fs::create_dir_all(&found)
            .with_context(|| format!("failed to create {}", found.display()))?;
        fs::create_dir_all(&committed)
            .with_context(|| format!("failed to create {}", committed.display()))?;

        let mut run = nightly_cargo_fuzz(&fuzz_dir, &nightly_bin)?;
        run.args(["run", "--target-dir", "../target/fuzz", target])
            .arg(&found)
            .arg(&committed)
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

fn merge_fuzz_corpora(
    root: &Path,
    fuzz_dir: &Path,
    nightly_bin: &Path,
    targets: &[String],
) -> Result<()> {
    for target in targets {
        let merged = root.join("target/fuzz/merged").join(target);
        let found = root.join("target/fuzz/corpus").join(target);
        let committed = fuzz_dir.join("corpus").join(target);

        if merged.exists() {
            fs::remove_dir_all(&merged)
                .with_context(|| format!("failed to clean {}", merged.display()))?;
        }
        fs::create_dir_all(&merged)
            .with_context(|| format!("failed to create {}", merged.display()))?;
        fs::create_dir_all(&found)
            .with_context(|| format!("failed to create {}", found.display()))?;
        fs::create_dir_all(&committed)
            .with_context(|| format!("failed to create {}", committed.display()))?;

        let mut cmd = nightly_cargo_fuzz(fuzz_dir, nightly_bin)?;
        cmd.args(["run", "--target-dir", "../target/fuzz", target])
            .arg(&merged)
            .arg(&committed)
            .arg(&found)
            .args([
                "--",
                "-set_cover_merge=1",
                "-timeout=10",
                "-rss_limit_mb=2048",
            ]);
        run_cmd(&mut cmd, &format!("cargo fuzz merge {target}"))?;

        replace_dir_safely(&merged, &committed)?;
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

fn run_kani(root: &Path, args: &KaniArgs) -> Result<()> {
    let kani_home = env::var_os("DEVENV_STATE")
        .filter(|v| !v.is_empty())
        .map_or_else(
            || root.join("target/kani-home"),
            |state| PathBuf::from(state).join("kani"),
        );
    let rustup_home = kani_home.join("rustup");
    let kani_bin = kani_home.join("bin");
    let path = prepend_to_path(&kani_bin)?;

    let install_marker = kani_home.join(format!("kani-{KANI_VERSION}"));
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
}
