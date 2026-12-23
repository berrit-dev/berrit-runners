# Berrit Runners

Self-hosted CI runner for Berrit, written in Rust and packaged with Nix as a standalone binary, a NixOS module, and layered OCI container images.

See the [Berrit runner documentation](https://docs.berrit.dev/guides/runners/) for how runners work, job execution details, and API registration.

## Quickstart

### 1. Generate a keypair

Every runner authenticates with a hybrid **ML-DSA-65 + Ed25519** keypair:

```bash
nix run github:berrit-dev/berrit-runners -- keygen --output-dir ./keys
```

This creates `./keys` (`0700`) containing private keys `ml.key`, `ed.key` (`0600`) and public keys `ml.pub`, `ed.pub` (`0644`).

<details>
<summary>Other ways to generate keys (OpenSSL 3.5+, Cargo, Container)</summary>

**OpenSSL 3.5+**

```bash
openssl genpkey -algorithm ML-DSA-65 -out ml.key && openssl pkey -in ml.key -pubout -out ml.pub
openssl genpkey -algorithm ED25519 -out ed.key && openssl pkey -in ed.key -pubout -out ed.pub
chmod 600 ml.key ed.key
```

**Build from source with Cargo**

```bash
cargo build --release -p berrit-runner
./target/release/berrit-runner keygen --output-dir ./keys
```

**Container image** (`ghcr.io/berrit-dev/berrit-runner:latest` is a placeholder ref; load it locally from the flake first as shown in [OCI Container Image](#oci-container-image))

```bash
mkdir -p ./keys
podman run --rm --userns=keep-id:uid=1000,gid=1000 \
  -v ./keys:/keys \
  ghcr.io/berrit-dev/berrit-runner:latest \
  keygen --output-dir /keys/out
```

For Docker or rootful Podman, omit `--userns=...` and ensure `./keys` is writable by UID `1000` so `keygen` can create and own `/keys/out`.

</details>

### 2. Register the runner in Berrit

1. In Berrit, open **Org Settings → Runners → Add a runner**.
2. Paste the contents of `ml.pub` and `ed.pub`.
3. Copy the generated **Runner ID**.

Each runner instance needs its own keypair and Runner ID (set `capacity` to run multiple concurrent jobs on a single runner). For API or operator-managed registration—including ephemeral runners—see the [Berrit runner documentation](https://docs.berrit.dev/guides/runners/).

### 3. Deploy the runner

Run your registered runner with the [NixOS Module](#nixos-module) or an [OCI Container Image](#oci-container-image) below, or run `berrit-runner run` directly using the CLI/TOML reference at the bottom of this page.

---

## NixOS Module

Add `github:berrit-dev/berrit-runners` to your system flake and import `berrit-runners.nixosModules.default` (`package` defaults to this flake's `berrit-runner` for your host system):

```nix
# flake.nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    berrit-runners.url = "github:berrit-dev/berrit-runners";
  };

  outputs =
    { nixpkgs, berrit-runners, ... }:
    {
      nixosConfigurations.ci-host = nixpkgs.lib.nixosSystem {
        system = "x86_64-linux";
        modules = [
          berrit-runners.nixosModules.default
          ./configuration.nix
        ];
      };
    };
}
```

`./configuration.nix` is your NixOS host configuration where you define one or more named runner instances under `services.berrit-runner.instances.<name>`, as shown below:

```nix
# configuration.nix
{ pkgs, ... }:
{
  services.berrit-runner.instances.ci-main = {
    serverUrl = "https://app.berrit.dev";
    # Managed at runtime via agenix, sops-nix, or root-owned 0400 files
    runnerIdFile = "/run/secrets/berrit/ci-main-runner-id";
    mlDsaKeyFile = "/run/secrets/berrit/ci-main-ml.key";
    ed25519KeyFile = "/run/secrets/berrit/ci-main-ed.key";

    capacity = 4;
    nixSupport = {
      enable = true;
      direnv = true;
      devenv = true;
    };
    extraPackages = [ pkgs.jq ];
  };
}
```

> **Security:** Provision `mlDsaKeyFile`, `ed25519KeyFile`, and `runnerIdFile` with a secrets manager such as [agenix](https://github.com/ryantm/agenix) or [sops-nix](https://github.com/Mic92/sops-nix) (or root-owned `0400` files outside `/nix/store`). Never pass Nix path literals (such as `./ml.key`), which copy secrets into the world-readable `/nix/store`—the module rejects `/nix/store` paths at evaluation time and loads secret files at runtime via systemd `LoadCredential` so the unprivileged runner user never needs direct read access to `/run/secrets`.

<details>
<summary>Bubblewrap isolation and hardening</summary>

Set `isolation.mode = "bubblewrap"` to sandbox job subprocesses in Linux namespaces (provision `mlDsaKeyFile` and `ed25519KeyFile` at runtime via [agenix](https://github.com/ryantm/agenix), [sops-nix](https://github.com/Mic92/sops-nix), or root-owned `0400` files):

```nix
# configuration.nix
{
  # Required for unprivileged Bubblewrap user namespaces on NixOS
  security.allowUserNamespaces = true;

  services.berrit-runner.instances.sandbox = {
    serverUrl = "https://app.berrit.dev";
    runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819202";
    # Managed at runtime via agenix, sops-nix, or root-owned 0400 files
    mlDsaKeyFile = "/run/secrets/berrit/sandbox-ml.key";
    ed25519KeyFile = "/run/secrets/berrit/sandbox-ed.key";

    capacity = 2;
    isolation = {
      mode = "bubblewrap";
      bubblewrap = {
        bindNixStore = true;
        bindNixDaemon = true;
        shareNet = true;
        useNixosDefaults = true;
        extraRoBinds = [ ];
      };
    };

    nixSupport = {
      enable = true;
      direnv = true;
      devenv = true;
    };
  };
}
```

**Stable workdirs and mount rules**

- In `bubblewrap` mode, each job checkout is mounted at fixed `/workspace` (`--chdir /workspace`), and the per-scope bare Git mirror's `objects/` directory is mounted read-only at `/run/berrit-git-objects` (with `.git/objects/info/alternates` rewritten accordingly so host `state_dir` paths never leak into the sandbox).
- In `process-group` mode, jobs run in deterministic `<state_dir>/work/slot-<N>/repo` directories (`0..capacity`), wiped before and after each job so incremental builds keep stable checkout paths across runs.
- `extraRoBinds` / `extra_ro_binds` entries must be normalized absolute paths without trailing `/`, `.`, `..`, or ASCII control characters, and must not target reserved sandbox mountpoints (`/`, `/proc`, `/dev`, `/tmp`, `/workspace`, `/run/berrit-git-objects`, `/nix/store`, `/nix/var/nix/daemon-socket`).

**Systemd hardening**

- Each enabled instance gets its own unprivileged system user and `0700` `StateDirectory` (`/var/lib/berrit-runner/<name>`, `UMask = "0077"`).
- `nixSupport.enable` exposes the Nix daemon socket without adding runner users to `nix.settings.trusted-users`.
- Units run with `NoNewPrivileges = true`, empty capability sets, `ProtectSystem = "strict"`, `ProtectHome = true`, `PrivateTmp = true`, `PrivateDevices = true`, and `KillMode = "mixed"` (`TimeoutStopSec = shutdownGraceSeconds + 15`) so `nixos-rebuild switch` drains active jobs cleanly without unregistering persistent runners. In `bubblewrap` mode, `RestrictNamespaces`, `ProtectKernelTunables`, `ProtectKernelLogs`, and `ProtectHostname` are relaxed solely so unprivileged `bwrap` can mount a fresh `/proc` inside its namespace.

</details>

<details>
<summary>All NixOS module options (services.berrit-runner.instances.&lt;name&gt;)</summary>

Instance names `<name>` must match `^[a-z0-9][a-z0-9_-]*$` and be at most 17 characters (so `berrit-runner-<name>` fits Linux's 31-character username limit).

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `enable` | `bool` | `true` | Enable this runner instance (`berrit-runner-<name>.service`). |
| `package` | `package` | Flake's `berrit-runner` | `berrit-runner` package to run (`pkgs.berrit-runner` if imported outside the flake). |
| `serverUrl` | `singleLineStr` | `"https://app.berrit.dev"` | Base URL of the Berrit server (`https://` or `http://`). |
| `runnerId` | `nullOr singleLineStr` | `null` | Registered runner UUID (mutually exclusive with `runnerIdFile`; unique across enabled instances). |
| `runnerIdFile` | `nullOr singleLineStr` | `null` | Absolute runtime path outside `/nix/store` containing the runner UUID (`LoadCredential`). |
| `mlDsaKeyFile` | `singleLineStr` | *(required)* | Absolute runtime path outside `/nix/store` to the ML-DSA-65 PKCS#8 private key PEM (loaded via systemd `LoadCredential`). |
| `ed25519KeyFile` | `singleLineStr` | *(required)* | Absolute runtime path outside `/nix/store` to the Ed25519 PKCS#8 private key PEM (loaded via systemd `LoadCredential`). |
| `capacity` | `int` (`1..=100`) | `1` | Maximum concurrent jobs. Must be `1` when `ephemeral = true`. |
| `ephemeral` | `bool` | `false` | Run a single job and exit cleanly (`Restart = "no"`). Requires `capacity = 1` and API/operator registration with `"ephemeral": true`. |
| `heartbeatSeconds` | `int` (`1..=30`) | `15` | Heartbeat and cancellation-poll interval in seconds. |
| `pollTimeoutSeconds` | `int` (`0..=25`) | `25` | Long-poll timeout in seconds when polling Berrit for jobs. |
| `cacheMaxBytes` | `unsigned int` | `53687091200` (50 GiB) | Max combined disk bytes retained across cached repository scopes. |
| `cacheMaxAgeSeconds` | `unsigned int` | `2592000` (30 days) | Max age in seconds for unkept cached repository scopes. |
| `unregisterOnShutdown` | `nullOr bool` | `null` | Unregister the runner on `SIGTERM`/`SIGINT` before completion. `null` keeps the binary default (`false` for persistent, `true` for ephemeral). |
| `shutdownGraceSeconds` | `unsigned int` | `30` | Seconds to wait for active jobs on `SIGTERM` before force-killing (`TimeoutStopSec = shutdownGraceSeconds + 15`). |
| `logFormat` | `"pretty" \| "json" \| "compact"` | `"compact"` | Structured tracing log format emitted to journald. |
| `isolation.mode` | `"process-group" \| "bubblewrap"` | `"process-group"` | Job subprocess isolation backend (`"bubblewrap"` requires `security.allowUserNamespaces = true`). |
| `isolation.bubblewrap.bindNixStore` | `bool` | `true` | Mount `/nix/store` read-only inside Bubblewrap sandboxes. |
| `isolation.bubblewrap.bindNixDaemon` | `bool` | `nixSupport.enable && config.nix.enable` | Bind-mount `/nix/var/nix/daemon-socket` inside Bubblewrap sandboxes (requires `nix.enable = true`). |
| `isolation.bubblewrap.shareNet` | `bool` | `true` | Share the host network namespace inside Bubblewrap sandboxes. |
| `isolation.bubblewrap.useNixosDefaults` | `bool` | `true` | Mount standard NixOS read-only host paths (`/bin`, `/usr`, `/etc/ssl`, `/etc/static`, `/etc/nix`, `/etc/resolv.conf`, `/etc/hosts`, `/etc/nsswitch.conf`, `/etc/passwd`, `/etc/group`, `/run/current-system/sw`). |
| `isolation.bubblewrap.extraRoBinds` | `listOf singleLineStr` | `[ ]` | Additional normalized absolute host paths (no trailing `/`, `.`, `..`, control chars, or reserved sandbox mountpoints) mounted read-only inside Bubblewrap sandboxes. |
| `nixSupport.enable` | `bool` | `true` | Add `config.nix.package` to service `PATH` and set `NIX_REMOTE = "daemon"` when `config.nix.enable` is true. |
| `nixSupport.direnv` | `bool` | `true` | Add `pkgs.direnv` to the runner service `PATH`. |
| `nixSupport.devenv` | `bool` | `false` | Add `pkgs.devenv` to the runner service `PATH`. |
| `extraPackages` | `listOf package` | `[ ]` | Additional packages appended to the runner service `PATH`. |
| `extraEnvironment` | `attrsOf str` | `{ }` | Extra env vars on the systemd unit (e.g. `RUST_LOG`). Must not set `PATH` or `BERRIT_*`. Only allowlisted vars (`LANG`, `LC_ALL`, `TZ`, `TERM`, `SSL_CERT_FILE`, `NIX_SSL_CERT_FILE`, `NIX_REMOTE`, `NIX_PATH`, `NIX_CONF_DIR`) reach job subprocesses. |
| `user` | `singleLineStr` | `"berrit-runner-<name>"` | Non-root Unix user running this instance (must be unique per enabled instance). |
| `group` | `singleLineStr` | `"berrit-runner-<name>"` | Unix group running this instance. |
| `createUser` | `bool` | `true` | Declaratively create the system user and group. |

</details>

---

## OCI Container Image

> **Note:** `ghcr.io/berrit-dev/berrit-runner:latest` and `ghcr.io/berrit-dev/berrit-runner:minimal` are **placeholder image references** until pre-built images are published to a container registry. Until then, stream and load either image straight from the flake with no registry required.

Build and load either image directly into Podman (or pipe to `docker load` for Docker):

```bash
# Full Nix-capable image (loads ghcr.io/berrit-dev/berrit-runner:latest)
nix run github:berrit-dev/berrit-runners#oci-image | podman load

# Minimal non-Nix image (loads ghcr.io/berrit-dev/berrit-runner:minimal)
nix run github:berrit-dev/berrit-runners#oci-image-minimal | podman load
```

Run a persistent runner with mounted private keys and a state volume:

```bash
podman run -d --name berrit-runner \
  --restart unless-stopped \
  --userns=keep-id:uid=1000,gid=1000 \
  -v /path/to/keys/ml.key:/run/secrets/ml.key:ro \
  -v /path/to/keys/ed.key:/run/secrets/ed.key:ro \
  -v berrit-runner-state:/var/lib/berrit-runner \
  -e BERRIT_SERVER_URL="https://app.berrit.dev" \
  -e BERRIT_RUNNER_ID="0193b4c8-7f2e-7a51-9c3d-5e6f70819203" \
  -e BERRIT_ML_DSA_KEY_FILE="/run/secrets/ml.key" \
  -e BERRIT_ED25519_KEY_FILE="/run/secrets/ed.key" \
  -e BERRIT_CAPACITY=2 \
  ghcr.io/berrit-dev/berrit-runner:latest
```

Both images run as non-root UID/GID `1000:1000` (`runner:runner`) with `BERRIT_STATE_DIR=/var/lib/berrit-runner`. On rootless Podman, `--userns=keep-id:uid=1000,gid=1000` maps your host user to container `1000:1000` so `0600` key mounts are readable; on Docker or rootful Podman, omit `--userns=...` and ensure host key files are owned by `1000:1000` (`chown 1000:1000 ml.key ed.key`). You can also mount a TOML config (`-e BERRIT_CONFIG=/etc/berrit/runner.toml`) or enable Bubblewrap (`-e BERRIT_ISOLATION=bubblewrap`) if your runtime permits unprivileged user namespaces.

<details>
<summary>Sharing a host Nix daemon (read-only rootfs)</summary>

By default, `oci-image` includes self-contained single-user Nix with a pre-populated `/nix/var/nix/db/db.sqlite` and GC roots. To share a host Nix daemon with a `--read-only` root filesystem instead (both images pre-create `/nix/var/nix/daemon-socket`):

```bash
podman run -d --name berrit-runner-daemon \
  --read-only \
  --userns=keep-id:uid=1000,gid=1000 \
  --tmpfs /tmp:rw,nosuid,nodev \
  --tmpfs /home/runner:rw,nosuid,nodev,uid=1000,gid=1000,mode=0700 \
  -e NIX_REMOTE=daemon \
  -v /nix/var/nix/daemon-socket:/nix/var/nix/daemon-socket \
  -v /nix/store:/nix/store:ro \
  -v /path/to/keys/ml.key:/run/secrets/ml.key:ro \
  -v /path/to/keys/ed.key:/run/secrets/ed.key:ro \
  -v berrit-runner-state:/var/lib/berrit-runner \
  -e BERRIT_SERVER_URL="https://app.berrit.dev" \
  -e BERRIT_RUNNER_ID="0193b4c8-7f2e-7a51-9c3d-5e6f70819203" \
  -e BERRIT_ML_DSA_KEY_FILE="/run/secrets/ml.key" \
  -e BERRIT_ED25519_KEY_FILE="/run/secrets/ed.key" \
  ghcr.io/berrit-dev/berrit-runner:latest
```

> **Note:** Bind-mounting `/nix/store:/nix/store:ro` replaces the image's baked `/nix/store`, so the image must be built or loaded on the same host (ensuring its closure exists in the host store). Omit `--userns=...` on Docker or rootful Podman.

</details>

<details>
<summary>Ephemeral single-job containers</summary>

Ephemeral runners must be registered via Berrit's API or an operator with `"ephemeral": true` and `"capacity": 1` (see the [Berrit runner documentation](https://docs.berrit.dev/guides/runners/); the Web UI registers persistent runners).

With `BERRIT_EPHEMERAL=true`, the runner executes a single job and exits cleanly while Berrit automatically removes the runner upon completion. `BERRIT_UNREGISTER_ON_SHUTDOWN` defaults to `true` for ephemeral runners so an early `SIGTERM`/`SIGINT` still cleans up the registration.

```bash
podman run --rm \
  --userns=keep-id:uid=1000,gid=1000 \
  -v /path/to/keys/ml.key:/run/secrets/ml.key:ro \
  -v /path/to/keys/ed.key:/run/secrets/ed.key:ro \
  -e BERRIT_SERVER_URL="https://app.berrit.dev" \
  -e BERRIT_RUNNER_ID="0193b4c8-7f2e-7a51-9c3d-5e6f70819203" \
  -e BERRIT_ML_DSA_KEY_FILE="/run/secrets/ml.key" \
  -e BERRIT_ED25519_KEY_FILE="/run/secrets/ed.key" \
  -e BERRIT_EPHEMERAL=true \
  -e BERRIT_CAPACITY=1 \
  ghcr.io/berrit-dev/berrit-runner:minimal
```

*(Omit `--userns=...` on Docker or rootful Podman.)*

</details>

<details>
<summary>Customizing the OCI image in Nix (.override and lib.mkOciImage)</summary>

Both `packages.<system>.oci-image` and `packages.<system>.oci-image-minimal` are built with `lib.makeOverridable` ([`nix/oci.nix`](nix/oci.nix)), so you can customize them with `.override` or call `berrit-runners.lib.mkOciImage` directly:

```nix
# Override the flake's OCI image package
myRunnerImage = berrit-runners.packages.${system}.oci-image.override {
  imageName = "registry.example.com/ci/berrit-runner";
  tag = "v1";
  includeDevenv = false;
  extraPackages = [ pkgs.jq pkgs.curl ];
  extraEnv = [
    "BERRIT_LOG_FORMAT=json"
    "RUST_LOG=info"
  ];
};

# Or call lib.mkOciImage directly
customImage = berrit-runners.lib.mkOciImage {
  inherit pkgs;
  berrit-runner = berrit-runners.packages.${system}.berrit-runner;
  imageName = "registry.example.com/ci/berrit-runner-minimal";
  tag = "v1-minimal";
  includeNix = false;
  includeDevenv = false;
  includeDirenv = false;
  includeBubblewrap = true;
  uid = 2000;
  gid = 2000;
  username = "ci_runner";
  groupname = "ci_runner";
};
```

| Parameter | Default | Description |
| --- | --- | --- |
| `pkgs` | *(required)* | Nixpkgs attribute set (pre-bound on flake `oci-image*` packages). |
| `berrit-runner` | *(required)* | `berrit-runner` derivation (pre-bound on flake `oci-image*` packages). |
| `imageName` | `"ghcr.io/berrit-dev/berrit-runner"` | Lowercase OCI repository reference (optional `registry[:port]/...`, no tag). |
| `tag` | `"latest"` (`"minimal"` for `oci-image-minimal`) | OCI image tag, or `null` to derive a content-hash tag automatically. |
| `version` | `berrit-runner.version or "0.0.0"` | Value for the `org.opencontainers.image.version` OCI label. |
| `includeNix` | `true` (`false` for `oci-image-minimal`) | Include `nix`, `xz`, `/etc/nix/nix.conf`, pre-populated `db.sqlite`, and GC roots. |
| `includeDevenv` | `includeNix` (`false` for `oci-image-minimal`) | Include `pkgs.devenv` (requires `includeNix = true`). |
| `includeDirenv` | `true` (`false` for `oci-image-minimal`) | Include `pkgs.direnv`. |
| `includeBubblewrap` | `true` | Include `pkgs.bubblewrap` and `/nix/var/nix/daemon-socket` mountpoint. |
| `extraPackages` | `[ ]` | Extra derivations added to `PATH` (and registered in `db.sqlite` when `includeNix = true`). |
| `extraEnv` | `[ ]` | Extra `"KEY=VALUE"` entries (must not set `PATH` or duplicate keys; overrides matching defaults cleanly). |
| `uid` / `gid` | `1000` / `1000` | Non-root numeric UID/GID (`1..=2147483647`, `!= 65534`). |
| `username` / `groupname` | `"runner"` / `"runner"` | Unix user/group names (`^[a-z_][a-z0-9_-]*$`, `<= 31` chars, neither `root` nor `nobody`). |
| `nixConfig` | `experimental-features = nix-command flakes`<br>`sandbox = false`<br>`build-users-group =` | Contents of `/etc/nix/nix.conf` when `includeNix = true`. |
| `maxLayers` | `100` | Maximum OCI image layers (`2..=125`). |

</details>

---

## Reference & Development

<details>
<summary>Caching and incremental builds</summary>

When a check declares `cache` paths in `checks.toml`, `berrit-runner` accelerates cache restore and save with copy-on-write reflinks (`FICLONE`) when supported by the filesystem, falling back to in-kernel `copy_file_range` and buffered I/O while preserving source `mtime`s. Combined with stable checkout paths (`/workspace` under Bubblewrap and `<state_dir>/work/slot-<N>/repo` under `process-group`), build tools keep incremental artifacts warm across jobs.

For Rust repositories, point `CARGO_HOME` at an untracked directory such as `.cargo-cache` instead of `.cargo` so caching dependencies never clobbers a tracked `.cargo/config.toml`:

```toml
# checks.toml
[[check]]
name = "check"
on = ["train"]
paths = ["**"]
required = true
run = "CARGO_HOME=\"$PWD/.cargo-cache\" just check"
cache = [".cargo-cache", "target"]
```

Add `.cargo-cache/` (and `.kani-cache/` if caching Kani with `BERRIT_KANI_HOME="$PWD/.kani-cache"`) to `.gitignore`.

</details>

<details>
<summary>Flake outputs</summary>

Flake URL: **`github:berrit-dev/berrit-runners`** — Supported platforms: `x86_64-linux`, `aarch64-linux`.

| Output | Description |
| --- | --- |
| `packages.<system>.default` / `berrit-runner` | The `berrit-runner` binary. |
| `packages.<system>.oci-image` | Nix-capable layered OCI image streamer (`streamLayeredImage` executable; default placeholder ref `ghcr.io/berrit-dev/berrit-runner:latest`). |
| `packages.<system>.oci-image-minimal` | Minimal non-Nix layered OCI image streamer (`tag = "minimal"`, `includeNix = false`, `includeDevenv = false`, `includeDirenv = false`, `includeBubblewrap = true`). |
| `apps.<system>.default` / `berrit-runner` | Run `berrit-runner` directly via `nix run`. |
| `apps.<system>.oci-image` | Stream the Nix-capable OCI image tar archive to stdout. |
| `apps.<system>.oci-image-minimal` | Stream the minimal OCI image tar archive to stdout. |
| `nixosModules.default` / `berrit-runner` | NixOS module (`services.berrit-runner.instances.<name>`), defaulting `package` to this flake's `berrit-runner`. |
| `overlays.default` | Adds `pkgs.berrit-runner` to a Nixpkgs overlay. |
| `lib.mkOciImage` | Overridable OCI image builder function ([`nix/oci.nix`](nix/oci.nix)). |
| `devShells.<system>.default` | Development shell with Rust toolchain, `cargo-nextest`, `cargo-deny`, `cargo-machete`, `cargo-fuzz`, `curl`, `git`, `openssl`, `bubblewrap`, `just`, `patchelf`, and `rustup`. |
| `checks.<system>.*` | `berrit-runner-build`, `berrit-runner-fmt`, `berrit-runner-fuzz-fmt`, `berrit-runner-clippy`, `berrit-runner-nextest`, `nixos-module-eval`, `nixos-vm-test`, `oci-image-check`. |

</details>

<details>
<summary>CLI flags, environment variables, and TOML configuration</summary>

**Subcommands**

- `berrit-runner run [OPTIONS]` — Run the runner daemon.
- `berrit-runner keygen --output-dir <DIR> [--force | --if-missing] [--json]` — Generate a hybrid ML-DSA-65 + Ed25519 keypair.
- `berrit-runner fingerprint --ml-dsa-key <PATH> --ed25519-key <PATH> [--json]` — Print the SHA-256 fingerprint (and public PEMs with `--json`) for private or public key PEM files.
- `berrit-runner version` — Print `berrit-runner <version>`.

**`berrit-runner run` options**

Precedence (highest to lowest): **CLI flags** → **`BERRIT_*` environment variables** → **TOML config file** → **built-in defaults**. Unknown TOML keys are rejected. Log filtering uses `RUST_LOG` (default: `info`, written to `stderr`).

| CLI Flag | Environment Variable | TOML Key | Default / Requirement |
| --- | --- | --- | --- |
| `-c, --config <PATH>` | `BERRIT_CONFIG` | — | Optional TOML config path. |
| `--server-url <URL>` | `BERRIT_SERVER_URL` | `server_url` | **Required** (`https://` or `http://`). |
| `--runner-id <UUID>` | `BERRIT_RUNNER_ID` | `runner_id` | **Required** (mutually exclusive with `runner_id_file`). |
| `--runner-id-file <PATH>` | `BERRIT_RUNNER_ID_FILE` | `runner_id_file` | **Required** if `runner_id` is unset (trimmed UUID file). |
| `--ml-dsa-key-file <PATH>` | `BERRIT_ML_DSA_KEY_FILE` | `ml_dsa_key_file` | **Required** (ML-DSA-65 PKCS#8 private PEM). |
| `--ed25519-key-file <PATH>` | `BERRIT_ED25519_KEY_FILE` | `ed25519_key_file` | **Required** (Ed25519 PKCS#8 private PEM). |
| `--state-dir <PATH>` | `BERRIT_STATE_DIR` | `state_dir` | **Required** (set to `/var/lib/berrit-runner` in OCI images). |
| `--capacity <1..=100>` | `BERRIT_CAPACITY` | `capacity` | `1` (must be `1` if `ephemeral = true`). |
| `--ephemeral[=<BOOL>]` | `BERRIT_EPHEMERAL` | `ephemeral` | `false` (requires `capacity = 1` and `"ephemeral": true` registration). |
| `--heartbeat-secs <1..=30>` | `BERRIT_HEARTBEAT_SECS` | `heartbeat_secs` | `15` |
| `--poll-timeout-secs <0..=25>` | `BERRIT_POLL_TIMEOUT_SECS` | `poll_timeout_secs` | `25` |
| `--cache-max-bytes <U64>` | `BERRIT_CACHE_MAX_BYTES` | `cache_max_bytes` | `53687091200` (50 GiB) |
| `--cache-max-age-secs <I64>` | `BERRIT_CACHE_MAX_AGE_SECS` | `cache_max_age_secs` | `2592000` (30 days; must be `>= 0`) |
| `--isolation <MODE>` | `BERRIT_ISOLATION` | `isolation.mode` | `process-group` (`process-group` or `bubblewrap`) |
| `--unregister-on-shutdown[=<BOOL>]` | `BERRIT_UNREGISTER_ON_SHUTDOWN` | `unregister_on_shutdown` | `false` (persistent) / `true` (ephemeral) |
| `--shutdown-grace-secs <U64>` | `BERRIT_SHUTDOWN_GRACE_SECS` | `shutdown_grace_secs` | `30` |
| `--log-format <FMT>` | `BERRIT_LOG_FORMAT` | `log_format` | `pretty` (`pretty`, `json`, or `compact`) |

**Example TOML configuration**

```toml
server_url = "https://app.berrit.dev"
runner_id_file = "/run/secrets/berrit/runner-id"
ml_dsa_key_file = "/run/secrets/berrit/ml.key"
ed25519_key_file = "/run/secrets/berrit/ed.key"
state_dir = "/var/lib/berrit-runner"

capacity = 4
ephemeral = false
heartbeat_secs = 15
poll_timeout_secs = 25
cache_max_bytes = 53687091200
cache_max_age_secs = 2592000
unregister_on_shutdown = false
shutdown_grace_secs = 30
log_format = "compact"

[isolation]
mode = "bubblewrap" # "process-group" or "bubblewrap"

[isolation.bubblewrap]
bind_nix_store = true      # omitted automatically at runtime if absent on host
bind_nix_daemon = true     # omitted automatically at runtime if absent on host
share_net = true
use_nixos_defaults = true  # mounts existing standard NixOS read-only host paths
extra_ro_binds = []        # normalized absolute host paths (no trailing `/`, `.`, `..`, control chars, or reserved mountpoints)
```

</details>

<details>
<summary>Local development and testing</summary>

Enter the development shell with [devenv](https://devenv.sh) or Nix flakes:

```bash
devenv shell
# or:
nix develop
```

Common [`just`](justfile) tasks:

| Command | Description |
| --- | --- |
| `just check` | Run all checks: lockfile pin parity, `cargo fmt --check` (workspace + `fuzz/`), `cargo deny`, `cargo machete`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace`, and `cargo xtask fuzz --check` (builds fuzz targets and runs a bounded live libFuzzer smoke pass when `BERRIT_NIGHTLY_BIN` is set). |
| `just test [args...]` | Run workspace tests via `cargo-nextest` (respects `PROPTEST_CASES` and `NEXTEST_PROFILE`). |
| `just fmt` | Format workspace and `fuzz/` Rust sources. |
| `just check-pins` | Verify `flake.lock` and `devenv.lock` pin identical `nixpkgs` and `rust-overlay` revisions. |
| `just kani [args...]` | Run Kani bounded model checking harnesses (`berrit-runner-core` by default; auto-installs Kani into `BERRIT_KANI_HOME` → `DEVENV_STATE/kani` → `target/kani-home` and enforces an 8 GiB `RLIMIT_AS` guard overridable via `BERRIT_KANI_MAX_MEM_BYTES`, or `0` to disable). |
| `just fuzz [args...]` | Build and run a bounded live libFuzzer smoke pass (`--check`), fuzz (`--seconds <N> [target]`), or minimize/merge local corpora (`--merge`) for libFuzzer targets under `fuzz/`. |
| `just build` | Build the `berrit-runner` package with Nix (`nix build --no-link .#berrit-runner --print-build-logs`). |
| `just flake-check` | Run `nix flake check --print-build-logs` (Rust checks, NixOS module eval tests, NixOS VM test, and OCI image checks). |

</details>

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
