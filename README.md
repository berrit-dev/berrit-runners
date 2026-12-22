# berrit-runners

Self-hosted CI runner for [Berrit](https://docs.berrit.dev), written in Rust and packaged with Nix.

`berrit-runner` polls Berrit for jobs, checks out commits (supporting both SHA-1 and SHA-256 Git repositories), restores and saves scoped workspace caches, activates repository environments, streams masked logs, and reports results back to Berrit.

## Highlights

- **Hybrid post-quantum authentication**: Pure-Rust **ML-DSA-65 + Ed25519** runner keypairs (`ml-dsa`, `ed25519-dalek`, `rustls` — no OpenSSL runtime dependency).
- **Scoped, symlink-safe caching**: Per-repository bare Git mirrors and workspace caches with strict path-containment checks and disk-budget / age eviction respecting Berrit's `keep` list.
- **OIDC tokens & streaming secret masking**: Injects `BERRIT_OIDC_TOKEN` into jobs while scrubbing host secrets and masking both `BERRIT_OIDC_TOKEN` and Git fetch credentials from streamed logs.
- **Automatic repository environments**: Detects and activates environments in Berrit precedence order: `.envrc` (`direnv`) → `devenv.nix` (`devenv shell`) → `flake.nix` (`nix develop`) → bare `sh`.
- **Configurable job isolation**: Supports `process-group` (default) and Linux `bubblewrap` (`bwrap`) namespace sandboxing (passing job environment variables over an anonymous pipe/memfd `--args <fd>` so secrets stay off `/proc/<pid>/cmdline`).
- **First-class NixOS & OCI packaging**: Declarative multi-instance NixOS module with hardened systemd units, plus Nix-capable and minimal layered OCI container images.

## Flake Outputs

Flake URL: **`github:berrit-dev/berrit-runners`**  
Supported platforms: `x86_64-linux`, `aarch64-linux`

| Output | Description |
| --- | --- |
| `packages.<system>.default` / `berrit-runner` | The `berrit-runner` binary. |
| `packages.<system>.oci-image` | Nix-capable layered OCI image streamer (`streamLayeredImage` executable; default ref `ghcr.io/berrit-dev/berrit-runner:latest`). |
| `packages.<system>.oci-image-minimal` | Minimal non-Nix layered OCI image streamer (`tag = "minimal"`, `includeNix = false`, `includeDevenv = false`, `includeDirenv = false`, `includeBubblewrap = true`). |
| `apps.<system>.default` / `berrit-runner` | Run `berrit-runner` directly via `nix run`. |
| `apps.<system>.oci-image` | Stream the Nix-capable OCI image tar archive to stdout. |
| `apps.<system>.oci-image-minimal` | Stream the minimal OCI image tar archive to stdout. |
| `nixosModules.default` / `berrit-runner` | NixOS module (`services.berrit-runner.instances.<name>`), defaulting `package` to this flake's `berrit-runner`. |
| `overlays.default` | Adds `pkgs.berrit-runner` to a Nixpkgs overlay. |
| `lib.mkOciImage` | Overridable OCI image builder function ([`nix/oci.nix`](nix/oci.nix)). |
| `devShells.<system>.default` | Development shell with Rust toolchain, `cargo-nextest`, `cargo-deny`, `cargo-machete`, `cargo-fuzz`, `actionlint`, `bubblewrap`, `just`, and `rustup`. |
| `checks.<system>.*` | `berrit-runner-build`, `berrit-runner-fmt`, `berrit-runner-fuzz-fmt`, `berrit-runner-clippy`, `berrit-runner-nextest`, `nixos-module-eval`, `nixos-vm-test`, `oci-image-check`. |

---

## Prerequisites: Generating Keys & Registering a Runner

Every runner authenticates to Berrit with a hybrid **ML-DSA-65 + Ed25519** keypair and a registered **Runner UUID**.

### 1. Generate a keypair

Run `berrit-runner keygen` directly via Nix:

```bash
nix run github:berrit-dev/berrit-runners -- keygen --output-dir ./runner-keys --json
```

Or run it inside a locally loaded OCI container (`ghcr.io/berrit-dev/berrit-runner:latest` is a placeholder image reference not yet published to a registry; load it first via `nix run github:berrit-dev/berrit-runners#oci-image | podman load` — see [Running via OCI Container Image](#running-via-oci-container-image)). Because `keygen` runs `chmod 0700` on `--output-dir`, Linux requires that directory to be **owned** by container UID `1000` (not merely writable):

- **Rootless Podman** (shown below): pass `--userns=keep-id:uid=1000,gid=1000` so your host user maps to container UID/GID `1000:1000` (otherwise rootless Podman's default user namespace maps your host user to container UID `0`/`root` and `chmod 0700` fails for container `User = 1000:1000`).
- **Docker / rootful Podman**: omit `--userns=...` and either `chown 1000:1000 ./runner-keys` on the host, or mount a directory writable by UID `1000` and pass a subdirectory such as `--output-dir /keys/runner` so `keygen` creates and owns it itself.

```bash
mkdir -p ./runner-keys
podman run --rm --userns=keep-id:uid=1000,gid=1000 \
  -v ./runner-keys:/keys \
  ghcr.io/berrit-dev/berrit-runner:latest \
  keygen --output-dir /keys --json
```

`keygen` creates the output directory with mode `0700`, writes private PKCS#8 PEMs (`ml.key`, `ed.key`) atomically with mode `0600`, and writes public SPKI PEMs (`ml.pub`, `ed.pub`) with mode `0644`. With `--json`, it prints:

```json
{
  "fingerprint": "SHA256:...",
  "keys": {
    "ml_dsa_65": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n",
    "ed25519": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n"
  }
}
```

To inspect the fingerprint or public keys of an existing keypair (accepting either private or public PEM files):

```bash
nix run github:berrit-dev/berrit-runners -- fingerprint \
  --ml-dsa-key ./runner-keys/ml.pub \
  --ed25519-key ./runner-keys/ed.pub \
  --json
```

### 2. Register the runner in Berrit

Register the two public PEMs (`ml.pub` and `ed.pub`) in Berrit:

- **Web UI**: Organization Settings → **Runners** → **Add a runner** (registers persistent runners with `ephemeral: false`).
- **API**: `POST /api/v1/orgs/{org}/runners` (or an operator). **Ephemeral runners must be registered via the API** (or an operator) with `"ephemeral": true` and `"capacity": 1`, because Berrit's Web UI only registers persistent runners.

The registration API strictly rejects unknown fields (`#[serde(deny_unknown_fields)]`): `labels` is **required** (use `[]` if unlabeled), and `fingerprint` from `keygen --json` must **not** be included in the request body:

```json
{
  "name": "ci-linux-1",
  "labels": ["linux"],
  "capacity": 1,
  "ephemeral": false,
  "keys": {
    "ml_dsa_65": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n",
    "ed25519": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n"
  }
}
```

Transform `keygen --json` (or `fingerprint --json`) output into the exact registration payload with `jq` (use `"ephemeral": true` and `"capacity": 1` for an ephemeral runner):

```bash
nix run github:berrit-dev/berrit-runners -- keygen --output-dir ./runner-keys --json \
  | jq '{name: "ci-linux-1", labels: ["linux"], capacity: 1, ephemeral: false, keys: .keys}'
```

Berrit returns `{"id": "<uuid>", "fingerprint": "SHA256:..."}`. Pass the registered **Runner UUID** (`id`) to the runner as `runnerId` / `runnerIdFile` (NixOS), `BERRIT_RUNNER_ID` / `BERRIT_RUNNER_ID_FILE` (env/OCI), or `--runner-id` / `--runner-id-file` (CLI).

### One keypair per registered runner

Each registered Runner UUID corresponds to **one** ML-DSA-65 + Ed25519 keypair:

- A **single runner** with `capacity = N` (`1..=100`) runs up to `N` concurrent jobs using one UUID and one keypair.
- **Multiple runner instances** (for example, multiple `services.berrit-runner.instances.<name>` entries or separate containers) each represent distinct registered runners and must each have their own keypair and unique Runner UUID.
- For fleet automation (autoscaling groups, cloud-init, or operators), you can either pre-provision key and runner-ID files out-of-band (e.g. via `sops-nix`, `agenix`, or an operator daemon) or generate keys on first boot (`autoGenerateKeys = true` / `keygen --if-missing`) and register the public keys.

---

## Running as a NixOS Module

Add `github:berrit-dev/berrit-runners` to your system flake and import `berrit-runners.nixosModules.default`. No overlay is required: `package` defaults to the flake's `berrit-runner` package for your host system.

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

### Example 1: Production multi-instance setup (pre-provisioned secrets)

Private keys and `runnerIdFile` are loaded at runtime via systemd `LoadCredential` so the unprivileged runner user never needs direct filesystem read access to `/run/secrets`. This works seamlessly with `sops-nix`, `agenix`, cloud-init, or root-owned (`0400`) secret files.

> [!CAUTION]
> **Never pass Nix path literals** (such as `./ml.key`) to `mlDsaKeyFile`, `ed25519KeyFile`, or `runnerIdFile`. Nix path literals are copied into the world-readable `/nix/store`. Always pass quoted absolute runtime path strings outside `/nix/store`; the module enforces this with evaluation-time assertions.

```nix
# configuration.nix
{ pkgs, ... }:
{
  services.berrit-runner.instances = {
    # General-purpose persistent runner with 4 concurrent job slots
    ci-main = {
      serverUrl = "https://app.berrit.dev";
      runnerIdFile = "/run/secrets/berrit/ci-main-runner-id";
      mlDsaKeyFile = "/run/secrets/berrit/ci-main-ml.key";
      ed25519KeyFile = "/run/secrets/berrit/ci-main-ed.key";

      capacity = 4;
      cacheMaxBytes = 100 * 1024 * 1024 * 1024; # 100 GiB
      nixSupport = {
        enable = true;
        direnv = true;
        devenv = true;
      };
      extraPackages = [ pkgs.jq ];
      extraEnvironment = {
        RUST_LOG = "info";
      };
    };

    # Separate runner instance with its own unique user, keypair, and UUID
    ci-release = {
      serverUrl = "https://app.berrit.dev";
      runnerIdFile = "/run/secrets/berrit/ci-release-runner-id";
      mlDsaKeyFile = "/run/secrets/berrit/ci-release-ml.key";
      ed25519KeyFile = "/run/secrets/berrit/ci-release-ed.key";

      capacity = 1;
      logFormat = "json";
    };
  };
}
```

### Example 2: Bubblewrap isolation with first-boot `autoGenerateKeys`

With `autoGenerateKeys = true`, systemd runs `berrit-runner keygen --output-dir /var/lib/berrit-runner/<name>/keys --if-missing` in `ExecStartPre`, creating `0600` private keys and `0644` public keys inside the instance's `0700` state directory without touching any external secret store.

```nix
# configuration.nix
{
  # Required for unprivileged Bubblewrap user namespaces on NixOS
  security.allowUserNamespaces = true;

  services.berrit-runner.instances.sandbox = {
    serverUrl = "https://app.berrit.dev";
    # Replace with the registered UUID once you register the generated public keys below
    runnerId = "00000000-0000-0000-0000-000000000000";
    autoGenerateKeys = true;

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

First-boot registration workflow with `autoGenerateKeys = true`:

1. Deploy the configuration (`nixos-rebuild switch`). `ExecStartPre` generates `/var/lib/berrit-runner/sandbox/keys/{ml,ed}.{key,pub}` idempotently. (If using `runnerIdFile` instead of `runnerId`, ensure the file exists before starting the unit because systemd resolves `LoadCredential` prior to `ExecStartPre`.)
2. Inspect the generated public keys and fingerprint as root:
   ```bash
   sudo nix run github:berrit-dev/berrit-runners -- fingerprint \
     --ml-dsa-key /var/lib/berrit-runner/sandbox/keys/ml.pub \
     --ed25519-key /var/lib/berrit-runner/sandbox/keys/ed.pub \
     --json
   ```
3. Register `ml.pub` and `ed.pub` in Berrit to obtain the Runner UUID.
4. Set `runnerId` to the returned UUID (or write it into `runnerIdFile`), rebuild, and restart `berrit-runner-sandbox.service`. Subsequent restarts keep the same keys because `keygen --if-missing` is idempotent.

### NixOS module options (`services.berrit-runner.instances.<name>`)

Instance names `<name>` must match `^[a-z0-9][a-z0-9_-]*$` and be at most 17 characters (so `berrit-runner-<name>` fits within Linux's 31-character username limit).

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `enable` | `bool` | `true` | Enable this runner instance (`berrit-runner-<name>.service`). |
| `package` | `package` | Flake's `berrit-runner` | `berrit-runner` package to run (`pkgs.berrit-runner` if imported outside the flake). |
| `serverUrl` | `singleLineStr` | `"https://app.berrit.dev"` | Base URL of the Berrit server (`https://` or `http://`). |
| `runnerId` | `nullOr singleLineStr` | `null` | Registered runner UUID (mutually exclusive with `runnerIdFile`; unique across enabled instances). |
| `runnerIdFile` | `nullOr singleLineStr` | `null` | Absolute runtime path outside `/nix/store` containing the runner UUID, loaded via `LoadCredential`. |
| `mlDsaKeyFile` | `nullOr singleLineStr` | `null` | Absolute runtime path outside `/nix/store` to the ML-DSA-65 PKCS#8 private key PEM (`LoadCredential`). Must be `null` when `autoGenerateKeys = true`. |
| `ed25519KeyFile` | `nullOr singleLineStr` | `null` | Absolute runtime path outside `/nix/store` to the Ed25519 PKCS#8 private key PEM (`LoadCredential`). Must be `null` when `autoGenerateKeys = true`. |
| `autoGenerateKeys` | `bool` | `false` | Run `keygen --if-missing` in `ExecStartPre` into `/var/lib/berrit-runner/<name>/keys`. Mutually exclusive with `mlDsaKeyFile`/`ed25519KeyFile`. |
| `capacity` | `int` (`1..=100`) | `1` | Maximum concurrent jobs. Must be `1` when `ephemeral = true`. |
| `ephemeral` | `bool` | `false` | Run a single job and exit cleanly (`Restart = "no"`). Requires `capacity = 1` and API/operator registration with `"ephemeral": true` (Berrit auto-removes the runner once the job finishes). |
| `heartbeatSeconds` | `int` (`1..=30`) | `15` | Heartbeat and cancellation-poll interval in seconds. |
| `pollTimeoutSeconds` | `int` (`0..=25`) | `25` | Long-poll timeout in seconds for `POST /runners/{id}/next`. |
| `cacheMaxBytes` | `unsigned int` | `53687091200` (50 GiB) | Max combined disk bytes retained across cached repository scopes. |
| `cacheMaxAgeSeconds` | `unsigned int` | `2592000` (30 days) | Max age in seconds for cached scopes outside Berrit's `keep` list. |
| `unregisterOnShutdown` | `nullOr bool` | `null` | Call `DELETE /runners/{id}` on `SIGTERM`/`SIGINT` before completion. `null` preserves the binary default (`false` for persistent, `true` for ephemeral). Not sent after normal ephemeral job completion (Berrit auto-removes the runner); when `true` for ephemeral, cleans up the registration if interrupted before the job finishes. |
| `shutdownGraceSeconds` | `unsigned int` | `30` | Seconds to wait for running jobs on `SIGTERM` before force-killing; systemd `TimeoutStopSec` is `shutdownGraceSeconds + 15`. |
| `logFormat` | `"pretty" \| "json" \| "compact"` | `"compact"` | Structured tracing log format emitted to journald. |
| `isolation.mode` | `"process-group" \| "bubblewrap"` | `"process-group"` | Job subprocess isolation backend. `"bubblewrap"` requires `security.allowUserNamespaces = true`. |
| `isolation.bubblewrap.bindNixStore` | `bool` | `true` | Mount `/nix/store` read-only inside Bubblewrap sandboxes. |
| `isolation.bubblewrap.bindNixDaemon` | `bool` | `nixSupport.enable && config.nix.enable` | Bind-mount `/nix/var/nix/daemon-socket` inside Bubblewrap sandboxes (requires `nix.enable = true`). |
| `isolation.bubblewrap.shareNet` | `bool` | `true` | Share the host network namespace inside Bubblewrap sandboxes. |
| `isolation.bubblewrap.useNixosDefaults` | `bool` | `true` | Mount standard NixOS read-only host paths (`/bin`, `/usr`, `/etc/ssl`, `/etc/static`, `/etc/nix`, `/etc/resolv.conf`, `/etc/hosts`, `/etc/nsswitch.conf`, `/etc/passwd`, `/etc/group`, `/run/current-system/sw`). |
| `isolation.bubblewrap.extraRoBinds` | `listOf singleLineStr` | `[ ]` | Additional absolute host paths (no `..`) mounted read-only inside Bubblewrap sandboxes. |
| `nixSupport.enable` | `bool` | `true` | Add `config.nix.package` to service `PATH` and set `NIX_REMOTE = "daemon"` when `config.nix.enable` is true. |
| `nixSupport.direnv` | `bool` | `true` | Add `pkgs.direnv` to the runner service `PATH`. |
| `nixSupport.devenv` | `bool` | `false` | Add `pkgs.devenv` to the runner service `PATH`. |
| `extraPackages` | `listOf package` | `[ ]` | Additional packages appended to the runner service `PATH`. |
| `extraEnvironment` | `attrsOf str` | `{ }` | Extra env vars on the systemd unit (e.g. `RUST_LOG`). Must not set `PATH` or `BERRIT_*`. Only allowlisted vars (`LANG`, `LC_ALL`, `TZ`, `TERM`, `SSL_CERT_FILE`, `NIX_SSL_CERT_FILE`, `NIX_REMOTE`, `NIX_PATH`, `NIX_CONF_DIR`) are forwarded to job subprocesses. |
| `user` | `singleLineStr` | `"berrit-runner-<name>"` | Non-root Unix user running this instance (must be unique per enabled instance). |
| `group` | `singleLineStr` | `"berrit-runner-<name>"` | Unix group running this instance. |
| `createUser` | `bool` | `true` | Declaratively create the system user and group. |

### Systemd security & hardening notes

- **Per-instance isolation**: Every enabled instance gets its own unprivileged system user and `0700` `StateDirectory` (`/var/lib/berrit-runner/<name>`, `UMask = "0077"`), beneath `0755 root:root` `/var/lib/berrit-runner`.
- **Credential handling**: `mlDsaKeyFile`, `ed25519KeyFile`, and `runnerIdFile` are passed through systemd `LoadCredential` (`%d/...`) and never appear in generated `/nix/store/*.toml` files.
- **No Nix trust escalation**: `nixSupport.enable` exposes the Nix daemon socket to unprivileged runner users **without** adding them to `nix.settings.trusted-users`.
- **Unit sandboxing**: Services run with `NoNewPrivileges = true`, `CapabilityBoundingSet = ""`, `AmbientCapabilities = ""`, `ProtectSystem = "strict"`, `ProtectHome = true`, `PrivateTmp = true`, `PrivateDevices = true`, `ProtectKernelModules = true`, `ProtectControlGroups = true`, `ProtectClock = true`, `RestrictSUIDSGID = true`, `LockPersonality = true`, `RestrictRealtime = true`, `SystemCallArchitectures = "native"`, and restricted address families (`AF_UNIX`, `AF_INET`, `AF_INET6`, plus `AF_NETLINK` when Bubblewrap runs with `shareNet = false`). In `bubblewrap` mode, `RestrictNamespaces`, `ProtectKernelTunables`, `ProtectKernelLogs`, and `ProtectHostname` are relaxed solely so unprivileged `bwrap` can mount a fresh `/proc` inside its user/PID namespace.
- **Safe upgrades**: `KillMode = "mixed"`, `TimeoutStopSec = shutdownGraceSeconds + 15`, and `unregisterOnShutdown` defaulting to `false` for persistent runners ensure `nixos-rebuild switch` drains active jobs gracefully without deleting the runner registration from Berrit.

---

## Running via OCI Container Image

> [!NOTE]
> **Published registry image placeholder**: Pre-built container images are not yet published to a public registry. References to `ghcr.io/berrit-dev/berrit-runner:latest` (or `:minimal`) below are **placeholder tags** matching the default `imageName` / `tag` baked into the flake's OCI builders. Until published, build and load the image locally straight from the flake with no registry required.

### Building and loading directly from the flake

Stream and load either image directly into Podman or Docker:

```bash
# Full Nix-capable image (loads ghcr.io/berrit-dev/berrit-runner:latest)
# Includes: berrit-runner, nix, devenv, direnv, gitMinimal, bubblewrap, bash, coreutils,
# cacert, tzdata, pre-populated /nix/var/nix/db/db.sqlite, and GC roots.
nix run github:berrit-dev/berrit-runners#oci-image | podman load
# (or: | docker load)

# Minimal non-Nix image (loads ghcr.io/berrit-dev/berrit-runner:minimal)
# Includes: berrit-runner, gitMinimal, bubblewrap, bash, coreutils, gnutar, gzip,
# findutils, gnugrep, gnused, cacert, tzdata.
nix run github:berrit-dev/berrit-runners#oci-image-minimal | podman load
# (or: | docker load)
```

Both images run as non-root UID/GID **`1000:1000`** (`runner:runner`), set `WorkingDir` and `BERRIT_STATE_DIR` to `/var/lib/berrit-runner`, and use `Entrypoint = [".../bin/berrit-runner"]` with `Cmd = ["run"]`.

### Persistent runner (mounted keys, state volume, and `BERRIT_*` env vars)

The container runs as `User = 1000:1000` (`runner:runner`), so mounted `0400`/`0600` private key files must be readable by container UID `1000`:

- **Rootless Podman** (shown in the `podman run` examples below): by default, rootless Podman's user namespace maps your host user (even if your host UID is `1000`) to container UID `0` (`root`), causing `Permission denied` on `0600` key files for container `User = 1000:1000`. Pass `--userns=keep-id:uid=1000,gid=1000` so your host user maps to container `1000:1000`, or adjust ownership inside the user namespace with `podman unshare chown 1000:1000 /path/to/keys/{ml,ed}.key`.
- **Docker / rootful Podman**: omit `--userns=keep-id:uid=1000,gid=1000` and ensure the host key files are owned by UID/GID `1000:1000` (`chown 1000:1000 /path/to/keys/{ml,ed}.key`, mode `0400`/`0600`).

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
  -e BERRIT_LOG_FORMAT=json \
  ghcr.io/berrit-dev/berrit-runner:latest
```

You can also configure the container with a mounted TOML file instead of environment variables (`-v ./runner.toml:/etc/berrit/runner.toml:ro` with `-e BERRIT_CONFIG=/etc/berrit/runner.toml` or trailing `run --config /etc/berrit/runner.toml`). Default `process-group` isolation works in standard unprivileged containers; `bubblewrap` is also included in both images (`-e BERRIT_ISOLATION=bubblewrap`) if your container runtime permits unprivileged user namespaces inside the container.

### Single-user Nix vs. sharing a host Nix daemon

- **Single-user Nix (default in `oci-image`)**: Works out of the box with no host Nix installation. The image pre-populates `/nix/var/nix/db/db.sqlite` with its closure, installs GC roots in `/nix/var/nix/gcroots/oci`, configures `/etc/nix/nix.conf` (`experimental-features = nix-command flakes`, `sandbox = false`, `build-users-group =`), and owns `/nix/store` and `/nix/var` as `1000:1000`.
- **Sharing a host Nix daemon (compatible with `--read-only` rootfs)**: Both images pre-create `/nix/var/nix/daemon-socket` (`0755 root:root`) so you can bind-mount the host daemon socket and host `/nix/store` read-only even on a read-only root filesystem (omit `--userns=...` for Docker / rootful Podman):

```bash
podman run -d --name berrit-runner-daemon \
  --read-only \
  --userns=keep-id:uid=1000,gid=1000 \
  --tmpfs /tmp:rw,nosuid,nodev \
  --tmpfs /home/runner:rw,nosuid,nodev,uid=1000,gid=1000,mode=0700 \
  -v /nix/store:/nix/store:ro \
  -v /nix/var/nix/daemon-socket:/nix/var/nix/daemon-socket \
  -v /path/to/keys/ml.key:/run/secrets/ml.key:ro \
  -v /path/to/keys/ed.key:/run/secrets/ed.key:ro \
  -v berrit-runner-state:/var/lib/berrit-runner \
  -e NIX_REMOTE=daemon \
  -e BERRIT_SERVER_URL="https://app.berrit.dev" \
  -e BERRIT_RUNNER_ID="0193b4c8-7f2e-7a51-9c3d-5e6f70819203" \
  -e BERRIT_ML_DSA_KEY_FILE="/run/secrets/ml.key" \
  -e BERRIT_ED25519_KEY_FILE="/run/secrets/ed.key" \
  ghcr.io/berrit-dev/berrit-runner:latest
```

> [!NOTE]
> Bind-mounting host `/nix/store:/nix/store:ro` replaces the container's image-baked `/nix/store`, so it requires the image to have been built/loaded from that same host Nix store (with its closure present on the host) so the container's entrypoint and `PATH` targets resolve cleanly.

### Ephemeral single-job container

Register the runner via `POST /api/v1/orgs/{org}/runners` (or an operator) with `"ephemeral": true` and `"capacity": 1` (see [Register the runner in Berrit](#2-register-the-runner-in-berrit); Berrit's Web UI only creates persistent runners).

When `BERRIT_EPHEMERAL=true`, `berrit-runner` runs a single job and exits cleanly; Berrit automatically removes the ephemeral runner once that job finishes (so `berrit-runner` does **not** call `DELETE /runners/{id}` after normal ephemeral completion). Because `BERRIT_UNREGISTER_ON_SHUTDOWN` defaults to `true` for ephemeral runners, receiving `SIGTERM`/`SIGINT` *before* completing the job still triggers `DELETE /runners/{id}` so no stranded runner is left behind (omit `--userns=...` for Docker / rootful Podman):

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

### Customizing the OCI image in Nix

Both `packages.<system>.oci-image` and `packages.<system>.oci-image-minimal` are built with `lib.makeOverridable` ([`nix/oci.nix`](nix/oci.nix)), so you can customize them with `.override { ... }` or call `berrit-runners.lib.mkOciImage` directly:

```nix
# Using .override on the flake package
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

# Or calling lib.mkOciImage directly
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

#### `lib.mkOciImage` parameters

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

---

## CLI, TOML Configuration & Environment Variables Reference

### Subcommands

- `berrit-runner run [OPTIONS]` — Run the runner daemon.
- `berrit-runner keygen --output-dir <DIR> [--force | --if-missing] [--json]` — Generate a hybrid ML-DSA-65 + Ed25519 keypair (`ml.key`, `ed.key`, `ml.pub`, `ed.pub`).
- `berrit-runner fingerprint --ml-dsa-key <PATH> --ed25519-key <PATH> [--json]` — Compute the SHA-256 fingerprint (and public PEMs with `--json`) from private PKCS#8 or public SPKI PEM files.
- `berrit-runner version` — Print `berrit-runner <version>`.

### `berrit-runner run` options

Configuration precedence (highest to lowest): **CLI flags** → **`BERRIT_*` environment variables** → **TOML config file** → **built-in defaults**. Unknown keys in the TOML file are rejected. Log filtering is controlled via `RUST_LOG` (default: `info`, written to `stderr`).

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
| `--ephemeral[=<BOOL>]` | `BERRIT_EPHEMERAL` | `ephemeral` | `false` (requires `capacity = 1` and API/operator registration with `"ephemeral": true`). |
| `--heartbeat-secs <1..=30>` | `BERRIT_HEARTBEAT_SECS` | `heartbeat_secs` | `15` |
| `--poll-timeout-secs <0..=25>` | `BERRIT_POLL_TIMEOUT_SECS` | `poll_timeout_secs` | `25` |
| `--cache-max-bytes <U64>` | `BERRIT_CACHE_MAX_BYTES` | `cache_max_bytes` | `53687091200` (50 GiB) |
| `--cache-max-age-secs <I64>` | `BERRIT_CACHE_MAX_AGE_SECS` | `cache_max_age_secs` | `2592000` (30 days; must be `>= 0`) |
| `--isolation <MODE>` | `BERRIT_ISOLATION` | `isolation.mode` | `process-group` (`process-group` or `bubblewrap`) |
| `--unregister-on-shutdown[=<BOOL>]` | `BERRIT_UNREGISTER_ON_SHUTDOWN` | `unregister_on_shutdown` | `false` (persistent) / `true` (ephemeral). Calls `DELETE /runners/{id}` on `SIGTERM`/`SIGINT` before completion (not sent after normal ephemeral job completion, when Berrit auto-removes the runner). |
| `--shutdown-grace-secs <U64>` | `BERRIT_SHUTDOWN_GRACE_SECS` | `shutdown_grace_secs` | `30` |
| `--log-format <FMT>` | `BERRIT_LOG_FORMAT` | `log_format` | `pretty` (`pretty`, `json`, or `compact`) |

### Example TOML configuration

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
extra_ro_binds = []        # additional absolute host paths (no `..`)
```

---

## Development & Testing

Enter the development shell using [devenv](https://devenv.sh) or Nix flakes:

```bash
devenv shell
# or:
nix develop
```

Common [`just`](justfile) tasks:

| Command | Description |
| --- | --- |
| `just check` | Run all checks: `flake.lock`/`devenv.lock` pin parity, `cargo fmt --check` (workspace + `fuzz/`), `cargo deny check`, `cargo machete`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace` (`PROPTEST_CASES=1000`), `cargo xtask fuzz --check` (when `BERRIT_NIGHTLY_BIN` is set), and `actionlint`. |
| `just test [args...]` | Run workspace tests via `cargo-nextest` (respects `PROPTEST_CASES` and `NEXTEST_PROFILE`). |
| `just fmt` | Format all workspace and `fuzz/` Rust sources. |
| `just check-pins` | Verify `flake.lock` and `devenv.lock` pin identical `nixpkgs` and `rust-overlay` revisions. |
| `just kani [args...]` | Run Kani bounded model checking harnesses (`berrit-runner-core` by default; auto-installs Kani locally on first run). |
| `just fuzz [args...]` | Build (`--check`), run (`--seconds <N> [target]`), or merge (`--merge`) libFuzzer targets under `fuzz/`. |
| `just build` | Build the `berrit-runner` package with Nix (`nix build --no-link .#berrit-runner --print-build-logs`). |
| `just flake-check` | Run `nix flake check --print-build-logs` (Rust checks, NixOS module eval tests, NixOS VM integration test, and OCI image verification). |

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
