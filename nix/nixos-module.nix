{
  defaultPackage ? (pkgs: pkgs.berrit-runner),
}:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  nixosConfig = config;
  cfgAll = config.services.berrit-runner;
  enabledInstances = lib.filterAttrs (_: cfg: cfg.enable) cfgAll.instances;
  enabledInstanceList = lib.mapAttrsToList (name: cfg: { inherit name cfg; }) enabledInstances;
  validNameInstances = lib.filterAttrs (name: _: isValidInstanceName name) enabledInstances;
  tomlFormat = pkgs.formats.toml { };
  storeDir = lib.removeSuffix "/" builtins.storeDir;

  isValidInstanceName =
    name:
    builtins.match "^[a-z0-9][a-z0-9_-]*$" name != null
    && lib.stringLength "berrit-runner-${name}" <= 31;

  isValidUnixName =
    value: builtins.match "^[a-z_][a-z0-9_-]*$" value != null && lib.stringLength value <= 31;

  isValidUuid =
    value:
    builtins.match "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$" value
    != null;

  isSafeCredentialPath =
    path:
    let
      segments = lib.splitString "/" (lib.removePrefix "/" path);
    in
    lib.hasPrefix "/" path
    && builtins.match "^[^[:cntrl:][:space:]%]+$" path != null
    && !(builtins.any (seg: seg == "" || seg == "." || seg == "..") segments)
    && path != storeDir
    && !(lib.hasPrefix "${storeDir}/" path);

  isValidBindPath =
    path: lib.hasPrefix "/" path && !(lib.elem ".." (lib.splitString "/" path));

  duplicateUsers =
    let
      grouped = lib.groupBy (item: item.cfg.user) enabledInstanceList;
      dups = lib.filterAttrs (_user: items: builtins.length items > 1) grouped;
    in
    lib.mapAttrsToList (
      user: items: "${user} (${lib.concatMapStringsSep ", " (i: i.name) items})"
    ) dups;

  duplicateRunnerIds =
    let
      withId = builtins.filter (item: item.cfg.runnerId != null) enabledInstanceList;
      grouped = lib.groupBy (item: lib.toLower item.cfg.runnerId) withId;
      dups = lib.filterAttrs (_id: items: builtins.length items > 1) grouped;
    in
    lib.mapAttrsToList (
      id: items: "${id} (${lib.concatMapStringsSep ", " (i: i.name) items})"
    ) dups;

  validUserInstances = lib.filterAttrs (
    _name: cfg:
    duplicateUsers == [ ]
    && cfg.user != "root"
    && isValidUnixName cfg.user
    && isValidUnixName cfg.group
  ) validNameInstances;

  mkConfigFile =
    name: cfg:
    tomlFormat.generate "berrit-runner-${name}.toml" (
      {
        server_url = cfg.serverUrl;
        state_dir = "/var/lib/berrit-runner/${name}";
        capacity = cfg.capacity;
        ephemeral = cfg.ephemeral;
        heartbeat_secs = cfg.heartbeatSeconds;
        poll_timeout_secs = cfg.pollTimeoutSeconds;
        cache_max_bytes = cfg.cacheMaxBytes;
        cache_max_age_secs = cfg.cacheMaxAgeSeconds;
        shutdown_grace_secs = cfg.shutdownGraceSeconds;
        log_format = cfg.logFormat;
        isolation = {
          mode = cfg.isolation.mode;
          bubblewrap = {
            bind_nix_store = cfg.isolation.bubblewrap.bindNixStore;
            bind_nix_daemon = cfg.isolation.bubblewrap.bindNixDaemon;
            share_net = cfg.isolation.bubblewrap.shareNet;
            use_nixos_defaults = cfg.isolation.bubblewrap.useNixosDefaults;
            extra_ro_binds = cfg.isolation.bubblewrap.extraRoBinds;
          };
        };
      }
      // lib.optionalAttrs (cfg.runnerId != null) {
        runner_id = cfg.runnerId;
      }
      // lib.optionalAttrs (cfg.unregisterOnShutdown != null) {
        unregister_on_shutdown = cfg.unregisterOnShutdown;
      }
    );

  instanceModule = lib.types.submodule (
    { name, config, ... }:
    let
      instanceCfg = config;
    in
    {
      options = {
        enable = lib.mkOption {
          type = lib.types.bool;
          default = true;
          description = "Whether to enable this Berrit CI runner instance.";
        };

        package = lib.mkOption {
          type = lib.types.package;
          default = defaultPackage pkgs;
          defaultText = lib.literalExpression "pkgs.berrit-runner";
          description = "The `berrit-runner` package to run for this instance.";
        };

        serverUrl = lib.mkOption {
          type = lib.types.singleLineStr;
          default = "https://app.berrit.dev";
          description = "Base URL of the Berrit server (`https://` or `http://`).";
        };

        runnerId = lib.mkOption {
          type = lib.types.nullOr lib.types.singleLineStr;
          default = null;
          description = ''
            Registered runner UUID for this instance. Mutually exclusive with
            `runnerIdFile`.
          '';
        };

        runnerIdFile = lib.mkOption {
          type = lib.types.nullOr lib.types.singleLineStr;
          default = null;
          example = "/run/secrets/berrit-runner-id";
          description = ''
            Absolute runtime path to a file containing the registered runner UUID
            (loaded securely via systemd `LoadCredential`). Mutually exclusive with
            `runnerId`. Must NOT be a Nix store path, Nix path literal, or contain
            empty/`.`/`..` segments, whitespace, control characters, or `%`.
          '';
        };

        mlDsaKeyFile = lib.mkOption {
          type = lib.types.nullOr lib.types.singleLineStr;
          default = null;
          example = "/run/secrets/berrit-ml.key";
          description = ''
            Absolute runtime path to the ML-DSA-65 PKCS#8 private key PEM file
            (loaded securely via systemd `LoadCredential`). NEVER pass a Nix path
            literal (e.g. `./ml.key`), which would copy the secret into the
            world-readable Nix store. Must be null when `autoGenerateKeys = true`.
          '';
        };

        ed25519KeyFile = lib.mkOption {
          type = lib.types.nullOr lib.types.singleLineStr;
          default = null;
          example = "/run/secrets/berrit-ed.key";
          description = ''
            Absolute runtime path to the Ed25519 PKCS#8 private key PEM file
            (loaded securely via systemd `LoadCredential`). NEVER pass a Nix path
            literal (e.g. `./ed.key`), which would copy the secret into the
            world-readable Nix store. Must be null when `autoGenerateKeys = true`.
          '';
        };

        autoGenerateKeys = lib.mkOption {
          type = lib.types.bool;
          default = false;
          description = ''
            When `true`, runs `berrit-runner keygen --if-missing` in `ExecStartPre`
            to generate `0600` private keys and `0644` public keys under
            `/var/lib/berrit-runner/<name>/keys`. Mutually exclusive with setting
            `mlDsaKeyFile` and `ed25519KeyFile`.
          '';
        };

        capacity = lib.mkOption {
          type = lib.types.ints.between 1 100;
          default = 1;
          description = "Maximum number of concurrent jobs (`1..=100`). Must be `1` when `ephemeral = true`.";
        };

        ephemeral = lib.mkOption {
          type = lib.types.bool;
          default = false;
          description = ''
            Run a single job and exit cleanly (`Restart = "no"`). Requires `capacity = 1`.
          '';
        };

        heartbeatSeconds = lib.mkOption {
          type = lib.types.ints.between 1 30;
          default = 15;
          description = "Heartbeat and cancellation-poll interval in seconds (`1..=30`).";
        };

        pollTimeoutSeconds = lib.mkOption {
          type = lib.types.ints.between 0 25;
          default = 25;
          description = "Long-poll timeout in seconds for `POST /runners/{id}/next` (`0..=25`).";
        };

        cacheMaxBytes = lib.mkOption {
          type = lib.types.ints.unsigned;
          default = 53687091200;
          description = "Maximum combined disk bytes retained across cached repository scopes (default: 50 GiB).";
        };

        cacheMaxAgeSeconds = lib.mkOption {
          type = lib.types.ints.unsigned;
          default = 2592000;
          description = "Maximum age in seconds for unkept cached repository scopes (default: 30 days).";
        };

        unregisterOnShutdown = lib.mkOption {
          type = lib.types.nullOr lib.types.bool;
          default = null;
          description = ''
            Whether to call `DELETE /runners/{id}` on graceful shutdown. When `null`,
            preserves `berrit-runner`'s safe default (`false` for persistent runners,
            `true` for ephemeral runners).
          '';
        };

        shutdownGraceSeconds = lib.mkOption {
          type = lib.types.ints.unsigned;
          default = 30;
          description = ''
            Seconds to wait for running jobs to finish on `SIGTERM` before force-killing
            their process groups. Systemd `TimeoutStopSec` is automatically set to
            `shutdownGraceSeconds + 15`.
          '';
        };

        logFormat = lib.mkOption {
          type = lib.types.enum [
            "pretty"
            "json"
            "compact"
          ];
          default = "compact";
          description = "Structured tracing log format emitted to journald.";
        };

        isolation = {
          mode = lib.mkOption {
            type = lib.types.enum [
              "process-group"
              "bubblewrap"
            ];
            default = "process-group";
            description = "Job subprocess isolation backend.";
          };

          bubblewrap = {
            bindNixStore = lib.mkOption {
              type = lib.types.bool;
              default = true;
              description = "Mount `/nix/store` read-only inside Bubblewrap sandboxes.";
            };

            bindNixDaemon = lib.mkOption {
              type = lib.types.bool;
              default = instanceCfg.nixSupport.enable && nixosConfig.nix.enable;
              defaultText = lib.literalMD "`nixSupport.enable && config.nix.enable`";
              description = "Bind-mount `/nix/var/nix/daemon-socket` inside Bubblewrap sandboxes.";
            };

            shareNet = lib.mkOption {
              type = lib.types.bool;
              default = true;
              description = "Share the host network namespace inside Bubblewrap sandboxes.";
            };

            useNixosDefaults = lib.mkOption {
              type = lib.types.bool;
              default = true;
              description = ''
                Mount standard NixOS read-only host paths (`/bin`, `/usr`, `/etc/ssl`,
                `/etc/static`, `/etc/nix`, `/etc/resolv.conf`, `/etc/hosts`,
                `/etc/nsswitch.conf`, `/etc/passwd`, `/etc/group`, `/run/current-system/sw`)
                inside Bubblewrap sandboxes.
              '';
            };

            extraRoBinds = lib.mkOption {
              type = lib.types.listOf lib.types.singleLineStr;
              default = [ ];
              description = "Additional absolute host paths mounted read-only inside Bubblewrap sandboxes.";
            };
          };
        };

        nixSupport = {
          enable = lib.mkOption {
            type = lib.types.bool;
            default = true;
            description = ''
              Add `config.nix.package` to the runner service `PATH` when `config.nix.enable`
              is enabled (without adding the runner user to `nix.settings.trusted-users`).
            '';
          };

          direnv = lib.mkOption {
            type = lib.types.bool;
            default = true;
            description = "Add `pkgs.direnv` to the runner service `PATH` for `.envrc` repositories.";
          };

          devenv = lib.mkOption {
            type = lib.types.bool;
            default = false;
            description = "Add `pkgs.devenv` to the runner service `PATH` for `devenv.nix` repositories.";
          };
        };

        extraPackages = lib.mkOption {
          type = lib.types.listOf lib.types.package;
          default = [ ];
          description = "Additional packages appended to the runner service `PATH`.";
        };

        extraEnvironment = lib.mkOption {
          type = lib.types.attrsOf lib.types.str;
          default = { };
          description = ''
            Additional environment variables set on the `berrit-runner-<name>` systemd
            service (e.g. `RUST_LOG`, `SSL_CERT_FILE`, `NIX_CONFIG`). Must not set
            `PATH` (use `extraPackages`) or any `BERRIT_*` variable (configure via
            the module options directly). Only variables explicitly allowlisted by
            `berrit-runner-core` (`LANG`, `LC_ALL`, `TZ`, `TERM`, `SSL_CERT_FILE`,
            `NIX_SSL_CERT_FILE`, `NIX_REMOTE`, `NIX_PATH`, `NIX_CONF_DIR`) are
            forwarded to job subprocesses; when setting `NIX_CONF_DIR` with Bubblewrap
            isolation, also bind that directory via `isolation.bubblewrap.extraRoBinds`.
          '';
        };

        user = lib.mkOption {
          type = lib.types.singleLineStr;
          default = "berrit-runner-${name}";
          description = "Unprivileged Unix user running this instance (must be unique per enabled instance and non-root).";
        };

        group = lib.mkOption {
          type = lib.types.singleLineStr;
          default = "berrit-runner-${name}";
          description = "Unix group running this instance.";
        };

        createUser = lib.mkOption {
          type = lib.types.bool;
          default = true;
          description = "Whether to declaratively create the system user and group for this instance.";
        };
      };
    }
  );
in
{
  key = "berrit-runner";
  _file = ./nixos-module.nix;

  options.services.berrit-runner.instances = lib.mkOption {
    type = lib.types.attrsOf instanceModule;
    default = { };
    description = "Named Berrit CI runner instances managed as isolated systemd services.";
  };

  config = lib.mkIf (enabledInstances != { }) {
    assertions =
      lib.concatLists (
        lib.mapAttrsToList (
          name: cfg:
          let
            berritEnvKeys = builtins.filter (lib.hasPrefix "BERRIT_") (
              builtins.attrNames cfg.extraEnvironment
            );
          in
          [
            {
              assertion = isValidInstanceName name;
              message = "services.berrit-runner.instances.${name}: instance name must match ^[a-z0-9][a-z0-9_-]*$ and be at most 17 characters so `berrit-runner-${name}` fits within Linux's 31-character username limit.";
            }
            {
              assertion = cfg.user != "root" && isValidUnixName cfg.user;
              message = "services.berrit-runner.instances.${name}: `user` (${cfg.user}) must be a non-root Unix username matching ^[a-z_][a-z0-9_-]*$ and at most 31 characters.";
            }
            {
              assertion = isValidUnixName cfg.group;
              message = "services.berrit-runner.instances.${name}: `group` (${cfg.group}) must be a valid Unix group name matching ^[a-z_][a-z0-9_-]*$ and at most 31 characters.";
            }
            {
              assertion = (cfg.runnerId != null) != (cfg.runnerIdFile != null);
              message = "services.berrit-runner.instances.${name}: specify exactly one of `runnerId` or `runnerIdFile` (not both and not neither).";
            }
            {
              assertion = cfg.runnerId == null || isValidUuid cfg.runnerId;
              message = "services.berrit-runner.instances.${name}: `runnerId` must be a valid UUID.";
            }
            {
              assertion =
                if cfg.autoGenerateKeys then
                  cfg.mlDsaKeyFile == null && cfg.ed25519KeyFile == null
                else
                  cfg.mlDsaKeyFile != null && cfg.ed25519KeyFile != null;
              message =
                if cfg.autoGenerateKeys then
                  "services.berrit-runner.instances.${name}: `mlDsaKeyFile` and `ed25519KeyFile` must be null when `autoGenerateKeys = true`."
                else
                  "services.berrit-runner.instances.${name}: both `mlDsaKeyFile` and `ed25519KeyFile` must be set when `autoGenerateKeys = false`.";
            }
            {
              assertion = cfg.mlDsaKeyFile == null || isSafeCredentialPath cfg.mlDsaKeyFile;
              message = "services.berrit-runner.instances.${name}: `mlDsaKeyFile` must be a normalized absolute path outside ${storeDir} with no empty/`.`/`..` segments, whitespace, control characters, or `%` to avoid leaking private keys into the world-readable Nix store or breaking systemd LoadCredential.";
            }
            {
              assertion = cfg.ed25519KeyFile == null || isSafeCredentialPath cfg.ed25519KeyFile;
              message = "services.berrit-runner.instances.${name}: `ed25519KeyFile` must be a normalized absolute path outside ${storeDir} with no empty/`.`/`..` segments, whitespace, control characters, or `%` to avoid leaking private keys into the world-readable Nix store or breaking systemd LoadCredential.";
            }
            {
              assertion = cfg.runnerIdFile == null || isSafeCredentialPath cfg.runnerIdFile;
              message = "services.berrit-runner.instances.${name}: `runnerIdFile` must be a normalized absolute path outside ${storeDir} with no empty/`.`/`..` segments, whitespace, control characters, or `%`.";
            }
            {
              assertion = !cfg.ephemeral || cfg.capacity == 1;
              message = "services.berrit-runner.instances.${name}: `ephemeral = true` requires `capacity = 1` (got ${toString cfg.capacity}).";
            }
            {
              assertion = lib.hasPrefix "https://" cfg.serverUrl || lib.hasPrefix "http://" cfg.serverUrl;
              message = "services.berrit-runner.instances.${name}: `serverUrl` must start with `https://` or `http://`.";
            }
            {
              assertion = cfg.isolation.mode != "bubblewrap" || config.security.allowUserNamespaces;
              message = "services.berrit-runner.instances.${name}: `isolation.mode = \"bubblewrap\"` requires `security.allowUserNamespaces = true`.";
            }
            {
              assertion =
                !(cfg.isolation.mode == "bubblewrap" && cfg.isolation.bubblewrap.bindNixDaemon)
                || config.nix.enable;
              message = "services.berrit-runner.instances.${name}: `isolation.bubblewrap.bindNixDaemon = true` requires `nix.enable = true`.";
            }
            {
              assertion = lib.all isValidBindPath cfg.isolation.bubblewrap.extraRoBinds;
              message = "services.berrit-runner.instances.${name}: every entry in `isolation.bubblewrap.extraRoBinds` must be an absolute path without `..` components.";
            }
            {
              assertion = !(cfg.extraEnvironment ? PATH);
              message = "services.berrit-runner.instances.${name}: `extraEnvironment` must not set `PATH`; use `extraPackages` to add binaries to the runner service `PATH`.";
            }
            {
              assertion = berritEnvKeys == [ ];
              message = "services.berrit-runner.instances.${name}: `extraEnvironment` must not set `BERRIT_*` variables (got: ${lib.concatStringsSep ", " berritEnvKeys}); configure runner settings through NixOS module options instead.";
            }
          ]
        ) enabledInstances
      )
      ++ [
        {
          assertion = duplicateUsers == [ ];
          message = "services.berrit-runner.instances: every enabled instance must use a unique `user` to isolate `0700` state directories and private keys (duplicates: ${lib.concatStringsSep "; " duplicateUsers}).";
        }
        {
          assertion = duplicateRunnerIds == [ ];
          message = "services.berrit-runner.instances: enabled instances must not share the same `runnerId` (duplicates: ${lib.concatStringsSep "; " duplicateRunnerIds}).";
        }
      ];

    users.users = lib.mkMerge (
      lib.mapAttrsToList (
        _name: cfg:
        lib.optionalAttrs cfg.createUser {
          ${cfg.user} = {
            isSystemUser = true;
            group = cfg.group;
            description = "Berrit CI runner service user";
            createHome = false;
          };
        }
      ) validUserInstances
    );

    users.groups = lib.mkMerge (
      lib.mapAttrsToList (
        _name: cfg: lib.optionalAttrs cfg.createUser { ${cfg.group} = { }; }
      ) validUserInstances
    );

    # Ensure shared parent directory exists as 0755 root:root while each instance
    # owns its own 0700 StateDirectory beneath it.
    systemd.tmpfiles.rules = [
      "d /var/lib/berrit-runner 0755 root root -"
    ];

    systemd.services = lib.mapAttrs' (
      name: cfg:
      let
        configFile = mkConfigFile name cfg;
        credentials =
          lib.optionals (!cfg.autoGenerateKeys) [
            "ml-dsa-key:${cfg.mlDsaKeyFile}"
            "ed25519-key:${cfg.ed25519KeyFile}"
          ]
          ++ lib.optionals (cfg.runnerIdFile != null) [
            "runner-id:${cfg.runnerIdFile}"
          ];
        keyArgs =
          if cfg.autoGenerateKeys then
            [
              "--ml-dsa-key-file"
              "/var/lib/berrit-runner/${name}/keys/ml.key"
              "--ed25519-key-file"
              "/var/lib/berrit-runner/${name}/keys/ed.key"
            ]
          else
            [
              "--ml-dsa-key-file"
              "%d/ml-dsa-key"
              "--ed25519-key-file"
              "%d/ed25519-key"
            ];
        runnerIdArgs = lib.optionals (cfg.runnerIdFile != null) [
          "--runner-id-file"
          "%d/runner-id"
        ];
        needsNixDaemon = cfg.nixSupport.enable && config.nix.enable;
      in
      lib.nameValuePair "berrit-runner-${name}" {
        description = "Berrit CI runner (${name})";
        wantedBy = [ "multi-user.target" ];
        after = [ "network-online.target" ] ++ lib.optional needsNixDaemon "nix-daemon.socket";
        wants = [ "network-online.target" ] ++ lib.optional needsNixDaemon "nix-daemon.socket";

        path =
          [
            cfg.package
            pkgs.git
            pkgs.bash
            pkgs.coreutils
            pkgs.gnutar
            pkgs.gzip
            pkgs.findutils
            pkgs.gnugrep
            pkgs.gnused
          ]
          ++ lib.optional (cfg.isolation.mode == "bubblewrap") pkgs.bubblewrap
          ++ lib.optional needsNixDaemon config.nix.package
          ++ lib.optional cfg.nixSupport.direnv pkgs.direnv
          ++ lib.optional cfg.nixSupport.devenv pkgs.devenv
          ++ cfg.extraPackages;

        environment =
          {
            SSL_CERT_FILE = "/etc/ssl/certs/ca-certificates.crt";
            NIX_SSL_CERT_FILE = "/etc/ssl/certs/ca-certificates.crt";
          }
          // lib.optionalAttrs needsNixDaemon {
            NIX_REMOTE = "daemon";
          }
          // (builtins.removeAttrs cfg.extraEnvironment [ "PATH" ]);

        serviceConfig =
          {
            Type = "simple";
            User = cfg.user;
            Group = cfg.group;
            StateDirectory = "berrit-runner/${name}";
            StateDirectoryMode = "0700";
            UMask = "0077";
            WorkingDirectory = "/var/lib/berrit-runner/${name}";
            ExecStart = lib.concatStringsSep " " (
              [
                "${lib.getExe cfg.package}"
                "run"
                "--config"
                "${configFile}"
              ]
              ++ keyArgs
              ++ runnerIdArgs
            );
            Restart = if cfg.ephemeral then "no" else "on-failure";
            RestartSec = "5s";
            TimeoutStopSec = cfg.shutdownGraceSeconds + 15;
            KillMode = "mixed";

            NoNewPrivileges = true;
            CapabilityBoundingSet = "";
            AmbientCapabilities = "";
            ProtectSystem = "strict";
            ProtectHome = true;
            PrivateTmp = true;
            PrivateDevices = true;
            # Linux rejects mounting a fresh `/proc` inside an unprivileged user/PID
            # namespace (`VFS: Mount too revealing` in `mnt_already_visible`) when the
            # outer `/proc` contains locked overmounts placed by ProtectKernelTunables
            # (`/proc/sys`, `/proc/kcore`, ...), ProtectKernelLogs (`/proc/kmsg`), or
            # ProtectHostname (`/proc/sys/kernel/hostname`, `/proc/sys/kernel/domainname`).
            # Bubblewrap instances still run unprivileged with zero capabilities
            # (`NoNewPrivileges = true`, `CapabilityBoundingSet = ""`) and isolate jobs
            # inside fresh PID, UTS, IPC, mount, and user namespaces.
            ProtectKernelTunables = cfg.isolation.mode != "bubblewrap";
            ProtectKernelModules = true;
            ProtectKernelLogs = cfg.isolation.mode != "bubblewrap";
            ProtectControlGroups = true;
            ProtectClock = true;
            ProtectHostname = cfg.isolation.mode != "bubblewrap";
            RestrictSUIDSGID = true;
            LockPersonality = true;
            RestrictRealtime = true;
            RestrictNamespaces = cfg.isolation.mode != "bubblewrap";
            RestrictAddressFamilies =
              [
                "AF_UNIX"
                "AF_INET"
                "AF_INET6"
              ]
              ++ lib.optional (
                cfg.isolation.mode == "bubblewrap" && !cfg.isolation.bubblewrap.shareNet
              ) "AF_NETLINK";
            SystemCallArchitectures = "native";
          }
          // lib.optionalAttrs cfg.autoGenerateKeys {
            ExecStartPre = "${lib.getExe cfg.package} keygen --output-dir /var/lib/berrit-runner/${name}/keys --if-missing";
          }
          // lib.optionalAttrs (credentials != [ ]) {
            LoadCredential = credentials;
          };
      }
    ) validNameInstances;
  };
}
