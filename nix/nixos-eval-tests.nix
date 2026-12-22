{
  pkgs,
  lib,
  nixpkgs,
  nixosModule,
}:
let
  system = pkgs.stdenv.hostPlatform.system;

  # Lightweight stub package so pure NixOS evaluation tests never require
  # building the Rust binary just to verify module evaluation and assertions.
  stubPkg = pkgs.runCommand "berrit-runner-stub" { meta.mainProgram = "berrit-runner"; } ''
    mkdir -p $out/bin
    touch $out/bin/berrit-runner
    chmod +x $out/bin/berrit-runner
  '';

  baseNixosModule =
    { ... }:
    {
      fileSystems."/" = {
        device = "none";
        fsType = "tmpfs";
      };
      boot.loader.grub.enable = false;
      system.stateVersion = "25.05";
    };

  evalNixosWithModules =
    extraModules:
    nixpkgs.lib.nixosSystem {
      inherit system;
      modules = [
        nixosModule
        baseNixosModule
      ]
      ++ extraModules;
    };

  evalNixos = moduleCfg: evalNixosWithModules [ moduleCfg ];

  failedAssertions =
    eval: map (a: a.message) (builtins.filter (a: !a.assertion) eval.config.assertions);

  assertHasFailure =
    label: needle: moduleCfg:
    let
      failures = failedAssertions (evalNixos moduleCfg);
      matched = builtins.any (msg: lib.hasInfix needle msg) failures;
    in
    lib.assertMsg matched "Expected assertion failure (${label}) containing ${builtins.toJSON needle}, got: ${builtins.toJSON failures}";

  assertEvalError =
    label: selector: moduleCfg:
    let
      res = builtins.tryEval (selector (evalNixos moduleCfg));
    in
    lib.assertMsg (!res.success) "Expected evaluation error (${label}), but evaluation succeeded";

  # 1. Valid multi-instance configuration exercising LoadCredential, runnerIdFile vs runnerId,
  #    process-group, bubblewrap, ephemeral, devenv/direnv, and disabled instances.
  validEval = evalNixos {
    services.berrit-runner.instances = {
      alpha = {
        package = stubPkg;
        serverUrl = "https://berrit.example.com";
        runnerIdFile = "/run/secrets/alpha/runner-id";
        mlDsaKeyFile = "/run/secrets/alpha/ml.key";
        ed25519KeyFile = "/run/secrets/alpha/ed.key";
        capacity = 2;
        extraEnvironment = {
          RUST_LOG = "debug";
        };
        nixSupport = {
          enable = true;
          direnv = true;
          devenv = true;
        };
      };

      beta = {
        package = stubPkg;
        serverUrl = "http://127.0.0.1:8080";
        runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819202";
        mlDsaKeyFile = "/run/secrets/beta/ml.key";
        ed25519KeyFile = "/run/secrets/beta/ed.key";
        ephemeral = true;
        capacity = 1;
        shutdownGraceSeconds = 45;
        logFormat = "json";
        isolation = {
          mode = "bubblewrap";
          bubblewrap = {
            shareNet = false;
            extraRoBinds = [ "/etc/custom" ];
          };
        };
      };

      disabled = {
        enable = false;
        package = stubPkg;
      };
    };
  };

  alphaSvc = validEval.config.systemd.services."berrit-runner-alpha";
  betaSvc = validEval.config.systemd.services."berrit-runner-beta";
  alphaUnitText = validEval.config.systemd.units."berrit-runner-alpha.service".text;
  betaUnitText = validEval.config.systemd.units."berrit-runner-beta.service".text;

  # 1b. Additional valid scenarios: defaultPackage, empty instances, createUser = false,
  #     unregisterOnShutdown = true, nix.enable = false, /nix/store-secrets/* prefix,
  #     and duplicate module imports.
  defaultPkgEval = evalNixos {
    services.berrit-runner.instances.def = {
      runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819203";
      mlDsaKeyFile = "/run/secrets/def/ml.key";
      ed25519KeyFile = "/run/secrets/def/ed.key";
    };
  };

  emptyEval = evalNixos {
    services.berrit-runner.instances = { };
  };

  customUserEval = evalNixos {
    services.berrit-runner.instances.custom = {
      package = stubPkg;
      runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819204";
      mlDsaKeyFile = "/nix/store-secrets/ml.key";
      ed25519KeyFile = "/nix/store-secrets/ed.key";
      createUser = false;
      user = "existing_runner";
      group = "existing_group";
      unregisterOnShutdown = true;
    };
  };

  noNixEval = evalNixos {
    nix.enable = false;
    services.berrit-runner.instances.nonix = {
      package = stubPkg;
      runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819205";
      mlDsaKeyFile = "/run/secrets/nonix/ml.key";
      ed25519KeyFile = "/run/secrets/nonix/ed.key";
      isolation.mode = "bubblewrap";
    };
  };

  extraBindsEval = evalNixos {
    services.berrit-runner.instances.binds = {
      package = stubPkg;
      runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819207";
      mlDsaKeyFile = "/run/secrets/binds/ml.key";
      ed25519KeyFile = "/run/secrets/binds/ed.key";
      isolation = {
        mode = "bubblewrap";
        bubblewrap.extraRoBinds = [
          "/opt/tools"
          "/workspace2"
          "/tmp/shared"
          "/run/berrit-git-objects2"
          "/nix"
          "/nix/store-extra"
        ];
      };
    };
  };

  dupImportEval = evalNixosWithModules [
    nixosModule
    (
      { ... }:
      {
        imports = [ nixosModule ];
        services.berrit-runner.instances.dup = {
          package = stubPkg;
          runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819206";
          mlDsaKeyFile = "/run/secrets/dup/ml.key";
          ed25519KeyFile = "/run/secrets/dup/ed.key";
        };
      }
    )
  ];

  extractConfigPath =
    execStart:
    let
      parts = lib.splitString " " execStart;
      idx = lib.lists.findFirstIndex (p: p == "--config") null parts;
    in
    builtins.elemAt parts (idx + 1);

  alphaTomlPath = extractConfigPath alphaSvc.serviceConfig.ExecStart;
  betaTomlPath = extractConfigPath betaSvc.serviceConfig.ExecStart;
  customTomlPath =
    extractConfigPath
      customUserEval.config.systemd.services."berrit-runner-custom".serviceConfig.ExecStart;
  noNixTomlPath =
    extractConfigPath
      noNixEval.config.systemd.services."berrit-runner-nonix".serviceConfig.ExecStart;

  # 2. Pure Nix checks evaluated for every target system (including cross-arch `nix eval`).
  positiveChecks = [
    (lib.assertMsg (failedAssertions validEval == [ ])
      "valid multi-instance config must have zero failed assertions, got: ${builtins.toJSON (failedAssertions validEval)}"
    )
    (lib.assertMsg (
      validEval.config.systemd.services ? "berrit-runner-alpha"
    ) "berrit-runner-alpha systemd service must exist")
    (lib.assertMsg (
      validEval.config.systemd.services ? "berrit-runner-beta"
    ) "berrit-runner-beta systemd service must exist")
    (lib.assertMsg (
      !(validEval.config.systemd.services ? "berrit-runner-disabled")
    ) "disabled instance must not create a systemd service")
    (lib.assertMsg (
      alphaSvc.serviceConfig.LoadCredential == [
        "ml-dsa-key:/run/secrets/alpha/ml.key"
        "ed25519-key:/run/secrets/alpha/ed.key"
        "runner-id:/run/secrets/alpha/runner-id"
      ]
    ) "alpha must wire LoadCredential for keys and runner-id")
    (lib.assertMsg (lib.hasInfix "--ml-dsa-key-file %d/ml-dsa-key" alphaSvc.serviceConfig.ExecStart) "alpha ExecStart must pass %d/ml-dsa-key")
    (lib.assertMsg (lib.hasInfix "--ed25519-key-file %d/ed25519-key" alphaSvc.serviceConfig.ExecStart) "alpha ExecStart must pass %d/ed25519-key")
    (lib.assertMsg (lib.hasInfix "--runner-id-file %d/runner-id" alphaSvc.serviceConfig.ExecStart) "alpha ExecStart must pass %d/runner-id")
    (lib.assertMsg (!(alphaSvc.serviceConfig ? ExecStartPre)) "alpha must not set ExecStartPre")
    (lib.assertMsg (
      alphaSvc.serviceConfig.RestrictNamespaces == true
    ) "process-group instance must set RestrictNamespaces = true")
    (lib.assertMsg
      (
        alphaSvc.serviceConfig.ProtectKernelTunables == true
        && alphaSvc.serviceConfig.ProtectKernelLogs == true
        && alphaSvc.serviceConfig.ProtectHostname == true
      )
      "process-group instance must keep ProtectKernelTunables, ProtectKernelLogs, and ProtectHostname enabled"
    )
    (lib.assertMsg (alphaSvc.serviceConfig.KillMode == "mixed") "alpha must set KillMode = mixed")
    (lib.assertMsg (
      alphaSvc.serviceConfig.Restart == "on-failure"
    ) "persistent alpha must set Restart = on-failure")
    (lib.assertMsg (
      alphaSvc.serviceConfig.TimeoutStopSec == 45
    ) "alpha TimeoutStopSec must equal shutdownGraceSeconds + 15")
    (lib.assertMsg (
      alphaSvc.serviceConfig.NoNewPrivileges == true
    ) "alpha must set NoNewPrivileges = true")
    (lib.assertMsg (
      alphaSvc.serviceConfig.ProtectSystem == "strict"
    ) "alpha must set ProtectSystem = strict")
    (lib.assertMsg (
      alphaSvc.serviceConfig.StateDirectory == "berrit-runner/alpha"
    ) "alpha StateDirectory must be berrit-runner/alpha")
    (lib.assertMsg (
      alphaSvc.serviceConfig.StateDirectoryMode == "0700"
    ) "alpha StateDirectoryMode must be 0700")
    (lib.assertMsg (
      alphaSvc.environment.RUST_LOG == "debug"
    ) "alpha extraEnvironment must be applied to systemd service environment")
    (lib.assertMsg (
      alphaSvc.environment.NIX_REMOTE == "daemon"
    ) "alpha must set NIX_REMOTE = daemon when nixSupport.enable && config.nix.enable")
    (lib.assertMsg (
      lib.elem "network-online.target" alphaSvc.after
      && lib.elem "nix-daemon.socket" alphaSvc.after
      && lib.elem "network-online.target" alphaSvc.wants
      && lib.elem "nix-daemon.socket" alphaSvc.wants
    ) "alpha after/wants must include network-online.target and nix-daemon.socket")
    (lib.assertMsg (
      builtins.any (
        p: lib.hasInfix "git" (builtins.unsafeDiscardStringContext (toString p))
      ) alphaSvc.path
      && builtins.any (
        p: lib.hasInfix "direnv" (builtins.unsafeDiscardStringContext (toString p))
      ) alphaSvc.path
      && builtins.any (
        p: lib.hasInfix "devenv" (builtins.unsafeDiscardStringContext (toString p))
      ) alphaSvc.path
      && builtins.any (p: p == validEval.config.nix.package) alphaSvc.path
      && !(builtins.any (
        p: lib.hasInfix "bubblewrap" (builtins.unsafeDiscardStringContext (toString p))
      ) alphaSvc.path)
    ) "alpha path must include git, nix, direnv, devenv and exclude bubblewrap")
    (lib.assertMsg (builtins.any (
      p: lib.hasInfix "bubblewrap" (builtins.unsafeDiscardStringContext (toString p))
    ) betaSvc.path) "beta path must include bubblewrap")
    (lib.assertMsg
      (
        lib.hasInfix "LoadCredential=ml-dsa-key:/run/secrets/alpha/ml.key" alphaUnitText
        && lib.hasInfix "LoadCredential=ed25519-key:/run/secrets/alpha/ed.key" alphaUnitText
        && lib.hasInfix "LoadCredential=runner-id:/run/secrets/alpha/runner-id" alphaUnitText
        && !(lib.hasInfix "ExecStartPre=" alphaUnitText)
        && lib.hasInfix "KillMode=mixed" alphaUnitText
        && lib.hasInfix "ProtectSystem=strict" alphaUnitText
        && lib.hasInfix "NoNewPrivileges=true" alphaUnitText
      )
      "rendered berrit-runner-alpha.service unit text must contain LoadCredential and hardening directives without ExecStartPre"
    )
    (lib.assertMsg
      (
        lib.hasInfix "LoadCredential=ml-dsa-key:/run/secrets/beta/ml.key" betaUnitText
        && lib.hasInfix "LoadCredential=ed25519-key:/run/secrets/beta/ed.key" betaUnitText
        && !(lib.hasInfix "ExecStartPre=" betaUnitText)
        && lib.hasInfix "RestrictNamespaces=false" betaUnitText
        && lib.hasInfix "AF_NETLINK" betaUnitText
      )
      "rendered berrit-runner-beta.service unit text must contain LoadCredential and bubblewrap settings without ExecStartPre"
    )
    (lib.assertMsg (lib.elem "d /var/lib/berrit-runner 0755 root root -" validEval.config.systemd.tmpfiles.rules) "systemd.tmpfiles.rules must provision /var/lib/berrit-runner as 0755 root:root")
    (lib.assertMsg (
      betaSvc.serviceConfig.LoadCredential == [
        "ml-dsa-key:/run/secrets/beta/ml.key"
        "ed25519-key:/run/secrets/beta/ed.key"
      ]
    ) "beta with static runnerId must wire LoadCredential for keys only")
    (lib.assertMsg (!(betaSvc.serviceConfig ? ExecStartPre)) "beta must not set ExecStartPre")
    (lib.assertMsg (lib.hasInfix "--ml-dsa-key-file %d/ml-dsa-key" betaSvc.serviceConfig.ExecStart) "beta ExecStart must pass %d/ml-dsa-key")
    (lib.assertMsg (lib.hasInfix "--ed25519-key-file %d/ed25519-key" betaSvc.serviceConfig.ExecStart) "beta ExecStart must pass %d/ed25519-key")
    (lib.assertMsg (
      !(lib.hasInfix "--runner-id-file" betaSvc.serviceConfig.ExecStart)
    ) "beta with static runnerId must not pass --runner-id-file")
    (lib.assertMsg (
      betaSvc.serviceConfig.RestrictNamespaces == false
    ) "bubblewrap instance must set RestrictNamespaces = false")
    (lib.assertMsg (
      betaSvc.serviceConfig.ProtectKernelTunables == false
      && betaSvc.serviceConfig.ProtectKernelLogs == false
      && betaSvc.serviceConfig.ProtectHostname == false
    ) "bubblewrap instance must disable /proc-overmounting directives so bwrap --proc /proc succeeds")
    (lib.assertMsg (betaSvc.serviceConfig.Restart == "no") "ephemeral instance must set Restart = no")
    (lib.assertMsg (
      betaSvc.serviceConfig.TimeoutStopSec == 60
    ) "beta TimeoutStopSec must equal shutdownGraceSeconds + 15")
    (lib.assertMsg (lib.elem "AF_NETLINK" betaSvc.serviceConfig.RestrictAddressFamilies) "bubblewrap instance with shareNet = false must allow AF_NETLINK for loopback setup")
    (lib.assertMsg (
      !(lib.elem "AF_NETLINK" alphaSvc.serviceConfig.RestrictAddressFamilies)
    ) "process-group instance must not allow AF_NETLINK")
    (lib.assertMsg (
      validEval.config.users.users."berrit-runner-alpha".isSystemUser
      && validEval.config.users.users."berrit-runner-alpha".group == "berrit-runner-alpha"
      && !validEval.config.users.users."berrit-runner-alpha".createHome
    ) "alpha dedicated system user must be created cleanly")
    (lib.assertMsg (
      validEval.config.users.users."berrit-runner-beta".isSystemUser
      && validEval.config.users.users."berrit-runner-beta".group == "berrit-runner-beta"
    ) "beta dedicated system user must be created cleanly")
    (lib.assertMsg (
      !(validEval.config.users.users ? "berrit-runner-disabled")
    ) "disabled instance must not create a user")
    (lib.assertMsg (
      !(lib.elem "berrit-runner-alpha" validEval.config.nix.settings.trusted-users)
      && !(lib.elem "berrit-runner-beta" validEval.config.nix.settings.trusted-users)
    ) "runner users must NEVER be added to nix.settings.trusted-users")
    # defaultPackage evaluation (without overriding package)
    (lib.assertMsg (
      failedAssertions defaultPkgEval == [ ]
      && defaultPkgEval.config.services.berrit-runner.instances.def.package.pname == "berrit-runner"
      && lib.hasSuffix "/bin/berrit-runner" (
        builtins.unsafeDiscardStringContext (
          lib.getExe defaultPkgEval.config.services.berrit-runner.instances.def.package
        )
      )
      && lib.hasInfix "/bin/berrit-runner run --config" (
        builtins.unsafeDiscardStringContext
          defaultPkgEval.config.systemd.services."berrit-runner-def".serviceConfig.ExecStart
      )
    ) "defaultPackage must resolve cleanly to berrit-runner without explicit override")
    # empty instances = {}
    (lib.assertMsg (
      failedAssertions emptyEval == [ ]
      && !(lib.elem "d /var/lib/berrit-runner 0755 root root -" emptyEval.config.systemd.tmpfiles.rules)
      &&
        builtins.filter (lib.hasPrefix "berrit-runner-") (
          builtins.attrNames emptyEval.config.systemd.services
        ) == [ ]
    ) "empty instances = {} must create zero services and zero tmpfiles rules")
    # createUser = false + /nix/store-secrets/* positive check + unregisterOnShutdown = true
    (lib.assertMsg (
      failedAssertions customUserEval == [ ]
      && !(customUserEval.config.users.users ? "existing_runner")
      && !(customUserEval.config.users.groups ? "existing_group")
      &&
        customUserEval.config.systemd.services."berrit-runner-custom".serviceConfig.User
        == "existing_runner"
      &&
        customUserEval.config.systemd.services."berrit-runner-custom".serviceConfig.Group
        == "existing_group"
      &&
        customUserEval.config.systemd.services."berrit-runner-custom".serviceConfig.LoadCredential == [
          "ml-dsa-key:/nix/store-secrets/ml.key"
          "ed25519-key:/nix/store-secrets/ed.key"
        ]
    ) "createUser = false and /nix/store-secrets/* paths must evaluate cleanly")
    # nix.enable = false defaults bindNixDaemon = false and omits nix daemon & nix package
    (lib.assertMsg (
      failedAssertions noNixEval == [ ]
      &&
        noNixEval.config.services.berrit-runner.instances.nonix.isolation.bubblewrap.bindNixDaemon == false
      && !(lib.elem "nix-daemon.socket" noNixEval.config.systemd.services."berrit-runner-nonix".after)
      && !(lib.elem "nix-daemon.socket" noNixEval.config.systemd.services."berrit-runner-nonix".wants)
      && !(noNixEval.config.systemd.services."berrit-runner-nonix".environment ? NIX_REMOTE)
      && builtins.length noNixEval.config.systemd.services."berrit-runner-nonix".path > 0
      && !(lib.elem noNixEval.config.nix.package
        noNixEval.config.systemd.services."berrit-runner-nonix".path
      )
    ) "nix.enable = false must default bindNixDaemon = false and omit nix package/daemon wiring")
    # Valid non-reserved extraRoBinds including lookalikes and strict /tmp/* subpaths
    (lib.assertMsg (failedAssertions extraBindsEval == [ ])
      "valid extraRoBinds (`/opt/tools`, `/workspace2`, `/tmp/shared`, `/run/berrit-git-objects2`, `/nix`, `/nix/store-extra`) must be accepted, got: ${builtins.toJSON (failedAssertions extraBindsEval)}"
    )
    # duplicate module import deduplication via key = "berrit-runner"
    (lib.assertMsg (
      failedAssertions dupImportEval == [ ] && dupImportEval.config.systemd.services ? "berrit-runner-dup"
    ) "importing nixosModule multiple times must deduplicate cleanly via key")
  ];

  # 3. Negative assertion and type/eval-error tests covering every invalid configuration guard.
  negativeChecks = [
    (assertHasFailure "both runnerId and runnerIdFile" "exactly one of `runnerId` or `runnerIdFile`" {
      services.berrit-runner.instances.bad = {
        package = stubPkg;
        runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
        runnerIdFile = "/run/secrets/runner-id";
        mlDsaKeyFile = "/run/secrets/ml.key";
        ed25519KeyFile = "/run/secrets/ed.key";
      };
    })
    (assertHasFailure "neither runnerId nor runnerIdFile" "exactly one of `runnerId` or `runnerIdFile`"
      {
        services.berrit-runner.instances.bad = {
          package = stubPkg;
          mlDsaKeyFile = "/run/secrets/ml.key";
          ed25519KeyFile = "/run/secrets/ed.key";
        };
      }
    )
    (assertHasFailure "non-UUID runnerId" "`runnerId` must be a valid UUID" {
      services.berrit-runner.instances.bad = {
        package = stubPkg;
        runnerId = "not-a-uuid";
        mlDsaKeyFile = "/run/secrets/ml.key";
        ed25519KeyFile = "/run/secrets/ed.key";
      };
    })
    (assertHasFailure "mlDsaKeyFile inside nix store" "outside /nix/store" {
      services.berrit-runner.instances.bad = {
        package = stubPkg;
        runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
        mlDsaKeyFile = "${builtins.storeDir}/00000000000000000000000000000000-ml.key";
        ed25519KeyFile = "/run/secrets/ed.key";
      };
    })
    (assertHasFailure "mlDsaKeyFile equals exact storeDir" "outside /nix/store" {
      services.berrit-runner.instances.bad = {
        package = stubPkg;
        runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
        mlDsaKeyFile = builtins.storeDir;
        ed25519KeyFile = "/run/secrets/ed.key";
      };
    })
    (assertHasFailure "ed25519KeyFile inside nix store" "outside /nix/store" {
      services.berrit-runner.instances.bad = {
        package = stubPkg;
        runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
        mlDsaKeyFile = "/run/secrets/ml.key";
        ed25519KeyFile = "${builtins.storeDir}/00000000000000000000000000000000-ed.key";
      };
    })
    (assertHasFailure "runnerIdFile inside nix store" "outside /nix/store" {
      services.berrit-runner.instances.bad = {
        package = stubPkg;
        runnerIdFile = "${builtins.storeDir}/00000000000000000000000000000000-id";
        mlDsaKeyFile = "/run/secrets/ml.key";
        ed25519KeyFile = "/run/secrets/ed.key";
      };
    })
    (assertHasFailure "double-slash //nix/store/x bypass" "outside /nix/store" {
      services.berrit-runner.instances.bad = {
        package = stubPkg;
        runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
        mlDsaKeyFile = "//nix/store/x";
        ed25519KeyFile = "/run/secrets/ed.key";
      };
    })
    (assertHasFailure "dotdot /run/../nix/store/x bypass" "outside /nix/store" {
      services.berrit-runner.instances.bad = {
        package = stubPkg;
        runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
        mlDsaKeyFile = "/run/../nix/store/x";
        ed25519KeyFile = "/run/secrets/ed.key";
      };
    })
    (assertHasFailure "dot segment /run/./secrets/ml.key" "outside /nix/store" {
      services.berrit-runner.instances.bad = {
        package = stubPkg;
        runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
        mlDsaKeyFile = "/run/./secrets/ml.key";
        ed25519KeyFile = "/run/secrets/ed.key";
      };
    })
    (assertHasFailure "trailing slash /run/secrets/" "outside /nix/store" {
      services.berrit-runner.instances.bad = {
        package = stubPkg;
        runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
        mlDsaKeyFile = "/run/secrets/";
        ed25519KeyFile = "/run/secrets/ed.key";
      };
    })
    (assertHasFailure "percent specifier in credential path" "outside /nix/store" {
      services.berrit-runner.instances.bad = {
        package = stubPkg;
        runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
        mlDsaKeyFile = "/run/secrets/100%real/ml.key";
        ed25519KeyFile = "/run/secrets/ed.key";
      };
    })
    (assertHasFailure "space in credential path" "outside /nix/store" {
      services.berrit-runner.instances.bad = {
        package = stubPkg;
        runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
        mlDsaKeyFile = "/run/secrets/dir with space/ml.key";
        ed25519KeyFile = "/run/secrets/ed.key";
      };
    })
    (assertHasFailure "tab control char in credential path" "outside /nix/store" {
      services.berrit-runner.instances.bad = {
        package = stubPkg;
        runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
        mlDsaKeyFile = "/run/secrets/tab\tdir/ml.key";
        ed25519KeyFile = "/run/secrets/ed.key";
      };
    })
    (assertHasFailure "backslash in credential path" "outside /nix/store" {
      services.berrit-runner.instances.bad = {
        package = stubPkg;
        runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
        mlDsaKeyFile = "/run/secrets/ml.key";
        ed25519KeyFile = "/run/secrets/ed\\";
      };
    })
    (assertHasFailure "relative credential path" "outside /nix/store" {
      services.berrit-runner.instances.bad = {
        package = stubPkg;
        runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
        mlDsaKeyFile = "secrets/ml.key";
        ed25519KeyFile = "/run/secrets/ed.key";
      };
    })
    (assertHasFailure "empty credential path" "outside /nix/store" {
      services.berrit-runner.instances.bad = {
        package = stubPkg;
        runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
        mlDsaKeyFile = "";
        ed25519KeyFile = "/run/secrets/ed.key";
      };
    })
    (assertHasFailure "ephemeral with capacity=2" "`ephemeral = true` requires `capacity = 1`" {
      services.berrit-runner.instances.bad = {
        package = stubPkg;
        runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
        mlDsaKeyFile = "/run/secrets/ml.key";
        ed25519KeyFile = "/run/secrets/ed.key";
        ephemeral = true;
        capacity = 2;
      };
    })
    (assertHasFailure "path-traversal instance name" "instance name must match" {
      services.berrit-runner.instances."../bad" = {
        package = stubPkg;
        runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
        mlDsaKeyFile = "/run/secrets/ml.key";
        ed25519KeyFile = "/run/secrets/ed.key";
      };
    })
    (assertHasFailure "too-long instance name (> 17 chars)" "31-character username limit" {
      services.berrit-runner.instances."this-name-is-too-long" = {
        package = stubPkg;
        runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
        mlDsaKeyFile = "/run/secrets/ml.key";
        ed25519KeyFile = "/run/secrets/ed.key";
      };
    })
    (assertHasFailure "invalid serverUrl scheme" "`serverUrl` must start with" {
      services.berrit-runner.instances.bad = {
        package = stubPkg;
        serverUrl = "ftp://example.com";
        runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
        mlDsaKeyFile = "/run/secrets/ml.key";
        ed25519KeyFile = "/run/secrets/ed.key";
      };
    })
    (assertHasFailure "bubblewrap without user namespaces"
      "requires `security.allowUserNamespaces = true`"
      {
        security.allowUserNamespaces = false;
        services.berrit-runner.instances.bad = {
          package = stubPkg;
          runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
          mlDsaKeyFile = "/run/secrets/ml.key";
          ed25519KeyFile = "/run/secrets/ed.key";
          isolation.mode = "bubblewrap";
        };
      }
    )
    (assertHasFailure "bindNixDaemon = true with nix.enable = false" "requires `nix.enable = true`" {
      nix.enable = false;
      services.berrit-runner.instances.bad = {
        package = stubPkg;
        runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
        mlDsaKeyFile = "/run/secrets/ml.key";
        ed25519KeyFile = "/run/secrets/ed.key";
        isolation = {
          mode = "bubblewrap";
          bubblewrap.bindNixDaemon = true;
        };
      };
    })
    (assertHasFailure "extraRoBinds traversal" "reserved sandbox mountpoints" {
      services.berrit-runner.instances.bad = {
        package = stubPkg;
        runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
        mlDsaKeyFile = "/run/secrets/ml.key";
        ed25519KeyFile = "/run/secrets/ed.key";
        isolation = {
          mode = "bubblewrap";
          bubblewrap.extraRoBinds = [ "/etc/../secret" ];
        };
      };
    })
  ]
  ++ (map
    (
      badBind:
      assertHasFailure "extraRoBinds rejects ${builtins.toJSON badBind}" "reserved sandbox mountpoints" {
        services.berrit-runner.instances.bad = {
          package = stubPkg;
          runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
          mlDsaKeyFile = "/run/secrets/ml.key";
          ed25519KeyFile = "/run/secrets/ed.key";
          isolation = {
            mode = "bubblewrap";
            bubblewrap.extraRoBinds = [ badBind ];
          };
        };
      }
    )
    [
      ""
      "relative/path"
      "/"
      "//"
      "/etc/ssl/"
      "/etc//ssl"
      "/etc/./ssl"
      "/opt/bad\tpath"
      "/workspace"
      "/workspace/sub"
      "/run/berrit-git-objects"
      "/run/berrit-git-objects/sub"
      "/tmp"
      "/proc"
      "/proc/self"
      "/dev"
      "/dev/shm"
      "/nix/store"
      "/nix/store/abc-foo"
      "/nix/var/nix/daemon-socket"
      "/nix/var/nix/daemon-socket/socket"
    ]
  )
  ++ [
    (assertHasFailure "user = root rejected" "non-root Unix username" {
      services.berrit-runner.instances.bad = {
        package = stubPkg;
        runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
        mlDsaKeyFile = "/run/secrets/ml.key";
        ed25519KeyFile = "/run/secrets/ed.key";
        user = "root";
        createUser = false;
      };
    })
    (assertHasFailure "invalid group name rejected" "valid Unix group name" {
      services.berrit-runner.instances.bad = {
        package = stubPkg;
        runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
        mlDsaKeyFile = "/run/secrets/ml.key";
        ed25519KeyFile = "/run/secrets/ed.key";
        group = "Bad Group!";
        createUser = false;
      };
    })
    (assertHasFailure "duplicate user across instances" "unique `user`" {
      services.berrit-runner.instances = {
        a = {
          package = stubPkg;
          runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
          mlDsaKeyFile = "/run/secrets/a/ml.key";
          ed25519KeyFile = "/run/secrets/a/ed.key";
          user = "sharedrunner";
        };
        b = {
          package = stubPkg;
          runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819202";
          mlDsaKeyFile = "/run/secrets/b/ml.key";
          ed25519KeyFile = "/run/secrets/b/ed.key";
          user = "sharedrunner";
        };
      };
    })
    (assertHasFailure "duplicate runnerId across instances (case-insensitive)"
      "must not share the same `runnerId`"
      {
        services.berrit-runner.instances = {
          a = {
            package = stubPkg;
            runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
            mlDsaKeyFile = "/run/secrets/a/ml.key";
            ed25519KeyFile = "/run/secrets/a/ed.key";
          };
          b = {
            package = stubPkg;
            runnerId = "0193B4C8-7F2E-7A51-9C3D-5E6F70819201";
            mlDsaKeyFile = "/run/secrets/b/ml.key";
            ed25519KeyFile = "/run/secrets/b/ed.key";
          };
        };
      }
    )
    (assertHasFailure "extraEnvironment.PATH rejected" "must not set `PATH`" {
      services.berrit-runner.instances.bad = {
        package = stubPkg;
        runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
        mlDsaKeyFile = "/run/secrets/ml.key";
        ed25519KeyFile = "/run/secrets/ed.key";
        extraEnvironment.PATH = "/tmp/evil";
      };
    })
    (assertHasFailure "extraEnvironment.BERRIT_ISOLATION rejected" "must not set `BERRIT_*`" {
      services.berrit-runner.instances.bad = {
        package = stubPkg;
        runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
        mlDsaKeyFile = "/run/secrets/ml.key";
        ed25519KeyFile = "/run/secrets/ed.key";
        extraEnvironment.BERRIT_ISOLATION = "process-group";
      };
    })
    # Missing required key options & removed option evaluation errors.
    (assertEvalError "omitting mlDsaKeyFile fails module evaluation"
      (eval: builtins.length (failedAssertions eval))
      {
        services.berrit-runner.instances.bad = {
          package = stubPkg;
          runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
          ed25519KeyFile = "/run/secrets/ed.key";
        };
      }
    )
    (assertEvalError "omitting ed25519KeyFile fails module evaluation"
      (eval: builtins.length (failedAssertions eval))
      {
        services.berrit-runner.instances.bad = {
          package = stubPkg;
          runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
          mlDsaKeyFile = "/run/secrets/ml.key";
        };
      }
    )
    (assertEvalError "omitting both key files fails systemd unit evaluation"
      (
        eval:
        builtins.deepSeq eval.config.systemd.services."berrit-runner-bad".serviceConfig.LoadCredential true
      )
      {
        services.berrit-runner.instances.bad = {
          package = stubPkg;
          runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
        };
      }
    )
    (assertEvalError "setting mlDsaKeyFile = null fails type-check"
      (eval: eval.config.services.berrit-runner.instances.bad.mlDsaKeyFile)
      {
        services.berrit-runner.instances.bad = {
          package = stubPkg;
          runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
          mlDsaKeyFile = null;
          ed25519KeyFile = "/run/secrets/ed.key";
        };
      }
    )
    (assertEvalError "setting ed25519KeyFile = null fails type-check"
      (eval: eval.config.services.berrit-runner.instances.bad.ed25519KeyFile)
      {
        services.berrit-runner.instances.bad = {
          package = stubPkg;
          runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
          mlDsaKeyFile = "/run/secrets/ml.key";
          ed25519KeyFile = null;
        };
      }
    )
    (assertEvalError "unknown option rejected by submodule"
      (eval: builtins.length (failedAssertions eval))
      {
        services.berrit-runner.instances.bad = {
          package = stubPkg;
          runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
          mlDsaKeyFile = "/run/secrets/ml.key";
          ed25519KeyFile = "/run/secrets/ed.key";
          unknownOption = true;
        };
      }
    )
    # Type-check rejections enforced by singleLineStr (blocks path literals and newline directive injection).
    (assertEvalError "Nix path literal passed to mlDsaKeyFile"
      (eval: eval.config.services.berrit-runner.instances.bad.mlDsaKeyFile)
      {
        services.berrit-runner.instances.bad = {
          package = stubPkg;
          runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
          mlDsaKeyFile = ./nixos-module.nix;
          ed25519KeyFile = "/run/secrets/ed.key";
        };
      }
    )
    (assertEvalError "newline directive injection in mlDsaKeyFile"
      (eval: eval.config.services.berrit-runner.instances.bad.mlDsaKeyFile)
      {
        services.berrit-runner.instances.bad = {
          package = stubPkg;
          runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
          mlDsaKeyFile = "/run/secrets/ml.key\nUser=root";
          ed25519KeyFile = "/run/secrets/ed.key";
        };
      }
    )
    (assertEvalError "newline injection in serverUrl"
      (eval: eval.config.services.berrit-runner.instances.bad.serverUrl)
      {
        services.berrit-runner.instances.bad = {
          package = stubPkg;
          serverUrl = "https://berrit.example.com\nUser=root";
          runnerId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
          mlDsaKeyFile = "/run/secrets/ml.key";
          ed25519KeyFile = "/run/secrets/ed.key";
        };
      }
    )
  ];

  allEvalChecksPassed = builtins.all (x: x) (positiveChecks ++ negativeChecks);
in
assert allEvalChecksPassed;
pkgs.runCommand "nixos-module-eval"
  {
    inherit
      alphaTomlPath
      betaTomlPath
      customTomlPath
      noNixTomlPath
      ;
  }
  ''
    set -euo pipefail

    # Verify generated alpha TOML contains zero secret key/id paths or values.
    ! grep -E '(ml_dsa_key_file|ed25519_key_file|runner_id_file|runner_id|/run/secrets|unregister_on_shutdown)' "$alphaTomlPath"
    grep -q 'server_url = "https://berrit.example.com"' "$alphaTomlPath"
    grep -q 'state_dir = "/var/lib/berrit-runner/alpha"' "$alphaTomlPath"
    grep -q 'capacity = 2' "$alphaTomlPath"
    grep -q 'mode = "process-group"' "$alphaTomlPath"

    # Verify generated beta TOML matches expected Bubblewrap & ephemeral settings with zero secret paths.
    ! grep -E '(ml_dsa_key_file|ed25519_key_file|runner_id_file|/run/secrets|unregister_on_shutdown)' "$betaTomlPath"
    grep -q 'runner_id = "0193b4c8-7f2e-7a51-9c3d-5e6f70819202"' "$betaTomlPath"
    grep -q 'ephemeral = true' "$betaTomlPath"
    grep -q 'log_format = "json"' "$betaTomlPath"
    grep -q 'mode = "bubblewrap"' "$betaTomlPath"
    grep -q 'bind_nix_daemon = true' "$betaTomlPath"
    grep -q 'share_net = false' "$betaTomlPath"
    grep -q 'extra_ro_binds = \["/etc/custom"\]' "$betaTomlPath"

    # Verify unregisterOnShutdown = true is serialized cleanly and secrets stay out of TOML.
    ! grep -E '(ml_dsa_key_file|ed25519_key_file|runner_id_file|/nix/store-secrets)' "$customTomlPath"
    grep -q 'unregister_on_shutdown = true' "$customTomlPath"

    # Verify nix.enable = false sets bind_nix_daemon = false in generated TOML.
    grep -q 'bind_nix_daemon = false' "$noNixTomlPath"

    mkdir -p "$out"
    cp "$alphaTomlPath" "$out/alpha.toml"
    cp "$betaTomlPath" "$out/beta.toml"
    cp "$customTomlPath" "$out/custom.toml"
    cp "$noNixTomlPath" "$out/nonix.toml"
  ''
