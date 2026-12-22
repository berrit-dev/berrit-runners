{ lib }:
let
  isValidUnixName =
    value:
    builtins.isString value
    && value != ""
    && builtins.match "^[a-z_][a-z0-9_-]*$" value != null
    && lib.stringLength value <= 31;

  isValidRepoComponent =
    seg:
    seg != ""
    && seg != "."
    && seg != ".."
    && builtins.match "^[a-z0-9]+(([.]|_|__|-+)[a-z0-9]+)*$" seg != null;

  isValidRegistryHost =
    seg:
    let
      parts = lib.splitString ":" seg;
      nParts = builtins.length parts;
      host = builtins.head parts;
      portStr = builtins.elemAt parts 1;
      hostLabels = lib.splitString "." host;
      validHost =
        host != ""
        && builtins.all (
          lbl: lbl != "" && builtins.match "^[a-z0-9]([a-z0-9-]*[a-z0-9])?$" lbl != null
        ) hostLabels;
      validPort =
        builtins.match "^[1-9][0-9]{0,4}$" portStr != null
        && (lib.toInt portStr) >= 1
        && (lib.toInt portStr) <= 65535;
    in
    (nParts == 1 && validHost) || (nParts == 2 && validHost && validPort);

  isValidImageName =
    value:
    builtins.isString value
    && value != ""
    && (
      let
        segments = lib.splitString "/" value;
        n = builtins.length segments;
        first = builtins.head segments;
        rest = builtins.tail segments;
        noEmptyOrDots = builtins.all (s: s != "" && s != "." && s != "..") segments;
      in
      noEmptyOrDots
      && (
        if n == 1 then
          isValidRepoComponent first
        else
          (isValidRegistryHost first || isValidRepoComponent first) && builtins.all isValidRepoComponent rest
      )
    );

  isValidTag =
    value:
    value == null
    || (
      builtins.isString value
      && value != ""
      && builtins.match "^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$" value != null
    );

  envKey = entry: builtins.unsafeDiscardStringContext (builtins.head (lib.splitString "=" entry));

  isValidEnvEntry =
    entry:
    builtins.isString entry
    && (
      let
        parts = lib.splitString "=" entry;
      in
      builtins.length parts >= 2
      && builtins.match "^[A-Za-z_][A-Za-z0-9_]*$" (builtins.head parts) != null
    );

  hasUniqueEnvKeys =
    entries:
    let
      keys = map envKey entries;
    in
    builtins.length keys == builtins.length (lib.unique keys);

  envListToAttrs =
    entries:
    builtins.listToAttrs (
      map (entry: {
        name = envKey entry;
        value = entry;
      }) entries
    );

  isValidNonRootId =
    value: builtins.isInt value && value > 0 && value != 65534 && value <= 2147483647;
in
lib.makeOverridable (
  {
    pkgs,
    berrit-runner,
    imageName ? "ghcr.io/berrit-dev/berrit-runner",
    tag ? "latest",
    version ? (berrit-runner.version or "0.0.0"),
    includeNix ? true,
    includeDevenv ? includeNix,
    includeDirenv ? true,
    includeBubblewrap ? true,
    extraPackages ? [ ],
    extraEnv ? [ ],
    uid ? 1000,
    gid ? 1000,
    username ? "runner",
    groupname ? "runner",
    nixConfig ? ''
      experimental-features = nix-command flakes
      sandbox = false
      build-users-group =
    '',
    maxLayers ? 100,
  }:
  assert
    isValidImageName imageName
    || throw "mkOciImage: `imageName` must be a valid lowercase OCI repository reference (optional registry[:port] + repository segments, no tag/empty/dot segments); got ${builtins.toJSON imageName}";
  assert
    isValidTag tag
    || throw "mkOciImage: `tag` must be null or a valid OCI tag (`[A-Za-z0-9_][A-Za-z0-9._-]{0,127}`); got ${builtins.toJSON tag}";
  assert
    (builtins.isString version && version != "")
    || throw "mkOciImage: `version` must be a non-empty string";
  assert builtins.isBool includeNix || throw "mkOciImage: `includeNix` must be a boolean";
  assert builtins.isBool includeDevenv || throw "mkOciImage: `includeDevenv` must be a boolean";
  assert builtins.isBool includeDirenv || throw "mkOciImage: `includeDirenv` must be a boolean";
  assert
    builtins.isBool includeBubblewrap || throw "mkOciImage: `includeBubblewrap` must be a boolean";
  assert
    (includeDevenv -> includeNix)
    || throw "mkOciImage: `includeDevenv = true` requires `includeNix = true`";
  assert
    (builtins.isList extraPackages && builtins.all lib.isDerivation extraPackages)
    || throw "mkOciImage: `extraPackages` must be a list of derivations";
  assert
    (builtins.isList extraEnv && builtins.all isValidEnvEntry extraEnv)
    || throw "mkOciImage: `extraEnv` must be a list of `KEY=VALUE` strings with valid environment variable names";
  assert
    (builtins.all (entry: envKey entry != "PATH") extraEnv)
    || throw "mkOciImage: `extraEnv` must not set `PATH` (use `extraPackages` instead)";
  assert
    hasUniqueEnvKeys extraEnv
    || throw "mkOciImage: `extraEnv` must not contain duplicate environment variable keys";
  assert
    isValidNonRootId uid
    || throw "mkOciImage: `uid` must be a non-root integer in 1..2147483647 (and != 65534); got ${builtins.toJSON uid}";
  assert
    isValidNonRootId gid
    || throw "mkOciImage: `gid` must be a non-root integer in 1..2147483647 (and != 65534); got ${builtins.toJSON gid}";
  assert
    (isValidUnixName username && username != "root" && username != "nobody")
    || throw "mkOciImage: `username` must be a non-empty Unix name matching `^[a-z_][a-z0-9_-]*$` (<= 31 chars) and neither `root` nor `nobody`; got ${builtins.toJSON username}";
  assert
    (isValidUnixName groupname && groupname != "root" && groupname != "nobody")
    || throw "mkOciImage: `groupname` must be a non-empty Unix name matching `^[a-z_][a-z0-9_-]*$` (<= 31 chars) and neither `root` nor `nobody`; got ${builtins.toJSON groupname}";
  assert builtins.isString nixConfig || throw "mkOciImage: `nixConfig` must be a string";
  assert
    (builtins.isInt maxLayers && maxLayers > 1 && maxLayers <= 125)
    || throw "mkOciImage: `maxLayers` must be an integer between 2 and 125; got ${builtins.toJSON maxLayers}";
  let
    uidStr = toString uid;
    gidStr = toString gid;
    cleanVersion = builtins.unsafeDiscardStringContext version;

    binPackages = [
      berrit-runner
      pkgs.gitMinimal
      pkgs.bashNonInteractive
      pkgs.coreutils
      pkgs.gnutar
      pkgs.gzip
      pkgs.findutils
      pkgs.gnugrep
      pkgs.gnused
    ]
    ++ lib.optional includeBubblewrap pkgs.bubblewrap
    ++ lib.optionals includeNix [
      pkgs.nix
      pkgs.xz
    ]
    ++ lib.optional includeDirenv pkgs.direnv
    ++ lib.optional includeDevenv pkgs.devenv
    ++ extraPackages;

    passwdFile = pkgs.writeText "berrit-runner-oci-passwd" ''
      root:x:0:0:root:/root:/bin/sh
      ${username}:x:${uidStr}:${gidStr}:Berrit CI runner:/home/${username}:/bin/sh
      nobody:x:65534:65534:nobody:/var/empty:/noshell
    '';

    groupFile = pkgs.writeText "berrit-runner-oci-group" ''
      root:x:0:
      ${groupname}:x:${gidStr}:
      nobody:x:65534:
    '';

    nsswitchFile = pkgs.writeText "berrit-runner-oci-nsswitch.conf" ''
      hosts: files dns
      networks: files
      passwd: files
      group: files
    '';

    nixConfigNormalized = if lib.hasSuffix "\n" nixConfig then nixConfig else "${nixConfig}\n";
    nixConfigFile = pkgs.writeText "berrit-runner-oci-nix.conf" nixConfigNormalized;

    rootfs = pkgs.runCommand "berrit-runner-oci-rootfs" { } ''
      mkdir -p \
        $out/bin \
        $out/usr/bin \
        $out/usr/share \
        $out/etc/ssl/certs \
        ${lib.optionalString includeNix "$out/etc/nix"}

      ln -s ${pkgs.bashNonInteractive}/bin/sh $out/bin/sh
      ln -s ${pkgs.coreutils}/bin/env $out/usr/bin/env
      ln -s ${pkgs.tzdata}/share/zoneinfo $out/usr/share/zoneinfo

      install -m 0644 ${passwdFile} $out/etc/passwd
      install -m 0644 ${groupFile} $out/etc/group
      install -m 0644 ${nsswitchFile} $out/etc/nsswitch.conf

      ln -s ${pkgs.iana-etc}/etc/protocols $out/etc/protocols
      ln -s ${pkgs.iana-etc}/etc/services $out/etc/services

      ln -s ${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt $out/etc/ssl/certs/ca-bundle.crt
      ln -s ${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt $out/etc/ssl/certs/ca-certificates.crt

      ${lib.optionalString includeNix ''
        install -m 0644 ${nixConfigFile} $out/etc/nix/nix.conf
      ''}
    '';

    caBundlePath = "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";

    baseEnv = [
      "PATH=${lib.makeBinPath binPackages}:/bin:/usr/bin"
      "HOME=/home/${username}"
      "USER=${username}"
      "TMPDIR=/tmp"
      "BERRIT_STATE_DIR=/var/lib/berrit-runner"
      "SSL_CERT_FILE=${caBundlePath}"
      "NIX_SSL_CERT_FILE=${caBundlePath}"
      "GIT_SSL_CAINFO=${caBundlePath}"
      "TZDIR=${pkgs.tzdata}/share/zoneinfo"
    ]
    ++ lib.optional includeNix "NIX_CONF_DIR=/etc/nix";

    envList = builtins.attrValues ((envListToAttrs baseEnv) // (envListToAttrs extraEnv));

    extraEnvWithContext = builtins.filter builtins.hasContext extraEnv;
    extraEnvRefsFile = pkgs.writeText "berrit-runner-oci-extra-env-refs" (
      lib.concatStringsSep "\n" extraEnvWithContext
    );

    imageClosureRootPaths = lib.unique (
      [
        rootfs
        pkgs.cacert
        pkgs.tzdata
      ]
      ++ map lib.getBin binPackages
      ++ lib.optional (extraEnvWithContext != [ ]) extraEnvRefsFile
    );

    imageClosure = pkgs.closureInfo {
      rootPaths = imageClosureRootPaths;
    };
  in
  pkgs.dockerTools.streamLayeredImage {
    name = imageName;
    inherit tag maxLayers;
    contents = [ rootfs ];

    extraCommands = lib.optionalString includeNix ''
      mkdir -p nix/var/nix/gcroots/oci
      USER=nobody NIX_REMOTE=local NIX_STATE_DIR="$PWD/nix/var/nix" \
        ${pkgs.buildPackages.nix}/bin/nix-store --load-db < ${imageClosure}/registration
      ${pkgs.buildPackages.sqlite}/bin/sqlite3 nix/var/nix/db/db.sqlite \
        "UPDATE ValidPaths SET registrationTime = ''${SOURCE_DATE_EPOCH:-1};"
      for root in ${lib.escapeShellArgs (map (p: "${p}") imageClosureRootPaths)}; do
        ln -sfn "$root" "nix/var/nix/gcroots/oci/$(basename "$root")"
      done
    '';

    fakeRootCommands = ''
      mkdir -p tmp var/empty var/lib/berrit-runner/keys "home/${username}"
      chmod 1777 tmp
      chmod 0555 var/empty
      chmod 0755 var var/lib home
      chmod 0700 var/lib/berrit-runner var/lib/berrit-runner/keys "home/${username}"
      chown ${uidStr}:${gidStr} var/lib/berrit-runner var/lib/berrit-runner/keys "home/${username}"
      ${lib.optionalString (includeNix || includeBubblewrap) ''
        mkdir -p nix/var/nix/daemon-socket
        chmod 0755 nix nix/var nix/var/nix nix/var/nix/daemon-socket
        chown 0:0 nix nix/var nix/var/nix nix/var/nix/daemon-socket
      ''}
      ${lib.optionalString includeNix ''
        mkdir -p \
          nix/store \
          nix/var/nix/db \
          nix/var/nix/gcroots/oci \
          nix/var/nix/profiles \
          nix/var/nix/temproots \
          nix/var/nix/userpool
        chmod 0755 \
          nix/store \
          nix/var/nix/db \
          nix/var/nix/gcroots \
          nix/var/nix/gcroots/oci \
          nix/var/nix/profiles \
          nix/var/nix/temproots \
          nix/var/nix/userpool
        chmod 0644 nix/var/nix/db/db.sqlite
        chown ${uidStr}:${gidStr} nix nix/store
        chown -hR ${uidStr}:${gidStr} nix/var
        chown 0:0 nix/var/nix/daemon-socket
      ''}
    '';

    config = {
      Entrypoint = [ "${lib.getBin berrit-runner}/bin/berrit-runner" ];
      Cmd = [ "run" ];
      User = "${uidStr}:${gidStr}";
      WorkingDir = "/var/lib/berrit-runner";
      Volumes = {
        "/var/lib/berrit-runner" = { };
      };
      Env = envList;
      Labels = {
        "org.opencontainers.image.title" = "berrit-runner";
        "org.opencontainers.image.description" = "Self-hosted runner for Berrit";
        "org.opencontainers.image.licenses" = "Apache-2.0";
        "org.opencontainers.image.source" = "https://app.berrit.dev/r/berrit-dev/berrit-runners";
        "org.opencontainers.image.version" = cleanVersion;
      };
    };

    passthru = {
      ociMeta = {
        inherit
          imageName
          tag
          includeNix
          includeDevenv
          includeDirenv
          includeBubblewrap
          uid
          gid
          username
          groupname
          maxLayers
          ;
        version = cleanVersion;
      };
    };

    meta = {
      description = "OCI container image for berrit-runner (${
        if includeNix then "Nix-capable" else "minimal"
      })";
      license = lib.licenses.asl20;
      platforms = lib.platforms.linux;
    };
  }
)
