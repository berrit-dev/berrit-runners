{
  pkgs,
  lib,
  mkOciImage,
  berrit-runner,
  oci-image,
  oci-image-minimal,
}:
let
  assertEvalFails =
    label: expr:
    let
      res = builtins.tryEval expr;
    in
    lib.assertMsg (
      !res.success
    ) "Expected OCI image assertion failure (${label}), but evaluation succeeded";

  extraEnvTestFile = pkgs.writeText "berrit-runner-oci-extra-env-test" "ok\n";

  # Custom override exercised in both pure evaluation and build-time inspection.
  # Also tests overriding a base env key (TMPDIR) without duplicate Env keys and
  # referencing a store path from extraEnv so it is captured in db.sqlite.
  overriddenNoDevenv = oci-image.override {
    includeDevenv = false;
    extraPackages = [ pkgs.jq ];
    extraEnv = [
      "BERRIT_LOG_FORMAT=json"
      "TMPDIR=/var/tmp"
      "BERRIT_EXTRA_REF=${extraEnvTestFile}"
    ];
  };

  # Overriding includeNix = false on default oci-image must auto-disable includeDevenv.
  overriddenNoNix = oci-image.override {
    includeNix = false;
  };

  # `tag = null` must evaluate cleanly and let streamLayeredImage derive a hash tag.
  tagNullImage = oci-image-minimal.override {
    tag = null;
  };

  # Custom mkOciImage call with non-default identity, imageName, tag, bubblewrap disabled,
  # and a context-carrying `version` string to verify context is stripped from OCI Labels.
  contextCarryingVersion =
    builtins.substring 0 (builtins.stringLength expectedVersion)
      "${expectedVersion}${extraEnvTestFile}";

  customIdentityImage = mkOciImage {
    inherit pkgs berrit-runner;
    imageName = "localhost:5000/berrit/custom-runner";
    tag = "v1.2.3";
    version = contextCarryingVersion;
    includeNix = false;
    includeDevenv = false;
    includeDirenv = false;
    includeBubblewrap = false;
    uid = 2001;
    gid = 2002;
    username = "ci_worker";
    groupname = "ci_group";
    extraPackages = [ pkgs.jq ];
    extraEnv = [ "RUST_LOG=info" ];
    maxLayers = 50;
  };

  pureAssertions = [
    (lib.assertMsg (
      oci-image.imageName == "ghcr.io/berrit-dev/berrit-runner"
    ) "oci-image must use default imageName")
    (lib.assertMsg (oci-image.imageTag == "latest") "oci-image must use tag `latest`")
    (lib.assertMsg (oci-image.isExe or false) "oci-image must be a streamLayeredImage executable")
    (lib.assertMsg (oci-image ? override) "oci-image must be overridable")
    (lib.assertMsg (
      oci-image.ociMeta.includeNix && oci-image.ociMeta.includeDevenv
    ) "oci-image must enable Nix and devenv by default")
    (lib.assertMsg (
      oci-image.ociMeta.includeDirenv && oci-image.ociMeta.includeBubblewrap
    ) "oci-image must enable direnv and bubblewrap by default")

    (lib.assertMsg (
      oci-image-minimal.imageName == "ghcr.io/berrit-dev/berrit-runner"
    ) "oci-image-minimal must use default imageName")
    (lib.assertMsg (oci-image-minimal.imageTag == "minimal") "oci-image-minimal must use tag `minimal`")
    (lib.assertMsg (oci-image-minimal.isExe or false
    ) "oci-image-minimal must be a streamLayeredImage executable")
    (lib.assertMsg (oci-image-minimal ? override) "oci-image-minimal must be overridable")
    (lib.assertMsg (
      !oci-image-minimal.ociMeta.includeNix
      && !oci-image-minimal.ociMeta.includeDevenv
      && !oci-image-minimal.ociMeta.includeDirenv
      && oci-image-minimal.ociMeta.includeBubblewrap
    ) "oci-image-minimal must disable nix/devenv/direnv and keep bubblewrap enabled")

    (lib.assertMsg (
      overriddenNoDevenv.ociMeta.includeNix && !overriddenNoDevenv.ociMeta.includeDevenv
    ) "overridden oci-image must keep Nix enabled while disabling devenv")
    (lib.assertMsg (
      !overriddenNoNix.ociMeta.includeNix && !overriddenNoNix.ociMeta.includeDevenv
    ) "overriding includeNix = false must auto-disable includeDevenv")
    (lib.assertMsg (
      tagNullImage.ociMeta.tag == null
      && builtins.isString tagNullImage.imageTag
      && tagNullImage.imageTag != ""
    ) "tag = null must evaluate cleanly and derive a non-empty imageTag")
    (lib.assertMsg (
      builtins.hasContext contextCarryingVersion
      && !builtins.hasContext customIdentityImage.ociMeta.version
      && customIdentityImage.ociMeta.version == expectedVersion
    ) "mkOciImage must discard string context from version")
    (lib.assertMsg (
      customIdentityImage.imageName == "localhost:5000/berrit/custom-runner"
      && customIdentityImage.imageTag == "v1.2.3"
      && customIdentityImage.ociMeta.uid == 2001
      && customIdentityImage.ociMeta.gid == 2002
      && customIdentityImage.ociMeta.username == "ci_worker"
      && customIdentityImage.ociMeta.groupname == "ci_group"
    ) "mkOciImage custom arguments must propagate cleanly")

    # Invalid configuration assertions (must fail via builtins.tryEval).
    (assertEvalFails "uid = 0" (oci-image.override { uid = 0; }))
    (assertEvalFails "uid = -1" (oci-image.override { uid = -1; }))
    (assertEvalFails "uid = 65534 (nobody)" (oci-image.override { uid = 65534; }))
    (assertEvalFails "uid > 2147483647" (oci-image.override { uid = 2147483648; }))
    (assertEvalFails "gid = 0" (oci-image.override { gid = 0; }))
    (assertEvalFails "gid = -1" (oci-image.override { gid = -1; }))
    (assertEvalFails "gid = 65534 (nobody)" (oci-image.override { gid = 65534; }))
    (assertEvalFails "gid > 2147483647" (oci-image.override { gid = 2147483648; }))
    (assertEvalFails "includeNix = false with includeDevenv = true (mkOciImage)" (mkOciImage {
      inherit pkgs berrit-runner;
      includeNix = false;
      includeDevenv = true;
    }))
    (assertEvalFails "includeDevenv = true on oci-image-minimal" (
      oci-image-minimal.override { includeDevenv = true; }
    ))
    (assertEvalFails "username = root" (oci-image.override { username = "root"; }))
    (assertEvalFails "username = nobody" (oci-image.override { username = "nobody"; }))
    (assertEvalFails "username = empty" (oci-image.override { username = ""; }))
    (assertEvalFails "username = uppercase" (oci-image.override { username = "Runner"; }))
    (assertEvalFails "groupname = root" (oci-image.override { groupname = "root"; }))
    (assertEvalFails "groupname = nobody" (oci-image.override { groupname = "nobody"; }))
    (assertEvalFails "groupname = empty" (oci-image.override { groupname = ""; }))
    (assertEvalFails "groupname = invalid start" (oci-image.override { groupname = "1runner"; }))
    (assertEvalFails "imageName = empty" (oci-image.override { imageName = ""; }))
    (assertEvalFails "imageName with tag" (
      oci-image.override { imageName = "ghcr.io/org/repo:badtag"; }
    ))
    (assertEvalFails "imageName registry host alone" (
      oci-image.override { imageName = "localhost:5000"; }
    ))
    (assertEvalFails "imageName port 0" (oci-image.override { imageName = "localhost:0/org/repo"; }))
    (assertEvalFails "imageName port > 65535" (
      oci-image.override { imageName = "localhost:65536/org/repo"; }
    ))
    (assertEvalFails "imageName trailing slash" (oci-image.override { imageName = "foo/bar/"; }))
    (assertEvalFails "imageName leading slash" (oci-image.override { imageName = "/foo/bar"; }))
    (assertEvalFails "imageName double slash" (oci-image.override { imageName = "foo//bar"; }))
    (assertEvalFails "imageName dotdot segment" (oci-image.override { imageName = "foo/.."; }))
    (assertEvalFails "imageName dot segment" (oci-image.override { imageName = "foo/."; }))
    (assertEvalFails "imageName uppercase" (oci-image.override { imageName = "UPPER/repo"; }))
    (assertEvalFails "tag = empty" (oci-image.override { tag = ""; }))
    (assertEvalFails "tag = space" (oci-image.override { tag = "bad tag"; }))
    (assertEvalFails "maxLayers = 1" (oci-image.override { maxLayers = 1; }))
    (assertEvalFails "maxLayers = 126" (oci-image.override { maxLayers = 126; }))
    (assertEvalFails "extraEnv missing equals" (oci-image.override { extraEnv = [ "NO_EQUALS" ]; }))
    (assertEvalFails "extraEnv empty key" (oci-image.override { extraEnv = [ "=value" ]; }))
    (assertEvalFails "extraEnv PATH override" (
      oci-image.override { extraEnv = [ "PATH=/usr/local/bin" ]; }
    ))
    (assertEvalFails "extraEnv duplicate keys" (
      oci-image.override {
        extraEnv = [
          "FOO=1"
          "FOO=2"
        ];
      }
    ))
    (assertEvalFails "extraPackages non-derivation string" (
      oci-image.override { extraPackages = [ "not-a-derivation" ]; }
    ))
    (assertEvalFails "extraPackages non-derivation int" (
      oci-image.override { extraPackages = [ 42 ]; }
    ))
  ];

  allPureOk = builtins.all (x: x) pureAssertions;
  expectedVersion = berrit-runner.version;
  expectedEntrypoint = "${lib.getBin berrit-runner}/bin/berrit-runner";
  expectedCaBundle = "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
  expectedTzdir = "${pkgs.tzdata}/share/zoneinfo";
  expectedProtocols = "${pkgs.iana-etc}/etc/protocols";
  expectedServices = "${pkgs.iana-etc}/etc/services";
  storeDir = builtins.storeDir;
in
assert allPureOk;
pkgs.runCommand "berrit-runner-oci-image-check"
  {
    nativeBuildInputs = [
      pkgs.jq
      pkgs.gnutar
      pkgs.findutils
      pkgs.coreutils
      pkgs.gawk
      pkgs.gnugrep
      pkgs.gnused
      pkgs.sqlite
    ];
  }
  ''
    set -euo pipefail

    assert_jq() {
      local file="$1"
      local expr="$2"
      local msg="$3"
      if ! jq -e "$expr" "$file" >/dev/null; then
        echo "ASSERTION FAILED: $msg" >&2
        echo "  jq expr: $expr" >&2
        echo "  file: $file" >&2
        cat "$file" >&2
        exit 1
      fi
    }

    assert_tar_entry() {
      local listing="$1"
      local expected_mode="$2"
      local expected_owner="$3"
      local entry_path="$4"
      local label="$5"
      awk -v mode="$expected_mode" -v owner="$expected_owner" -v target="$entry_path" '
        {
          name = $6
          sub(/\/$/, "", name)
          if ($1 == mode && $2 == owner && name == target) { found = 1 }
        }
        END { exit(found ? 0 : 1) }
      ' "$listing" || {
        echo "ASSERTION FAILED: $entry_path must be $expected_mode $expected_owner in $label" >&2
        cat "$listing" >&2
        exit 1
      }
    }

    verify_common_config() {
      local cfg="$1"
      local expected_user="$2"
      local expected_home="$3"
      local expected_username="$4"
      local expect_nix="$5"
      local expected_tmpdir="''${6:-/tmp}"

      assert_jq "$cfg" '.os == "linux"' "image os must be linux"
      assert_jq "$cfg" ".config.User == \"$expected_user\"" "User must be $expected_user"
      assert_jq "$cfg" ".config.Entrypoint == [\"${expectedEntrypoint}\"]" "Entrypoint must be berrit-runner"
      assert_jq "$cfg" '.config.Cmd == ["run"]' "Cmd must be [\"run\"]"
      assert_jq "$cfg" '.config.WorkingDir == "/var/lib/berrit-runner"' "WorkingDir must be /var/lib/berrit-runner"
      assert_jq "$cfg" '.config.Volumes == {"/var/lib/berrit-runner": {}}' "Volumes must declare /var/lib/berrit-runner"

      assert_jq "$cfg" '.config.Labels["org.opencontainers.image.title"] == "berrit-runner"' "OCI title label"
      assert_jq "$cfg" '.config.Labels["org.opencontainers.image.description"] == "Self-hosted runner for Berrit"' "OCI description label"
      assert_jq "$cfg" '.config.Labels["org.opencontainers.image.licenses"] == "Apache-2.0"' "OCI licenses label"
      assert_jq "$cfg" '.config.Labels["org.opencontainers.image.source"] == "https://app.berrit.dev/r/berrit-dev/berrit-runners"' "OCI source label"
      assert_jq "$cfg" ".config.Labels[\"org.opencontainers.image.version\"] == \"${expectedVersion}\"" "OCI version label"

      assert_jq "$cfg" '([.config.Env[] | split("=")[0]] | length) == ([.config.Env[] | split("=")[0]] | unique | length)' "config.Env must not contain duplicate keys"
      assert_jq "$cfg" ".config.Env | index(\"HOME=$expected_home\") != null" "HOME env"
      assert_jq "$cfg" ".config.Env | index(\"USER=$expected_username\") != null" "USER env"
      assert_jq "$cfg" ".config.Env | index(\"TMPDIR=$expected_tmpdir\") != null" "TMPDIR env"
      assert_jq "$cfg" '.config.Env | index("BERRIT_STATE_DIR=/var/lib/berrit-runner") != null' "BERRIT_STATE_DIR env"
      assert_jq "$cfg" ".config.Env | index(\"SSL_CERT_FILE=${expectedCaBundle}\") != null" "SSL_CERT_FILE env"
      assert_jq "$cfg" ".config.Env | index(\"NIX_SSL_CERT_FILE=${expectedCaBundle}\") != null" "NIX_SSL_CERT_FILE env"
      assert_jq "$cfg" ".config.Env | index(\"GIT_SSL_CAINFO=${expectedCaBundle}\") != null" "GIT_SSL_CAINFO env"
      assert_jq "$cfg" ".config.Env | index(\"TZDIR=${expectedTzdir}\") != null" "TZDIR env"
      assert_jq "$cfg" '.config.Env | any(startswith("PATH=") and endswith(":/bin:/usr/bin"))' "PATH ends with :/bin:/usr/bin"

      if [ "$expect_nix" = "1" ]; then
        assert_jq "$cfg" '.config.Env | index("NIX_CONF_DIR=/etc/nix") != null' "NIX_CONF_DIR must be set when includeNix = true"
      else
        assert_jq "$cfg" '.config.Env | all(startswith("NIX_CONF_DIR=") | not)' "NIX_CONF_DIR must be absent when includeNix = false"
      fi
    }

    has_bin_on_path() {
      local cfg="$1"
      local bin_name="$2"
      local path_val
      path_val="$(jq -r '.config.Env[] | select(startswith("PATH=")) | sub("^PATH="; "")' "$cfg")"
      local found=0
      IFS=':' read -r -a dirs <<< "$path_val"
      for d in "''${dirs[@]}"; do
        case "$d" in
          "${storeDir}"/*)
            if [ -x "$d/$bin_name" ]; then
              found=1
              break
            fi
            ;;
        esac
      done
      [ "$found" -eq 1 ]
    }

    assert_path_in_store_layers() {
      local conf="$1"
      local label="$2"
      local layers_file="$TMPDIR/$label-store-paths.txt"
      jq -r '.store_layers[][]' "$conf" | sort -u > "$layers_file"
      local path_val
      path_val="$(jq -r '.config.Env[] | select(startswith("PATH=")) | sub("^PATH="; "")' "$conf")"
      IFS=':' read -r -a dirs <<< "$path_val"
      for d in "''${dirs[@]}"; do
        case "$d" in
          "${storeDir}"/*)
            local store_root
            store_root="$(dirname "$d")"
            if ! grep -Fxq "$store_root" "$layers_file"; then
              echo "ASSERTION FAILED: PATH store root $store_root missing from $label store_layers" >&2
              exit 1
            fi
            ;;
        esac
      done
    }

    assert_bin_present() {
      local cfg="$1"
      local bin_name="$2"
      local label="$3"
      if ! has_bin_on_path "$cfg" "$bin_name"; then
        echo "ASSERTION FAILED: expected executable '$bin_name' on PATH in $label" >&2
        exit 1
      fi
    }

    assert_bin_absent() {
      local cfg="$1"
      local bin_name="$2"
      local label="$3"
      if has_bin_on_path "$cfg" "$bin_name"; then
        echo "ASSERTION FAILED: unexpected executable '$bin_name' on PATH in $label" >&2
        exit 1
      fi
    }

    verify_streamed_image() {
      local img="$1"
      local expected_repo_tag="$2"
      local max_layers="$3"
      local out_dir="$4"
      local label="$5"

      test -x "$img"
      mkdir -p "$out_dir"

      # Two sequential streaming passes: zero temp tarball on disk, zero FIFOs, zero background processes.
      "$img" | tar -tf - > "$out_dir/entries.txt"
      local first_layer
      first_layer="$(grep -m1 '/layer\.tar$' "$out_dir/entries.txt")"
      test -n "$first_layer"
      "$img" | tar -xf - -C "$out_dir" --wildcards 'manifest.json' '*.json' "$first_layer"

      assert_jq "$out_dir/manifest.json" 'length == 1' "$label manifest must have 1 image entry"
      assert_jq "$out_dir/manifest.json" ".[0].RepoTags == [\"$expected_repo_tag\"]" "$label RepoTags"
      assert_jq "$out_dir/manifest.json" ".[0].Layers[0] == \"$first_layer\"" "$label first streamed layer must match manifest Layers[0]"

      # Verify streamed store layer tar entries are owned by 0/0 (root/root) and contain /nix/store paths.
      local first_layer_num="$out_dir/first-layer-num.listing"
      local first_layer_named="$out_dir/first-layer-named.listing"
      tar --numeric-owner -tvf "$out_dir/$first_layer" > "$first_layer_num"
      tar -tvf "$out_dir/$first_layer" > "$first_layer_named"
      test -s "$first_layer_num"
      awk '
        {
          if ($2 != "0/0") { bad = 1 }
          if ($6 ~ /^\/?nix\/store\/.+/) { saw_store = 1 }
        }
        END { exit((!bad && saw_store) ? 0 : 1) }
      ' "$first_layer_num" || {
        echo "ASSERTION FAILED: streamed store layer $first_layer must have 0/0 ownership and /nix/store/* entries ($label)" >&2
        cat "$first_layer_num" >&2
        exit 1
      }
      awk '
        { if ($2 != "root/root") { bad = 1 } }
        END { exit(bad ? 1 : 0) }
      ' "$first_layer_named" || {
        echo "ASSERTION FAILED: streamed store layer $first_layer must have root/root ownership ($label)" >&2
        cat "$first_layer_named" >&2
        exit 1
      }
      rm -f "$out_dir/$first_layer"

      local cfg_name cfg_path layer_count diff_count
      cfg_name="$(jq -r '.[0].Config' "$out_dir/manifest.json")"
      cfg_path="$out_dir/$cfg_name"
      test -f "$cfg_path"

      layer_count="$(jq -r '.[0].Layers | length' "$out_dir/manifest.json")"
      diff_count="$(jq -r '.rootfs.diff_ids | length' "$cfg_path")"
      [ "$layer_count" -eq "$diff_count" ]
      [ "$layer_count" -gt 1 ]
      [ "$layer_count" -le "$max_layers" ]

      while IFS= read -r layer_entry; do
        grep -Fxq "$layer_entry" "$out_dir/entries.txt" || {
          echo "ASSERTION FAILED: manifest layer $layer_entry missing from streamed tar ($label)" >&2
          exit 1
        }
      done < <(jq -r '.[0].Layers[]' "$out_dir/manifest.json")

      echo "$cfg_path" > "$out_dir/config.path"
      echo "$layer_count" > "$out_dir/layer.count"
    }

    verify_customisation_layer() {
      local conf="$1"
      local expected_owner="$2"
      local expected_uid="$3"
      local expected_gid="$4"
      local expected_user="$5"
      local expected_group="$6"
      local expect_nix="$7"
      local expect_bwrap="$8"
      local label="$9"

      assert_jq "$conf" '.uid == "0" and .gid == "0" and .uname == "root" and .gname == "root"' \
        "$label store_layers must default to root ownership (0:0 root:root)"

      local cust_dir
      cust_dir="$(jq -r '.customisation_layer' "$conf")"
      local layer_tar="$cust_dir/layer.tar"
      local checksum_file="$cust_dir/checksum"

      local actual_sum expected_sum
      actual_sum="$(sha256sum "$layer_tar" | cut -d ' ' -f 1)"
      expected_sum="$(cat "$checksum_file")"
      if [ "$actual_sum" != "$expected_sum" ]; then
        echo "ASSERTION FAILED: customisation layer checksum mismatch in $label" >&2
        exit 1
      fi

      local listing="$TMPDIR/$label-custom.listing"
      local names="$TMPDIR/$label-custom.names"
      tar --numeric-owner -tvf "$layer_tar" > "$listing"
      tar -tf "$layer_tar" | sed 's:/$::' > "$names"

      for required_path in \
        "./bin/sh" \
        "./usr/bin/env" \
        "./usr/share/zoneinfo" \
        "./etc/passwd" \
        "./etc/group" \
        "./etc/nsswitch.conf" \
        "./etc/protocols" \
        "./etc/services" \
        "./etc/ssl/certs/ca-bundle.crt" \
        "./etc/ssl/certs/ca-certificates.crt"; do
        if ! grep -Fxq "$required_path" "$names"; then
          echo "ASSERTION FAILED: missing $required_path in $label customisation layer" >&2
          cat "$names" >&2
          exit 1
        fi
      done

      # Verify exact mode and ownership of runtime directories.
      assert_tar_entry "$listing" "drwxrwxrwt" "0/0" "./tmp" "$label"
      assert_tar_entry "$listing" "dr-xr-xr-x" "0/0" "./var/empty" "$label"
      assert_tar_entry "$listing" "drwxr-xr-x" "0/0" "./var" "$label"
      assert_tar_entry "$listing" "drwxr-xr-x" "0/0" "./var/lib" "$label"
      assert_tar_entry "$listing" "drwxr-xr-x" "0/0" "./home" "$label"
      assert_tar_entry "$listing" "drwx------" "$expected_owner" "./var/lib/berrit-runner" "$label"
      assert_tar_entry "$listing" "drwx------" "$expected_owner" "./var/lib/berrit-runner/keys" "$label"
      assert_tar_entry "$listing" "drwx------" "$expected_owner" "./home/$expected_user" "$label"

      # Extract customisation layer into a scratch dir to inspect resolved symlink targets & file contents.
      local unpack="$TMPDIR/$label-unpack"
      mkdir -p "$unpack"
      tar -xf "$layer_tar" -C "$unpack"

      [ "$(readlink -f "$unpack/bin/sh")" = "$(readlink -f "${pkgs.bashNonInteractive}/bin/sh")" ] || {
        echo "ASSERTION FAILED: /bin/sh target mismatch in $label" >&2
        exit 1
      }
      [ "$(readlink -f "$unpack/usr/bin/env")" = "$(readlink -f "${pkgs.coreutils}/bin/env")" ] || {
        echo "ASSERTION FAILED: /usr/bin/env target mismatch in $label" >&2
        exit 1
      }
      [ "$(readlink -f "$unpack/usr/share/zoneinfo")" = "$(readlink -f "${expectedTzdir}")" ] || {
        echo "ASSERTION FAILED: /usr/share/zoneinfo target mismatch in $label" >&2
        exit 1
      }
      [ "$(readlink -f "$unpack/etc/ssl/certs/ca-bundle.crt")" = "$(readlink -f "${expectedCaBundle}")" ] || {
        echo "ASSERTION FAILED: /etc/ssl/certs/ca-bundle.crt target mismatch in $label" >&2
        exit 1
      }
      [ "$(readlink -f "$unpack/etc/ssl/certs/ca-certificates.crt")" = "$(readlink -f "${expectedCaBundle}")" ] || {
        echo "ASSERTION FAILED: /etc/ssl/certs/ca-certificates.crt target mismatch in $label" >&2
        exit 1
      }
      [ "$(readlink -f "$unpack/etc/protocols")" = "$(readlink -f "${expectedProtocols}")" ] || {
        echo "ASSERTION FAILED: /etc/protocols target mismatch in $label" >&2
        exit 1
      }
      [ "$(readlink -f "$unpack/etc/services")" = "$(readlink -f "${expectedServices}")" ] || {
        echo "ASSERTION FAILED: /etc/services target mismatch in $label" >&2
        exit 1
      }

      grep -Fq "root:x:0:0:" "$unpack/etc/passwd"
      grep -Fq "$expected_user:x:$expected_uid:$expected_gid:" "$unpack/etc/passwd"
      grep -Fq "nobody:x:65534:65534:" "$unpack/etc/passwd"
      grep -Fq "root:x:0:" "$unpack/etc/group"
      grep -Fq "$expected_group:x:$expected_gid:" "$unpack/etc/group"
      grep -Fq "nobody:x:65534:" "$unpack/etc/group"
      grep -Fq "hosts: files dns" "$unpack/etc/nsswitch.conf"

      if [ "$expect_nix" = "1" ]; then
        grep -Fxq "./etc/nix/nix.conf" "$names" || {
          echo "ASSERTION FAILED: missing ./etc/nix/nix.conf in $label" >&2
          exit 1
        }
        grep -Fxq "experimental-features = nix-command flakes" "$unpack/etc/nix/nix.conf"
        grep -Fxq "sandbox = false" "$unpack/etc/nix/nix.conf"
        grep -Fxq "build-users-group =" "$unpack/etc/nix/nix.conf"

        for nix_dir in \
          "./nix" \
          "./nix/store" \
          "./nix/var" \
          "./nix/var/nix" \
          "./nix/var/nix/db" \
          "./nix/var/nix/gcroots" \
          "./nix/var/nix/gcroots/oci" \
          "./nix/var/nix/profiles" \
          "./nix/var/nix/temproots" \
          "./nix/var/nix/userpool"; do
          assert_tar_entry "$listing" "drwxr-xr-x" "$expected_owner" "$nix_dir" "$label"
        done
        assert_tar_entry "$listing" "drwxr-xr-x" "0/0" "./nix/var/nix/daemon-socket" "$label"
        test -d "$unpack/nix/var/nix/daemon-socket"
        test -z "$(ls -A "$unpack/nix/var/nix/daemon-socket")"

        # Ensure /nix/store children live only in root-owned store layers, never in customisationLayer.
        if grep -Eq '^\./nix/store/.+' "$names"; then
          echo "ASSERTION FAILED: unexpected ./nix/store/* entry in $label customisation layer" >&2
          grep -E '^\./nix/store/.+' "$names" >&2
          exit 1
        fi

        # Verify Nix SQLite DB ownership, mode, deterministic registrationTime, and complete closure registration.
        assert_tar_entry "$listing" "-rw-r--r--" "$expected_owner" "./nix/var/nix/db/db.sqlite" "$label"
        local db_file="$unpack/nix/var/nix/db/db.sqlite"
        test -s "$db_file"

        local db_paths="$TMPDIR/$label-db-paths.txt"
        local layer_paths="$TMPDIR/$label-layer-paths.txt"
        local missing_from_db="$TMPDIR/$label-missing-from-db.txt"
        local extra_in_db="$TMPDIR/$label-extra-in-db.txt"

        sqlite3 "$db_file" "SELECT path FROM ValidPaths;" | sort -u > "$db_paths"
        jq -r '.store_layers[][]' "$conf" | sort -u > "$layer_paths"

        comm -23 "$layer_paths" "$db_paths" > "$missing_from_db"
        if [ -s "$missing_from_db" ]; then
          echo "ASSERTION FAILED: store layer path(s) missing from nix/var/nix/db/db.sqlite in $label:" >&2
          cat "$missing_from_db" >&2
          exit 1
        fi

        comm -13 "$layer_paths" "$db_paths" > "$extra_in_db"
        if [ -s "$extra_in_db" ]; then
          echo "ASSERTION FAILED: unexpected path(s) in nix/var/nix/db/db.sqlite not in store_layers for $label:" >&2
          cat "$extra_in_db" >&2
          exit 1
        fi

        local reg_time_count
        reg_time_count="$(sqlite3 "$db_file" "SELECT count(DISTINCT registrationTime) FROM ValidPaths;")"
        if [ "$reg_time_count" != "1" ]; then
          echo "ASSERTION FAILED: non-deterministic registrationTime values in $label db.sqlite ($reg_time_count distinct)" >&2
          exit 1
        fi

        # Verify GC roots directory exists, is non-empty, and all symlinks target store paths in store_layers.
        local gcroot_dir="$unpack/nix/var/nix/gcroots/oci"
        test -d "$gcroot_dir"
        local gcroot_count=0
        for link in "$gcroot_dir"/*; do
          test -L "$link" || {
            echo "ASSERTION FAILED: non-symlink entry in $gcroot_dir: $link ($label)" >&2
            exit 1
          }
          local target
          target="$(readlink "$link")"
          grep -Fxq "$target" "$layer_paths" || {
            echo "ASSERTION FAILED: GC root symlink $link -> $target not in store_layers ($label)" >&2
            exit 1
          }
          gcroot_count=$((gcroot_count + 1))
        done
        if [ "$gcroot_count" -eq 0 ]; then
          echo "ASSERTION FAILED: $gcroot_dir contains no GC root symlinks in $label" >&2
          exit 1
        fi
      else
        if grep -Eq '^\./etc/nix(/|$)' "$names"; then
          echo "ASSERTION FAILED: unexpected ./etc/nix in $label" >&2
          exit 1
        fi
        if grep -Eq '^\./nix/(store|var/nix/(db|gcroots|profiles|temproots|userpool))(/|$)' "$names"; then
          echo "ASSERTION FAILED: unexpected Nix state/store directory in $label customisation layer" >&2
          grep -E '^\./nix(/|$)' "$names" >&2
          exit 1
        fi
        if [ "$expect_bwrap" = "1" ]; then
          for bwrap_nix_dir in \
            "./nix" \
            "./nix/var" \
            "./nix/var/nix" \
            "./nix/var/nix/daemon-socket"; do
            assert_tar_entry "$listing" "drwxr-xr-x" "0/0" "$bwrap_nix_dir" "$label"
          done
          test -d "$unpack/nix/var/nix/daemon-socket"
          test -z "$(ls -A "$unpack/nix/var/nix/daemon-socket")"
          if ! awk '
            /^\.\/nix(\/|$)/ && !/^\.\/nix(\/var|\/var\/nix|\/var\/nix\/daemon-socket)?$/ { bad = 1 }
            END { exit(bad ? 1 : 0) }
          ' "$names"; then
            echo "ASSERTION FAILED: unexpected extra ./nix/* entry in $label customisation layer" >&2
            grep -E '^\./nix(/|$)' "$names" >&2
            exit 1
          fi
        else
          if grep -Eq '^\./nix(/|$)' "$names"; then
            echo "ASSERTION FAILED: unexpected ./nix directory in $label customisation layer" >&2
            exit 1
          fi
        fi
      fi

      # Ensure zero private keys (*.key) exist anywhere in the customisation layer (files or symlinks) or store layers.
      local key_hits="$TMPDIR/$label-key-hits"
      : > "$key_hits"
      find "$unpack" -name '*.key' >> "$key_hits"
      while IFS= read -r store_path; do
        find "$store_path" -name '*.key' >> "$key_hits"
      done < <(jq -r '.store_layers[][]' "$conf")
      if [ -s "$key_hits" ]; then
        echo "ASSERTION FAILED: found *.key entry/file(s) in $label:" >&2
        cat "$key_hits" >&2
        exit 1
      fi
    }

    echo "==> 1. Streaming and inspecting oci-image-minimal archive end-to-end"
    verify_streamed_image \
      "${oci-image-minimal}" \
      "ghcr.io/berrit-dev/berrit-runner:minimal" \
      100 \
      "$TMPDIR/minimal-stream" \
      "oci-image-minimal"
    minimal_cfg="$(cat "$TMPDIR/minimal-stream/config.path")"
    minimal_layer_count="$(cat "$TMPDIR/minimal-stream/layer.count")"

    verify_common_config "$minimal_cfg" "1000:1000" "/home/runner" "runner" "0"
    assert_bin_present "$minimal_cfg" "berrit-runner" "oci-image-minimal"
    assert_bin_present "$minimal_cfg" "git" "oci-image-minimal"
    assert_bin_present "$minimal_cfg" "bwrap" "oci-image-minimal"
    assert_bin_present "$minimal_cfg" "bash" "oci-image-minimal"
    assert_bin_present "$minimal_cfg" "tar" "oci-image-minimal"
    assert_bin_present "$minimal_cfg" "gzip" "oci-image-minimal"
    assert_bin_absent "$minimal_cfg" "nix" "oci-image-minimal"
    assert_bin_absent "$minimal_cfg" "direnv" "oci-image-minimal"
    assert_bin_absent "$minimal_cfg" "devenv" "oci-image-minimal"
    assert_bin_absent "$minimal_cfg" "sqlite3" "oci-image-minimal"

    # Also ensure nix/direnv/devenv derivations are absent from oci-image-minimal store layers.
    if ! jq -e --arg pattern "${storeDir}/[a-z0-9]+-(nix|direnv|devenv)-[0-9]" \
      '[.store_layers[][]] | all(test($pattern) | not)' "${oci-image-minimal.conf}" >/dev/null; then
      echo "ASSERTION FAILED: unexpected nix/direnv/devenv store path in oci-image-minimal" >&2
      jq -r --arg pattern "${storeDir}/[a-z0-9]+-(nix|direnv|devenv)-[0-9]" \
        '.store_layers[][] | select(test($pattern))' "${oci-image-minimal.conf}" >&2
      exit 1
    fi
    verify_customisation_layer "${oci-image-minimal.conf}" "1000/1000" "1000" "1000" "runner" "runner" "0" "1" "minimal"
    assert_path_in_store_layers "${oci-image-minimal.conf}" "minimal"

    echo "==> 2. Streaming and inspecting full Nix-capable oci-image archive end-to-end"
    verify_streamed_image \
      "${oci-image}" \
      "ghcr.io/berrit-dev/berrit-runner:latest" \
      100 \
      "$TMPDIR/full-stream" \
      "oci-image"
    full_cfg="$(cat "$TMPDIR/full-stream/config.path")"
    full_layer_count="$(cat "$TMPDIR/full-stream/layer.count")"

    verify_common_config "$full_cfg" "1000:1000" "/home/runner" "runner" "1"
    assert_bin_present "$full_cfg" "berrit-runner" "oci-image"
    assert_bin_present "$full_cfg" "git" "oci-image"
    assert_bin_present "$full_cfg" "bwrap" "oci-image"
    assert_bin_present "$full_cfg" "nix" "oci-image"
    assert_bin_present "$full_cfg" "xz" "oci-image"
    assert_bin_present "$full_cfg" "direnv" "oci-image"
    assert_bin_present "$full_cfg" "devenv" "oci-image"
    assert_bin_absent "$full_cfg" "sqlite3" "oci-image"
    verify_customisation_layer "${oci-image.conf}" "1000/1000" "1000" "1000" "runner" "runner" "1" "1" "full"
    assert_path_in_store_layers "${oci-image.conf}" "full"

    echo "==> 3. Inspecting overridden oci-image (no devenv + extraPackages=[jq] + extraEnv override & store ref)"
    test -x "${overriddenNoDevenv}"
    verify_common_config "${overriddenNoDevenv.conf}" "1000:1000" "/home/runner" "runner" "1" "/var/tmp"
    assert_jq "${overriddenNoDevenv.conf}" '.config.Env | index("BERRIT_LOG_FORMAT=json") != null' "extraEnv must propagate"
    assert_jq "${overriddenNoDevenv.conf}" ".config.Env | index(\"BERRIT_EXTRA_REF=${extraEnvTestFile}\") != null" "extraEnv store ref must propagate"
    assert_bin_present "${overriddenNoDevenv.conf}" "nix" "overriddenNoDevenv"
    assert_bin_present "${overriddenNoDevenv.conf}" "direnv" "overriddenNoDevenv"
    assert_bin_present "${overriddenNoDevenv.conf}" "jq" "overriddenNoDevenv"
    assert_bin_absent "${overriddenNoDevenv.conf}" "devenv" "overriddenNoDevenv"
    assert_bin_absent "${overriddenNoDevenv.conf}" "sqlite3" "overriddenNoDevenv"
    verify_customisation_layer "${overriddenNoDevenv.conf}" "1000/1000" "1000" "1000" "runner" "runner" "1" "1" "overridden"
    assert_path_in_store_layers "${overriddenNoDevenv.conf}" "overridden"
    if ! jq -e --arg pattern "${storeDir}/[a-z0-9]+-devenv-[0-9]" \
      '[.store_layers[][]] | all(test($pattern) | not)' "${overriddenNoDevenv.conf}" >/dev/null; then
      echo "ASSERTION FAILED: unexpected devenv store path in overriddenNoDevenv" >&2
      jq -r --arg pattern "${storeDir}/[a-z0-9]+-devenv-[0-9]" \
        '.store_layers[][] | select(test($pattern))' "${overriddenNoDevenv.conf}" >&2
      exit 1
    fi
    # Verify multi-output extraPackages (jq) only pulls its bin output (matching lib.makeBinPath), not default out.
    jq -e --arg target "${lib.getBin pkgs.jq}" \
      '[.store_layers[][]] | index($target) != null' "${overriddenNoDevenv.conf}" >/dev/null || {
      echo "ASSERTION FAILED: jq bin output missing from overriddenNoDevenv store_layers" >&2
      exit 1
    }
    if [ "${pkgs.jq}" != "${lib.getBin pkgs.jq}" ] && ! jq -e --arg target "${pkgs.jq}" \
      '[.store_layers[][]] | index($target) == null' "${overriddenNoDevenv.conf}" >/dev/null; then
      echo "ASSERTION FAILED: non-bin jq out output unexpectedly pulled into overriddenNoDevenv store_layers" >&2
      exit 1
    fi

    echo "==> 4. Inspecting custom mkOciImage (uid=2001, gid=2002, ci_worker:ci_group, no bubblewrap)"
    test -x "${customIdentityImage}"
    assert_jq "${customIdentityImage.conf}" '.repo_tag == "localhost:5000/berrit/custom-runner:v1.2.3"' "custom repo_tag"
    verify_common_config "${customIdentityImage.conf}" "2001:2002" "/home/ci_worker" "ci_worker" "0"
    assert_jq "${customIdentityImage.conf}" '.config.Env | index("RUST_LOG=info") != null' "custom extraEnv"
    assert_bin_present "${customIdentityImage.conf}" "berrit-runner" "customIdentityImage"
    assert_bin_present "${customIdentityImage.conf}" "jq" "customIdentityImage"
    assert_bin_absent "${customIdentityImage.conf}" "bwrap" "customIdentityImage"
    verify_customisation_layer "${customIdentityImage.conf}" "2001/2002" "2001" "2002" "ci_worker" "ci_group" "0" "0" "custom"
    assert_path_in_store_layers "${customIdentityImage.conf}" "custom"
    if ! jq -e --arg target "${extraEnvTestFile}" \
      '[.store_layers[][]] | index($target) == null' "${customIdentityImage.conf}" >/dev/null; then
      echo "ASSERTION FAILED: context-carrying version leaked extraEnvTestFile into customIdentityImage store_layers" >&2
      exit 1
    fi

    mkdir -p "$out"
    cat > "$out/summary.txt" <<EOF
    oci-image-minimal: layers=$minimal_layer_count (streamed & verified)
    oci-image: layers=$full_layer_count (streamed & verified, db.sqlite complete)
    overridden-no-devenv: verified (db.sqlite complete + extraEnv override & store ref)
    custom-identity: verified
    pure-assertions: ${toString (builtins.length pureAssertions)} passed
    EOF
    cat "$out/summary.txt"
  ''
