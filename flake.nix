{
  description = "Berrit CI runners";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    crane.url = "github:ipetkov/crane";
  };

  outputs =
    {
      self,
      nixpkgs,
      rust-overlay,
      crane,
      ...
    }:
    let
      inherit (nixpkgs) lib;
      mkOciImage = import ./nix/oci.nix { inherit lib; };
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];

      forEachSystem =
        f:
        lib.genAttrs systems (
          system:
          let
            pkgs = import nixpkgs {
              inherit system;
              overlays = [ rust-overlay.overlays.default ];
            };
            rustToolchain = pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;
            craneLib = (crane.mkLib pkgs).overrideToolchain (
              p: p.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml
            );
            muslTarget = pkgs.pkgsStatic.stdenv.hostPlatform.rust.rustcTarget;
            muslTargetEnv = builtins.replaceStrings [ "-" ] [ "_" ] muslTarget;
            muslTargetUpper = pkgs.pkgsStatic.stdenv.hostPlatform.rust.cargoEnvVarTarget;
            staticCc = pkgs.pkgsStatic.stdenv.cc;
            staticCraneLib = (crane.mkLib pkgs).overrideToolchain (
              p:
              (p.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml).override {
                targets = [ muslTarget ];
              }
            );
            nightly = pkgs.rust-bin.selectLatestNightlyWith (toolchain: toolchain.minimal);
            rustup = pkgs.runCommand "rustup-alone-${pkgs.rustup.version}" { } ''
              mkdir -p $out/bin && ln -s ${pkgs.rustup}/bin/rustup $out/bin/rustup
            '';

            # Cargo parses all workspace members declared in ./Cargo.toml (including
            # crates/berrit-mock-server and crates/xtask manifests/targets), so ./crates
            # stays intact in `src` while excluding nix/, docs/, fuzz/, and repo metadata.
            # `berrit-runner` still isolates its own dependency build via `-p berrit-runner`.
            src = lib.fileset.toSource {
              root = ./.;
              fileset = lib.fileset.unions [
                ./Cargo.toml
                ./Cargo.lock
                ./crates
              ];
            };

            nextestSrc = lib.fileset.toSource {
              root = ./.;
              fileset = lib.fileset.unions [
                ./Cargo.toml
                ./Cargo.lock
                ./.config
                ./crates
              ];
            };

            fmtSrc = lib.fileset.toSource {
              root = ./.;
              fileset = lib.fileset.unions [
                ./Cargo.toml
                ./Cargo.lock
                ./rustfmt.toml
                ./crates
                ./fuzz
              ];
            };

            commonArgs = {
              inherit src;
              pname = "berrit-runner";
              inherit ((lib.importTOML ./Cargo.toml).workspace.package) version;
              strictDeps = true;
              doCheck = false;
              cargoExtraArgs = "--locked -p berrit-runner";
            };

            cargoArtifacts = craneLib.buildDepsOnly commonArgs;

            berrit-runner = craneLib.buildPackage (
              commonArgs
              // {
                inherit cargoArtifacts;
                meta = {
                  description = "Self-hosted runner for Berrit";
                  license = pkgs.lib.licenses.asl20;
                  mainProgram = "berrit-runner";
                };
              }
            );

            staticCommonArgs = commonArgs // {
              pname = "berrit-runner-static";
              CARGO_BUILD_TARGET = muslTarget;
              CARGO_BUILD_RUSTFLAGS = "-C target-feature=+crt-static";
              "CARGO_TARGET_${muslTargetUpper}_LINKER" = "${staticCc}/bin/${staticCc.targetPrefix}cc";
              "CC_${muslTargetEnv}" = "${staticCc}/bin/${staticCc.targetPrefix}cc";
              "AR_${muslTargetEnv}" = "${staticCc.bintools}/bin/${staticCc.targetPrefix}ar";
            };

            staticCargoArtifacts = staticCraneLib.buildDepsOnly staticCommonArgs;

            berrit-runner-static = staticCraneLib.buildPackage (
              staticCommonArgs
              // {
                cargoArtifacts = staticCargoArtifacts;
                allowedReferences = [ ];
                postFixup = ''
                  bin="$out/bin/berrit-runner"
                  phdrs="$(readelf -lW "$bin")"
                  if printf '%s\n' "$phdrs" | awk '/^[[:space:]]*INTERP[[:space:]]/ { found = 1 } END { exit(found ? 0 : 1) }'; then
                    echo "ERROR: $bin unexpectedly contains a PT_INTERP dynamic linker segment" >&2
                    printf '%s\n' "$phdrs" >&2
                    exit 1
                  fi
                  dyn="$(readelf -dW "$bin")"
                  if printf '%s\n' "$dyn" | awk '/\(NEEDED\)/ { found = 1 } END { exit(found ? 0 : 1) }'; then
                    echo "ERROR: $bin unexpectedly contains DT_NEEDED shared library dependencies" >&2
                    printf '%s\n' "$dyn" >&2
                    exit 1
                  fi
                '';
                meta = {
                  description = "Statically linked self-hosted runner for Berrit";
                  license = pkgs.lib.licenses.asl20;
                  mainProgram = "berrit-runner";
                };
              }
            );

            workspaceArgs = commonArgs // {
              pname = "berrit-runner-workspace";
              doCheck = true;
              cargoExtraArgs = "--locked";
            };
            workspaceArtifacts = craneLib.buildDepsOnly workspaceArgs;

            berrit-mock-server = craneLib.buildPackage (
              workspaceArgs
              // {
                pname = "berrit-mock-server";
                cargoExtraArgs = "--locked -p berrit-mock-server";
                cargoArtifacts = workspaceArtifacts;
                nativeCheckInputs = [ pkgs.git ];
                SSL_CERT_FILE = "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
                meta = {
                  description = "Local mock Berrit server for NixOS VM integration tests";
                  license = pkgs.lib.licenses.asl20;
                  mainProgram = "berrit-mock-server";
                };
              }
            );

            oci-image = mkOciImage {
              inherit pkgs berrit-runner;
            };

            oci-image-minimal = mkOciImage {
              inherit pkgs berrit-runner;
              tag = "minimal";
              includeNix = false;
              includeDevenv = false;
              includeDirenv = false;
              includeBubblewrap = true;
            };
          in
          f {
            inherit
              pkgs
              rustToolchain
              craneLib
              nightly
              rustup
              nextestSrc
              fmtSrc
              berrit-runner
              berrit-runner-static
              berrit-mock-server
              oci-image
              oci-image-minimal
              workspaceArgs
              workspaceArtifacts
              ;
          }
        );
    in
    {
      lib = {
        inherit mkOciImage;
      };

      overlays.default = final: _prev: {
        berrit-runner = self.packages.${final.stdenv.hostPlatform.system}.berrit-runner;
      };

      nixosModules = rec {
        berrit-runner = import ./nix/nixos-module.nix {
          defaultPackage = pkgs: self.packages.${pkgs.stdenv.hostPlatform.system}.berrit-runner;
        };
        default = berrit-runner;
      };

      packages = forEachSystem (
        {
          berrit-runner,
          berrit-runner-static,
          oci-image,
          oci-image-minimal,
          ...
        }:
        {
          inherit
            berrit-runner
            berrit-runner-static
            oci-image
            oci-image-minimal
            ;
          default = berrit-runner;
        }
      );

      apps = forEachSystem (
        {
          berrit-runner,
          oci-image,
          oci-image-minimal,
          ...
        }:
        {
          berrit-runner = {
            type = "app";
            program = lib.getExe berrit-runner;
            meta.description = "Self-hosted runner for Berrit";
          };
          default = {
            type = "app";
            program = lib.getExe berrit-runner;
            meta.description = "Self-hosted runner for Berrit";
          };
          oci-image = {
            type = "app";
            program = "${oci-image}";
            meta.description = "Stream the Nix-capable Berrit runner OCI image archive to stdout";
          };
          oci-image-minimal = {
            type = "app";
            program = "${oci-image-minimal}";
            meta.description = "Stream the minimal Berrit runner OCI image archive to stdout";
          };
        }
      );

      devShells = forEachSystem (
        {
          pkgs,
          rustToolchain,
          nightly,
          rustup,
          ...
        }:
        {
          default = pkgs.mkShell {
            packages = [
              rustToolchain
              pkgs.cargo-nextest
              pkgs.cargo-deny
              pkgs.cargo-machete
              pkgs.cargo-fuzz
              pkgs.curl
              pkgs.git
              pkgs.openssl
              pkgs.bubblewrap
              pkgs.just
              pkgs.patchelf
              rustup
            ];
            BERRIT_NIGHTLY_BIN = "${nightly}/bin";
            NIX_LD_USE_RESPONSE_FILE = "0";
            NIX_PATH = "nixpkgs=${nixpkgs}";
          };
        }
      );

      checks = forEachSystem (
        {
          pkgs,
          craneLib,
          nextestSrc,
          fmtSrc,
          berrit-runner,
          berrit-runner-static,
          berrit-mock-server,
          oci-image,
          oci-image-minimal,
          workspaceArgs,
          workspaceArtifacts,
          ...
        }:
        {
          berrit-runner-build = berrit-runner;
          berrit-runner-static-build = berrit-runner-static;

          berrit-runner-fmt = craneLib.cargoFmt {
            inherit (workspaceArgs) pname version;
            src = fmtSrc;
          };

          berrit-runner-fuzz-fmt = craneLib.cargoFmt {
            pname = "berrit-runner-fuzz";
            inherit (workspaceArgs) version;
            src = fmtSrc;
            cargoExtraArgs = "--manifest-path fuzz/Cargo.toml --all";
          };

          berrit-runner-clippy = craneLib.cargoClippy (
            workspaceArgs
            // {
              cargoArtifacts = workspaceArtifacts;
              cargoClippyExtraArgs = "--workspace --all-targets -- -D warnings";
            }
          );

          berrit-runner-nextest = craneLib.cargoNextest (
            workspaceArgs
            // {
              src = nextestSrc;
              doCheck = true;
              nativeBuildInputs = [ pkgs.git ];
              cargoArtifacts = workspaceArtifacts;
              cargoNextestExtraArgs = "--workspace";
              PROPTEST_CASES = "1000";
              SSL_CERT_FILE = "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
            }
          );

          nixos-module-eval = import ./nix/nixos-eval-tests.nix {
            inherit pkgs lib nixpkgs;
            nixosModule = self.nixosModules.default;
          };

          nixos-vm-test = import ./nix/nixos-test.nix {
            inherit pkgs berrit-runner berrit-mock-server;
            nixosModule = self.nixosModules.default;
          };

          oci-image-check = import ./nix/oci-tests.nix {
            inherit
              pkgs
              lib
              mkOciImage
              berrit-runner
              oci-image
              oci-image-minimal
              ;
          };
        }
      );
    };
}
