{
  pkgs,
  lib,
  inputs,
  ...
}:

let
  # cargo-fuzz requires a nightly toolchain (sanitizer coverage, `-Z`). Expose its bin
  # directory so `cargo xtask fuzz` prepends it to PATH without a shell wrapper script.
  nightly = (inputs.rust-overlay.lib.mkRustBin { } pkgs).selectLatestNightlyWith (
    toolchain: toolchain.minimal
  );

  # Expose `rustup` alone (never its `cargo`/`rustc` shims) so `cargo xtask kani` can
  # manage Kani's toolchain without shadowing rust-overlay's pinned stable toolchain.
  rustup = pkgs.runCommand "rustup-alone-${pkgs.rustup.version}" { } ''
    mkdir -p $out/bin && ln -s ${pkgs.rustup}/bin/rustup $out/bin/rustup
  '';
in
{
  languages.rust = {
    enable = true;
    toolchainFile = ./rust-toolchain.toml;
  };

  packages = [
    pkgs.cargo-nextest
    pkgs.cargo-deny
    pkgs.cargo-machete
    pkgs.cargo-fuzz
    pkgs.curl
    pkgs.git
    pkgs.openssl
    pkgs.bubblewrap
    pkgs.jujutsu
    pkgs.just
    pkgs.patchelf
    pkgs.skopeo
    rustup
  ];

  env = {
    BERRIT_NIGHTLY_BIN = "${nightly}/bin";
    # Required for Kani on NixOS: overrides devenv's rust module default ("1") to avoid
    # rustup's ld-wrapper response-file failure.
    NIX_LD_USE_RESPONSE_FILE = lib.mkForce "0";
    NIX_PATH = "nixpkgs=${inputs.nixpkgs}";
  };
}
