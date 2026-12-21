default:
    @just --list

check:
    cargo xtask check

test:
    cargo xtask test

check-pins:
    cargo xtask check-pins

fmt:
    cargo fmt --all
    cargo fmt --manifest-path fuzz/Cargo.toml --all

fuzz *args:
    cargo xtask fuzz {{args}}

kani *args:
    cargo xtask kani {{args}}

build:
    nix build --no-link .#berrit-runner --print-build-logs

flake-check:
    nix flake check --print-build-logs
