# Development shell for the Rust port (tayga-rs).
#
# Provides a Rust toolchain plus the tools the C build and the test suite
# need, so `cargo build`/`cargo test` (tayga-rs/) and `make`/`make fullsuite`
# (repo root) both work from inside `nix-shell`.
{ pkgs ? import <nixpkgs> {} }:

pkgs.mkShell {
  packages = with pkgs; [
    rustc
    cargo
    rustfmt
    clippy
    rust-analyzer

    # C build + integration tests (test/index.md dependencies)
    gnumake
    gcc
    python3
    python3Packages.scapy
    python3Packages.pyroute2

    # man page generation (make man)
    pandoc
  ];

  env.RUST_SRC_PATH = "${pkgs.rustPlatform.rustLibSrc}";
}
