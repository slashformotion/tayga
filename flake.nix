# Nix flake for TAYGA / tayga-rs.
#
# Provides:
#   packages.tayga    -- the C TAYGA binary built from this repository
#   packages.tayga-rs -- the Rust port (tayga-rs/)
#   devShells.default -- the development shell (shell.nix)
#   checks.tayga-parity-suite -- a NixOS VM test that runs the upstream
#                        Python/Scapy integration suite inside a QEMU VM,
#                        first against the C binary (baseline) and then
#                        against the Rust port, comparing both runs.
#   checks.tayga-e2e-topology[-c] -- a three-VM end-to-end topology test:
#                        a v6-only client behind a tayga NAT64 router,
#                        against a dual-stack "internet" upstream.  Run
#                        against the Rust port (-topology) and the C
#                        binary (-topology-c).
#
# The VM test needs a locked flake (nix flake lock) and KVM acceleration
# on the host (auto-falls back to TCG otherwise, just slower).

{
  description = "TAYGA stateless NAT64 -- C implementation and Rust port";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems =
        f:
        nixpkgs.lib.genAttrs systems (
          system:
          f (
            import nixpkgs {
              inherit system;
              # The VM test framework and the Python suite need unfree-free
              # defaults only; allow anything the test deps pull in.
              config.allowUnfree = true;
            }
          )
        );
    in
    {
      packages = forAllSystems (pkgs: rec {
        # C TAYGA built from this checkout (version.h carries the release
        # version; the Makefile would normally stamp it from git describe).
        tayga = pkgs.stdenv.mkDerivation {
          pname = "tayga";
          version = "0.9.6";
          src = self;
          nativeBuildInputs = with pkgs; [ gnumake ];
          buildPhase = ''
            runHook preBuild
            make tayga
            runHook postBuild
          '';
          installPhase = ''
            runHook preInstall
            install -Dm755 tayga $out/bin/tayga
            runHook postInstall
          '';
          meta = {
            description = "Stateless NAT64 / SIIT translator (C implementation)";
            license = pkgs.lib.licenses.gpl2Plus;
            mainProgram = "tayga";
          };
        };

        tayga-rs = pkgs.rustPlatform.buildRustPackage {
          pname = "tayga-rs";
          version = "0.9.7";
          src = self;
          # The workspace lives at the repository root (virtual manifest,
          # member tayga-rs/).
          cargoLock.lockFile = ./Cargo.lock;
          # The unit tests are run separately (the tun spike tests need
          # CAP_NET_ADMIN; the VM test covers the binary end-to-end).
          doCheck = false;
          meta = {
            description = "Stateless NAT64 / SIIT translator (Rust port of TAYGA)";
            license = pkgs.lib.licenses.gpl2Plus;
            mainProgram = "tayga-rs";
          };
        };

        default = tayga-rs;
      });

      devShells = forAllSystems (pkgs: {
        default = import ./shell.nix { inherit pkgs; };
      });

      checks = forAllSystems (pkgs: rec {
        tayga-parity-suite = import ./nix/parity-vm-test.nix {
          inherit pkgs self;
        };
        # Three-VM end-to-end topology: v6-only client <-> tayga router <->
        # dual-stack upstream, against the Rust port and the C baseline.
        tayga-e2e-topology = import ./nix/e2e-vm-test.nix {
          inherit pkgs self;
          rust = true;
        };
        tayga-e2e-topology-c = import ./nix/e2e-vm-test.nix {
          inherit pkgs self;
          rust = false;
        };
        # Same topology with 4 vCPUs and iperf3: coarse C-vs-Rust throughput
        # comparison and a load test of the stateful NAT64 path.
        tayga-perf = import ./nix/e2e-vm-test.nix {
          inherit pkgs self;
          rust = true;
          perf = true;
        };
        tayga-perf-c = import ./nix/e2e-vm-test.nix {
          inherit pkgs self;
          rust = false;
          perf = true;
        };
        # Cheap smoke: the Rust binary must build and answer --version.
        tayga-rs-builds = self.packages.${pkgs.system}.tayga-rs;
        default = tayga-parity-suite;
      });
    };
}
