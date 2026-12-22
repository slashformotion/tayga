# NixOS VM test: run the upstream Python/Scapy integration suite inside a
# QEMU VM, once against the C TAYGA binary (baseline) and once against the
# Rust port, so both runs must pass inside the same hermetic environment.
#
# This is the phase-7 parity vehicle: the suite manages network namespaces,
# tun devices and packet injection, which requires root -- the VM provides
# it without touching the host.

{
  pkgs,
  self,
}:

pkgs.testers.nixosTest (
  { lib, ... }:
  {
    name = "tayga-parity-suite";
    meta = {
      maintainers = [ ];
      # The suite injects packets over tun devices; a single VM is enough.
      timeout = 3600;
    };

    nodes.machine =
      { ... }:
      {
        virtualisation.memorySize = 2048;
        virtualisation.cores = 2;
        virtualisation.diskSize = 4096;
        # tun is needed by tayga itself and by scapy's TunTapInterface.
        boot.kernelModules = [ "tun" ];
        environment.systemPackages = with pkgs; [
          gnumake
          gcc
          iproute2
          tcpdump
          (python3.withPackages (
            ps: with ps; [
              scapy
              pyroute2
            ]
          ))
        ];
      };

    testScript =
      let
        # The flake source (git-tracked files only) as a store path.
        src = self;
        cBinary = self.packages.${pkgs.system}.tayga;
        rustBinary = self.packages.${pkgs.system}.tayga-rs;
      in
      ''
        start_all()

        # ip netns needs a shared mount on /run/netns inside the VM
        machine.succeed("mkdir -p /run/netns")
        machine.succeed("mount --bind /run/netns /run/netns || true")
        machine.succeed("mount --make-shared /run/netns || true")

        # Copy the (read-only) flake source somewhere writable; the suite
        # generates test/tayga.conf and runs ./tayga from the CWD.
        machine.succeed("cp -r ${src} /tmp/src")
        machine.succeed("chmod -R u+w /tmp/src")
        machine.succeed("rm -rf /tmp/src/tayga-rs/target")

        # Baseline: upstream C binary
        machine.succeed("ln -sf ${cBinary}/bin/tayga /tmp/src/tayga")
        machine.succeed(
          "cd /tmp/src && make integration > /tmp/parity-c.log 2>&1"
        )
        machine.log(machine.succeed(
          "grep -c '^PASS' /tmp/parity-c.log; grep -c '^FAIL' /tmp/parity-c.log || true; "
          + "grep 'OVERALL\\|tests passed\\|summary' /tmp/parity-c.log || tail -20 /tmp/parity-c.log"
        ))

        # Rust port: same suite, different binary
        machine.succeed(
          "cd /tmp/src && TAYGA_BIN=${rustBinary}/bin/tayga-rs make integration "
          + "> /tmp/parity-rs.log 2>&1"
        )
        machine.log(machine.succeed(
          "grep -c '^PASS' /tmp/parity-rs.log; grep -c '^FAIL' /tmp/parity-rs.log || true; "
          + "grep 'OVERALL\\|tests passed\\|summary' /tmp/parity-rs.log || tail -20 /tmp/parity-rs.log"
        ))
      '';
  }
)
