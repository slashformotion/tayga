# NixOS VM test: full three-node NAT64 topology.
#
#   [client]  --vlan1 (v6-only)-->  [tayga router]  --vlan2 (v4+v6)-->  [internet]
#
#   client   : IPv6-only host (no v4 addresses at all), default route via
#              the tayga router.
#   tayga    : runs TAYGA as a NAT64 router between the two segments.  The
#              NAT64 tun device carries both families; the kernel routes
#              client-side v6 <-> tun and tun <-> upstream v4.
#   internet : dual-stack "upstream" host serving HTTP over IPv4, HTTP over
#              IPv6, and a UDP echo service over IPv4.
#
# The test proves end-to-end:
#   1. the client has no IPv4 connectivity of its own,
#   2. native IPv6 traffic is routed through the tayga VM untranslated,
#   3. ICMPv6/TCP/UDP from the v6-only client reach the v4 internet through
#      NAT64 (stateful, via the dynamic pool -- the upstream must see a
#      pool address as the source, not the client's raw v6 address),
#   4. v4-initiated connections reach the v6-only client through a static
#      map entry,
#   5. larger transfers survive the tun round-trip.
#
# `rust` selects which translator binary the router VM runs, so the same
# topology can be exercised against the C baseline and the Rust port.

{
  pkgs,
  self,
  rust ? true,
  # perf=true turns the correctness test into a throughput benchmark: 4
  # vCPUs and iperf3 runs (direct v6 baseline vs through NAT64, both
  # directions).  Useful for a coarse C-vs-Rust comparison and as a load
  # test of the stateful path -- not microbenchmark-grade (the virtual
  # netdev/tun ceiling and VM noise dominate).
  perf ? false,
}:

let
  taygaPkg =
    if rust then self.packages.${pkgs.system}.tayga-rs else self.packages.${pkgs.system}.tayga;
  bin = if rust then "tayga-rs" else "tayga";
  testName = if perf then "tayga-perf-${bin}" else "tayga-e2e-topology-${bin}";

  # Dual-stack upstream: HTTP on v4 :8000, HTTP on v6 :8001, UDP echo on
  # v4 :9000.  Writes a readiness marker the test script waits for.
  upstreamServer = pkgs.writeText "upstream-server.py" ''
    import socket
    import threading
    import time
    from http.server import BaseHTTPRequestHandler, HTTPServer

    BIG = (b"tayga-e2e-payload-" * ((512 * 1024) // 18 + 1))[: 512 * 1024]

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = BIG if self.path == "/big" else b"tayga-e2e-ok\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *args):
            print("http: " + self.address_string() + " " + (fmt % args), flush=True)

    def serve(addr):
        if ":" in addr[0]:
            class Server(HTTPServer):
                address_family = socket.AF_INET6
        else:
            class Server(HTTPServer):
                pass
        srv = Server(addr, Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()

    serve(("192.0.2.1", 8000))
    serve(("2001:db8:bb::1", 8001))

    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("192.0.2.1", 9000))

    def udp_echo():
        while True:
            data, addr = udp.recvfrom(65535)
            udp.sendto(data, addr)

    threading.Thread(target=udp_echo, daemon=True).start()

    with open("/run/upstream-ready", "w") as f:
        f.write("ok\n")

    while True:
        time.sleep(60)
  '';

  # UDP probe run on the client: send a datagram to a NAT64-translated
  # v4 address and require the echo back.
  udpProbe = pkgs.writeText "udp_probe.py" ''
    import socket
    import sys

    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.settimeout(10)
    s.sendto(b"tayga-udp-probe", (sys.argv[1], 9000))
    data, addr = s.recvfrom(4096)
    assert data == b"tayga-udp-probe", data
    print("udp-ok")
  '';

  taygaConf = pkgs.writeText "tayga.conf" ''
    tun-device nat64
    tun-up yes
    tun-ip 192.168.255.1/24
    tun-ip 2001:db8:c0de::1/64
    ipv4-addr 192.168.255.1
    ipv6-addr 2001:db8:c0de::1
    prefix 64:ff9b::/96
    wkpf-strict no
    dynamic-pool 192.168.255.0/24
    data-dir /var/lib/tayga
    # static map: lets the v4 upstream open connections to the v6 client
    map 192.168.255.10 2001:db8:64::100
    # kernel routes pointing the NAT64 prefix and the pool at the tun dev
    tun-route 64:ff9b::/96
    tun-route 192.168.255.0/24
  '';
in

pkgs.testers.nixosTest (
  { lib, ... }:
  {
    name = testName;
    meta = {
      maintainers = [ ];
      timeout = 480;
    };

    nodes = {
      client = {
        imports = [ ];
        virtualisation.vlans = [ 1 ];
        virtualisation.cores = if perf then 4 else 1;
        networking.firewall.enable = false;
        networking.useDHCP = false;
        # v6-only: no IPv4 addresses anywhere
        networking.interfaces.eth1 = {
          mtu = lib.mkIf perf 9000;
          ipv4.addresses = lib.mkForce [ ];
          ipv6.addresses = [
            {
              address = "2001:db8:64::100";
              prefixLength = 64;
            }
          ];
          ipv6.routes = [
            {
              address = "::";
              prefixLength = 0;
              via = "2001:db8:64::1";
              # pin the source: the test driver also auto-configures its own
              # vlan address (2001:db8:1::1) on eth1, and unpinned source
              # selection would make return traffic from the upstream
              # black-hole (no route back to that subnet there)
              options.src = "2001:db8:64::100";
            }
          ];
        };
        environment.systemPackages = with pkgs; [
          curl
          iputils
          python3
          tcpdump
        ] ++ pkgs.lib.optionals perf [ iperf3 ];
        environment.etc."udp_probe.py".source = udpProbe;
        # v6-only web server, target of the v4-initiated test
        systemd.services.client-web = {
          description = "v6-only test web server on the client";
          wantedBy = [ "multi-user.target" ];
          after = [ "network-addresses-eth1.service" ];
          wants = [ "network-addresses-eth1.service" ];
          serviceConfig = {
            Type = "simple";
            ExecStartPre = "${pkgs.bash}/bin/sh -c 'mkdir -p /srv/client && echo tayga-e2e-client > /srv/client/hello'";
            ExecStart = "${pkgs.python3}/bin/python3 -m http.server 8002 --bind :: --directory /srv/client";
          };
        };
      };

      tayga = {
        virtualisation.vlans = [
          1
          2
        ];
        virtualisation.cores = if perf then 4 else 1;
        boot.kernelModules = [ "tun" ];
        networking.firewall.enable = false;
        networking.useDHCP = false;
        networking.interfaces.eth1 = {
          mtu = lib.mkIf perf 9000;
          ipv4.addresses = lib.mkForce [ ];
          ipv6.addresses = [
            {
              address = "2001:db8:64::1";
              prefixLength = 64;
            }
          ];
        };
        networking.interfaces.eth2 = {
          mtu = lib.mkIf perf 9000;
          ipv4.addresses = [
            {
              address = "192.0.2.2";
              prefixLength = 24;
            }
          ];
          ipv6.addresses = [
            {
              address = "2001:db8:bb::2";
              prefixLength = 64;
            }
          ];
        };
        boot.kernel.sysctl = {
          "net.ipv4.ip_forward" = 1;
          "net.ipv6.conf.all.forwarding" = 1;
        };
        environment.systemPackages = pkgs.lib.optionals perf [ pkgs.iproute2 ];
        environment.etc."tayga.conf".source = taygaConf;
        systemd.services.tayga = {
          description = "TAYGA NAT64 router (${bin})";
          wantedBy = [ "multi-user.target" ];
          after = [
            "network-addresses-eth1.service"
            "network-addresses-eth2.service"
          ];
          requires = [
            "network-addresses-eth1.service"
            "network-addresses-eth2.service"
          ];
          serviceConfig = {
            Type = "simple";
            ExecStartPre =
              [
                "${pkgs.coreutils}/bin/install -d /var/lib/tayga"
                # tayga requires the tun device to pre-exist (mirrors the C:
                # tun_setup looks it up with if_nametoindex), so create it
                # persistently first, like the upstream test suite does.
                "${taygaPkg}/bin/${bin} -c /etc/tayga.conf --mktun"
              ]
              ++ pkgs.lib.optionals perf [
                # tayga adopts the tun device's MTU (gcfg.mtu = ifr_mtu), so
                # in the perf profile raise it to match the jumbo eth links
                "${pkgs.iproute2}/bin/ip link set nat64 mtu 9000"
              ];
            ExecStart = "${taygaPkg}/bin/${bin} -c /etc/tayga.conf -d";
            ExecStopPost = "-${taygaPkg}/bin/${bin} -c /etc/tayga.conf --rmtun";
            Restart = "on-failure";
            RestartSec = "2s";
          };
        };
      };

      internet = {
        virtualisation.vlans = [ 2 ];
        virtualisation.cores = if perf then 4 else 1;
        networking.firewall.enable = false;
        networking.useDHCP = false;
        networking.interfaces.eth1 = {
          mtu = lib.mkIf perf 9000;
          ipv4.addresses = [
            {
              address = "192.0.2.1";
              prefixLength = 24;
            }
          ];
          ipv6.addresses = [
            {
              address = "2001:db8:bb::1";
              prefixLength = 64;
            }
          ];
          # back-routes: the NAT64 pool and the client subnet live behind
          # the tayga router
          ipv4.routes = [
            {
              address = "192.168.255.0";
              prefixLength = 24;
              via = "192.0.2.2";
            }
          ];
          ipv6.routes = [
            {
              address = "2001:db8:64::";
              prefixLength = 64;
              via = "2001:db8:bb::2";
            }
            {
              # the test driver's own control subnet also lives behind the
              # router; route it too so unpinned sources still get replies
              address = "2001:db8:1::";
              prefixLength = 64;
              via = "2001:db8:bb::2";
            }
          ];
        };
        environment.systemPackages = with pkgs; [
          curl
          tcpdump
        ] ++ pkgs.lib.optionals perf [ iperf3 ];
        systemd.services.upstream = {
          description = "Dual-stack test upstream (HTTP v4/v6 + UDP echo v4)";
          wantedBy = [ "multi-user.target" ];
          after = [ "network-addresses-eth1.service" ];
          wants = [ "network-addresses-eth1.service" ];
          serviceConfig = {
            Type = "simple";
            ExecStart = "${pkgs.python3}/bin/python3 ${upstreamServer}";
          };
        };
      };
    };

    testScript = ''
      start_all()

      client.wait_for_unit("network.target")
      tayga.wait_for_unit("network.target")
      internet.wait_for_unit("network.target")

      # L3 adjacency on both segments
      client.wait_until_succeeds("ping -6 -c1 2001:db8:64::1")
      tayga.wait_until_succeeds("ping -c1 192.0.2.1")
      tayga.wait_until_succeeds("ping -6 -c1 2001:db8:bb::1")

      # Upstream services ready
      internet.wait_until_succeeds("curl -fsS http://192.0.2.1:8000/hello")
      internet.wait_until_succeeds("curl -fsS 'http://[2001:db8:bb::1]:8001/hello'")

      # Start the translator; it must come up with the tun device and its
      # routes (prefix + pool into the tun dev)
      tayga.succeed("systemctl start tayga.service")
      tayga.wait_until_succeeds("ip link show dev nat64")
      tayga.wait_until_succeeds("ip -6 route show | grep -q '64:ff9b::/96 dev nat64'")
      tayga.wait_until_succeeds("ip -4 route show | grep -q '192.168.255.0/24 dev nat64'")

      # 1. the client genuinely has no IPv4 connectivity
      client.fail("ping -c1 -W2 192.0.2.1")
      client.fail("curl -fsS -m 5 http://192.0.2.1:8000/hello")

      # 2. native IPv6 routed through the tayga VM, no translation involved
      # (diagnostics first: forwarding sysctls, v6 topology, then a packet
      # capture across the router)
      tayga.log(tayga.succeed(
        "sysctl net.ipv6.conf.all.forwarding net.ipv6.conf.eth1.forwarding "
        + "net.ipv6.conf.eth2.forwarding; ip -6 route show; ip -6 addr show"
      ))
      client.log(client.succeed("ip -6 route show; ip -6 addr show"))
      internet.log(internet.succeed("ip -6 route show"))
      tayga.succeed("tcpdump -i any -c 50 -n ip6 -l > /tmp/dump-fwd.txt 2>&1 &")
      client.succeed("ping -6 -c2 2001:db8:bb::1 || true")
      tayga.succeed("sleep 1; pkill tcpdump || true")
      tayga.log(tayga.succeed("cat /tmp/dump-fwd.txt"))
      client.succeed("ping -6 -c2 2001:db8:bb::1")
      client.succeed("curl -fsS 'http://[2001:db8:bb::1]:8001/hello' | grep -q tayga-e2e-ok")

      # 3. ICMPv6 echo through NAT64 (stateful path; client gets a dynamic
      #    pool address for the return trip)
      client.wait_until_succeeds("ping -6 -c1 64:ff9b::c000:201")

      # 4. TCP/HTTP v6 -> v4 through NAT64
      client.succeed("curl -fsS 'http://[64:ff9b::c000:201]:8000/hello' | grep -q tayga-e2e-ok")
      # ... and the upstream must have seen a *pool* address, proving the
      # stateful translation happened rather than a v6 leak
      internet.wait_until_succeeds("journalctl -u upstream.service | grep -q '192.168.255.'")

      # 5. bigger transfer through the tun round-trip
      client.succeed("curl -fsS 'http://[64:ff9b::c000:201]:8000/big' -o /tmp/big")
      client.succeed("test $(stat -c%s /tmp/big) -eq 524288")

      # 6. UDP through NAT64
      client.succeed("python3 /etc/udp_probe.py 64:ff9b::c000:201")

      # 7. v4-initiated connection via the static map entry
      client.wait_for_unit("client-web.service")
      internet.succeed("curl -fsS http://192.168.255.10:8002/hello | grep -q tayga-e2e-client")

      # translator stayed healthy through all of it
      tayga.succeed("systemctl is-active tayga.service")
    '' + lib.optionalString perf ''

      # ---- iperf3 throughput (perf variant) -----------------------------
      # Baseline = direct v6 through the router (no translation); the NAT64
      # runs exercise the stateful translation path in both directions.
      internet.succeed("iperf3 -s -D")

      import json

      def gbit(addr_and_args):
          out = client.succeed("iperf3 -c " + addr_and_args + " -t 5 -J")
          res = json.loads(out)
          end = res["end"]
          return end.get("sum_received", end["sum_sent"])["bits_per_second"] / 1e9

      for run in (1, 2):
          v6 = gbit("2001:db8:bb::1")
          nat64 = gbit("64:ff9b::c000:201")
          v6_r = gbit("2001:db8:bb::1 -R")
          nat64_r = gbit("64:ff9b::c000:201 -R")
          client.log(
              "run {}: direct-v6 6->4 {:.3f} Gbit/s | NAT64 6->4 {:.3f} Gbit/s "
              "| direct-v6 4->6 {:.3f} Gbit/s | NAT64 4->6 {:.3f} Gbit/s".format(
                  run, v6, nat64, v6_r, nat64_r
              )
          )

      tayga.succeed("systemctl is-active tayga.service")
    '';
  }
)
