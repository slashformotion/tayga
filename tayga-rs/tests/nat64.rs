//! Port of `test/unit_nat64.c` -- unit / fuzz test for the nat64 translation
//! core (`handle_ip4` / `handle_ip6`).
//!
//! Strategy (mirroring the C test):
//!
//! * `handle_ip4` / `handle_ip6` are called exactly the way `tun_read()`
//!   calls them: a fresh [`Pkt`] over a buffer of exactly
//!   `sizeof(tun_pi) + len` bytes (the port always uses exact-size buffers,
//!   which is the C test's AddressSanitizer mode).
//! * Output is captured from the [`PacketSink`] (the C uses a socketpair in
//!   place of `gcfg.tun_fd`) and every emitted packet is sanity checked.
//! * The same generator is run under several configuration scenarios.
//! * The xorshift RNG, the generators and the mutation pass are byte-exact
//!   ports of the C, so a corpus generated here can be replayed through the
//!   C implementation (see `cdiff/`) and vice versa.
//!
//! Environment knobs:
//!
//! * `TAYGA_NAT64_ITERS` -- iterations per scenario (default 2000).
//! * `TAYGA_NAT64_SEED` -- fuzz seed (default 12345).
//! * `TAYGA_CORPUS_OUT=<file>` (with `--ignored gen_corpus`) -- write the
//!   generated packet corpus instead of executing it.
//! * `TAYGA_CORPUS_IN=<file>` + `TAYGA_DUMP_OUT=<file>` (with `--ignored
//!   replay_corpus`) -- replay a corpus and dump every emitted datagram for
//!   byte-comparison against the C harness in `cdiff/`.

use std::cell::Cell;
use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use tayga_rs::addrmap::{AddrMap, Cache};
use tayga_rs::config::config_read;
use tayga_rs::dynamic::DynamicPool;
use tayga_rs::nat64::{PacketSink, Pkt};
use tayga_rs::types::{Config, MapType};

// ---------------------------------------------------------------------------
// Scenarios (unit_nat64.c)
// ---------------------------------------------------------------------------

const COMMON: &str = "tun-device nat64\n\
                      ipv4-addr 192.168.255.1\n\
                      map 192.168.5.42 2001:db8:1:4444::1\n\
                      map 192.168.6.0/24 2001:db8:1:4445::/120\n";
const LOGALL: &str = "log drop reject icmp self dyn\n";

struct Scenario {
    conf: String,
    mtu: u16,
}

fn scenarios() -> Vec<Scenario> {
    vec![
        Scenario {
            conf: format!(
                "{COMMON}prefix 64:ff9b::/96\nwkpf-strict no\nudp-cksum-mode drop\n{LOGALL}"
            ),
            mtu: 1500,
        },
        Scenario {
            conf: format!("{COMMON}prefix 64:ff9b::/96\nwkpf-strict no\nudp-cksum-mode calc\n"),
            mtu: 1280,
        },
        Scenario {
            conf: format!(
                "{COMMON}prefix 3fff:6464::/96\nipv6-addr 2001:db8:ffff::1\n\
                 udp-cksum-mode fwd\n{LOGALL}"
            ),
            mtu: 9000,
        },
        Scenario {
            conf: format!(
                "{COMMON}prefix 3fff:6464::/64\nipv6-addr 2001:db8:ffff::1\n\
                 udp-cksum-mode calc\nofflink-mtu 1280\n{LOGALL}"
            ),
            mtu: 1500,
        },
        Scenario {
            conf: format!(
                "{COMMON}prefix 3fff:6464::/56\nipv6-addr 2001:db8:ffff::1\n\
                 udp-cksum-mode drop\nofflink-mtu 1500\n"
            ),
            mtu: 1400,
        },
        Scenario {
            conf: format!(
                "{COMMON}prefix 3fff:6464::/48\nipv6-addr 2001:db8:ffff::1\n\
                 udp-cksum-mode fwd\n{LOGALL}"
            ),
            mtu: 1500,
        },
        Scenario {
            conf: format!(
                "{COMMON}prefix 3fff:6464::/40\nipv6-addr 2001:db8:ffff::1\n\
                 udp-cksum-mode calc\n"
            ),
            mtu: 65535,
        },
        Scenario {
            conf: format!(
                "{COMMON}prefix 3fff:6464::/32\nipv6-addr 2001:db8:ffff::1\n\
                 udp-cksum-mode drop\nofflink-mtu 1500\n{LOGALL}"
            ),
            mtu: 1280,
        },
        Scenario {
            conf: format!("{COMMON}ipv6-addr 2001:db8:ffff::1\nudp-cksum-mode calc\n{LOGALL}"),
            mtu: 1500,
        },
    ]
}

// ---------------------------------------------------------------------------
// RNG (xorshift64*), re-seeded per iteration so one iteration can be
// reproduced with the same seed + scenario + iteration count.
// ---------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn rnd(&mut self) -> u32 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545F4914F6CDD1D) >> 32) as u32
    }
    fn rndn(&mut self, n: u32) -> u32 {
        if n != 0 {
            self.rnd() % n
        } else {
            0
        }
    }
    fn chance(&mut self, pct: u32) -> bool {
        self.rndn(100) < pct
    }
    fn reseed(&mut self, s: u64) {
        self.0 = s.wrapping_mul(0x9E3779B97F4A7C15).wrapping_add(0x1234567);
        if self.0 == 0 {
            self.0 = 1;
        }
        self.rnd();
        self.rnd();
    }
    /// `PICK(a)`
    fn pick<'a, T>(&mut self, a: &'a [T]) -> &'a T {
        &a[self.rndn(a.len() as u32) as usize]
    }
}

// ---------------------------------------------------------------------------
// Byte writer
// ---------------------------------------------------------------------------

struct W<'a> {
    b: &'a mut [u8],
    n: usize,
}

impl W<'_> {
    fn w8(&mut self, v: u32) {
        if self.n < self.b.len() {
            self.b[self.n] = v as u8;
            self.n += 1;
        }
    }
    fn w16(&mut self, v: u32) {
        self.w8(v >> 8);
        self.w8(v);
    }
    fn w32(&mut self, v: u32) {
        self.w16(v >> 16);
        self.w16(v);
    }
    fn wcopy(&mut self, s: &[u8]) {
        for &x in s {
            self.w8(u32::from(x));
        }
    }
    fn wrand(&mut self, rng: &mut Rng, n: usize) {
        for _ in 0..n {
            let r = rng.rnd();
            self.w8(r);
        }
    }
}

fn set16(b: &mut [u8], off: usize, v: u16) {
    b[off] = (v >> 8) as u8;
    b[off + 1] = v as u8;
}

// Wire-order checksum helpers used by the output checks (unit_nat64.c).
fn csum_add(mut s: u32, p: &[u8]) -> u32 {
    let n = p.len();
    let mut i = 0;
    while i + 1 < n {
        s += u32::from(p[i]) << 8 | u32::from(p[i + 1]);
        i += 2;
    }
    if n & 1 == 1 {
        s += u32::from(p[n - 1]) << 8;
    }
    s
}

fn csum_fin(mut s: u32) -> u16 {
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

// ---------------------------------------------------------------------------
// Output capture + checks (unit_nat64.c check_output)
// ---------------------------------------------------------------------------

fn check_output(b: &[u8]) {
    if b.len() < 4 {
        panic!("output shorter than tun_pi");
    }
    let n = b.len() - 4;
    let proto = u16::from_be_bytes([b[2], b[3]]);
    let ip = &b[4..];
    match proto {
        0x0800 => {
            if n < 20 {
                panic!("output v4 shorter than header");
            }
            let ihl = usize::from(ip[0] & 0xf) * 4;
            assert_eq!(ip[0] >> 4, 4, "output v4 version");
            assert!(ihl >= 20 && ihl <= n, "output v4 ihl");
            assert_eq!(
                (usize::from(ip[2]) << 8) | usize::from(ip[3]),
                n,
                "output v4 total length == datagram"
            );
            if ihl >= 20 && ihl <= n {
                assert_eq!(
                    csum_fin(csum_add(0, &ip[..ihl])),
                    0,
                    "output v4 header checksum"
                );
            }
        }
        0x86dd => {
            if n < 40 {
                panic!("output v6 shorter than header");
            }
            assert_eq!(ip[0] >> 4, 6, "output v6 version");
            assert_eq!(
                (usize::from(ip[4]) << 8) | usize::from(ip[5]),
                n - 40,
                "output v6 payload length == datagram"
            );
        }
        _ => panic!("output has unknown protocol"),
    }
}

// ---------------------------------------------------------------------------
// Log counting (the C counts slog calls via has_slogged)
// ---------------------------------------------------------------------------

static LOG_COUNT: AtomicU64 = AtomicU64::new(0);

struct CountLogger;

impl log::Log for CountLogger {
    fn enabled(&self, _metadata: &log::Metadata) -> bool {
        true
    }
    fn log(&self, _record: &log::Record) {
        LOG_COUNT.fetch_add(1, Ordering::Relaxed);
    }
    fn flush(&self) {}
}

fn init_logger() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        let _ = log::set_boxed_logger(Box::new(CountLogger));
        log::set_max_level(log::LevelFilter::Trace);
    });
}

fn logged() -> u64 {
    LOG_COUNT.load(Ordering::Relaxed)
}

// ---------------------------------------------------------------------------
// Address pools (rebuilt per scenario from the live configuration)
// ---------------------------------------------------------------------------

struct Pools {
    pool4: Vec<[u8; 4]>,
    pool6: Vec<[u8; 16]>,
}

fn build_pools(h: &mut Harness, rng: &mut Rng) -> Pools {
    const V4: [u32; 18] = [
        0xc0a8ff01, 0xc0a8ff02, 0xc0a8052a, 0xc0a80501, 0xc0a80605, 0xc0a806ff, 0x0a000001,
        0x08080808, 0x7f000001, 0x00000000, 0xffffffff, 0xe0000001, 0xa9fe0001, 0xc0000200,
        0xc6336401, 0xac100001, 0x64400001, 0xf0000001,
    ];
    let mut p = Pools {
        pool4: Vec::new(),
        pool6: Vec::new(),
    };
    for v in V4 {
        // add4(): htonl(host_order) into the pool (big-endian wire bytes)
        p.pool4.push(Ipv4Addr::from(v).octets());
    }

    // IPv6 side: our own address, translations of every v4 pool addr,
    // explicit static maps, special addresses
    let local6 = h.cfg.local_addr6.expect("local_addr6");
    p.pool6.push(local6.octets());
    for a in p.pool4.clone() {
        let a4 = Ipv4Addr::from(a);
        if let Ok(a6) = h.map.map_ip4_to_ip6(a4, h.now) {
            p.pool6.push(a6.octets());
        }
    }
    for s in [
        "2001:db8:1:4444::1",
        "2001:db8:1:4445::5",
        "2001:db8:1:4445::ff",
        "64:ff9b::c0a8:ff01",
        "64:ff9b::808:808",
        "2001:db8:ffff::2",
        "::1",
        "::",
        "fe80::1",
        "ff02::1",
        "fd00::1234",
    ] {
        p.pool6.push(s.parse::<Ipv6Addr>().unwrap().octets());
    }
    // prefix + arbitrary v4, including nonzero u-octet bytes.
    // The C writes s6_addr32[2]/[3] with native u32 stores (LE bytes).
    for i in 0..6u32 {
        let mut t6 = local6.octets();
        t6[12..16].copy_from_slice(&rng.rnd().to_le_bytes());
        let mask = if i & 1 == 1 { 0xffffffff } else { 0xffffff00 };
        t6[8..12].copy_from_slice(&(rng.rnd() & mask).to_le_bytes());
        p.pool6.push(t6);
    }
    p
}

fn pick4<'a>(rng: &mut Rng, pools: &'a Pools, rnd_buf: &'a mut [u8; 4]) -> &'a [u8] {
    if rng.chance(8) {
        // memcpy(&v, r, 4): native (LE) byte order
        let v = rng.rnd();
        *rnd_buf = v.to_le_bytes();
        return rnd_buf;
    }
    &pools.pool4[rng.rndn(pools.pool4.len() as u32) as usize]
}

fn pick6<'a>(rng: &mut Rng, pools: &'a Pools, rnd_buf: &'a mut [u8; 16]) -> &'a [u8] {
    if rng.chance(8) {
        for i in 0..4 {
            let v = rng.rnd();
            rnd_buf[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        return rnd_buf;
    }
    &pools.pool6[rng.rndn(pools.pool6.len() as u32) as usize]
}

// ---------------------------------------------------------------------------
// Packet generators
// ---------------------------------------------------------------------------

fn pick_mtu_word(rng: &mut Rng) -> u32 {
    const M: [u32; 23] = [
        0, 1, 68, 69, 296, 508, 576, 1006, 1007, 1279, 1280, 1281, 1400, 1480, 1492, 1500, 2002,
        4352, 8166, 9000, 17914, 32000, 65535,
    ];
    if rng.chance(80) {
        *rng.pick(&M)
    } else {
        rng.rnd()
    }
}

/// Embedded (ICMP error) payload: valid inner packet, truncated inner packet
/// or junk.
fn gen_embedded(rng: &mut Rng, pools: &Pools, w: &mut W, v6: bool, depth: u32) {
    let mut tmp = [0u8; 1600];
    let mut n = 0usize;
    if depth < 2 && rng.chance(75) {
        n = if v6 {
            gen_ip6(rng, pools, &mut tmp, depth + 1)
        } else {
            gen_ip4(rng, pools, &mut tmp, depth + 1)
        };
    }
    if n != 0 && rng.chance(30) {
        n = rng.rndn(n as u32 + 1) as usize;
    }
    if n == 0 {
        let k = rng.rndn(100) as usize;
        w.wrand(rng, k);
        return;
    }
    w.wcopy(&tmp[..n]);
}

/// L4 payload.  fam: 4 or 6.  src/dst used for pseudo-header checksums.
#[allow(clippy::too_many_arguments)]
fn gen_l4(
    rng: &mut Rng,
    pools: &Pools,
    w: &mut W,
    fam: u8,
    proto: u8,
    src: &[u8],
    dst: &[u8],
    depth: u32,
) {
    let off = w.n;
    let good = rng.chance(90);
    let alen = if fam == 4 { 4 } else { 16 };

    match proto {
        1 | 58 => {
            const T4: [u8; 12] = [0, 8, 3, 3, 3, 11, 12, 4, 5, 13, 9, 18];
            const T6: [u8; 13] = [128, 129, 1, 1, 2, 3, 4, 4, 133, 135, 137, 0, 255];
            let ty = if rng.chance(90) {
                if fam == 4 {
                    *rng.pick(&T4)
                } else {
                    *rng.pick(&T6)
                }
            } else {
                rng.rnd() as u8
            };
            let code = if rng.chance(40) {
                0
            } else if rng.chance(90) {
                rng.rndn(16) as u8
            } else {
                rng.rnd() as u8
            };
            let echo = if fam == 4 {
                ty == 0 || ty == 8
            } else {
                ty == 128 || ty == 129
            };
            let err = if fam == 4 {
                ty == 3 || ty == 11 || ty == 12 || ty == 4 || ty == 5
            } else {
                (1..=4).contains(&ty)
            };
            w.w8(u32::from(ty));
            w.w8(u32::from(code));
            w.w16(0);
            if echo {
                let a = rng.rnd();
                w.w16(a);
                let b = rng.rnd();
                w.w16(b);
                let k = if rng.chance(5) {
                    rng.rndn(2000) as usize
                } else {
                    rng.rndn(64) as usize
                };
                w.wrand(rng, k);
            } else if err {
                let k = rng.rndn(100);
                let word = if k < 30 {
                    if fam == 6 {
                        rng.rndn(48)
                    } else {
                        rng.rndn(24) << 24
                    }
                } else if k < 65 {
                    pick_mtu_word(rng)
                } else if k < 90 {
                    rng.rnd() & 0xff000000
                } else {
                    rng.rnd()
                };
                w.w32(word);
                gen_embedded(rng, pools, w, fam == 6, depth);
            } else {
                let r = rng.rnd();
                w.w32(r);
                let k = rng.rndn(32) as usize;
                w.wrand(rng, k);
            }
        }
        17 => {
            let n = if rng.chance(5) {
                rng.rndn(1500) as usize
            } else {
                rng.rndn(100) as usize
            };
            let a = rng.rnd();
            w.w16(a);
            let b = rng.rnd();
            w.w16(b);
            let l = if good { 8 + n } else { rng.rnd() as usize };
            w.w16(l as u32);
            w.w16(0);
            w.wrand(rng, n);
        }
        6 => {
            let a = rng.rnd();
            w.w16(a);
            let b = rng.rnd();
            w.w16(b);
            let c = rng.rnd();
            w.w32(c);
            let d = rng.rnd();
            w.w32(d);
            w.w8(u32::from(if good { 0x50 } else { rng.rnd() as u8 }));
            let r = rng.rnd();
            w.w8(r);
            let e = rng.rnd();
            w.w16(e);
            w.w16(0);
            let f = rng.rnd();
            w.w16(f);
            let k = rng.rndn(60) as usize;
            w.wrand(rng, k);
        }
        _ => {
            let k = rng.rndn(64) as usize;
            w.wrand(rng, k);
            return;
        }
    }

    // checksum: valid (mostly), zero (UDP, 10%), or random
    let len = w.n - off;
    let coff = if proto == 17 {
        6
    } else if proto == 6 {
        16
    } else {
        2
    };
    if len < coff + 2 {
        return;
    }
    let mut c: u16;
    if proto == 1 {
        c = csum_fin(csum_add(0, &w.b[off..off + len]));
    } else {
        let mut s = csum_add(0, &src[..alen]);
        s = csum_add(s, &dst[..alen]);
        let lb = (len as u32).to_be_bytes();
        s = csum_add(s, &[lb[2], lb[3]]);
        s += u32::from(proto);
        s = csum_add(s, &w.b[off..off + len]);
        c = csum_fin(s);
        if proto == 17 && c == 0 {
            // A computed checksum of zero is transmitted as all ones
            c = 0xffff;
        }
    }
    let c = if proto == 17 && rng.chance(12) {
        0
    } else if !rng.chance(92) {
        rng.rnd() as u16
    } else {
        c
    };
    set16(w.b, off + coff, c);
}

fn gen_ip4(rng: &mut Rng, pools: &Pools, out: &mut [u8], depth: u32) -> usize {
    const TTL: [u32; 6] = [0, 1, 2, 64, 255, 3];
    const FO: [u32; 8] = [
        0x4000,
        0x4000,
        0,
        0,
        0x2000,
        0x2000 | 0x0010,
        0x0020,
        0x4000 | 0x0001,
    ];
    let proto: u8 = if rng.chance(90) {
        if rng.chance(40) {
            1
        } else if rng.chance(55) {
            17
        } else if rng.chance(50) {
            6
        } else {
            58
        }
    } else {
        rng.rnd() as u8
    };
    let ihl: u8 = if rng.chance(90) {
        5
    } else {
        rng.rndn(16) as u8
    };
    let mut src_buf = [0u8; 4];
    let mut dst_buf = [0u8; 4];
    let src = pick4(rng, pools, &mut src_buf).to_owned();
    let dst = pick4(rng, pools, &mut dst_buf).to_owned();
    let hlen = (u32::from(ihl.max(5))) * 4;
    let mut w = W { b: out, n: 0 };

    w.w8(((if rng.chance(96) { 4 } else { rng.rndn(16) }) << 4) | u32::from(ihl));
    let r = rng.rnd();
    w.w8(r);
    w.w16(0);
    let id = rng.rnd();
    w.w16(id);
    let off = if rng.chance(85) {
        *rng.pick(&FO)
    } else {
        rng.rnd()
    };
    w.w16(off);
    let ttl = if rng.chance(85) {
        *rng.pick(&TTL)
    } else {
        rng.rnd()
    };
    w.w8(ttl);
    w.w8(u32::from(proto));
    w.w16(0);
    w.wcopy(&src);
    w.wcopy(&dst);
    w.wrand(rng, hlen as usize - 20);
    gen_l4(rng, pools, &mut w, 4, proto, &src, &dst, depth);

    let total = w.n;
    if rng.chance(90) {
        set16(w.b, 2, total as u16);
    } else {
        const T: [u16; 7] = [0, 1, 19, 20, 0, 0, 0xffff];
        // placeholders for total+1 / total-1 filled below
        let mut tt = T;
        tt[4] = (total as u16).wrapping_add(1);
        tt[5] = (total as u16).wrapping_sub(1);
        let v = if rng.chance(80) {
            *rng.pick(&tt)
        } else {
            rng.rnd() as u16
        };
        set16(w.b, 2, v);
    }
    let hbytes = hlen.min(total as u32) as usize;
    let mut c = csum_fin(csum_add(0, &w.b[..hbytes]));
    if !rng.chance(93) {
        c = rng.rnd() as u16;
    }
    set16(w.b, 10, c);
    total
}

fn gen_ip6(rng: &mut Rng, pools: &Pools, out: &mut [u8], depth: u32) -> usize {
    const EXT_T: [u32; 7] = [0, 43, 60, 44, 44, 51, 135];
    const HL: [u32; 6] = [0, 1, 255, 64, 2, 3];
    let proto: u8 = if rng.chance(90) {
        if rng.chance(40) {
            58
        } else if rng.chance(55) {
            17
        } else if rng.chance(50) {
            6
        } else {
            1
        }
    } else {
        rng.rnd() as u8
    };
    let next = if rng.chance(70) {
        0usize
    } else {
        1 + rng.rndn(4) as usize
    };
    let mut chain = [0u8; 5];
    let mut src_buf = [0u8; 16];
    let mut dst_buf = [0u8; 16];
    let src = pick6(rng, pools, &mut src_buf).to_owned();
    let dst = pick6(rng, pools, &mut dst_buf).to_owned();
    for c in chain.iter_mut().take(next) {
        *c = if rng.chance(92) {
            *rng.pick(&EXT_T) as u8
        } else {
            rng.rnd() as u8
        };
    }
    let mut w = W { b: out, n: 0 };
    let ver = if rng.chance(97) { 6u32 } else { rng.rndn(16) };
    let fl = rng.rnd() & 0x0fffffff;
    w.w32((ver << 28) | fl);
    w.w16(0);
    w.w8(u32::from(if next != 0 { chain[0] } else { proto }));
    let hl = if rng.chance(85) {
        *rng.pick(&HL)
    } else {
        rng.rnd()
    };
    w.w8(hl);
    w.wcopy(&src);
    w.wcopy(&dst);
    for i in 0..next {
        let nh = if i + 1 < next { chain[i + 1] } else { proto };
        w.w8(u32::from(nh));
        if chain[i] == 44 {
            const FO: [u32; 8] = [
                0x0000, 0x0001, 0x0009, 0x0008, 0x1000, 0xfff8, 0xfff9, 0x0003,
            ];
            w.w8(u32::from(if rng.chance(95) { 0 } else { rng.rnd() as u8 }));
            let o = if rng.chance(85) {
                *rng.pick(&FO)
            } else {
                rng.rnd()
            };
            w.w16(o);
            let id = rng.rnd();
            w.w32(id);
        } else {
            let l = if rng.chance(85) {
                rng.rndn(3) as u8
            } else {
                rng.rnd() as u8
            };
            w.w8(u32::from(l));
            let pad = if u32::from(l) > 3 && rng.chance(80) {
                3
            } else {
                u32::from(l)
            };
            w.wrand(rng, 6 + 8 * pad as usize);
        }
    }
    gen_l4(rng, pools, &mut w, 6, proto, &src, &dst, depth);

    let total = w.n;
    if rng.chance(90) {
        set16(w.b, 4, (total.wrapping_sub(40)) as u16);
    } else {
        const T: [u16; 7] = [0, 1, 8, 40, 0, 0, 0xffff];
        let mut tt = T;
        tt[4] = total as u16;
        tt[5] = (total as u16).wrapping_sub(39);
        let v = if rng.chance(80) {
            *rng.pick(&tt)
        } else {
            rng.rnd() as u16
        };
        set16(w.b, 4, v);
    }
    total
}

/// Byte-level mutation after generation (unit_nat64.c mutate()).
fn mutate(rng: &mut Rng, b: &mut [u8], n: usize, cap: usize) -> usize {
    let mut n = n;
    let special: [u8; 8] = [0x00, 0xff, 0x7f, 0x80, 0x01, 0x40, 0x45, 0x60];
    const CUT: [usize; 22] = [
        0, 1, 2, 3, 4, 7, 8, 9, 19, 20, 21, 27, 28, 29, 39, 40, 41, 47, 48, 49, 59, 60,
    ];
    let mut k = 1 + rng.rndn(4);
    while k > 0 {
        k -= 1;
        match rng.rndn(5) {
            0 => {
                if n != 0 {
                    let i = rng.rndn(n as u32) as usize;
                    b[i] ^= 1u8 << rng.rndn(8);
                }
            }
            1 => {
                if n != 0 {
                    let i = rng.rndn(n as u32) as usize;
                    b[i] = *rng.pick(&special);
                }
            }
            2 => {
                if n != 0 {
                    let c = if rng.chance(70) {
                        *rng.pick(&CUT)
                    } else {
                        rng.rndn(n as u32 + 1) as usize
                    };
                    if c < n {
                        n = c;
                    }
                }
            }
            3 => {
                let mut a = rng.rndn(40);
                while a > 0 && n < cap {
                    a -= 1;
                    let r = rng.rnd();
                    b[n] = r as u8;
                    n += 1;
                }
            }
            4 => {
                if n > 1 {
                    let i = rng.rndn(n as u32) as usize;
                    let j = rng.rndn(n as u32) as usize;
                    b.swap(i, j);
                }
            }
            _ => unreachable!(),
        }
    }
    n
}

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

struct Harness {
    cfg: Config,
    map: AddrMap,
    now: i64,
    ident: u32,
    out_pkts: Cell<u32>,
    /// Input packet index, used for dump grouping (marker records).
    in_idx: u32,
}

/// Parse + validate a conf string and build the runtime state, mirroring
/// `setup_scenario` (config_init + config_read + config_validate +
/// create_cache + gcfg.mtu).
fn setup_scenario(sc: &Scenario) -> Harness {
    use std::sync::atomic::AtomicU32;
    static SEQ: AtomicU32 = AtomicU32::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let mut path = std::env::temp_dir();
    path.push(format!("nat64_test_{}_{n}.conf", std::process::id()));
    std::fs::write(&path, &sc.conf).expect("write conf");
    let cfg = config_read(&path).expect("config_read");
    std::fs::remove_file(&path).ok();
    // The C test does setenv("STATE_DIRECTORY", "/tmp").
    let mut cfg = cfg
        .validate(Some("/tmp".to_string()))
        .expect("config_validate");
    // normally learned in tun_setup()
    cfg.mtu = sc.mtu;

    let pool = cfg.dynamic_pool.take().map(|p| {
        let id = cfg
            .maps
            .map4
            .iter()
            .find(|s| s.map4.map_type == MapType::DynamicPool)
            .map(|s| s.id)
            .expect("pool prefix in map4 list");
        DynamicPool::new(p.map4, id)
    });
    let cache = (cfg.cache_size != 0).then(|| Cache::new(cfg.cache_size));
    let map = AddrMap {
        store: cfg.maps.clone(),
        cache,
        pool,
        wkpf_strict: cfg.wkpf_strict,
        dyn_logging: false,
        dyn_min_lease: cfg.dyn_min_lease,
        dyn_max_lease: cfg.dyn_max_lease,
        max_commit_delay: cfg.max_commit_delay,
        data_dir: cfg.data_dir.clone(),
    };
    Harness {
        cfg,
        map,
        now: 1_000_000_000,
        ident: 0xb00b,
        out_pkts: Cell::new(0),
        in_idx: 0,
    }
}

enum OutMode<'a> {
    /// Sanity check every emitted datagram (the C test's socketpair mode).
    Check,
    /// Append `u32 len + bytes` records to a dump file (differential mode).
    Dump(&'a mut std::fs::File),
}

struct Sink<'a> {
    fail: bool,
    count: &'a Cell<u32>,
    mode: OutMode<'a>,
}

impl PacketSink for Sink<'_> {
    fn send(&mut self, bufs: &[&[u8]]) -> std::io::Result<()> {
        if self.fail {
            // simulates gcfg.tun_fd == -1
            return Err(std::io::Error::from_raw_os_error(libc_ebadf()));
        }
        let total: Vec<u8> = bufs.concat();
        self.count.set(self.count.get() + 1);
        match &mut self.mode {
            OutMode::Check => check_output(&total),
            OutMode::Dump(f) => {
                f.write_all(&(total.len() as u32).to_le_bytes())?;
                f.write_all(&total)?;
            }
        }
        Ok(())
    }
}

fn libc_ebadf() -> i32 {
    9 // EBADF on Linux
}

impl Harness {
    /// Port of `run_packet`: feed one packet through the real entry points.
    fn run_packet(&mut self, ver: u8, pkt: &[u8], fail: bool, mode: OutMode) {
        let mut len = pkt.len();
        if len > 65535 {
            len = 65535;
        }

        let count = &self.out_pkts;
        let mut nat = tayga_rs::nat64::Nat64::new(&self.cfg, &mut self.map, self.now);
        nat.ident = self.ident;

        let mut sink = Sink { fail, count, mode };
        let mut p = Pkt::new(pkt[..len].to_vec());
        if ver == 4 {
            nat.handle_ip4(&mut p, &mut sink);
        } else {
            nat.handle_ip6(&mut p, &mut sink);
        }
        self.ident = nat.ident;
    }
}

// ---------------------------------------------------------------------------
// Directed edge vectors + fuzz loop
// ---------------------------------------------------------------------------

/// What to do with each generated packet: run it through the translator
/// with output checking ([`RunMode::Check`]), record it into a corpus file
/// for the C differential harness, or replay-and-dump.
enum RunMode<'a> {
    Check,
    Corpus(&'a mut std::fs::File),
    Dump(&'a mut std::fs::File),
}

/// Run or record one packet, depending on the mode.
fn emit_one(h: &mut Harness, ver: u8, pkt: &[u8], scen: u16, mode: &mut RunMode, fail: bool) {
    match mode {
        RunMode::Check => h.run_packet(ver, pkt, fail, OutMode::Check),
        RunMode::Corpus(f) => write_corpus_record(f, ver, scen, h.now, fail, pkt),
        RunMode::Dump(f) => {
            f.write_all(&0xffffffffu32.to_le_bytes()).unwrap();
            f.write_all(&h.in_idx.to_le_bytes()).unwrap();
            h.in_idx += 1;
            h.run_packet(ver, pkt, fail, OutMode::Dump(f));
        }
    }
}

/// A few hand-written edge vectors (always run, in addition to fuzzing).
fn directed(h: &mut Harness, scen: u16, mode: &mut RunMode) {
    let mut z = [0u8; 80];
    for n in 0..=z.len() {
        emit_one(h, 4, &z[..n], scen, mode, false);
        emit_one(h, 6, &z[..n], scen, mode, false);
    }
    z[0] = 0x45;
    for n in 0..=z.len() {
        emit_one(h, 4, &z[..n], scen, mode, false);
    }
    z[0] = 0x60;
    for n in 0..=z.len() {
        emit_one(h, 6, &z[..n], scen, mode, false);
    }
}

/// Corpus record: ver(u8) fail(u8) scen(u16 LE) now(i64 LE) len(u32 LE) bytes.
fn write_corpus_record(
    f: &mut std::fs::File,
    ver: u8,
    scen: u16,
    now: i64,
    fail: bool,
    pkt: &[u8],
) {
    let _ = f.write_all(&[ver, u32::from(fail) as u8]);
    let _ = f.write_all(&scen.to_le_bytes());
    let _ = f.write_all(&now.to_le_bytes());
    let _ = f.write_all(&(pkt.len() as u32).to_le_bytes());
    let _ = f.write_all(pkt);
}

fn fuzz(
    h: &mut Harness,
    pools: &Pools,
    sc: usize,
    seed: u64,
    iters: u64,
    scen: u16,
    mode: &mut RunMode,
) {
    let mut rng = Rng(1);
    let mut gb = vec![0u8; 70000];
    for it in 0..iters {
        let ver: u8 = if it & 1 == 1 { 6 } else { 4 };
        rng.reseed(seed + sc as u64 * 1000003 + it);
        let mut n = if ver == 4 {
            gen_ip4(&mut rng, pools, &mut gb[..65535], 0)
        } else {
            gen_ip6(&mut rng, pools, &mut gb[..65535], 0)
        };
        if rng.chance(35) {
            n = mutate(&mut rng, &mut gb, n, 65535);
        }
        if rng.chance(2) {
            n = rng.rndn(65536) as usize;
            let fill = n.min(65535);
            for b in gb.iter_mut().take(fill) {
                *b = rng.rnd() as u8;
            }
            if n > 65535 {
                n = 65535;
            }
        }
        let fail = rng.chance(3); // exercise writev() error paths
        if it % 8 == 0 {
            if rng.rndn(3) != 0 {
                h.now += 1;
            } else {
                h.now += i64::from(rng.rndn(300));
            }
        }
        let pkt = gb[..n].to_vec();
        emit_one(h, ver, &pkt, scen, mode, fail);
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// The main self-contained test: run every scenario's directed vectors and
/// fuzz corpus through the translator, checking every emitted datagram.
#[test]
fn nat64_fuzz_scenarios() {
    init_logger();
    let seed: u64 = std::env::var("TAYGA_NAT64_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(12345);
    let iters: u64 = std::env::var("TAYGA_NAT64_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2000);

    let scenarios = scenarios();
    let mut ident = 0xb00b;
    let mut rng = Rng(1);
    for (s, sc) in scenarios.iter().enumerate() {
        let mut h = setup_scenario(sc);
        h.ident = ident;
        let pools = build_pools(&mut h, &mut rng);
        h.out_pkts.set(0);
        LOG_COUNT.store(0, Ordering::Relaxed);
        directed(&mut h, s as u16, &mut RunMode::Check);
        fuzz(
            &mut h,
            &pools,
            s,
            seed,
            iters,
            s as u16,
            &mut RunMode::Check,
        );
        ident = h.ident;

        assert!(
            u64::from(h.out_pkts.get()) > iters / 10,
            "scenario {}: fuzzer produced translated/ICMP output ({} packets)",
            s,
            h.out_pkts.get()
        );
        if sc.conf.contains("log drop") {
            assert!(logged() > 0, "scenario {}: logging path reached", s);
        }
    }
}

/// Generate the fuzz corpus for the C differential harness (`cdiff/`).
#[test]
#[ignore]
fn gen_corpus() {
    let out = std::env::var("TAYGA_CORPUS_OUT").expect("TAYGA_CORPUS_OUT");
    let seed: u64 = std::env::var("TAYGA_NAT64_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(12345);
    let iters: u64 = std::env::var("TAYGA_NAT64_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2000);

    let scenarios = scenarios();
    let mut ident = 0xb00b;
    let mut rng = Rng(1);
    let mut f = std::fs::File::create(&out).expect("create corpus");
    for (s, sc) in scenarios.iter().enumerate() {
        let mut h = setup_scenario(sc);
        h.ident = ident;
        let pools = build_pools(&mut h, &mut rng);
        directed(&mut h, s as u16, &mut RunMode::Corpus(&mut f));
        fuzz(
            &mut h,
            &pools,
            s,
            seed,
            iters,
            s as u16,
            &mut RunMode::Corpus(&mut f),
        );
        ident = h.ident;
    }
}

/// Replay a corpus (as generated by `gen_corpus`) and dump every emitted
/// datagram for byte-comparison against the C harness.
#[test]
#[ignore]
fn replay_corpus() {
    init_logger();
    let inp = std::env::var("TAYGA_CORPUS_IN").expect("TAYGA_CORPUS_IN");
    let out = std::env::var("TAYGA_DUMP_OUT").expect("TAYGA_DUMP_OUT");
    let corpus = std::fs::read(&inp).expect("read corpus");
    let scenarios = scenarios();

    let mut off = 0usize;
    let mut in_idx: u32 = 0;
    let mut cur_scen: Option<usize> = None;
    let mut h: Option<Harness> = None;
    let mut ident = 0xb00b;
    let mut f = std::fs::File::create(&out).expect("create dump");

    let rd_u16 = |c: &[u8], o: usize| u16::from_le_bytes([c[o], c[o + 1]]);
    let rd_i64 = |c: &[u8], o: usize| i64::from_le_bytes(c[o..o + 8].try_into().unwrap());
    let rd_u32 = |c: &[u8], o: usize| u32::from_le_bytes(c[o..o + 4].try_into().unwrap());

    while off + 16 <= corpus.len() {
        let ver = corpus[off];
        let fail = corpus[off + 1] != 0;
        let scen = rd_u16(&corpus, off + 2) as usize;
        let now = rd_i64(&corpus, off + 4);
        let len = rd_u32(&corpus, off + 12) as usize;
        off += 16;
        assert!(off + len <= corpus.len(), "truncated corpus record");
        let pkt = &corpus[off..off + len];
        off += len;

        if cur_scen != Some(scen) {
            if let Some(prev) = h.take() {
                ident = prev.ident;
            }
            h = Some(setup_scenario(&scenarios[scen]));
            h.as_mut().unwrap().ident = ident;
            cur_scen = Some(scen);
        }
        let hh = h.as_mut().unwrap();
        hh.now = now;
        hh.in_idx = in_idx;
        emit_one(hh, ver, pkt, scen as u16, &mut RunMode::Dump(&mut f), fail);
        ident = hh.ident;
        in_idx += 1;
    }
}
