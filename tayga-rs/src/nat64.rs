//! `nat64.c` port -- the RFC 7915 IPv4/IPv6 translation core.
//!
//! The C operates on `struct pkt`, a set of raw pointers into the receive
//! buffer, and mutates the packet in place (checksum adjustments, ICMP type
//! rewrites) before emitting output through `writev(gcfg.tun_fd, ...)`.
//! The port keeps the same structure but tracks positions as byte offsets
//! into an owned buffer ([`Pkt`]), and emits output through the [`PacketSink`]
//! trait so the fuzzer can capture datagrams without a tun device.
//!
//! ## Checksum domain note
//!
//! The C checksum helpers read packet bytes through native-order words and
//! store results back with plain stores, so all the checksum algebra lives in
//! the *native byte order* domain (little-endian on the reference build),
//! while header logic (`ntohs`/`htons` accesses) lives in the network-order
//! domain.  The two are related by a byte swap, and every function below
//! reproduces the exact arithmetic of its C counterpart -- including the
//! swapped domain -- so emitted bytes match the C reference build exactly.
//! Header fields are stored in [`Pkt`] buffers as network-order bytes and
//! accessed through the header structs below; fields that participate in
//! checksum algebra have `*_native` accessors that perform the swap.

// The C builds its output headers field-by-field on a zeroed struct and
// selects byte shifts with BIG_LITTLE(); the port mirrors both verbatim.
#![allow(clippy::field_reassign_with_default, clippy::identity_op)]

use std::net::{Ipv4Addr, Ipv6Addr};

use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

use crate::addrmap::{validate_ip4_addr, validate_ip6_addr, AddrMap};
use crate::log::{opt, LOG_INFO, LOG_NOTICE, LOG_WARNING};
use crate::slog;
use crate::types::{Config, TResult, TranslateError, UdpCksumMode, MTU_ADJ, MTU_MIN};

// ---------------------------------------------------------------------------
// Protocol constants (netinet/ip.h, netinet/icmp6.h, netinet/ip6.h)
// ---------------------------------------------------------------------------

pub const IPPROTO_HOPOPTS: u8 = 0;
pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
pub const IPPROTO_ROUTING: u8 = 43;
pub const IPPROTO_FRAGMENT: u8 = 44;
pub const IPPROTO_ICMPV6: u8 = 58;
pub const IPPROTO_DSTOPTS: u8 = 60;

/// `ETH_P_IP` / `ETH_P_IPV6` (linux/if_ether.h).
pub const ETH_P_IP: u16 = 0x0800;
pub const ETH_P_IPV6: u16 = 0x86DD;

pub const IPVERSION: u8 = 4;
pub const IPDEFTTL: u8 = 64;
/// `IP_MSS` (netinet/ip.h).
pub const IP_MSS: u32 = 576;
/// `IP_MAXPACKET` (netinet/ip.h).
pub const IP_MAXPACKET: u32 = 65535;
/// `IP_DF` -- don't fragment (wire value).
pub const IP_DF: u16 = 0x4000;
/// `IP_MF` -- more fragments (wire value).
pub const IP_MF: u16 = 0x2000;
/// `IP_OFFMASK` (wire value).
pub const IP_OFFMASK: u16 = 0x1fff;

pub const IP6F_OFF_MASK: u16 = 0xfff8;
pub const IP6F_MORE_FRAG: u16 = 0x0001;

/// `IPV6_VERSION` / `IPV6_VERSION_MASK` (tayga.h; missing from musl).
pub const IPV6_VERSION: u8 = 0x60;
pub const IPV6_VERSION_MASK: u8 = 0xf0;

// ICMPv4 types/codes (netinet/ip_icmp.h)
pub const ICMP_ECHOREPLY: u8 = 0;
pub const ICMP_UNREACH: u8 = 3;
pub const ICMP_UNREACH_NET: u8 = 0;
pub const ICMP_UNREACH_HOST: u8 = 1;
pub const ICMP_UNREACH_PROTOCOL: u8 = 2;
pub const ICMP_UNREACH_PORT: u8 = 3;
pub const ICMP_UNREACH_NEEDFRAG: u8 = 4;
pub const ICMP_UNREACH_SRCFAIL: u8 = 5;
pub const ICMP_UNREACH_NET_UNKNOWN: u8 = 6;
pub const ICMP_UNREACH_HOST_UNKNOWN: u8 = 7;
pub const ICMP_UNREACH_ISOLATED: u8 = 8;
pub const ICMP_UNREACH_NET_PROHIB: u8 = 9;
pub const ICMP_UNREACH_HOST_PROHIB: u8 = 10;
pub const ICMP_UNREACH_TOSNET: u8 = 11;
pub const ICMP_UNREACH_TOSHOST: u8 = 12;
pub const ICMP_UNREACH_FILTER_PROHIB: u8 = 13;
pub const ICMP_UNREACH_PRECEDENCE_CUTOFF: u8 = 15;
pub const ICMP_ECHO: u8 = 8;
pub const ICMP_TIMXCEED: u8 = 11;
pub const ICMP_TIMXCEED_INTRANS: u8 = 0;
pub const ICMP_PARAMPROB: u8 = 12;
/// `ICMP_PARAMPROB_ERRATPTR` (tayga.h; missing from some headers).
pub const ICMP_PARAMPROB_ERRATPTR: u8 = 0;

// ICMPv6 types/codes (netinet/icmp6.h)
pub const ICMP6_DST_UNREACH: u8 = 1;
pub const ICMP6_DST_UNREACH_NOROUTE: u8 = 0;
pub const ICMP6_DST_UNREACH_ADMIN: u8 = 1;
pub const ICMP6_DST_UNREACH_BEYONDSCOPE: u8 = 2;
pub const ICMP6_DST_UNREACH_ADDR: u8 = 3;
pub const ICMP6_DST_UNREACH_NOPORT: u8 = 4;
pub const ICMP6_DST_UNREACH_POLICY: u8 = 5;
pub const ICMP6_PACKET_TOO_BIG: u8 = 2;
pub const ICMP6_TIME_EXCEEDED: u8 = 3;
pub const ICMP6_TIME_EXCEED_TRANSIT: u8 = 0;
pub const ICMP6_PARAM_PROB: u8 = 4;
pub const ICMP6_PARAMPROB_HEADER: u8 = 0;
pub const ICMP6_PARAMPROB_NEXTHEADER: u8 = 1;
pub const ICMP6_ECHO_REQUEST: u8 = 128;
pub const ICMP6_ECHO_REPLY: u8 = 129;

// IP options (netinet/ip.h)
pub const IPOPT_EOL: u8 = 0;
pub const IPOPT_NOP: u8 = 1;
pub const IPOPT_LSRR: u8 = 131;
pub const IPOPT_SSRR: u8 = 137;

/// Size of the tun_pi frame header (Linux: two u16 fields).
pub const TUN_PI_LEN: usize = 4;

// ---------------------------------------------------------------------------
// Wire header structs
// ---------------------------------------------------------------------------

/// `struct ip` (RFC 791), stored as network-order bytes.  20 bytes.
#[derive(Copy, Clone, Debug, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct Ip4Hdr {
    /// version (high nibble) / IHL (low nibble)
    pub vhl: u8,
    pub tos: u8,
    /// total length
    pub len: [u8; 2],
    /// identification
    pub id: [u8; 2],
    /// flags + fragment offset
    pub off: [u8; 2],
    pub ttl: u8,
    pub proto: u8,
    pub sum: [u8; 2],
    pub src: [u8; 4],
    pub dst: [u8; 4],
}
const _: () = assert!(size_of::<Ip4Hdr>() == 20);

impl Ip4Hdr {
    pub fn version(&self) -> u8 {
        self.vhl >> 4
    }
    pub fn ihl(&self) -> u8 {
        self.vhl & 0xf
    }
    pub fn tot_len(&self) -> u16 {
        u16::from_be_bytes(self.len)
    }
    pub fn set_tot_len(&mut self, v: u16) {
        self.len = v.to_be_bytes();
    }
    /// `ip_off` as a host-order number (what `ntohs()` yields in the C).
    pub fn frag_off(&self) -> u16 {
        u16::from_be_bytes(self.off)
    }
    pub fn set_frag_off(&mut self, v: u16) {
        self.off = v.to_be_bytes();
    }
    pub fn src_addr(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.src)
    }
    pub fn dst_addr(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.dst)
    }
    /// Checksum field read in the C's native domain.
    pub fn sum_native(&self) -> u16 {
        u16::from_le_bytes(self.sum)
    }
    pub fn set_sum_native(&mut self, v: u16) {
        self.sum = v.to_le_bytes();
    }
    /// Identification field stored raw (native store in the C).
    pub fn id_native(&self) -> u16 {
        u16::from_le_bytes(self.id)
    }
    pub fn set_id_native(&mut self, v: u16) {
        self.id = v.to_le_bytes();
    }
}

/// `struct ip6_hdr` (RFC 2460), stored as network-order bytes.  40 bytes.
#[derive(Copy, Clone, Debug, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct Ip6Hdr {
    /// version / traffic class / flow label as one 32-bit wire word
    pub flow: [u8; 4],
    pub plen: [u8; 2],
    pub nxt: u8,
    pub hlim: u8,
    pub src: [u8; 16],
    pub dst: [u8; 16],
}
const _: () = assert!(size_of::<Ip6Hdr>() == 40);

impl Ip6Hdr {
    pub fn set_flow(&mut self, v: u32) {
        self.flow = v.to_be_bytes();
    }
    /// `ntohl(ip6_flow)`
    pub fn flow_host(&self) -> u32 {
        u32::from_be_bytes(self.flow)
    }
    pub fn plen_host(&self) -> u16 {
        u16::from_be_bytes(self.plen)
    }
    pub fn set_plen(&mut self, v: u16) {
        self.plen = v.to_be_bytes();
    }
    pub fn src_addr(&self) -> Ipv6Addr {
        Ipv6Addr::from(self.src)
    }
    pub fn dst_addr(&self) -> Ipv6Addr {
        Ipv6Addr::from(self.dst)
    }
}

/// `struct ip6_frag` (RFC 2460 §4.5).  8 bytes.
#[derive(Copy, Clone, Debug, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct Ip6Frag {
    pub nxt: u8,
    pub res: u8,
    /// offset (13 bits) / reserved (2) / M flag (1), wire order
    pub offlg: [u8; 2],
    pub ident: [u8; 4],
}
const _: () = assert!(size_of::<Ip6Frag>() == 8);

impl Ip6Frag {
    /// `ip6f_offlg` as a host-order number (`ntohs()` in the C).
    pub fn offlg_host(&self) -> u16 {
        u16::from_be_bytes(self.offlg)
    }
    pub fn set_offlg_host(&mut self, v: u16) {
        self.offlg = v.to_be_bytes();
    }
    /// `ntohl(ip6f_ident)`
    pub fn ident_host(&self) -> u32 {
        u32::from_be_bytes(self.ident)
    }
}

/// `struct icmp6_hdr` -- the shared 8-byte ICMP header used for both
/// ICMPv4 and ICMPv6 in the C.  Stored as network-order bytes.
#[derive(Copy, Clone, Debug, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct Icmp6Hdr {
    pub typ: u8,
    pub code: u8,
    pub cksum: [u8; 2],
    /// `icmp6_data8[0..4]` / `icmp6_data16[0..2]` / `icmp6_data32[0]`
    pub rest: [u8; 4],
}
const _: () = assert!(size_of::<Icmp6Hdr>() == 8);

impl Icmp6Hdr {
    pub fn data8(&self, i: usize) -> u8 {
        self.rest[i]
    }
    /// `icmp6_data16[i]` as a host-order number.
    pub fn data16(&self, i: usize) -> u16 {
        u16::from_be_bytes(self.rest[i * 2..i * 2 + 2].try_into().unwrap())
    }
    /// `icmp6_data32[0]` as a host-order number (`ntohl()` in the C).
    pub fn data32_host(&self) -> u32 {
        u32::from_be_bytes(self.rest)
    }
    pub fn set_data32_host(&mut self, v: u32) {
        self.rest = v.to_be_bytes();
    }
    pub fn cksum_native(&self) -> u16 {
        u16::from_le_bytes(self.cksum)
    }
    pub fn set_cksum_native(&mut self, v: u16) {
        self.cksum = v.to_le_bytes();
    }
}

/// Build the 4-byte tun_pi frame header (`TUN_SET_PROTO`): flags = 0,
/// proto = htons(af).
pub fn tun_pi(af: u16) -> [u8; TUN_PI_LEN] {
    [0, 0, (af >> 8) as u8, (af & 0xff) as u8]
}

// ---------------------------------------------------------------------------
// Checksums
// ---------------------------------------------------------------------------

/// Port of `ip_checksum` (nat64.c).
///
/// The C reads native u16 words; the port sums little-endian words to stay in
/// the same (byte-swapped) domain as the reference build.  The trailing odd
/// byte is added unshifted (`<< BIG_LITTLE(8, 0)`).
pub fn ip_checksum(buf: &[u8]) -> u16 {
    let mut sum: u32 = 0xffff;
    let mut i = 0;
    while buf.len() - i > 1 {
        sum += u16::from_le_bytes([buf[i], buf[i + 1]]) as u32;
        i += 2;
    }
    if buf.len() - i == 1 {
        sum += buf[i] as u32;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Port of `ones_add` (nat64.c): ones-complement addition in the native
/// checksum domain.
pub fn ones_add(a: u16, b: u16) -> u16 {
    let sum = (!a) as u32 + (!b) as u32;
    !(((sum & 0xffff) + (sum >> 16)) as u16)
}

/// Port of `ip4_checksum` (nat64.c): the IPv4 pseudo-header checksum.
pub fn ip4_checksum(ip4: &Ip4Hdr, data_len: u32, proto: u8) -> u16 {
    let mut sum: u32 = 0;
    let src = u32::from_le_bytes(ip4.src);
    let dst = u32::from_le_bytes(ip4.dst);
    sum += (src & 0xffff) + (src >> 16);
    sum += (dst & 0xffff) + (dst >> 16);
    // `sum += htonl(data_len) >> 16; sum += htonl(data_len) & 0xffff;`
    let hl = data_len.swap_bytes();
    sum += hl >> 16;
    sum += hl & 0xffff;
    sum += (proto as u16).swap_bytes() as u32;

    // Fold carries, cannot require more than two iterations
    if sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    if sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Port of `ip6_checksum` (nat64.c): the IPv6 pseudo-header checksum.
pub fn ip6_checksum(ip6: &Ip6Hdr, data_len: u32, proto: u8) -> u16 {
    let mut sum: u32 = 0;
    // 16 native u16 words over ip6_src + ip6_dst
    for pair in ip6
        .src
        .as_chunks::<2>()
        .0
        .iter()
        .chain(ip6.dst.as_chunks::<2>().0.iter())
    {
        sum += u16::from_le_bytes(*pair) as u32;
    }
    let hl = data_len.swap_bytes();
    sum += hl >> 16;
    sum += hl & 0xffff;
    sum += (proto as u16).swap_bytes() as u32;

    if sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    if sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Port of `convert_cksum` (nat64.c): the RFC 7915 checksum delta between the
/// IPv4 and IPv6 pseudo-headers.  Returns the folded sum *without* the final
/// complement (the callers apply `~` or use the value directly, exactly as
/// the C does).
pub fn convert_cksum(ip6: &Ip6Hdr, ip4: &Ip4Hdr) -> u16 {
    let mut sum: u64 = 0;
    sum += (!u32::from_le_bytes(ip4.src)) as u64;
    sum += (!u32::from_le_bytes(ip4.dst)) as u64;
    for word in ip6
        .src
        .as_chunks::<4>()
        .0
        .iter()
        .chain(ip6.dst.as_chunks::<4>().0.iter())
    {
        sum += u32::from_le_bytes(*word) as u64;
    }

    // Fold carry-arounds (exact fold structure from the C)
    if sum > 0xffffffff {
        sum = (sum & 0xffffffff) + (sum >> 32);
    }
    if sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    if sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// Estimates the most likely MTU of the link that the datagram in question
/// was too large to fit through, using the algorithm from RFC 1191.
/// Port of `est_mtu`.
pub fn est_mtu(too_big: u32) -> u32 {
    const TABLE: [u32; 11] = [
        65535, 32000, 17914, 8166, 4352, 2002, 1492, 1006, 508, 296, 0,
    ];
    for &t in TABLE.iter() {
        if t == 0 {
            break;
        }
        if too_big > t {
            return t;
        }
    }
    68
}

// ---------------------------------------------------------------------------
// Pkt: port of `struct pkt`
// ---------------------------------------------------------------------------

/// Port of `struct pkt`: a parsed view of one IP datagram.
///
/// The C keeps raw pointers into the receive buffer (`p->ip4`, `p->icmp`,
/// `p->data`, ...).  The port owns the datagram bytes and tracks the same
/// positions as offsets; a NULL pointer becomes `None`.
///
/// Invariant: `data_off + data_len as usize <= buf.len()` holds at all times.
#[derive(Debug, Clone)]
pub struct Pkt {
    /// The datagram: IP header at offset 0 (the tun_pi frame is stripped by
    /// the reader, as `tun_read` does).
    pub buf: Vec<u8>,
    /// `p->data`: the parse cursor; the payload once parsing is complete.
    pub data_off: usize,
    /// `p->data_len`.
    pub data_len: u32,
    /// `p->header_len` -- includes the v4 IP header, but only the v6
    /// extension headers (`inc IP hdr for v4 but excl IP hdr for v6`).
    pub header_len: u32,
    /// `p->data_proto`.
    pub data_proto: u8,
    /// `p->icmp`: byte offset of the shared ICMP header, if present.
    pub icmp_off: Option<usize>,
    /// `p->ip6_frag`: byte offset of the fragment header, if present.
    pub ip6_frag_off: Option<usize>,
}

impl Pkt {
    /// A fresh packet with `data` at the start of `buf`, exactly the way
    /// `tun_read` sets `struct pkt` up.
    pub fn new(buf: Vec<u8>) -> Pkt {
        let data_len = buf.len() as u32;
        Pkt {
            buf,
            data_off: 0,
            data_len,
            header_len: 0,
            data_proto: 0,
            icmp_off: None,
            ip6_frag_off: None,
        }
    }

    /// The IPv4 header (valid after `parse_ip4`; the header lives at the
    /// start of the buffer).
    pub fn ip4(&self) -> &Ip4Hdr {
        Ip4Hdr::ref_from_bytes(&self.buf[..20]).expect("v4 header in buffer")
    }

    /// The IPv6 header (valid after `parse_ip6`).
    pub fn ip6(&self) -> &Ip6Hdr {
        Ip6Hdr::ref_from_bytes(&self.buf[..40]).expect("v6 header in buffer")
    }

    /// The ICMP header, if present (`p->icmp`).
    pub fn icmp(&self) -> Option<&Icmp6Hdr> {
        Some(
            Icmp6Hdr::ref_from_bytes(&self.buf[self.icmp_off?..self.icmp_off? + 8])
                .expect("icmp header in buffer"),
        )
    }

    /// Mutable access to the ICMP header.
    pub fn icmp_mut(&mut self) -> Option<&mut Icmp6Hdr> {
        let off = self.icmp_off?;
        Some(Icmp6Hdr::mut_from_bytes(&mut self.buf[off..off + 8]).expect("icmp header in buffer"))
    }

    /// The ICMP type, when an ICMP header is present.
    pub fn icmp_type(&self) -> Option<u8> {
        self.icmp_off.map(|o| self.buf[o])
    }

    /// The fragment header, if present (`p->ip6_frag`).
    pub fn ip6_frag(&self) -> Option<&Ip6Frag> {
        let off = self.ip6_frag_off?;
        Some(Ip6Frag::ref_from_bytes(&self.buf[off..off + 8]).expect("frag header in buffer"))
    }

    /// The current payload bytes (`p->data[0..p->data_len]`).
    pub fn payload(&self) -> &[u8] {
        &self.buf[self.data_off..self.data_off + self.data_len as usize]
    }

    /// Mutable payload bytes.
    pub fn payload_mut(&mut self) -> &mut [u8] {
        let off = self.data_off;
        let end = off + self.data_len as usize;
        &mut self.buf[off..end]
    }
}

// ---------------------------------------------------------------------------
// Output sink
// ---------------------------------------------------------------------------

/// Output sink for translated packets, standing in for
/// `writev(gcfg.tun_fd, iov, n)`: the slices are concatenated and written as
/// one datagram to the tun device.
pub trait PacketSink {
    fn send(&mut self, bufs: &[&[u8]]) -> std::io::Result<()>;
}

// ---------------------------------------------------------------------------
// The translation core state, mirroring the parts of `gcfg` that `nat64.c`
// touches plus the mapping tables.
// ---------------------------------------------------------------------------
pub struct Nat64<'a> {
    /// Mapping tables / cache / dynamic pool (`map_ip4_to_ip6` et al.).
    pub maps: &'a mut AddrMap,
    /// The global `now`.
    pub now: i64,
    /// `gcfg.mtu`.
    pub mtu: u16,
    /// `gcfg.ipv6_offlink_mtu` (uint32_t in the C; validated >= MTU_MIN).
    pub ipv6_offlink_mtu: u32,
    /// `gcfg.local_addr4`.
    pub local_addr4: Ipv4Addr,
    /// `gcfg.local_addr6`.
    pub local_addr6: Ipv6Addr,
    /// `gcfg.udp_cksum_mode`.
    pub udp_cksum_mode: UdpCksumMode,
    /// `gcfg.log_opts`.
    pub log_opts: u32,
    /// The 6to4 identification generator (`static uint32_t ident` inside
    /// `xlate_header_6to4`; shared by every translation, like the C's
    /// function-local static).  Public so a driver can carry the state
    /// across translator instances (the C's static outlives any single
    /// translation context).
    pub ident: u32,
}

impl<'a> Nat64<'a> {
    /// Build the translator from a validated [`Config`].
    pub fn new(cfg: &Config, maps: &'a mut AddrMap, now: i64) -> Nat64<'a> {
        Nat64 {
            maps,
            now,
            mtu: cfg.mtu,
            ipv6_offlink_mtu: cfg.ipv6_offlink_mtu.unwrap_or(MTU_MIN) as u32,
            local_addr4: cfg.local_addr4.expect("validated config has ipv4-addr"),
            local_addr6: cfg.local_addr6.expect("validated config has ipv6-addr"),
            udp_cksum_mode: cfg.udp_cksum_mode,
            log_opts: cfg.log_opts,
            ident: 0xb00b,
        }
    }

    // -- logging helpers ----------------------------------------------------

    /// Port of `log_pkt4`.
    fn log_pkt4(&self, err: u32, p: &Pkt, msg: &str) {
        let ty = if self.log_opts & err & opt::SELF != 0 {
            "SELF"
        } else if self.log_opts & err & opt::DROP != 0 {
            "DROP"
        } else if self.log_opts & err & opt::REJECT != 0 {
            "REJECT"
        } else if self.log_opts & err & opt::ICMP != 0 {
            "ICMP"
        } else {
            return;
        };
        let ip4 = p.ip4();
        let sev = if err & (opt::DROP | opt::REJECT) != 0 {
            LOG_NOTICE
        } else {
            LOG_INFO
        };
        slog!(
            sev,
            "{}: [v4] [{}]->[{}] ({} bytes) (proto {}) {}\n",
            ty,
            ip4.src_addr(),
            ip4.dst_addr(),
            p.header_len + p.data_len,
            p.data_proto,
            msg
        );
    }

    /// Port of `log_pkt6`.
    fn log_pkt6(&self, err: u32, p: &Pkt, msg: &str) {
        let ty = if self.log_opts & err & opt::SELF != 0 {
            "SELF"
        } else if self.log_opts & err & opt::DROP != 0 {
            "DROP"
        } else if self.log_opts & err & opt::REJECT != 0 {
            "REJECT"
        } else if self.log_opts & err & opt::ICMP != 0 {
            "ICMP"
        } else {
            return;
        };
        let ip6 = p.ip6();
        let sev = if err & (opt::DROP | opt::REJECT) != 0 {
            LOG_NOTICE
        } else {
            LOG_INFO
        };
        slog!(
            sev,
            "{}: [v6] [{}]->[{}] ({} bytes) (proto {}) {}\n",
            ty,
            ip6.src_addr(),
            ip6.dst_addr(),
            p.header_len + p.data_len,
            p.data_proto,
            msg
        );
    }

    // -- packet emission ----------------------------------------------------

    /// Concatenate the slices and hand them to the sink, logging a warning on
    /// failure exactly like the `if (writev(...) < 0) slog(LOG_WARNING, ...)`
    /// call sites.
    fn xmit(&self, bufs: &[&[u8]], out: &mut dyn PacketSink) {
        if let Err(e) = out.send(bufs) {
            slog!(LOG_WARNING, "error writing packet to tun device: {}\n", e);
        }
    }
}

// ---------------------------------------------------------------------------
// IPv4-side helpers (host_send_icmp4*, host_handle_icmp4, xlate_4to6_*)
// ---------------------------------------------------------------------------

impl Nat64<'_> {
    /// Port of `host_send_icmp4`: build an IPv4 + ICMP header pair around
    /// `data` and write it to the tun device.
    fn host_send_icmp4(
        &mut self,
        tos: u8,
        src: Ipv4Addr,
        dest: Ipv4Addr,
        icmp: &Icmp6Hdr,
        data: &[u8],
        out: &mut dyn PacketSink,
    ) {
        let mut ip4 = Ip4Hdr::default();
        ip4.vhl = (IPVERSION << 4) | (20 / 4);
        ip4.tos = tos;
        ip4.set_tot_len((20 + 8 + data.len()) as u16);
        ip4.set_frag_off(0);
        ip4.ttl = IPDEFTTL;
        ip4.proto = IPPROTO_ICMP;
        ip4.src = src.octets();
        ip4.dst = dest.octets();
        let sum = ip_checksum(ip4.as_bytes());
        ip4.set_sum_native(sum);

        let mut icmp = *icmp;
        icmp.set_cksum_native(0);
        let ck = ones_add(ip_checksum(data), ip_checksum(icmp.as_bytes()));
        icmp.set_cksum_native(ck);

        let pi = tun_pi(ETH_P_IP);
        if data.is_empty() {
            self.xmit(&[&pi, ip4.as_bytes(), icmp.as_bytes()], out);
        } else {
            self.xmit(&[&pi, ip4.as_bytes(), icmp.as_bytes(), data], out);
        }
    }

    /// Port of `host_send_icmp4_error`.
    fn host_send_icmp4_error(
        &mut self,
        typ: u8,
        code: u8,
        word: u32,
        orig: &Pkt,
        out: &mut dyn PacketSink,
    ) {
        // Don't send ICMP errors in response to ICMP messages other than
        // echo request
        if orig.data_proto == IPPROTO_ICMP && orig.icmp_type() != Some(ICMP_ECHO) {
            return;
        }

        // Don't send ICMP errors in response to non-first fragments
        // (RFC 1812 4.3.2.7)
        if orig.ip4().frag_off() & IP_OFFMASK != 0 {
            return;
        }

        let mut orig_len = orig.header_len + orig.data_len;
        if orig_len > IP_MSS - 20 - 8 {
            orig_len = IP_MSS - 20 - 8;
        }
        let mut icmp = Icmp6Hdr::default();
        icmp.typ = typ;
        icmp.code = code;
        icmp.set_data32_host(word);
        let data = &orig.buf[..orig_len as usize];
        self.host_send_icmp4(0, self.local_addr4, orig.ip4().src_addr(), &icmp, data, out);
    }

    /// Port of `host_handle_icmp4`: respond to echo requests addressed to us.
    fn host_handle_icmp4(&mut self, p: &mut Pkt, out: &mut dyn PacketSink) {
        let icmp = *p.icmp().expect("icmp header present");
        p.data_off += 8;
        p.data_len -= 8;

        match icmp.typ {
            ICMP_ECHO => {
                // p->icmp->icmp6_type = ICMP_ECHOREPLY
                p.buf[p.icmp_off.expect("icmp header present")] = ICMP_ECHOREPLY;
                self.log_pkt4(opt::SELF, p, "Echo Request");
                let mut reply = icmp;
                reply.typ = ICMP_ECHOREPLY;
                let ip4 = *p.ip4();
                self.host_send_icmp4(
                    ip4.tos,
                    ip4.dst_addr(),
                    ip4.src_addr(),
                    &reply,
                    p.payload(),
                    out,
                );
            }
            _ => {
                let msg = format!("ICMP Unknown Type {}", icmp.typ);
                self.log_pkt4(opt::SELF | opt::DROP, p, &msg);
            }
        }
    }

    /// Port of `xlate_header_4to6`.
    fn xlate_header_4to6(&self, p: &Pkt, payload_length: u32) -> Ip6Hdr {
        let ip4 = p.ip4();
        let mut ip6 = Ip6Hdr::default();
        ip6.set_flow((0x6 << 28) | ((ip4.tos as u32) << 20));
        ip6.set_plen(payload_length as u16);
        ip6.nxt = if p.data_proto == IPPROTO_ICMP {
            IPPROTO_ICMPV6
        } else {
            p.data_proto
        };
        ip6.hlim = ip4.ttl;
        ip6
    }

    /// Port of `calc_udp_checksum_4to6`.  The caller has checked that the UDP
    /// header is present.
    fn calc_udp_checksum_4to6(&mut self, p: &mut Pkt, ip6: &Ip6Hdr, em: bool) -> TResult<()> {
        let off = p.data_off;
        let len = u16::from_be_bytes(p.buf[off + 4..off + 6].try_into().unwrap());

        // Without reassembly we cannot checksum a first fragment (RFC 7915 4.5).
        if p.ip4().frag_off() & IP_MF != 0 || len < 8 || len as u32 > p.data_len {
            // An ICMP error may legitimately quote only the UDP header.
            if em {
                return Ok(());
            }
            if self.log_opts & opt::DROP != 0 {
                let msg = format!(
                    "Incomplete UDP datagram (ports {} -> {})",
                    u16::from_be_bytes(p.buf[off..off + 2].try_into().unwrap()),
                    u16::from_be_bytes(p.buf[off + 2..off + 4].try_into().unwrap())
                );
                self.log_pkt4(opt::DROP, p, &msg);
            }
            return Err(TranslateError::Drop);
        }

        // Use the UDP length for both the data and the IPv6 pseudo-header.
        let end = off + len as usize;
        let ck = ones_add(
            ip_checksum(&p.buf[off..end]),
            ip6_checksum(ip6, len as u32, IPPROTO_UDP),
        );
        let ck = if ck != 0 { ck } else { u16::MAX };
        p.buf[off + 6..off + 8].copy_from_slice(&ck.to_le_bytes());
        Ok(())
    }

    /// Port of `xlate_payload_4to6`.
    fn xlate_payload_4to6(&mut self, p: &mut Pkt, ip6: &Ip6Hdr, em: bool) -> TResult<()> {
        // Do not adjust fragment packets
        if p.ip4().frag_off() & IP_OFFMASK != 0 {
            return Ok(());
        }

        // Offset of the TCP/UDP checksum field within the payload, when the
        // common checksum-adjustment path applies.
        let tck_pos: Option<usize> = match p.data_proto {
            // ICMPv4
            IPPROTO_ICMP => {
                let plen = u32::from(p.ip4().tot_len()).wrapping_sub(p.header_len);
                let cksum = ip6_checksum(ip6, plen, IPPROTO_ICMPV6);
                let mut icmp = *p.icmp().expect("icmp header present");
                let mut cksum = ones_add(icmp.cksum_native(), cksum);
                if icmp.typ == ICMP_ECHO {
                    // `ones_add(cksum, (uint16_t)~((ICMP6_ECHO_REQUEST - ICMP_ECHO)
                    //     << BIG_LITTLE(8, 0)))` -- LE shift is 0
                    let delta = !((ICMP6_ECHO_REQUEST - ICMP_ECHO) as u16);
                    icmp.typ = ICMP6_ECHO_REQUEST;
                    cksum = ones_add(cksum, delta);
                } else {
                    let delta = !((ICMP6_ECHO_REPLY - ICMP_ECHOREPLY) as u16);
                    icmp.typ = ICMP6_ECHO_REPLY;
                    cksum = ones_add(cksum, delta);
                }
                let off = p.icmp_off.expect("icmp header present");
                p.buf[off + 2..off + 4].copy_from_slice(&cksum.to_le_bytes());
                p.buf[off] = icmp.typ;
                return Ok(());
            }
            // UDP
            IPPROTO_UDP => {
                if p.data_len < 8 {
                    if !em {
                        self.log_pkt4(opt::DROP, p, "Insufficient payload length for UDP Header");
                    }
                    return Err(TranslateError::Drop);
                }
                let tck =
                    u16::from_le_bytes(p.buf[p.data_off + 6..p.data_off + 8].try_into().unwrap());
                if tck == 0 {
                    // UDP packet has no checksum, how do we deal?
                    return match self.udp_cksum_mode {
                        UdpCksumMode::Drop => {
                            // Do not handle zero checksum packets
                            if !em {
                                self.log_pkt4(
                                    opt::DROP,
                                    p,
                                    "Not configured to handle Zero UDP Checksum",
                                );
                            }
                            Err(TranslateError::Drop)
                        }
                        UdpCksumMode::Fwd => {
                            // Ignore the lack of checksum and forward anyway
                            Ok(())
                        }
                        UdpCksumMode::Calc => self.calc_udp_checksum_4to6(p, ip6, em),
                    };
                }
                Some(p.data_off + 6)
            }
            // TCP
            IPPROTO_TCP => {
                if p.data_len < 20 {
                    // For em packets, do not drop, ignore checksum adjustment
                    if em {
                        return Ok(());
                    }
                    // For non-em packets enforce length
                    self.log_pkt4(opt::DROP, p, "Insufficient payload length for TCP Header");
                    return Err(TranslateError::Drop);
                }
                Some(p.data_off + 16)
            }
            // Any other protocol
            _ => None,
        };

        // Calculate checksum adjustment
        if let Some(pos) = tck_pos {
            let tck = u16::from_le_bytes(p.buf[pos..pos + 2].try_into().unwrap());
            let mut new = ones_add(tck, !convert_cksum(ip6, p.ip4()));
            // A computed UDP checksum of zero is transmitted as all ones
            // (RFC 8200 8.1).
            if p.data_proto == IPPROTO_UDP && new == 0 {
                new = u16::MAX;
            }
            p.buf[pos..pos + 2].copy_from_slice(&new.to_le_bytes());
        }
        Ok(())
    }

    /// Port of `xlate_4to6_data`.
    fn xlate_4to6_data(&mut self, p: &mut Pkt, out: &mut dyn PacketSink) {
        let mut frag_size = self.ipv6_offlink_mtu;
        if frag_size > self.mtu as u32 {
            frag_size = self.mtu as u32;
        }
        frag_size = frag_size.wrapping_sub(size_of::<Ip6Hdr>() as u32);

        let dst6 = match self.maps.map_ip4_to_ip6(p.ip4().dst_addr(), self.now) {
            Ok(a) => a,
            Err(TranslateError::Reject) => {
                self.log_pkt4(opt::REJECT, p, "Unable to map destination address");
                self.host_send_icmp4_error(ICMP_UNREACH, ICMP_UNREACH_HOST, 0, p, out);
                return;
            }
            Err(TranslateError::Drop) => {
                self.log_pkt4(opt::DROP, p, "Unable to map destination address");
                return;
            }
            Err(TranslateError::Local) => unreachable!("map_ip4_to_ip6 never returns Local"),
        };

        let src6 = match self.maps.map_ip4_to_ip6(p.ip4().src_addr(), self.now) {
            Ok(a) => a,
            Err(TranslateError::Reject) => {
                self.log_pkt4(opt::REJECT, p, "Unable to map source address");
                self.host_send_icmp4_error(ICMP_UNREACH, ICMP_UNREACH_HOST_PROHIB, 0, p, out);
                return;
            }
            Err(TranslateError::Drop) => {
                self.log_pkt4(opt::DROP, p, "Unable to map source address");
                return;
            }
            Err(TranslateError::Local) => unreachable!("map_ip4_to_ip6 never returns Local"),
        };

        let off = p.ip4().frag_off();

        // We do not respect the DF flag for IP4 packets that are already
        // fragmented, because the IP6 fragmentation header takes an extra
        // eight bytes, which we don't have space for because the IP4 source
        // thinks the MTU is only 20 bytes smaller than the actual MTU on
        // the IP6 side.  (E.g. if the IP6 MTU is 1496, the IP4 source thinks
        // the path MTU is 1476, which means it sends fragments with 1456
        // bytes of fragmented payload.  Translating this to IP6 requires
        // 40 bytes of IP6 header + 8 bytes of fragmentation header +
        // 1456 bytes of payload == 1504 bytes.)
        let mut no_frag_hdr = false;
        if off & (IP_OFFMASK | IP_MF) == 0 {
            if off & IP_DF != 0 {
                if (self.mtu as u32).wrapping_sub(MTU_ADJ) < p.header_len + p.data_len {
                    self.log_pkt4(opt::ICMP, p, "Packet Too Big");
                    self.host_send_icmp4_error(
                        ICMP_UNREACH,
                        ICMP_UNREACH_NEEDFRAG,
                        (self.mtu as u32).wrapping_sub(MTU_ADJ),
                        p,
                        out,
                    );
                    return;
                }
                no_frag_hdr = true;
            } else if p.data_len <= frag_size {
                no_frag_hdr = true;
            }
        }

        let mut ip6 = self.xlate_header_4to6(p, p.data_len);
        ip6.src = src6.octets();
        ip6.dst = dst6.octets();
        ip6.hlim = ip6.hlim.wrapping_sub(1);

        if self.xlate_payload_4to6(p, &ip6, false).is_err() {
            return;
        }

        let pi = tun_pi(ETH_P_IPV6);

        if no_frag_hdr {
            self.xmit(&[&pi, ip6.as_bytes(), p.payload()], out);
        } else {
            // header.ip6_frag.ip6f_nxt = header.ip6.ip6_nxt;
            // header.ip6_frag.ip6f_reserved = 0;
            // header.ip6_frag.ip6f_offlg = 0;
            // header.ip6_frag.ip6f_ident = htonl(ntohs(p->ip4->ip_id));
            let mut frag = Ip6Frag::default();
            frag.nxt = ip6.nxt;
            frag.res = 0;
            frag.set_offlg_host(0);
            frag.ident = [0, 0, p.ip4().id[0], p.ip4().id[1]];

            ip6.nxt = IPPROTO_FRAGMENT;

            let mut off_bytes = u32::from(off & IP_OFFMASK) * 8;
            // frag_size = (frag_size - sizeof(struct ip6_frag)) & ~7;
            let mut fsize = frag_size.wrapping_sub(size_of::<Ip6Frag>() as u32) & !7;

            let mut cursor = p.data_off;
            let mut remaining = p.data_len;
            let v4_more = off & IP_MF != 0;

            while remaining > 0 {
                if remaining < fsize {
                    fsize = remaining;
                }

                ip6.set_plen((size_of::<Ip6Frag>() as u32 + fsize) as u16);
                frag.set_offlg_host(off_bytes as u16);

                let data = &p.buf[cursor..cursor + fsize as usize];
                cursor += fsize as usize;
                remaining -= fsize;
                off_bytes = off_bytes.wrapping_add(fsize);

                if remaining > 0 || v4_more {
                    // `|= IP6F_MORE_FRAG` in the C sets wire bit 0
                    frag.set_offlg_host(frag.offlg_host() | IP6F_MORE_FRAG);
                }

                self.xmit(&[&pi, ip6.as_bytes(), frag.as_bytes(), data], out);
            }
        }
    }

    /// Port of `parse_ip4`.
    ///
    /// `em` marks an embedded packet quoted inside an ICMP error: such
    /// packets may be truncated, and their TTL / checksum are not ours to
    /// judge.
    fn parse_ip4(&mut self, p: &mut Pkt, em: bool, out: &mut dyn PacketSink) -> TResult<()> {
        let mut srcrt = false;

        // Not long enough for IPv4 header; cannot log, since that would
        // dereference a short buffer
        if p.data_len < size_of::<Ip4Hdr>() as u32 {
            return Err(TranslateError::Drop);
        }

        let ip4 = *p.ip4();

        // Read IHL field for actual header len
        p.header_len = u32::from(ip4.ihl()) * 4;

        if ip4.version() != IPVERSION
            || p.header_len < size_of::<Ip4Hdr>() as u32
            || p.data_len < p.header_len
            || u32::from(ip4.tot_len()) < p.header_len
            || validate_ip4_addr(ip4.src_addr()) == Err(TranslateError::Drop)
            || validate_ip4_addr(ip4.dst_addr()) == Err(TranslateError::Drop)
        {
            self.log_pkt4(opt::DROP, p, "IP Header Invalid");
            return Err(TranslateError::Drop);
        }

        // Checks which only apply to packets we forward, not em packets
        // (em packets may be truncated, and their TTL / checksum are not ours
        // to judge)
        if !em
            && (ip4.ttl == 0
                || ip_checksum(&p.buf[..p.header_len as usize]) != 0
                || p.data_len < u32::from(ip4.tot_len()))
        {
            self.log_pkt4(opt::DROP, p, "IP Header Invalid");
            return Err(TranslateError::Drop);
        }

        // Read option headers if there are additional bytes in the IP header
        let mut o = p.data_off + size_of::<Ip4Hdr>();
        let mut left = p.header_len as usize - size_of::<Ip4Hdr>();
        while left > 0 {
            let ty = p.buf[o];
            if ty == IPOPT_EOL {
                break;
            }
            if ty == IPOPT_NOP {
                o += 1;
                left -= 1;
                continue;
            }
            if left < 2 || p.buf[o + 1] < 2 || p.buf[o + 1] as usize > left {
                break; // malformed: stop scanning
            }
            // Source Specific Routes shall be discarded per RFC7915 4.1, but
            // only for non-em packets.  The error is sent once parsing is
            // complete, as p is not yet adjusted here.
            if (ty == IPOPT_LSRR || ty == IPOPT_SSRR)
                && p.buf[o + 1] >= 3
                && p.buf[o + 2] <= p.buf[o + 1]
                && !em
            {
                srcrt = true;
                break;
            }
            left -= p.buf[o + 1] as usize;
            o += p.buf[o + 1] as usize;
        }

        if p.data_len > u32::from(ip4.tot_len()) {
            p.data_len = u32::from(ip4.tot_len());
        }

        p.data_off += p.header_len as usize;
        p.data_len -= p.header_len;
        p.data_proto = ip4.proto;

        if p.data_proto == IPPROTO_ICMP {
            // ICMPv4
            if ip4.frag_off() & (IP_OFFMASK | IP_MF) != 0 {
                self.log_pkt4(opt::DROP, p, "ICMP Fragmented");
                return Err(TranslateError::Drop);
            }
            if p.data_len < size_of::<Icmp6Hdr>() as u32 {
                self.log_pkt4(opt::DROP, p, "ICMP Header Length");
                return Err(TranslateError::Drop);
            }
            p.icmp_off = Some(p.data_off);
        } else if p.data_proto == IPPROTO_HOPOPTS
            || p.data_proto == IPPROTO_ROUTING
            || p.data_proto == IPPROTO_FRAGMENT
            || p.data_proto == IPPROTO_ICMPV6
            || p.data_proto == IPPROTO_DSTOPTS
        {
            self.log_pkt4(opt::DROP, p, "IPv4 Packet with IPv6-Only Proto");
            return Err(TranslateError::Drop);
        } else if !em {
            // Fragment checks only apply to packets we forward: an em packet
            // is a quote, which may be truncated at any length
            if ip4.frag_off() & IP_MF != 0 && p.data_len & 0x7 != 0 {
                self.log_pkt4(opt::DROP, p, "Fragment Misalignment");
                return Err(TranslateError::Drop);
            }

            if u32::from(ip4.frag_off() & IP_OFFMASK) * 8 + p.data_len > IP_MAXPACKET {
                self.log_pkt4(opt::DROP, p, "Fragment Exceeds Max Length");
                return Err(TranslateError::Drop);
            }
        }

        if !em && p.icmp_off.is_some() && ip_checksum(p.payload()) != 0 {
            self.log_pkt4(opt::DROP, p, "ICMP Checksum is invalid");
            return Err(TranslateError::Drop);
        }

        // Unexpired source route: packet is fully parsed, so p now describes
        // exactly the received datagram and can be quoted in the error
        if srcrt {
            self.log_pkt4(opt::REJECT, p, "Unexpired Source Route");
            self.host_send_icmp4_error(ICMP_UNREACH, ICMP_UNREACH_SRCFAIL, 0, p, out);
            return Err(TranslateError::Drop);
        }

        Ok(())
    }

    /// Port of `xlate_4to6_icmp_error`: translate an ICMPv4 error (which
    /// quotes an embedded IPv4 packet) into an ICMPv6 error quoting an
    /// embedded IPv6 packet.
    fn xlate_4to6_icmp_error(&mut self, p: &mut Pkt, out: &mut dyn PacketSink) {
        let icmp = *p.icmp().expect("icmp header present");

        // Build the embedded packet view over the quoted region
        let em_start = p.data_off + size_of::<Icmp6Hdr>();
        let mut p_em = Pkt {
            buf: p.buf[em_start..].to_vec(),
            data_off: 0,
            data_len: p.data_len - size_of::<Icmp6Hdr>() as u32,
            header_len: 0,
            data_proto: 0,
            icmp_off: None,
            ip6_frag_off: None,
        };

        if icmp.typ == ICMP_UNREACH || icmp.typ == ICMP_TIMXCEED || icmp.typ == ICMP_PARAMPROB {
            let em_len = u32::from(icmp.data8(1)) * 4;
            if em_len != 0 {
                if p_em.data_len < em_len {
                    self.log_pkt4(opt::DROP, p, "ICMP Option Length and Packet Too Short");
                    return;
                }
                p_em.data_len = em_len;
            }
        }

        if self.parse_ip4(&mut p_em, true, out).is_err() {
            self.log_pkt4(opt::DROP, p, "Failed to parse em packet");
            return;
        }

        if p_em.data_proto == IPPROTO_ICMP && p_em.icmp_type() != Some(ICMP_ECHO) {
            self.log_pkt4(opt::DROP, p, "ICMP Error of ICMP Error");
            return;
        }

        if (size_of::<Ip6Hdr>() as u32) * 2 + size_of::<Icmp6Hdr>() as u32 + p_em.data_len
            > u32::from(MTU_MIN)
        {
            p_em.data_len = u32::from(MTU_MIN)
                - (size_of::<Ip6Hdr>() as u32) * 2
                - size_of::<Icmp6Hdr>() as u32;
        }

        let em_ip4 = *p_em.ip4();

        // C: `if (map_ip4_to_ip6(&src) || map_ip4_to_ip6(&dst))` -- the
        // short-circuit means the destination is not mapped if the source
        // mapping fails (visible through the cache state).
        let em_src6 = match self.maps.map_ip4_to_ip6(em_ip4.src_addr(), self.now) {
            Ok(s) => s,
            Err(_) => {
                self.log_pkt4(opt::DROP, p, "ICMP Failed to map em src or em dest");
                return;
            }
        };
        let em_dst6 = match self.maps.map_ip4_to_ip6(em_ip4.dst_addr(), self.now) {
            Ok(d) => d,
            Err(_) => {
                self.log_pkt4(opt::DROP, p, "ICMP Failed to map em src or em dest");
                return;
            }
        };

        let mut ip6_em = self.xlate_header_4to6(
            &p_em,
            u32::from(em_ip4.tot_len()).wrapping_sub(p_em.header_len),
        );
        ip6_em.src = em_src6.octets();
        ip6_em.dst = em_dst6.octets();

        let mut o_icmp = Icmp6Hdr::default();

        match icmp.typ {
            ICMP_UNREACH => {
                o_icmp.typ = ICMP6_DST_UNREACH;
                o_icmp.set_data32_host(0);
                match icmp.code {
                    ICMP_UNREACH_NET
                    | ICMP_UNREACH_HOST
                    | ICMP_UNREACH_SRCFAIL
                    | ICMP_UNREACH_NET_UNKNOWN
                    | ICMP_UNREACH_HOST_UNKNOWN
                    | ICMP_UNREACH_ISOLATED
                    | ICMP_UNREACH_TOSHOST
                    | ICMP_UNREACH_TOSNET => {
                        // No route to destination
                        o_icmp.code = ICMP6_DST_UNREACH_NOROUTE;
                    }
                    ICMP_UNREACH_PROTOCOL => {
                        o_icmp.typ = ICMP6_PARAM_PROB;
                        o_icmp.code = ICMP6_PARAMPROB_NEXTHEADER;
                        o_icmp.set_data32_host(6);
                    }
                    ICMP_UNREACH_PORT => {
                        o_icmp.code = ICMP6_DST_UNREACH_NOPORT;
                    }
                    ICMP_UNREACH_NEEDFRAG => {
                        o_icmp.typ = ICMP6_PACKET_TOO_BIG;
                        o_icmp.code = 0;
                        let mut mtu = u32::from(icmp.data16(1));
                        if mtu < 68 {
                            mtu = est_mtu(u32::from(em_ip4.tot_len()));
                        }
                        mtu += MTU_ADJ;
                        // Path MTU > our own MTU
                        if mtu > self.mtu as u32 {
                            mtu = self.mtu as u32;
                        }
                        // Set MTU to 1280 to prevent generation of atomic
                        // fragments
                        if mtu < u32::from(MTU_MIN) {
                            mtu = u32::from(MTU_MIN);
                        }
                        o_icmp.set_data32_host(mtu);
                    }
                    ICMP_UNREACH_HOST_PROHIB
                    | ICMP_UNREACH_NET_PROHIB
                    | ICMP_UNREACH_FILTER_PROHIB
                    | ICMP_UNREACH_PRECEDENCE_CUTOFF => {
                        o_icmp.code = ICMP6_DST_UNREACH_ADMIN;
                    }
                    _ => {
                        let msg = format!("ICMP Unknown Dest Unreach Code {}", icmp.code);
                        self.log_pkt4(opt::DROP, p, &msg);
                        return;
                    }
                }
            }
            ICMP_TIMXCEED => {
                o_icmp.typ = ICMP6_TIME_EXCEEDED;
                o_icmp.code = icmp.code;
                o_icmp.set_data32_host(0);
            }
            ICMP_PARAMPROB => {
                // 0 = Parameter Problem - Pointer Indicates Error
                // 2 = Parameter Problem - Bad Length
                if icmp.code != 0 && icmp.code != 2 {
                    self.log_pkt4(opt::DROP, p, "Parameter Problem Invalid Code");
                    return;
                }
                const NEW_PTR_TBL: [i32; 20] = [
                    0, 1, 4, 4, -1, -1, -1, -1, 7, 6, -1, -1, 8, 8, 8, 8, 24, 24, 24, 24,
                ];
                let old_ptr = u32::from(icmp.data8(0));
                if old_ptr > 19 {
                    self.log_pkt4(opt::DROP, p, "Parameter Problem Invalid Pointer");
                    return;
                }
                let new_ptr = NEW_PTR_TBL[old_ptr as usize];
                if new_ptr < 0 {
                    self.log_pkt4(opt::DROP, p, "Parameter Problem Not Translatable");
                    return;
                }
                o_icmp.typ = ICMP6_PARAM_PROB;
                o_icmp.code = ICMP6_PARAMPROB_HEADER;
                o_icmp.set_data32_host(new_ptr as u32);
            }
            _ => {
                let msg = format!("ICMP Unknown Type {}", icmp.typ);
                self.log_pkt4(opt::DROP, p, &msg);
                return;
            }
        }

        if self.xlate_payload_4to6(&mut p_em, &ip6_em, true).is_err() {
            self.log_pkt4(opt::DROP, p, "Unable to translate ICMP embedded payload");
            return;
        }

        let (src6, dst6) = {
            let src = match self.maps.map_ip4_to_ip6(p.ip4().src_addr(), self.now) {
                Ok(a) => a,
                Err(_) => {
                    self.log_pkt4(opt::DROP, p, "Need to rely on fake source");
                    // Fake source IP is our own IP
                    self.local_addr6
                }
            };
            let dst = match self.maps.map_ip4_to_ip6(p.ip4().dst_addr(), self.now) {
                Ok(a) => a,
                Err(_) => {
                    self.log_pkt4(opt::DROP, p, "Unable to map destination address");
                    return;
                }
            };
            (src, dst)
        };

        let mut ip6 = self.xlate_header_4to6(
            p,
            size_of::<Icmp6Hdr>() as u32 + size_of::<Ip6Hdr>() as u32 + p_em.data_len,
        );
        ip6.hlim = ip6.hlim.wrapping_sub(1);
        ip6.src = src6.octets();
        ip6.dst = dst6.octets();

        // header.icmp.icmp6_cksum = 0;
        // header.icmp.icmp6_cksum = ones_add(ip6_checksum(&header.ip6,
        //                 ntohs(header.ip6.ip6_plen), IPPROTO_ICMPV6),
        //         ones_add(ip_checksum(&header.icmp,
        //                     sizeof(header.icmp) + sizeof(header.ip6_em)),
        //             ip_checksum(p_em.data, p_em.data_len)));
        o_icmp.set_cksum_native(0);
        let mut hdr_bytes = [0u8; size_of::<Icmp6Hdr>() + size_of::<Ip6Hdr>()];
        hdr_bytes[..8].copy_from_slice(o_icmp.as_bytes());
        hdr_bytes[8..].copy_from_slice(ip6_em.as_bytes());
        let ck = ones_add(
            ip6_checksum(&ip6, u32::from(ip6.plen_host()), IPPROTO_ICMPV6),
            ones_add(
                ip_checksum(&hdr_bytes),
                ip_checksum(&p_em.buf[p_em.data_off..p_em.data_off + p_em.data_len as usize]),
            ),
        );
        o_icmp.set_cksum_native(ck);

        let pi = tun_pi(ETH_P_IPV6);
        // The C writes the whole `struct ip6_error` (pi + ip6 + icmp +
        // ip6_em) as the first iovec, then the embedded payload.
        self.xmit(
            &[
                &pi,
                ip6.as_bytes(),
                o_icmp.as_bytes(),
                ip6_em.as_bytes(),
                &p_em.buf[p_em.data_off..p_em.data_off + p_em.data_len as usize],
            ],
            out,
        );
    }

    /// Port of `handle_ip4`.
    pub fn handle_ip4(&mut self, p: &mut Pkt, out: &mut dyn PacketSink) {
        if self.parse_ip4(p, false, out).is_err() {
            return; // error already logged
        }

        // Packet for ourselves
        if p.ip4().dst_addr() == self.local_addr4 {
            if p.data_proto == IPPROTO_ICMP {
                self.host_handle_icmp4(p, out);
            } else {
                self.log_pkt4(
                    opt::SELF | opt::REJECT,
                    p,
                    "Self-Assigned Packet w/ Invalid Proto",
                );
                self.host_send_icmp4_error(ICMP_UNREACH, ICMP_UNREACH_PROTOCOL, 0, p, out);
            }
        } else {
            // Time Exceeded
            if p.ip4().ttl == 1 {
                self.log_pkt4(opt::ICMP, p, "Time Exceeded");
                self.host_send_icmp4_error(ICMP_TIMXCEED, ICMP_TIMXCEED_INTRANS, 0, p, out);
                return;
            }
            if p.data_proto != IPPROTO_ICMP
                || p.icmp_type() == Some(ICMP_ECHO)
                || p.icmp_type() == Some(ICMP_ECHOREPLY)
            {
                self.xlate_4to6_data(p, out);
            } else {
                self.xlate_4to6_icmp_error(p, out);
            }
        }
    }

    // ---------------------------------------------------------------------------
    // IPv6-side helpers (host_send_icmp6*, host_handle_icmp6, xlate_6to4_*)
    // ---------------------------------------------------------------------------

    /// Port of `host_send_icmp6`.
    fn host_send_icmp6(
        &mut self,
        tc: u8,
        src: Ipv6Addr,
        dest: Ipv6Addr,
        icmp: &Icmp6Hdr,
        data: &[u8],
        out: &mut dyn PacketSink,
    ) {
        let mut ip6 = Ip6Hdr::default();
        ip6.set_flow((0x6 << 28) | (u32::from(tc) << 20));
        ip6.set_plen((size_of::<Icmp6Hdr>() as u32 + data.len() as u32) as u16);
        ip6.nxt = IPPROTO_ICMPV6;
        ip6.hlim = IPDEFTTL;
        ip6.src = src.octets();
        ip6.dst = dest.octets();

        let mut icmp = *icmp;
        icmp.set_cksum_native(0);
        let mut ck = ones_add(ip_checksum(data), ip_checksum(icmp.as_bytes()));
        ck = ones_add(
            ck,
            ip6_checksum(
                &ip6,
                data.len() as u32 + size_of::<Icmp6Hdr>() as u32,
                IPPROTO_ICMPV6,
            ),
        );
        icmp.set_cksum_native(ck);

        let pi = tun_pi(ETH_P_IPV6);
        if data.is_empty() {
            self.xmit(&[&pi, ip6.as_bytes(), icmp.as_bytes()], out);
        } else {
            self.xmit(&[&pi, ip6.as_bytes(), icmp.as_bytes(), data], out);
        }
    }

    /// Port of `host_send_icmp6_error`.
    fn host_send_icmp6_error(
        &mut self,
        typ: u8,
        code: u8,
        word: u32,
        orig: &Pkt,
        out: &mut dyn PacketSink,
    ) {
        // Don't send ICMP errors in response to ICMP messages other than
        // echo request
        if orig.data_proto == IPPROTO_ICMPV6 && orig.icmp_type() != Some(ICMP6_ECHO_REQUEST) {
            return;
        }

        let mut orig_len = size_of::<Ip6Hdr>() as u32 + orig.header_len + orig.data_len;
        if orig_len > u32::from(MTU_MIN) - size_of::<Ip6Hdr>() as u32 - size_of::<Icmp6Hdr>() as u32
        {
            orig_len =
                u32::from(MTU_MIN) - size_of::<Ip6Hdr>() as u32 - size_of::<Icmp6Hdr>() as u32;
        }
        let mut icmp = Icmp6Hdr::default();
        icmp.typ = typ;
        icmp.code = code;
        icmp.set_data32_host(word);
        let data = &orig.buf[..orig_len as usize];
        self.host_send_icmp6(0, self.local_addr6, orig.ip6().src_addr(), &icmp, data, out);
    }

    /// Port of `host_handle_icmp6`.
    fn host_handle_icmp6(&mut self, p: &mut Pkt, out: &mut dyn PacketSink) {
        let icmp = *p.icmp().expect("icmp header present");
        p.data_off += 8;
        p.data_len -= 8;

        match icmp.typ {
            ICMP6_ECHO_REQUEST => {
                p.buf[p.icmp_off.expect("icmp header present")] = ICMP6_ECHO_REPLY;
                self.log_pkt6(opt::SELF, p, "Echo Request");
                let mut reply = icmp;
                reply.typ = ICMP6_ECHO_REPLY;
                let ip6 = *p.ip6();
                let tc = ((ip6.flow_host() >> 20) & 0xff) as u8;
                self.host_send_icmp6(tc, ip6.dst_addr(), ip6.src_addr(), &reply, p.payload(), out);
            }
            _ => {
                let msg = format!("ICMP Unknown Type {}", icmp.typ);
                self.log_pkt6(opt::SELF | opt::DROP, p, &msg);
            }
        }
    }

    /// Port of `xlate_header_6to4`.
    fn xlate_header_6to4(&mut self, p: &Pkt, payload_length: u32) -> Ip4Hdr {
        let ip6 = p.ip6();
        let mut ip4 = Ip4Hdr::default();
        ip4.vhl = (IPVERSION << 4) | (size_of::<Ip4Hdr>() as u8 / 4);
        ip4.tos = ((ip6.flow_host() >> 20) & 0xff) as u8;
        ip4.set_tot_len((size_of::<Ip4Hdr>() as u32 + payload_length) as u16);

        if let Some(frag) = p.ip6_frag() {
            // Have an IPv6 fragment header, translate to a v4 fragment
            let offlg = frag.offlg_host();
            // ip4->ip_id = htons(ntohl(ip6f_ident) & 0xffff): the low 16 bits
            // of the identification, in wire order
            ip4.id = ((frag.ident_host() & 0xffff) as u16).to_be_bytes();
            ip4.set_frag_off(offlg >> 3);
            if offlg & IP6F_MORE_FRAG != 0 {
                ip4.set_frag_off(ip4.frag_off() | IP_MF);
            }
            // Always clear DF bit
            ip4.set_frag_off(ip4.frag_off() & !IP_DF);
        } else if size_of::<Ip4Hdr>() as u32 + payload_length
            <= u32::from(MTU_MIN) - size_of::<Ip4Hdr>() as u32
        {
            // Smol packets can be fragmented downstream.
            //
            // Need to generate a pseudo-random ident value; a simple counter
            // is not secure enough.  However, it doesn't actually seem to be
            // that random in practice.
            // ref. https://datatracker.ietf.org/doc/html/rfc7739#appendix-B
            //
            // The C stores the ident with a plain (native) store; replicate
            // the byte order exactly.
            if self.ident & 1 != 0 {
                self.ident ^= 0x6464beef;
            }
            self.ident >>= 1;
            ip4.set_id_native((self.ident & 0xffff) as u16);
            ip4.set_frag_off(0);
        } else {
            // Packets > 1280 must kick back a Packet Too Big
            ip4.set_id_native(0);
            ip4.set_frag_off(IP_DF);
        }
        ip4.ttl = ip6.hlim;
        ip4.proto = if p.data_proto == IPPROTO_ICMPV6 {
            IPPROTO_ICMP
        } else {
            p.data_proto
        };
        ip4.set_sum_native(0);
        ip4
    }

    /// Port of `calc_udp_checksum_6to4`.  The caller has checked that the UDP
    /// header is present, and that this is not a non-first fragment.  `ip4`
    /// must already have its addresses set.
    fn calc_udp_checksum_6to4(&mut self, p: &mut Pkt, ip4: &Ip4Hdr, em: bool) -> TResult<()> {
        let off = p.data_off;
        let len = u16::from_be_bytes(p.buf[off + 4..off + 6].try_into().unwrap());

        // Without reassembly we cannot checksum a first fragment (RFC 7915 4.5).
        let more_frag = p
            .ip6_frag()
            .is_some_and(|f| f.offlg_host() & IP6F_MORE_FRAG != 0);
        if more_frag || len < 8 || len as u32 > p.data_len {
            // An ICMP error may legitimately quote only the UDP header.
            if em {
                return Ok(());
            }
            if self.log_opts & opt::DROP != 0 {
                let msg = format!(
                    "Incomplete UDP datagram (ports {} -> {})",
                    u16::from_be_bytes(p.buf[off..off + 2].try_into().unwrap()),
                    u16::from_be_bytes(p.buf[off + 2..off + 4].try_into().unwrap())
                );
                self.log_pkt6(opt::DROP, p, &msg);
            }
            return Err(TranslateError::Drop);
        }

        // Use the UDP length for both the data and the IPv4 pseudo-header.
        let end = off + len as usize;
        let ck = ones_add(
            ip_checksum(&p.buf[off..end]),
            ip4_checksum(ip4, len as u32, IPPROTO_UDP),
        );
        // A computed checksum of zero is transmitted as all ones (RFC 768)
        let ck = if ck != 0 { ck } else { u16::MAX };
        p.buf[off + 6..off + 8].copy_from_slice(&ck.to_le_bytes());
        Ok(())
    }

    /// Port of `xlate_payload_6to4`.
    fn xlate_payload_6to4(&mut self, p: &mut Pkt, ip4: &Ip4Hdr, em: bool) -> TResult<()> {
        // Do not adjust fragments
        if p.ip6_frag()
            .is_some_and(|f| f.offlg_host() & IP6F_OFF_MASK != 0)
        {
            return Ok(());
        }

        let tck_pos: Option<usize> = match p.data_proto {
            // ICMPv6
            IPPROTO_ICMPV6 => {
                let plen = u32::from(p.ip6().plen_host()).wrapping_sub(p.header_len);
                // cksum = ~ip6_checksum(...) -- the C complements here
                let cksum = !ip6_checksum(p.ip6(), plen, IPPROTO_ICMPV6);
                let mut icmp = *p.icmp().expect("icmp header present");
                let mut cksum = ones_add(icmp.cksum_native(), cksum);
                if icmp.typ == ICMP6_ECHO_REQUEST {
                    // `ones_add(cksum, (ICMP6_ECHO_REQUEST - ICMP_ECHO)
                    //     << BIG_LITTLE(8, 0))` -- LE shift is 0
                    let delta = (ICMP6_ECHO_REQUEST - ICMP_ECHO) as u16;
                    icmp.typ = ICMP_ECHO;
                    cksum = ones_add(cksum, delta);
                } else {
                    let delta = (ICMP6_ECHO_REPLY - ICMP_ECHOREPLY) as u16;
                    icmp.typ = ICMP_ECHOREPLY;
                    cksum = ones_add(cksum, delta);
                }
                let off = p.icmp_off.expect("icmp header present");
                p.buf[off + 2..off + 4].copy_from_slice(&cksum.to_le_bytes());
                p.buf[off] = icmp.typ;
                return Ok(());
            }
            // UDP
            IPPROTO_UDP => {
                if p.data_len < 8 {
                    if !em {
                        self.log_pkt6(opt::DROP, p, "Insufficient UDP Header Length");
                    }
                    return Err(TranslateError::Drop);
                }
                let tck =
                    u16::from_le_bytes(p.buf[p.data_off + 6..p.data_off + 8].try_into().unwrap());
                if tck == 0 {
                    // UDP packet has no checksum, how do we deal?
                    return match self.udp_cksum_mode {
                        UdpCksumMode::Drop => {
                            // Do not handle zero checksum packets
                            if !em {
                                self.log_pkt6(opt::DROP, p, "UDP Zero Checksum");
                            }
                            Err(TranslateError::Drop)
                        }
                        UdpCksumMode::Fwd => {
                            // Ignore the lack of checksum and forward anyway
                            Ok(())
                        }
                        UdpCksumMode::Calc => self.calc_udp_checksum_6to4(p, ip4, em),
                    };
                }
                Some(p.data_off + 6)
            }
            // TCP
            IPPROTO_TCP => {
                if p.data_len < 20 {
                    // For em packets, do not drop, ignore checksum adjustment
                    if em {
                        return Ok(());
                    }
                    // For non-em packets enforce length
                    self.log_pkt6(opt::DROP, p, "Insufficient TCP Header Length");
                    return Err(TranslateError::Drop);
                }
                Some(p.data_off + 16)
            }
            // Other
            _ => None,
        };

        // Adjust checksum
        if let Some(pos) = tck_pos {
            let tck = u16::from_le_bytes(p.buf[pos..pos + 2].try_into().unwrap());
            let mut new = ones_add(tck, convert_cksum(p.ip6(), ip4));
            // A computed UDP checksum of zero is transmitted as all ones
            // (RFC 768), as zero would tell the IPv4 receiver there is no
            // checksum at all
            if p.data_proto == IPPROTO_UDP && new == 0 {
                new = u16::MAX;
            }
            p.buf[pos..pos + 2].copy_from_slice(&new.to_le_bytes());
        }
        Ok(())
    }

    /// Port of `xlate_6to4_data`.
    fn xlate_6to4_data(&mut self, p: &mut Pkt, out: &mut dyn PacketSink) {
        let ip6 = *p.ip6();

        let dst4 = match self.maps.map_ip6_to_ip4(ip6.dst_addr(), false, self.now) {
            Ok(a) => a,
            Err(TranslateError::Reject) => {
                self.log_pkt6(opt::REJECT, p, "Failed to map dest addr");
                self.host_send_icmp6_error(ICMP6_DST_UNREACH, ICMP6_DST_UNREACH_NOROUTE, 0, p, out);
                return;
            }
            Err(TranslateError::Drop) => {
                // Drop packet
                self.log_pkt6(opt::DROP, p, "Failed to map dest addr");
                return;
            }
            Err(TranslateError::Local) => unreachable!("map_ip6_to_ip4 never returns Local"),
        };

        let src4 = match self.maps.map_ip6_to_ip4(ip6.src_addr(), true, self.now) {
            Ok(a) => a,
            Err(TranslateError::Reject) => {
                self.log_pkt6(opt::REJECT, p, "Failed to map src addr");
                self.host_send_icmp6_error(ICMP6_DST_UNREACH, ICMP6_DST_UNREACH_POLICY, 0, p, out);
                return;
            }
            Err(TranslateError::Drop) => {
                // Drop packet
                self.log_pkt6(opt::DROP, p, "Failed to map src addr");
                return;
            }
            Err(TranslateError::Local) => unreachable!("map_ip6_to_ip4 never returns Local"),
        };

        if size_of::<Ip6Hdr>() as u32 + p.header_len + p.data_len > u32::from(self.mtu) {
            self.log_pkt6(opt::ICMP, p, "Packet Too Big");
            self.host_send_icmp6_error(ICMP6_PACKET_TOO_BIG, 0, u32::from(self.mtu), p, out);
            return;
        }

        let mut ip4 = self.xlate_header_6to4(p, p.data_len);
        ip4.src = src4.octets();
        ip4.dst = dst4.octets();
        ip4.ttl = ip4.ttl.wrapping_sub(1);

        if self.xlate_payload_6to4(p, &ip4, false).is_err() {
            return;
        }

        let sum = ip_checksum(ip4.as_bytes());
        ip4.set_sum_native(sum);

        let pi = tun_pi(ETH_P_IP);
        self.xmit(&[&pi, ip4.as_bytes(), p.payload()], out);
    }

    /// Port of `parse_ip6`.
    fn parse_ip6(&mut self, p: &mut Pkt, em: bool, out: &mut dyn PacketSink) -> TResult<()> {
        let mut seg_left: u8 = 0;
        let mut seg_ptr: u16 = size_of::<Ip6Hdr>() as u16;

        if p.data_len < size_of::<Ip6Hdr>() as u32 {
            // Cannot log this error, since we cannot safely dereference the IPs
            return Err(TranslateError::Drop);
        }
        let ip6 = *p.ip6();
        if (ip6.flow[0] & crate::nat64::IPV6_VERSION_MASK) != crate::nat64::IPV6_VERSION
            || validate_ip6_addr(ip6.src_addr()).is_err()
            || validate_ip6_addr(ip6.dst_addr()).is_err()
        {
            // Do not log if the src or dest was multicast
            if ip6.src[0] == 0xff {
                return Err(TranslateError::Drop);
            }
            if ip6.dst[0] == 0xff {
                return Err(TranslateError::Drop);
            }
            if !em {
                self.log_pkt6(opt::DROP, p, "Failed to parse IPv6 Header");
            }
            return Err(TranslateError::Drop);
        }

        p.data_proto = ip6.nxt;
        p.data_off += size_of::<Ip6Hdr>();
        p.data_len -= size_of::<Ip6Hdr>() as u32;

        // Limit data size to payload size from IP header
        if p.data_len > u32::from(ip6.plen_host()) {
            p.data_len = u32::from(ip6.plen_host());
        }

        // Walk header chain to discard non-translatable headers
        while p.data_proto == IPPROTO_HOPOPTS
            || p.data_proto == IPPROTO_ROUTING
            || p.data_proto == IPPROTO_DSTOPTS
            || p.data_proto == IPPROTO_FRAGMENT
        {
            // Check for Fragment Headers and process them
            if p.data_proto == IPPROTO_FRAGMENT {
                // If frag is already set, then we have multiple fragment headers
                if p.ip6_frag_off.is_some() {
                    if !em {
                        self.log_pkt6(opt::DROP, p, "Fragment Header Defined Multiple Times");
                    }
                    return Err(TranslateError::Drop);
                }
                if p.data_len < size_of::<Ip6Frag>() as u32 {
                    if !em {
                        self.log_pkt6(opt::DROP, p, "Fragment Header Invalid Length");
                    }
                    return Err(TranslateError::Drop);
                }
                p.ip6_frag_off = Some(p.data_off);
                p.data_proto = p.ip6_frag().expect("frag header").nxt;
                p.data_off += size_of::<Ip6Frag>();
                p.data_len -= size_of::<Ip6Frag>() as u32;
                p.header_len += size_of::<Ip6Frag>() as u32;

                // Fragment checks only apply to packets we forward: an em
                // packet is a quote, which may be truncated at any length
                let offlg = p.ip6_frag().expect("frag header").offlg_host();
                if !em && offlg & IP6F_MORE_FRAG != 0 && p.data_len & 0x7 != 0 {
                    self.log_pkt6(opt::DROP, p, "Fragment Misaligned");
                    return Err(TranslateError::Drop);
                }

                if !em && u32::from(offlg & IP6F_OFF_MASK) + p.data_len > IP_MAXPACKET {
                    self.log_pkt6(opt::DROP, p, "Fragment Reassembly exceeds max size");
                    return Err(TranslateError::Drop);
                }
            } else {
                // Otherwise, it's an extension header we should drop
                if p.data_len < 2 {
                    if !em {
                        self.log_pkt6(opt::DROP, p, "Extension Header Invalid Length");
                    }
                    return Err(TranslateError::Drop);
                }
                let hdr_len = (u32::from(p.buf[p.data_off + 1]) + 1) * 8;
                if p.data_len < hdr_len {
                    if !em {
                        self.log_pkt6(opt::DROP, p, "Extension Header Invalid Length");
                    }
                    return Err(TranslateError::Drop);
                }
                // If it's a routing header, extract segments left.  We will
                // drop the packet, but need to finish parsing it first.
                if p.data_proto == IPPROTO_ROUTING && seg_left == 0 {
                    // Keep the first Routing Header with Segments Left: a
                    // later one with Segments Left == 0 must not clear it
                    // (RFC7915 5.1).  header_len counts every header so far.
                    seg_left = p.buf[p.data_off + 3];
                    seg_ptr = (size_of::<Ip6Hdr>() as u16).wrapping_add(p.header_len as u16);
                }

                // Extract next header from extension header
                p.data_proto = p.buf[p.data_off];
                p.data_off += hdr_len as usize;
                p.data_len -= hdr_len;
                p.header_len += hdr_len;
            }
        }

        if p.data_proto == IPPROTO_ICMPV6 {
            let frag_bad = p
                .ip6_frag()
                .is_some_and(|f| f.offlg_host() & (IP6F_OFF_MASK | IP6F_MORE_FRAG) != 0);
            if frag_bad {
                if !em {
                    self.log_pkt6(opt::DROP, p, "Fragmented ICMP");
                }
                return Err(TranslateError::Drop);
            }
            if p.data_len < size_of::<Icmp6Hdr>() as u32 {
                if !em {
                    self.log_pkt6(opt::DROP, p, "ICMP with insufficient header size");
                }
                return Err(TranslateError::Drop);
            }
            p.icmp_off = Some(p.data_off);
        } else if p.data_proto == IPPROTO_ICMP {
            // ICMPv4, which is not valid to translate
            if !em {
                self.log_pkt6(opt::DROP, p, "IPv6 with IPv4-only Proto");
            }
            return Err(TranslateError::Drop);
        }

        // IF we got a routing header with segments left (non-em packet)
        // kick back a Parameter Problem pointing to the seg field
        if seg_left != 0 && !em {
            seg_ptr = seg_ptr.wrapping_add(3);
            self.log_pkt6(opt::REJECT, p, "Routing Header with Segments Left");
            self.host_send_icmp6_error(
                ICMP6_PARAM_PROB,
                ICMP6_PARAMPROB_HEADER,
                u32::from(seg_ptr),
                p,
                out,
            );
            return Err(TranslateError::Drop);
        }

        Ok(())
    }

    /// Port of `xlate_6to4_icmp_error`: translate an ICMPv6 error (quoting an
    /// embedded IPv6 packet) into an ICMPv4 error quoting an embedded IPv4
    /// packet.
    fn xlate_6to4_icmp_error(&mut self, p: &mut Pkt, out: &mut dyn PacketSink) {
        let icmp = *p.icmp().expect("icmp header present");

        let em_start = p.data_off + size_of::<Icmp6Hdr>();
        let mut p_em = Pkt {
            buf: p.buf[em_start..].to_vec(),
            data_off: 0,
            data_len: p.data_len - size_of::<Icmp6Hdr>() as u32,
            header_len: 0,
            data_proto: 0,
            icmp_off: None,
            ip6_frag_off: None,
        };

        if icmp.typ == ICMP6_DST_UNREACH || icmp.typ == ICMP6_TIME_EXCEEDED {
            let em_len = (icmp.data32_host() >> 21) & 0x7f8;
            if em_len != 0 {
                if p_em.data_len < em_len {
                    self.log_pkt6(opt::DROP, p, "ICMP Length Too Short");
                    return;
                }
                p_em.data_len = em_len;
            }
        }

        if self.parse_ip6(&mut p_em, true, out).is_err() {
            self.log_pkt6(opt::DROP, p, "ICMP Error Parsing Embedded Packet");
            return;
        }

        if p_em.data_proto == IPPROTO_ICMPV6 && p_em.icmp_type() != Some(ICMP6_ECHO_REQUEST) {
            self.log_pkt6(opt::DROP, p, "ICMP Error with ICMP Error");
            return;
        }

        if (size_of::<Ip4Hdr>() as u32) * 2 + size_of::<Icmp6Hdr>() as u32 + p_em.data_len > 576 {
            p_em.data_len = 576 - (size_of::<Ip4Hdr>() as u32) * 2 - size_of::<Icmp6Hdr>() as u32;
        }

        let mut o_icmp = Icmp6Hdr::default();

        match icmp.typ {
            ICMP6_DST_UNREACH => {
                o_icmp.typ = ICMP_UNREACH;
                o_icmp.set_data32_host(0);
                match icmp.code {
                    ICMP6_DST_UNREACH_NOROUTE
                    | ICMP6_DST_UNREACH_BEYONDSCOPE
                    | ICMP6_DST_UNREACH_ADDR => {
                        o_icmp.code = ICMP_UNREACH_HOST;
                    }
                    ICMP6_DST_UNREACH_ADMIN => {
                        o_icmp.code = ICMP_UNREACH_HOST_PROHIB;
                    }
                    ICMP6_DST_UNREACH_NOPORT => {
                        o_icmp.code = ICMP_UNREACH_PORT;
                    }
                    _ => {
                        return;
                    }
                }
            }
            ICMP6_PACKET_TOO_BIG => {
                o_icmp.typ = ICMP_UNREACH;
                o_icmp.code = ICMP_UNREACH_NEEDFRAG;
                let mut mtu = icmp.data32_host();
                if mtu < 68 {
                    self.log_pkt6(opt::DROP, p, "No MTU in Packet Too Big");
                    return;
                }
                if mtu > self.mtu as u32 {
                    mtu = self.mtu as u32;
                }
                mtu -= MTU_ADJ;
                o_icmp.set_data32_host(mtu);
            }
            ICMP6_TIME_EXCEEDED => {
                o_icmp.typ = ICMP_TIMXCEED;
                o_icmp.code = icmp.code;
                o_icmp.set_data32_host(0);
            }
            ICMP6_PARAM_PROB => {
                if icmp.code == ICMP6_PARAMPROB_HEADER {
                    const NEW_PTR_TBL: [i32; 8] = [0, 1, -1, -1, 2, 2, 9, 8];
                    let old_ptr = icmp.data32_host() as i32;

                    let new_ptr: i32 = if !(0..=39).contains(&old_ptr) {
                        self.log_pkt6(opt::DROP, p, "Parameter Problem Invalid Pointer");
                        return;
                    } else if old_ptr > 23 {
                        16
                    } else if old_ptr > 7 {
                        12
                    } else {
                        NEW_PTR_TBL[old_ptr as usize]
                    };
                    if new_ptr < 0 {
                        self.log_pkt6(opt::DROP, p, "Parameter Problem Not Translatable");
                        return;
                    }
                    o_icmp.typ = ICMP_PARAMPROB;
                    o_icmp.code = ICMP_PARAMPROB_ERRATPTR;
                    o_icmp.rest[0] = new_ptr as u8;
                } else if icmp.code == ICMP6_PARAMPROB_NEXTHEADER {
                    o_icmp.typ = ICMP_UNREACH;
                    o_icmp.code = ICMP_UNREACH_PROTOCOL;
                    o_icmp.set_data32_host(0);
                } else {
                    self.log_pkt6(opt::DROP, p, "Parameter Problem Unknown Code");
                    return;
                }
            }
            _ => {
                self.log_pkt6(opt::DROP, p, "ICMP Unknown Type");
                return;
            }
        }

        let em_ip6 = *p_em.ip6();

        // C: `if (map_ip6_to_ip4(&src) || map_ip6_to_ip4(&dst))` -- the
        // short-circuit means the destination is not mapped if the source
        // mapping fails (visible through the cache state).
        let em_src4 = match self.maps.map_ip6_to_ip4(em_ip6.src_addr(), false, self.now) {
            Ok(s) => s,
            Err(_) => {
                self.log_pkt6(opt::DROP, p, "Failed to map em src or dest");
                return;
            }
        };
        let em_dst4 = match self.maps.map_ip6_to_ip4(em_ip6.dst_addr(), false, self.now) {
            Ok(d) => d,
            Err(_) => {
                self.log_pkt6(opt::DROP, p, "Failed to map em src or dest");
                return;
            }
        };

        let mut ip4_em = Ip4Hdr::default();
        ip4_em.src = em_src4.octets();
        ip4_em.dst = em_dst4.octets();

        if self.xlate_payload_6to4(&mut p_em, &ip4_em, true).is_err() {
            self.log_pkt6(opt::DROP, p, "Failed to translate em payload");
            return;
        }

        let ip4_em = {
            let mut h = self.xlate_header_6to4(
                &p_em,
                u32::from(em_ip6.plen_host()).wrapping_sub(p_em.header_len),
            );
            h.src = em_src4.octets();
            h.dst = em_dst4.octets();
            let sum = ip_checksum(h.as_bytes());
            h.set_sum_native(sum);
            h
        };

        // As this is an ICMP error packet, we will not further
        // send errors, so treat return of REJECT = DROP
        let src4 = match self
            .maps
            .map_ip6_to_ip4(p.ip6().src_addr(), false, self.now)
        {
            Ok(s) => s,
            Err(_) => {
                self.log_pkt6(opt::ICMP, p, "Need to rely on fake source");
                // fake source IP is our own IP
                self.local_addr4
            }
        };

        let dst4 = match self
            .maps
            .map_ip6_to_ip4(p.ip6().dst_addr(), false, self.now)
        {
            Ok(d) => d,
            Err(_) => {
                self.log_pkt6(opt::DROP, p, "Failed to map dest");
                return;
            }
        };

        let mut ip4 = self.xlate_header_6to4(
            p,
            size_of::<Icmp6Hdr>() as u32 + size_of::<Ip4Hdr>() as u32 + p_em.data_len,
        );
        ip4.src = src4.octets();
        ip4.dst = dst4.octets();
        ip4.ttl = ip4.ttl.wrapping_sub(1);

        let sum = ip_checksum(ip4.as_bytes());
        ip4.set_sum_native(sum);

        // header.icmp.icmp6_cksum = 0;
        // header.icmp.icmp6_cksum = ones_add(ip_checksum(&header.icmp,
        //                         sizeof(header.icmp) + sizeof(header.ip4_em)),
        //             ip_checksum(p_em.data, p_em.data_len));
        o_icmp.set_cksum_native(0);
        let mut hdr_bytes = [0u8; size_of::<Icmp6Hdr>() + size_of::<Ip4Hdr>()];
        hdr_bytes[..8].copy_from_slice(o_icmp.as_bytes());
        hdr_bytes[8..].copy_from_slice(ip4_em.as_bytes());
        let ck = ones_add(
            ip_checksum(&hdr_bytes),
            ip_checksum(&p_em.buf[p_em.data_off..p_em.data_off + p_em.data_len as usize]),
        );
        o_icmp.set_cksum_native(ck);

        let pi = tun_pi(ETH_P_IP);
        // The C writes the whole `struct ip4_error` (pi + ip4 + icmp +
        // ip4_em) as the first iovec, then the embedded payload.
        self.xmit(
            &[
                &pi,
                ip4.as_bytes(),
                o_icmp.as_bytes(),
                ip4_em.as_bytes(),
                &p_em.buf[p_em.data_off..p_em.data_off + p_em.data_len as usize],
            ],
            out,
        );
    }

    /// Port of `handle_ip6`.
    pub fn handle_ip6(&mut self, p: &mut Pkt, out: &mut dyn PacketSink) {
        if self.parse_ip6(p, false, out).is_err() {
            return;
        }
        let ip6 = *p.ip6();
        if ip6.hlim == 0 || p.header_len + p.data_len != u32::from(ip6.plen_host()) {
            self.log_pkt6(opt::DROP, p, "Insufficient Length");
            return;
        }

        if p.icmp().is_some()
            && ones_add(
                ip_checksum(p.payload()),
                ip6_checksum(&ip6, p.data_len, IPPROTO_ICMPV6),
            ) != 0
        {
            self.log_pkt6(opt::DROP, p, "ICMP Invalid Checksum");
            return;
        }

        if ip6.dst_addr() == self.local_addr6 {
            if p.data_proto == IPPROTO_ICMPV6 {
                self.host_handle_icmp6(p, out);
            } else {
                self.log_pkt6(opt::SELF | opt::REJECT, p, "Unknown protocol to self");
                self.host_send_icmp6_error(ICMP6_PARAM_PROB, ICMP6_PARAMPROB_NEXTHEADER, 6, p, out);
            }
        } else {
            if ip6.hlim == 1 {
                self.log_pkt6(opt::ICMP, p, "Time Exceeded");
                self.host_send_icmp6_error(
                    ICMP6_TIME_EXCEEDED,
                    ICMP6_TIME_EXCEED_TRANSIT,
                    0,
                    p,
                    out,
                );
                return;
            }

            if p.data_proto != IPPROTO_ICMPV6
                || p.icmp_type() == Some(ICMP6_ECHO_REQUEST)
                || p.icmp_type() == Some(ICMP6_ECHO_REPLY)
            {
                self.xlate_6to4_data(p, out);
            } else {
                self.xlate_6to4_icmp_error(p, out);
            }
        }
    }
}
