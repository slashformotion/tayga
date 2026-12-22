//! Golden byte tests for the netlink message builders.
//!
//! The expected byte sequences are derived by hand from the C builders in
//! `tun.c` (`netlink_set_if_flags`, `netlink_addr_modify`,
//! `netlink_route_dev_modify`), so any change in wire layout against the C
//! behavior shows up here.  The `nlmsg_pid` field (bytes 12..16) is set to
//! `getpid()` by both implementations and is masked out.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use netlink_packet_route::link::LinkFlags;
use tayga_rs::netlink::{build_addr_modify, build_route_dev, build_set_if_flags, parse_reply};

/// Zero out `nlmsg_pid` for comparison.
fn mask_pid(buf: &mut [u8]) {
    buf[12..16].copy_from_slice(&[0, 0, 0, 0]);
}

fn bytes(
    msg: &mut netlink_packet_core::NetlinkMessage<netlink_packet_route::RouteNetlinkMessage>,
) -> Vec<u8> {
    msg.finalize();
    let mut buf = vec![0u8; msg.buffer_len()];
    msg.serialize(&mut buf);
    mask_pid(&mut buf);
    buf
}

/// `netlink_set_if_flags(ifidx=5, IFF_UP, IFF_UP)`:
/// nlmsghdr{len=32, type=RTM_NEWLINK(16), flags=REQUEST|ACK(5), seq=1}
/// ifinfomsg{family=0, type=0, index=5, flags=IFF_UP(1), change=1}
#[test]
fn golden_set_if_flags() {
    let mut msg = build_set_if_flags(5, LinkFlags::Up, LinkFlags::Up);
    let buf = bytes(&mut msg);
    let expect: Vec<u8> = [
        // nlmsghdr
        32, 0, 0, 0, // len
        16, 0, // type = RTM_NEWLINK
        5, 0, // flags = REQUEST|ACK
        1, 0, 0, 0, // seq
        0, 0, 0, 0, // pid (masked)
        // ifinfomsg
        0, // family = AF_UNSPEC
        0, // pad
        0, 0, // type
        5, 0, 0, 0, // index
        1, 0, 0, 0, // flags = IFF_UP
        1, 0, 0, 0, // change = IFF_UP
    ]
    .to_vec();
    assert_eq!(buf.len(), 32);
    assert_eq!(buf, expect, "set_if_flags wire bytes differ from C layout");
}

/// `netlink_addr_modify(ifidx=5, 192.168.0.1/24, add)`:
/// RTM_NEWADDR(20), flags = REQUEST|ACK|CREATE|REPLACE = 0x0505,
/// ifaddrmsg{family=AF_INET(2), prefixlen=24, scope=UNIVERSE(0), index=5},
/// attrs IFA_ADDRESS + IFA_LOCAL (IPv4 only), each 8 bytes.
#[test]
fn golden_addr_add_v4() {
    let addr = IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1));
    let mut msg = build_addr_modify(5, addr, 24, true);
    let buf = bytes(&mut msg);
    let expect: Vec<u8> = [
        // nlmsghdr
        40, 0, 0, 0, // len = 16 + 8 + 8 + 4 + 8 + 4
        20, 0, // type = RTM_NEWADDR
        5, 5, // flags = REQUEST|ACK|CREATE|REPLACE
        1, 0, 0, 0, // seq
        0, 0, 0, 0, // pid (masked)
        // ifaddrmsg
        2,  // family = AF_INET
        24, // prefix_len
        0,  // flags
        0,  // scope = RT_SCOPE_UNIVERSE
        5, 0, 0, 0, // index
        // IFA_ADDRESS
        8, 0, 1, 0, // rta_len=8, type=IFA_ADDRESS(1)
        192, 168, 0, 1, // IFA_LOCAL
        8, 0, 2, 0, // rta_len=8, type=IFA_LOCAL(2)
        192, 168, 0, 1,
    ]
    .to_vec();
    assert_eq!(buf.len(), 40);
    assert_eq!(buf, expect, "addr add v4 wire bytes differ from C layout");
}

/// `netlink_addr_modify(ifidx=5, 2001:db8::1/64, add)`: one IFA_ADDRESS
/// attribute only (no IFA_LOCAL for IPv6).
#[test]
fn golden_addr_add_v6() {
    let addr = IpAddr::V6("2001:db8::1".parse().unwrap());
    let mut msg = build_addr_modify(5, addr, 64, true);
    let buf = bytes(&mut msg);
    // 16 + 8 + (4 + 16) = 44
    assert_eq!(buf.len(), 44);
    assert_eq!(buf[4..6], [20, 0]); // RTM_NEWADDR
    assert_eq!(buf[6..8], [5, 5]); // flags
    assert_eq!(buf[16], 10); // AF_INET6
    assert_eq!(buf[17], 64); // prefix
    assert_eq!(buf[24..28], [20, 0, 1, 0]); // rta_len=20, IFA_ADDRESS
    assert_eq!(
        &buf[28..44],
        &Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets()
    );
}

/// `netlink_addr_modify(..., add=false)`: RTM_DELADDR(21), no
/// CREATE|REPLACE flags.
#[test]
fn golden_addr_del_v4() {
    let addr = IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1));
    let mut msg = build_addr_modify(5, addr, 24, false);
    let buf = bytes(&mut msg);
    assert_eq!(buf[4..6], [21, 0]); // RTM_DELADDR
    assert_eq!(buf[6..8], [5, 0]); // REQUEST|ACK only
}

/// `netlink_route_dev_modify(ifidx=5, 192.168.255.0/24, add)`:
/// RTM_NEWROUTE(24), rtmsg{family=2, dst_len=24, table=254,
/// protocol=RTPROT_BOOT(3), scope=RT_SCOPE_LINK(253), type=RTN_UNICAST(1),
/// flags=0}, attrs RTA_DST + RTA_OIF.
///
/// Note `struct rtmsg` is 12 bytes: the trailing `rtm_flags` u32 (zeroed by
/// the C memset) is part of the header, so `nlmsg_len = 16+12+8+8 = 44`.
#[test]
fn golden_route_add_v4() {
    let dst = IpAddr::V4(Ipv4Addr::new(192, 168, 255, 0));
    let mut msg = build_route_dev(5, dst, 24, true);
    let buf = bytes(&mut msg);
    let expect: Vec<u8> = [
        // nlmsghdr
        44, 0, 0, 0, // len = 16 + 12 + 8 + 8
        24, 0, // type = RTM_NEWROUTE
        5, 5, // flags
        1, 0, 0, 0, // seq
        0, 0, 0, 0, // pid (masked)
        // rtmsg (12 bytes)
        2,   // family = AF_INET
        24,  // dst_len
        0,   // src_len
        0,   // tos
        254, // table = RT_TABLE_MAIN
        3,   // protocol = RTPROT_BOOT
        253, // scope = RT_SCOPE_LINK
        1,   // type = RTN_UNICAST
        0, 0, 0, 0, // rtm_flags
        // RTA_DST
        8, 0, 1, 0, // rta_len=8, type=RTA_DST(1)
        192, 168, 255, 0, // RTA_OIF
        8, 0, 4, 0, // rta_len=8, type=RTA_OIF(4)
        5, 0, 0, 0,
    ]
    .to_vec();
    assert_eq!(buf.len(), 44);
    assert_eq!(buf, expect, "route add v4 wire bytes differ from C layout");
}

/// IPv6 route: same header layout, 16-byte destination.
#[test]
fn golden_route_add_v6() {
    let dst = IpAddr::V6("64:ff9b::".parse().unwrap());
    let mut msg = build_route_dev(5, dst, 96, true);
    let buf = bytes(&mut msg);
    assert_eq!(buf.len(), 16 + 12 + (4 + 16) + (4 + 4));
    assert_eq!(buf[4..6], [24, 0]);
    assert_eq!(buf[16], 10); // AF_INET6
    assert_eq!(buf[17], 96); // dst_len
    assert_eq!(&buf[20..28], &[254, 3, 253, 1, 0, 0, 0, 0]); // table/proto/scope/type/flags
    assert_eq!(buf[28..32], [20, 0, 1, 0]); // RTA_DST
    assert_eq!(
        &buf[32..48],
        &Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0).octets()
    );
    assert_eq!(buf[48..52], [8, 0, 4, 0]); // RTA_OIF
    assert_eq!(&buf[52..56], &[5, 0, 0, 0]);
}

/// `netlink_route_dev_modify(..., add=false)`: RTM_DELROUTE(25).
#[test]
fn golden_route_del() {
    let dst = IpAddr::V4(Ipv4Addr::new(192, 168, 255, 0));
    let mut msg = build_route_dev(5, dst, 24, false);
    let buf = bytes(&mut msg);
    assert_eq!(buf[4..6], [25, 0]); // RTM_DELROUTE
    assert_eq!(buf[6..8], [5, 0]);
}

/// Round-trip: everything we build must parse back cleanly.
#[test]
fn roundtrip_parse() {
    use netlink_packet_core::NetlinkMessage;
    let msgs: Vec<netlink_packet_core::NetlinkMessage<netlink_packet_route::RouteNetlinkMessage>> = vec![
        build_set_if_flags(5, LinkFlags::Up, LinkFlags::Up),
        build_addr_modify(5, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 32, true),
        build_addr_modify(5, IpAddr::V6("2001:db8::2".parse().unwrap()), 128, false),
        build_route_dev(5, IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)), 24, true),
        build_route_dev(5, IpAddr::V6("64:ff9b::".parse().unwrap()), 96, false),
    ];
    for mut msg in msgs {
        msg.finalize();
        let mut buf = vec![0u8; msg.buffer_len()];
        msg.serialize(&mut buf);
        let parsed = NetlinkMessage::<netlink_packet_route::RouteNetlinkMessage>::deserialize(&buf)
            .expect("round trip parse");
        assert_eq!(parsed, msg, "round trip mismatch");
    }
}

/// Hand-built ACK reply (kernel `NLMSG_ERROR` with error code 0): 16-byte
/// netlink header + 4-byte error + 16-byte embedded original header.
#[test]
fn reply_ack_is_ok() {
    let ack: &[u8] = &[
        0x24, 0x00, 0x00, 0x00, // nlmsg_len = 36
        0x02, 0x00, // nlmsg_type = NLMSG_ERROR
        0x00, 0x00, // nlmsg_flags
        0x00, 0x00, 0x00, 0x00, // nlmsg_seq
        0x00, 0x00, 0x00, 0x00, // nlmsg_pid
        0x00, 0x00, 0x00, 0x00, // error = 0 -> ACK
        // embedded original nlmsghdr (contents don't matter for an ACK)
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    parse_reply(ack).expect("ACK must parse as success");
}

/// Same shape, but with a non-zero error code: must surface as the
/// corresponding OS error.
#[test]
fn reply_error_maps_to_io_error() {
    let mut reply: Vec<u8> = vec![
        0x24, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, //
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff,
        0xff, // error = -1 (EPERM)
    ];
    reply.extend_from_slice(&[0u8; 16]); // embedded original header
    let err = parse_reply(&reply).expect_err("error reply must fail");
    assert_eq!(err.raw_os_error(), Some(libc::EPERM));
}

/// A real reply captured from the kernel (RTM_NEWADDR on a nonexistent
/// ifindex, unprivileged): 60-byte NLMSG_ERROR embedding the 40-byte
/// original request.  Locks in the live-kernel reply shape.
#[test]
fn reply_kernel_captured_error() {
    let raw: &[u8] = &[
        0x3c, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, //
        0x00, 0x00, 0x00, 0x00, 0x91, 0xba, 0x02, 0x00, 0xff, 0xff, 0xff,
        0xff, // error = -1 (EPERM)
        0x28, 0x00, 0x00, 0x00, // embedded: original nlmsg_len = 40
        0x14, 0x00, 0x05, 0x05, // type RTM_NEWADDR(20), flags REQUEST|ACK|CREATE|REPLACE
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // seq/pid
        0x02, 0x18, 0x00, 0x0f, 0x27, 0x00, 0x00,
        0x00, // AF_INET, /24, scope, ifindex 9999, pad
        0x08, 0x00, 0x01, 0x00, 0xc0, 0x00, 0x02, 0x05, // IFA_ADDRESS 192.0.2.5
        0x08, 0x00, 0x02, 0x00, 0xc0, 0x00, 0x02, 0x05, // IFA_LOCAL 192.0.2.5
    ];
    let err = parse_reply(raw).expect_err("error reply must fail");
    assert_eq!(err.raw_os_error(), Some(libc::EPERM));
}

/// Regression for the bug found by the e2e topology VM test: a reply read
/// through a fully-initialized buffer yields a zero-filled region, which
/// used to be fed to the parser (nlmsg_len == 0).  It must produce a clean
/// parse error, not a panic or a bogus success.
#[test]
fn reply_zero_filled_is_rejected() {
    let err = parse_reply(&[0u8; 36]).expect_err("zero-filled reply must be rejected");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
}
