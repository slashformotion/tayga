//! `tun.c` netlink routines port -- interface flags, addresses, routes.
//!
//! The C version hand-builds `struct nlmsghdr` messages in a `char buf[256]`
//! with the `NLMSG_*`/`RTA_*` macros (`netlink_set_if_flags`,
//! `netlink_addr_modify`, `netlink_route_dev_modify`).  This port builds the
//! same messages with `netlink-packet-route` and sends them over
//! `netlink-sys`, waiting for the `NLM_F_ACK` reply exactly like
//! `netlink_wait_for_ack` does.
//!
//! Message layout fidelity with the C builders is enforced by golden byte
//! tests in `tests/netlink.rs`.

use std::net::IpAddr;
use std::os::fd::RawFd;

use netlink_packet_core::{
    NetlinkHeader, NetlinkMessage, NetlinkPayload, NLM_F_ACK, NLM_F_CREATE, NLM_F_REPLACE,
    NLM_F_REQUEST,
};
use netlink_packet_route::{
    address::{AddressAttribute, AddressMessage, AddressScope},
    link::{LinkFlags, LinkLayerType, LinkMessage},
    route::{RouteAttribute, RouteHeader, RouteMessage, RouteProtocol, RouteScope, RouteType},
    AddressFamily, RouteNetlinkMessage,
};

/// Message header common to all our requests, mirroring the C setup:
/// `NLM_F_REQUEST | NLM_F_ACK`, `nlmsg_seq = 1`, `nlmsg_pid = getpid()`.
fn header(flags: u16) -> NetlinkHeader {
    let mut h = NetlinkHeader::default();
    h.flags = flags;
    h.sequence_number = 1;
    h.port_number = std::process::id();
    h
}

/// Build the `RTM_NEWLINK` message of `netlink_set_if_flags` (tun.c): set
/// `flags` bits that are set in `change` on the given interface.
pub fn build_set_if_flags(
    ifidx: u32,
    flags: LinkFlags,
    change: LinkFlags,
) -> NetlinkMessage<RouteNetlinkMessage> {
    let mut msg = LinkMessage::default();
    msg.header.interface_family = AddressFamily::Unspec;
    msg.header.index = ifidx;
    // zero, as in the C (uninitialized/arphrd-0 header)
    msg.header.link_layer_type = LinkLayerType::Netrom;
    msg.header.flags = flags;
    msg.header.change_mask = change;
    NetlinkMessage::new(
        header(NLM_F_REQUEST | NLM_F_ACK),
        NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(msg)),
    )
}

/// Build the `RTM_NEWADDR`/`RTM_DELADDR` message of `netlink_addr_modify`
/// (tun.c): add (`add`) or delete an address with `prefix_len` on the
/// interface.  `IFA_LOCAL` is emitted for IPv4 only, matching the C.
pub fn build_addr_modify(
    ifidx: u32,
    addr: IpAddr,
    prefix_len: u8,
    add: bool,
) -> NetlinkMessage<RouteNetlinkMessage> {
    let (family, scope) = match addr {
        IpAddr::V4(_) => (AddressFamily::Inet, AddressScope::Universe),
        IpAddr::V6(_) => (AddressFamily::Inet6, AddressScope::Universe),
    };
    let mut attributes = vec![AddressAttribute::Address(addr)];
    // IFA_LOCAL only meaningful for IPv4
    if matches!(addr, IpAddr::V4(_)) {
        attributes.push(AddressAttribute::Local(addr));
    }
    let mut msg = AddressMessage::default();
    msg.header.family = family;
    msg.header.prefix_len = prefix_len;
    msg.header.scope = scope;
    msg.header.index = ifidx;
    msg.attributes = attributes;

    let flags = if add {
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE
    } else {
        NLM_F_REQUEST | NLM_F_ACK
    };
    let inner = if add {
        RouteNetlinkMessage::NewAddress(msg)
    } else {
        RouteNetlinkMessage::DelAddress(msg)
    };
    NetlinkMessage::new(header(flags), NetlinkPayload::InnerMessage(inner))
}

/// Build the `RTM_NEWROUTE`/`RTM_DELROUTE` message of
/// `netlink_route_dev_modify` (tun.c): a unicast route to `dst/prefix_len`
/// scoped `RT_SCOPE_LINK` out of interface `ifidx`.
pub fn build_route_dev(
    ifidx: u32,
    dst: IpAddr,
    prefix_len: u8,
    add: bool,
) -> NetlinkMessage<RouteNetlinkMessage> {
    let family = match dst {
        IpAddr::V4(_) => AddressFamily::Inet,
        IpAddr::V6(_) => AddressFamily::Inet6,
    };
    let mut msg = RouteMessage::default();
    msg.header.address_family = family;
    msg.header.destination_prefix_length = prefix_len;
    msg.header.table = RouteHeader::RT_TABLE_MAIN;
    msg.header.protocol = RouteProtocol::Boot;
    msg.header.scope = RouteScope::Link;
    msg.header.kind = RouteType::Unicast;
    msg.attributes = vec![
        RouteAttribute::Destination(dst.into()),
        RouteAttribute::Oif(ifidx),
    ];

    let flags = if add {
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE
    } else {
        NLM_F_REQUEST | NLM_F_ACK
    };
    let inner = if add {
        RouteNetlinkMessage::NewRoute(msg)
    } else {
        RouteNetlinkMessage::DelRoute(msg)
    };
    NetlinkMessage::new(header(flags), NetlinkPayload::InnerMessage(inner))
}

fn serialize(msg: &mut NetlinkMessage<RouteNetlinkMessage>) -> Vec<u8> {
    msg.finalize();
    let mut buf = vec![0u8; msg.buffer_len()];
    msg.serialize(&mut buf);
    buf
}

/// Interpret a netlink reply: an ACK (an `NLMSG_ERROR` message with a zero
/// error code) is success, a non-zero error code maps to the corresponding
/// `io::Error`, and anything else is unexpected.  Split out of
/// `send_and_wait` so it can be unit-tested (`pub` for the integration
/// tests only -- not meant as public API).
pub fn parse_reply(reply: &[u8]) -> std::io::Result<()> {
    let parsed = NetlinkMessage::<RouteNetlinkMessage>::deserialize(reply)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    match parsed.payload {
        // In netlink-packet-core, an ACK is an Error message with a zero
        // (None) code -- there is no separate Ack variant.
        NetlinkPayload::Error(e) if e.code.is_none() => Ok(()),
        NetlinkPayload::Error(e) => {
            let code = e.code.map(|c| c.get()).unwrap_or(-1);
            Err(std::io::Error::from_raw_os_error(-code))
        }
        NetlinkPayload::InnerMessage(_) => {
            // Unexpected: we asked for an ACK and got a message back
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "netlink: response not received",
            ))
        }
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "netlink: unexpected response",
        )),
    }
}

/// Send a request on a fresh `NETLINK_ROUTE` socket and wait for the ACK,
/// the combined equivalent of the C `send` + `netlink_wait_for_ack`.
fn send_and_wait(mut msg: NetlinkMessage<RouteNetlinkMessage>) -> std::io::Result<()> {
    use netlink_sys::{protocols::NETLINK_ROUTE, Socket};

    let buf = serialize(&mut msg);
    let socket = Socket::new(NETLINK_ROUTE)?;
    socket.send(&buf, 0)?;

    // NOTE: `Socket::recv` takes a `bytes::BufMut` and writes into the
    // buffer's *spare capacity* (starting at `len`), advancing `len` by the
    // byte count.  A fully-initialized `vec![0; N]` has no spare capacity,
    // so the crate would grow the vec and the reply would land at offset N
    // -- reading `reply[..len]` then yields zeros and the parse fails with
    // "length field says 0" (found by the e2e topology VM test; the
    // kernel's reply itself was fine).  An empty vec with reserved capacity
    // makes the reply land at offset 0.
    let mut reply = Vec::with_capacity(4096);
    let len = socket.recv(&mut reply, 0)?;
    parse_reply(&reply[..len])
}

/// Port of `netlink_set_if_flags` (tun.c).
pub fn set_if_flags(ifidx: u32, flags: LinkFlags, change: LinkFlags) -> std::io::Result<()> {
    send_and_wait(build_set_if_flags(ifidx, flags, change))
}

/// Port of `netlink_addr_modify` (tun.c).
pub fn addr_modify(ifidx: u32, addr: IpAddr, prefix_len: u8, add: bool) -> std::io::Result<()> {
    send_and_wait(build_addr_modify(ifidx, addr, prefix_len, add))
}

/// Port of `netlink_route_dev_modify` (tun.c).
pub fn route_dev_modify(ifidx: u32, dst: IpAddr, prefix_len: u8, add: bool) -> std::io::Result<()> {
    send_and_wait(build_route_dev(ifidx, dst, prefix_len, add))
}

/// Port of the `if_nametoindex` call in `tun_setup` (tun.c).
pub fn if_nametoindex(name: &str) -> std::io::Result<u32> {
    let cstr = std::ffi::CString::new(name)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad ifname"))?;
    // SAFETY: cstr is a valid NUL-terminated string.
    let idx = unsafe { libc::if_nametoindex(cstr.as_ptr()) };
    if idx == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(idx)
}

/// Return the raw fd of a socket (used by tests to inject our own socket).
#[allow(dead_code)]
pub type RawSocketFd = RawFd;
