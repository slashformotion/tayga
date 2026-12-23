// Probe: what does the kernel actually put on a NETLINK_ROUTE socket in
// reply to an RTM_NEWADDR for a nonexistent ifindex?  Compares three read
// paths: raw libc::recv, netlink-sys Socket::recv on a Vec::with_capacity,
// and netlink-sys Socket::recv_from_full.

use netlink_packet_core::{
    NetlinkHeader, NetlinkMessage, NetlinkPayload, NLM_F_ACK, NLM_F_CREATE, NLM_F_REPLACE,
    NLM_F_REQUEST,
};
use netlink_packet_route::{
    address::{AddressAttribute, AddressMessage, AddressScope},
    AddressFamily, RouteNetlinkMessage,
};

fn build_request() -> Vec<u8> {
    let mut msg = AddressMessage::default();
    msg.header.family = AddressFamily::Inet;
    msg.header.prefix_len = 24;
    msg.header.scope = AddressScope::Universe;
    msg.header.index = 9999; // nonexistent
    msg.attributes = vec![
        AddressAttribute::Address("192.0.2.5".parse().unwrap()),
        AddressAttribute::Local("192.0.2.5".parse().unwrap()),
    ];
    let mut nl = NetlinkMessage::new(
        NetlinkHeader::default(),
        NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewAddress(msg)),
    );
    nl.header.flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
    nl.finalize();
    let mut buf = vec![0u8; nl.buffer_len()];
    nl.serialize(&mut buf);
    buf
}

fn main() {
    let req = build_request();

    // ---- path 1: raw libc ---------------------------------------------
    unsafe {
        let fd = libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        );
        assert!(fd >= 0);
        let sent = libc::send(fd, req.as_ptr() as *const libc::c_void, req.len(), 0);
        println!("[raw] sent {sent}");
        let mut buf = [0u8; 256];
        let n = libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, 256, 0);
        println!("[raw] recv = {n}");
        if n > 0 {
            println!("[raw] {:02x?}", &buf[..n as usize]);
            match NetlinkMessage::<RouteNetlinkMessage>::deserialize(&buf[..n as usize]) {
                Ok(p) => println!("[raw] parsed: {p:?}"),
                Err(e) => println!("[raw] PARSE ERROR: {e}"),
            }
        }
        libc::close(fd);
    }

    // ---- path 2: netlink-sys recv into Vec::with_capacity --------------
    {
        let socket = netlink_sys::Socket::new(netlink_sys::protocols::NETLINK_ROUTE).unwrap();
        socket.send(&req, 0).unwrap();
        let mut reply = Vec::with_capacity(4096);
        let len = socket.recv(&mut reply, 0).unwrap();
        println!("[nl-sys] recv = {len}, vec len = {}", reply.len());
        println!("[nl-sys] {:02x?}", &reply[..len.min(80)]);
        match NetlinkMessage::<RouteNetlinkMessage>::deserialize(&reply[..len]) {
            Ok(p) => println!("[nl-sys] parsed: {p:?}"),
            Err(e) => println!("[nl-sys] PARSE ERROR: {e}"),
        }
    }

    // ---- path 3: netlink-sys recv_from_full ----------------------------
    {
        let socket = netlink_sys::Socket::new(netlink_sys::protocols::NETLINK_ROUTE).unwrap();
        socket.send(&req, 0).unwrap();
        let (buf, addr) = socket.recv_from_full().unwrap();
        println!("[full] recv = {} from {}", buf.len(), addr);
        println!("[full] {:02x?}", &buf[..buf.len().min(80)]);
        match NetlinkMessage::<RouteNetlinkMessage>::deserialize(&buf) {
            Ok(p) => println!("[full] parsed: {p:?}"),
            Err(e) => println!("[full] PARSE ERROR: {e}"),
        }
    }
}
