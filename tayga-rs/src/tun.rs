//! `tun.c` port -- tunnel interface routines.
//!
//! The C version opens `/dev/net/tun` directly, issues `TUNSETIFF` with
//! `IFF_TUN | IFF_MULTI_QUEUE`, queries the MTU via `SIOCGIFMTU`, and
//! configures addresses/routes through raw netlink.  This port uses the
//! `tun-rs` crate for the device, `netlink.rs` (via `netlink-packet-route`)
//! for the interface configuration, and keeps the two ioctls no crate
//! exposes in `sys`.

use std::net::IpAddr;
use std::os::fd::AsRawFd;

use crate::log::{LOG_CRIT, LOG_INFO, LOG_NOTICE};
use crate::slog;
use crate::types::{Config, TunAddr, MTU_MIN};
use netlink_packet_route::link::LinkFlags;
use tun_rs::{DeviceBuilder, Layer};

/// Wrapper around a tun queue, mirroring the parts of `tun_setup` (tun.c)
/// tayga uses.
pub struct TunDevice {
    dev: tun_rs::SyncDevice,
}

/// Result of the run-mode device setup, mirroring the state `tun_setup`
/// leaves behind in the C code.
pub struct TunSetup {
    /// The main queue fd.  Detached from the device when `queues` is
    /// non-empty (workers own the queues); used directly for reads when
    /// multiqueue is disabled (`workers == 0`).
    pub main: TunDevice,
    /// One additional queue per worker thread (`tun_fd_addl[]`).
    pub queues: Vec<TunDevice>,
    pub mtu: u16,
    pub ifidx: u32,
}

impl TunDevice {
    fn open_builder(tundev: &str, multi_queue: bool) -> DeviceBuilder {
        DeviceBuilder::new()
            .name(tundev)
            .layer(Layer::L3)
            .packet_information(true)
            .with(|b| {
                #[cfg(target_os = "linux")]
                b.multi_queue(multi_queue);
                let _ = multi_queue;
            })
    }

    /// Open (or create) the tun device named `tundev`.
    ///
    /// Tayga always opens the device with `IFF_TUN | IFF_MULTI_QUEUE` and
    /// *without* `IFF_NO_PI`, so every packet is preceded by a 4-byte
    /// `struct tun_pi` carrying the address family (`tun.c`, and the
    /// `TUN_SET_PROTO`/`TUN_GET_PROTO` macros in `tayga.h`).
    pub fn open(tundev: &str, multi_queue: bool) -> std::io::Result<Self> {
        let dev = Self::open_builder(tundev, multi_queue).build_sync()?;
        Ok(TunDevice { dev })
    }

    /// Device name as the kernel sees it.
    pub fn name(&self) -> std::io::Result<String> {
        self.dev.name()
    }

    /// Query the MTU (`SIOCGIFMTU` in `tun_setup`).
    pub fn mtu(&self) -> std::io::Result<u16> {
        self.dev.mtu()
    }

    /// `TUNSETPERSIST 1` for `--mktun` (tun.c).
    pub fn persist(&self) -> std::io::Result<()> {
        self.dev.persist()
    }

    /// `TUNSETOWNER 0` / `TUNSETGROUP 0` for `--mktun` (tun.c).
    pub fn set_owner_group_root(&self) -> std::io::Result<()> {
        self.dev.user(0)?;
        self.dev.group(0)?;
        Ok(())
    }

    /// `TUNSETPERSIST 0` for `--rmtun` (tun.c).
    pub fn unset_persist(&self) -> std::io::Result<()> {
        crate::sys::tun_unset_persist(self.dev.as_raw_fd())
    }

    /// Detach this queue from the device (`IFF_DETACH_QUEUE`); used on the
    /// main queue when worker threads own the additional queues (tun.c).
    pub fn detach_queue(&self) -> std::io::Result<()> {
        crate::sys::tun_set_queue(self.dev.as_raw_fd(), false)
    }

    /// Open an additional queue of a multi-queue device (`try_clone` in the
    /// tun-rs multi-queue model, matching the per-worker `open("/dev/net/tun")
    /// + TUNSETIFF` loop in `tun_setup`).
    pub fn try_clone(&self) -> std::io::Result<Self> {
        Ok(TunDevice {
            dev: self.dev.try_clone()?,
        })
    }

    /// Blocking read of one packet into `buf` (including the 4-byte
    /// `tun_pi` header), mirroring `tun_read`'s `read()`.
    pub fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.dev.recv(buf)
    }

    /// Write one packet (including the `tun_pi` header).
    pub fn send(&self, buf: &[u8]) -> std::io::Result<usize> {
        self.dev.send(buf)
    }
}

/// Port of the `do_mktun` branch of `tun_setup` (tun.c): create the device
/// persistently with root ownership.
pub fn tun_mktun(cfg: &Config) -> std::io::Result<()> {
    let tundev = cfg.tundev.as_deref().expect("validated config has tundev");
    let dev = TunDevice::open(tundev, true)?;
    dev.persist()?;
    dev.set_owner_group_root()?;
    slog!(LOG_NOTICE, "Created persistent tun device {tundev}");
    Ok(())
}

/// Port of the `do_rmtun` branch of `tun_setup` (tun.c).
pub fn tun_rmtun(cfg: &Config) -> std::io::Result<()> {
    let tundev = cfg.tundev.as_deref().expect("validated config has tundev");
    let dev = TunDevice::open(tundev, true)?;
    dev.unset_persist()?;
    slog!(LOG_NOTICE, "Removed persistent tun device {tundev}");
    Ok(())
}

/// Port of the run-mode path of `tun_setup` (tun.c): attach to the device,
/// check the MTU, apply `tun-up` / `tun-ip` / `tun-route` configuration, and
/// open the per-worker queues.
pub fn tun_setup(cfg: &Config) -> std::io::Result<TunSetup> {
    let tundev = cfg.tundev.as_deref().expect("validated config has tundev");

    // Open the device with multiqueue enabled (C: IFF_TUN | IFF_MULTI_QUEUE).
    // The C version keeps the additional queues open non-blockingly; our
    // worker threads do blocking reads instead, matching the thread-per-queue
    // design.
    let main = TunDevice::open(tundev, true)?;

    // Query MTU (C: SIOCGIFMTU); must be at least MTU_MIN.
    let mtu = main.mtu()?;
    if mtu < MTU_MIN {
        slog!(
            LOG_CRIT,
            "MTU of {mtu} is too small, must be at least {MTU_MIN}"
        );
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "MTU too small",
        ));
    }
    slog!(LOG_INFO, "Using tun device {tundev} with MTU {mtu}");

    // Get our own device ID for the netlink setup operations
    let ifidx = crate::netlink::if_nametoindex(tundev)?;

    // Bring tun device up (tun-up yes)
    if cfg.tun_up {
        crate::netlink::set_if_flags(ifidx, LinkFlags::Up, LinkFlags::Up)?;
        slog!(LOG_INFO, "Tun device {tundev} is UP");
    }

    // Add addresses (tun-ip): the C iterates the v4 list then the v6 list.
    for addr in cfg
        .tun_addrs
        .iter()
        .filter(|a| matches!(a, TunAddr::V4 { .. }))
    {
        let (ip, plen) = match addr {
            TunAddr::V4 { addr, prefix_len } => (IpAddr::V4(*addr), *prefix_len),
            TunAddr::V6 { .. } => unreachable!("filtered above"),
        };
        crate::netlink::addr_modify(ifidx, ip, plen, true)?;
        slog!(
            LOG_INFO,
            "Added IPv4 address {ip}/{plen} to tun device {tundev}"
        );
    }
    for addr in cfg
        .tun_addrs
        .iter()
        .filter(|a| matches!(a, TunAddr::V6 { .. }))
    {
        let (ip, plen) = match addr {
            TunAddr::V6 { addr, prefix_len } => (IpAddr::V6(*addr), *prefix_len),
            TunAddr::V4 { .. } => unreachable!("filtered above"),
        };
        crate::netlink::addr_modify(ifidx, ip, plen, true)?;
        slog!(
            LOG_INFO,
            "Added IPv6 address {ip}/{plen} to tun device {tundev}"
        );
    }

    // Add routes (tun-route)
    for route in cfg
        .tun_routes
        .iter()
        .filter(|a| matches!(a, TunAddr::V4 { .. }))
    {
        let (ip, plen) = match route {
            TunAddr::V4 { addr, prefix_len } => (IpAddr::V4(*addr), *prefix_len),
            TunAddr::V6 { .. } => unreachable!("filtered above"),
        };
        crate::netlink::route_dev_modify(ifidx, ip, plen, true)?;
        slog!(
            LOG_INFO,
            "Added IPv4 route {ip}/{plen} to tun device {tundev}"
        );
    }
    for route in cfg
        .tun_routes
        .iter()
        .filter(|a| matches!(a, TunAddr::V6 { .. }))
    {
        let (ip, plen) = match route {
            TunAddr::V6 { addr, prefix_len } => (IpAddr::V6(*addr), *prefix_len),
            TunAddr::V4 { .. } => unreachable!("filtered above"),
        };
        crate::netlink::route_dev_modify(ifidx, ip, plen, true)?;
        slog!(
            LOG_INFO,
            "Added IPv6 route {ip}/{plen} to tun device {tundev}"
        );
    }

    // Setup multiqueue additional queues (one per worker)
    let workers = cfg.workers.unwrap_or(0) as usize;
    let mut queues = Vec::with_capacity(workers);
    for _ in 0..workers {
        queues.push(main.try_clone()?);
    }

    // Disable the main queue when workers own the queues (tun.c)
    if workers > 0 {
        if let Err(e) = main.detach_queue() {
            slog!(LOG_CRIT, "Unable to detach main queue: {e}");
            return Err(e);
        }
    }

    Ok(TunSetup {
        main,
        queues,
        mtu,
        ifidx,
    })
}

/// The 4-byte `struct tun_pi` packet information header (Linux): two bytes
/// of flags followed by two bytes of protocol in network byte order.
/// (`tayga.h` defines the layout for Linux; FreeBSD uses a different 4-byte
/// form handled by the platform module.)
pub const TUN_PI_LEN: usize = 4;

/// Set the protocol field of a `tun_pi` header (`TUN_SET_PROTO`).
/// `proto` is `ETH_P_IP` (0x0800) or `ETH_P_IPV6` (0x86dd).
pub fn tun_set_proto(pi: &mut [u8], proto: u16) {
    pi[0] = 0;
    pi[1] = 0;
    pi[2..4].copy_from_slice(&proto.to_be_bytes());
}

/// Read the protocol field of a `tun_pi` header (`TUN_GET_PROTO`).
pub fn tun_get_proto(pi: &[u8]) -> u16 {
    u16::from_be_bytes([pi[2], pi[3]])
}

/// `ETH_P_IP`
pub const ETH_P_IP: u16 = 0x0800;
/// `ETH_P_IPV6`
pub const ETH_P_IPV6: u16 = 0x86dd;
