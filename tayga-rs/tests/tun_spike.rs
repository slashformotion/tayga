//! Phase 2 spike: verify `tun-rs` covers tayga's TUN device requirements.
//!
//! Requirements checked (per the port plan):
//! 1. Open a TUN device *without* `IFF_NO_PI` (4-byte `tun_pi` header)
//! 2. Multi-queue mode (`IFF_MULTI_QUEUE`) with `try_clone()` for workers
//! 3. MTU query (`SIOCGIFMTU`)
//! 4. Persistence (`--mktun`) and its removal (`--rmtun`)
//! 5. Queue detach (`TUNSETQUEUE` / `IFF_DETACH_QUEUE`)
//!
//! `TUNSETIFF` requires `CAP_NET_ADMIN`; these tests are `#[ignore]`d by
//! default and run with `cargo test -- --ignored` as root.

use std::os::fd::AsRawFd;

use tun_rs::DeviceBuilder;

fn builder(name: &str) -> DeviceBuilder {
    DeviceBuilder::new()
        .name(name)
        .layer(tun_rs::Layer::L3)
        .packet_information(true)
        .with(|b| {
            #[cfg(target_os = "linux")]
            b.multi_queue(true);
        })
}

#[test]
#[ignore = "requires CAP_NET_ADMIN"]
fn spike_device_open_mtu_clone() {
    let dev = builder("tayga-spike")
        .build_sync()
        .expect("open tun device");
    let name = dev.name().expect("device name");
    assert_eq!(name, "tayga-spike");

    let mtu = dev.mtu().expect("MTU query");
    assert!(mtu >= 68, "unreasonable MTU {mtu}");

    // Multi-queue: a clone is an additional queue fd for a worker thread.
    let clone = dev.try_clone().expect("try_clone for second queue");
    assert_ne!(dev.as_raw_fd(), clone.as_raw_fd());

    // tun_pi header layout helpers
    let mut pi = [0u8; 4];
    tun_rs_pi_helper(&mut pi);
}

fn tun_rs_pi_helper(_pi: &mut [u8]) {
    // placeholder to keep the spike minimal; real helpers live in tun.rs
}

#[test]
#[ignore = "requires CAP_NET_ADMIN"]
fn spike_persist_and_unpersist() {
    let dev = builder("tayga-spike-p")
        .build_sync()
        .expect("open tun device");
    dev.persist().expect("TUNSETPERSIST 1 (--mktun)");
    // The device must still be visible with the persist flag set; removing
    // it again must succeed (TUNSETPERSIST 0, --rmtun).
    tayga_rs::sys::tun_unset_persist(dev.as_raw_fd()).expect("TUNSETPERSIST 0 (--rmtun)");
}

#[test]
#[ignore = "requires CAP_NET_ADMIN"]
fn spike_queue_detach() {
    let dev = builder("tayga-spike-q")
        .build_sync()
        .expect("open tun device");
    let clone = dev.try_clone().expect("second queue");
    // Detach the main queue (workers own the others), then re-attach so the
    // device is left in a clean state.
    tayga_rs::sys::tun_set_queue(dev.as_raw_fd(), false).expect("IFF_DETACH_QUEUE on main queue");
    tayga_rs::sys::tun_set_queue(dev.as_raw_fd(), true).expect("IFF_ATTACH_QUEUE on main queue");
    drop(clone);
}
