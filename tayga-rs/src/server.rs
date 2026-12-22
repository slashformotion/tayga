//! The packet forwarding runtime: the port of `tun_read` (tun.c), the worker
//! threads and main loop of `tayga.c`, and the signal handling.
//!
//! Threading model (see plan §3 note 3): the C polls the main tun fd and
//! signal pipe with a 45 s timeout and spawns one blocking worker thread per
//! additional multi-queue tun fd.  The port gives every queue its own
//! blocking reader thread, runs cache/dynamic maintenance on a dedicated
//! thread, and serves signals on the main thread via `signal-hook`.  The
//! shutdown latency profile is equivalent; the structure differs.
//!
//! Locking: the C protects the maps with `map_mutex` and the cache with
//! `cache_mutex`, documenting a lock order (map before cache).  The port
//! keeps both inside one `AddrMap`, guarded by a single mutex -- the whole
//! translation of a packet is serialized.  This is a deliberate
//! correctness-first divergence: no lock-order invariant can be violated,
//! and the emitted bytes are unaffected.

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use signal_hook::consts::signal::{SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGUSR1, SIGUSR2};
use signal_hook::iterator::Signals;

use crate::addrmap::AddrMap;
use crate::log::{
    journal_cleanup, opt, LOG_CRIT, LOG_DEBUG, LOG_ERR, LOG_INFO, LOG_NOTICE, LOG_WARNING,
};
use crate::nat64::{Nat64, PacketSink, Pkt};
use crate::slog;
use crate::tun::{tun_get_proto, TunDevice, ETH_P_IP, ETH_P_IPV6, TUN_PI_LEN};
use crate::types::{Config, CACHE_CHECK_INTERVAL, POOL_CHECK_INTERVAL};

/// Size of the receive buffer: `RECV_BUF_SIZE` (tayga.h), 65536 plus the
/// 4-byte `tun_pi` header.
pub const RECV_BUF_SIZE: usize = 65536 + TUN_PI_LEN;

/// The shared translation state: the mapping tables (with cache and dynamic
/// pool) plus the 6to4 identification generator.
pub struct Shared {
    pub maps: AddrMap,
    /// `static uint32_t ident` inside `xlate_header_6to4` (nat64.c): shared
    /// by every translation, like the C's function-local static.
    pub ident: u32,
}

/// The server runtime shared by all threads.
pub struct Runtime {
    /// The validated configuration.  `mtu` is updated to the device MTU
    /// after `tun_setup`, as the C writes `gcfg.mtu`.
    pub cfg: Config,
    pub shared: Mutex<Shared>,
    /// The global `now`, refreshed by the maintenance thread (the C refreshes
    /// it once per poll iteration; workers read the same global).
    pub now: Arc<AtomicI64>,
}

/// Output sink writing to a tun queue: the port of the
/// `writev(gcfg.tun_fd, iov, n)` call sites in nat64.c.
struct TunSink<'a> {
    dev: &'a TunDevice,
}

impl PacketSink for TunSink<'_> {
    fn send(&mut self, bufs: &[&[u8]]) -> std::io::Result<()> {
        let total: Vec<u8> = bufs.concat();
        let n = self.dev.send(&total)?;
        if n != total.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "short write to tun device",
            ));
        }
        Ok(())
    }
}

/// Port of `tun_read` (tun.c): read one frame from a tun queue and run it
/// through the translation core.
pub fn tun_read(rt: &Runtime, dev: &TunDevice, recv_buf: &mut [u8]) {
    let ret = match dev.recv(recv_buf) {
        Ok(n) => n,
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return,
        Err(e) => {
            slog!(LOG_ERR, "received error when reading from tun device: {e}");
            return;
        }
    };
    if ret < TUN_PI_LEN {
        slog!(LOG_WARNING, "short read from tun device ({ret} bytes)");
        return;
    }
    if ret == RECV_BUF_SIZE {
        slog!(LOG_WARNING, "dropping oversized packet");
        return;
    }

    let proto = tun_get_proto(&recv_buf[..TUN_PI_LEN]);
    // The port hands the translation core an owned copy of the datagram
    // (the C parses it in place inside the shared receive buffer).
    let mut p = Pkt::new(recv_buf[TUN_PI_LEN..ret].to_vec());

    let mut shared = rt.shared.lock().expect("map lock");
    let now = rt.now.load(Ordering::Relaxed);
    let ident = shared.ident;
    let mut nat = Nat64::new(&rt.cfg, &mut shared.maps, now);
    nat.ident = ident;
    let mut sink = TunSink { dev };
    match proto {
        ETH_P_IP => nat.handle_ip4(&mut p, &mut sink),
        ETH_P_IPV6 => nat.handle_ip6(&mut p, &mut sink),
        _ => {
            drop(shared);
            slog!(
                LOG_WARNING,
                "Dropping unknown proto {proto:04x} from tun device"
            );
            return;
        }
    }
    shared.ident = nat.ident;
}

/// Worker thread body (`worker` in tayga.c): a blocking read loop over one
/// tun queue with its own receive buffer.
fn worker(rt: Arc<Runtime>, dev: TunDevice, idx: usize) {
    let mut recv_buf = vec![0u8; RECV_BUF_SIZE];
    slog!(LOG_DEBUG, "Starting worker thread {idx}");
    loop {
        tun_read(&rt, &dev, &mut recv_buf);
    }
}

/// The maintenance thread: replaces the timing half of the C main loop
/// (`addrmap_maint` / `dynamic_maint` call sites), refreshing `now` on the
/// same cadence.
fn maint_loop(rt: Arc<Runtime>) {
    // config_init() zeroes both timestamps in the C, so the first pass runs
    // immediately.
    let mut last_cache_maint: i64 = 0;
    let mut last_dynamic_maint: i64 = 0;
    loop {
        std::thread::sleep(Duration::from_secs(u64::from(CACHE_CHECK_INTERVAL)));
        let now = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        )
        .unwrap_or(0);
        rt.now.store(now, Ordering::Relaxed);

        if last_cache_maint + i64::from(CACHE_CHECK_INTERVAL) < now || last_cache_maint > now {
            let mut shared = rt.shared.lock().expect("map lock");
            shared.maps.maint(now);
            last_cache_maint = now;
        }
        if rt.cfg.dynamic_pool.is_some()
            && (last_dynamic_maint + i64::from(POOL_CHECK_INTERVAL) < now
                || last_dynamic_maint > now)
        {
            let mut shared = rt.shared.lock().expect("map lock");
            shared.maps.dynamic_maint(now, false);
            last_dynamic_maint = now;
        }
    }
}

/// Port of `signal_read` (tayga.c): HUP reloads the map file and flushes the
/// dynamic pool; everything else exits cleanly.  Runs on the main thread.
fn signal_loop(rt: &Runtime) -> ! {
    let mut signals = Signals::new([SIGINT, SIGHUP, SIGUSR1, SIGUSR2, SIGQUIT, SIGTERM])
        .expect("signal registration");
    for sig in signals.forever() {
        if sig == SIGHUP {
            slog!(LOG_DEBUG, "Received SIGHUP, reloading");
            // Reload map-file, then flush the dynamic map to file
            let now = rt.now.load(Ordering::Relaxed);
            let mut shared = rt.shared.lock().expect("map lock");
            if let Some(map_file) = &rt.cfg.map_file {
                if let Err(_e) = shared.maps.addrmap_reload(map_file) {
                    // The C ignores the reload failure here (addrmap_reload
                    // logs internally); keep the pool flush going.
                }
            }
            if rt.cfg.dynamic_pool.is_some() {
                shared.maps.dynamic_maint(now, true);
            }
            continue;
        }
        // For any other signal prepare to exit cleanly
        {
            let now = rt.now.load(Ordering::Relaxed);
            let mut shared = rt.shared.lock().expect("map lock");
            if rt.cfg.dynamic_pool.is_some() {
                shared.maps.dynamic_maint(now, true);
            }
        }
        slog!(LOG_NOTICE, "Exiting on signal {sig}");
        // (log output backend cleanup: closelog() / journal_cleanup())
        crate::sys::syslog::close();
        journal_cleanup();
        std::process::exit(0);
    }
    unreachable!("signal iterator never ends");
}

/// Launch the reader threads, the maintenance thread and the signal loop.
/// Never returns under normal operation: a signal terminates the process,
/// exactly like the C's `exit(0)` from `signal_read`.
pub fn serve(rt: Arc<Runtime>, setup: crate::tun::TunSetup) -> ! {
    // Reader threads: the main queue is read only when no workers exist
    // (with workers, the C detaches the main queue and the workers read the
    // additional queues).
    let workers = rt.cfg.workers.unwrap_or(0) as usize;
    if workers == 0 {
        let dev = setup.main;
        let rt2 = Arc::clone(&rt);
        std::thread::Builder::new()
            .name("tayga-main-reader".into())
            .spawn(move || worker(rt2, dev, 0))
            .expect("spawn main reader thread");
    }
    for (i, q) in setup.queues.into_iter().enumerate() {
        let rt2 = Arc::clone(&rt);
        std::thread::Builder::new()
            .name(format!("tayga-worker-{i}"))
            .spawn(move || worker(rt2, q, i))
            .expect("spawn worker thread");
    }

    let rt_maint = Arc::clone(&rt);
    std::thread::Builder::new()
        .name("tayga-maint".into())
        .spawn(move || maint_loop(rt_maint))
        .expect("spawn maintenance thread");

    // The signal loop owns the main thread and never returns.
    signal_loop(&rt)
}

/// The `LOG_OPT_*` log_opts bits, re-exported for the log-rate logic if a
/// later phase needs it.
pub use crate::log::opt as log_opts;

/// Silence unused warnings for constants used by main via this module.
#[allow(unused)]
fn unused(_: ()) {
    let _ = (opt::REJECT, LOG_CRIT, LOG_INFO);
}
