//! `dynamic.c` port -- dynamic address mapper.
//!
//! The C code represents the pool as three intrusive lists (`mapped_list`,
//! `dormant_list`, `free_list` of gap ranges) plus per-entry nodes.  The
//! port keeps the same semantics with owned containers:
//!
//! - `free`: the gap list, ascending by address; element 0 is the pool head
//!   (`free_head`).  Each range `(addr, count)` means "count free addresses
//!   after `addr`"; an allocated entry's own gap node has `addr ==` its
//!   allocated address, so freeing merges into the list predecessor exactly
//!   like the C `f = list_entry(d->free.list.prev, ...)` merge.
//! - `mapped`: insertion order, newest first (the C `list_add` head insert;
//!   C's `list_add` unlinks from the current list first, so membership
//!   moves are a remove + push-front).
//! - `dormant`: descending `last_use` (the C sorted-insert order), so the
//!   tail is the least recently used entry.
//!
//! Deviation: the C reassignment hash base interprets `s6_addr32` words in
//! host byte order; the port uses big-endian words.  This only affects
//! *which* free address is preferred, not behavior.

use std::collections::{HashMap, VecDeque};
use std::io::BufRead;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use crate::addrmap::{calc_ip4_mask, calc_ip6_mask, validate_ip6_addr};
use crate::log::{LOG_ERR, LOG_INFO, LOG_NOTICE};
use crate::slog;
use crate::types::{addr4_in_net, Map4, Map6, MapStore, MapType};

/// `MAP_FILE` / `TMP_MAP_FILE` (dynamic.c).
pub const MAP_FILE: &str = "dynamic.map";
pub const TMP_MAP_FILE: &str = "dynamic.map~~";

/// One gap range: `count` free addresses after `addr` (host order),
/// mirroring `struct free_addr`.
#[derive(Debug, Clone, Copy)]
struct FreeRange {
    addr: u32,
    count: u32,
}

/// A dynamically assigned mapping, mirroring `struct map_dynamic`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DynEntry {
    pub addr6: Ipv6Addr,
    pub last_use: i64,
    /// `false` = on the mapped list, `true` = on the dormant list.
    dormant: bool,
    /// Whether a cache entry is linked to this map (`d->cache_entry != NULL`).
    has_cache_link: bool,
    /// The linked cache entry's `last_use`, when linked (the map file writer
    /// prefers the cache timestamp).
    cache_last_use: Option<i64>,
    /// Arena id of this entry's map slots.
    id: crate::types::MapId,
}

/// Runtime dynamic pool state, mirroring `struct dynamic_pool`.
pub struct DynamicPool {
    /// The pool prefix, mirroring `pool->map4` (with its arena slot id).
    pub prefix: Map4,
    pub prefix_id: crate::types::MapId,
    entries: HashMap<Ipv4Addr, DynEntry>,
    free: Vec<FreeRange>,
    mapped: VecDeque<Ipv4Addr>,
    dormant: Vec<Ipv4Addr>,
    /// `gcfg.map_write_pending`
    pub map_write_pending: bool,
    /// `gcfg.last_map_write`
    pub last_map_write: i64,
}

impl DynamicPool {
    /// Build the runtime pool from the parsed configuration, mirroring the
    /// tail of `config_dynamic_pool` (conffile.c): `free_head` covers the
    /// whole pool minus the network address.
    pub fn new(prefix: Map4, prefix_id: crate::types::MapId) -> Self {
        let base = u32::from(prefix.addr);
        let count = (1u32 << (32 - prefix.prefix_len as u32)) - 1;
        DynamicPool {
            prefix,
            prefix_id,
            entries: HashMap::new(),
            free: vec![FreeRange { addr: base, count }],
            mapped: VecDeque::new(),
            dormant: Vec::new(),
            map_write_pending: false,
            last_map_write: 0,
        }
    }

    /// Access to the entry table (used by the mapping facade).
    pub(crate) fn entries_mut(&mut self) -> &mut HashMap<Ipv4Addr, DynEntry> {
        &mut self.entries
    }

    /// The IPv6 address currently mapped to `addr4`, if any.
    pub fn addr6_of(&self, addr4: Ipv4Addr) -> Option<Ipv6Addr> {
        self.entries.get(&addr4).map(|e| e.addr6)
    }

    fn max_offset(&self) -> u32 {
        (1u32 << (32 - self.prefix.prefix_len as u32)) - 1
    }

    /// Port of `alloc_map_dynamic` (dynamic.c): carve `addr` out of the gap
    /// range at `node_idx`.  Does not touch the map lists; callers follow up
    /// with `move_to_mapped` or `move_to_dormant` (as `move_to_mapped` /
    /// `move_to_dormant` do in C).
    fn alloc_at(&mut self, node_idx: usize, addr: u32, addr6: Ipv6Addr, id: crate::types::MapId) {
        let f = self.free[node_idx];
        let free_count = f.count - (addr - f.addr);
        self.free[node_idx].count = addr - f.addr - 1;
        self.free.insert(
            node_idx + 1,
            FreeRange {
                addr,
                count: free_count,
            },
        );
        let _ = free_count;
        self.entries.insert(
            Ipv4Addr::from(addr),
            DynEntry {
                addr6,
                last_use: 0,
                dormant: false,
                has_cache_link: false,
                cache_last_use: None,
                id,
            },
        );
    }

    /// Port of `move_to_mapped` (dynamic.c): insert the map4/map6 slots and
    /// move the entry to the mapped list (C's `list_add` unlinks from the
    /// dormant list as a side effect).
    fn move_to_mapped(&mut self, store: &mut MapStore, addr4: Ipv4Addr) {
        let entry = self.entries.get_mut(&addr4).expect("pool entry");
        entry.dormant = false;
        let map4 = Map4 {
            addr: addr4,
            mask: calc_ip4_mask(None, 32).unwrap(),
            prefix_len: 32,
            map_type: MapType::DynamicHost,
        };
        let map6 = Map6 {
            addr: entry.addr6,
            mask: calc_ip6_mask(None, 128).unwrap(),
            prefix_len: 128,
            map_type: MapType::DynamicHost,
        };
        // The C code ignores conflicts here (`insert_map4(&d->map4, NULL)`).
        let _ = store.insert_map4(map4, entry.id);
        let _ = store.insert_map6(map6, entry.id);
        self.dormant.retain(|a| *a != addr4);
        self.mapped.retain(|a| *a != addr4);
        self.mapped.push_front(addr4);
    }

    /// Port of `move_to_dormant` (dynamic.c): remove the map slots and
    /// insert into the dormant list keeping descending `last_use` order.
    fn move_to_dormant(&mut self, store: &mut MapStore, addr4: Ipv4Addr) {
        let entry = self.entries.get_mut(&addr4).expect("pool entry");
        entry.dormant = true;
        store.delete_entry(entry.id);
        let last_use = entry.last_use;
        let pos = self
            .dormant
            .partition_point(|a| self.entries[a].last_use >= last_use);
        self.dormant.insert(pos, addr4);
        self.mapped.retain(|a| *a != addr4);
    }

    /// Port of `print_dyn_change` (dynamic.c), gated by the caller's
    /// `dyn_logging` flag (the C checks `gcfg.log_opts & LOG_OPT_DYN`).
    fn log_change(&self, what: &str, addr4: Ipv4Addr) {
        slog!(
            LOG_INFO,
            "DYN: [{}] {} -> {}",
            what,
            addr4,
            self.entries[&addr4].addr6
        );
    }

    /// Port of `assign_dynamic` (dynamic.c): find or create a dynamic
    /// mapping for `addr6`, returning the assigned IPv4 address.
    pub fn assign(
        &mut self,
        store: &mut MapStore,
        addr6: Ipv6Addr,
        dyn_logging: bool,
    ) -> Option<Ipv4Addr> {
        // Reactivation: exact match on a dormant entry
        if let Some(pos) = self
            .dormant
            .iter()
            .position(|a| self.entries[a].addr6 == addr6)
        {
            let addr4 = self.dormant[pos];
            if dyn_logging {
                self.log_change("reactivated", addr4);
            }
            self.move_to_mapped(store, addr4);
            return Some(addr4);
        }

        // Hash the IPv6 address into the pool offset space
        let max = self.max_offset();
        let o = addr6.octets();
        let mut base: u32 = 0;
        for w in 0..4 {
            base = base.wrapping_add(u32::from_be_bytes([
                o[w * 4],
                o[w * 4 + 1],
                o[w * 4 + 2],
                o[w * 4 + 3],
            ]));
            while base & !max != 0 {
                base = (base & max).wrapping_add(base >> (32 - self.prefix.prefix_len as u32));
            }
        }

        let head_addr = self.free[0].addr;
        for i in 0..=max {
            let addr = head_addr | (base.wrapping_add(i) & max);
            // Find the gap range covering this address
            let Some(node_idx) = self
                .free
                .iter()
                .position(|f| f.addr.wrapping_add(f.count) >= addr)
            else {
                continue;
            };
            let f = self.free[node_idx];
            if f.addr >= addr {
                continue;
            }
            let addr4 = Ipv4Addr::from(addr);
            // Allocatable only if the pool prefix itself is the matching map
            match store.find_map4(&addr4) {
                Some(slot) if slot.id == self.prefix_id => {}
                _ => continue,
            }
            let id = store.new_entry(crate::types::MapEntry::DynamicHost);
            self.alloc_at(node_idx, addr, addr6, id);
            if dyn_logging {
                self.log_change("assigned", addr4);
            }
            self.map_write_pending = true;
            self.move_to_mapped(store, addr4);
            return Some(addr4);
        }

        // Pool exhausted: reassign the least recently used dormant entry
        // (the tail of the descending-order dormant list)
        let addr4 = *self.dormant.last()?;
        let entry = self.entries.get_mut(&addr4).expect("pool entry");
        entry.addr6 = addr6;
        if dyn_logging {
            self.log_change("reassigned", addr4);
        }
        self.map_write_pending = true;
        self.move_to_mapped(store, addr4);
        Some(addr4)
    }

    /// Port of `report_ageout` (addrmap.c): the cache entry for `addr4`
    /// aged out; record its timestamp and drop the link.
    pub fn report_ageout(&mut self, addr4: Ipv4Addr, last_use: i64) {
        let Some(entry) = self.entries.get_mut(&addr4) else {
            return;
        };
        if !entry.has_cache_link {
            return;
        }
        entry.last_use = last_use;
        entry.has_cache_link = false;
        entry.cache_last_use = None;
    }

    /// Link a fresh cache entry to this map (`d->cache_entry = c;
    /// c->flags |= CACHE_F_REP_AGEOUT`).
    pub fn link_cache(&mut self, addr4: Ipv4Addr, now: i64) {
        if let Some(entry) = self.entries.get_mut(&addr4) {
            entry.has_cache_link = true;
            entry.cache_last_use = Some(now);
        }
    }

    /// Is the entry for `addr4` currently linked to a cache entry?
    pub fn has_cache_link(&self, addr4: Ipv4Addr) -> bool {
        self.entries
            .get(&addr4)
            .map(|e| e.has_cache_link)
            .unwrap_or(false)
    }

    /// Port of `dynamic_maint` (dynamic.c): age mapped entries to dormant,
    /// expire dormant entries back into the free pool, and flush the map
    /// file when due.
    #[allow(clippy::too_many_arguments)]
    pub fn maint(
        &mut self,
        store: &mut MapStore,
        now: i64,
        shutdown: bool,
        data_dir: Option<&str>,
        dyn_min_lease: i64,
        dyn_max_lease: i64,
        max_commit_delay: i64,
        dyn_logging: bool,
    ) {
        // Dormant mapped entries that no longer have a cache entry
        let mapped: Vec<Ipv4Addr> = self.mapped.iter().copied().collect();
        for addr4 in mapped {
            let Some(entry) = self.entries.get(&addr4) else {
                continue;
            };
            if entry.dormant || entry.has_cache_link {
                continue;
            }
            if entry.last_use + dyn_min_lease < now {
                if dyn_logging {
                    self.log_change("dormant", addr4);
                }
                self.move_to_dormant(store, addr4);
            }
        }

        // Expire dormant entries older than the maximum lease
        while let Some(&oldest) = self.dormant.last() {
            let entry = self.entries[&oldest];
            if entry.last_use + dyn_max_lease >= now {
                break;
            }
            // Merge this entry's range into its list predecessor
            if let Some(idx) = self.free.iter().position(|f| f.addr == u32::from(oldest)) {
                debug_assert!(idx > 0, "pool head is never an allocated entry");
                let merged = self.free[idx].count + 1;
                self.free[idx - 1].count += merged;
                self.free.remove(idx);
            }
            self.dormant.pop();
            self.entries.remove(&oldest);
            self.mapped.retain(|a| *a != oldest);
        }

        // Write the map file if we have a data-dir
        if let Some(dir) = data_dir {
            if shutdown
                || self.map_write_pending
                || self.last_map_write + max_commit_delay < now
                || self.last_map_write > now
            {
                if let Err(e) = self.write_to_file(dir) {
                    slog!(LOG_ERR, "dynamic map write failed: {e}");
                }
                self.last_map_write = now;
                self.map_write_pending = false;
            }
        }
    }

    /// Port of `write_to_file` (dynamic.c): atomic write via a temp file
    /// plus rename.
    pub fn write_to_file(&self, dir: &str) -> std::io::Result<()> {
        use std::io::Write;
        let tmp = PathBuf::from(dir).join(TMP_MAP_FILE);
        let dst = PathBuf::from(dir).join(MAP_FILE);
        let mut out = std::fs::File::create(&tmp)?;

        write!(
            out,
            "###\n###\n### tayga dynamic map database\n###\n\
             ### You can edit this (carefully!) as long as \
             you shut down tayga first\n###\n###\n\
             ### Last written: {}\n###\n###\n\n",
            asctime(now_secs())
        )?;

        // Mapped list (newest first), then dormant list (most recent first)
        for addr4 in self.mapped.iter().chain(self.dormant.iter()) {
            let entry = &self.entries[addr4];
            let ts = entry.cache_last_use.unwrap_or(entry.last_use);
            writeln!(out, "{}\t{}\t{}", addr4, entry.addr6, ts)?;
        }
        drop(out);
        std::fs::rename(&tmp, &dst)?;
        Ok(())
    }

    /// Port of `load_dynamic` (dynamic.c): read the map file and restore
    /// dormant (and recently-used) entries.
    pub fn load(
        &mut self,
        store: &mut MapStore,
        dir: &str,
        now: i64,
        dyn_min_lease: i64,
        dyn_logging: bool,
    ) {
        let path = Path::new(dir).join(MAP_FILE);
        let file = match std::fs::File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(e) => {
                slog!(LOG_ERR, "Unable to open {}/{MAP_FILE}, ignoring: {e}", dir);
                return;
            }
        };
        let reader = std::io::BufReader::new(file);
        let mut count = 0usize;
        for line in reader.lines() {
            let Ok(line) = line else { continue };
            let mut tokens = line
                .split_whitespace()
                .take_while(|t| !t.starts_with('#'))
                .peekable();
            let Some(s4) = tokens.next() else { continue };
            if s4.starts_with('#') {
                continue;
            }
            let malformed = || slog!(LOG_ERR, "Ignoring malformed line in {dir}/{MAP_FILE}");
            let Some(s6) = tokens.next() else {
                malformed();
                continue;
            };
            let Some(stime) = tokens.next() else {
                malformed();
                continue;
            };
            if tokens.next().is_some() {
                malformed();
                continue;
            }
            let (Ok(addr4), Ok(addr6), Ok(last_use)) = (
                s4.parse::<Ipv4Addr>(),
                s6.parse::<Ipv6Addr>(),
                stime.parse::<i64>(),
            ) else {
                malformed();
                continue;
            };
            if last_use <= 0 {
                malformed();
                continue;
            }
            if self.load_map(store, dir, addr6, addr4, last_use) {
                count += 1;
            }
        }

        let mut newest = 0i64;
        for addr4 in &self.dormant {
            newest = newest.max(self.entries[addr4].last_use);
            if dyn_logging {
                self.log_change("loaded", *addr4);
            }
        }
        slog!(
            LOG_INFO,
            "Loaded {count} dynamic {} from {dir}/{MAP_FILE}",
            if count == 1 { "map" } else { "maps" }
        );
        if newest > now {
            slog!(
                LOG_NOTICE,
                "Note: maps in {dir}/{MAP_FILE} are dated in the future"
            );
            for addr4 in &self.dormant {
                self.entries.get_mut(addr4).unwrap().last_use = now - dyn_min_lease;
            }
        } else {
            // Move recently-used dormant entries back to mapped, most
            // recent first (the C pops from the head).
            while let Some(&candidate) = self.dormant.first() {
                if self.entries[&candidate].last_use + dyn_min_lease < now {
                    break;
                }
                self.dormant.remove(0);
                self.move_to_mapped(store, candidate);
            }
        }
    }

    /// Port of `load_map` (dynamic.c): validate one map-file line and add
    /// it as a dormant entry.  Returns true if the entry was added.
    fn load_map(
        &mut self,
        store: &mut MapStore,
        dir: &str,
        addr6: Ipv6Addr,
        addr4: Ipv4Addr,
        last_use: i64,
    ) -> bool {
        // Outside the dynamic pool prefix
        if !addr4_in_net(&addr4, &self.prefix.addr, &self.prefix.mask) {
            slog!(
                LOG_NOTICE,
                "Ignoring map for {addr4} from {dir}/{MAP_FILE} that lies outside dynamic pool prefix"
            );
            return false;
        }
        // Conflicts with a statically-configured map (the C compares the
        // found entry against &pool->map4; None is treated the same way)
        match store.find_map4(&addr4) {
            Some(slot) if slot.id == self.prefix_id => {}
            _ => {
                slog!(
                    LOG_NOTICE,
                    "Ignoring map for {addr4} from {dir}/{MAP_FILE} that conflicts with statically-configured map"
                );
                return false;
            }
        }
        if validate_ip6_addr(addr6).is_err() {
            slog!(
                LOG_NOTICE,
                "Ignoring map for {addr4} from {dir}/{MAP_FILE} with invalid IPv6 address {addr6}"
            );
            return false;
        }
        if store.find_map6(&addr6).is_some() {
            slog!(
                LOG_NOTICE,
                "Ignoring map for {addr6} from {dir}/{MAP_FILE} that conflicts with statically-configured map"
            );
            return false;
        }
        // Duplicate (no free range contains the address)
        let addr = u32::from(addr4);
        let Some(node_idx) = self
            .free
            .iter()
            .position(|f| f.addr.wrapping_add(f.count) >= addr && f.addr < addr)
        else {
            slog!(
                LOG_NOTICE,
                "Ignoring duplicate map for {addr4} from {dir}/{MAP_FILE}"
            );
            return false;
        };
        let id = store.new_entry(crate::types::MapEntry::DynamicHost);
        self.alloc_at(node_idx, addr, addr6, id);
        self.entries.get_mut(&addr4).unwrap().last_use = last_use;
        self.move_to_dormant(store, addr4);
        true
    }
}

/// Current unix timestamp (the C `time(&now)`).
pub fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Format a unix timestamp like C `asctime(gmtime(&t))`:
/// `"Www Mmm dd hh:mm:ss yyyy"` (the C string's trailing newline is added
/// by the writer).
fn asctime(t: i64) -> String {
    // Days since epoch -> civil date (Howard Hinnant's algorithm)
    let secs_of_day = t.rem_euclid(86400);
    let days = t.div_euclid(86400);
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }

    const WDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let wday = (days.rem_euclid(7) + 4) % 7; // 1970-01-01 was a Thursday
    let (h, mi, s) = (
        secs_of_day / 3600,
        (secs_of_day / 60) % 60,
        secs_of_day % 60,
    );
    format!(
        "{} {} {:02} {:02}:{:02}:{:02} {}",
        WDAYS[wday as usize],
        MONTHS[(m - 1) as usize],
        d,
        h,
        mi,
        s,
        y
    )
}
