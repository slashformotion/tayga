//! `tayga.h` port -- data model shared across the crate.
//!
//! Structure and constant names mirror the C header; intrusive lists and
//! `container_of` upcasts are replaced by an arena plus id references (see
//! the port plan).  Field semantics follow the C code exactly unless a
//! deviation is documented in a comment.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::addrmap;
use crate::log::{LOG_CRIT, LOG_DEBUG, LOG_WARNING};
use crate::slog;

/// Number of seconds of silence before a map ages out of the cache
/// (`CACHE_MAX_AGE`).
pub const CACHE_MAX_AGE: u32 = 120;
/// Number of seconds between cache ageing passes (`CACHE_CHECK_INTERVAL`).
pub const CACHE_CHECK_INTERVAL: u32 = 5;
/// Number of seconds between dynamic pool ageing passes
/// (`POOL_CHECK_INTERVAL`).
pub const POOL_CHECK_INTERVAL: u32 = 45;
/// Minimum MTU allowed by IPv6 (`MTU_MIN`).
pub const MTU_MIN: u16 = 1280;
/// MTU adjustment for header translation (`MTU_ADJ`).
pub const MTU_ADJ: u32 = 20;
/// Maximum config arguments in parser (`MAX_ARGS`), including the directive.
pub const MAX_ARGS: usize = 10;
/// Maximum number of threads (`MAX_WORKERS`); 0 on platforms without
/// multiqueue support.
#[cfg(target_os = "linux")]
pub const MAX_WORKERS: u32 = 64;
#[cfg(not(target_os = "linux"))]
pub const MAX_WORKERS: u32 = 0;

/// The RFC 6052 / RFC 8215 Well-Known Prefix `64:ff9b::/96`.
///
/// The C code stores `WKPF` as `htonl(0x0064ff9b)` and compares it against
/// `s6_addr32[0]`; the Rust port compares the leading 12 octets directly.
pub fn is_wkpf(addr: &Ipv6Addr) -> bool {
    let o = addr.octets();
    o[0] == 0x00 && o[1] == 0x64 && o[2] == 0xff && o[3] == 0x9b && o[4..12] == [0u8; 8]
}

/// Packet error codes, mirroring the `ERROR_*` enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TranslateError {
    /// `ERROR_REJECT`: the packet is rejected; send ICMP in response.
    #[error("reject")]
    Reject,
    /// `ERROR_DROP`: the packet is silently dropped.
    #[error("drop")]
    Drop,
    /// `ERROR_LOCAL`: address is link-local (warning, not fatal).
    #[error("local")]
    Local,
}

/// Result alias used by the translation and mapping code.
pub type TResult<T> = Result<T, TranslateError>;

/// Type of mapping in the mapping list, mirroring the C enum (the numeric
/// values are part of test output, so they are pinned explicitly).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MapType {
    Static = 0,      // MAP_TYPE_STATIC
    Rfc6052 = 1,     // MAP_TYPE_RFC6052
    DynamicPool = 2, // MAP_TYPE_DYNAMIC_POOL
    DynamicHost = 3, // MAP_TYPE_DYNAMIC_HOST
}

impl MapType {
    /// String form, mirroring `MAP_TYPE_LIST` (the trailing `"UNKNOWN"`
    /// entry is the C out-of-range guard and has no Rust variant).
    pub const LIST: [&'static str; 4] = ["STATIC", "RFC6052", "DYNAMIC_POOL", "DYNAMIC_HOST"];

    pub fn as_str(self) -> &'static str {
        Self::LIST[self as usize]
    }
}

/// Origin of a static mapping entry, mirroring the C `MAP_ORIGIN_*` enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MapOrigin {
    Self_ = 0,    // MAP_ORIGIN_SELF: map is Tayga's own address
    Conffile = 1, // MAP_ORIGIN_CONFFILE
    Mapfile = 2,  // MAP_ORIGIN_MAPFILE
}

impl MapOrigin {
    /// String form, mirroring `MAP_ORIGIN_LIST`.
    pub const LIST: [&'static str; 3] = ["SELF", "CONF-FILE", "MAP-FILE"];

    pub fn as_str(self) -> &'static str {
        Self::LIST[self as usize]
    }
}

/// Mapping entry (IPv4), mirroring `struct map4`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Map4 {
    pub addr: Ipv4Addr,
    pub mask: Ipv4Addr,
    pub prefix_len: u8,
    pub map_type: MapType,
}

impl Map4 {
    /// Display form used by the ported unit tests:
    /// `"%s/%d type %d mask %s"`.
    pub fn to_test_string(&self) -> String {
        format!(
            "{}/{} type {} mask {}",
            self.addr, self.prefix_len, self.map_type as u8, self.mask
        )
    }
}

/// Mapping entry (IPv6), mirroring `struct map6`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Map6 {
    pub addr: Ipv6Addr,
    pub mask: Ipv6Addr,
    pub prefix_len: u8,
    pub map_type: MapType,
}

impl Map6 {
    /// Display form used by the ported unit tests:
    /// `"%s/%d type %d mask %s"`.
    pub fn to_test_string(&self) -> String {
        format!(
            "{}/{} type {} mask {}",
            self.addr, self.prefix_len, self.map_type as u8, self.mask
        )
    }
}

/// Address or route entry for the tun device, mirroring `struct tun_ip4`
/// and `struct tun_ip6`.  (The C parser reuses one allocation for both via a
/// cast; the Rust port uses an enum.)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunAddr {
    V4 { addr: Ipv4Addr, prefix_len: u8 },
    V6 { addr: Ipv6Addr, prefix_len: u8 },
}

impl TunAddr {
    /// Display form used by the ported unit tests: `"%s/%d"`.
    pub fn to_test_string(&self) -> String {
        match self {
            TunAddr::V4 { addr, prefix_len } => format!("{addr}/{prefix_len}"),
            TunAddr::V6 { addr, prefix_len } => format!("{addr}/{prefix_len}"),
        }
    }
}

/// IPv4 containment check, replacing the C `IN6_IS_IN_NET` usage for v4
/// (`addr & mask == net`).
pub fn addr4_in_net(addr: &Ipv4Addr, net: &Ipv4Addr, mask: &Ipv4Addr) -> bool {
    u32::from(*addr) & u32::from(*mask) == u32::from(*net)
}

/// IPv6 containment check, port of the `IN6_IS_IN_NET` macro.
pub fn addr6_in_net(addr: &Ipv6Addr, net: &Ipv6Addr, mask: &Ipv6Addr) -> bool {
    let (a, n, m) = (u128::from(*addr), u128::from(*net), u128::from(*mask));
    a & m == n
}

/// UDP checksum handling mode, mirroring `enum udp_cksum_mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UdpCksumMode {
    #[default]
    Drop,
    Calc,
    Fwd,
}

/// Static configuration for the dynamic pool, mirroring the parts of
/// `struct dynamic_pool` established by the `dynamic-pool` directive.  The
/// runtime state (entries, free ranges, dormant ordering) lives in the
/// `dynamic` module.
#[derive(Debug, Clone)]
pub struct DynamicPoolConfig {
    pub map4: Map4,
}

/// Arena id for a map entry (`MapId` replaces the C `container_of`
/// navigation between `map4`/`map6` slots and their owning entry).
pub type MapId = u32;

/// Static map entry, mirroring `struct map_static` (the container of a
/// `map4` and a `map6` that the C code navigates to with `container_of`).
#[derive(Debug, Clone, Copy)]
pub struct MapEntryStatic {
    pub map4: Map4,
    pub map6: Map6,
    pub line_no: i32,
    pub origin: MapOrigin,
}

impl MapEntryStatic {
    /// Port of `alloc_map_static` (conffile.c): a /32<->/128 static pair.
    pub fn new(line_no: i32, origin: MapOrigin) -> Self {
        let mut map4 = Map4 {
            addr: Ipv4Addr::UNSPECIFIED,
            mask: Ipv4Addr::UNSPECIFIED,
            prefix_len: 32,
            map_type: MapType::Static,
        };
        map4.mask = addrmap::calc_ip4_mask(None, 32).unwrap();
        let mut map6 = Map6 {
            addr: Ipv6Addr::UNSPECIFIED,
            mask: Ipv6Addr::UNSPECIFIED,
            prefix_len: 128,
            map_type: MapType::Static,
        };
        map6.mask = addrmap::calc_ip6_mask(None, 128).unwrap();
        MapEntryStatic {
            map4,
            map6,
            line_no,
            origin,
        }
    }
}

/// An entry in the map arena.  Static and RFC6052 entries own both their
/// halves; dynamic-host entries carry no payload here -- the addresses live
/// in the `DynamicPool`, which owns and updates the slot copies.
#[derive(Debug, Clone, Copy)]
pub enum MapEntry {
    Static(MapEntryStatic),
    DynamicHost,
}

/// One slot in the sorted map4/map6 lists: the key plus the arena id of the
/// owning entry (the `list_entry()` counterpart).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Map4Slot {
    pub map4: Map4,
    pub id: MapId,
}

/// One slot in the map6 list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Map6Slot {
    pub map6: Map6,
    pub id: MapId,
}

/// The map4/map6 lists plus their owning entries, mirroring
/// `gcfg.map4_list` / `gcfg.map6_list` and the `map_static` allocations.
///
/// The C code keeps intrusive linked lists ordered by *descending* prefix
/// length (`insert_map4` / `insert_map6` in addrmap.c); the port stores
/// plain `Vec`s in the same order.  Conflicting inserts return the
/// conflicting slot, like the C `**conflict` out-parameter combined with a
/// `-1` return.
#[derive(Debug, Clone, Default)]
pub struct MapStore {
    pub entries: Vec<MapEntry>,
    free: Vec<MapId>,
    pub map4: Vec<Map4Slot>,
    pub map6: Vec<Map6Slot>,
}

impl MapStore {
    /// Allocate an arena slot for a new entry (id only; the sorted lists are
    /// updated by the `insert_map*` calls).
    pub fn new_entry(&mut self, entry: MapEntry) -> MapId {
        self.alloc_id(entry)
    }

    /// Allocate an arena slot.
    fn alloc_id(&mut self, entry: MapEntry) -> MapId {
        if let Some(id) = self.free.pop() {
            self.entries[id as usize] = entry;
            id
        } else {
            self.entries.push(entry);
            (self.entries.len() - 1) as MapId
        }
    }

    /// Port of `insert_map4` (addrmap.c) with arena id tracking.
    pub fn insert_map4(&mut self, m: Map4, id: MapId) -> Result<(), Map4Slot> {
        let mut pos = self.map4.len();
        for (i, s) in self.map4.iter().enumerate() {
            if s.map4.prefix_len < m.prefix_len {
                pos = i;
                break;
            }
            if s.map4.prefix_len == m.prefix_len && s.map4.addr == m.addr {
                return Err(*s);
            }
        }
        self.map4.insert(pos, Map4Slot { map4: m, id });
        Ok(())
    }

    /// Port of `insert_map6` (addrmap.c) with arena id tracking.
    ///
    /// Insertion order is again descending prefix length, with overlap
    /// detection in both directions:
    /// - an existing *shorter* prefix that contains the new address conflicts;
    /// - an existing *longer-or-equal* prefix whose address falls inside the
    ///   new prefix conflicts.
    ///
    /// The new entry is inserted before the first shorter entry, matching the
    /// C `insert_pos` behavior.
    pub fn insert_map6(&mut self, m: Map6, id: MapId) -> Result<(), Map6Slot> {
        let mut insert_pos: Option<usize> = None;
        for (i, s) in self.map6.iter().enumerate() {
            if s.map6.prefix_len < m.prefix_len {
                if addr6_in_net(&m.addr, &s.map6.addr, &s.map6.mask) {
                    return Err(*s);
                }
                if insert_pos.is_none() {
                    insert_pos = Some(i);
                }
            } else if addr6_in_net(&s.map6.addr, &m.addr, &m.mask) {
                return Err(*s);
            }
        }
        let pos = insert_pos.unwrap_or(self.map6.len());
        self.map6.insert(pos, Map6Slot { map6: m, id });
        Ok(())
    }

    /// Port of `find_map4` (addrmap.c): first slot whose network contains
    /// `addr`.
    pub fn find_map4(&self, addr: &Ipv4Addr) -> Option<&Map4Slot> {
        self.map4.iter().find(|s| {
            s.map4.mask == Ipv4Addr::UNSPECIFIED
                || u32::from(*addr) & u32::from(s.map4.mask) == u32::from(s.map4.addr)
        })
    }

    /// Port of `find_map6` (addrmap.c).
    pub fn find_map6(&self, addr: &Ipv6Addr) -> Option<&Map6Slot> {
        self.map6
            .iter()
            .find(|s| addr6_in_net(addr, &s.map6.addr, &s.map6.mask))
    }

    /// Remove both slots of an entry and free its arena slot (port of
    /// `addrmap_delete4`/`addrmap_delete6`; cache eviction is the caller's
    /// responsibility, as in C).
    pub fn delete_entry(&mut self, id: MapId) {
        self.map4.retain(|s| s.id != id);
        self.map6.retain(|s| s.id != id);
        self.entries[id as usize] = MapEntry::DynamicHost; // free slot marker
        self.free.push(id);
    }

    /// Insert a complete static entry, both sides clean
    /// (used by `config_map` / `config_prefix`).
    pub fn insert_static(&mut self, entry: MapEntryStatic) -> Result<MapId, (Map4Slot, Map6Slot)> {
        let id = self.alloc_id(MapEntry::Static(entry));
        if let Err(conflict) = self.insert_map4(entry.map4, id) {
            self.delete_entry(id);
            // The map6 half was never inserted; synthesize a placeholder
            // conflict slot is not needed -- caller only inspects the v4.
            let _ = conflict;
            return Err((conflict, conflict6_placeholder()));
        }
        if let Err(conflict) = self.insert_map6(entry.map6, id) {
            // Remove the IPv4 half we already inserted (as the C does with
            // `list_del(&m->map4.list)`).
            self.map4.retain(|s| s.id != id);
            self.delete_entry(id);
            return Err((placeholder4(), conflict));
        }
        Ok(id)
    }
}

fn conflict6_placeholder() -> Map6Slot {
    Map6Slot {
        map6: Map6 {
            addr: Ipv6Addr::UNSPECIFIED,
            mask: Ipv6Addr::UNSPECIFIED,
            prefix_len: 0,
            map_type: MapType::Static,
        },
        id: u32::MAX,
    }
}

fn placeholder4() -> Map4Slot {
    Map4Slot {
        map4: Map4 {
            addr: Ipv4Addr::UNSPECIFIED,
            mask: Ipv4Addr::UNSPECIFIED,
            prefix_len: 0,
            map_type: MapType::Static,
        },
        id: u32::MAX,
    }
}

/// Global configuration, mirroring `struct config` / `gcfg`.
///
/// Sentinel-as-zero fields (`local_addr4.s_addr == 0` means unset, etc.)
/// become `Option`s; `workers == -1` (auto) becomes `None`.
#[derive(Debug, Clone)]
pub struct Config {
    // Tunnel parameters
    pub tundev: Option<String>,
    pub mtu: u16,
    pub tun_up: bool,
    pub tun_addrs: Vec<TunAddr>,
    pub tun_routes: Vec<TunAddr>,

    // Map parameters
    pub local_addr4: Option<Ipv4Addr>,
    pub local_addr6: Option<Ipv6Addr>,
    pub maps: MapStore,

    // Dynamic map parameters
    pub data_dir: Option<String>,
    pub dyn_min_lease: i64,
    pub dyn_max_lease: i64,
    pub max_commit_delay: i64,
    pub dynamic_pool: Option<DynamicPoolConfig>,

    // Reloadable map file parameters
    pub map_file: Option<String>,

    // Cache
    pub hash_bits: u32,
    pub cache_size: usize,

    // Other config parameters
    pub ipv6_offlink_mtu: Option<u16>,
    pub wkpf_strict: bool,
    pub log_opts: u32,
    pub udp_cksum_mode: UdpCksumMode,

    // Multiqueue related (`workers` == -1 means auto-detect in C)
    pub workers: Option<u32>,
}

impl Default for Config {
    /// Port of `config_init` (conffile.c).
    fn default() -> Self {
        let dyn_max_lease = 14 * 86400;
        Config {
            tundev: None,
            mtu: 0,
            tun_up: false,
            tun_addrs: Vec::new(),
            tun_routes: Vec::new(),
            local_addr4: None,
            local_addr6: None,
            maps: MapStore::default(),
            data_dir: None,
            // just over two hours
            dyn_min_lease: 7200 + 4 * 60,
            dyn_max_lease,
            max_commit_delay: dyn_max_lease / 4,
            dynamic_pool: None,
            map_file: None,
            hash_bits: 7,
            cache_size: 1 << 13,
            ipv6_offlink_mtu: None,
            wkpf_strict: true,
            log_opts: 0,
            udp_cksum_mode: UdpCksumMode::Drop,
            workers: None,
        }
    }
}

impl Config {
    /// Port of `config_validate` (conffile.c).
    ///
    /// `state_dir` is the value of `STATE_DIRECTORY` (passed in explicitly so
    /// unit tests can vary it; production passes `std::env::var`).
    pub fn validate(mut self, state_dir: Option<String>) -> TResult<Config> {
        if self.maps.map6.is_empty() {
            slog!(
                LOG_CRIT,
                "Error: no translation maps or NAT64 prefix configured"
            );
            return Err(TranslateError::Reject);
        }

        // STATE_DIRECTORY is only consulted when data-dir was not set
        // in the config file.
        if self.data_dir.is_none() {
            if let Some(sd) = state_dir {
                if !sd.starts_with('/') {
                    slog!(LOG_CRIT, "Error: STATE_DIRECTORY must be an absolute path");
                    return Err(TranslateError::Reject);
                }
                // The C version truncates at ':' (multiple directories) and
                // rejects paths longer than the 512-byte buffer.  The Rust
                // port has no fixed buffer; truncation at ':' is preserved.
                let sd = match sd.split_once(':') {
                    Some((first, _rest)) => {
                        slog!(
                            LOG_WARNING,
                            "STATE_DIRECTORY env var contains multiple directories, using first one"
                        );
                        first.to_string()
                    }
                    None => sd,
                };
                self.data_dir = Some(sd);
            }
        }

        // First slots are the longest prefixes, matching the C code which
        // reads `map4_list.next` / `map6_list.next`.
        if self.maps.map4.first().map(|s| s.map4.map_type) == Some(MapType::Rfc6052)
            && self.maps.map6.first().map(|s| s.map6.map_type) == Some(MapType::Rfc6052)
        {
            slog!(LOG_DEBUG, "Disabling cache, not required");
            self.cache_size = 0;
        }

        let local_addr4 = match self.local_addr4 {
            Some(a) => a,
            None => {
                slog!(LOG_CRIT, "Error: no ipv4-addr directive found");
                return Err(TranslateError::Reject);
            }
        };

        // Insert Tayga's own IPv4 address as a static map (the C code
        // allocates `m` and inserts the map4 half first; the map6 half is
        // only inserted when ipv6-addr was configured).
        let mut self_map = MapEntryStatic::new(0, MapOrigin::Self_);
        self_map.map4.addr = local_addr4;
        let self_id = self.maps.new_entry(MapEntry::Static(self_map));
        if let Err(conflict) = self.maps.insert_map4(self_map.map4, self_id) {
            abort_on_conflict4("Error: ipv4-addr", 0, &conflict.map4);
            return Err(TranslateError::Reject);
        }

        match self.local_addr6 {
            // ipv6-addr is configured and is within the well known prefix
            Some(a6) if is_wkpf(&a6) && self.wkpf_strict => {
                slog!(
                    LOG_CRIT,
                    "Error: ipv6-addr directive cannot contain an address in the Well-Known Prefix (64:ff9b::/96)"
                );
                return Err(TranslateError::Reject);
            }
            // ipv6-addr is configured but not within the well known prefix
            Some(a6) => {
                self_map.map6.addr = a6;
                self.maps.entries[self_id as usize] = MapEntry::Static(self_map);
                if let Err(conflict) = self.maps.insert_map6(self_map.map6, self_id) {
                    if conflict.map6.map_type == MapType::Rfc6052 {
                        slog!(
                            LOG_CRIT,
                            "Error: ipv6-addr cannot reside within configured prefix {}/{}",
                            conflict.map6.addr,
                            conflict.map6.prefix_len
                        );
                    } else {
                        abort_on_conflict6("Error: ipv6-addr", 0, &conflict.map6);
                    }
                    return Err(TranslateError::Reject);
                }
            }
            // ipv6-addr is zero (not set), generate from ipv4-addr and prefix
            None => {
                // The C code uses the *last* (shortest) map6 slot here.
                let m6 = match self.maps.map6.last() {
                    Some(s) => s.map6,
                    None => return Err(TranslateError::Reject),
                };
                if m6.map_type != MapType::Rfc6052 {
                    slog!(
                        LOG_CRIT,
                        "Error: ipv6-addr directive must be specified if no NAT64 prefix is configured"
                    );
                    return Err(TranslateError::Reject);
                }
                match addrmap::append_to_prefix(
                    local_addr4,
                    &m6.addr,
                    m6.prefix_len,
                    self.wkpf_strict,
                ) {
                    Ok(a6) => {
                        self.local_addr6 = Some(a6);
                        // The C sets `m->map6.addr = gcfg.local_addr6` on the
                        // (uninserted) map6 half here, so Tayga's own address
                        // translates through its self entry.
                        self_map.map6.addr = a6;
                        self.maps.entries[self_id as usize] = MapEntry::Static(self_map);
                    }
                    Err(TranslateError::Reject) if !self.wkpf_strict => {
                        // Not strict: keep going with a zero ipv6-addr,
                        // matching the C fall-through.
                    }
                    Err(_) => {
                        slog!(
                            LOG_CRIT,
                            "Error: ipv6-addr directive must be specified if prefix is 64:ff9b::/96 and ipv4-addr is a non-global (RFC 1918) address"
                        );
                        return Err(TranslateError::Reject);
                    }
                }
            }
        }

        // Offlink MTU defaults to 1280 if not set
        if self.ipv6_offlink_mtu.map(|m| m <= MTU_MIN).unwrap_or(true) {
            self.ipv6_offlink_mtu = Some(MTU_MIN);
        }

        // Tundev must be provided
        if self.tundev.as_ref().map(|t| t.is_empty()).unwrap_or(true) {
            slog!(LOG_CRIT, "Error: no tun-device directive found");
            return Err(TranslateError::Reject);
        }

        Ok(self)
    }
}

/// Port of `abort_on_conflict4` (conffile.c): log a conflict between a new
/// IPv4 map entry and an existing one.
///
/// The C version digs out the owning `map_static` via `container_of` to
/// report the defining line number; the port's conflict slot does not carry
/// the line number, so it is omitted from the message.  (Fatal startup
/// errors only.)
pub fn abort_on_conflict4(msg: &str, ln: i32, old: &Map4) {
    let oldline = String::new();
    if ln != 0 {
        slog!(
            LOG_CRIT,
            "{} on line {} conflicts with earlier definition of {}/{}{}",
            msg,
            ln,
            old.addr,
            old.prefix_len,
            oldline
        );
    } else {
        slog!(
            LOG_CRIT,
            "{} conflicts with earlier definition of {}/{}{}",
            msg,
            old.addr,
            old.prefix_len,
            oldline
        );
    }
}

/// Port of `abort_on_conflict6` (conffile.c).
pub fn abort_on_conflict6(msg: &str, ln: i32, old: &Map6) {
    let oldline = String::new();
    if ln != 0 {
        slog!(
            LOG_CRIT,
            "{} on line {} overlaps with earlier definition of {}/{}{}",
            msg,
            ln,
            old.addr,
            old.prefix_len,
            oldline
        );
    } else {
        slog!(
            LOG_CRIT,
            "{} overlaps with earlier definition of {}/{}{}",
            msg,
            old.addr,
            old.prefix_len,
            oldline
        );
    }
}
