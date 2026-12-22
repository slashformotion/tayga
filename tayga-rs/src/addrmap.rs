//! `addrmap.c` port -- address mapping routines.
//!
//! This phase contains the pure helper functions the config parser needs
//! (`validate_ip4_addr` ... `append_to_prefix`).  The map table, cache and
//! hash logic port in a later phase.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use crate::log::{LOG_DEBUG, LOG_ERR, LOG_WARNING};
use crate::slog;
use crate::types::{is_wkpf, MapStore, TResult, TranslateError};

/// Port of `validate_ip4_addr` (addrmap.c).
///
/// Checks whether the address is in a range reserved by protocol.  Returns
/// `Err(Local)` for link-local (allowed with a warning) and `Err(Drop)` for
/// invalid ranges, mirroring the C `ERROR_LOCAL` / `ERROR_DROP` returns.
pub fn validate_ip4_addr(a: Ipv4Addr) -> TResult<()> {
    let v = u32::from(a);
    // First octet == 0
    if v & 0xff00_0000 == 0 {
        return Err(TranslateError::Drop);
    }
    // First octet == 127
    if v & 0xff00_0000 == 0x7f00_0000 {
        return Err(TranslateError::Drop);
    }
    // Link-local block 169.254.0.0/16
    if v & 0xffff_0000 == 0xa9fe_0000 {
        return Err(TranslateError::Local);
    }
    // Class D
    if v & 0xf000_0000 == 0xe000_0000 {
        return Err(TranslateError::Drop);
    }
    // Class E considered valid now
    // Local broadcast not considered valid
    if v == 0xffff_ffff {
        return Err(TranslateError::Drop);
    }
    Ok(())
}

/// Port of `validate_ip6_addr` (addrmap.c).
pub fn validate_ip6_addr(a: Ipv6Addr) -> TResult<()> {
    let o = a.octets();
    // Well-known prefix for NAT64, plus Local-Use Space.
    //
    // The C compares only the first 32 bits (`s6_addr32[0] == WKPF`), so any
    // address starting 64:ff9b: passes validation even when the rest does not
    // look like a NAT64-translatable address.
    if o[0] == 0x00 && o[1] == 0x64 && o[2] == 0xff && o[3] == 0x9b {
        return Ok(());
    }
    // Reserved per RFC 2373 (first octet zero)
    if o[0] == 0 {
        return Err(TranslateError::Drop);
    }
    // Multicast addresses
    if o[0] == 0xff {
        return Err(TranslateError::Drop);
    }
    // Link-local unicast addresses (fe80::/10)
    let first16 = ((o[0] as u16) << 8) | o[1] as u16;
    if first16 & 0xffc0 == 0xfe80 {
        return Err(TranslateError::Drop);
    }
    Ok(())
}

/// Port of `is_private_ip4_addr` (addrmap.c).
///
/// Checks whether the address is reserved by IANA and therefore must not be
/// translated using the Well-Known Prefix.  The C version returns
/// `ERROR_REJECT`/`ERROR_NONE`; the port returns a boolean (true = private).
pub fn is_private_ip4_addr(a: Ipv4Addr) -> bool {
    let v = u32::from(a);
    // 10.0.0.0/8 RFC1918
    if v & 0xff00_0000 == 0x0a00_0000 {
        return true;
    }
    // 100.64.0.0/10 RFC6598
    if v & 0xffc0_0000 == 0x6440_0000 {
        return true;
    }
    // 172.16.0.0/12 RFC1918
    if v & 0xfff0_0000 == 0xac10_0000 {
        return true;
    }
    // 192.0.2.0/24 RFC5737
    if v & 0xffff_ff00 == 0xc000_0200 {
        return true;
    }
    // 192.168.0.0/16 RFC1918
    if v & 0xffff_0000 == 0xc0a8_0000 {
        return true;
    }
    // 198.18.0.0/15 RFC2544
    if v & 0xfffe_0000 == 0xc612_0000 {
        return true;
    }
    // 198.51.100.0/24 RFC5737
    if v & 0xffff_ff00 == 0xc633_6400 {
        return true;
    }
    // 203.0.113.0/24 RFC5737
    if v & 0xffff_ff00 == 0xcb00_7100 {
        return true;
    }
    false
}

/// Port of `calc_ip4_mask` (addrmap.c): build the mask for a prefix length,
/// optionally checking that `addr` has no host bits set.  `addr == None`
/// mirrors the C `addr == NULL` (no host-bits check).
pub fn calc_ip4_mask(addr: Option<Ipv4Addr>, len: u8) -> Result<Ipv4Addr, TranslateError> {
    if len > 32 {
        return Err(TranslateError::Reject);
    }
    let mask = if len == 0 {
        0
    } else {
        0xffff_ffffu32 << (32 - len)
    };
    if let Some(a) = addr {
        if u32::from(a) & !mask != 0 {
            return Err(TranslateError::Reject); // host bits set
        }
    }
    Ok(Ipv4Addr::from(mask))
}

/// Port of `calc_ip6_mask` (addrmap.c).
pub fn calc_ip6_mask(addr: Option<Ipv6Addr>, len: u8) -> Result<Ipv6Addr, TranslateError> {
    if len > 128 {
        return Err(TranslateError::Reject);
    }
    let mut mask = [0u8; 16];
    let mut l = len as i32;
    for b in mask.iter_mut() {
        if l <= 0 {
            break;
        }
        *b = if l >= 8 { 0xff } else { 0xffu8 << (8 - l) };
        l -= 8;
    }
    if let Some(a) = addr {
        let o = a.octets();
        for i in 0..16 {
            if o[i] & !mask[i] != 0 {
                return Err(TranslateError::Reject); // host bits set
            }
        }
    }
    Ok(Ipv6Addr::from(mask))
}

/// Port of `append_to_prefix` (addrmap.c): embed an IPv4 address into an
/// IPv6 translation prefix per RFC 6052.
///
/// `wkpf_strict` mirrors the `gcfg.wkpf_strict` check for the /96 case.
///
/// Byte layout (verified against the C code's endianness-dependent shifts,
/// which all reduce to these network-order octet placements):
///
/// | prefix | octet 1..4 of addr4 land at bytes | u byte |
/// |--------|-----------------------------------|--------|
/// | /32    | 4, 5, 6, 7                        | -      |
/// | /40    | 5, 6, 7 and 9                     | 8      |
/// | /48    | 6, 7 and 9, 10                    | 8      |
/// | /56    | 7 and 9, 10, 11                   | 8      |
/// | /64    | 9, 10, 11, 12                     | 8      |
/// | /96    | 12, 13, 14, 15                    | -      |
pub fn append_to_prefix(
    addr4: Ipv4Addr,
    prefix: &Ipv6Addr,
    prefix_len: u8,
    wkpf_strict: bool,
) -> TResult<Ipv6Addr> {
    // Do not allow invalid addresses to be appended to prefix.
    // The C treats any nonzero validate_ip4_addr result (Drop *or* Local,
    // i.e. link-local) as ERROR_DROP here.
    validate_ip4_addr(addr4).map_err(|_| TranslateError::Drop)?;

    let p = prefix.octets();
    let [a, b, c, d] = addr4.octets();
    let mut out = [0u8; 16];

    match prefix_len {
        32 => {
            out[0..4].copy_from_slice(&p[0..4]);
            out[4..8].copy_from_slice(&[a, b, c, d]);
        }
        40 => {
            out[0..8].copy_from_slice(&p[0..8]);
            out[5] |= a;
            out[6] |= b;
            out[7] |= c;
            // out[8] (u byte) stays 0
            out[9] = d;
        }
        48 => {
            out[0..8].copy_from_slice(&p[0..8]);
            out[6] |= a;
            out[7] |= b;
            out[9] = c;
            out[10] = d;
        }
        56 => {
            out[0..8].copy_from_slice(&p[0..8]);
            out[7] |= a;
            out[9] = b;
            out[10] = c;
            out[11] = d;
        }
        64 => {
            out[0..8].copy_from_slice(&p[0..8]);
            out[9] = a;
            out[10] = b;
            out[11] = c;
            out[12] = d;
        }
        96 => {
            // Do not allow translation of well-known prefix
            // But still allow local-use prefix
            if is_wkpf(prefix) && wkpf_strict && is_private_ip4_addr(addr4) {
                return Err(TranslateError::Reject);
            }
            out[0..12].copy_from_slice(&p[0..12]);
            out[12..16].copy_from_slice(&[a, b, c, d]);
        }
        _ => return Err(TranslateError::Drop),
    }
    Ok(Ipv6Addr::from(out))
}

/// Port of `extract_from_prefix` (addrmap.c): the inverse of
/// `append_to_prefix`, extracting the embedded IPv4 address and validating
/// that the u/reserved bits are zero per RFC 6052.
///
/// The reserved-bit masks mirror the C checks exactly: for /40 only bytes
/// 8 (u), 10, 11 and 12..16 are checked (byte 9 carries the 4th octet); for
/// /48 bytes 8 and 11 and 12..16; for /56 byte 8 and 12..16; for /64 byte 8
/// and bytes 13..16.
pub fn extract_from_prefix(addr6: &Ipv6Addr, prefix_len: u8) -> TResult<Ipv4Addr> {
    let o = addr6.octets();
    let out: [u8; 4] = match prefix_len {
        32 => {
            if o[8..16] != [0u8; 8] {
                return Err(TranslateError::Drop);
            }
            [o[4], o[5], o[6], o[7]]
        }
        40 => {
            if o[8] != 0 || o[10] != 0 || o[11] != 0 || o[12..16] != [0u8; 4] {
                return Err(TranslateError::Drop);
            }
            [o[5], o[6], o[7], o[9]]
        }
        48 => {
            if o[8] != 0 || o[11] != 0 || o[12..16] != [0u8; 4] {
                return Err(TranslateError::Drop);
            }
            [o[6], o[7], o[9], o[10]]
        }
        56 => {
            if o[8] != 0 || o[12..16] != [0u8; 4] {
                return Err(TranslateError::Drop);
            }
            [o[7], o[9], o[10], o[11]]
        }
        64 => {
            if o[8] != 0 || o[13..16] != [0u8; 3] {
                return Err(TranslateError::Drop);
            }
            [o[9], o[10], o[11], o[12]]
        }
        96 => [o[12], o[13], o[14], o[15]],
        _ => return Err(TranslateError::Drop),
    };
    // This function may return Local or Drop from validation
    validate_ip4_addr(Ipv4Addr::from(out))?;
    Ok(Ipv4Addr::from(out))
}

// ---------------------------------------------------------------------------
// Cache (port of the `cache_entry` machinery in addrmap.c)
// ---------------------------------------------------------------------------

/// Cache flag bits, mirroring the `CACHE_F_*` enum.
pub mod cache_flags {
    pub const SEEN_4TO6: u32 = 1 << 0;
    pub const SEEN_6TO4: u32 = 1 << 1;
    pub const GEN_IDENT: u32 = 1 << 2;
    pub const REP_AGEOUT: u32 = 1 << 3;
}

/// An address translation cache entry, mirroring `struct cache_entry`.
#[derive(Debug, Clone, Copy)]
pub struct CacheEntry {
    pub addr6: Ipv6Addr,
    pub addr4: Ipv4Addr,
    pub last_use: i64,
    pub flags: u32,
    pub ip4_ident: u16,
}

/// The address translation cache.
///
/// The C version is a fixed pool of entries linked into an active list, a
/// free list and two hash tables.  The port keeps the fixed pool (`entries`
/// with a LIFO free stack, matching the C head-insert/free order) and uses
/// two `HashMap`s in place of the hand-rolled hash tables, which removes
/// `hash_ip4`/`hash_ip6` and `gcfg.rand` entirely.
#[derive(Debug, Clone)]
pub struct Cache {
    entries: Vec<CacheEntry>,
    free: Vec<usize>,
    by_addr4: HashMap<Ipv4Addr, usize>,
    by_addr6: HashMap<Ipv6Addr, usize>,
}

impl Cache {
    /// Port of `create_cache` (addrmap.c): allocate `cache_size` entries.
    pub fn new(cache_size: usize) -> Self {
        Cache {
            entries: vec![
                CacheEntry {
                    addr6: Ipv6Addr::UNSPECIFIED,
                    addr4: Ipv4Addr::UNSPECIFIED,
                    last_use: 0,
                    flags: 0,
                    ip4_ident: 0,
                };
                cache_size
            ],
            free: (0..cache_size).rev().collect(),
            by_addr4: HashMap::new(),
            by_addr6: HashMap::new(),
        }
    }

    /// Number of active entries.
    pub fn active_len(&self) -> usize {
        self.by_addr4.len()
    }

    /// Port of `cache_insert` (addrmap.c): take an entry from the pool;
    /// returns `None` when the pool is exhausted.
    pub fn insert(&mut self, addr4: Ipv4Addr, addr6: Ipv6Addr, now: i64) -> Option<usize> {
        let idx = self.free.pop()?;
        self.entries[idx] = CacheEntry {
            addr6,
            addr4,
            last_use: now,
            flags: 0,
            ip4_ident: 1,
        };
        self.by_addr4.insert(addr4, idx);
        self.by_addr6.insert(addr6, idx);
        Some(idx)
    }

    /// Cache hit on the IPv4 side (updates `last_use`).
    pub fn lookup4(&mut self, addr4: Ipv4Addr, now: i64) -> Option<Ipv6Addr> {
        let idx = *self.by_addr4.get(&addr4)?;
        let entry = &mut self.entries[idx];
        entry.last_use = now;
        Some(entry.addr6)
    }

    /// Cache hit on the IPv6 side (updates `last_use`).
    pub fn lookup6(&mut self, addr6: Ipv6Addr, now: i64) -> Option<Ipv4Addr> {
        let idx = *self.by_addr6.get(&addr6)?;
        let entry = &mut self.entries[idx];
        entry.last_use = now;
        Some(entry.addr4)
    }

    /// Set flags on an entry (used to mark `CACHE_F_REP_AGEOUT`).
    pub fn set_flags(&mut self, idx: usize, flags: u32) {
        self.entries[idx].flags |= flags;
    }

    /// Port of `cache_evict_map4` (addrmap.c): recycle every entry whose
    /// IPv4 address falls in the given network.
    pub fn evict_map4(&mut self, net: &crate::types::Map4) {
        let matched: Vec<Ipv4Addr> = self
            .by_addr4
            .keys()
            .filter(|a| crate::types::addr4_in_net(a, &net.addr, &net.mask))
            .copied()
            .collect();
        for a in matched {
            self.remove(a);
        }
    }

    /// Port of `cache_evict_map6` (addrmap.c).
    pub fn evict_map6(&mut self, net: &crate::types::Map6) {
        let matched: Vec<Ipv6Addr> = self
            .by_addr6
            .keys()
            .filter(|a| crate::types::addr6_in_net(a, &net.addr, &net.mask))
            .copied()
            .collect();
        for a in matched {
            self.remove6(a);
        }
    }

    /// Collect the entries due for age-out
    /// (`last_use + CACHE_MAX_AGE < now`), mirroring the scan in
    /// `addrmap_maint`.
    pub fn collect_expiring(&self, now: i64) -> Vec<CacheEntry> {
        self.entries
            .iter()
            .filter(|e| {
                e.last_use + (crate::types::CACHE_MAX_AGE as i64) < now
                    && self.by_addr4.contains_key(&e.addr4)
            })
            .copied()
            .collect()
    }

    /// Recycle one entry (port of the age-out recycle: back to the pool,
    /// hash links removed).
    pub fn remove(&mut self, addr4: Ipv4Addr) {
        let Some(idx) = self.by_addr4.remove(&addr4) else {
            return;
        };
        self.by_addr6.remove(&self.entries[idx].addr6);
        self.entries[idx].flags = 0;
        self.free.push(idx);
    }

    /// Recycle by IPv6 address (same operation, other direction).
    pub fn remove6(&mut self, addr6: Ipv6Addr) {
        let Some(idx) = self.by_addr6.remove(&addr6) else {
            return;
        };
        self.by_addr4.remove(&self.entries[idx].addr4);
        self.entries[idx].flags = 0;
        self.free.push(idx);
    }
}

// ---------------------------------------------------------------------------
// Mapping facade (port of `map_ip4_to_ip6`, `map_ip6_to_ip4`,
// `addrmap_maint`, `addrmap_reload` and the map-file entry logic)
// ---------------------------------------------------------------------------

/// The runtime mapping state: the static map store, the optional cache and
/// the optional dynamic pool.  In the C this is scattered across `gcfg`; in
/// the port it is one owned struct so lock discipline can be established
/// around it in the server phase.
pub struct AddrMap {
    pub store: MapStore,
    pub cache: Option<Cache>,
    pub pool: Option<crate::dynamic::DynamicPool>,
    pub wkpf_strict: bool,
    pub dyn_logging: bool,
    /// `dyn_min_lease` / `dyn_max_lease` / `max_commit_delay` from config,
    /// needed by `maint`.
    pub dyn_min_lease: i64,
    pub dyn_max_lease: i64,
    pub max_commit_delay: i64,
    /// `data_dir`, for the dynamic map file.
    pub data_dir: Option<String>,
}

impl AddrMap {
    /// Port of `map_ip4_to_ip6` (addrmap.c).
    pub fn map_ip4_to_ip6(&mut self, addr4: Ipv4Addr, now: i64) -> TResult<Ipv6Addr> {
        use crate::types::MapType;

        // Cache lookup
        if let Some(cache) = &mut self.cache {
            if let Some(addr6) = cache.lookup4(addr4, now) {
                return Ok(addr6);
            }
        }

        // Copy the slot: the store borrow must end before the pool is
        // mutated below.
        let Some(slot) = self.store.find_map4(&addr4).copied() else {
            return Err(TranslateError::Reject);
        };
        let mut is_dynamic = false;
        let mapped = match slot.map4.map_type {
            MapType::Static => {
                let crate::types::MapEntry::Static(e) = self.store.entries[slot.id as usize] else {
                    return Err(TranslateError::Drop);
                };
                let mut addr6 = e.map6.addr;
                if slot.map4.prefix_len < 32 {
                    // OR the IPv4 host bits into the low 32 bits of the
                    // mapped address (`s6_addr32[3] |= ...` in C).
                    let suffix = u32::from(addr4) & !u32::from(slot.map4.mask);
                    let low = u32::from_be_bytes(addr6.octets()[12..16].try_into().unwrap());
                    let mut out = addr6.octets();
                    out[12..16].copy_from_slice(&(low | suffix).to_be_bytes());
                    addr6 = Ipv6Addr::from(out);
                }
                addr6
            }
            MapType::Rfc6052 => {
                let crate::types::MapEntry::Static(e) = self.store.entries[slot.id as usize] else {
                    return Err(TranslateError::Drop);
                };
                append_to_prefix(addr4, &e.map6.addr, e.map6.prefix_len, self.wkpf_strict)?
            }
            MapType::DynamicPool => return Err(TranslateError::Reject),
            MapType::DynamicHost => {
                let Some(pool) = &mut self.pool else {
                    return Err(TranslateError::Drop);
                };
                let Some(entry) = pool.entries_mut().get_mut(&slot.map4.addr) else {
                    return Err(TranslateError::Drop);
                };
                entry.last_use = now;
                is_dynamic = true;
                entry.addr6
            }
        };

        // Cache insert
        if let Some(cache) = &mut self.cache {
            if let Some(idx) = cache.insert(addr4, mapped, now) {
                if is_dynamic {
                    if let Some(pool) = &mut self.pool {
                        pool.link_cache(slot.map4.addr, now);
                    }
                    cache.set_flags(idx, cache_flags::REP_AGEOUT);
                }
            }
        }
        Ok(mapped)
    }

    /// Port of `map_ip6_to_ip4` (addrmap.c).
    pub fn map_ip6_to_ip4(
        &mut self,
        addr6: Ipv6Addr,
        dyn_alloc: bool,
        now: i64,
    ) -> TResult<Ipv4Addr> {
        use crate::types::MapType;

        // Cache lookup
        if let Some(cache) = &mut self.cache {
            if let Some(addr4) = cache.lookup6(addr6, now) {
                return Ok(addr4);
            }
        }

        // Find or (dynamically) assign the mapping.  After a dynamic
        // assignment the C dispatches on the returned `map_dynamic`, i.e.
        // the DYNAMIC_HOST branch with `d->last_use = now`.
        if self.store.find_map6(&addr6).is_none() {
            if !dyn_alloc {
                return Err(TranslateError::Reject);
            }
            let Some(pool) = &mut self.pool else {
                return Err(TranslateError::Reject);
            };
            let Some(addr4) = pool.assign(&mut self.store, addr6, self.dyn_logging) else {
                return Err(TranslateError::Reject);
            };
            if let Some(entry) = pool.entries_mut().get_mut(&addr4) {
                entry.last_use = now;
            }
            if let Some(cache) = &mut self.cache {
                if let Some(idx) = cache.insert(addr4, addr6, now) {
                    pool.link_cache(addr4, now);
                    cache.set_flags(idx, cache_flags::REP_AGEOUT);
                }
            }
            return Ok(addr4);
        }

        // Copy the slot (see map_ip4_to_ip6).
        let Some(slot) = self.store.find_map6(&addr6).copied() else {
            return Err(TranslateError::Reject);
        };
        let mut is_dynamic = false;
        let addr4 = match slot.map6.map_type {
            MapType::Static => {
                let crate::types::MapEntry::Static(e) = self.store.entries[slot.id as usize] else {
                    return Err(TranslateError::Drop);
                };
                if slot.map6.prefix_len < 128 {
                    // `addr4 = s->map4.addr | (addr6 low 32 bits & ~mask low 32 bits)`
                    let host = u32::from_be_bytes(addr6.octets()[12..16].try_into().unwrap());
                    let mask = u32::from_be_bytes(e.map6.mask.octets()[12..16].try_into().unwrap());
                    Ipv4Addr::from(u32::from(e.map4.addr) | (host & !mask))
                } else {
                    e.map4.addr
                }
            }
            MapType::Rfc6052 => {
                let extracted = match extract_from_prefix(&addr6, slot.map6.prefix_len) {
                    Ok(a) => a,
                    // extract_from_prefix may return Drop or Local from
                    // validation; the C maps any error to Drop here.
                    Err(_) => return Err(TranslateError::Drop),
                };
                let crate::types::MapEntry::Static(e) = self.store.entries[slot.id as usize] else {
                    return Err(TranslateError::Drop);
                };
                if is_wkpf(&e.map6.addr) && self.wkpf_strict && is_private_ip4_addr(extracted) {
                    return Err(TranslateError::Reject);
                }
                // Hairpin check: the extracted address must map back to this
                // same prefix entry (`find_map4(addr4) != &s->map4` -> Drop).
                match self.store.find_map4(&extracted) {
                    Some(back) if back.id == slot.id => {}
                    _ => {
                        slog!(LOG_DEBUG, "Dropping packet due to hairpin condition");
                        return Err(TranslateError::Drop);
                    }
                }
                extracted
            }
            MapType::DynamicPool => return Err(TranslateError::Drop),
            MapType::DynamicHost => {
                // The dynamic entry's IPv4 address lives in its map4 slot
                // (same arena id); the pool entry holds the timestamp.
                let addr4 = self
                    .store
                    .map4
                    .iter()
                    .find(|s| s.id == slot.id)
                    .map(|s| s.map4.addr)
                    .ok_or(TranslateError::Drop)?;
                if let Some(pool) = &mut self.pool {
                    if let Some(entry) = pool.entries_mut().get_mut(&addr4) {
                        entry.last_use = now;
                    }
                }
                is_dynamic = true;
                addr4
            }
        };

        // Cache insert
        if let Some(cache) = &mut self.cache {
            if let Some(idx) = cache.insert(addr4, addr6, now) {
                if is_dynamic {
                    if let Some(pool) = &mut self.pool {
                        pool.link_cache(addr4, now);
                    }
                    cache.set_flags(idx, cache_flags::REP_AGEOUT);
                }
            }
        }
        Ok(addr4)
    }

    /// Port of `addrmap_maint` (addrmap.c): age out cache entries, updating
    /// linked dynamic maps first (the C takes the map lock before the cache
    /// lock; the port owns both, so the ordering concern becomes a
    /// documented invariant for the threaded server).
    pub fn maint(&mut self, now: i64) {
        let Some(cache) = &mut self.cache else {
            return;
        };
        let expiring = cache.collect_expiring(now);
        for entry in expiring {
            if entry.flags & cache_flags::REP_AGEOUT != 0 {
                if let Some(pool) = &mut self.pool {
                    pool.report_ageout(entry.addr4, entry.last_use);
                }
            }
            cache.remove(entry.addr4);
        }
    }

    /// Port of `dynamic_maint` (dynamic.c) and the maint call site in
    /// `main()`: age/expire the dynamic pool and flush its map file.
    pub fn dynamic_maint(&mut self, now: i64, shutdown: bool) {
        let Some(pool) = &mut self.pool else {
            return;
        };
        let Self {
            store,
            data_dir,
            dyn_min_lease,
            dyn_max_lease,
            max_commit_delay,
            dyn_logging,
            ..
        } = self;
        pool.maint(
            store,
            now,
            shutdown,
            data_dir.as_deref(),
            *dyn_min_lease,
            *dyn_max_lease,
            *max_commit_delay,
            *dyn_logging,
        );
    }

    /// Port of the `load_dynamic` call site in `main()`.
    pub fn load_dynamic(&mut self, now: i64) {
        let dir = match self.data_dir.as_deref() {
            Some(d) => d,
            None => return,
        };
        if let Some(pool) = &mut self.pool {
            pool.load(
                &mut self.store,
                dir,
                now,
                self.dyn_min_lease,
                self.dyn_logging,
            );
        }
    }

    /// Delete a static entry together with its cache entries
    /// (`addrmap_delete4`/`addrmap_delete6` including the evict calls).
    pub fn delete_static(&mut self, id: crate::types::MapId) {
        let (m4, m6) = match self.store.entries.get(id as usize) {
            Some(crate::types::MapEntry::Static(e)) => (e.map4, e.map6),
            _ => return,
        };
        self.store.delete_entry(id);
        if let Some(cache) = &mut self.cache {
            cache.evict_map4(&m4);
            cache.evict_map6(&m6);
        }
    }

    /// Port of `addrmap_entry` (addrmap.c): parse and insert/update a
    /// single map-file entry.  `args` are the two arguments after `map`.
    pub fn addrmap_entry(&mut self, ln: i32, args: &[&str]) -> TResult<()> {
        use crate::types::{MapOrigin, MapType};
        let mut m = crate::types::MapEntryStatic::new(ln, MapOrigin::Mapfile);

        // Parse IPv4 side
        let (addr4_s, prefix4) = match args[0].split_once('/') {
            Some((a, p)) => {
                let len: i64 = p.parse().map_err(|_| TranslateError::Reject)?;
                (a, len)
            }
            None => (args[0], 32),
        };
        if !(0..=32).contains(&prefix4) {
            slog!(
                LOG_ERR,
                "MAP-FILE: IPv4 subnet must be valid, but found \"{}\" and \"{}\" on line {ln}",
                args[0],
                args[1]
            );
            return Err(TranslateError::Reject);
        }
        let Ok(addr4) = Ipv4Addr::from_str(addr4_s) else {
            slog!(
                LOG_ERR,
                "MAP-FILE: Expected an IPv4 subnet but found \"{}\" on line {ln}",
                args[0]
            );
            return Err(TranslateError::Reject);
        };
        m.map4.addr = addr4;
        m.map4.prefix_len = prefix4 as u8;
        m.map4.mask = calc_ip4_mask(None, prefix4 as u8).unwrap();

        // Parse IPv6 side
        let (addr6_s, prefix6) = match args[1].split_once('/') {
            Some((a, p)) => {
                let len: i64 = p.parse().map_err(|_| TranslateError::Reject)?;
                (a, len)
            }
            None => (args[1], 128),
        };
        if !(0..=128).contains(&prefix6) {
            slog!(
                LOG_ERR,
                "MAP-FILE: IPv6 subnet must be valid, but found \"{}\" and \"{}\" on line {ln}",
                args[0],
                args[1]
            );
            return Err(TranslateError::Reject);
        }
        if (32 - prefix4) != (128 - prefix6) {
            slog!(
                LOG_ERR,
                "MAP-FILE: IPv4 and IPv6 subnet must be the same size, but found \"{}\" and \"{}\" on line {ln}",
                args[0],
                args[1]
            );
            return Err(TranslateError::Reject);
        }
        let Ok(addr6) = Ipv6Addr::from_str(addr6_s) else {
            slog!(
                LOG_ERR,
                "MAP-FILE: Expected an IPv6 subnet but found \"{}\" on line {ln}",
                args[1]
            );
            return Err(TranslateError::Reject);
        };
        m.map6.addr = addr6;
        m.map6.prefix_len = prefix6 as u8;
        m.map6.mask = calc_ip6_mask(None, prefix6 as u8).unwrap();

        // Validate addresses
        match validate_ip4_addr(addr4) {
            Err(TranslateError::Local) => {
                slog!(
                    LOG_WARNING,
                    "MAP-FILE: Using link-local address {} in map directive, use with caution",
                    args[0]
                );
            }
            Err(_) => {
                slog!(
                    LOG_ERR,
                    "MAP-FILE: Cannot use reserved address {} in map directive",
                    args[0]
                );
                return Err(TranslateError::Reject);
            }
            Ok(()) => {}
        }
        if validate_ip6_addr(addr6).is_err() {
            slog!(
                LOG_ERR,
                "MAP-FILE: Cannot use reserved address {} in map directive",
                args[1]
            );
            return Err(TranslateError::Reject);
        }

        // Attempt to insert both sides, then resolve the four-way outcome
        // exactly as the C code documents it:
        //
        //   m4 == None, m6 == None  -> completely new mapping
        //   m4 != None, m6 != None  -> both sides already existed
        //   m4 != None, m6 == None  -> IPv4 side already existed
        //   m4 == None, m6 != None  -> IPv6 side already existed
        let id = self.store.new_entry(crate::types::MapEntry::Static(m));
        let r4 = self.store.insert_map4(m.map4, id);
        let r6 = self.store.insert_map6(m.map6, id);

        match (r4, r6) {
            (Ok(()), Ok(())) => {
                // Brand-new mapping on both sides; still evict from cache in
                // case a larger mapping entry covers it.
                if let Some(cache) = &mut self.cache {
                    cache.evict_map4(&m.map4);
                    cache.evict_map6(&m.map6);
                }
                Ok(())
            }
            (Err(c4), Err(c6)) => {
                if c4.map4.map_type != MapType::Static || c6.map6.map_type != MapType::Static {
                    slog!(
                        LOG_ERR,
                        "MAP-FILE: Existing incompatible (non-static) map entry found for mapping on line {ln} (m4 type {}, m6 type {})",
                        c4.map4.map_type as u8,
                        c6.map6.map_type as u8
                    );
                    self.store.delete_entry(id);
                    return Err(TranslateError::Reject);
                }
                let (e4, e6) = match (
                    self.store.entries[c4.id as usize],
                    self.store.entries[c6.id as usize],
                ) {
                    (crate::types::MapEntry::Static(a), crate::types::MapEntry::Static(b)) => {
                        (a, b)
                    }
                    _ => return Err(TranslateError::Drop),
                };
                if e4.origin != MapOrigin::Mapfile || e6.origin != MapOrigin::Mapfile {
                    slog!(
                        LOG_ERR,
                        "MAP-FILE: Existing fixed map entry found with non-writable origin on line {ln} (m4 origin {}, m6 origin {})",
                        e4.origin as u8,
                        e6.origin as u8
                    );
                    self.store.delete_entry(id);
                    return Err(TranslateError::Reject);
                }
                if c4.id == c6.id {
                    // Exact same entry already present: refresh tracking
                    // fields on the existing object, discard the new one.
                    let mut updated = e4;
                    updated.line_no = ln;
                    updated.origin = MapOrigin::Mapfile;
                    self.store.entries[c4.id as usize] = crate::types::MapEntry::Static(updated);
                    self.store.delete_entry(id);
                    Ok(())
                } else {
                    // Two separate existing entries: remove both, insert the
                    // new entry.
                    slog!(
                        LOG_DEBUG,
                        "MAP-FILE: Replacing two separate existing entries with updated mapping on line {ln}"
                    );
                    self.delete_static(c4.id);
                    self.delete_static(c6.id);
                    let _ = self.store.insert_map4(m.map4, id);
                    let _ = self.store.insert_map6(m.map6, id);
                    Ok(())
                }
            }
            (Err(c4), Ok(())) => {
                if c4.map4.map_type != MapType::Static {
                    slog!(
                        LOG_ERR,
                        "MAP-FILE: IPv4 entry on line {ln} conflicts with non-static type ({})",
                        c4.map4.map_type as u8
                    );
                    self.store.delete_entry(id);
                    return Err(TranslateError::Reject);
                }
                let crate::types::MapEntry::Static(parent) = self.store.entries[c4.id as usize]
                else {
                    return Err(TranslateError::Drop);
                };
                if parent.origin != MapOrigin::Mapfile {
                    slog!(
                        LOG_ERR,
                        "MAP-FILE: IPv4 entry on line {ln} conflicts with non-writable origin ({})",
                        parent.origin as u8
                    );
                    self.store.delete_entry(id);
                    return Err(TranslateError::Reject);
                }
                self.delete_static(c4.id);
                let _ = self.store.insert_map4(m.map4, id);
                // Purge IPv6 from cache since it has changed
                if let Some(cache) = &mut self.cache {
                    cache.evict_map6(&m.map6);
                }
                Ok(())
            }
            (Ok(()), Err(c6)) => {
                if c6.map6.map_type != MapType::Static {
                    slog!(
                        LOG_ERR,
                        "MAP-FILE: IPv6 entry on line {ln} conflicts with non-static type ({})",
                        c6.map6.map_type as u8
                    );
                    self.store.delete_entry(id);
                    return Err(TranslateError::Reject);
                }
                let crate::types::MapEntry::Static(parent) = self.store.entries[c6.id as usize]
                else {
                    return Err(TranslateError::Drop);
                };
                if parent.origin != MapOrigin::Mapfile {
                    slog!(
                        LOG_ERR,
                        "MAP-FILE: IPv6 entry on line {ln} conflicts with non-writable origin ({})",
                        parent.origin as u8
                    );
                    self.store.delete_entry(id);
                    return Err(TranslateError::Reject);
                }
                self.delete_static(c6.id);
                let _ = self.store.insert_map6(m.map6, id);
                // Purge IPv4 from cache since it has changed
                if let Some(cache) = &mut self.cache {
                    cache.evict_map4(&m.map4);
                }
                Ok(())
            }
        }
    }

    /// Port of `addrmap_reload` (addrmap.c): (re)load the static map file.
    ///
    /// Algorithm as in C: mark every map-file entry with a negative line
    /// number, parse the file (updates line numbers on refresh), then delete
    /// every map-file entry still negative.  File-access errors are fatal;
    /// per-line errors are logged and skipped.
    pub fn addrmap_reload(&mut self, map_file: &str) -> TResult<()> {
        if map_file.is_empty() {
            return Ok(());
        }
        slog!(LOG_DEBUG, "MAP-FILE: loading file {map_file}");

        let file = match std::fs::File::open(map_file) {
            Ok(f) => f,
            Err(e) => {
                slog!(LOG_ERR, "MAP-FILE: Unable to open {map_file}: {e}");
                return Err(TranslateError::Reject);
            }
        };

        // Step 2 - mark existing map-file entries
        for slot in self.store.entries.iter_mut() {
            if let crate::types::MapEntry::Static(e) = slot {
                if e.origin == crate::types::MapOrigin::Mapfile {
                    e.line_no *= -1;
                }
            }
        }

        // Step 3 - parse the file
        let reader = std::io::BufReader::new(file);
        let mut ln = 0usize;
        for line in reader.lines() {
            let Ok(line) = line else { continue };
            ln += 1;
            if line.len() + 1 == 512 {
                slog!(LOG_ERR, "MAP-FILE: Line {ln} of {map_file} is too long");
                continue;
            }
            let args: Vec<&str> = line
                .split_whitespace()
                .take_while(|t| !t.starts_with('#'))
                .collect();
            if args.is_empty() {
                continue;
            }
            if !args[0].eq_ignore_ascii_case("map") {
                slog!(
                    LOG_ERR,
                    "MAP-FILE: Unknown directive \"{}\" on line {ln} of {map_file}",
                    args[0]
                );
                continue;
            }
            if args.len() - 1 != 2 {
                slog!(
                    LOG_ERR,
                    "MAP-FILE: \"map\" directive requires exactly 2 arguments on line {ln} of {map_file}"
                );
                continue;
            }
            let _ = self.addrmap_entry(ln as i32, &args[1..]);
        }

        // Step 4 - delete entries not reloaded
        let stale: Vec<crate::types::MapId> = self
            .store
            .entries
            .iter()
            .enumerate()
            .filter_map(|(id, e)| match e {
                crate::types::MapEntry::Static(s)
                    if s.origin == crate::types::MapOrigin::Mapfile && s.line_no < 0 =>
                {
                    Some(id as crate::types::MapId)
                }
                _ => None,
            })
            .collect();
        for id in stale {
            self.delete_static(id);
        }
        Ok(())
    }
}

use std::collections::HashMap;
use std::io::BufRead;
