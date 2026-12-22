//! Tests for the mapping core: static/RFC6052 mapping, the translation
//! cache, the dynamic pool and the reloadable map file.
//!
//! These have no direct C unit-test counterpart (the C tests translation in
//! `unit_nat64.c` and config in `unit_conffile.c`), so they are written
//! against the C code's documented behavior in `addrmap.c`/`dynamic.c`.

use std::net::{Ipv4Addr, Ipv6Addr};

use tayga_rs::addrmap::{AddrMap, Cache};
use tayga_rs::config::config_read;
use tayga_rs::dynamic::DynamicPool;
use tayga_rs::types::{MapEntry, MapType, TranslateError};

/// Parse + validate a conf string and build the runtime `AddrMap` from it.
fn build(conf: &str) -> AddrMap {
    let cfg = config_read_raw(conf);
    build_from(cfg)
}

fn config_read_raw(conf: &str) -> tayga_rs::types::Config {
    use std::io::Write;
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let mut path = std::env::temp_dir();
    path.push(format!("addrmap_test_{}_{n}.conf", std::process::id()));
    let mut f = std::fs::File::create(&path).unwrap();
    f.write_all(conf.as_bytes()).unwrap();
    drop(f);
    let cfg = config_read(&path).expect("conf parses");
    std::fs::remove_file(&path).ok();
    cfg.validate(None).expect("conf validates")
}

fn build_from(mut cfg: tayga_rs::types::Config) -> AddrMap {
    let pool = cfg.dynamic_pool.take().map(|p| {
        let id = cfg
            .maps
            .map4
            .iter()
            .find(|s| s.map4.map_type == MapType::DynamicPool)
            .map(|s| s.id)
            .expect("pool prefix in map4 list");
        DynamicPool::new(p.map4, id)
    });
    let cache = (cfg.cache_size != 0).then(|| Cache::new(cfg.cache_size));
    AddrMap {
        store: cfg.maps.clone(),
        cache,
        pool,
        wkpf_strict: cfg.wkpf_strict,
        dyn_logging: false,
        dyn_min_lease: cfg.dyn_min_lease,
        dyn_max_lease: cfg.dyn_max_lease,
        max_commit_delay: cfg.max_commit_delay,
        data_dir: cfg.data_dir.clone(),
    }
}

const COMMON: &str = "tun-device nat64\nipv4-addr 192.168.255.1\n";

// ------------------------------------------------------------------ static

#[test]
fn static_map_translation() {
    let mut am = build(&format!("{COMMON}ipv6-addr 2001:db8:ffff::1\nmap 192.168.5.42 2001:db8:1:4444::1\nmap 192.168.6.0/24 2001:db8:1:4445::/120\n"));
    let now = 1000;

    // Exact /32 static map
    assert_eq!(
        am.map_ip4_to_ip6("192.168.5.42".parse::<Ipv4Addr>().unwrap(), now)
            .unwrap(),
        "2001:db8:1:4444::1".parse::<Ipv6Addr>().unwrap()
    );
    // /24 map: host bits carry into the low 32 bits
    assert_eq!(
        am.map_ip4_to_ip6("192.168.6.5".parse::<Ipv4Addr>().unwrap(), now)
            .unwrap(),
        "2001:db8:1:4445::5".parse::<Ipv6Addr>().unwrap()
    );
    assert_eq!(
        am.map_ip4_to_ip6("192.168.6.255".parse::<Ipv4Addr>().unwrap(), now)
            .unwrap(),
        "2001:db8:1:4445::ff".parse::<Ipv6Addr>().unwrap()
    );
    // Unmapped address
    assert_eq!(
        am.map_ip4_to_ip6("8.8.8.8".parse::<Ipv4Addr>().unwrap(), now),
        Err(TranslateError::Reject)
    );

    // Reverse direction
    assert_eq!(
        am.map_ip6_to_ip4(
            "2001:db8:1:4444::1".parse::<Ipv6Addr>().unwrap(),
            false,
            now
        )
        .unwrap(),
        "192.168.5.42".parse::<Ipv4Addr>().unwrap()
    );
    assert_eq!(
        am.map_ip6_to_ip4(
            "2001:db8:1:4445::7f".parse::<Ipv6Addr>().unwrap(),
            false,
            now
        )
        .unwrap(),
        "192.168.6.127".parse::<Ipv4Addr>().unwrap()
    );
}

#[test]
fn rfc6052_translation_and_restrictions() {
    // wkpf-strict on (the default): private addresses under the well-known
    // prefix are rejected.  The conf uses a global ipv4-addr because with a
    // private one, validate itself refuses a 64:ff9b prefix without an
    // explicit ipv6-addr.
    let mut am = build("tun-device nat64\nipv4-addr 8.8.8.8\nprefix 64:ff9b::/96\n");
    let now = 1000;
    assert_eq!(
        am.map_ip4_to_ip6("8.8.8.8".parse::<Ipv4Addr>().unwrap(), now)
            .unwrap(),
        "64:ff9b::808:808".parse::<Ipv6Addr>().unwrap()
    );
    assert_eq!(
        am.map_ip4_to_ip6("10.0.0.1".parse::<Ipv4Addr>().unwrap(), now),
        Err(TranslateError::Reject)
    );

    // wkpf-strict off: allowed
    let mut am = build(&format!("{COMMON}prefix 64:ff9b::/96\nwkpf-strict no\n"));
    assert_eq!(
        am.map_ip4_to_ip6("10.0.0.1".parse::<Ipv4Addr>().unwrap(), now)
            .unwrap(),
        "64:ff9b::a00:1".parse::<Ipv6Addr>().unwrap()
    );

    // Every RFC 6052 prefix length round-trips through the mapping API
    for (len, v6) in [
        (32u8, "3fff:6464::"),
        (40, "3fff:6464:100::"),
        (48, "3fff:6464:1::"),
        (56, "3fff:6464:1:200::"),
        (64, "3fff:6464:1:2::"),
        (96, "3fff:6464:1:2:3::"),
    ] {
        let mut am = build(&format!(
            "{COMMON}ipv6-addr 2001:db8:ffff::1\nprefix {v6}/{len}\n",
        ));
        let a4: Ipv4Addr = "192.0.2.1".parse::<Ipv4Addr>().unwrap();
        let mapped = am.map_ip4_to_ip6(a4, now).unwrap();
        assert_eq!(
            am.map_ip6_to_ip4(mapped, false, now).unwrap(),
            a4,
            "round trip failed for /{len}"
        );
    }
}

/// Hairpin condition: the extracted IPv4 address maps back through a *more
/// specific* (different) entry, so the packet must be dropped.
#[test]
fn hairpin_drop() {
    let mut am = build(&format!("{COMMON}ipv6-addr 2001:db8:ffff::1\nprefix 64:ff9b::/96\nwkpf-strict no\nmap 192.168.5.42 2001:db8:1:4444::1\n"));
    let now = 1000;
    // 192.168.5.42 has its own static map; translating 64:ff9b::192.168.5.42
    // would extract an address owned by a different entry -> Drop.
    assert_eq!(
        am.map_ip6_to_ip4("64:ff9b::c0a8:52a".parse::<Ipv6Addr>().unwrap(), false, now),
        Err(TranslateError::Drop)
    );
    // Other addresses under the prefix map normally
    assert_eq!(
        am.map_ip6_to_ip4("64:ff9b::c0a8:52b".parse::<Ipv6Addr>().unwrap(), false, now)
            .unwrap(),
        "192.168.5.43".parse::<Ipv4Addr>().unwrap()
    );
}

// ------------------------------------------------------------------ cache

#[test]
fn cache_hits_and_capacity() {
    let mut cfg = config_read_raw(&format!(
        "{COMMON}ipv6-addr 2001:db8:ffff::1\nmap 192.168.6.0/24 2001:db8:1:4445::/120\n"
    ));
    // Shrink the cache so exhaustion is reachable
    cfg.cache_size = 2;
    let mut am = build_from(cfg);
    let now = 1000;

    assert_eq!(
        am.map_ip4_to_ip6("192.168.6.1".parse::<Ipv4Addr>().unwrap(), now)
            .unwrap(),
        "2001:db8:1:4445::1".parse::<Ipv6Addr>().unwrap()
    );
    assert_eq!(
        am.map_ip4_to_ip6("192.168.6.2".parse::<Ipv4Addr>().unwrap(), now)
            .unwrap(),
        "2001:db8:1:4445::2".parse::<Ipv6Addr>().unwrap()
    );
    assert_eq!(am.cache.as_ref().unwrap().active_len(), 2);

    // Third mapping still works, but the cache stays at capacity
    assert_eq!(
        am.map_ip4_to_ip6("192.168.6.3".parse::<Ipv4Addr>().unwrap(), now)
            .unwrap(),
        "2001:db8:1:4445::3".parse::<Ipv6Addr>().unwrap()
    );
    assert_eq!(am.cache.as_ref().unwrap().active_len(), 2);

    // Cache hit refreshes and returns the same translation
    assert_eq!(
        am.map_ip4_to_ip6("192.168.6.1".parse::<Ipv4Addr>().unwrap(), now + 1)
            .unwrap(),
        "2001:db8:1:4445::1".parse::<Ipv6Addr>().unwrap()
    );

    // Age out everything (CACHE_MAX_AGE = 120; the hit refreshed one entry
    // to now+1, so age past that too)
    am.maint(now + 200);
    assert_eq!(am.cache.as_ref().unwrap().active_len(), 0);

    // After age-out the pool has room again
    assert_eq!(
        am.map_ip4_to_ip6("192.168.6.4".parse::<Ipv4Addr>().unwrap(), now + 200)
            .unwrap(),
        "2001:db8:1:4445::4".parse::<Ipv6Addr>().unwrap()
    );
}

#[test]
fn cache_disabled_for_pure_rfc6052() {
    let cfg = config_read_raw(&format!("{COMMON}prefix 64:ff9b::/96\nwkpf-strict no\n"));
    assert_eq!(
        cfg.cache_size, 0,
        "cache disabled when only a prefix is set"
    );
}

// ------------------------------------------------------------------ dynamic

#[test]
fn dynamic_pool_assign_and_expiry() {
    let mut cfg = config_read_raw(&format!("{COMMON}ipv6-addr 2001:db8:ffff::1\nprefix 2001:db8:1:ffff::/96\ndynamic-pool 192.168.255.0/30\nwkpf-strict no\n"));
    cfg.cache_size = 0; // no cache: links never form, maint dormants directly
    let mut am = build_from(cfg);
    let now = 1000;

    let v6a: Ipv6Addr = "2001:db8:ffff::a".parse::<Ipv6Addr>().unwrap();
    let v6b: Ipv6Addr = "2001:db8:ffff::b".parse::<Ipv6Addr>().unwrap();
    let v6c: Ipv6Addr = "2001:db8:ffff::c".parse::<Ipv6Addr>().unwrap();

    // .0 is the network address (never assigned); .1 is tayga's own
    // address (self map); .2 and .3 are assignable.
    let a = am.map_ip6_to_ip4(v6a, true, now).unwrap();
    let b = am.map_ip6_to_ip4(v6b, true, now).unwrap();
    assert_ne!(a, b);
    assert!(a != Ipv4Addr::new(192, 168, 255, 0));
    assert!(a != Ipv4Addr::new(192, 168, 255, 1));

    // Pool exhausted: the third host steals the least-recently-used...
    // but nothing is dormant yet, so the assignment fails (C returns NULL
    // -> ERROR_REJECT).
    assert_eq!(
        am.map_ip6_to_ip4(v6c, true, now),
        Err(TranslateError::Reject)
    );

    // Reverse mapping works for assigned hosts
    assert_eq!(am.map_ip6_to_ip4(v6a, true, now).unwrap(), a);

    // After the minimum lease passes without traffic, entries go dormant
    am.dynamic_maint(now + 7441, false);
    // ...and after the maximum lease they are freed
    am.dynamic_maint(now + 7441 + 1209601, false);

    // Now the pool has room again
    let c = am.map_ip6_to_ip4(v6c, true, now + 7441 + 1209601).unwrap();
    assert!(c == Ipv4Addr::new(192, 168, 255, 2) || c == Ipv4Addr::new(192, 168, 255, 3));
}

#[test]
fn dynamic_pool_reassign_lru() {
    let mut cfg = config_read_raw(&format!("{COMMON}ipv6-addr 2001:db8:ffff::1\nprefix 2001:db8:1:ffff::/96\ndynamic-pool 192.168.255.0/30\nwkpf-strict no\n"));
    cfg.cache_size = 0;
    let mut am = build_from(cfg);
    let now = 1000;

    let v6a: Ipv6Addr = "2001:db8:ffff::a".parse::<Ipv6Addr>().unwrap();
    let v6b: Ipv6Addr = "2001:db8:ffff::b".parse::<Ipv6Addr>().unwrap();
    let v6c: Ipv6Addr = "2001:db8:ffff::c".parse::<Ipv6Addr>().unwrap();

    let a = am.map_ip6_to_ip4(v6a, true, now).unwrap();
    let b = am.map_ip6_to_ip4(v6b, true, now).unwrap();

    // Age both out (min lease), then re-prime only `a`
    am.dynamic_maint(now + 7441, false);
    let a2 = am.map_ip6_to_ip4(v6a, true, now + 7442).unwrap();
    assert_eq!(a2, a, "recently re-used host keeps its address");

    // Now the third host reassigns the LRU dormant entry (b's address)
    let c = am.map_ip6_to_ip4(v6c, true, now + 7442).unwrap();
    assert_eq!(c, b, "least recently used dormant entry is reassigned");
    // And the reassigned entry now answers for v6c
    assert_eq!(am.map_ip6_to_ip4(v6c, false, now + 7442).unwrap(), b);
}

#[test]
fn dynamic_pool_map_file_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let dir_s = dir.path().to_str().unwrap();

    let mut cfg = config_read_raw(&format!("{COMMON}ipv6-addr 2001:db8:ffff::1\nprefix 2001:db8:1:ffff::/96\ndynamic-pool 192.168.255.0/29\nwkpf-strict no\n"));
    cfg.cache_size = 0;
    cfg.data_dir = Some(dir_s.to_string());
    let mut am = build_from(cfg);
    let now = 1000;

    let v6a: Ipv6Addr = "2001:db8:ffff::a".parse::<Ipv6Addr>().unwrap();
    let v6b: Ipv6Addr = "2001:db8:ffff::b".parse::<Ipv6Addr>().unwrap();
    let a = am.map_ip6_to_ip4(v6a, true, now).unwrap();
    let b = am.map_ip6_to_ip4(v6b, true, now).unwrap();

    // Age both to dormant, then flush to disk (shutdown=true forces write)
    am.dynamic_maint(now + 7441, true);
    assert!(dir.path().join("dynamic.map").exists());

    // Rebuild from the file: the dormant entries come back with the same
    // addresses and timestamps
    let mut cfg = config_read_raw(&format!("{COMMON}ipv6-addr 2001:db8:ffff::1\nprefix 2001:db8:1:ffff::/96\ndynamic-pool 192.168.255.0/29\nwkpf-strict no\n"));
    cfg.cache_size = 0;
    cfg.data_dir = Some(dir_s.to_string());
    let mut am2 = build_from(cfg);
    am2.load_dynamic(now + 7500);

    // Recently-used dormant entries are reactivated by load
    assert_eq!(am2.map_ip6_to_ip4(v6a, true, now + 7500).unwrap(), a);
    assert_eq!(am2.map_ip6_to_ip4(v6b, true, now + 7500).unwrap(), b);
}

// ------------------------------------------------------------------ map file

fn write_map_file(path: &std::path::Path, contents: &str) {
    std::fs::write(path, contents).unwrap();
}

#[test]
fn map_file_reload_lifecycle() {
    let dir = tempfile::tempdir().unwrap();
    let map_path = dir.path().join("static.map");
    let conf = format!(
        concat!(
            "tun-device nat64\n",
            "ipv4-addr 192.168.255.1\n",
            "ipv6-addr 2001:db8:ffff::1\n",
            "map 192.168.9.9 2001:db8:1:9999::9\n",
            "map-file {}",
        ),
        map_path.to_str().unwrap()
    );
    let mut am = build(&conf);

    write_map_file(
        &map_path,
        "map 192.168.5.42 2001:db8:1:4444::1\nmap 192.168.5.43 2001:db8:1:4444::2\n",
    );
    am.addrmap_reload(map_path.to_str().unwrap()).unwrap();
    let now = 1000;
    assert_eq!(
        am.map_ip4_to_ip6("192.168.5.42".parse::<Ipv4Addr>().unwrap(), now)
            .unwrap(),
        "2001:db8:1:4444::1".parse::<Ipv6Addr>().unwrap()
    );
    assert_eq!(
        am.map_ip4_to_ip6("192.168.5.43".parse::<Ipv4Addr>().unwrap(), now)
            .unwrap(),
        "2001:db8:1:4444::2".parse::<Ipv6Addr>().unwrap()
    );

    // Rewrite: change one entry, remove the other
    write_map_file(&map_path, "map 192.168.5.42 2001:db8:1:4444::ff\n");
    am.addrmap_reload(map_path.to_str().unwrap()).unwrap();
    assert_eq!(
        am.map_ip4_to_ip6("192.168.5.42".parse::<Ipv4Addr>().unwrap(), now)
            .unwrap(),
        "2001:db8:1:4444::ff".parse::<Ipv6Addr>().unwrap()
    );
    assert_eq!(
        am.map_ip4_to_ip6("192.168.5.43".parse::<Ipv4Addr>().unwrap(), now),
        Err(TranslateError::Reject),
        "removed entry no longer maps"
    );

    // A map-file entry conflicting with a conf-file mapping is rejected
    // and leaves the store untouched.
    write_map_file(&map_path, "map 192.168.255.1 2001:db8:1:4444::1\n");
    am.addrmap_reload(map_path.to_str().unwrap()).unwrap();
    assert_eq!(
        am.map_ip6_to_ip4("2001:db8:ffff::1".parse::<Ipv6Addr>().unwrap(), false, now)
            .unwrap(),
        "192.168.255.1".parse::<Ipv4Addr>().unwrap(),
        "conf-file (SELF origin) mapping survives"
    );

    // A malformed line is skipped; valid lines still load
    write_map_file(
        &map_path,
        "map 192.168.5.44 2001:db8:1:4444::3\nmap garbage\n",
    );
    am.addrmap_reload(map_path.to_str().unwrap()).unwrap();
    assert_eq!(
        am.map_ip4_to_ip6("192.168.5.44".parse::<Ipv4Addr>().unwrap(), now)
            .unwrap(),
        "2001:db8:1:4444::3".parse::<Ipv6Addr>().unwrap()
    );
}

/// The map file must not be able to overwrite conf-file (`map` directive)
/// entries, but must be able to replace its own earlier entries.
#[test]
fn map_file_origin_rules() {
    let dir = tempfile::tempdir().unwrap();
    let map_path = dir.path().join("static.map");
    let conf = format!(
        concat!(
            "tun-device nat64\n",
            "ipv4-addr 192.168.255.1\n",
            "ipv6-addr 2001:db8:ffff::1\n",
            "map 192.168.7.7 2001:db8:1:7777::7\n",
            "map-file {}",
        ),
        map_path.to_str().unwrap()
    );
    let mut am = build(&conf);
    let now = 1000;

    // Same v4, different v6: conflicts with the conf-file map -> rejected
    write_map_file(&map_path, "map 192.168.7.7 2001:db8:1:4444::1\n");
    am.addrmap_reload(map_path.to_str().unwrap()).unwrap();
    assert_eq!(
        am.map_ip4_to_ip6("192.168.7.7".parse::<Ipv4Addr>().unwrap(), now)
            .unwrap(),
        "2001:db8:1:7777::7".parse::<Ipv6Addr>().unwrap()
    );

    // Map-file entries can replace each other across reloads
    write_map_file(&map_path, "map 192.168.5.1 2001:db8:1:4444::1\n");
    am.addrmap_reload(map_path.to_str().unwrap()).unwrap();
    write_map_file(&map_path, "map 192.168.5.1 2001:db8:1:4444::2\n");
    am.addrmap_reload(map_path.to_str().unwrap()).unwrap();
    assert_eq!(
        am.map_ip4_to_ip6("192.168.5.1".parse::<Ipv4Addr>().unwrap(), now)
            .unwrap(),
        "2001:db8:1:4444::2".parse::<Ipv6Addr>().unwrap()
    );
}

/// Sanity: the dynamic pool prefix is a DYNAMIC_POOL map4 slot and dynamic
/// assignments become DYNAMIC_HOST slots in the store.
#[test]
fn dynamic_slot_types() {
    let mut am = build(&format!("{COMMON}ipv6-addr 2001:db8:ffff::1\nprefix 2001:db8:1:ffff::/96\ndynamic-pool 192.168.255.0/29\nwkpf-strict no\n"));
    let now = 1000;
    am.map_ip6_to_ip4("2001:db8:ffff::a".parse::<Ipv6Addr>().unwrap(), true, now)
        .unwrap();

    let types: Vec<MapType> = am.store.map4.iter().map(|s| s.map4.map_type).collect();
    assert!(types.contains(&MapType::DynamicPool));
    assert!(types.contains(&MapType::DynamicHost));
    // And the pool entry's v6 is visible through the store's map6 slot
    let dyn6 = am
        .store
        .map6
        .iter()
        .find(|s| s.map6.map_type == MapType::DynamicHost)
        .expect("dynamic map6 slot");
    assert_eq!(
        dyn6.map6.addr,
        "2001:db8:ffff::a".parse::<Ipv6Addr>().unwrap()
    );
    let _ = MapEntry::DynamicHost;
}
