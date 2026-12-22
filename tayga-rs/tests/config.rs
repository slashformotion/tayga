//! Port of `test/unit_conffile.c` -- unit tests for the config parser.
//!
//! The C tests drive `config_read`/`config_validate` against generated
//! conf files and compare the resulting global state against expectations.
//! The Rust port builds owned `Config` values instead; the string-based map
//! comparisons (`"%s/%d type %d mask %s"`) are preserved via
//! `Map4::to_test_string` / `Map6::to_test_string` / `TunAddr::to_test_string`.

use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr};

use tayga_rs::config::config_read;
use tayga_rs::log::opt::*;
use tayga_rs::types::{
    Config, Map4, Map6, MapEntry, MapEntryStatic, MapOrigin, MapStore, MapType, MTU_MIN,
};

/// Write a conf file with the given contents and parse it.
///
/// Each call gets a unique path: cargo runs tests in parallel threads within
/// one process, so a per-process name is not enough.
fn parse(contents: &str) -> Result<Config, tayga_rs::config::ConfigError> {
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let mut path = std::env::temp_dir();
    path.push(format!("unit_conffile_{}_{}.conf", std::process::id(), n));
    let mut f = std::fs::File::create(&path).unwrap();
    f.write_all(contents.as_bytes()).unwrap();
    drop(f);
    let result = config_read(&path);
    std::fs::remove_file(&path).ok();
    result
}

fn parse_ok(contents: &str) -> Config {
    parse(contents).unwrap_or_else(|e| panic!("expected successful parse, got {e}"))
}

fn parse_fails(contents: &str) {
    match parse(contents) {
        Ok(_) => panic!("expected parse failure for: {contents:?}"),
        Err(tayga_rs::config::ConfigError::Parse { .. }) => {}
        Err(e) => panic!("expected parse error, got {e}"),
    }
}

fn map4_strings(cfg: &Config) -> Vec<String> {
    cfg.maps
        .map4
        .iter()
        .map(|s| s.map4.to_test_string())
        .collect()
}

fn map6_strings(cfg: &Config) -> Vec<String> {
    cfg.maps
        .map6
        .iter()
        .map(|s| s.map6.to_test_string())
        .collect()
}

fn tun_ip_strings(cfg: &Config) -> Vec<String> {
    cfg.tun_addrs.iter().map(|a| a.to_test_string()).collect()
}

fn tun_route_strings(cfg: &Config) -> Vec<String> {
    cfg.tun_routes.iter().map(|a| a.to_test_string()).collect()
}

// ---------------------------------------------------------------- init

/// Port of `test_config_init`: defaults from `config_init`.
#[test]
fn config_init_defaults() {
    let cfg = Config::default();
    assert_eq!(cfg.dyn_min_lease, 7440);
    assert_eq!(cfg.dyn_max_lease, 1209600);
    assert_eq!(cfg.max_commit_delay, 302400);
    assert_eq!(cfg.hash_bits, 7);
    assert_eq!(cfg.cache_size, 1 << 13);
    assert!(cfg.wkpf_strict);
    assert_eq!(cfg.workers, None); // C: -1 (auto)
    assert!(!cfg.tun_up);
    assert_eq!(cfg.mtu, 0);
    assert!(cfg.tundev.is_none());
    assert!(cfg.data_dir.is_none());
    assert!(cfg.maps.map4.is_empty());
    assert!(cfg.maps.map6.is_empty());
}

// ---------------------------------------------------------------- read

#[test]
fn conffile_does_not_exist() {
    assert!(config_read("empty-does-not-exist.conf").is_err());
}

/// Port of the "example conf file" case.
#[test]
fn example_conf_file() {
    // tayga.conf.example lives at the repository root
    let cfg = config_read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../tayga.conf.example"
    ))
    .expect("example conf should parse");

    assert_eq!(cfg.tundev.as_deref(), Some("nat64"));
    assert!(!cfg.wkpf_strict);
    assert_eq!(cfg.local_addr4, Some(Ipv4Addr::new(192, 168, 255, 1)));
    assert_eq!(
        map4_strings(&cfg),
        vec![
            "192.168.255.0/24 type 2 mask 255.255.255.0", // dynamic pool
            "0.0.0.0/0 type 1 mask 0.0.0.0",              // RFC6052 prefix
        ]
    );
    assert_eq!(
        map6_strings(&cfg),
        vec!["2001:db8:1:ffff::/96 type 1 mask ffff:ffff:ffff:ffff:ffff:ffff::"]
    );
}

#[test]
fn blank_conf_file() {
    let cfg = parse_ok("#this file is empty\n");
    assert!(cfg.data_dir.is_none());
    assert!(cfg.tundev.is_none());
    assert_eq!(cfg.local_addr4, None);
    assert!(cfg.wkpf_strict);
    assert!(cfg.maps.map4.is_empty());
    assert!(cfg.maps.map6.is_empty());
}

#[test]
fn duplicate_tun_dev() {
    parse_fails("tun-device nat64\ntun-device clat");
}

#[test]
fn duplicate_ipv4_addr() {
    parse_fails("ipv4-addr 192.168.255.1\nipv4-addr 192.168.255.2\n");
}

#[test]
fn invalid_ipv4_addr() {
    parse_fails("ipv4-addr hello\n");
}

#[test]
fn reserved_ipv4_addr() {
    parse_fails("ipv4-addr 127.0.1.1\n");
}

#[test]
fn duplicate_ipv6_addr() {
    parse_fails("ipv6-addr 2001:db8::1\nipv6-addr 2001:db8::2");
}

#[test]
fn invalid_ipv6_addr() {
    parse_fails("ipv6-addr 2001:db8::hello\n");
}

#[test]
fn reserved_ipv6_addr() {
    parse_fails("ipv6-addr fe80::1\n");
}

#[test]
fn prefix_host_bits_set() {
    parse_fails("prefix 64:ff9b::6/96\n");
}

#[test]
fn prefix_reserved() {
    parse_fails("prefix fe80::/96\n");
}

#[test]
fn prefix_invalid_length() {
    parse_fails("prefix 64:ff9b::/95\n");
}

#[test]
fn prefix_has_no_length() {
    parse_fails("prefix 64:ff9b::\n");
}

#[test]
fn prefix_duplicate() {
    parse_fails("prefix 64:ff9b::/96\nprefix 64:ff9b:1::/96");
}

#[test]
fn wkpf_invalid() {
    parse_fails("wkpf-strict hello\n");
}

#[test]
fn udp_cksum_mode_invalid() {
    parse_fails("udp-cksum-mode hello\n");
}

#[test]
fn map_invalid_v4() {
    parse_fails("map 192.168.fe.0 2001:db8::3\n");
}

#[test]
fn map_invalid_v6() {
    parse_fails("map 192.168.255.0 2001:db8::hi\n");
}

#[test]
fn map_non_matching_mask() {
    parse_fails("map 192.168.254.0/24 2001:db8::/116\n");
}

#[test]
fn map_invalid_v4_mask_low() {
    parse_fails("map 192.168.254.0/-6 2001:db8::/116\n");
}

#[test]
fn map_invalid_v4_mask_high() {
    parse_fails("map 192.168.254.0/67 2001:db8::/116\n");
}

#[test]
fn map_invalid_v6_mask_low() {
    parse_fails("map 192.168.254.0/24 2001:db8::/-8\n");
}

#[test]
fn map_invalid_v6_mask_high() {
    parse_fails("map 192.168.254.0/24 2001:db8::/6969\n");
}

#[test]
fn map_reserved_v4() {
    parse_fails("map 233.0.1.1/24 2001:db8::/120\n");
}

#[test]
fn map_reserved_v6() {
    parse_fails("map 192.168.0.0/24 fe80::/120\n");
}

#[test]
fn map4_overlaps() {
    parse_fails("map 192.168.254.0/24 2001:db8::/120\nmap 192.168.254.0/24 2001:db8::/120\n");
}

#[test]
fn map6_overlaps() {
    parse_fails("map 192.168.253.0/24 2001:db8::/120\nmap 192.168.254.0/24 2001:db8::/120\n");
}

#[test]
fn dynamic_pool_duplicate() {
    parse_fails("dynamic-pool 192.168.255.0/24\ndynamic-pool 192.168.254.0/24\n");
}

#[test]
fn dynamic_pool_invalid_v4() {
    parse_fails("dynamic-pool 192.268.254.0/24\n");
}

#[test]
fn dynamic_pool_reserved() {
    parse_fails("dynamic-pool 225.0.0.1/16\n");
}

#[test]
fn dynamic_pool_slash32() {
    parse_fails("dynamic-pool 192.168.100.1/32\n");
}

#[test]
fn dynamic_pool_slash4() {
    parse_fails("dynamic-pool 10.0.0.0/4\n");
}

#[test]
fn data_dir_duplicate() {
    parse_fails("data-dir /var/lib/tayga\ndata-dir /var/spool/tayga\n");
}

#[test]
fn data_dir_relative() {
    parse_fails("data-dir var/spool/tayga\n");
}

#[test]
fn map_file_duplicate() {
    parse_fails("map-file /var/lib/tayga/static.map\nmap-file static.map\n");
}

#[test]
fn offlink_mtu_duplicate() {
    parse_fails("offlink-mtu 1500\nofflink-mtu 1440\n");
}

#[test]
fn offlink_mtu_too_low() {
    parse_fails("offlink-mtu 1200\n");
}

#[test]
fn offlink_mtu_too_high() {
    parse_fails("offlink-mtu 120000\n");
}

#[test]
fn offlink_mtu_not_a_number() {
    parse_fails("offlink-mtu 0x1235\n");
}

#[test]
fn workers_duplicate() {
    parse_fails("workers 6\nworkers 4\n");
}

#[test]
fn workers_too_low() {
    parse_fails("workers -1\n");
}

#[test]
fn workers_too_high() {
    parse_fails("workers 12000\n");
}

#[test]
fn workers_not_a_number() {
    parse_fails("workers 0x6\n");
}

#[test]
fn log_duplicate() {
    parse_fails("log drop\nlog reject\n");
}

#[test]
fn log_invalid_arg() {
    parse_fails("log something\n");
}

#[test]
fn tun_up_invalid() {
    parse_fails("tun-up hello\n");
}

#[test]
fn tun_up_blank() {
    parse_fails("tun-up\n");
}

#[test]
fn tun_ip_blank() {
    parse_fails("tun-ip\n");
}

#[test]
fn tun_ip_garbage() {
    parse_fails("tun-ip hello\n");
}

#[test]
fn tun_ip_v6_prefix_too_long() {
    parse_fails("tun-ip 2001:db8::1/129\n");
}

#[test]
fn tun_ip_v6_prefix_negative() {
    parse_fails("tun-ip 2001:db8::1/-1\n");
}

#[test]
fn tun_ip_v6_prefix_not_a_number() {
    parse_fails("tun-ip 2001:db8::1/hello\n");
}

#[test]
fn tun_ip_v4_hex() {
    parse_fails("tun-ip 192.168.0.b\n");
}

#[test]
fn tun_ip_v4_not_enough_digits() {
    parse_fails("tun-ip 192.168.0\n");
}

#[test]
fn tun_ip_v4_prefix_low() {
    parse_fails("tun-ip 192.168.0.0/-1\n");
}

#[test]
fn tun_ip_v4_prefix_high() {
    parse_fails("tun-ip 192.168.0.0/33\n");
}

#[test]
fn tun_route_garbage() {
    parse_fails("tun-route hello\n");
}

#[test]
fn tun_route_v6_prefix_too_long() {
    parse_fails("tun-route 2001:db8::1/129\n");
}

#[test]
fn tun_route_v6_prefix_negative() {
    parse_fails("tun-route 2001:db8::1/-1\n");
}

#[test]
fn tun_route_v6_prefix_not_a_number() {
    parse_fails("tun-route 2001:db8::1/hello\n");
}

#[test]
fn tun_route_v4_hex() {
    parse_fails("tun-route 192.168.0.b\n");
}

#[test]
fn tun_route_v4_not_enough_digits() {
    parse_fails("tun-route 192.168.0\n");
}

#[test]
fn tun_route_v4_prefix_low() {
    parse_fails("tun-route 192.168.0.0/-1\n");
}

#[test]
fn tun_route_v4_prefix_high() {
    parse_fails("tun-route 192.168.0.0/33\n");
}

#[test]
fn unknown_option() {
    parse_fails("unbknown 4\n");
}

#[test]
fn too_many_tokens() {
    parse_fails("log a b c d e f g h i j k l m n o p\n");
}

#[test]
fn wrong_number_of_args() {
    parse_fails("ipv4-addr 192.168.0.0 192.168.1.0\n");
}

/// Port of the "all config options" case: every directive in one file.
#[test]
fn all_config_options() {
    let cfg = parse_ok(concat!(
        "#config for tayga\n",
        "tun-device nat64\n",
        "ipv4-addr 192.168.255.1\n",
        "ipv6-addr 2001:db8:1::2\n",
        "prefix 64:ff9b::/96\n",
        "wkpf-strict yes\n",
        "dynamic-pool 192.168.255.0/24\n",
        "data-dir /var/lib/tayga\n",
        "map-file static.map\n",
        "map 192.168.5.42 2001:db8:1:4444::1\n",
        "map 192.168.6.0/24 2001:db8:1:4445::/120\n",
        "udp-cksum-mode drop\n",
        "log drop reject icmp self dyn \n",
        "offlink-mtu 1492\n",
        "workers 7\n",
        "tun-up yes\n",
        "tun-ip 192.168.0.0/24\n",
        "tun-ip 2001:db8:6969::/64\n",
        "tun-route 192.168.255.0/24\n",
        "tun-route 64:ff9b::/96\n",
    ));

    assert_eq!(cfg.data_dir.as_deref(), Some("/var/lib/tayga"));
    assert_eq!(cfg.tundev.as_deref(), Some("nat64"));
    assert_eq!(cfg.map_file.as_deref(), Some("static.map"));
    assert_eq!(cfg.local_addr4, Some(Ipv4Addr::new(192, 168, 255, 1)));
    assert_eq!(cfg.local_addr6, Some("2001:db8:1::2".parse().unwrap()));
    assert_eq!(cfg.ipv6_offlink_mtu, Some(1492));
    assert_eq!(cfg.workers, Some(7));
    assert_eq!(cfg.log_opts, DROP | ICMP | REJECT | SELF | DYN | CONFIG);
    assert!(cfg.tun_up);

    assert_eq!(
        map4_strings(&cfg),
        vec![
            "192.168.5.42/32 type 0 mask 255.255.255.255",
            "192.168.255.0/24 type 2 mask 255.255.255.0",
            "192.168.6.0/24 type 0 mask 255.255.255.0",
            "0.0.0.0/0 type 1 mask 0.0.0.0",
        ]
    );
    assert_eq!(
        map6_strings(&cfg),
        vec![
            "2001:db8:1:4444::1/128 type 0 mask ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:db8:1:4445::/120 type 0 mask ffff:ffff:ffff:ffff:ffff:ffff:ffff:ff00",
            "64:ff9b::/96 type 1 mask ffff:ffff:ffff:ffff:ffff:ffff::",
        ]
    );
    assert_eq!(
        tun_ip_strings(&cfg),
        vec!["192.168.0.0/24", "2001:db8:6969::/64"]
    );
    assert_eq!(
        tun_route_strings(&cfg),
        vec!["192.168.255.0/24", "64:ff9b::/96"]
    );
}

// ---------------------------------------------------------------- validate

/// Port of `test_config_validate`.  `STATE_DIRECTORY` is passed explicitly
/// (`validate_with_env` style) instead of mutating the process environment.
fn validate(
    cfg: Config,
    state_dir: Option<&str>,
) -> Result<Config, tayga_rs::types::TranslateError> {
    cfg.validate(state_dir.map(|s| s.to_string()))
}

#[test]
fn validate_no_config_loaded() {
    assert!(validate(Config::default(), None).is_err());
}

#[test]
fn validate_empty_conf() {
    let cfg = parse_ok("#hello\n");
    assert!(validate(cfg, None).is_err());
}

#[test]
fn validate_prefix_only() {
    let cfg = parse_ok("prefix 64:ff9b::/96\ntun-device nat64\n");
    assert!(validate(cfg, Some("/var/lib/tayga")).is_err());
}

#[test]
fn validate_prefix_and_ipv4() {
    let cfg = parse_ok("prefix 64:ff9b::/96\nipv4-addr 192.168.255.0\ntun-device nat64\n");
    assert!(validate(cfg, Some("/var/lib/tayga")).is_err());
}

#[test]
fn validate_ipv4_overlaps_map() {
    let cfg = parse_ok(concat!(
        "prefix 64:ff9b::/96\n",
        "ipv4-addr 192.168.255.0\n",
        "map 192.168.255.0 2001:db8::1\n",
        "tun-device nat64\n",
    ));
    assert!(validate(cfg, Some("/var/lib/tayga")).is_err());
}

#[test]
fn validate_ipv6_within_wkpf() {
    let cfg = parse_ok(concat!(
        "prefix 64:ff9b::/96\n",
        "ipv4-addr 192.168.255.0\n",
        "ipv6-addr 64:ff9b::1\n",
        "tun-device nat64\n",
    ));
    assert!(validate(cfg, Some("/var/lib/tayga")).is_err());
}

#[test]
fn validate_ipv6_within_prefix() {
    let cfg = parse_ok(concat!(
        "prefix 3fff:6464::/96\n",
        "ipv4-addr 192.168.255.0\n",
        "ipv6-addr 3fff:6464::1\n",
        "tun-device nat64\n",
    ));
    assert!(validate(cfg, Some("/var/lib/tayga")).is_err());
}

#[test]
fn validate_ipv6_overlaps_map() {
    let cfg = parse_ok(concat!(
        "prefix 64:ff9b::/96\n",
        "ipv4-addr 192.168.255.0\n",
        "ipv6-addr 2001:db8::1\n",
        "map 192.168.255.1 2001:db8::1\n",
        "tun-device nat64\n",
    ));
    assert!(validate(cfg, Some("/var/lib/tayga")).is_err());
}

#[test]
fn validate_no_prefix_no_ipv6() {
    let cfg = parse_ok(concat!(
        "ipv4-addr 192.168.255.0\n",
        "map 192.168.255.1 2001:db8::1\n",
        "tun-device nat64\n",
    ));
    assert!(validate(cfg, Some("/var/lib/tayga")).is_err());
}

#[test]
fn validate_no_tun_device() {
    let cfg = parse_ok("prefix 64:ff9b::/96\nipv4-addr 192.168.255.0\nipv6-addr 2001:db8::1\n");
    assert!(validate(cfg, Some("/var/lib/tayga")).is_err());
}

/// Port of the "wkfp not strict and non global addr" case, which also
/// checks the offlink-mtu default and STATE_DIRECTORY handling.
#[test]
fn validate_wkpf_off_state_dir() {
    let cfg = parse_ok(concat!(
        "prefix 64:ff9b::/96\n",
        "ipv4-addr 192.168.255.0\n",
        "wkpf-strict no\n",
        "tun-device nat64\n",
    ));
    let cfg = validate(cfg, Some("/var/lib/tayga")).expect("validate should pass");
    assert_eq!(cfg.ipv6_offlink_mtu, Some(MTU_MIN));
    assert_eq!(cfg.data_dir.as_deref(), Some("/var/lib/tayga"));
    // ipv6-addr was generated from the prefix + ipv4-addr
    assert_eq!(
        cfg.local_addr6,
        Some(Ipv6Addr::from([
            0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 192, 168, 255, 0
        ]))
    );
    // The self map4 was inserted with origin SELF
    let self_map = cfg
        .maps
        .map4
        .iter()
        .find(|s| s.map4.addr == Ipv4Addr::new(192, 168, 255, 0))
        .expect("self map4 inserted");
    assert_eq!(self_map.map4.map_type, MapType::Static);
    assert_eq!(self_map.map4.prefix_len, 32);
}

#[test]
fn validate_state_dir_not_absolute() {
    let cfg = parse_ok(concat!(
        "prefix 64:ff9b::/96\n",
        "ipv4-addr 192.168.255.0\n",
        "wkpf-strict no\n",
        "tun-device nat64\n",
    ));
    assert!(validate(cfg, Some("var/lib/tayga")).is_err());
}

#[test]
fn validate_state_dir_multiple_paths() {
    let cfg = parse_ok(concat!(
        "prefix 64:ff9b::/96\n",
        "ipv4-addr 192.168.255.0\n",
        "wkpf-strict no\n",
        "tun-device nat64\n",
    ));
    let cfg = validate(cfg, Some("/var/lib/tayga:/var/db/tayga")).expect("validate should pass");
    assert_eq!(cfg.data_dir.as_deref(), Some("/var/lib/tayga"));
}

// ---------------------------------------------------------------- helpers

/// Sanity checks on the pure helpers the validator depends on.
#[test]
fn append_to_prefix_all_lengths() {
    use tayga_rs::addrmap::append_to_prefix;
    let a4: Ipv4Addr = "192.0.2.1".parse().unwrap();

    // /96: pure suffix
    let p96: Ipv6Addr = "2001:db8:1:ffff::".parse().unwrap();
    assert_eq!(
        append_to_prefix(a4, &p96, 96, true).unwrap(),
        "2001:db8:1:ffff::c000:201".parse::<Ipv6Addr>().unwrap()
    );

    // /64: u byte zero, addr in bytes 9..13
    let p64: Ipv6Addr = "2001:db8:1:2::".parse().unwrap();
    let out = append_to_prefix(a4, &p64, 64, true).unwrap();
    let o = out.octets();
    assert_eq!(&o[0..8], &p64.octets()[0..8]);
    assert_eq!(o[8], 0);
    assert_eq!(&o[9..13], &a4.octets());
    assert_eq!(&o[13..16], &[0, 0, 0]);

    // /56: octet 1 at byte 7, u byte 8 zero, octets 2..4 at 9..12
    // (the prefix must have byte 7 clear: it lies beyond the /56)
    let p56: Ipv6Addr = "2001:db8:1:200::".parse().unwrap();
    let out = append_to_prefix(a4, &p56, 56, true).unwrap();
    let o = out.octets();
    assert_eq!(&o[0..7], &p56.octets()[0..7]);
    assert_eq!(o[7], 192);
    assert_eq!(o[8], 0);
    assert_eq!(&o[9..13], &[0, 2, 1, 0]);
    assert_eq!(&o[13..16], &[0, 0, 0]);

    // /48: octets 1,2 at 6,7; u 8; octets 3,4 at 9,10
    let p48: Ipv6Addr = "2001:db8:1::".parse().unwrap();
    let out = append_to_prefix(a4, &p48, 48, true).unwrap();
    let o = out.octets();
    assert_eq!(&o[0..6], &p48.octets()[0..6]);
    assert_eq!(o[6], 192);
    assert_eq!(o[7], 0);
    assert_eq!(o[8], 0);
    assert_eq!(o[9], 2);
    assert_eq!(o[10], 1);
    assert_eq!(&o[11..16], &[0, 0, 0, 0, 0]);

    // /40: octets 1..3 at 5..8; u 8; octet 4 at 9
    // (the prefix must have bytes 5..7 clear: they lie beyond the /40)
    let p40: Ipv6Addr = "2001:db8:100::".parse().unwrap();
    let out = append_to_prefix(a4, &p40, 40, true).unwrap();
    let o = out.octets();
    assert_eq!(&o[0..5], &p40.octets()[0..5]);
    assert_eq!(&o[5..8], &[192, 0, 2]);
    assert_eq!(o[8], 0);
    assert_eq!(o[9], 1);
    assert_eq!(&o[10..16], &[0, 0, 0, 0, 0, 0]);

    // /32: full addr at bytes 4..8
    let p32: Ipv6Addr = "2001:db8::".parse().unwrap();
    let out = append_to_prefix(a4, &p32, 32, true).unwrap();
    let o = out.octets();
    assert_eq!(&o[0..4], &p32.octets()[0..4]);
    assert_eq!(&o[4..8], &a4.octets());
    assert_eq!(&o[8..16], &[0u8; 8]);

    // WKPF strict: private address under 64:ff9b::/96 is rejected
    let wkpf: Ipv6Addr = "64:ff9b::".parse().unwrap();
    let priv4: Ipv4Addr = "10.0.0.1".parse().unwrap();
    assert!(append_to_prefix(priv4, &wkpf, 96, true).is_err());
    // ... but allowed when strict is off
    assert!(append_to_prefix(priv4, &wkpf, 96, false).is_ok());
}

/// Port of `extract_from_prefix` behavior checks: round-trip through
/// append/extract for every RFC 6052 prefix length, plus u-bit rejection.
#[test]
fn extract_from_prefix_roundtrip() {
    use tayga_rs::addrmap::{append_to_prefix, extract_from_prefix};
    let a4: Ipv4Addr = "192.0.2.1".parse().unwrap();
    // Each prefix must have its host bits clear (config_prefix enforces this)
    let prefixes: [(u8, &str); 6] = [
        (32, "2001:db8::"),
        (40, "2001:db8:100::"),
        (48, "2001:db8:1::"),
        (56, "2001:db8:1:200::"),
        (64, "2001:db8:1:2::"),
        (96, "2001:db8:1:2:3::"),
    ];
    for (len, pfx) in prefixes {
        let prefix: Ipv6Addr = pfx.parse().unwrap();
        let mapped = append_to_prefix(a4, &prefix, len, true).unwrap();
        let extracted = extract_from_prefix(&mapped, len).unwrap();
        assert_eq!(extracted, a4, "round trip failed for /{len}");
    }

    // Setting the u bits must be rejected where the C code checks them
    let mut bad = append_to_prefix(a4, &"2001:db8:1:2::".parse().unwrap(), 64, true)
        .unwrap()
        .octets();
    bad[8] = 1; // u byte
    assert!(extract_from_prefix(&Ipv6Addr::from(bad), 64).is_err());
}

#[test]
fn map_insert_ordering_and_conflicts() {
    let mut t = MapStore::default();

    let make4 = |addr: [u8; 4], len: u8, ty: MapType| Map4 {
        addr: Ipv4Addr::from(addr),
        mask: Ipv4Addr::from(0xffff_ffffu32 << (32 - len)),
        prefix_len: len,
        map_type: ty,
    };
    let make6 = |addr: Ipv6Addr, len: u8, ty: MapType| Map6 {
        addr,
        mask: tayga_rs::addrmap::calc_ip6_mask(None, len).unwrap(),
        prefix_len: len,
        map_type: ty,
    };

    // Insertion is ordered by descending prefix length
    let id1 = t.new_entry(MapEntry::Static(MapEntryStatic::new(
        1,
        MapOrigin::Conffile,
    )));
    let id2 = t.new_entry(MapEntry::Static(MapEntryStatic::new(
        2,
        MapOrigin::Conffile,
    )));
    let id3 = t.new_entry(MapEntry::Static(MapEntryStatic::new(
        3,
        MapOrigin::Conffile,
    )));
    let id4 = t.new_entry(MapEntry::Static(MapEntryStatic::new(
        4,
        MapOrigin::Conffile,
    )));
    t.insert_map4(make4([192, 168, 1, 0], 24, MapType::Static), id1)
        .unwrap();
    t.insert_map4(make4([192, 168, 0, 0], 16, MapType::Static), id2)
        .unwrap();
    t.insert_map4(make4([10, 0, 0, 42], 32, MapType::Static), id3)
        .unwrap();
    let lens: Vec<u8> = t.map4.iter().map(|s| s.map4.prefix_len).collect();
    assert_eq!(lens, vec![32, 24, 16]);

    // Same prefix + address conflicts
    assert!(t
        .insert_map4(make4([10, 0, 0, 42], 32, MapType::Static), id4)
        .is_err());
    // Same prefix, different address is fine
    t.insert_map4(make4([10, 0, 0, 43], 32, MapType::Static), id4)
        .unwrap();

    // map6: shorter prefix containing a longer one conflicts
    t.insert_map6(
        make6("2001:db8::".parse().unwrap(), 96, MapType::Rfc6052),
        id1,
    )
    .unwrap();
    assert!(t
        .insert_map6(
            make6("2001:db8::1".parse().unwrap(), 128, MapType::Static),
            id2
        )
        .is_err());

    // find_map4 matches by network
    let found = t.find_map4(&"10.0.0.43".parse().unwrap()).unwrap();
    assert_eq!(found.map4.addr, Ipv4Addr::from([10, 0, 0, 43]));
    assert!(t.find_map4(&"172.16.0.1".parse().unwrap()).is_none());

    // delete_entry removes both slots and frees the arena slot
    t.delete_entry(id3);
    assert!(t.find_map4(&"10.0.0.42".parse().unwrap()).is_none());
    assert_eq!(t.map4.len(), 3);
}

/// `MapOrigin::as_str` must match `MAP_ORIGIN_LIST` (used in debug output).
#[test]
fn map_origin_strings() {
    assert_eq!(MapOrigin::Self_.as_str(), "SELF");
    assert_eq!(MapOrigin::Conffile.as_str(), "CONF-FILE");
    assert_eq!(MapOrigin::Mapfile.as_str(), "MAP-FILE");
}

/// `MapEntryStatic::new` mirrors `alloc_map_static` defaults.
#[test]
fn map_entry_static_defaults() {
    let m = MapEntryStatic::new(7, MapOrigin::Conffile);
    assert_eq!(m.map4.prefix_len, 32);
    assert_eq!(m.map4.mask, Ipv4Addr::from(0xffff_ffff));
    assert_eq!(m.map4.map_type, MapType::Static);
    assert_eq!(m.map6.prefix_len, 128);
    assert_eq!(
        m.map6.mask,
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
            .parse::<Ipv6Addr>()
            .unwrap()
    );
    assert_eq!(m.map6.map_type, MapType::Static);
    assert_eq!(m.line_no, 7);
    assert_eq!(m.origin, MapOrigin::Conffile);
}
