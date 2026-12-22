//! `conffile.c` port -- config file parser.
//!
//! The C version parses `tayga.conf` line-by-line with `strtok_r`, dispatches
//! each directive through a name->function table that mutates the global
//! `gcfg`, and logs every parse error via `slog` before ultimately failing
//! the whole read.  The Rust port keeps that structure: directive handlers
//! are methods on `Config` that log and return `Err(ParseReject)`, and the
//! whole read fails on the first category of error (the C code continues
//! parsing but exits at the end; see `config_read`).

use std::io::BufRead;
use std::path::Path;
use std::str::FromStr;

use crate::addrmap;
use crate::log::{LOG_CRIT, LOG_WARNING};
use crate::slog;
use crate::types::{
    abort_on_conflict4, abort_on_conflict6, Config, DynamicPoolConfig, Map4, MapEntryStatic,
    MapOrigin, MapType, TunAddr, MAX_ARGS, MAX_WORKERS, MTU_MIN,
};

/// Internal "directive handler rejected this line" signal, mirroring the C
/// `ERROR_REJECT` return from the config_directives functions.  Detailed
/// error text is logged (like the C code), not carried in the error.
#[derive(Debug, thiserror::Error)]
#[error("configuration rejected")]
pub struct ParseReject;

type PResult = Result<(), ParseReject>;

/// A `ParseReject` value (for use as an error expression).
fn reject() -> ParseReject {
    ParseReject
}

/// An `Err(ParseReject)` in any expected result type.
fn rej<T>() -> Result<T, ParseReject> {
    Err(ParseReject)
}

/// Public parse error, mirroring the two failure modes of `config_read`:
/// the file could not be opened, or one or more lines failed to parse.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("unable to open {path}: {source}")]
    Open {
        path: String,
        #[source]
        source: std::io::Error,
    },
    /// At least one line failed to parse (the details were logged).
    #[error("configuration file has errors (last at line {line})")]
    Parse { line: usize },
}

/// Parse a `prefix` argument of the form `addr/len`, port of `parse_prefix`
/// (conffile.c).  Returns the address and prefix length.
///
/// Deviation: the C code parses the length with `strtol` and accepts
/// trailing garbage after the digits; the port uses strict parsing, so
/// `64:ff9b::/96x` is rejected where C would accept it.
fn parse_prefix4(src: &str) -> Result<(std::net::Ipv4Addr, u8), ParseReject> {
    let (addr_s, len_s) = src.split_once('/').ok_or_else(reject)?;
    let len: i64 = len_s.parse().map_err(|_| reject())?;
    if !(0..=32).contains(&len) {
        return rej();
    }
    let addr = std::net::Ipv4Addr::from_str(addr_s).map_err(|_| reject())?;
    Ok((addr, len as u8))
}

fn parse_prefix6(src: &str) -> Result<(std::net::Ipv6Addr, u8), ParseReject> {
    let (addr_s, len_s) = src.split_once('/').ok_or_else(reject)?;
    let len: i64 = len_s.parse().map_err(|_| reject())?;
    if !(0..=128).contains(&len) {
        return rej();
    }
    let addr = std::net::Ipv6Addr::from_str(addr_s).map_err(|_| reject())?;
    Ok((addr, len as u8))
}

/// Parse `addr` or `addr/len` with the tun-ip/tun-route rules
/// (`config_tun_ip` / `config_tun_route` in conffile.c): IPv6 is tried
/// first, then IPv4; an unparsable prefix length is rejected (the C code
/// checks the first character after `/` and relies on `atoi`; the port
/// parses strictly, which also rejects `/1x` where C accepted it as /1).
fn parse_tun_addr(src: &str) -> Result<TunAddr, ParseReject> {
    let (addr_s, prefix) = match src.split_once('/') {
        Some((a, p)) => {
            let len: i64 = p.parse().map_err(|_| reject())?;
            (a, Some(len))
        }
        None => (src, None),
    };
    // Try to decode as IPv6 first, then IPv4, matching the C order.
    if let Ok(addr) = std::net::Ipv6Addr::from_str(addr_s) {
        let prefix = prefix.unwrap_or(128);
        if !(0..=128).contains(&prefix) {
            return rej();
        }
        return Ok(TunAddr::V6 {
            addr,
            prefix_len: prefix as u8,
        });
    }
    if let Ok(addr) = std::net::Ipv4Addr::from_str(addr_s) {
        let prefix = prefix.unwrap_or(32);
        if !(0..=32).contains(&prefix) {
            return rej();
        }
        return Ok(TunAddr::V4 {
            addr,
            prefix_len: prefix as u8,
        });
    }
    rej()
}

/// The `log` directive's accepted keywords.
fn log_opt_from_str(s: &str) -> Option<u32> {
    use crate::log::opt::*;
    if s.eq_ignore_ascii_case("drop") {
        Some(DROP)
    } else if s.eq_ignore_ascii_case("reject") {
        Some(REJECT)
    } else if s.eq_ignore_ascii_case("icmp") {
        Some(ICMP)
    } else if s.eq_ignore_ascii_case("self") {
        Some(SELF)
    } else if s.eq_ignore_ascii_case("dyn") {
        Some(DYN)
    } else {
        None
    }
}

/// Boolean parsing shared by `wkpf-strict` and `tun-up`
/// (the true/yes/on/1 and false/no/off/0 sets appear three times in C).
fn parse_bool(s: &str) -> Option<bool> {
    if s.eq_ignore_ascii_case("true")
        || s.eq_ignore_ascii_case("on")
        || s.eq_ignore_ascii_case("yes")
        || s == "1"
    {
        Some(true)
    } else if s.eq_ignore_ascii_case("false")
        || s.eq_ignore_ascii_case("off")
        || s.eq_ignore_ascii_case("no")
        || s == "0"
    {
        Some(false)
    } else {
        None
    }
}

impl Config {
    /// Port of `config_ipv4_addr`.
    fn dir_ipv4_addr(&mut self, ln: usize, args: &[&str]) -> PResult {
        if self.local_addr4.is_some() {
            slog!(
                LOG_CRIT,
                "Error: duplicate ipv4-addr directive on line {ln}"
            );
            return rej();
        }
        let addr = match std::net::Ipv4Addr::from_str(args[0]) {
            Ok(a) => a,
            Err(_) => {
                slog!(
                    LOG_CRIT,
                    "Expected an IPv4 address but found \"{}\" on line {ln}",
                    args[0]
                );
                return rej();
            }
        };
        match addrmap::validate_ip4_addr(addr) {
            Err(crate::types::TranslateError::Local) => {
                slog!(
                    LOG_WARNING,
                    "Using link local address {} in ipv4-addr directive, use with caution",
                    args[0]
                );
            }
            Err(_) => {
                slog!(
                    LOG_CRIT,
                    "Cannot use reserved address {} in ipv4-addr directive, aborting...",
                    args[0]
                );
                return rej();
            }
            Ok(()) => {}
        }
        self.local_addr4 = Some(addr);
        Ok(())
    }

    /// Port of `config_ipv6_addr`.
    fn dir_ipv6_addr(&mut self, ln: usize, args: &[&str]) -> PResult {
        if self.local_addr6.is_some() {
            slog!(
                LOG_CRIT,
                "Error: duplicate ipv6-addr directive on line {ln}"
            );
            return rej();
        }
        let addr = match std::net::Ipv6Addr::from_str(args[0]) {
            Ok(a) => a,
            Err(_) => {
                slog!(
                    LOG_CRIT,
                    "Expected an IPv6 address but found \"{}\" on line {ln}",
                    args[0]
                );
                return rej();
            }
        };
        if addrmap::validate_ip6_addr(addr).is_err() {
            slog!(
                LOG_CRIT,
                "Cannot use reserved address {} in ipv6-addr directive, aborting...",
                args[0]
            );
            return rej();
        }
        self.local_addr6 = Some(addr);
        Ok(())
    }

    /// Port of `config_prefix`.
    fn dir_prefix(&mut self, ln: usize, args: &[&str]) -> PResult {
        let mut m = MapEntryStatic::new(ln as i32, MapOrigin::Conffile);
        m.map4.prefix_len = 0;
        m.map4.mask = std::net::Ipv4Addr::UNSPECIFIED;
        m.map4.map_type = MapType::Rfc6052;
        m.map6.map_type = MapType::Rfc6052;

        let (addr, prefix_len) = match parse_prefix6(args[0]) {
            Ok(v) => v,
            Err(_) => {
                slog!(
                    LOG_CRIT,
                    "Expected an IPv6 prefix but found \"{}\" on line {ln}",
                    args[0]
                );
                return rej();
            }
        };
        m.map6.addr = addr;
        m.map6.prefix_len = prefix_len;

        if addrmap::validate_ip6_addr(addr).is_err() {
            slog!(
                LOG_CRIT,
                "Cannot use reserved address {} in prefix directive, aborting...",
                args[0]
            );
            return rej();
        }
        if !matches!(prefix_len, 32 | 40 | 48 | 56 | 64 | 96) {
            slog!(
                LOG_CRIT,
                "NAT prefix length must be 32, 40, 48, 56, 64 or 96 only, aborting..."
            );
            return rej();
        }
        // calc_ip6_mask with the address set: rejects host bits
        m.map6.mask = match addrmap::calc_ip6_mask(Some(addr), prefix_len) {
            Ok(mask) => mask,
            Err(_) => {
                slog!(
                    LOG_CRIT,
                    "NAT Prefix Invalid in \"{}\" on line {ln}",
                    args[0]
                );
                return rej();
            }
        };
        let id = self.maps.new_entry(crate::types::MapEntry::Static(m));
        if self.maps.insert_map4(m.map4, id).is_err() {
            self.maps.delete_entry(id);
            slog!(LOG_CRIT, "Error: duplicate prefix directive on line {ln}");
            return rej();
        }
        if let Err(conflict) = self.maps.insert_map6(m.map6, id) {
            abort_on_conflict6("Error: NAT64 prefix", ln as i32, &conflict.map6);
            self.maps.delete_entry(id);
            return rej();
        }
        Ok(())
    }

    /// Port of `config_wkpf_strict`.
    fn dir_wkpf_strict(&mut self, ln: usize, args: &[&str]) -> PResult {
        match parse_bool(args[0]) {
            Some(v) => {
                self.wkpf_strict = v;
                Ok(())
            }
            None => {
                slog!(
                    LOG_CRIT,
                    "Error: invalid value for wkpf-strict on line {ln}"
                );
                rej()
            }
        }
    }

    /// Port of `config_udp_cksum_mode`.  Note the C accepts prefixes
    /// ("dr", "forw"); those are preserved.
    fn dir_udp_cksum_mode(&mut self, ln: usize, args: &[&str]) -> PResult {
        use crate::types::UdpCksumMode;
        let a = args[0];
        let mode = if a.len() >= 2 && a[..2].eq_ignore_ascii_case("dr") {
            UdpCksumMode::Drop
        } else if a.len() >= 4 && a[..4].eq_ignore_ascii_case("calc") {
            UdpCksumMode::Calc
        } else if (a.len() >= 4 && a[..4].eq_ignore_ascii_case("forw"))
            || (a.len() >= 3 && a[..3].eq_ignore_ascii_case("fwd"))
        {
            UdpCksumMode::Fwd
        } else {
            slog!(
                LOG_CRIT,
                "Error: invalid value for udp-cksum-mode on line {ln}"
            );
            return rej();
        };
        self.udp_cksum_mode = mode;
        Ok(())
    }

    /// Port of `config_tun_up`.
    fn dir_tun_up(&mut self, ln: usize, args: &[&str]) -> PResult {
        match parse_bool(args[0]) {
            Some(v) => {
                self.tun_up = v;
                Ok(())
            }
            None => {
                slog!(LOG_CRIT, "Error: invalid value for tun-up on line {ln}");
                rej()
            }
        }
    }

    /// Port of `config_tun_device`.
    fn dir_tun_device(&mut self, ln: usize, args: &[&str]) -> PResult {
        if self.tundev.is_some() {
            slog!(
                LOG_CRIT,
                "Error: duplicate tun-device directive on line {ln}"
            );
            return rej();
        }
        // The C checks against IFNAMSIZ (16 including NUL); the port keeps
        // that limit since the name must fit the kernel interface length.
        if args[0].len() + 1 > libc::IFNAMSIZ {
            slog!(
                LOG_CRIT,
                "Device name \"{}\" is invalid on line {ln}",
                args[0]
            );
            return rej();
        }
        self.tundev = Some(args[0].to_string());
        Ok(())
    }

    /// Shared implementation of `config_tun_ip` and `config_tun_route`.
    fn dir_tun_addr(&mut self, ln: usize, args: &[&str], what: &str, routes: bool) -> PResult {
        match parse_tun_addr(args[0]) {
            Ok(addr) => {
                if routes {
                    self.tun_routes.push(addr);
                } else {
                    self.tun_addrs.push(addr);
                }
                Ok(())
            }
            Err(_) => {
                slog!(
                    LOG_CRIT,
                    "Expected an IPv4 or IPv6 {} but found \"{}\" on line {ln}",
                    what,
                    args[0]
                );
                rej()
            }
        }
    }

    /// Port of `config_map`.
    fn dir_map(&mut self, ln: usize, args: &[&str]) -> PResult {
        let mut m = MapEntryStatic::new(ln as i32, MapOrigin::Conffile);

        // Parse IPv4 side
        let (addr4, prefix4) = match args[0].split_once('/') {
            Some((a, p)) => {
                let len: i64 = p.parse().map_err(|_| reject())?;
                (a, len)
            }
            None => (args[0], 32),
        };
        if !(0..=32).contains(&prefix4) {
            slog!(
                LOG_CRIT,
                "IPv4 subnet must be valid, but found  {} and {} on line {ln}",
                args[0],
                args[1]
            );
            return rej();
        }
        let addr4 = match std::net::Ipv4Addr::from_str(addr4) {
            Ok(a) => a,
            Err(_) => {
                slog!(
                    LOG_CRIT,
                    "Expected an IPv4 subnet but found \"{}\" on line {ln}",
                    args[0]
                );
                return rej();
            }
        };
        m.map4.addr = addr4;
        m.map4.prefix_len = prefix4 as u8;
        m.map4.mask = addrmap::calc_ip4_mask(None, prefix4 as u8).unwrap();

        // Parse IPv6 side
        let (addr6, prefix6) = match args[1].split_once('/') {
            Some((a, p)) => {
                let len: i64 = p.parse().map_err(|_| reject())?;
                (a, len)
            }
            None => (args[1], 128),
        };
        if !(0..=128).contains(&prefix6) {
            slog!(
                LOG_CRIT,
                "IPv6 subnet must be valid, but found  {} and {} on line {ln}",
                args[0],
                args[1]
            );
            return rej();
        }
        if (32 - prefix4) != (128 - prefix6) {
            slog!(
                LOG_CRIT,
                "IPv4 and IPv6 subnet must be of the same size, but found {} and {} on line {ln}",
                args[0],
                args[1]
            );
            return rej();
        }
        let addr6 = match std::net::Ipv6Addr::from_str(addr6) {
            Ok(a) => a,
            Err(_) => {
                slog!(
                    LOG_CRIT,
                    "Expected an IPv6 subnet but found \"{}\" on line {ln}",
                    args[1]
                );
                return rej();
            }
        };
        m.map6.addr = addr6;
        m.map6.prefix_len = prefix6 as u8;
        m.map6.mask = addrmap::calc_ip6_mask(None, prefix6 as u8).unwrap();

        // Validate addresses
        match addrmap::validate_ip4_addr(addr4) {
            Err(crate::types::TranslateError::Local) => {
                slog!(
                    LOG_WARNING,
                    "Using link-local address {} in map directive, use with caution",
                    args[0]
                );
            }
            Err(_) => {
                slog!(
                    LOG_CRIT,
                    "Cannot use reserved address {} in map directive, aborting...",
                    args[0]
                );
                return rej();
            }
            Ok(()) => {}
        }
        if addrmap::validate_ip6_addr(addr6).is_err() {
            slog!(
                LOG_CRIT,
                "Cannot use reserved address {} in map directive, aborting...",
                args[1]
            );
            return rej();
        }

        // Insert both sides; on conflict, remove what was inserted.
        let id = self.maps.new_entry(crate::types::MapEntry::Static(m));
        if let Err(conflict) = self.maps.insert_map4(m.map4, id) {
            self.maps.delete_entry(id);
            abort_on_conflict4(
                "Error: IPv4 address in map directive",
                ln as i32,
                &conflict.map4,
            );
            return rej();
        }
        if let Err(conflict) = self.maps.insert_map6(m.map6, id) {
            abort_on_conflict6(
                "Error: IPv6 address in map directive",
                ln as i32,
                &conflict.map6,
            );
            // Remove the IPv4 half we already inserted
            self.maps.delete_entry(id);
            return rej();
        }
        Ok(())
    }

    /// Port of `config_dynamic_pool`.
    fn dir_dynamic_pool(&mut self, ln: usize, args: &[&str]) -> PResult {
        if self.dynamic_pool.is_some() {
            slog!(
                LOG_CRIT,
                "Error: duplicate dynamic-pool directive on line {ln}"
            );
            return rej();
        }
        let (addr, prefix_len) = match parse_prefix4(args[0]) {
            Ok(v) => v,
            Err(_) => {
                slog!(
                    LOG_CRIT,
                    "Expected an IPv4 prefix but found \"{}\" on line {ln}",
                    args[0]
                );
                return rej();
            }
        };
        let mask = match addrmap::calc_ip4_mask(Some(addr), prefix_len) {
            Ok(m) => m,
            Err(_) => {
                slog!(
                    LOG_CRIT,
                    "Expected an IPv4 prefix but found \"{}\" on line {ln}",
                    args[0]
                );
                return rej();
            }
        };
        let m4 = Map4 {
            addr,
            mask,
            prefix_len,
            map_type: MapType::DynamicPool,
        };
        match addrmap::validate_ip4_addr(addr) {
            Err(crate::types::TranslateError::Local) => {
                slog!(
                    LOG_WARNING,
                    "Using link-local address {} in dynamic-pool directive, use with caution",
                    args[0]
                );
            }
            Err(_) => {
                slog!(
                    LOG_CRIT,
                    "Cannot use reserved address {} in dynamic-pool directive, aborting...",
                    args[0]
                );
                return rej();
            }
            Ok(()) => {}
        }
        if prefix_len > 31 {
            slog!(
                LOG_CRIT,
                "Cannot use a prefix longer than /31 in dynamic-pool directive, aborting..."
            );
            return rej();
        }
        if prefix_len < 8 {
            slog!(
                LOG_CRIT,
                "Cannot use a prefix shorter than /8 in dynamic-pool directive, aborting..."
            );
            return rej();
        }
        let id = self.maps.new_entry(crate::types::MapEntry::DynamicHost);
        if let Err(conflict) = self.maps.insert_map4(m4, id) {
            self.maps.delete_entry(id);
            abort_on_conflict4(
                "Error: IPv4 prefix in dynamic-pool directive",
                ln as i32,
                &conflict.map4,
            );
            return rej();
        }
        self.dynamic_pool = Some(DynamicPoolConfig { map4: m4 });
        Ok(())
    }

    /// Port of `config_data_dir`.
    fn dir_data_dir(&mut self, ln: usize, args: &[&str]) -> PResult {
        if self.data_dir.is_some() {
            slog!(LOG_CRIT, "Error: duplicate data-dir directive on line {ln}");
            return rej();
        }
        if !args[0].starts_with('/') {
            slog!(LOG_CRIT, "Error: data-dir must be an absolute path");
            return rej();
        }
        self.data_dir = Some(args[0].to_string());
        Ok(())
    }

    /// Port of `config_map_file`.
    fn dir_map_file(&mut self, ln: usize, args: &[&str]) -> PResult {
        if self.map_file.is_some() {
            slog!(LOG_CRIT, "Error: duplicate map-file directive on line {ln}");
            return rej();
        }
        self.map_file = Some(args[0].to_string());
        Ok(())
    }

    /// Port of `config_strict_fh`: deprecated, warns and does nothing.
    fn dir_strict_fh(&mut self, ln: usize, _args: &[&str]) -> PResult {
        slog!(
            LOG_WARNING,
            "Warning: strict-frag-hdr deprecated on line {ln}"
        );
        Ok(())
    }

    /// Port of `config_log`.
    fn dir_log(&mut self, ln: usize, args: &[&str]) -> PResult {
        if self.log_opts != 0 {
            slog!(LOG_CRIT, "Error: duplicate log directive on line {ln}");
            return rej();
        }
        // Set this flag to detect duplicate entries
        self.log_opts |= crate::log::opt::CONFIG;
        for arg in args {
            match log_opt_from_str(arg) {
                Some(bit) => self.log_opts |= bit,
                None => {
                    slog!(LOG_CRIT, "Error: invalid value for log on line {ln}");
                    return rej();
                }
            }
        }
        Ok(())
    }

    /// Port of `config_offlink_mtu`.
    fn dir_offlink_mtu(&mut self, ln: usize, args: &[&str]) -> PResult {
        if self.ipv6_offlink_mtu.is_some() {
            slog!(
                LOG_CRIT,
                "Error: duplicate offlink-mtu directive on line {ln}"
            );
            return rej();
        }
        // C uses strtol and rejects trailing garbage ("0x1235" fails).
        let mtu: i64 = match args[0].parse() {
            Ok(v) => v,
            Err(_) => {
                slog!(LOG_CRIT, "Error: unable to parse offlink-mtu on line {ln}");
                return rej();
            }
        };
        if mtu < MTU_MIN as i64 {
            slog!(
                LOG_CRIT,
                "Error: invalid value for offlink-mtu on line (must be at least {MTU_MIN}) on line {ln}"
            );
            return rej();
        } else if mtu > u16::MAX as i64 {
            slog!(
                LOG_CRIT,
                "Error: invalid value for offlink-mtu on line (must be at most {}) on line {ln}",
                u16::MAX
            );
            return rej();
        }
        self.ipv6_offlink_mtu = Some(mtu as u16);
        Ok(())
    }

    /// Port of `config_workers`.
    fn dir_workers(&mut self, ln: usize, args: &[&str]) -> PResult {
        if MAX_WORKERS == 0 {
            slog!(
                LOG_CRIT,
                "Error: `workers` (line {ln}) not supported on this platform"
            );
            return rej();
        }
        if self.workers.is_some() {
            slog!(LOG_CRIT, "Error: duplicate workers directive on line {ln}");
            return rej();
        }
        let workers: i64 = match args[0].parse() {
            Ok(v) => v,
            Err(_) => {
                slog!(LOG_CRIT, "Error: unable to parse workers on line {ln}");
                return rej();
            }
        };
        if workers < 0 {
            slog!(
                LOG_CRIT,
                "Error: invalid value for workers on line (must be at least zero) on line {ln}"
            );
            return rej();
        } else if workers > MAX_WORKERS as i64 {
            slog!(
                LOG_CRIT,
                "Error: invalid value for workers on line (must be at most {MAX_WORKERS}) on line {ln}"
            );
            return rej();
        }
        self.workers = Some(workers as u32);
        Ok(())
    }
}

/// One config directive: name, handler, required argument count
/// (`-1` = any number, mirroring the C table's `log` entry).
struct Directive {
    name: &'static str,
    func: fn(&mut Config, usize, &[&str]) -> PResult,
    need_args: i32,
}

/// Port of the `config_directives[]` table (conffile.c).
static CONFIG_DIRECTIVES: &[Directive] = &[
    Directive {
        name: "ipv4-addr",
        func: |c, l, a| c.dir_ipv4_addr(l, a),
        need_args: 1,
    },
    Directive {
        name: "ipv6-addr",
        func: |c, l, a| c.dir_ipv6_addr(l, a),
        need_args: 1,
    },
    Directive {
        name: "prefix",
        func: |c, l, a| c.dir_prefix(l, a),
        need_args: 1,
    },
    Directive {
        name: "wkpf-strict",
        func: |c, l, a| c.dir_wkpf_strict(l, a),
        need_args: 1,
    },
    Directive {
        name: "udp-cksum-mode",
        func: |c, l, a| c.dir_udp_cksum_mode(l, a),
        need_args: 1,
    },
    Directive {
        name: "tun-up",
        func: |c, l, a| c.dir_tun_up(l, a),
        need_args: 1,
    },
    Directive {
        name: "tun-ip",
        func: |c, l, a| c.dir_tun_addr(l, a, "address", false),
        need_args: 1,
    },
    Directive {
        name: "tun-route",
        func: |c, l, a| c.dir_tun_addr(l, a, "route", true),
        need_args: 1,
    },
    Directive {
        name: "tun-device",
        func: |c, l, a| c.dir_tun_device(l, a),
        need_args: 1,
    },
    Directive {
        name: "map",
        func: |c, l, a| c.dir_map(l, a),
        need_args: 2,
    },
    Directive {
        name: "dynamic-pool",
        func: |c, l, a| c.dir_dynamic_pool(l, a),
        need_args: 1,
    },
    Directive {
        name: "data-dir",
        func: |c, l, a| c.dir_data_dir(l, a),
        need_args: 1,
    },
    Directive {
        name: "map-file",
        func: |c, l, a| c.dir_map_file(l, a),
        need_args: 1,
    },
    Directive {
        name: "strict-frag-hdr",
        func: |c, l, a| c.dir_strict_fh(l, a),
        need_args: 1,
    },
    Directive {
        name: "log",
        func: |c, l, a| c.dir_log(l, a),
        need_args: -1,
    },
    Directive {
        name: "offlink-mtu",
        func: |c, l, a| c.dir_offlink_mtu(l, a),
        need_args: 1,
    },
    Directive {
        name: "workers",
        func: |c, l, a| c.dir_workers(l, a),
        need_args: 1,
    },
];

/// Port of `config_read` (conffile.c): parse a configuration file into a
/// fresh `Config`.
///
/// Differences from C documented inline: strict numeric parsing (no `atoi`
/// zero-on-garbage), `data_dir`/`map_file` are unbounded `String`s instead of
/// fixed 512-byte buffers, and `STATE_DIRECTORY` is applied in `validate`
/// (as in C) rather than here.
pub fn config_read<P: AsRef<Path>>(conffile: P) -> Result<Config, ConfigError> {
    let file = match std::fs::File::open(conffile.as_ref()) {
        Ok(f) => f,
        Err(e) => {
            slog!(
                LOG_CRIT,
                "unable to open {}, aborting: {}",
                conffile.as_ref().display(),
                e
            );
            return Err(ConfigError::Open {
                path: conffile.as_ref().display().to_string(),
                source: e,
            });
        }
    };
    let reader = std::io::BufReader::new(file);

    let mut cfg = Config::default();
    let mut willexit = false;
    let mut last_bad_line = 0usize;

    for (idx, line) in reader.lines().enumerate() {
        let ln = idx + 1;
        // C reads into a 512-byte buffer and rejects lines that would fill it
        // entirely; BufRead::lines has no such limit, and embedded NULs /
        // \r handling differ.  Strip \r to match C's DELIM tokenization.
        let line = match line {
            Ok(l) => l,
            Err(_) => {
                willexit = true;
                last_bad_line = ln;
                continue;
            }
        };
        if line.len() + 1 == 512 {
            slog!(
                LOG_CRIT,
                "Line {ln} of {} is too long",
                conffile.as_ref().display()
            );
            willexit = true;
            last_bad_line = ln;
            continue;
        }

        // Tokenize like strtok_r(line, " \t\r\n"): whitespace-separated
        // tokens, stopping at a token starting with '#'.
        let args: Vec<&str> = line
            .split_whitespace()
            .take_while(|t| !t.starts_with('#'))
            .collect();
        if args.is_empty() {
            continue;
        }
        if args.len() > MAX_ARGS {
            slog!(
                LOG_CRIT,
                "Line {ln} of {} has too many tokens, aborting",
                conffile.as_ref().display()
            );
            willexit = true;
            last_bad_line = ln;
            continue;
        }

        // Find the directive
        let directive = CONFIG_DIRECTIVES
            .iter()
            .find(|d| args[0].eq_ignore_ascii_case(d.name));
        let directive = match directive {
            Some(d) => d,
            None => {
                slog!(
                    LOG_CRIT,
                    "Unknown directive \"{}\" on line {ln} of {}",
                    args[0],
                    conffile.as_ref().display()
                );
                willexit = true;
                last_bad_line = ln;
                continue;
            }
        };

        let arg_count = args.len() - 1;
        if directive.need_args >= 0 && arg_count != directive.need_args as usize {
            slog!(LOG_CRIT, "Incorrect number of arguments on line {ln}");
            willexit = true;
            last_bad_line = ln;
            continue;
        }

        if (directive.func)(&mut cfg, ln, &args[1..]).is_err() {
            willexit = true;
            last_bad_line = ln;
        }
    }

    // At this point, exit if we had parsing errors
    if willexit {
        return Err(ConfigError::Parse {
            line: last_bad_line,
        });
    }
    Ok(cfg)
}
