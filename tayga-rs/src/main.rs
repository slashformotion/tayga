//! `tayga.c` port -- main server code.
//!
//! Argument parsing (clap, replacing `getopt_long`), configuration
//! load/validate, the privilege-dropping lifecycle (chroot/uid, ported with
//! `nix`), and the launch of the server runtime (`server::serve`).

use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

use clap::Parser;
use nix::unistd::Group;
use nix::unistd::User;

use tayga_rs::config::{config_read, ConfigError};
use tayga_rs::log as tlog;
use tayga_rs::log::{LogOutput, LOG_CRIT, LOG_DEBUG, LOG_INFO, LOG_NOTICE, LOG_WARNING};
use tayga_rs::slog;
use tayga_rs::types::{Config, MapType, TranslateError};

/// Default configuration path (`TAYGA_CONF_PATH`).
const TAYGA_CONF_PATH: &str = "/etc/tayga.conf";

#[derive(Parser, Debug)]
#[command(
    name = "tayga-rs",
    version = concat!("tayga-rs ", env!("CARGO_PKG_VERSION")),
    about = "Stateless NAT64 / SIIT translator (Rust port of TAYGA)",
    after_help = "--mktun and --rmtun are mutually exclusive"
)]
struct Args {
    /// Read configuration options from FILE
    #[arg(short = 'c', long = "config", default_value = TAYGA_CONF_PATH)]
    config: PathBuf,

    /// Enable debug messages (implies --nodetach and --stdout)
    #[arg(short = 'd', long = "debug")]
    debug: bool,

    /// Do not fork the process
    #[arg(short = 'n', long = "nodetach")]
    nodetach: bool,

    /// Log messages to syslog (default)
    #[arg(long = "syslog", conflicts_with_all = ["stdout", "journal"])]
    syslog: bool,

    /// Log messages to stdout
    #[arg(long = "stdout", conflicts_with_all = ["syslog", "journal"])]
    stdout: bool,

    /// Log messages to the systemd journal
    #[arg(long = "journal", conflicts_with_all = ["syslog", "stdout"])]
    journal: bool,

    /// Set uid to USERID after initialization
    #[arg(short = 'u', long = "user")]
    user: Option<String>,

    /// Set gid to GROUPID after initialization
    #[arg(short = 'g', long = "group")]
    group: Option<String>,

    /// chroot() to data-dir (specified in config file)
    #[arg(short = 'r', long = "chroot")]
    chroot: bool,

    /// Write process ID of daemon to FILE
    #[arg(short = 'p', long = "pidfile")]
    pidfile: Option<PathBuf>,

    /// Create the persistent TUN interface
    #[arg(long = "mktun", conflicts_with = "rmtun")]
    mktun: bool,

    /// Remove the persistent TUN interface
    #[arg(long = "rmtun", conflicts_with = "mktun")]
    rmtun: bool,
}

impl Args {
    fn log_output(&self) -> LogOutput {
        if self.debug || self.stdout {
            LogOutput::Stdout
        } else if self.journal {
            LogOutput::Journal
        } else {
            LogOutput::Syslog
        }
    }
}

/// Port of `print_op_info` (tayga.c): dump the effective configuration.
fn print_op_info(cfg: &Config) {
    slog!(
        LOG_INFO,
        "TAYGA's IPv4 address: {}",
        cfg.local_addr4
            .map(|a| a.to_string())
            .unwrap_or_else(|| "none".into())
    );
    slog!(
        LOG_INFO,
        "TAYGA's IPv6 address: {}",
        cfg.local_addr6
            .map(|a| a.to_string())
            .unwrap_or_else(|| "none".into())
    );

    // The C code checks the last (shortest) map6 entry for the RFC6052 note.
    if let Some(m6) = cfg.maps.map6.last() {
        if m6.map6.map_type == MapType::Rfc6052 {
            slog!(
                LOG_INFO,
                "NAT64 prefix: {}/{}",
                m6.map6.addr,
                m6.map6.prefix_len
            );
            if tayga_rs::types::is_wkpf(&m6.map6.addr) && cfg.wkpf_strict {
                slog!(
                    LOG_NOTICE,
                    "Note: traffic between IPv6 hosts and private IPv4 addresses (i.e. to/from 64:ff9b::10.0.0.0/104, 64:ff9b::192.168.0.0/112, etc) will be dropped.  Use a translation prefix within your organization's IPv6 address space instead of 64:ff9b::/96 if you need your IPv6 hosts to communicate with private IPv4 addresses."
                );
            }
        }
    }

    if let Some(pool) = &cfg.dynamic_pool {
        slog!(
            LOG_INFO,
            "Dynamic pool: {}/{}",
            pool.map4.addr,
            pool.map4.prefix_len
        );
        if cfg.data_dir.is_none() {
            slog!(
                LOG_NOTICE,
                "Note: dynamically-assigned mappings will not be saved across restarts.  Specify data-dir in config if you would like dynamic mappings to be persistent."
            );
        }
    }

    slog!(LOG_DEBUG, "Map4 List:");
    for s4 in &cfg.maps.map4 {
        if s4.map4.map_type == MapType::Static {
            if let Some(tayga_rs::types::MapEntry::Static(s)) = cfg.maps.entries.get(s4.id as usize)
            {
                slog!(
                    LOG_DEBUG,
                    "Entry {}/{} type {} origin {} line-no {}",
                    s4.map4.addr,
                    s4.map4.prefix_len,
                    s4.map4.map_type.as_str(),
                    s.origin.as_str(),
                    s.line_no
                );
                continue;
            }
        }
        slog!(
            LOG_DEBUG,
            "Entry {}/{} type {}",
            s4.map4.addr,
            s4.map4.prefix_len,
            s4.map4.map_type.as_str()
        );
    }
    slog!(LOG_DEBUG, "Map6 List:");
    for s6 in &cfg.maps.map6 {
        if s6.map6.map_type == MapType::Static {
            if let Some(tayga_rs::types::MapEntry::Static(s)) = cfg.maps.entries.get(s6.id as usize)
            {
                slog!(
                    LOG_DEBUG,
                    "Entry {}/{} type {} origin {} line-no {}",
                    s6.map6.addr,
                    s6.map6.prefix_len,
                    s6.map6.map_type.as_str(),
                    s.origin.as_str(),
                    s.line_no
                );
                continue;
            }
        }
        slog!(
            LOG_DEBUG,
            "Entry {}/{} type {}",
            s6.map6.addr,
            s6.map6.prefix_len,
            s6.map6.map_type.as_str()
        );
    }
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    // Logging must be set up before config parsing (as in C).
    let output = if args.mktun || args.rmtun {
        // Force stdout for these options
        LogOutput::Stdout
    } else {
        args.log_output()
    };
    tlog::init(output, args.debug)?;

    // Parse config file options
    let cfg = match config_read(&args.config) {
        Ok(c) => c,
        Err(ConfigError::Open { .. }) => return Err(anyhow::anyhow!("cannot open config file")),
        Err(e @ ConfigError::Parse { .. }) => return Err(anyhow::anyhow!("{e}")),
    };

    // Validate config
    let mut cfg = match cfg.validate(std::env::var("STATE_DIRECTORY").ok()) {
        Ok(c) => c,
        Err(TranslateError::Reject) => return Err(anyhow::anyhow!("configuration invalid")),
        Err(e) => return Err(anyhow::anyhow!("configuration invalid: {e}")),
    };

    // Check if we are doing tunnel operations only; must be done after
    // config reading so we know the tun name.
    if args.mktun || args.rmtun {
        // The C code rejects -u/-g/-r with mktun/rmtun before touching the
        // device (main() in tayga.c).
        if args.user.is_some() {
            anyhow::bail!("Error: cannot specify -u or --user with mktun/rmtun operation");
        }
        if args.group.is_some() {
            anyhow::bail!("Error: cannot specify -g or --group with mktun/rmtun operation");
        }
        if args.chroot {
            anyhow::bail!("Error: cannot specify -r or --chroot with mktun/rmtun operation");
        }
        if args.mktun {
            tayga_rs::tun::tun_mktun(&cfg)?;
        } else {
            tayga_rs::tun::tun_rmtun(&cfg)?;
        }
        return Ok(());
    }

    // Change user / group: resolve the ids now, switch later (after chroot),
    // exactly like the C's pw/gr lookups.
    let pw = match &args.user {
        Some(user) => match User::from_name(user) {
            Ok(Some(u)) => Some(u),
            Ok(None) => {
                slog!(LOG_CRIT, "Error: user {user} does not exist");
                anyhow::bail!("user does not exist");
            }
            Err(e) => {
                slog!(LOG_CRIT, "Error: user {user} does not exist");
                anyhow::bail!("user lookup failed: {e}");
            }
        },
        None => None,
    };
    let gr = match &args.group {
        Some(group) => match Group::from_name(group) {
            Ok(Some(g)) => Some(g),
            Ok(None) => {
                slog!(LOG_CRIT, "Error: group {group} does not exist");
                anyhow::bail!("group does not exist");
            }
            Err(e) => {
                slog!(LOG_CRIT, "Error: group {group} does not exist");
                anyhow::bail!("group lookup failed: {e}");
            }
        },
        None => None,
    };

    // Chdir (into data-dir when configured, otherwise /)
    match &cfg.data_dir {
        None => {
            if args.chroot {
                slog!(
                    LOG_CRIT,
                    "Error: cannot chroot when no data-dir is specified in {}",
                    args.config.display()
                );
                anyhow::bail!("chroot without data-dir");
            }
            if let Err(e) = std::env::set_current_dir("/") {
                slog!(LOG_CRIT, "Error: unable to chdir to /, aborting: {e}");
                anyhow::bail!("chdir / failed: {e}");
            }
        }
        Some(data_dir) => {
            if let Err(e) = std::env::set_current_dir(data_dir) {
                let enoent = e.kind() == std::io::ErrorKind::NotFound;
                if args.user.is_some() || !enoent {
                    slog!(
                        LOG_CRIT,
                        "Error: unable to chdir to {data_dir}, aborting: {e}"
                    );
                    anyhow::bail!("chdir data-dir failed: {e}");
                }
                if let Err(e) = std::fs::create_dir(data_dir) {
                    slog!(
                        LOG_CRIT,
                        "Error: unable to create {data_dir}, aborting: {e}"
                    );
                    anyhow::bail!("mkdir data-dir failed: {e}");
                }
                if let Err(e) = std::env::set_current_dir(data_dir) {
                    slog!(
                        LOG_CRIT,
                        "Error: created {data_dir} but unable to chdir to it!?? ({e})"
                    );
                    anyhow::bail!("chdir data-dir failed after mkdir: {e}");
                }
            }
        }
    }

    if args.chroot && pw.as_ref().is_none_or(|u| u.uid.is_root()) {
        slog!(
            LOG_CRIT,
            "Error: chroot is ineffective without also specifying the -u option to switch to an unprivileged user"
        );
        anyhow::bail!("chroot without unprivileged user");
    }

    // Build the runtime mapping state; if using a map-file, read it after
    // doing chroot/chdir (like the C, which reloads the map file here).
    let mut map = build_addrmap(&cfg);
    if let Some(map_file) = &cfg.map_file {
        if map.addrmap_reload(map_file).is_err() {
            slog!(
                LOG_CRIT,
                "Error: map-file {map_file} is configured but not readable"
            );
            anyhow::bail!("map-file not readable");
        }
    }

    // Open the pid file before daemonizing; the PID is written after the
    // fork (the C keeps the fd open across daemon()).
    let pidfile_fd = match &args.pidfile {
        Some(path) => Some(
            std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o644)
                .open(path)
                .map_err(|e| {
                    slog!(
                        LOG_CRIT,
                        "Error, unable to open {} for writing: {e}",
                        path.display()
                    );
                    anyhow::anyhow!("pidfile open failed: {e}")
                })?,
        ),
        None => None,
    };

    let detach = !args.nodetach && !args.debug;
    if detach {
        if let Err(e) = nix::unistd::daemon(true, false) {
            slog!(LOG_CRIT, "Error, unable to fork and detach: {e}");
            anyhow::bail!("daemon failed: {e}");
        }
    }

    if let Some(mut fd) = pidfile_fd {
        use std::io::Write;
        let pid = std::process::id();
        if writeln!(fd, "{pid}").is_err() {
            slog!(LOG_CRIT, "Error, unable to write PID file.");
            anyhow::bail!("pidfile write failed");
        }
    }

    slog!(LOG_INFO, "Starting tayga-rs {}", env!("CARGO_PKG_VERSION"));

    // The C seeds its IPv4 hash tables from /dev/urandom here; the port uses
    // plain hash maps, so there is nothing to seed.

    // If workers is unset (auto), size it from the CPU core count
    if cfg.workers.is_none() {
        let cpu_cores = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
        let cpu_cores = if cpu_cores < 0 {
            slog!(LOG_WARNING, "Unable to detect CPU cores, defaulting to 4");
            4
        } else {
            let cores = i64::from(tayga_rs::types::MAX_WORKERS).min(cpu_cores);
            slog!(LOG_DEBUG, "Using {cores} workers based on CPU core count");
            cores as u32
        };
        cfg.workers = Some(cpu_cores);
    }

    // Tunnel setup (MTU query, tun-up, addresses, routes, worker queues)
    let setup = match tayga_rs::tun::tun_setup(&cfg) {
        Ok(s) => s,
        Err(e) => {
            slog!(LOG_CRIT, "tun setup failed: {e}");
            std::process::exit(1);
        }
    };
    // The real MTU comes from the device (tun_setup writes gcfg.mtu).
    cfg.mtu = setup.mtu;

    // chroot() into data-dir after the tun device is set up
    if args.chroot {
        let data_dir = cfg.data_dir.as_deref().expect("checked above");
        if let Err(e) = nix::unistd::chroot(data_dir) {
            slog!(LOG_CRIT, "Unable to chroot to {data_dir}: {e}");
            anyhow::bail!("chroot failed: {e}");
        }
        if let Err(e) = std::env::set_current_dir("/") {
            slog!(LOG_CRIT, "Error: unable to chdir to /, aborting: {e}");
            anyhow::bail!("chdir / failed: {e}");
        }
    }

    // Change group (explicit group, else the user's primary group), then user
    if let Some(gid) = gr.map(|g| g.gid).or_else(|| pw.as_ref().map(|u| u.gid)) {
        if let Err(e) = nix::unistd::setgid(gid) {
            slog!(LOG_CRIT, "Error: cannot set gid to {gid}: {e}");
            anyhow::bail!("setgid failed: {e}");
        }
        let _ = nix::unistd::setgroups(&[gid]);
    }
    if let Some(user) = &pw {
        if let Err(e) = nix::unistd::setuid(user.uid) {
            slog!(LOG_CRIT, "Error: cannot set uid to {}: {e}", user.uid);
            anyhow::bail!("setuid failed: {e}");
        }
    }

    // Print running information
    print_op_info(&cfg);

    // Load dynamic maps if configured
    let now = unix_now();
    if cfg.dynamic_pool.is_some() && cfg.data_dir.is_some() {
        map.load_dynamic(now);
    }

    // Shared runtime state
    let rt = std::sync::Arc::new(tayga_rs::server::Runtime {
        cfg,
        shared: std::sync::Mutex::new(tayga_rs::server::Shared {
            maps: map,
            ident: 0xb00b,
        }),
        now: std::sync::Arc::new(std::sync::atomic::AtomicI64::new(now)),
    });

    // Tell systemd logger we are ready
    if output == LogOutput::Journal {
        if let Err(e) = tlog::notify("READY=1") {
            slog!(
                LOG_CRIT,
                "Failed to notify readiness to $NOTIFY_SOCKET: {e}"
            );
            anyhow::bail!("sd_notify failed: {e}");
        }
    }

    // Launch workers / maintenance thread / signal loop; never returns
    tayga_rs::server::serve(rt, setup)
}

/// Build the runtime [`AddrMap`] from a validated config (the C builds the
/// cache in `create_cache()` after `load_dynamic`; the port constructs the
/// cache with the map store -- both are empty at this point, so the order is
/// immaterial).
fn build_addrmap(cfg: &Config) -> tayga_rs::addrmap::AddrMap {
    let pool = cfg.dynamic_pool.as_ref().map(|p| {
        let id = cfg
            .maps
            .map4
            .iter()
            .find(|s| s.map4.map_type == MapType::DynamicPool)
            .map(|s| s.id)
            .expect("pool prefix in map4 list");
        tayga_rs::dynamic::DynamicPool::new(p.map4, id)
    });
    let cache = (cfg.cache_size != 0).then(|| tayga_rs::addrmap::Cache::new(cfg.cache_size));
    tayga_rs::addrmap::AddrMap {
        store: cfg.maps.clone(),
        cache,
        pool,
        wkpf_strict: cfg.wkpf_strict,
        dyn_logging: cfg.log_opts & tlog::opt::DYN != 0,
        dyn_min_lease: cfg.dyn_min_lease,
        dyn_max_lease: cfg.dyn_max_lease,
        max_commit_delay: cfg.max_commit_delay,
        data_dir: cfg.data_dir.clone(),
    }
}

fn unix_now() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    )
    .unwrap_or(0)
}
