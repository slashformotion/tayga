//! `log.c` port -- logging related functions.
//!
//! The C version implements three outputs (stdout, syslog, journald) behind a
//! `slog(prio, fmt, ...)` macro that captures `__FILE__`/`__LINE__`/`__func__`.
//! The Rust port uses the `log` facade: the `slog!` macro maps the C
//! priorities onto log levels, and output selection is done by installing a
//! logger backend at startup (`log::init`, ported to [`init`]).
//!
//! Priority mapping (see plan §3 note 1): the `systemd-journal-logger` crate
//! maps `log` levels to journal priorities as Error=3, Warn=4, Info=5,
//! Debug=6, Trace=7.  The C syslog values are LOG_DEBUG=7, LOG_INFO=6,
//! LOG_NOTICE=5, LOG_WARNING=4, LOG_ERR=3, LOG_CRIT=2.  To preserve journal
//! priority for debug messages, C `LOG_DEBUG` maps to `Trace` (7 -> 7) and C
//! `LOG_INFO` maps to `Info` (6 -> 5, one step lower); `LOG_CRIT` maps to
//! `Error` (2 -> 3).  All other levels match exactly.
//!
//! The reverse mapping for the syslog backend (`Level -> syslog priority`)
//! cannot distinguish C `LOG_NOTICE` (5) from `LOG_INFO` (6) -- both became
//! `Info` -- so notice-class messages are logged with priority 6 there
//! instead of 5.  The journal backend keeps the C priorities because the
//! level-to-priority mapping happens inside the journal logger crate.

use std::sync::OnceLock;

use log::Level;
use log::LevelFilter;

use crate::sys;

/// C `LOG_CRIT` (syslog 2).  Maps to journal PRIORITY=3 (err).
pub const LOG_CRIT: Level = Level::Error;
/// C `LOG_ERR` (syslog 3).
pub const LOG_ERR: Level = Level::Error;
/// C `LOG_WARNING` (syslog 4).
pub const LOG_WARNING: Level = Level::Warn;
/// C `LOG_NOTICE` (syslog 5).
pub const LOG_NOTICE: Level = Level::Info;
/// C `LOG_INFO` (syslog 6).  Maps to journal PRIORITY=5 (notice).
pub const LOG_INFO: Level = Level::Info;
/// C `LOG_DEBUG` (syslog 7).  Maps to journal PRIORITY=7 (debug).
pub const LOG_DEBUG: Level = Level::Trace;

/// Mirror of the C `slog(priority, fmt, ...)` macro.
///
/// The `log` macros capture `file!()`/`line!()` automatically, which the
/// journald backend turns into `CODE_FILE=`/`CODE_LINE=` fields, matching the
/// C `slog_impl` behavior.
#[macro_export]
macro_rules! slog {
    ($lvl:expr, $($arg:tt)*) => {
        log::log!($lvl, $($arg)*)
    };
}

/// Log output selection, mirroring `gcfg.log_out`
/// (`LOG_TO_SYSLOG`/`LOG_TO_STDOUT`/`LOG_TO_JOURNAL`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogOutput {
    /// Default: log to syslog.
    #[default]
    Syslog,
    Stdout,
    Journal,
}

/// Which log message classes are enabled, mirroring the `LOG_OPT_*` bits.
/// (Defined here in the port's `log` module; the config parser owns the
/// `log` directive that sets them.)
pub mod opt {
    /// Packet was rejected (`LOG_OPT_REJECT`).
    pub const REJECT: u32 = 1 << 0;
    /// Packet was dropped (`LOG_OPT_DROP`).
    pub const DROP: u32 = 1 << 1;
    /// Packet kicked back an ICMP for any reason (`LOG_OPT_ICMP`).
    pub const ICMP: u32 = 1 << 2;
    /// Packet was destined to ourselves (`LOG_OPT_SELF`).
    pub const SELF: u32 = 1 << 3;
    /// Events involving dynamic pool (`LOG_OPT_DYN`).
    pub const DYN: u32 = 1 << 4;
    /// Log has been configured (`LOG_OPT_CONFIG`, used to detect duplicates).
    pub const CONFIG: u32 = 1 << 15;
}

/// Map a `log` level back to a syslog priority for the `--syslog` backend.
fn level_to_syslog(level: Level) -> libc::c_int {
    match level {
        Level::Error => libc::LOG_ERR,
        Level::Warn => libc::LOG_WARNING,
        // LOG_NOTICE and LOG_INFO both map here; see the module comment.
        Level::Info | Level::Debug => libc::LOG_INFO,
        Level::Trace => libc::LOG_DEBUG,
    }
}

/// `--syslog` backend: passes pre-formatted messages to the libc syslog shim
/// (`vsyslog(priority, "%s", msg)` in `slog_impl`).
struct SyslogLogger {
    max: Level,
}

impl log::Log for SyslogLogger {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.level() <= self.max
    }

    fn log(&self, record: &log::Record) {
        if self.enabled(record.metadata()) {
            sys::syslog::log(level_to_syslog(record.level()), &record.args().to_string());
        }
    }

    fn flush(&self) {}
}

/// A minimal `log` backend that prints messages verbatim to stdout,
/// mirroring the C `LOG_TO_STDOUT` behavior (`vprintf` + `fflush`; stdout is
/// line-buffered or explicitly flushed by the `log` macros' single
/// `println!` call).
struct StdoutLogger {
    max: Level,
}

impl StdoutLogger {
    pub fn new(max: Level) -> Self {
        StdoutLogger { max }
    }
}

impl log::Log for StdoutLogger {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.level() <= self.max
    }

    fn log(&self, record: &log::Record) {
        use std::io::Write;
        if self.enabled(record.metadata()) {
            // C prints the raw formatted message with no level prefix, then
            // fflush()es so messages are never lost or delayed.
            let stdout = std::io::stdout();
            let mut lock = stdout.lock();
            let _ = writeln!(lock, "{}", record.args());
            let _ = lock.flush();
        }
    }

    fn flush(&self) {}
}

/// Install the selected backend.  Mirrors the `openlog` / `journal_init`
/// setup branches in `main()` and the output switch in `slog_impl`.
pub fn init(output: LogOutput, debug: bool) -> anyhow::Result<()> {
    static INIT: OnceLock<()> = OnceLock::new();
    let max = if debug { Level::Trace } else { Level::Info };
    let filter = if debug {
        LevelFilter::Trace
    } else {
        LevelFilter::Info
    };
    INIT.get_or_init(|| {
        match output {
            LogOutput::Stdout => {
                let _ = log::set_boxed_logger(Box::new(StdoutLogger::new(max)));
            }
            LogOutput::Syslog => {
                // C: openlog("tayga", LOG_PID | LOG_NDELAY, LOG_DAEMON)
                sys::syslog::open("tayga");
                let _ = log::set_boxed_logger(Box::new(SyslogLogger { max }));
            }
            LogOutput::Journal => {
                // C: journal_init("tayga") -- the journald logger crate sets
                // SYSLOG_IDENTIFIER / CODE_FILE / CODE_LINE from the record.
                match systemd_journal_logger::JournalLog::new() {
                    Ok(logger) => {
                        let _ = logger.with_syslog_identifier("tayga".to_string()).install();
                    }
                    Err(e) => {
                        // C bails out with an error when journal_init fails;
                        // keep the message identical in meaning.
                        eprintln!("Error: Unable to initialize journal: {e}");
                        std::process::exit(1);
                    }
                }
            }
        }
        log::set_max_level(filter);
    });
    Ok(())
}

/// Port of `notify` (log.c): send a readiness notification to
/// `$NOTIFY_SOCKET` (a no-op when the variable is unset).
pub fn notify(msg: &str) -> anyhow::Result<()> {
    sys::sd_notify(msg).map_err(|e| anyhow::anyhow!("{e}"))
}

/// Port of `journal_cleanup` (log.c): the C closes its journal socket; the
/// journal logger crate owns its resources, so this is a no-op kept for
/// call-site parity.
pub fn journal_cleanup() {}
