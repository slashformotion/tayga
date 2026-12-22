//! Platform FFI shims -- the only module allowed to contain `unsafe`.
//!
//! Everything here replaces C code that called libc directly; each item
//! cites the C source it mirrors.  Most C libc usage is covered by std or
//! higher-level crates; only what no crate exposes lives here.

/// `ioctl` request numbers transcribed from `linux/if_tun.h`
/// (`_IOW('T', n, int)` on this platform).
#[cfg(target_os = "linux")]
mod tun_ioctl {
    /// `TUNSETPERSIST`
    pub const TUNSETPERSIST: libc::c_ulong = 0x4004_54cb;
    /// `TUNSETQUEUE`
    pub const TUNSETQUEUE: libc::c_ulong = 0x4004_54d9;
    /// `IFF_DETACH_QUEUE` flag for `TUNSETQUEUE`
    pub const IFF_DETACH_QUEUE: libc::c_short = 0x0400;
    /// `IFF_ATTACH_QUEUE` flag for `TUNSETQUEUE`
    pub const IFF_ATTACH_QUEUE: libc::c_short = 0x0200;
}

/// Clear the persistent flag on a tun device, the inverse of `tun_rs`'s
/// `SyncDevice::persist()`.  Mirrors the `TUNSETPERSIST, 0` call in
/// `tun_setup` (tun.c) for the `--rmtun` operation.
#[cfg(target_os = "linux")]
pub fn tun_unset_persist(fd: std::os::fd::RawFd) -> std::io::Result<()> {
    // SAFETY: TUNSETPERSIST with an int argument is a well-defined tun
    // ioctl; the fd must be an open tun device (caller's responsibility,
    // same as the C code).
    let ret = unsafe { libc::ioctl(fd, tun_ioctl::TUNSETPERSIST, 0) };
    if ret < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Attach (`attach = true`) or detach (`attach = false`) one queue of a
/// multi-queue tun device.  Mirrors the `TUNSETQUEUE` call in `tun_setup`
/// (tun.c): `ioctl(gcfg.tun_fd, TUNSETQUEUE, (void *)&ifr)`.
///
/// Note the kernel reads `ifr->ifr_flags` out of a full `struct ifreq`
/// copied from userspace, so a pointer to the whole (zeroed except for the
/// flags) struct must be passed -- passing the flag by value fails with
/// `EFAULT`.
#[cfg(target_os = "linux")]
pub fn tun_set_queue(fd: std::os::fd::RawFd, attach: bool) -> std::io::Result<()> {
    // Layout of `struct ifreq` on Linux: 16-byte interface name followed by
    // a 24-byte union whose first member is `short ifr_flags`.
    #[repr(C)]
    struct IfReq {
        name: [libc::c_char; libc::IFNAMSIZ],
        flags: libc::c_short,
        pad: [u8; 22], // rest of the ifr union, unread by TUNSETQUEUE
    }
    const _: () = assert!(std::mem::size_of::<IfReq>() == 40);

    let mut req = IfReq {
        name: [0; libc::IFNAMSIZ],
        flags: if attach {
            tun_ioctl::IFF_ATTACH_QUEUE
        } else {
            tun_ioctl::IFF_DETACH_QUEUE
        },
        pad: [0; 22],
    };
    // SAFETY: `req` is a fully initialized 40-byte struct ifreq, and
    // TUNSETQUEUE copies exactly that size from userspace.
    let ret = unsafe {
        libc::ioctl(
            fd,
            tun_ioctl::TUNSETQUEUE,
            &mut req as *mut IfReq as *mut libc::c_void,
        )
    };
    if ret < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// syslog(3) shim for the `--syslog` log output, mirroring the
/// `openlog`/`vsyslog`/`closelog` calls in `log.c` / `tayga.c`.
///
/// Messages are pre-formatted in Rust and passed as the sole `%s`
/// argument, so no variadic formatting happens on the C side.
pub mod syslog {
    use std::ffi::CString;
    use std::sync::OnceLock;

    fn ident() -> &'static OnceLock<CString> {
        static IDENT: OnceLock<CString> = OnceLock::new();
        &IDENT
    }

    /// Port of `openlog("tayga", LOG_PID | LOG_NDELAY, LOG_DAEMON)`.
    pub fn open(program: &str) {
        let ident_c = CString::new(program).expect("syslog ident with no NUL");
        let _ = ident().set(ident_c);
        // SAFETY: openlog stores the ident pointer; the CString is kept
        // alive for the process lifetime in the OnceLock above.
        unsafe {
            libc::openlog(
                ident().get().map(|c| c.as_ptr()).unwrap_or_default(),
                libc::LOG_PID | libc::LOG_NDELAY,
                libc::LOG_DAEMON,
            );
        }
    }

    /// Port of `vsyslog(priority, fmt, ap)` with the message as `%s`.
    pub fn log(priority: libc::c_int, message: &str) {
        let msg = match CString::new(message.replace('\n', " ")) {
            Ok(m) => m,
            Err(_) => return,
        };
        // SAFETY: `msg` is a valid C string; "%s" has no conversions.
        unsafe {
            libc::syslog(priority, c"%s".as_ptr(), msg.as_ptr());
        }
    }

    /// Port of `closelog()`.
    pub fn close() {
        // SAFETY: no arguments, matched with open().
        unsafe {
            libc::closelog();
        }
    }
}

/// Port of `notify` (log.c): the sd_notify readiness protocol, implemented
/// without external dependencies exactly like the C (which inlines the
/// MIT-0 reference implementation).  `NOTIFY_SOCKET` unset is a no-op.
pub fn sd_notify(message: &str) -> std::io::Result<()> {
    use std::os::unix::net::UnixDatagram;

    let Some(socket_path) = std::env::var_os("NOTIFY_SOCKET") else {
        return Ok(()); // Not set? Nothing to do
    };
    let mut path = socket_path.as_os_str().to_owned().into_encoded_bytes();
    if path.is_empty() {
        return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
    }
    // Only AF_UNIX is supported, with path or abstract sockets
    if path[0] != b'/' && path[0] != b'@' {
        return Err(std::io::Error::from_raw_os_error(libc::EAFNOSUPPORT));
    }
    if path.len() >= 108 {
        // sizeof(sun_path); ensure there is room for a NUL byte
        return Err(std::io::Error::from_raw_os_error(libc::E2BIG));
    }
    // Support for abstract socket
    if path[0] == b'@' {
        path[0] = 0;
    }

    let mut sun_path = [0 as libc::c_char; 108];
    for (dst, src) in sun_path.iter_mut().zip(path.iter()) {
        *dst = *src as libc::c_char;
    }
    let addr = libc::sockaddr_un {
        sun_family: libc::AF_UNIX as libc::sa_family_t,
        sun_path,
    };
    let sock = UnixDatagram::unbound()?;
    let _ = sock.set_nonblocking(false);
    // SAFETY: `addr` is a fully initialized sockaddr_un of the exact size
    // implied by the path length.
    let addr_ptr = &addr as *const libc::sockaddr_un as *const libc::sockaddr;
    let addrlen = std::mem::offset_of!(libc::sockaddr_un, sun_path) + path.len();
    let connected = unsafe {
        libc::connect(
            std::os::fd::AsRawFd::as_raw_fd(&sock),
            addr_ptr,
            addrlen as libc::socklen_t,
        )
    };
    if connected != 0 {
        return Err(std::io::Error::last_os_error());
    }
    sock.send(message.as_bytes())?;
    Ok(())
}
