//! Thin, safe wrappers around the syscalls SCTP needs. Every `unsafe` block of the workspace is in this file.
//!
//! All sockets are created non-blocking and close-on-exec. Functions return `io::Error` built from `errno`; nothing here
//! retries, waits or allocates beyond what a call needs (waiting is the async layer's job).

use std::ffi::{c_int, c_void};
use std::io;
use std::mem::{size_of, zeroed};
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

use crate::addr::{self, pack_addrs, sockaddr_bytes};
use crate::consts::*;
use crate::types::{Pod, SctpEvent, SctpRcvinfo, SctpSndinfo};

fn cvt(r: c_int) -> io::Result<c_int> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

fn cvt_size(r: isize) -> io::Result<usize> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r as usize)
    }
}

/// Address family of a socket to create.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    /// `AF_INET`
    V4,
    /// `AF_INET6`
    V6,
}

impl Family {
    /// The family of `addr`.
    pub fn of(addr: &SocketAddr) -> Self {
        if addr.is_ipv4() { Self::V4 } else { Self::V6 }
    }
    fn raw(self) -> c_int {
        match self {
            Self::V4 => libc::AF_INET,
            Self::V6 => libc::AF_INET6,
        }
    }
}

/// Create a one-to-one style (`SOCK_STREAM`) SCTP socket: non-blocking, close-on-exec.
pub fn socket(family: Family) -> io::Result<OwnedFd> {
    // SAFETY: plain syscall with integer arguments; no pointers.
    let fd = cvt(unsafe {
        libc::socket(
            family.raw(),
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            IPPROTO_SCTP,
        )
    })?;
    // SAFETY: `fd` was just returned by `socket(2)` and is not owned by anything else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// 8-byte aligned scratch space for a `sockaddr`.
#[repr(C, align(8))]
struct SockaddrBuf([u8; 128]);

fn sockaddr_buf(addr: &SocketAddr) -> (SockaddrBuf, libc::socklen_t) {
    let b = sockaddr_bytes(addr);
    let mut buf = SockaddrBuf([0; 128]);
    buf.0[..b.len()].copy_from_slice(&b);
    (buf, b.len() as libc::socklen_t)
}

/// `bind(2)` to a single address.
pub fn bind(fd: BorrowedFd<'_>, addr: &SocketAddr) -> io::Result<()> {
    let (buf, len) = sockaddr_buf(addr);
    // SAFETY: `buf` holds a valid sockaddr of `len` bytes and outlives the call.
    cvt(unsafe { libc::bind(fd.as_raw_fd(), buf.0.as_ptr().cast(), len) }).map(drop)
}

/// `listen(2)`.
pub fn listen(fd: BorrowedFd<'_>, backlog: i32) -> io::Result<()> {
    // SAFETY: plain syscall with integer arguments.
    cvt(unsafe { libc::listen(fd.as_raw_fd(), backlog) }).map(drop)
}

/// `accept4(2)` with `SOCK_NONBLOCK | SOCK_CLOEXEC`; `WouldBlock` when no association is pending.
pub fn accept(fd: BorrowedFd<'_>) -> io::Result<OwnedFd> {
    // SAFETY: null address pointers are allowed and mean "do not report the peer address".
    let n = cvt(unsafe {
        libc::accept4(
            fd.as_raw_fd(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
        )
    })?;
    // SAFETY: `n` was just returned by `accept4(2)` and is not owned by anything else.
    Ok(unsafe { OwnedFd::from_raw_fd(n) })
}

/// `connect(2)` to one address. On a non-blocking socket this normally fails with `EINPROGRESS`.
pub fn connect(fd: BorrowedFd<'_>, addr: &SocketAddr) -> io::Result<()> {
    let (buf, len) = sockaddr_buf(addr);
    // SAFETY: `buf` holds a valid sockaddr of `len` bytes and outlives the call.
    cvt(unsafe { libc::connect(fd.as_raw_fd(), buf.0.as_ptr().cast(), len) }).map(drop)
}

/// `SO_ERROR` (clears it): the result of a non-blocking connect once the socket is writable.
pub fn take_error(fd: BorrowedFd<'_>) -> io::Result<Option<io::Error>> {
    let v = getsockopt(fd, libc::SOL_SOCKET, libc::SO_ERROR, 0i32)?;
    Ok(if v == 0 {
        None
    } else {
        Some(io::Error::from_raw_os_error(v))
    })
}

/// Set an option whose value is a plain-old-data type.
pub fn setsockopt<T: Pod>(
    fd: BorrowedFd<'_>,
    level: c_int,
    opt: c_int,
    value: &T,
) -> io::Result<()> {
    // SAFETY: `value` points to `size_of::<T>()` readable bytes for the duration of the call.
    cvt(unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            level,
            opt,
            (value as *const T).cast::<c_void>(),
            size_of::<T>() as libc::socklen_t,
        )
    })
    .map(drop)
}

/// Read an option. SCTP options often take an input (association id, address) in the same structure, so the caller
/// supplies the initial value; the kernel's answer is returned.
pub fn getsockopt<T: Pod>(fd: BorrowedFd<'_>, level: c_int, opt: c_int, init: T) -> io::Result<T> {
    let mut v = init;
    let mut len = size_of::<T>() as libc::socklen_t;
    // SAFETY: `v` is `len` writable bytes; `Pod` guarantees any bytes the kernel writes form a valid `T`.
    cvt(unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            level,
            opt,
            (&mut v as *mut T).cast::<c_void>(),
            &mut len,
        )
    })?;
    Ok(v)
}

/// Set an option from raw bytes (variable-length SCTP options such as `bindx`).
pub fn setsockopt_bytes(
    fd: BorrowedFd<'_>,
    level: c_int,
    opt: c_int,
    value: &[u8],
) -> io::Result<()> {
    // SAFETY: `value` is a readable slice of `value.len()` bytes.
    cvt(unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            level,
            opt,
            value.as_ptr().cast::<c_void>(),
            value.len() as libc::socklen_t,
        )
    })
    .map(drop)
}

/// Read an option into `buf` (in/out); returns the number of bytes the kernel wrote.
pub fn getsockopt_bytes(
    fd: BorrowedFd<'_>,
    level: c_int,
    opt: c_int,
    buf: &mut [u8],
) -> io::Result<usize> {
    let mut len = buf.len() as libc::socklen_t;
    // SAFETY: `buf` is `len` writable bytes.
    cvt(unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            level,
            opt,
            buf.as_mut_ptr().cast::<c_void>(),
            &mut len,
        )
    })?;
    Ok(len as usize)
}

/// `sctp_bindx`: add or remove local addresses (`SCTP_BINDX_ADD_ADDR` / `SCTP_BINDX_REM_ADDR`).
pub fn bindx(fd: BorrowedFd<'_>, addrs: &[SocketAddr], op: c_int) -> io::Result<()> {
    let opt = match op {
        SCTP_BINDX_ADD_ADDR => SCTP_SOCKOPT_BINDX_ADD,
        SCTP_BINDX_REM_ADDR => SCTP_SOCKOPT_BINDX_REM,
        _ => return Err(io::Error::from_raw_os_error(libc::EINVAL)),
    };
    setsockopt_bytes(fd, SOL_SCTP, opt, &pack_addrs(addrs))
}

/// `sctp_connectx`: start an association towards several addresses of one peer. On a non-blocking socket the usual
/// result is `EINPROGRESS`, completed like a TCP connect (writable, then [`take_error`]).
pub fn connectx(fd: BorrowedFd<'_>, addrs: &[SocketAddr]) -> io::Result<()> {
    setsockopt_bytes(fd, SOL_SCTP, SCTP_SOCKOPT_CONNECTX, &pack_addrs(addrs))
}

/// Switch one notification type on or off (`SCTP_EVENT`).
pub fn set_event(fd: BorrowedFd<'_>, notification_type: u16, on: bool) -> io::Result<()> {
    let ev = SctpEvent {
        se_assoc_id: SCTP_FUTURE_ASSOC,
        se_type: notification_type,
        se_on: on as u8,
    };
    setsockopt(fd, SOL_SCTP, SCTP_EVENT, &ev)
}

fn sockname(fd: BorrowedFd<'_>, peer: bool) -> io::Result<SocketAddr> {
    // SAFETY: an all-zero sockaddr_storage is valid.
    let mut st: libc::sockaddr_storage = unsafe { zeroed() };
    let mut len = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    let p = (&mut st as *mut libc::sockaddr_storage).cast::<libc::sockaddr>();
    // SAFETY: `st` is `len` writable bytes.
    cvt(unsafe {
        if peer {
            libc::getpeername(fd.as_raw_fd(), p, &mut len)
        } else {
            libc::getsockname(fd.as_raw_fd(), p, &mut len)
        }
    })?;
    // SAFETY: viewing the initialised storage as bytes; at most `len` of them are meaningful.
    let bytes = unsafe {
        std::slice::from_raw_parts(
            (&st as *const libc::sockaddr_storage).cast::<u8>(),
            len as usize,
        )
    };
    addr::parse_sockaddr(bytes).map(|(a, _)| a)
}

/// `getsockname(2)`.
pub fn local_addr(fd: BorrowedFd<'_>) -> io::Result<SocketAddr> {
    sockname(fd, false)
}

/// `getpeername(2)`: the primary peer address of the association.
pub fn peer_addr(fd: BorrowedFd<'_>) -> io::Result<SocketAddr> {
    sockname(fd, true)
}

fn get_addrs(fd: BorrowedFd<'_>, opt: c_int) -> io::Result<Vec<SocketAddr>> {
    // header: assoc_id (i32) + addr_num (u32), then the packed addresses
    let mut cap = 1024usize;
    loop {
        let mut buf = vec![0u8; cap];
        buf[..4].copy_from_slice(&SCTP_FUTURE_ASSOC.to_ne_bytes());
        match getsockopt_bytes(fd, SOL_SCTP, opt, &mut buf) {
            Ok(_) => {
                // The kernel's reported length is not consistent between the peer and local variants (one counts the
                // 8-byte header, the other does not), so rely on `addr_num` and the zero-initialised buffer instead.
                let count = u32::from_ne_bytes(buf[4..8].try_into().unwrap()) as usize;
                return addr::unpack_addrs(&buf[8..], count);
            }
            Err(e)
                if cap < 64 * 1024
                    && matches!(e.raw_os_error(), Some(libc::ENOMEM) | Some(libc::EINVAL)) =>
            {
                cap *= 8
            }
            Err(e) => return Err(e),
        }
    }
}

/// All peer addresses of the association (`SCTP_GET_PEER_ADDRS`).
pub fn peer_addrs(fd: BorrowedFd<'_>) -> io::Result<Vec<SocketAddr>> {
    get_addrs(fd, SCTP_GET_PEER_ADDRS)
}

/// All local addresses of the socket or association (`SCTP_GET_LOCAL_ADDRS`).
pub fn local_addrs(fd: BorrowedFd<'_>) -> io::Result<Vec<SocketAddr>> {
    get_addrs(fd, SCTP_GET_LOCAL_ADDRS)
}

/// `shutdown(2)`; `how` is `libc::SHUT_RD`, `SHUT_WR` or `SHUT_RDWR`.
pub fn shutdown(fd: BorrowedFd<'_>, how: c_int) -> io::Result<()> {
    // SAFETY: plain syscall with integer arguments.
    cvt(unsafe { libc::shutdown(fd.as_raw_fd(), how) }).map(drop)
}

/// Make the next `close(2)` of this socket send an ABORT instead of a graceful SHUTDOWN (`SO_LINGER` on, 0 s).
pub fn set_linger_abort(fd: BorrowedFd<'_>) -> io::Result<()> {
    let l = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: `l` is a valid `linger` of the stated size for the duration of the call.
    cvt(unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&l as *const libc::linger).cast::<c_void>(),
            size_of::<libc::linger>() as libc::socklen_t,
        )
    })
    .map(drop)
}

const CMSG_BUF: usize = 64;

/// Aligned ancillary-data buffer (large enough for one `SctpSndinfo` or `SctpRcvinfo` control message).
#[repr(C, align(8))]
struct CmsgBuf([u8; CMSG_BUF]);

/// `sendmsg(2)` of one SCTP message. `info` becomes an `SCTP_SNDINFO` control message (stream, PPID, flags).
///
/// On one-to-one (`SOCK_STREAM`) sockets the kernel rejects `SCTP_ABORT` / `SCTP_EOF` in the send flags with `EINVAL`
/// (measured on Linux 6.17): close gracefully with [`shutdown`] (`SHUT_WR`) and abort with [`set_linger_abort`] followed
/// by dropping the descriptor.
pub fn sendmsg(
    fd: BorrowedFd<'_>,
    data: &[u8],
    info: Option<&SctpSndinfo>,
    flags: c_int,
) -> io::Result<usize> {
    let mut iov = libc::iovec {
        iov_base: data.as_ptr().cast_mut().cast::<c_void>(),
        iov_len: data.len(),
    };
    let mut cbuf = CmsgBuf([0; CMSG_BUF]);
    // SAFETY: an all-zero msghdr is valid (null pointers, zero lengths).
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    if let Some(info) = info {
        // SAFETY: CMSG_SPACE/CMSG_LEN are pure arithmetic.
        let space = unsafe { libc::CMSG_SPACE(size_of::<SctpSndinfo>() as u32) } as usize;
        assert!(space <= CMSG_BUF);
        msg.msg_control = cbuf.0.as_mut_ptr().cast::<c_void>();
        msg.msg_controllen = space as _;
        // SAFETY: `msg_control` points to `space` zeroed, 8-aligned bytes, so CMSG_FIRSTHDR yields a valid header, and the
        // data area after it has room for one `SctpSndinfo` (`space` accounts for it).
        unsafe {
            let c = libc::CMSG_FIRSTHDR(&msg);
            (*c).cmsg_level = IPPROTO_SCTP;
            (*c).cmsg_type = SCTP_SNDINFO;
            (*c).cmsg_len = libc::CMSG_LEN(size_of::<SctpSndinfo>() as u32) as _;
            std::ptr::copy_nonoverlapping(
                info as *const SctpSndinfo,
                libc::CMSG_DATA(c).cast::<SctpSndinfo>(),
                1,
            );
        }
    }
    // SAFETY: `msg` references `iov`, `cbuf` and `data`, all alive for the call; the kernel only reads them.
    cvt_size(unsafe { libc::sendmsg(fd.as_raw_fd(), &msg, flags | libc::MSG_NOSIGNAL) })
}

/// What one `recvmsg` returned.
#[derive(Clone, Copy, Debug)]
pub struct Received {
    /// Bytes written into the buffer.
    pub len: usize,
    /// `msg_flags`: contains `MSG_EOR` when the buffer ends a complete message, `MSG_NOTIFICATION` for notifications.
    pub flags: c_int,
    /// The `SCTP_RCVINFO` control message, if the kernel attached one (requires `SCTP_RECVRCVINFO`).
    pub rcvinfo: Option<SctpRcvinfo>,
}

impl Received {
    /// The buffer ends a complete SCTP message.
    pub fn end_of_record(&self) -> bool {
        self.flags & libc::MSG_EOR != 0
    }
    /// The bytes are a notification, not user data.
    pub fn is_notification(&self) -> bool {
        self.flags & MSG_NOTIFICATION != 0
    }
}

/// `recvmsg(2)` into `buf`. A message larger than `buf` is returned in pieces (no `MSG_EOR` until the last one).
pub fn recvmsg(fd: BorrowedFd<'_>, buf: &mut [u8], flags: c_int) -> io::Result<Received> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast::<c_void>(),
        iov_len: buf.len(),
    };
    let mut cbuf = CmsgBuf([0; CMSG_BUF]);
    // SAFETY: an all-zero msghdr is valid.
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.0.as_mut_ptr().cast::<c_void>();
    msg.msg_controllen = CMSG_BUF as _;
    // SAFETY: `msg` references `iov` (writable `buf`) and `cbuf`, alive for the call.
    let len = cvt_size(unsafe {
        libc::recvmsg(fd.as_raw_fd(), &mut msg, flags | libc::MSG_CMSG_CLOEXEC)
    })?;
    let mut rcvinfo = None;
    // SAFETY: the kernel filled `msg_control`/`msg_controllen`; CMSG_* walk only inside that area, and the `SctpRcvinfo`
    // read is guarded by the header's level, type and length. `read_unaligned` because cmsg data need not be aligned.
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(&msg);
        while !c.is_null() {
            let min = libc::CMSG_LEN(size_of::<SctpRcvinfo>() as u32) as usize;
            if (*c).cmsg_level == IPPROTO_SCTP
                && (*c).cmsg_type == SCTP_RCVINFO
                && (*c).cmsg_len as usize >= min
            {
                rcvinfo = Some(std::ptr::read_unaligned(
                    libc::CMSG_DATA(c).cast::<SctpRcvinfo>(),
                ));
            }
            c = libc::CMSG_NXTHDR(&msg, c);
        }
    }
    Ok(Received {
        len,
        flags: msg.msg_flags,
        rcvinfo,
    })
}

/// Wait up to `timeout_ms` for `events` (`libc::POLLIN` / `POLLOUT`) on `fd`; returns the ready events (0 on timeout).
/// Provided for tests and simple callers; the async layer uses the tokio reactor instead.
pub fn poll(fd: BorrowedFd<'_>, events: i16, timeout_ms: i32) -> io::Result<i16> {
    let mut p = libc::pollfd {
        fd: fd.as_raw_fd(),
        events,
        revents: 0,
    };
    // SAFETY: one valid pollfd for the duration of the call.
    cvt(unsafe { libc::poll(&mut p, 1, timeout_ms) })?;
    Ok(p.revents)
}
