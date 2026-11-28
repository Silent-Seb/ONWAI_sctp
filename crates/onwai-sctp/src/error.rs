//! Error types.

use std::io;

use thiserror::Error;

/// A configuration that cannot be applied; reported by `SctpConfig::validate` before any socket is touched.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// The local addresses mix IPv4 and IPv6.
    #[error("local addresses mix IPv4 and IPv6")]
    MixedFamilies,
    /// An address is listed twice.
    #[error("address {0} is listed twice")]
    DuplicateAddress(std::net::SocketAddr),
    /// SCTP multi-homing binds every local address to the same port.
    #[error("all local addresses must use the same port (got {0} and {1})")]
    DifferentPorts(u16, u16),
    /// A listener needs at least one local address.
    #[error("a listener needs at least one local address")]
    NoLocalAddress,
    /// A client needs at least one peer address.
    #[error("at least one peer address is required")]
    NoPeerAddress,
    /// A value is outside its allowed range.
    #[error("{field}: {reason}")]
    Invalid {
        /// The offending parameter.
        field: &'static str,
        /// Why it is rejected.
        reason: &'static str,
    },
}

/// A notification the kernel sent that cannot be decoded.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum NotifyError {
    /// Fewer bytes than the fixed part of the notification.
    #[error("notification type {kind:#06x} is truncated: {have} of {need} bytes")]
    Truncated {
        /// `sn_type`.
        kind: u16,
        /// Bytes available.
        have: usize,
        /// Bytes required.
        need: usize,
    },
    /// `sn_length` is smaller than the fixed part or larger than the bytes received.
    #[error("notification type {kind:#06x} has inconsistent length {declared} (received {have})")]
    BadLength {
        /// `sn_type`.
        kind: u16,
        /// `sn_length`.
        declared: usize,
        /// Bytes received.
        have: usize,
    },
    /// An embedded socket address is not IPv4 or IPv6.
    #[error("notification carries an unsupported address")]
    BadAddress,
}

/// Everything the crate can fail with.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// The kernel has no SCTP support (`sudo modprobe sctp`).
    #[error("the kernel has no SCTP support ({0}); try `sudo modprobe sctp`")]
    KernelSctpUnavailable(#[source] io::Error),
    /// The host has no IPv6 (an `AF_INET6` socket cannot be created), for example because it was booted with
    /// `ipv6.disable=1`. Use IPv4 addresses; the default AMF address `[::]:38412` is IPv6.
    #[error(
        "IPv6 is not available on this host ({0}); use IPv4 addresses (the default AMF address [::]:38412 is IPv6)"
    )]
    Ipv6Unavailable(#[source] io::Error),
    /// A system call failed.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    /// The kernel refused a socket option.
    #[error("socket option {option} refused: {source}")]
    SocketOption {
        /// The option name.
        option: &'static str,
        /// The error the kernel returned.
        #[source]
        source: io::Error,
    },
    /// The configuration is invalid.
    #[error("invalid configuration: {0}")]
    Config(#[from] ConfigError),
    /// The association is closed (shut down, aborted or lost).
    #[error("the association is closed")]
    Closed,
    /// A message is larger than the configured `max_message_len` (when receiving, the oversize message was discarded
    /// and the association is still usable).
    #[error("message of {len} bytes exceeds the limit of {limit}")]
    MessageTooLarge {
        /// Size of the message (received so far, when it was discarded mid-way).
        len: usize,
        /// The limit.
        limit: usize,
    },
    /// A message the kernel would refuse anyway, caught early.
    #[error("invalid message: {0}")]
    InvalidMessage(&'static str),
    /// A stream identifier the association did not negotiate.
    #[error("stream {stream} is not available (the association has {streams} outbound streams)")]
    InvalidStream {
        /// The stream asked for.
        stream: u16,
        /// Outbound streams negotiated.
        streams: u16,
    },
    /// Every allowed connection attempt failed.
    #[error("gave up after {attempts} attempt(s); last error: {source}")]
    RetriesExhausted {
        /// Attempts made.
        attempts: u32,
        /// The error of the last attempt.
        #[source]
        source: Box<Error>,
    },
    /// An operation did not finish in time.
    #[error("timed out: {0}")]
    Timeout(&'static str),
    /// A notification could not be decoded.
    #[error("bad notification: {0}")]
    Notification(#[from] NotifyError),
}

impl Error {
    /// Classify an `io::Error` from socket creation: "no such protocol" errors become [`Error::KernelSctpUnavailable`].
    pub fn from_socket_creation(e: io::Error) -> Self {
        match e.raw_os_error() {
            Some(libc::EPROTONOSUPPORT)
            | Some(libc::ESOCKTNOSUPPORT)
            | Some(libc::EAFNOSUPPORT) => Self::KernelSctpUnavailable(e),
            _ => Self::Io(e),
        }
    }
}

impl Error {
    /// Like [`Error::from_socket_creation`], knowing the family that was asked for: a missing `AF_INET6` is a host
    /// without IPv6, not a kernel without SCTP.
    pub(crate) fn from_socket_creation_in(e: io::Error, ipv6: bool) -> Self {
        if ipv6 && e.raw_os_error() == Some(libc::EAFNOSUPPORT) {
            Self::Ipv6Unavailable(e)
        } else {
            Self::from_socket_creation(e)
        }
    }
}

impl Error {
    /// The association is gone: [`Error::Closed`], or a reset / broken-pipe style I/O error.
    pub fn is_closed(&self) -> bool {
        match self {
            Error::Closed => true,
            Error::Io(e) => is_closed_errno(e),
            _ => false,
        }
    }
}

/// Map the errors a dead association produces to [`Error::Closed`], leave the rest as I/O errors. `ETIMEDOUT` is the
/// error the kernel keeps for an association that failed on its retransmission limit (`ECONNRESET` for a peer ABORT):
/// a `send` or `recv` that meets it on an established association has met the end of that association.
/// (From the kernel's behaviour as documented in `sctp(7)`; not reproduced here, because dropping packets needs root.)
pub(crate) fn classify_io(e: io::Error) -> Error {
    if is_closed_errno(&e) {
        Error::Closed
    } else {
        Error::Io(e)
    }
}

fn is_closed_errno(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::ECONNRESET)
            | Some(libc::EPIPE)
            | Some(libc::ENOTCONN)
            | Some(libc::ECONNABORTED)
            | Some(libc::ESHUTDOWN)
            | Some(libc::ETIMEDOUT)
    )
}

/// `Result` with this crate's [`enum@Error`].
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    fn errno(n: i32) -> io::Error {
        io::Error::from_raw_os_error(n)
    }

    #[test]
    fn the_errors_of_a_dead_association_are_closed() {
        for n in [
            libc::ECONNRESET,
            libc::EPIPE,
            libc::ENOTCONN,
            libc::ECONNABORTED,
            libc::ESHUTDOWN,
            libc::ETIMEDOUT,
        ] {
            assert!(matches!(classify_io(errno(n)), Error::Closed), "{n}");
        }
        assert!(matches!(classify_io(errno(libc::EINVAL)), Error::Io(_)));
    }

    #[test]
    fn a_missing_ipv6_is_not_reported_as_a_missing_sctp_module() {
        let e = Error::from_socket_creation_in(errno(libc::EAFNOSUPPORT), true);
        assert!(matches!(e, Error::Ipv6Unavailable(_)), "{e}");
        let e = Error::from_socket_creation_in(errno(libc::EPROTONOSUPPORT), true);
        assert!(matches!(e, Error::KernelSctpUnavailable(_)), "{e}");
        let e = Error::from_socket_creation_in(errno(libc::EAFNOSUPPORT), false);
        assert!(matches!(e, Error::KernelSctpUnavailable(_)), "{e}");
    }
}
