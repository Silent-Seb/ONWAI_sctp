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

/// `Result` with this crate's [`Error`].
pub type Result<T> = std::result::Result<T, Error>;
