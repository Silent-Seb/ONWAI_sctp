//! The AMF side: a listening SCTP socket that hands out associations.

use std::net::SocketAddr;
use std::os::fd::{AsFd, OwnedFd};
use std::time::Duration;

use sctp_sys::sys::{self, Family};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

use crate::assoc::{PeerInfo, SctpAssociation};
use crate::config::SctpConfig;
use crate::error::{ConfigError, Error, Result};
use crate::socket::SctpSocket;

/// How long `accept` waits after a resource shortage before it tries again.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

/// A listening socket bound to `cfg.local` (all addresses, one port).
#[derive(Debug)]
pub struct SctpListener {
    fd: AsyncFd<OwnedFd>,
    family: Family,
    cfg: SctpConfig,
}

impl SctpListener {
    /// Bind and listen. `cfg.local` must be set; port 0 picks a free port ([`SctpListener::local_addrs`] tells which).
    /// Needs a tokio runtime. Options set here (streams, timers, notifications) are inherited by every accepted
    /// association.
    pub fn bind(cfg: &SctpConfig) -> Result<Self> {
        cfg.validate()?;
        if cfg.local.is_empty() {
            return Err(ConfigError::NoLocalAddress.into());
        }
        let socket = SctpSocket::configured(&cfg.local, cfg)?;
        socket.bind_local(&cfg.local)?;
        sys::listen(socket.fd(), cfg.backlog)?;
        let family = socket.family();
        Ok(Self {
            fd: sctp_sys::reactor::register(socket.into_fd(), Interest::READABLE)?,
            family,
            cfg: cfg.clone(),
        })
    }

    /// The addresses actually bound (with the real port when 0 was asked for).
    pub fn local_addrs(&self) -> Result<Vec<SocketAddr>> {
        Ok(sys::local_addrs(self.fd.get_ref().as_fd())?)
    }

    /// Wait for the next association.
    ///
    /// Running out of descriptors or memory (`EMFILE`, `ENFILE`, `ENOMEM`, `ENOBUFS`) is not the end of the listener:
    /// the call pauses briefly and tries again, so `loop { listener.accept().await? }` survives a short shortage. Other
    /// errors are returned.
    pub async fn accept(&self) -> Result<(SctpAssociation, PeerInfo)> {
        loop {
            let mut guard = self.fd.readable().await?;
            match guard.try_io(|fd| sys::accept(fd.get_ref().as_fd())) {
                Ok(Ok(new)) => match SctpAssociation::from_established(new, self.family, &self.cfg)
                {
                    Ok(assoc) => {
                        let info = assoc.peer_info().clone();
                        return Ok((assoc, info));
                    }
                    // the peer aborted right after the handshake: nothing to hand out, wait for the next one
                    Err(e) if e.is_closed() => continue,
                    Err(e) => return Err(e),
                },
                // the peer gave up between the handshake and accept(2): keep waiting
                Ok(Err(e))
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::ECONNABORTED) | Some(libc::EPROTO)
                    ) =>
                {
                    continue;
                }
                Ok(Err(e)) if is_transient_accept_error(&e) => {
                    tokio::time::sleep(ACCEPT_PAUSE).await;
                    continue;
                }
                Ok(Err(e)) => return Err(Error::Io(e)),
                Err(_would_block) => continue,
            }
        }
    }
}

/// Errors of `accept(2)` that come from a shortage the system may recover from.
fn is_transient_accept_error(e: &std::io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EMFILE) | Some(libc::ENFILE) | Some(libc::ENOMEM) | Some(libc::ENOBUFS)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_resource_shortages_are_waited_out() {
        for errno in [libc::EMFILE, libc::ENFILE, libc::ENOMEM, libc::ENOBUFS] {
            assert!(is_transient_accept_error(
                &std::io::Error::from_raw_os_error(errno)
            ));
        }
        for errno in [libc::EBADF, libc::EINVAL, libc::EPERM] {
            assert!(!is_transient_accept_error(
                &std::io::Error::from_raw_os_error(errno)
            ));
        }
    }
}
