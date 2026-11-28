//! One SCTP association: connect, send, receive, inspect, close.

use std::net::SocketAddr;
use std::os::fd::{AsFd, OwnedFd};
use std::time::{Duration, Instant};

use bytes::Bytes;
use sctp_sys::sys::{self, Family};
use sctp_sys::*;
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::sync::Mutex;

use crate::config::{SctpConfig, check_addr_list};
use crate::error::{ConfigError, Error, Result, classify_io};
use crate::event::{Event, Message, OutMessage};
use crate::notify::parse_notification;
use crate::reassembly::{Completed, Reassembler};
use crate::socket::{AppliedOptions, SctpSocket, read_applied};

/// Largest single `recvmsg` the association issues; bigger messages arrive in pieces and are reassembled.
const RECV_CHUNK: usize = 64 * 1024;

/// SCTP association state as the kernel reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LocalState {
    /// Closed or empty.
    Closed,
    /// INIT sent, waiting for INIT-ACK.
    CookieWait,
    /// COOKIE-ECHO sent.
    CookieEchoed,
    /// Established.
    Established,
    /// Graceful shutdown requested, waiting for outstanding data.
    ShutdownPending,
    /// SHUTDOWN sent.
    ShutdownSent,
    /// SHUTDOWN received from the peer.
    ShutdownReceived,
    /// SHUTDOWN-ACK sent.
    ShutdownAckSent,
    /// A value this crate does not know.
    Other(i32),
}

/// `SCTP_STATUS`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AssocStatus {
    /// Association state.
    pub state: LocalState,
    /// Peer receiver window.
    pub rwnd: u32,
    /// Data chunks sent but not yet acknowledged.
    pub unacked: u16,
    /// Data chunks waiting to be delivered to the application.
    pub pending: u16,
    /// Negotiated inbound streams.
    pub in_streams: u16,
    /// Negotiated outbound streams.
    pub out_streams: u16,
    /// Largest user message that is not fragmented (bytes).
    pub fragmentation_point: u32,
    /// Primary path.
    pub primary: Option<SocketAddr>,
    /// Round-trip time estimate of the primary path.
    pub primary_srtt: Duration,
    /// Retransmission timeout of the primary path.
    pub primary_rto: Duration,
}

/// What is known about the peer of an association.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PeerInfo {
    /// Primary peer address.
    pub primary: SocketAddr,
    /// All peer addresses (multi-homing).
    pub addrs: Vec<SocketAddr>,
    /// Kernel association id.
    pub assoc_id: i32,
    /// Negotiated outbound streams (usable stream ids are `0..out_streams`).
    pub out_streams: u16,
    /// Negotiated inbound streams.
    pub in_streams: u16,
}

struct RxState {
    scratch: Box<[u8]>,
    re: Reassembler,
}

/// An established SCTP association (one-to-one style socket).
///
/// `send` and `recv` take `&self`, so an `Arc<SctpAssociation>` can be shared by one reader task and any number of
/// writers. `recv` is cancel-safe.
///
/// **Closing.** Dropping the last handle closes the socket, and the kernel then chooses: a graceful SHUTDOWN if no
/// received user data is left unread, an ABORT if some is (the peer sees the association lost, not a shutdown; an unread
/// notification does not count). Measured on Linux 6.17 and pinned by a test. To close gracefully whatever is queued, call
/// [`SctpAssociation::shutdown`] first; after [`SctpAssociation::abort_on_drop`] the drop always aborts.
#[derive(Debug)]
pub struct SctpAssociation {
    fd: AsyncFd<OwnedFd>,
    family: Family,
    max_message_len: usize,
    shutdown_timeout: Duration,
    out_streams: u16,
    in_streams: u16,
    assoc_id: i32,
    info: PeerInfo,
    rx: Mutex<RxState>,
}

impl std::fmt::Debug for RxState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RxState").finish_non_exhaustive()
    }
}

impl SctpAssociation {
    /// Wrap an established association's descriptor (used by the listener and by `connect`).
    pub(crate) fn from_established(fd: OwnedFd, family: Family, cfg: &SctpConfig) -> Result<Self> {
        // The peer may already have aborted (an AMF refusing us right after the handshake): the kernel then has no
        // association to describe and answers EINVAL / ENOTCONN, which is "closed", not a failure of ours.
        let gone = |e: std::io::Error| {
            if matches!(e.raw_os_error(), Some(libc::EINVAL) | Some(libc::ENOTCONN)) {
                Error::Closed
            } else {
                classify_io(e)
            }
        };
        let status = sys::getsockopt(fd.as_fd(), SOL_SCTP, SCTP_STATUS, SctpStatus::default())
            .map_err(gone)?;
        let (out_streams, in_streams, assoc_id) = (
            status.sstat_outstrms,
            status.sstat_instrms,
            status.sstat_assoc_id,
        );
        let info = PeerInfo {
            primary: sys::peer_addr(fd.as_fd()).map_err(gone)?,
            addrs: sys::peer_addrs(fd.as_fd()).map_err(gone)?,
            assoc_id,
            out_streams,
            in_streams,
        };
        Ok(Self {
            fd: sctp_sys::reactor::register(fd, Interest::READABLE | Interest::WRITABLE)?,
            family,
            max_message_len: cfg.max_message_len,
            shutdown_timeout: cfg.shutdown_timeout,
            out_streams,
            in_streams,
            assoc_id,
            info,
            rx: Mutex::new(RxState {
                scratch: vec![0u8; RECV_CHUNK].into_boxed_slice(),
                re: Reassembler::new(cfg.max_message_len),
            }),
        })
    }

    /// Establish an association towards `peers` (several addresses of one peer: `sctp_connectx`) and wait until it is
    /// up or `cfg.connect_timeout` passes. Needs a tokio runtime.
    pub async fn connect(cfg: &SctpConfig, peers: &[SocketAddr]) -> Result<Self> {
        cfg.validate()?;
        if peers.is_empty() {
            return Err(ConfigError::NoPeerAddress.into());
        }
        check_addr_list(peers)?;
        if let (Some(l), Some(p)) = (cfg.local.first(), peers.first())
            && l.is_ipv4() != p.is_ipv4()
        {
            return Err(ConfigError::MixedFamilies.into());
        }
        let socket = SctpSocket::configured(peers, cfg)?;
        socket.bind_local(&cfg.local)?;
        match sys::connectx(socket.fd(), peers) {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => {}
            Err(e) => return Err(e.into()),
        }
        let family = socket.family();
        let afd = sctp_sys::reactor::register(socket.into_fd(), Interest::WRITABLE)?;
        let wait = async {
            loop {
                let mut guard = afd.writable().await?;
                if let Some(e) = sys::take_error(afd.get_ref().as_fd())? {
                    return Err(Error::Io(e));
                }
                // writable also fires while the handshake is still running on some kernels: confirm with STATUS
                match sys::getsockopt(
                    afd.get_ref().as_fd(),
                    SOL_SCTP,
                    SCTP_STATUS,
                    SctpStatus::default(),
                ) {
                    Ok(st) if st.sstat_state == SCTP_ESTABLISHED => return Ok(()),
                    _ => guard.clear_ready(),
                }
            }
        };
        match tokio::time::timeout(cfg.connect_timeout, wait).await {
            Ok(r) => r?,
            Err(_) => return Err(Error::Timeout("connect")),
        }
        Self::from_established(afd.into_inner(), family, cfg)
    }

    /// Send one message. Waits while the send buffer is full. A message larger than `max_message_len`, an empty one or
    /// a stream the association did not negotiate is refused before it reaches the kernel. The kernel also refuses a
    /// message larger than the socket's send buffer (`SO_SNDBUF`, itself capped by `net.core.wmem_max`): that is reported
    /// as [`Error::MessageTooLarge`] with the buffer size as the limit.
    pub async fn send(&self, msg: &OutMessage) -> Result<()> {
        if msg.data.is_empty() {
            return Err(Error::InvalidMessage("SCTP cannot carry an empty message"));
        }
        if msg.data.len() > self.max_message_len {
            return Err(Error::MessageTooLarge {
                len: msg.data.len(),
                limit: self.max_message_len,
            });
        }
        if msg.stream >= self.out_streams {
            return Err(Error::InvalidStream {
                stream: msg.stream,
                streams: self.out_streams,
            });
        }
        let flags = if msg.unordered { SCTP_UNORDERED } else { 0 };
        let info = SctpSndinfo::new(msg.stream, flags, msg.ppid);
        loop {
            let mut guard = self.fd.writable().await?;
            match guard.try_io(|fd| sys::sendmsg(fd.get_ref().as_fd(), &msg.data, Some(&info), 0)) {
                Ok(Ok(n)) if n == msg.data.len() => return Ok(()),
                Ok(Ok(_)) => return Err(Error::InvalidMessage("short send")),
                Ok(Err(e)) if e.raw_os_error() == Some(libc::EMSGSIZE) => {
                    // SCTP refuses a message larger than the socket's send buffer; report that buffer as the limit
                    let limit = read_applied(self.fd.get_ref().as_fd(), self.family)
                        .map_or(self.max_message_len, |o| {
                            o.send_buffer.min(self.max_message_len)
                        });
                    return Err(Error::MessageTooLarge {
                        len: msg.data.len(),
                        limit,
                    });
                }
                Ok(Err(e)) => return Err(classify_io(e)),
                Err(_would_block) => continue,
            }
        }
    }

    /// Wait for the next message or notification. Cancel-safe: a partly received message is kept inside the
    /// association, so dropping this future and calling `recv` again loses nothing.
    ///
    /// Errors: [`Error::Closed`] once the association is over; [`Error::MessageTooLarge`] for a message above
    /// `max_message_len` (it is discarded and the association stays usable).
    pub async fn recv(&self) -> Result<Event> {
        let mut rx = self.rx.lock().await;
        loop {
            let mut guard = self.fd.readable().await?;
            let RxState { scratch, re } = &mut *rx;
            match guard.try_io(|fd| sys::recvmsg(fd.get_ref().as_fd(), scratch, 0)) {
                Ok(Ok(r)) => {
                    if let Some(done) = re.push(&scratch[..r.len], &r) {
                        return self.finish(done);
                    }
                }
                Ok(Err(e)) => return Err(classify_io(e)),
                Err(_would_block) => continue,
            }
        }
    }

    fn finish(&self, done: Completed) -> Result<Event> {
        match done {
            Completed::Message { data, info } => {
                let i = info.unwrap_or_default();
                Ok(Event::Message(Message {
                    stream: i.rcv_sid,
                    ssn: i.rcv_ssn,
                    ppid: i.ppid(),
                    tsn: i.rcv_tsn,
                    unordered: i.rcv_flags & SCTP_UNORDERED != 0,
                    assoc_id: i.rcv_assoc_id,
                    data: Bytes::from(data),
                }))
            }
            Completed::Notification(raw) => Ok(Event::Notification(parse_notification(&raw)?)),
            Completed::TooLarge { len, limit } => Err(Error::MessageTooLarge { len, limit }),
            Completed::Closed => Err(Error::Closed),
        }
    }

    /// Kernel association id.
    pub fn assoc_id(&self) -> i32 {
        self.assoc_id
    }
    /// Negotiated outbound streams: valid stream ids are `0..out_streams`.
    pub fn out_streams(&self) -> u16 {
        self.out_streams
    }
    /// Negotiated inbound streams.
    pub fn in_streams(&self) -> u16 {
        self.in_streams
    }

    /// Current local addresses of the association.
    pub fn local_addrs(&self) -> Result<Vec<SocketAddr>> {
        Ok(sys::local_addrs(self.fd.get_ref().as_fd())?)
    }
    /// All peer addresses.
    pub fn peer_addrs(&self) -> Result<Vec<SocketAddr>> {
        Ok(sys::peer_addrs(self.fd.get_ref().as_fd())?)
    }
    /// The primary peer address.
    pub fn primary_peer(&self) -> Result<SocketAddr> {
        Ok(sys::peer_addr(self.fd.get_ref().as_fd())?)
    }
    /// The peer as it was when the association came up: primary and all addresses, streams, id. A snapshot taken at
    /// establishment, so it cannot fail; use [`SctpAssociation::peer_addrs`] for the live address list.
    pub fn peer_info(&self) -> &PeerInfo {
        &self.info
    }

    /// `SCTP_STATUS`.
    pub fn status(&self) -> Result<AssocStatus> {
        let st = sys::getsockopt(
            self.fd.get_ref().as_fd(),
            SOL_SCTP,
            SCTP_STATUS,
            SctpStatus::default(),
        )?;
        let p = st.sstat_primary;
        let (state, primary_state_addr) = (st.sstat_state, p.spinfo_address);
        let (srtt, rto) = (p.spinfo_srtt, p.spinfo_rto);
        Ok(AssocStatus {
            state: match state {
                SCTP_EMPTY | SCTP_CLOSED => LocalState::Closed,
                SCTP_COOKIE_WAIT => LocalState::CookieWait,
                SCTP_COOKIE_ECHOED => LocalState::CookieEchoed,
                SCTP_ESTABLISHED => LocalState::Established,
                SCTP_SHUTDOWN_PENDING => LocalState::ShutdownPending,
                SCTP_SHUTDOWN_SENT => LocalState::ShutdownSent,
                SCTP_SHUTDOWN_RECEIVED => LocalState::ShutdownReceived,
                SCTP_SHUTDOWN_ACK_SENT => LocalState::ShutdownAckSent,
                other => LocalState::Other(other),
            },
            rwnd: st.sstat_rwnd,
            unacked: st.sstat_unackdata,
            pending: st.sstat_penddata,
            in_streams: st.sstat_instrms,
            out_streams: st.sstat_outstrms,
            fragmentation_point: st.sstat_fragmentation_point,
            primary: sctp_sys::addr::from_storage(&primary_state_addr).ok(),
            primary_srtt: Duration::from_millis(u64::from(srtt)),
            primary_rto: Duration::from_millis(u64::from(rto)),
        })
    }

    /// The socket options the kernel holds for this association.
    pub fn applied_options(&self) -> Result<AppliedOptions> {
        read_applied(self.fd.get_ref().as_fd(), self.family)
    }

    /// Start a graceful SHUTDOWN (data already queued is still delivered) and wait until the association is closed,
    /// at most `shutdown_timeout`. Keep calling `recv` elsewhere if the peer may still send. On timeout the
    /// association is marked to abort when dropped and [`Error::Timeout`] is returned.
    pub async fn shutdown(&self) -> Result<()> {
        match sys::shutdown(self.fd.get_ref().as_fd(), libc::SHUT_WR) {
            Ok(()) => {}
            Err(e) if is_gone(&e) => return Ok(()),
            Err(e) => return Err(e.into()),
        }
        let deadline = Instant::now() + self.shutdown_timeout;
        let mut pause = Duration::from_millis(5);
        loop {
            match self.status() {
                Ok(s) if s.state == LocalState::Closed => return Ok(()),
                Ok(_) => {}
                Err(_) => return Ok(()), // no association left to describe
            }
            if Instant::now() >= deadline {
                let _ = self.abort_on_drop();
                return Err(Error::Timeout("graceful shutdown"));
            }
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(Duration::from_millis(100));
        }
    }

    /// Make the final drop of this association send an ABORT instead of a graceful SHUTDOWN (`SO_LINGER` 0).
    pub fn abort_on_drop(&self) -> Result<()> {
        Ok(sys::set_linger_abort(self.fd.get_ref().as_fd())?)
    }

    /// Abort now: consume the handle and send an ABORT to the peer (one-to-one sockets can only abort by closing,
    /// so a *shared* association aborts when the last handle is dropped, see [`SctpAssociation::abort_on_drop`]).
    pub fn abort(self) {
        let _ = self.abort_on_drop();
        drop(self);
    }
}

fn is_gone(e: &std::io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::ENOTCONN) | Some(libc::EPIPE) | Some(libc::ECONNRESET)
    )
}
