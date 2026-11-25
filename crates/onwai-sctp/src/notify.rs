//! Typed SCTP notifications (RFC 6458 section 6) parsed from the bytes `recvmsg` returns with `MSG_NOTIFICATION`.
//!
//! [`parse_notification`] is a pure function over a byte slice: it never panics, whatever it is given.

use std::mem::offset_of;
use std::net::SocketAddr;

use bytes::Bytes;
use sctp_sys::addr::from_storage;
use sctp_sys::types::*;
use sctp_sys::*;

use crate::error::NotifyError;

/// State carried by an association change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AssocState {
    /// The association is established.
    CommUp,
    /// The association was lost (timeout, abort, peer failure).
    CommLost,
    /// The peer restarted.
    Restart,
    /// The graceful shutdown finished.
    ShutdownComplete,
    /// The association could not be set up.
    CantStartAssoc,
    /// A value this crate does not know.
    Unknown(u16),
}

/// `SCTP_ASSOC_CHANGE`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AssocChange {
    /// What happened.
    pub state: AssocState,
    /// Error code (meaning depends on the state; 0 if none).
    pub error: u16,
    /// Negotiated outbound streams.
    pub out_streams: u16,
    /// Negotiated inbound streams.
    pub in_streams: u16,
    /// Kernel association id.
    pub assoc_id: i32,
    /// Extra bytes (supported extensions on `CommUp`, the ABORT cause on `CommLost`).
    pub info: Bytes,
}

/// State carried by a path change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PeerAddrState {
    /// The address is reachable again.
    Available,
    /// The address is unreachable.
    Unreachable,
    /// The peer removed the address.
    Removed,
    /// The peer added the address.
    Added,
    /// The address became the primary path.
    MadePrimary,
    /// The address was confirmed by a heartbeat.
    Confirmed,
    /// The path is potentially failed.
    PotentiallyFailed,
    /// A value this crate does not know.
    Unknown(i32),
}

/// `SCTP_PEER_ADDR_CHANGE`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PeerAddrChange {
    /// The peer address concerned.
    pub addr: SocketAddr,
    /// What happened to it.
    pub state: PeerAddrState,
    /// Error code, 0 if none.
    pub error: i32,
    /// Kernel association id.
    pub assoc_id: i32,
}

/// `SCTP_SEND_FAILED_EVENT`: a message could not be delivered.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SendFailed {
    /// The data had already been sent at least once.
    pub sent: bool,
    /// Error code.
    pub error: u32,
    /// Stream it was queued on.
    pub stream: u16,
    /// Payload protocol identifier, host order.
    pub ppid: u32,
    /// Kernel association id.
    pub assoc_id: i32,
    /// The undelivered payload.
    pub data: Bytes,
}

/// `SCTP_REMOTE_ERROR`: the peer reported an operation error.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RemoteError {
    /// SCTP cause code (host order).
    pub error: u16,
    /// Kernel association id.
    pub assoc_id: i32,
    /// Cause-specific bytes.
    pub data: Bytes,
}

/// `SCTP_PARTIAL_DELIVERY_EVENT`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PartialDelivery {
    /// `true` when a partially delivered message was aborted (the rest will never arrive).
    pub aborted: bool,
    /// The raw indication.
    pub indication: u32,
    /// Stream of the message.
    pub stream: u32,
    /// Sequence number of the message.
    pub seq: u32,
    /// Kernel association id.
    pub assoc_id: i32,
}

/// A decoded notification.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Notification {
    /// Association state change.
    AssocChange(AssocChange),
    /// Path state change.
    PeerAddrChange(PeerAddrChange),
    /// A message could not be delivered.
    SendFailed(SendFailed),
    /// The peer sent an operation error.
    RemoteError(RemoteError),
    /// The peer started a graceful shutdown.
    Shutdown {
        /// Kernel association id.
        assoc_id: i32,
    },
    /// Partial delivery event.
    PartialDelivery(PartialDelivery),
    /// The peer's adaptation layer indication.
    AdaptationIndication {
        /// The indication value.
        indication: u32,
        /// Kernel association id.
        assoc_id: i32,
    },
    /// A type this crate does not decode (never enabled by the crate, kept for completeness).
    Other {
        /// `sn_type`.
        kind: u16,
        /// The raw notification.
        raw: Bytes,
    },
}

/// Bounds-checked little reader over the notification bytes (native endian, as the kernel writes them).
struct Reader<'a> {
    buf: &'a [u8],
}

impl Reader<'_> {
    fn u16(&self, off: usize) -> u16 {
        u16::from_ne_bytes([self.buf[off], self.buf[off + 1]])
    }
    fn u32(&self, off: usize) -> u32 {
        u32::from_ne_bytes(self.buf[off..off + 4].try_into().unwrap())
    }
    fn i32(&self, off: usize) -> i32 {
        self.u32(off) as i32
    }
}

/// Decode one notification. `buf` is exactly the bytes `recvmsg` returned (reassembled across pieces).
pub fn parse_notification(buf: &[u8]) -> Result<Notification, NotifyError> {
    if buf.len() < 8 {
        let kind = if buf.len() >= 2 {
            u16::from_ne_bytes([buf[0], buf[1]])
        } else {
            0
        };
        return Err(NotifyError::Truncated {
            kind,
            have: buf.len(),
            need: 8,
        });
    }
    let kind = u16::from_ne_bytes([buf[0], buf[1]]);
    let declared = u32::from_ne_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
    let need = |n: usize| -> Result<(), NotifyError> {
        if buf.len() < n {
            Err(NotifyError::Truncated {
                kind,
                have: buf.len(),
                need: n,
            })
        } else if declared < n || declared > buf.len() {
            Err(NotifyError::BadLength {
                kind,
                declared,
                have: buf.len(),
            })
        } else {
            Ok(())
        }
    };
    let r = Reader { buf };
    let tail = |from: usize| Bytes::copy_from_slice(&buf[from..declared]);

    Ok(match kind {
        SCTP_ASSOC_CHANGE => {
            need(size_of::<SctpAssocChange>())?;
            let state = match r.u16(offset_of!(SctpAssocChange, sac_state)) {
                SCTP_COMM_UP => AssocState::CommUp,
                SCTP_COMM_LOST => AssocState::CommLost,
                SCTP_RESTART => AssocState::Restart,
                SCTP_SHUTDOWN_COMP => AssocState::ShutdownComplete,
                SCTP_CANT_STR_ASSOC => AssocState::CantStartAssoc,
                other => AssocState::Unknown(other),
            };
            Notification::AssocChange(AssocChange {
                state,
                error: r.u16(offset_of!(SctpAssocChange, sac_error)),
                out_streams: r.u16(offset_of!(SctpAssocChange, sac_outbound_streams)),
                in_streams: r.u16(offset_of!(SctpAssocChange, sac_inbound_streams)),
                assoc_id: r.i32(offset_of!(SctpAssocChange, sac_assoc_id)),
                info: tail(size_of::<SctpAssocChange>()),
            })
        }
        SCTP_PEER_ADDR_CHANGE => {
            need(size_of::<SctpPaddrChange>())?;
            let at = offset_of!(SctpPaddrChange, spc_aaddr);
            let mut st = [0u8; 128];
            st.copy_from_slice(&buf[at..at + 128]);
            let addr = from_storage(&st).map_err(|_| NotifyError::BadAddress)?;
            let state = match r.i32(offset_of!(SctpPaddrChange, spc_state)) {
                SCTP_ADDR_AVAILABLE => PeerAddrState::Available,
                SCTP_ADDR_UNREACHABLE => PeerAddrState::Unreachable,
                SCTP_ADDR_REMOVED => PeerAddrState::Removed,
                SCTP_ADDR_ADDED => PeerAddrState::Added,
                SCTP_ADDR_MADE_PRIM => PeerAddrState::MadePrimary,
                SCTP_ADDR_CONFIRMED => PeerAddrState::Confirmed,
                SCTP_ADDR_POTENTIALLY_FAILED => PeerAddrState::PotentiallyFailed,
                other => PeerAddrState::Unknown(other),
            };
            Notification::PeerAddrChange(PeerAddrChange {
                addr,
                state,
                error: r.i32(offset_of!(SctpPaddrChange, spc_error)),
                assoc_id: r.i32(offset_of!(SctpPaddrChange, spc_assoc_id)),
            })
        }
        SCTP_SEND_FAILED_EVENT => {
            need(size_of::<SctpSendFailedEvent>())?;
            let info = offset_of!(SctpSendFailedEvent, ssfe_info);
            Notification::SendFailed(SendFailed {
                sent: r.u16(offset_of!(SctpSendFailedEvent, ssf_flags)) & SCTP_DATA_SENT != 0,
                error: r.u32(offset_of!(SctpSendFailedEvent, ssf_error)),
                stream: r.u16(info + offset_of!(SctpSndinfo, snd_sid)),
                ppid: u32::from_be(r.u32(info + offset_of!(SctpSndinfo, snd_ppid))),
                assoc_id: r.i32(offset_of!(SctpSendFailedEvent, ssf_assoc_id)),
                data: tail(size_of::<SctpSendFailedEvent>()),
            })
        }
        SCTP_REMOTE_ERROR => {
            need(size_of::<SctpRemoteError>())?;
            Notification::RemoteError(RemoteError {
                error: u16::from_be(r.u16(offset_of!(SctpRemoteError, sre_error))),
                assoc_id: r.i32(offset_of!(SctpRemoteError, sre_assoc_id)),
                data: tail(size_of::<SctpRemoteError>()),
            })
        }
        SCTP_SHUTDOWN_EVENT => {
            need(size_of::<SctpShutdownEvent>())?;
            Notification::Shutdown {
                assoc_id: r.i32(offset_of!(SctpShutdownEvent, sse_assoc_id)),
            }
        }
        SCTP_PARTIAL_DELIVERY_EVENT => {
            need(size_of::<SctpPdapiEvent>())?;
            let indication = r.u32(offset_of!(SctpPdapiEvent, pdapi_indication));
            Notification::PartialDelivery(PartialDelivery {
                aborted: indication == SCTP_PARTIAL_DELIVERY_ABORTED,
                indication,
                stream: r.u32(offset_of!(SctpPdapiEvent, pdapi_stream)),
                seq: r.u32(offset_of!(SctpPdapiEvent, pdapi_seq)),
                assoc_id: r.i32(offset_of!(SctpPdapiEvent, pdapi_assoc_id)),
            })
        }
        SCTP_ADAPTATION_INDICATION => {
            need(size_of::<SctpAdaptationEvent>())?;
            Notification::AdaptationIndication {
                indication: r.u32(offset_of!(SctpAdaptationEvent, sai_adaptation_ind)),
                assoc_id: r.i32(offset_of!(SctpAdaptationEvent, sai_assoc_id)),
            }
        }
        _ => {
            if declared > buf.len() {
                return Err(NotifyError::BadLength {
                    kind,
                    declared,
                    have: buf.len(),
                });
            }
            Notification::Other {
                kind,
                raw: Bytes::copy_from_slice(&buf[..declared.max(8)]),
            }
        }
    })
}
