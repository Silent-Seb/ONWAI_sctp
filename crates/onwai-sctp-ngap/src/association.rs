//! One NGAP association: typed receive and send over an [`onwai_sctp::SctpAssociation`].

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use onwai_ngap::{DecodeError, DecodeOptions, Decoded, NgapPdu, decode_pdu_with, encode_pdu};
use onwai_sctp::{AssocState, Event, Notification, OutMessage, PeerInfo, SctpAssociation};

use crate::consts::NGAP_PPID;
use crate::error::NgapError;
use crate::streams::{StreamPolicy, StreamSelect, UeStreamMap};

/// What a TNL association is used for (TS 38.413 clause 9.3.2.9, `TNLAssociationUsage`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum TnlaUsage {
    /// UE-associated signalling only.
    Ue,
    /// Non-UE-associated signalling only.
    NonUe,
    /// Both.
    #[default]
    Both,
}

/// Metadata an AMF attaches to a TNL association: its usage and weight factor (TS 38.413 clauses 9.3.2.9 and 9.3.2.10,
/// weight 0..=255). This crate stores it and does nothing with it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct TnlaInfo {
    /// Usage.
    pub usage: TnlaUsage,
    /// Weight factor.
    pub weight: u8,
}

/// Why an association ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LostCause {
    /// The peer started a graceful SHUTDOWN.
    PeerShutdown,
    /// The association failed (peer ABORT, retransmission limit, unreachable); `error` is the SCTP error code.
    CommLost {
        /// Error code of the association change.
        error: u16,
    },
    /// The association could not be established.
    CantStart,
    /// The graceful shutdown finished.
    ShutdownComplete,
    /// The socket reported the end without a notification.
    Closed,
    /// The supervised client dropped it on purpose (peers changed, client closed).
    Local,
}

/// What `recv_pdu` returns.
#[derive(Debug)]
#[non_exhaustive]
pub enum NgapEvent {
    /// A PDU that decoded. `decoded.issues` lists tolerated unknown IEs (clause 10.3.4.2).
    Pdu {
        /// The decoded PDU with its context and issues (boxed: a decoded PDU can be large).
        decoded: Box<Decoded>,
        /// The stream it arrived on.
        stream: u16,
    },
    /// Octets that are not a usable NGAP PDU. `error.reaction()` says what clause 10 requires; nothing was sent.
    Invalid {
        /// What is wrong.
        error: DecodeError,
        /// The stream it arrived on.
        stream: u16,
        /// The undecodable octets.
        raw: Bytes,
    },
    /// A message with a payload protocol identifier other than 60. **Verify against TS 38.412** what to do with it.
    ForeignPpid {
        /// Its PPID.
        ppid: u32,
        /// The stream it arrived on.
        stream: u16,
        /// The payload.
        data: Bytes,
    },
    /// A message above `max_message_len`, discarded.
    TooLarge {
        /// Its size.
        len: usize,
        /// The limit.
        limit: usize,
    },
    /// The peer restarted the association (it lost its state): treat the NG interface as new and run NG Setup again.
    Restarted,
    /// The association is over (reported once; the next `recv_pdu` fails). TS 38.413 clause 6: NGAP is notified when
    /// the signalling connection breaks.
    AssociationLost(LostCause),
    /// Any other SCTP notification (path changes, send failures, ...), for logging.
    Notification(Notification),
}

pub(crate) struct ActiveGuard(pub(crate) Arc<AtomicUsize>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

struct Inner {
    sctp: SctpAssociation,
    info: PeerInfo,
    streams: Mutex<UeStreamMap>,
    options: DecodeOptions,
    lost_reported: AtomicBool,
    tnla: Mutex<TnlaInfo>,
    _guard: Option<ActiveGuard>,
}

pub(crate) struct WeakAssociation(std::sync::Weak<Inner>);

impl WeakAssociation {
    pub(crate) fn upgrade(&self) -> Option<NgapAssociation> {
        self.0.upgrade().map(NgapAssociation)
    }
}

/// An established NGAP association. Cloning is cheap: all clones are the same association, so one task can read while
/// others send.
#[derive(Clone)]
pub struct NgapAssociation(Arc<Inner>);

impl std::fmt::Debug for NgapAssociation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NgapAssociation")
            .field("peer", &self.0.info.primary)
            .field("assoc_id", &self.0.info.assoc_id)
            .finish()
    }
}

impl NgapAssociation {
    pub(crate) fn new(
        sctp: SctpAssociation,
        info: PeerInfo,
        policy: StreamPolicy,
        guard: Option<ActiveGuard>,
    ) -> Self {
        let streams = UeStreamMap::new(policy, info.out_streams);
        Self(Arc::new(Inner {
            sctp,
            info,
            streams: Mutex::new(streams),
            options: DecodeOptions::default(),
            lost_reported: AtomicBool::new(false),
            tnla: Mutex::new(TnlaInfo::default()),
            _guard: guard,
        }))
    }

    pub(crate) fn downgrade(&self) -> WeakAssociation {
        WeakAssociation(Arc::downgrade(&self.0))
    }

    /// The peer: addresses, association id, negotiated streams.
    pub fn peer(&self) -> &PeerInfo {
        &self.0.info
    }
    /// The underlying SCTP association (status, options, `shutdown`).
    pub fn sctp(&self) -> &SctpAssociation {
        &self.0.sctp
    }
    /// The TNL association metadata (usage, weight) kept for the application.
    pub fn tnla(&self) -> TnlaInfo {
        *self.0.tnla.lock().unwrap()
    }
    /// Set the TNL association metadata.
    pub fn set_tnla(&self, t: TnlaInfo) {
        *self.0.tnla.lock().unwrap() = t;
    }
    /// The stream a message would use (and, for `RoundRobinPinned`, pin it).
    pub fn stream_for(&self, sel: StreamSelect) -> u16 {
        self.0.streams.lock().unwrap().resolve(sel)
    }
    /// A UE's context is gone: release its stream pin.
    pub fn forget_ue(&self, key: u64) {
        self.0.streams.lock().unwrap().forget(key);
    }

    /// Encode `pdu` (APER) and send it, PPID 60, **ordered** (TS 38.413 clause 6 requires in-sequence delivery).
    pub async fn send_pdu(&self, pdu: &NgapPdu, sel: StreamSelect) -> Result<(), NgapError> {
        let bytes = encode_pdu(pdu)?;
        self.send_raw(Bytes::from(bytes), sel).await
    }

    /// Send octets that are already an encoded NGAP PDU.
    pub async fn send_raw(
        &self,
        data: impl Into<Bytes>,
        sel: StreamSelect,
    ) -> Result<(), NgapError> {
        let stream = self.stream_for(sel);
        Ok(self
            .0
            .sctp
            .send(&OutMessage::new(stream, NGAP_PPID, data.into()))
            .await?)
    }

    /// Wait for the next event. Cancel-safe.
    ///
    /// After [`NgapEvent::AssociationLost`] the next call returns an error. A malformed SCTP notification is skipped.
    pub async fn recv_pdu(&self) -> Result<NgapEvent, NgapError> {
        loop {
            match self.0.sctp.recv().await {
                Ok(Event::Message(m)) => {
                    if m.ppid != NGAP_PPID {
                        return Ok(NgapEvent::ForeignPpid {
                            ppid: m.ppid,
                            stream: m.stream,
                            data: m.data,
                        });
                    }
                    return Ok(match decode_pdu_with(&m.data, &self.0.options) {
                        Ok(decoded) => NgapEvent::Pdu {
                            decoded: Box::new(decoded),
                            stream: m.stream,
                        },
                        Err(error) => NgapEvent::Invalid {
                            error,
                            stream: m.stream,
                            raw: m.data,
                        },
                    });
                }
                Ok(Event::Notification(n)) => {
                    if let Some(ev) = self.notification(n) {
                        return Ok(ev);
                    }
                }
                Ok(_) => {}
                Err(onwai_sctp::Error::MessageTooLarge { len, limit }) => {
                    return Ok(NgapEvent::TooLarge { len, limit });
                }
                // a notification this crate cannot decode says nothing the application could act on, and the
                // association itself is fine: skip it
                Err(onwai_sctp::Error::Notification(_)) => {}
                Err(e) if e.is_closed() => {
                    // the end of the association: report it once, then fail
                    if !self.0.lost_reported.swap(true, Ordering::SeqCst) {
                        return Ok(NgapEvent::AssociationLost(LostCause::Closed));
                    }
                    return Err(onwai_sctp::Error::Closed.into());
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// Map an SCTP notification: terminal ones become `AssociationLost` (once), the rest pass through.
    fn notification(&self, n: Notification) -> Option<NgapEvent> {
        let lost = |cause| {
            if self.0.lost_reported.swap(true, Ordering::SeqCst) {
                None
            } else {
                Some(NgapEvent::AssociationLost(cause))
            }
        };
        match n {
            Notification::Shutdown { .. } => lost(LostCause::PeerShutdown),
            Notification::AssocChange(a) => match a.state {
                AssocState::CommLost => lost(LostCause::CommLost { error: a.error }),
                AssocState::CantStartAssoc => lost(LostCause::CantStart),
                AssocState::ShutdownComplete => lost(LostCause::ShutdownComplete),
                AssocState::Restart => Some(NgapEvent::Restarted),
                AssocState::CommUp => None, // already up when this object exists
                _ => Some(NgapEvent::Notification(Notification::AssocChange(a))),
            },
            other => Some(NgapEvent::Notification(other)),
        }
    }

    /// Graceful close (see [`SctpAssociation::shutdown`]). Call it before dropping the last clone: a plain drop sends an
    /// ABORT, not a SHUTDOWN, when received PDUs are still unread, and the peer then reports the association lost.
    pub async fn shutdown(&self) -> Result<(), NgapError> {
        Ok(self.0.sctp.shutdown().await?)
    }
    /// Make the final drop of the last clone send an ABORT.
    pub fn abort_on_drop(&self) -> Result<(), NgapError> {
        Ok(self.0.sctp.abort_on_drop()?)
    }
}
