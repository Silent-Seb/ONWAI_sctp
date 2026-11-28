//! The O-CU / CU-CP side: connect to the AMF, once or supervised.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use onwai_ngap::{DecodeError, Decoded, NgapPdu};
use onwai_sctp::{Notification, PeerInfo, SctpAssociation, connect_with_retry};
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

use crate::association::{LostCause, NgapAssociation, NgapEvent};
use crate::config::{NgapConfig, check_peers};
use crate::error::NgapError;
use crate::streams::StreamSelect;

/// An association that stayed up at least this long counts as a success: only then does the back-off start over.
/// One that is lost sooner (an AMF that accepts and immediately aborts, for instance because the peer is not allowed)
/// keeps stepping the back-off forward, so a refused O-CU slows down instead of reconnecting ten times a second.
const STABLE_AFTER: Duration = Duration::from_secs(5);

/// One-shot connection.
#[derive(Debug)]
pub struct NgapClient;

impl NgapClient {
    /// Connect to `cfg.peers`, retrying per `cfg.retry` (`max_attempts` bounds it), and return the established
    /// association. The application sends NG Setup Request first (TS 38.413 clause 8.7.1.1).
    pub async fn connect(cfg: &NgapConfig) -> Result<NgapAssociation, NgapError> {
        cfg.validate()?;
        let sctp = connect_with_retry(&cfg.effective_sctp(), &cfg.peers, &cfg.retry).await?;
        let info = sctp.peer_info().clone();
        Ok(NgapAssociation::new(sctp, info, cfg.stream_policy, None))
    }
}

/// What a [`ManagedClient`] reports.
#[derive(Debug)]
#[non_exhaustive]
pub enum ClientEvent {
    /// The association is up. **Every `Up` carries a new `generation`: send NG Setup Request again** (TS 38.413
    /// clause 8.7.1.1: NG Setup is the first procedure after the TNL association is operational).
    Up {
        /// 1 for the first association, then 2, 3, ...
        generation: u64,
        /// The AMF end.
        peer: PeerInfo,
    },
    /// The association of this generation ended; the client reconnects by itself.
    Down {
        /// The generation that ended.
        generation: u64,
        /// Why.
        cause: LostCause,
    },
    /// A connection attempt failed (the client keeps trying according to `retry`).
    ConnectFailed {
        /// Failed attempts since the last success.
        attempts: u32,
        /// What went wrong.
        error: String,
    },
    /// The retry schedule is exhausted (`max_attempts`) or the failure cannot be retried: the client stopped.
    GaveUp {
        /// What went wrong.
        error: String,
    },
    /// A PDU from the AMF.
    Pdu {
        /// Decoded PDU.
        decoded: Box<Decoded>,
        /// Stream it arrived on.
        stream: u16,
    },
    /// An undecodable PDU (see [`NgapEvent::Invalid`]).
    Invalid {
        /// What is wrong.
        error: DecodeError,
        /// Stream.
        stream: u16,
        /// The octets.
        raw: Bytes,
    },
    /// A message with a PPID other than 60.
    ForeignPpid {
        /// PPID.
        ppid: u32,
        /// Stream.
        stream: u16,
        /// Payload.
        data: Bytes,
    },
    /// A message above `max_message_len` was discarded.
    TooLarge {
        /// Size.
        len: usize,
        /// Limit.
        limit: usize,
    },
    /// The AMF restarted the association: run NG Setup again.
    Restarted,
    /// Another SCTP notification.
    Notification(Notification),
    /// `close()` was called (or every handle was dropped); no more events follow.
    Closed,
}

#[derive(Clone, Debug)]
struct Control {
    peers: Vec<SocketAddr>,
    closed: bool,
}

struct Shared {
    /// The configured local source addresses (an update of the peers must stay in their address family).
    local: Vec<SocketAddr>,
    current: Mutex<Option<NgapAssociation>>,
    generation: AtomicU64,
    ctl: watch::Sender<Control>,
}

/// A supervised O-CU connection: connects, reports `Up { generation }` / `Down`, and reconnects with the configured
/// back-off whenever the association is lost. The back-off starts over only after an association has stayed up for
/// five seconds; losses sooner than that count as failed attempts, so they also use up `max_attempts` (then
/// `GaveUp`). Cloning gives another handle to the same connection; dropping the last
/// handle closes it.
#[derive(Clone)]
pub struct ManagedClient {
    shared: Arc<Shared>,
}

impl std::fmt::Debug for ManagedClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManagedClient")
            .field("generation", &self.generation())
            .field("up", &self.current().is_some())
            .finish()
    }
}

impl ManagedClient {
    /// Start the supervisor task (needs a tokio runtime). Events come out of the returned receiver; if it is dropped
    /// the client closes. The channel is bounded: a receiver that does not keep up pauses the association's reads.
    pub fn spawn(cfg: NgapConfig) -> Result<(Self, mpsc::Receiver<ClientEvent>), NgapError> {
        cfg.validate()?;
        // also for an `Amf` configuration: a supervised client needs usable peers whatever the role says
        check_peers(&cfg.peers, &cfg.sctp.local)?;
        let (ctl_tx, ctl_rx) = watch::channel(Control {
            peers: cfg.peers.clone(),
            closed: false,
        });
        let shared = Arc::new(Shared {
            local: cfg.sctp.local.clone(),
            current: Mutex::new(None),
            generation: AtomicU64::new(0),
            ctl: ctl_tx,
        });
        let (tx, rx) = mpsc::channel(256);
        tokio::spawn(supervise(cfg, shared.clone(), ctl_rx, tx));
        Ok((Self { shared }, rx))
    }

    /// The current association, if up.
    pub fn current(&self) -> Option<NgapAssociation> {
        self.shared.current.lock().unwrap().clone()
    }
    /// Generation of the current (or last) association; 0 before the first `Up`.
    pub fn generation(&self) -> u64 {
        self.shared.generation.load(Ordering::SeqCst)
    }

    /// Encode and send a PDU on the current association; [`NgapError::NotConnected`] while the client is down.
    pub async fn send_pdu(&self, pdu: &NgapPdu, sel: StreamSelect) -> Result<(), NgapError> {
        self.current()
            .ok_or(NgapError::NotConnected)?
            .send_pdu(pdu, sel)
            .await
    }
    /// Send octets that are already an encoded NGAP PDU.
    pub async fn send_raw(
        &self,
        data: impl Into<Bytes>,
        sel: StreamSelect,
    ) -> Result<(), NgapError> {
        self.current()
            .ok_or(NgapError::NotConnected)?
            .send_raw(data, sel)
            .await
    }

    /// Replace the AMF addresses (TS 38.413 clauses 8.7.2 / 8.7.3: TNL association update). Nothing happens when the
    /// set is unchanged; otherwise the association is shut down (`Down` with `LostCause::Local`) and a new one is made
    /// to the new addresses (`Up` with the next generation).
    ///
    /// Repeated addresses are ignored. The list is then checked (at least one address, one family, one port, the family
    /// of the local source addresses): an unusable list is refused with [`NgapError::Config`] and **nothing changes**, so the
    /// running association stays up. Without this check the client would drop a working association and then give up.
    pub fn update_peers(&self, mut peers: Vec<SocketAddr>) -> Result<(), NgapError> {
        let mut seen = std::collections::HashSet::new();
        peers.retain(|a| seen.insert(*a)); // keeps the order: the first address is the primary one
        check_peers(&peers, &self.shared.local)?;
        self.shared.ctl.send_if_modified(|c| {
            if same_set(&c.peers, &peers) {
                false
            } else {
                c.peers = peers;
                true
            }
        });
        Ok(())
    }

    /// Stop: shut the association down gracefully, emit `Closed`, end the task.
    pub fn close(&self) {
        self.shared.ctl.send_modify(|c| c.closed = true);
    }
}

fn same_set(a: &[SocketAddr], b: &[SocketAddr]) -> bool {
    let mut a = a.to_vec();
    let mut b = b.to_vec();
    a.sort();
    a.dedup();
    b.sort();
    b.dedup();
    a == b
}

impl Drop for Shared {
    fn drop(&mut self) {
        // the last handle is gone: tell the task to stop
        self.ctl.send_modify(|c| c.closed = true);
    }
}

/// The supervisor: connect, serve, lose, back off, repeat.
async fn supervise(
    cfg: NgapConfig,
    shared: Arc<Shared>,
    mut ctl: watch::Receiver<Control>,
    tx: mpsc::Sender<ClientEvent>,
) {
    // the task holds only a weak view of the handles, so that dropping the last `ManagedClient` ends it
    let weak = Arc::downgrade(&shared);
    drop(shared);
    let sctp_cfg = cfg.effective_sctp();
    let mut backoff = cfg.retry.start();
    let mut generation = 0u64;
    let mut failures = 0u32;

    'outer: loop {
        let control = ctl.borrow_and_update().clone();
        if control.closed {
            break;
        }
        let connected = tokio::select! {
            r = SctpAssociation::connect(&sctp_cfg, &control.peers) => r,
            _ = ctl.changed() => continue 'outer,
        };
        let sctp = match connected {
            Ok(a) => a,
            Err(e) => {
                failures += 1;
                if !emit(
                    &tx,
                    &ctl,
                    ClientEvent::ConnectFailed {
                        attempts: failures,
                        error: e.to_string(),
                    },
                )
                .await
                {
                    break;
                }
                if matches!(
                    e,
                    onwai_sctp::Error::Config(_) | onwai_sctp::Error::KernelSctpUnavailable(_)
                ) {
                    emit(
                        &tx,
                        &ctl,
                        ClientEvent::GaveUp {
                            error: e.to_string(),
                        },
                    )
                    .await;
                    break;
                }
                let Some(delay) = backoff.next_delay() else {
                    emit(
                        &tx,
                        &ctl,
                        ClientEvent::GaveUp {
                            error: format!("gave up after {failures} attempt(s): {e}"),
                        },
                    )
                    .await;
                    break;
                };
                tokio::select! {
                    _ = tokio::time::sleep(delay) => {}
                    _ = ctl.changed() => {}
                }
                continue 'outer;
            }
        };

        // established (the back-off is reset only once the association has proved stable, see below)
        failures = 0;
        generation += 1;
        let up_since = Instant::now();
        let Some(shared) = weak.upgrade() else { break };
        let info = sctp.peer_info().clone();
        let assoc = NgapAssociation::new(sctp, info.clone(), cfg.stream_policy, None);
        shared.generation.store(generation, Ordering::SeqCst);
        *shared.current.lock().unwrap() = Some(assoc.clone());
        drop(shared);
        if !emit(
            &tx,
            &ctl,
            ClientEvent::Up {
                generation,
                peer: info,
            },
        )
        .await
        {
            assoc.abort_on_drop().ok();
            break;
        }

        let peers_at_up = control.peers.clone();
        let mut closing = false;
        let cause = loop {
            tokio::select! {
                ev = assoc.recv_pdu() => match ev {
                    Ok(NgapEvent::AssociationLost(c)) => break c,
                    Ok(other) => { if !emit(&tx, &ctl, forward(other)).await { closing = true; break LostCause::Local; } }
                    Err(_) => break LostCause::Closed,
                },
                _ = ctl.changed() => {
                    let c = ctl.borrow_and_update().clone();
                    if c.closed { closing = true; break LostCause::Local; }
                    if !same_set(&c.peers, &peers_at_up) { break LostCause::Local; }
                }
            }
        };
        if up_since.elapsed() >= STABLE_AFTER {
            backoff.reset();
        }
        if let Some(shared) = weak.upgrade() {
            *shared.current.lock().unwrap() = None;
        }
        if cause == LostCause::Local {
            let _ = tokio::time::timeout(Duration::from_secs(5), assoc.shutdown()).await;
        }
        drop(assoc);
        if !emit(&tx, &ctl, ClientEvent::Down { generation, cause }).await || closing {
            break;
        }
        if cause != LostCause::Local {
            // a lost association: wait the next back-off step before reconnecting
            let Some(delay) = backoff.next_delay() else {
                emit(
                    &tx,
                    &ctl,
                    ClientEvent::GaveUp {
                        error: format!(
                            "gave up: the association was lost again after {} attempt(s) without staying up",
                            backoff.attempts()
                        ),
                    },
                )
                .await;
                break;
            };
            tokio::select! {
                _ = tokio::time::sleep(delay) => {}
                _ = ctl.changed() => {}
            }
        }
    }
    let _ = tx.send(ClientEvent::Closed).await;
}

/// Deliver an event to the application. Returns `false` when the receiver is gone **or** `close()` was called while the
/// event waited for room in a full channel, so a slow consumer cannot hold up a shutdown request. A change of peers
/// meanwhile is left for the main loop to see.
async fn emit(
    tx: &mpsc::Sender<ClientEvent>,
    ctl: &watch::Receiver<Control>,
    ev: ClientEvent,
) -> bool {
    let mut watcher = ctl.clone(); // a clone keeps the "already seen" state of `ctl`, so `ctl` still sees the change
    let send = tx.send(ev);
    tokio::pin!(send);
    loop {
        tokio::select! {
            r = &mut send => return r.is_ok(),
            changed = watcher.changed() => {
                if changed.is_err() || watcher.borrow().closed {
                    return false;
                }
            }
        }
    }
}

fn forward(ev: NgapEvent) -> ClientEvent {
    match ev {
        NgapEvent::Pdu { decoded, stream } => ClientEvent::Pdu { decoded, stream },
        NgapEvent::Invalid { error, stream, raw } => ClientEvent::Invalid { error, stream, raw },
        NgapEvent::ForeignPpid { ppid, stream, data } => {
            ClientEvent::ForeignPpid { ppid, stream, data }
        }
        NgapEvent::TooLarge { len, limit } => ClientEvent::TooLarge { len, limit },
        NgapEvent::Restarted => ClientEvent::Restarted,
        NgapEvent::Notification(n) => ClientEvent::Notification(n),
        // the caller handles AssociationLost itself; anything else non-terminal is a notification
        NgapEvent::AssociationLost(_) => unreachable!("handled by the caller"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctl() -> (watch::Sender<Control>, watch::Receiver<Control>) {
        watch::channel(Control {
            peers: vec!["127.0.0.1:38412".parse().unwrap()],
            closed: false,
        })
    }

    #[tokio::test]
    async fn emit_delivers_when_there_is_room() {
        let (_c, rx_ctl) = ctl();
        let (tx, mut rx) = mpsc::channel(1);
        assert!(emit(&tx, &rx_ctl, ClientEvent::Restarted).await);
        assert!(matches!(rx.recv().await, Some(ClientEvent::Restarted)));
    }

    #[tokio::test]
    async fn close_is_not_held_up_by_a_full_channel() {
        let (c, rx_ctl) = ctl();
        let (tx, _rx) = mpsc::channel(1);
        tx.send(ClientEvent::Restarted).await.unwrap(); // the consumer never reads: the channel is full
        let blocked = emit(&tx, &rx_ctl, ClientEvent::Restarted);
        tokio::pin!(blocked);
        // nothing happens while neither room nor a request appears
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut blocked)
                .await
                .is_err()
        );
        c.send_modify(|ctl| ctl.closed = true);
        assert!(
            !tokio::time::timeout(Duration::from_secs(2), blocked)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn a_peers_change_does_not_interrupt_a_blocked_event_and_stays_visible() {
        let (c, mut rx_ctl) = ctl();
        let (tx, mut rx) = mpsc::channel(1);
        tx.send(ClientEvent::Restarted).await.unwrap();
        let emit_ctl = rx_ctl.clone();
        let blocked = emit(&tx, &emit_ctl, ClientEvent::Restarted);
        tokio::pin!(blocked);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut blocked)
                .await
                .is_err()
        );
        c.send_modify(|ctl| ctl.peers = vec!["10.0.0.1:38412".parse().unwrap()]);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut blocked)
                .await
                .is_err(),
            "still waiting for room"
        );
        rx.recv().await.unwrap(); // room appears
        assert!(blocked.await);
        // the main loop's own receiver has not consumed the change
        assert!(rx_ctl.has_changed().unwrap());
        rx_ctl.changed().await.unwrap();
    }
}
