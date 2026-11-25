//! Rebuilds whole SCTP messages (and notifications) from the pieces `recvmsg` returns.
//!
//! Pure logic, no I/O: `recvmsg` hands back a message in several pieces when it is larger than the buffer (only the
//! last piece carries `MSG_EOR`). The state lives here, in the association, so a dropped `recv()` future loses nothing.

use sctp_sys::sys::Received;
use sctp_sys::types::SctpRcvinfo;

/// Notifications are small; anything above this is discarded instead of buffered.
pub(crate) const NOTIFICATION_LIMIT: usize = 64 * 1024;

/// A finished item.
#[derive(Debug, PartialEq)]
pub(crate) enum Completed {
    /// A complete user message with the control information of its last piece.
    Message {
        data: Vec<u8>,
        info: Option<SctpRcvinfo>,
    },
    /// A complete notification.
    Notification(Vec<u8>),
    /// A message or notification over the limit, discarded; `len` is its full size.
    TooLarge { len: usize, limit: usize },
    /// `recvmsg` returned nothing and no control data: the association is over.
    Closed,
}

#[derive(Debug)]
pub(crate) struct Reassembler {
    buf: Vec<u8>,
    total: usize,
    discarding: bool,
    info: Option<SctpRcvinfo>,
    max_message: usize,
}

impl Reassembler {
    pub(crate) fn new(max_message: usize) -> Self {
        Self {
            buf: Vec::new(),
            total: 0,
            discarding: false,
            info: None,
            max_message,
        }
    }

    /// Feed one `recvmsg` result; returns `Some` when it completes an item.
    pub(crate) fn push(&mut self, piece: &[u8], r: &Received) -> Option<Completed> {
        if piece.is_empty()
            && r.rcvinfo.is_none()
            && !r.is_notification()
            && self.total == 0
            && !r.end_of_record()
        {
            return Some(Completed::Closed);
        }
        let notification = r.is_notification();
        let limit = if notification {
            NOTIFICATION_LIMIT
        } else {
            self.max_message
        };
        self.total += piece.len();
        if self.total > limit {
            self.discarding = true;
            self.buf = Vec::new();
        }
        if !self.discarding {
            self.buf.extend_from_slice(piece);
        }
        if r.rcvinfo.is_some() {
            self.info = r.rcvinfo;
        }
        if !r.end_of_record() {
            return None;
        }
        let done = if self.discarding {
            Completed::TooLarge {
                len: self.total,
                limit,
            }
        } else if notification {
            Completed::Notification(std::mem::take(&mut self.buf))
        } else {
            Completed::Message {
                data: std::mem::take(&mut self.buf),
                info: self.info,
            }
        };
        self.reset();
        Some(done)
    }

    fn reset(&mut self) {
        self.buf = Vec::new();
        self.total = 0;
        self.discarding = false;
        self.info = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sctp_sys::MSG_NOTIFICATION;

    fn rec(len: usize, eor: bool, note: bool, info: bool) -> Received {
        let mut flags = 0;
        if eor {
            flags |= libc::MSG_EOR;
        }
        if note {
            flags |= MSG_NOTIFICATION;
        }
        let rcvinfo = info.then(|| SctpRcvinfo {
            rcv_sid: 3,
            rcv_ppid: 60u32.to_be(),
            ..Default::default()
        });
        Received {
            len,
            flags,
            rcvinfo,
        }
    }

    #[test]
    fn single_piece_message() {
        let mut r = Reassembler::new(100);
        match r.push(b"abc", &rec(3, true, false, true)) {
            Some(Completed::Message { data, info }) => {
                assert_eq!(data, b"abc");
                assert_eq!(info.unwrap().ppid(), 60);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn pieces_are_joined_and_state_resets() {
        let mut r = Reassembler::new(100);
        assert_eq!(r.push(b"ab", &rec(2, false, false, true)), None);
        assert_eq!(r.push(b"cd", &rec(2, false, false, true)), None);
        assert!(
            matches!(r.push(b"e", &rec(1, true, false, true)), Some(Completed::Message { data, .. }) if data == b"abcde")
        );
        // the next message starts clean
        assert!(
            matches!(r.push(b"z", &rec(1, true, false, true)), Some(Completed::Message { data, .. }) if data == b"z")
        );
    }

    #[test]
    fn oversize_message_is_discarded_and_stream_stays_in_sync() {
        let mut r = Reassembler::new(4);
        assert_eq!(r.push(b"abc", &rec(3, false, false, true)), None);
        assert_eq!(r.push(b"def", &rec(3, false, false, true)), None); // 6 > 4: now discarding
        assert_eq!(
            r.push(b"gh", &rec(2, true, false, true)),
            Some(Completed::TooLarge { len: 8, limit: 4 })
        );
        assert!(
            matches!(r.push(b"ok", &rec(2, true, false, true)), Some(Completed::Message { data, .. }) if data == b"ok")
        );
    }

    #[test]
    fn exactly_at_the_limit_is_accepted() {
        let mut r = Reassembler::new(4);
        assert!(matches!(
            r.push(b"abcd", &rec(4, true, false, true)),
            Some(Completed::Message { .. })
        ));
    }

    #[test]
    fn notifications_use_their_own_limit_and_path() {
        let mut r = Reassembler::new(4); // tiny message limit does not affect notifications
        assert_eq!(r.push(b"nn", &rec(2, false, true, false)), None);
        assert_eq!(
            r.push(b"nn", &rec(2, true, true, false)),
            Some(Completed::Notification(b"nnnn".to_vec()))
        );
        let big = vec![0u8; NOTIFICATION_LIMIT + 1];
        assert!(matches!(
            r.push(&big, &rec(big.len(), true, true, false)),
            Some(Completed::TooLarge { .. })
        ));
    }

    #[test]
    fn empty_read_without_control_data_means_closed() {
        let mut r = Reassembler::new(10);
        assert_eq!(
            r.push(&[], &rec(0, false, false, false)),
            Some(Completed::Closed)
        );
    }
}
