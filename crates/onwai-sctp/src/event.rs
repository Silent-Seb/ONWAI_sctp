//! What goes in and out of an association: messages and events.

use bytes::Bytes;

use crate::notify::Notification;

/// One received SCTP user message (already reassembled).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Message {
    /// Stream identifier it arrived on.
    pub stream: u16,
    /// Stream sequence number.
    pub ssn: u16,
    /// Payload protocol identifier, **host order** (60 for NGAP).
    pub ppid: u32,
    /// Transmission sequence number of the last fragment.
    pub tsn: u32,
    /// The sender asked for unordered delivery.
    pub unordered: bool,
    /// Kernel association id.
    pub assoc_id: i32,
    /// The payload.
    pub data: Bytes,
}

/// One message to send.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct OutMessage {
    /// Stream identifier.
    pub stream: u16,
    /// Payload protocol identifier, **host order**.
    pub ppid: u32,
    /// Ask for unordered delivery (default: ordered).
    pub unordered: bool,
    /// The payload.
    pub data: Bytes,
}

impl OutMessage {
    /// An ordered message.
    pub fn new(stream: u16, ppid: u32, data: impl Into<Bytes>) -> Self {
        Self {
            stream,
            ppid,
            unordered: false,
            data: data.into(),
        }
    }
    /// Set the unordered flag.
    #[must_use]
    pub fn unordered(mut self, unordered: bool) -> Self {
        self.unordered = unordered;
        self
    }
}

/// What `recv` returns: user data or a kernel notification.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// A user message.
    Message(Message),
    /// A notification (association change, path change, ...).
    Notification(Notification),
}
