//! Safe, async SCTP associations for the 5G N2 interface (AMF and O-CU). NGAP-agnostic.
//!
//! Layers (built step by step, see the repository README):
//!
//! * [`config`]: what the network function can set ([`SctpConfig`] and friends, optional `serde`).
//! * [`socket`]: a configured, non-blocking one-to-one SCTP socket ([`SctpSocket`]) with option read-back.
//! * [`notify`] and [`event`]: typed notifications, messages and events.
//! * [`error`]: error types.
//!
//! The PPID in every message is in **host order** (60 for NGAP); the conversion to the kernel's network-order word
//! happens in `sctp-sys`.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod config;
pub mod error;
pub mod event;
pub mod notify;
pub mod socket;

pub use config::{Heartbeat, InitParams, Rto, SctpConfig, SctpConfigBuilder};
pub use error::{ConfigError, Error, NotifyError, Result};
pub use event::{Event, Message, OutMessage};
pub use notify::{
    AssocChange, AssocState, Notification, PartialDelivery, PeerAddrChange, PeerAddrState,
    RemoteError, SendFailed, parse_notification,
};
pub use socket::{AppliedOptions, SctpSocket};
