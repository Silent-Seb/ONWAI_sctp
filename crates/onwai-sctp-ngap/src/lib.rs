//! NGAP over SCTP for the 5G N2 interface: the AMF side ([`NgapServer`]) and the O-CU / CU-CP side ([`NgapClient`],
//! [`ManagedClient`]), carrying the PDUs of `onwai-ngap`.
//!
//! The crate fixes what NGAP needs from the transport (PPID 60, port 38412, in-sequence delivery, stream 0 for non-UE
//! signalling, UE-associated signalling on a stream chosen per UE, see [`streams`]) and **sends nothing on its own**:
//! an undecodable PDU is handed to the application as [`NgapEvent::Invalid`] together with the clause-10 reaction, and a
//! lost association as [`NgapEvent::AssociationLost`] (TS 38.413 clause 6).
//!
//! Rules that come from TS 38.412, which is not part of the local specification folder, are marked **verify**.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod association;
pub mod client;
pub mod config;
pub mod consts;
pub mod error;
pub mod server;
pub mod streams;

pub use association::{LostCause, NgapAssociation, NgapEvent, TnlaInfo, TnlaUsage};
pub use client::{ClientEvent, ManagedClient, NgapClient};
pub use config::{Cidr, NgapConfig, Role};
pub use consts::{DEFAULT_STREAMS, NGAP_PPID, NGAP_SCTP_PORT, NON_UE_STREAM};
pub use error::NgapError;
pub use server::NgapServer;
pub use streams::{StreamPolicy, StreamSelect, UeStreamMap};

/// Re-exports of the codec, so applications need one dependency fewer.
pub use onwai_ngap as ngap;
