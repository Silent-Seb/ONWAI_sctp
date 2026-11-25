//! Errors of the adapter.

use onwai_ngap::AperError;
use thiserror::Error;

/// What can go wrong sending, receiving or setting up.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum NgapError {
    /// The SCTP layer failed.
    #[error(transparent)]
    Sctp(#[from] onwai_sctp::Error),
    /// A PDU could not be APER-encoded.
    #[error("cannot encode the NGAP PDU: {0}")]
    Encode(#[from] AperError),
    /// The configuration is invalid.
    #[error("invalid configuration: {0}")]
    Config(#[from] onwai_sctp::ConfigError),
    /// The managed client has no association right now (it reconnects by itself; wait for `ClientEvent::Up`).
    #[error("not connected")]
    NotConnected,
    /// The managed client was closed.
    #[error("the client is closed")]
    ClientClosed,
}
