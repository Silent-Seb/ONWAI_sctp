//! Transport constants for NGAP over SCTP.

/// SCTP payload protocol identifier of NGAP (host order). **Verify against TS 38.412** (not in the local spec folder).
pub const NGAP_PPID: u32 = 60;

/// Default SCTP port of the AMF's NG-C endpoint. **Verify against TS 38.412.**
pub const NGAP_SCTP_PORT: u16 = 38412;

/// The stream reserved for non-UE-associated signalling. **Verify against TS 38.412**: the AMF/NG-RAN pair keeps one
/// stream pair for non-UE-associated procedures and at least one other pair for UE-associated signalling.
pub const NON_UE_STREAM: u16 = 0;

/// Streams requested by default (stream 0 plus seven for UE-associated signalling).
pub const DEFAULT_STREAMS: u16 = 8;
