//! `#[repr(C)]` mirrors of the kernel SCTP structures, field names as in `linux/sctp.h` / RFC 6458.
//!
//! The structures the kernel declares `packed, aligned(4)` (they embed a 128-byte `sockaddr_storage` right after a 4-byte
//! association id) are `#[repr(C, packed)]` here; `SctpPaddrparams` carries one trailing pad byte so that its size equals
//! the kernel's 4-byte-rounded `sizeof`. Sizes and every field offset are checked in `tests/abi.rs`.

/// Marker for plain-old-data types that may be copied to and from the kernel byte for byte.
///
/// # Safety
/// Implementors must be `repr(C)` / `repr(C, packed)` (or primitives), contain no pointers, references or niches, and
/// accept every bit pattern (including all zeroes) as a valid value.
pub unsafe trait Pod: Copy + 'static {}

// SAFETY: primitive integers accept every bit pattern.
unsafe impl Pod for i32 {}
// SAFETY: primitive integers accept every bit pattern.
unsafe impl Pod for u32 {}
// SAFETY: primitive integers accept every bit pattern.
unsafe impl Pod for u16 {}
// SAFETY: byte arrays of integers accept every bit pattern.
unsafe impl<const N: usize> Pod for [u8; N] {}

macro_rules! pod_struct {
    ($(#[$m:meta])* $repr:meta, $name:ident { $($(#[$fm:meta])* $f:ident : $t:ty),* $(,)? }) => {
        $(#[$m])*
        #[$repr]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[allow(missing_docs)]
        pub struct $name { $($(#[$fm])* pub $f: $t),* }
        // SAFETY: repr(C) struct made only of integers and byte arrays, no padding-dependent invariants.
        unsafe impl Pod for $name {}
        impl Default for $name {
            /// All bytes zero, which is what the kernel expects for "unset".
            fn default() -> Self {
                // SAFETY: `Pod` types accept the all-zero bit pattern.
                unsafe { core::mem::zeroed() }
            }
        }
    };
}

/// A `sockaddr_storage` as the kernel writes it inside option structures.
pub type SockaddrStorage = [u8; 128];

pod_struct!(
    /// `struct sctp_initmsg` (`SCTP_INITMSG`, also the `SCTP_INIT` cmsg).
    repr(C),
    SctpInitmsg {
        sinit_num_ostreams: u16,
        sinit_max_instreams: u16,
        sinit_max_attempts: u16,
        sinit_max_init_timeo: u16,
    }
);

pod_struct!(
    /// `struct sctp_sndinfo` (`SCTP_SNDINFO` cmsg). `snd_ppid` is the raw network-order word; use [`SctpSndinfo::new`].
    repr(C),
    SctpSndinfo {
        snd_sid: u16,
        snd_flags: u16,
        snd_ppid: u32,
        snd_context: u32,
        snd_assoc_id: i32,
    }
);

impl SctpSndinfo {
    /// Build send information with the payload protocol identifier given in **host order** (converted to the network
    /// order the kernel expects).
    pub fn new(stream: u16, flags: u16, ppid: u32) -> Self {
        Self {
            snd_sid: stream,
            snd_flags: flags,
            snd_ppid: ppid.to_be(),
            ..Self::default()
        }
    }
    /// The payload protocol identifier in host order.
    pub fn ppid(&self) -> u32 {
        u32::from_be(self.snd_ppid)
    }
}

pod_struct!(
    /// `struct sctp_rcvinfo` (`SCTP_RCVINFO` cmsg). `rcv_ppid` is the raw network-order word; see [`SctpRcvinfo::ppid`].
    repr(C),
    SctpRcvinfo {
        rcv_sid: u16,
        rcv_ssn: u16,
        rcv_flags: u16,
        rcv_ppid: u32,
        rcv_tsn: u32,
        rcv_cumtsn: u32,
        rcv_context: u32,
        rcv_assoc_id: i32,
    }
);

impl SctpRcvinfo {
    /// The payload protocol identifier in host order.
    pub fn ppid(&self) -> u32 {
        u32::from_be(self.rcv_ppid)
    }
}

pod_struct!(
    /// `struct sctp_event` (`SCTP_EVENT`): switch one notification type on or off.
    repr(C),
    SctpEvent {
        se_assoc_id: i32,
        se_type: u16,
        se_on: u8
    }
);

pod_struct!(
    /// `struct sctp_rtoinfo` (`SCTP_RTOINFO`), times in milliseconds.
    repr(C),
    SctpRtoinfo {
        srto_assoc_id: i32,
        srto_initial: u32,
        srto_max: u32,
        srto_min: u32
    }
);

pod_struct!(
    /// `struct sctp_assocparams` (`SCTP_ASSOCINFO`).
    repr(C),
    SctpAssocparams {
        sasoc_assoc_id: i32,
        sasoc_asocmaxrxt: u16,
        sasoc_number_peer_destinations: u16,
        sasoc_peer_rwnd: u32,
        sasoc_local_rwnd: u32,
        sasoc_cookie_life: u32,
    }
);

pod_struct!(
    /// `struct sctp_paddrparams` (`SCTP_PEER_ADDR_PARAMS`). The kernel declares it `packed, aligned(4)`: 155 bytes of
    /// fields rounded up to 156, hence the trailing `_pad`.
    repr(C, packed),
    SctpPaddrparams {
        spp_assoc_id: i32,
        spp_address: SockaddrStorage,
        spp_hbinterval: u32,
        spp_pathmaxrxt: u16,
        spp_pathmtu: u32,
        spp_sackdelay: u32,
        spp_flags: u32,
        spp_ipv6_flowlabel: u32,
        spp_dscp: u8,
        _pad: [u8; 1],
    }
);

pod_struct!(
    /// `struct sctp_paddrinfo` (inside `SctpStatus`, and `SCTP_GET_PEER_ADDR_INFO`).
    repr(C, packed),
    SctpPaddrinfo {
        spinfo_assoc_id: i32,
        spinfo_address: SockaddrStorage,
        spinfo_state: i32,
        spinfo_cwnd: u32,
        spinfo_srtt: u32,
        spinfo_rto: u32,
        spinfo_mtu: u32,
    }
);

pod_struct!(
    /// `struct sctp_status` (`SCTP_STATUS`).
    repr(C),
    SctpStatus {
        sstat_assoc_id: i32,
        sstat_state: i32,
        sstat_rwnd: u32,
        sstat_unackdata: u16,
        sstat_penddata: u16,
        sstat_instrms: u16,
        sstat_outstrms: u16,
        sstat_fragmentation_point: u32,
        sstat_primary: SctpPaddrinfo,
    }
);

pod_struct!(
    /// `struct sctp_sack_info` (`SCTP_DELAYED_SACK`).
    repr(C),
    SctpSackInfo {
        sack_assoc_id: i32,
        sack_delay: u32,
        sack_freq: u32
    }
);

pod_struct!(
    /// `struct sctp_assoc_value` (`SCTP_FRAGMENT_INTERLEAVE`, `SCTP_MAXSEG`, ...).
    repr(C),
    SctpAssocValue {
        assoc_id: i32,
        assoc_value: u32
    }
);

pod_struct!(
    /// `struct sctp_prim` (`SCTP_PRIMARY_ADDR`).
    repr(C, packed),
    SctpPrim {
        ssp_assoc_id: i32,
        ssp_addr: SockaddrStorage
    }
);

// ---- notifications: the fixed part of each message (flexible array members are not included) ------------------------

pod_struct!(
    /// `struct sctp_assoc_change`; `sac_info` follows.
    repr(C),
    SctpAssocChange {
        sac_type: u16,
        sac_flags: u16,
        sac_length: u32,
        sac_state: u16,
        sac_error: u16,
        sac_outbound_streams: u16,
        sac_inbound_streams: u16,
        sac_assoc_id: i32,
    }
);

pod_struct!(
    /// `struct sctp_paddr_change` (`packed, aligned(4)` in the kernel).
    repr(C, packed),
    SctpPaddrChange {
        spc_type: u16,
        spc_flags: u16,
        spc_length: u32,
        spc_aaddr: SockaddrStorage,
        spc_state: i32,
        spc_error: i32,
        spc_assoc_id: i32,
    }
);

pod_struct!(
    /// `struct sctp_remote_error`; `sre_data` follows. `sre_error` is in network order.
    repr(C),
    SctpRemoteError {
        sre_type: u16,
        sre_flags: u16,
        sre_length: u32,
        sre_error: u16,
        sre_assoc_id: i32
    }
);

pod_struct!(
    /// `struct sctp_send_failed_event`; `ssf_data` follows.
    repr(C),
    SctpSendFailedEvent {
        ssf_type: u16,
        ssf_flags: u16,
        ssf_length: u32,
        ssf_error: u32,
        ssfe_info: SctpSndinfo,
        ssf_assoc_id: i32,
    }
);

pod_struct!(
    /// `struct sctp_shutdown_event`.
    repr(C),
    SctpShutdownEvent {
        sse_type: u16,
        sse_flags: u16,
        sse_length: u32,
        sse_assoc_id: i32
    }
);

pod_struct!(
    /// `struct sctp_adaptation_event`.
    repr(C),
    SctpAdaptationEvent {
        sai_type: u16,
        sai_flags: u16,
        sai_length: u32,
        sai_adaptation_ind: u32,
        sai_assoc_id: i32,
    }
);

pod_struct!(
    /// `struct sctp_pdapi_event` (partial delivery).
    repr(C),
    SctpPdapiEvent {
        pdapi_type: u16,
        pdapi_flags: u16,
        pdapi_length: u32,
        pdapi_indication: u32,
        pdapi_assoc_id: i32,
        pdapi_stream: u32,
        pdapi_seq: u32,
    }
);
