//! Compares the hand-written constants and `repr(C)` layouts with the kernel header.
//!
//! `abi_golden.txt` is produced from the real `linux/sctp.h` by `tools/dump_abi.sh` (needs a C compiler and the header).
//! This test builds the same text from the Rust definitions and requires it to be identical, so a wrong constant, a missing
//! padding byte or a shifted field fails here without needing a compiler at test time.

use std::fmt::Write as _;
use std::mem::{offset_of, size_of};

use sctp_sys::*;

fn rust_table() -> String {
    let mut s = String::new();
    macro_rules! c { ($($n:ident),* $(,)?) => { $( writeln!(s, "const {} {}", stringify!($n), $n as i64).unwrap(); )* }; }
    macro_rules! st { ($c:literal, $t:ty, [$($f:ident),*]) => {
        writeln!(s, "size {} {}", $c, size_of::<$t>()).unwrap();
        $( writeln!(s, "offset {} {} {}", $c, stringify!($f), offset_of!($t, $f)).unwrap(); )*
    }; }
    c!(
        IPPROTO_SCTP,
        SCTP_FUTURE_ASSOC,
        SCTP_CURRENT_ASSOC,
        SCTP_ALL_ASSOC,
        SCTP_RTOINFO,
        SCTP_ASSOCINFO,
        SCTP_INITMSG,
        SCTP_NODELAY,
        SCTP_AUTOCLOSE,
        SCTP_PRIMARY_ADDR,
        SCTP_DISABLE_FRAGMENTS,
        SCTP_PEER_ADDR_PARAMS,
        SCTP_I_WANT_MAPPED_V4_ADDR,
        SCTP_MAXSEG,
        SCTP_STATUS,
        SCTP_GET_PEER_ADDR_INFO,
        SCTP_DELAYED_ACK_TIME,
        SCTP_FRAGMENT_INTERLEAVE,
        SCTP_PARTIAL_DELIVERY_POINT,
        SCTP_RECVRCVINFO,
        SCTP_RECVNXTINFO,
        SCTP_DEFAULT_SNDINFO,
        SCTP_REUSE_PORT,
        SCTP_SOCKOPT_BINDX_ADD,
        SCTP_SOCKOPT_BINDX_REM,
        SCTP_GET_PEER_ADDRS,
        SCTP_GET_LOCAL_ADDRS,
        SCTP_SOCKOPT_CONNECTX,
        SCTP_EVENT,
        SCTP_INIT,
        SCTP_SNDRCV,
        SCTP_SNDINFO,
        SCTP_RCVINFO,
        SCTP_NXTINFO,
        SCTP_UNORDERED,
        SCTP_ADDR_OVER,
        SCTP_ABORT,
        SCTP_SACK_IMMEDIATELY,
        SCTP_EOF,
        MSG_NOTIFICATION,
        SCTP_BINDX_ADD_ADDR,
        SCTP_BINDX_REM_ADDR,
        SCTP_SN_TYPE_BASE,
        SCTP_DATA_IO_EVENT,
        SCTP_ASSOC_CHANGE,
        SCTP_PEER_ADDR_CHANGE,
        SCTP_SEND_FAILED,
        SCTP_REMOTE_ERROR,
        SCTP_SHUTDOWN_EVENT,
        SCTP_PARTIAL_DELIVERY_EVENT,
        SCTP_ADAPTATION_INDICATION,
        SCTP_AUTHENTICATION_EVENT,
        SCTP_SENDER_DRY_EVENT,
        SCTP_STREAM_RESET_EVENT,
        SCTP_ASSOC_RESET_EVENT,
        SCTP_STREAM_CHANGE_EVENT,
        SCTP_SEND_FAILED_EVENT,
        SCTP_COMM_UP,
        SCTP_COMM_LOST,
        SCTP_RESTART,
        SCTP_SHUTDOWN_COMP,
        SCTP_CANT_STR_ASSOC,
        SCTP_ADDR_AVAILABLE,
        SCTP_ADDR_UNREACHABLE,
        SCTP_ADDR_REMOVED,
        SCTP_ADDR_ADDED,
        SCTP_ADDR_MADE_PRIM,
        SCTP_ADDR_CONFIRMED,
        SCTP_ADDR_POTENTIALLY_FAILED,
        SCTP_DATA_UNSENT,
        SCTP_DATA_SENT,
        SCTP_PARTIAL_DELIVERY_ABORTED,
        SPP_HB_ENABLE,
        SPP_HB_DISABLE,
        SPP_HB_DEMAND,
        SPP_PMTUD_ENABLE,
        SPP_PMTUD_DISABLE,
        SPP_SACKDELAY_ENABLE,
        SPP_SACKDELAY_DISABLE,
        SPP_HB_TIME_IS_ZERO,
        SPP_IPV6_FLOWLABEL,
        SPP_DSCP,
        SCTP_EMPTY,
        SCTP_CLOSED,
        SCTP_COOKIE_WAIT,
        SCTP_COOKIE_ECHOED,
        SCTP_ESTABLISHED,
        SCTP_SHUTDOWN_PENDING,
        SCTP_SHUTDOWN_SENT,
        SCTP_SHUTDOWN_RECEIVED,
        SCTP_SHUTDOWN_ACK_SENT,
        SCTP_INACTIVE,
        SCTP_PF,
        SCTP_ACTIVE,
        SCTP_UNCONFIRMED
    );
    st!(
        "sctp_initmsg",
        SctpInitmsg,
        [
            sinit_num_ostreams,
            sinit_max_instreams,
            sinit_max_attempts,
            sinit_max_init_timeo
        ]
    );
    st!(
        "sctp_sndinfo",
        SctpSndinfo,
        [snd_sid, snd_flags, snd_ppid, snd_context, snd_assoc_id]
    );
    st!(
        "sctp_rcvinfo",
        SctpRcvinfo,
        [
            rcv_sid,
            rcv_ssn,
            rcv_flags,
            rcv_ppid,
            rcv_tsn,
            rcv_cumtsn,
            rcv_context,
            rcv_assoc_id
        ]
    );
    st!("sctp_event", SctpEvent, [se_assoc_id, se_type, se_on]);
    st!(
        "sctp_rtoinfo",
        SctpRtoinfo,
        [srto_assoc_id, srto_initial, srto_max, srto_min]
    );
    st!(
        "sctp_assocparams",
        SctpAssocparams,
        [
            sasoc_assoc_id,
            sasoc_asocmaxrxt,
            sasoc_number_peer_destinations,
            sasoc_peer_rwnd,
            sasoc_local_rwnd,
            sasoc_cookie_life
        ]
    );
    st!(
        "sctp_paddrparams",
        SctpPaddrparams,
        [
            spp_assoc_id,
            spp_address,
            spp_hbinterval,
            spp_pathmaxrxt,
            spp_pathmtu,
            spp_sackdelay,
            spp_flags,
            spp_ipv6_flowlabel,
            spp_dscp
        ]
    );
    st!(
        "sctp_paddrinfo",
        SctpPaddrinfo,
        [
            spinfo_assoc_id,
            spinfo_address,
            spinfo_state,
            spinfo_cwnd,
            spinfo_srtt,
            spinfo_rto,
            spinfo_mtu
        ]
    );
    st!(
        "sctp_status",
        SctpStatus,
        [
            sstat_assoc_id,
            sstat_state,
            sstat_rwnd,
            sstat_unackdata,
            sstat_penddata,
            sstat_instrms,
            sstat_outstrms,
            sstat_fragmentation_point,
            sstat_primary
        ]
    );
    st!(
        "sctp_sack_info",
        SctpSackInfo,
        [sack_assoc_id, sack_delay, sack_freq]
    );
    st!("sctp_assoc_value", SctpAssocValue, [assoc_id, assoc_value]);
    st!("sctp_prim", SctpPrim, [ssp_assoc_id, ssp_addr]);
    st!(
        "sctp_assoc_change",
        SctpAssocChange,
        [
            sac_type,
            sac_flags,
            sac_length,
            sac_state,
            sac_error,
            sac_outbound_streams,
            sac_inbound_streams,
            sac_assoc_id
        ]
    );
    st!(
        "sctp_paddr_change",
        SctpPaddrChange,
        [
            spc_type,
            spc_flags,
            spc_length,
            spc_aaddr,
            spc_state,
            spc_error,
            spc_assoc_id
        ]
    );
    st!(
        "sctp_remote_error",
        SctpRemoteError,
        [sre_type, sre_flags, sre_length, sre_error, sre_assoc_id]
    );
    st!(
        "sctp_send_failed_event",
        SctpSendFailedEvent,
        [
            ssf_type,
            ssf_flags,
            ssf_length,
            ssf_error,
            ssfe_info,
            ssf_assoc_id
        ]
    );
    st!(
        "sctp_shutdown_event",
        SctpShutdownEvent,
        [sse_type, sse_flags, sse_length, sse_assoc_id]
    );
    st!(
        "sctp_adaptation_event",
        SctpAdaptationEvent,
        [
            sai_type,
            sai_flags,
            sai_length,
            sai_adaptation_ind,
            sai_assoc_id
        ]
    );
    st!(
        "sctp_pdapi_event",
        SctpPdapiEvent,
        [
            pdapi_type,
            pdapi_flags,
            pdapi_length,
            pdapi_indication,
            pdapi_assoc_id,
            pdapi_stream,
            pdapi_seq
        ]
    );
    s
}

#[test]
fn constants_and_layouts_match_the_kernel_header() {
    let golden = include_str!("abi_golden.txt");
    let ours = rust_table();
    for (i, (g, o)) in golden.lines().zip(ours.lines()).enumerate() {
        assert_eq!(
            g,
            o,
            "line {} differs (left: kernel header, right: sctp-sys)",
            i + 1
        );
    }
    assert_eq!(
        golden.lines().count(),
        ours.lines().count(),
        "different number of entries"
    );
}

/// `SOL_SCTP` is not in any UAPI header the C library ships (it lives in the kernel's private `linux/socket.h`), but it
/// is by definition the protocol number.
#[test]
fn option_level_is_the_protocol_number() {
    assert_eq!(SOL_SCTP, IPPROTO_SCTP);
    assert_eq!(IPPROTO_SCTP, 132);
}
