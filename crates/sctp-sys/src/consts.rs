//! Numeric constants of the Linux SCTP socket interface.
//!
//! Values are copied by hand from the kernel UAPI header `linux/sctp.h` (and RFC 6458 for the meaning); `tests/abi.rs`
//! compares every one of them with a table produced from the real header by `tools/dump_abi.sh`.

#![allow(missing_docs)] // the names are the kernel header's own

use core::ffi::c_int;

/// `IPPROTO_SCTP`: the protocol number used to create SCTP sockets.
pub const IPPROTO_SCTP: c_int = 132;
/// `SOL_SCTP`: the socket-option level for SCTP options (same number as the protocol).
pub const SOL_SCTP: c_int = 132;

// ---- association id wildcards -------------------------------------------------------------------------------------
pub const SCTP_FUTURE_ASSOC: i32 = 0;
pub const SCTP_CURRENT_ASSOC: i32 = 1;
pub const SCTP_ALL_ASSOC: i32 = 2;

// ---- socket options (level SOL_SCTP) -------------------------------------------------------------------------------
pub const SCTP_RTOINFO: c_int = 0;
pub const SCTP_ASSOCINFO: c_int = 1;
pub const SCTP_INITMSG: c_int = 2;
pub const SCTP_NODELAY: c_int = 3;
pub const SCTP_AUTOCLOSE: c_int = 4;
pub const SCTP_PRIMARY_ADDR: c_int = 6;
pub const SCTP_DISABLE_FRAGMENTS: c_int = 8;
pub const SCTP_PEER_ADDR_PARAMS: c_int = 9;
pub const SCTP_I_WANT_MAPPED_V4_ADDR: c_int = 12;
pub const SCTP_MAXSEG: c_int = 13;
pub const SCTP_STATUS: c_int = 14;
pub const SCTP_GET_PEER_ADDR_INFO: c_int = 15;
/// Also known as `SCTP_DELAYED_ACK` / `SCTP_DELAYED_SACK` (takes `SctpSackInfo`).
pub const SCTP_DELAYED_ACK_TIME: c_int = 16;
pub const SCTP_FRAGMENT_INTERLEAVE: c_int = 18;
pub const SCTP_PARTIAL_DELIVERY_POINT: c_int = 19;
pub const SCTP_RECVRCVINFO: c_int = 32;
pub const SCTP_RECVNXTINFO: c_int = 33;
pub const SCTP_DEFAULT_SNDINFO: c_int = 34;
pub const SCTP_REUSE_PORT: c_int = 36;
pub const SCTP_SOCKOPT_BINDX_ADD: c_int = 100;
pub const SCTP_SOCKOPT_BINDX_REM: c_int = 101;
pub const SCTP_GET_PEER_ADDRS: c_int = 108;
pub const SCTP_GET_LOCAL_ADDRS: c_int = 109;
pub const SCTP_SOCKOPT_CONNECTX: c_int = 110;
pub const SCTP_EVENT: c_int = 127;

// ---- ancillary data (cmsg_type at level IPPROTO_SCTP) ----------------------------------------------------------------
pub const SCTP_INIT: c_int = 0;
pub const SCTP_SNDRCV: c_int = 1;
pub const SCTP_SNDINFO: c_int = 2;
pub const SCTP_RCVINFO: c_int = 3;
pub const SCTP_NXTINFO: c_int = 4;

// ---- send flags (`snd_flags`) --------------------------------------------------------------------------------------
pub const SCTP_UNORDERED: u16 = 1 << 0;
pub const SCTP_ADDR_OVER: u16 = 1 << 1;
pub const SCTP_ABORT: u16 = 1 << 2;
pub const SCTP_SACK_IMMEDIATELY: u16 = 1 << 3;
/// `SCTP_EOF` is `MSG_FIN` (0x200): request a graceful SHUTDOWN of the association.
pub const SCTP_EOF: u16 = 0x200;

// ---- `recvmsg` flags -----------------------------------------------------------------------------------------------
/// The received data is a notification, not user data.
pub const MSG_NOTIFICATION: c_int = 0x8000;

// ---- `bindx` operation selectors -----------------------------------------------------------------------------------
pub const SCTP_BINDX_ADD_ADDR: c_int = 1;
pub const SCTP_BINDX_REM_ADDR: c_int = 2;

// ---- notification types (`sn_type`) --------------------------------------------------------------------------------
pub const SCTP_SN_TYPE_BASE: u16 = 1 << 15;
pub const SCTP_DATA_IO_EVENT: u16 = SCTP_SN_TYPE_BASE;
pub const SCTP_ASSOC_CHANGE: u16 = SCTP_SN_TYPE_BASE + 1;
pub const SCTP_PEER_ADDR_CHANGE: u16 = SCTP_SN_TYPE_BASE + 2;
pub const SCTP_SEND_FAILED: u16 = SCTP_SN_TYPE_BASE + 3;
pub const SCTP_REMOTE_ERROR: u16 = SCTP_SN_TYPE_BASE + 4;
pub const SCTP_SHUTDOWN_EVENT: u16 = SCTP_SN_TYPE_BASE + 5;
pub const SCTP_PARTIAL_DELIVERY_EVENT: u16 = SCTP_SN_TYPE_BASE + 6;
pub const SCTP_ADAPTATION_INDICATION: u16 = SCTP_SN_TYPE_BASE + 7;
pub const SCTP_AUTHENTICATION_EVENT: u16 = SCTP_SN_TYPE_BASE + 8;
pub const SCTP_SENDER_DRY_EVENT: u16 = SCTP_SN_TYPE_BASE + 9;
pub const SCTP_STREAM_RESET_EVENT: u16 = SCTP_SN_TYPE_BASE + 10;
pub const SCTP_ASSOC_RESET_EVENT: u16 = SCTP_SN_TYPE_BASE + 11;
pub const SCTP_STREAM_CHANGE_EVENT: u16 = SCTP_SN_TYPE_BASE + 12;
pub const SCTP_SEND_FAILED_EVENT: u16 = SCTP_SN_TYPE_BASE + 13;

// ---- `sac_state` (association change) -------------------------------------------------------------------------------
pub const SCTP_COMM_UP: u16 = 0;
pub const SCTP_COMM_LOST: u16 = 1;
pub const SCTP_RESTART: u16 = 2;
pub const SCTP_SHUTDOWN_COMP: u16 = 3;
pub const SCTP_CANT_STR_ASSOC: u16 = 4;

// ---- `spc_state` (peer address change) ------------------------------------------------------------------------------
pub const SCTP_ADDR_AVAILABLE: i32 = 0;
pub const SCTP_ADDR_UNREACHABLE: i32 = 1;
pub const SCTP_ADDR_REMOVED: i32 = 2;
pub const SCTP_ADDR_ADDED: i32 = 3;
pub const SCTP_ADDR_MADE_PRIM: i32 = 4;
pub const SCTP_ADDR_CONFIRMED: i32 = 5;
pub const SCTP_ADDR_POTENTIALLY_FAILED: i32 = 6;

// ---- `ssf_flags` (send failed) --------------------------------------------------------------------------------------
pub const SCTP_DATA_UNSENT: u16 = 0;
pub const SCTP_DATA_SENT: u16 = 1;

// ---- `pdapi_indication` ---------------------------------------------------------------------------------------------
pub const SCTP_PARTIAL_DELIVERY_ABORTED: u32 = 0;

// ---- `spp_flags` (peer address parameters) ---------------------------------------------------------------------------
pub const SPP_HB_ENABLE: u32 = 1 << 0;
pub const SPP_HB_DISABLE: u32 = 1 << 1;
pub const SPP_HB_DEMAND: u32 = 1 << 2;
pub const SPP_PMTUD_ENABLE: u32 = 1 << 3;
pub const SPP_PMTUD_DISABLE: u32 = 1 << 4;
pub const SPP_SACKDELAY_ENABLE: u32 = 1 << 5;
pub const SPP_SACKDELAY_DISABLE: u32 = 1 << 6;
pub const SPP_HB_TIME_IS_ZERO: u32 = 1 << 7;
pub const SPP_IPV6_FLOWLABEL: u32 = 1 << 8;
pub const SPP_DSCP: u32 = 1 << 9;

// ---- `sstat_state` (association state) -------------------------------------------------------------------------------
pub const SCTP_EMPTY: i32 = 0;
pub const SCTP_CLOSED: i32 = 1;
pub const SCTP_COOKIE_WAIT: i32 = 2;
pub const SCTP_COOKIE_ECHOED: i32 = 3;
pub const SCTP_ESTABLISHED: i32 = 4;
pub const SCTP_SHUTDOWN_PENDING: i32 = 5;
pub const SCTP_SHUTDOWN_SENT: i32 = 6;
pub const SCTP_SHUTDOWN_RECEIVED: i32 = 7;
pub const SCTP_SHUTDOWN_ACK_SENT: i32 = 8;

// ---- `spinfo_state` (path state) -------------------------------------------------------------------------------------
pub const SCTP_INACTIVE: i32 = 0;
pub const SCTP_PF: i32 = 1;
pub const SCTP_ACTIVE: i32 = 2;
pub const SCTP_UNCONFIRMED: i32 = 3;
