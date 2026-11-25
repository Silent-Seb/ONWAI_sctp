//! Raw Linux SCTP kernel ABI: constants, `#[repr(C)]` structures and thin syscall wrappers.
//!
//! This is the only crate of the workspace that may contain `unsafe` code, and nothing here depends on `libsctp`:
//! constants and structure layouts are written out by hand from RFC 6458 and the kernel header `linux/sctp.h`, and
//! `tests/abi.rs` proves them equal to the installed header (see `tools/dump_abi.sh`).
//!
//! Layers: [`consts`] and [`types`] are data; [`addr`] converts `SocketAddr` to the kernel byte layout (safe code);
//! [`sys`] wraps the syscalls (`socket`, `bindx`, `connectx`, `sendmsg`/`recvmsg` with ancillary data, `getsockopt`, ...).
//! The PPID in [`types::SctpSndinfo`] / [`types::SctpRcvinfo`] is converted between host and network order by their
//! constructors / accessors.
#![allow(unsafe_code)]
#![warn(missing_docs)]

pub mod addr;
pub mod consts;
pub mod reactor;
pub mod sys;
pub mod types;

pub use consts::*;
pub use types::*;
