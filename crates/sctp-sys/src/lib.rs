//! Raw Linux SCTP kernel ABI: constants, `#[repr(C)]` structures and thin syscall wrappers.
//!
//! This is the only crate of the workspace that may contain `unsafe` code. Nothing here depends on `libsctp`.
#![allow(unsafe_code)]
