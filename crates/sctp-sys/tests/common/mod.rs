//! Shared helpers for the kernel tests: skip (or, under CI, fail) when the SCTP module is not available.
#![allow(dead_code)]

use std::os::fd::{AsFd, OwnedFd};

use sctp_sys::sys::{self, Family};

/// `true` when SCTP sockets can be created. Without the kernel module the test prints a skip message and passes,
/// unless the `CI` environment variable is set, in which case it fails.
pub fn sctp_available() -> bool {
    match sys::socket(Family::V4) {
        Ok(_) => true,
        Err(e) => {
            if std::env::var_os("CI").is_some() {
                panic!(
                    "SCTP is not available ({e}) and CI is set: load the kernel module with `modprobe sctp`"
                );
            }
            eprintln!("SKIPPED: SCTP is not available ({e}); try `sudo modprobe sctp`");
            false
        }
    }
}

macro_rules! require_sctp {
    () => {
        if !common::sctp_available() {
            return;
        }
    };
}
pub(crate) use require_sctp;

pub fn wait_readable(fd: &OwnedFd) {
    let r = sys::poll(fd.as_fd(), libc::POLLIN, 5000).unwrap();
    assert!(
        r & (libc::POLLIN | libc::POLLERR | libc::POLLHUP) != 0,
        "timed out waiting for data"
    );
}

pub fn wait_writable(fd: &OwnedFd) {
    let r = sys::poll(fd.as_fd(), libc::POLLOUT, 5000).unwrap();
    assert!(r & libc::POLLOUT != 0, "timed out waiting for writable");
}
