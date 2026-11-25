//! Registration of a socket with the tokio reactor.
//!
//! tokio's `AsyncFd::register` is `unsafe` (the descriptor must stay valid and unchanged while registered). Keeping the
//! single call here lets every other crate stay `forbid(unsafe_code)`.

use std::io;
use std::os::fd::OwnedFd;

use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

/// Register `fd` with the current tokio reactor for `interest`. Must be called inside a runtime.
pub fn register(fd: OwnedFd, interest: Interest) -> io::Result<AsyncFd<OwnedFd>> {
    // SAFETY: an `OwnedFd` is a valid, open descriptor that nothing else owns or closes, `AsyncFd` takes the `OwnedFd`
    // by value and keeps it until it is dropped or `into_inner` is called, and `OwnedFd::as_raw_fd` always returns the
    // same number: exactly the contract `register_with_interest` documents.
    match unsafe { AsyncFd::register_with_interest(fd, interest) } {
        Ok(a) => Ok(a),
        Err(e) => Err(e.into_parts().1),
    }
}
