//! Helpers shared by the kernel-backed tests: skip (or, under CI, fail) when SCTP is missing; timeouts so a bug hangs
//! one test for seconds, not forever.
#![allow(dead_code)]

use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

use onwai_sctp::*;
use sctp_sys::sys::Family;

pub fn sctp_available() -> bool {
    match SctpSocket::new(Family::V4) {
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

pub fn lo() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

pub fn cfg_local() -> SctpConfig {
    SctpConfig::builder().local([lo()]).build().unwrap()
}

/// Run `f` but fail the test after 20 s.
pub async fn within<T>(f: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(20), f)
        .await
        .expect("test timed out")
}

/// Listener plus one connected pair: (listener, client, server-side association).
pub async fn pair(
    server_cfg: &SctpConfig,
    client_cfg: &SctpConfig,
) -> (SctpListener, SctpAssociation, SctpAssociation, PeerInfo) {
    let l = SctpListener::bind(server_cfg).unwrap();
    let addrs = l.local_addrs().unwrap();
    let (c, s) = tokio::join!(SctpAssociation::connect(client_cfg, &addrs), l.accept());
    let (srv, info) = s.unwrap();
    (l, c.unwrap(), srv, info)
}

/// Next user message, collecting the notifications seen on the way.
pub async fn next_message(a: &SctpAssociation, notes: &mut Vec<Notification>) -> Message {
    loop {
        match a.recv().await.unwrap() {
            Event::Message(m) => return m,
            Event::Notification(n) => notes.push(n),
            other => panic!("{other:?}"),
        }
    }
}
