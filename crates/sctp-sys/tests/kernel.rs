//! Talks to the real kernel SCTP stack on loopback: every structure we mirror must be accepted and answered with the
//! values we set (a wrong layout gives `EINVAL` or different numbers), and a complete association must carry data with
//! stream, PPID and notifications intact. Needs the `sctp` kernel module (skips without it; fails when `CI` is set).

mod common;

use std::net::SocketAddr;
use std::os::fd::{AsFd, OwnedFd};

use common::{require_sctp, wait_readable, wait_writable};
use sctp_sys::sys::{self, Family};
use sctp_sys::*;

fn lo(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}
fn lo2(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 2], port))
}

fn new_socket() -> OwnedFd {
    sys::socket(Family::V4).unwrap()
}

#[test]
fn socket_options_round_trip() {
    require_sctp!();
    let s = new_socket();
    let fd = s.as_fd();

    let init = SctpInitmsg {
        sinit_num_ostreams: 7,
        sinit_max_instreams: 9,
        sinit_max_attempts: 3,
        sinit_max_init_timeo: 4000,
    };
    sys::setsockopt(fd, SOL_SCTP, SCTP_INITMSG, &init).unwrap();
    assert_eq!(
        sys::getsockopt(fd, SOL_SCTP, SCTP_INITMSG, SctpInitmsg::default()).unwrap(),
        init
    );

    let rto = SctpRtoinfo {
        srto_assoc_id: 0,
        srto_initial: 500,
        srto_max: 4000,
        srto_min: 200,
    };
    sys::setsockopt(fd, SOL_SCTP, SCTP_RTOINFO, &rto).unwrap();
    assert_eq!(
        sys::getsockopt(fd, SOL_SCTP, SCTP_RTOINFO, SctpRtoinfo::default()).unwrap(),
        rto
    );

    sys::setsockopt(fd, SOL_SCTP, SCTP_NODELAY, &1i32).unwrap();
    assert_eq!(
        sys::getsockopt(fd, SOL_SCTP, SCTP_NODELAY, 0i32).unwrap(),
        1
    );

    let sack = SctpSackInfo {
        sack_assoc_id: 0,
        sack_delay: 100,
        sack_freq: 2,
    };
    sys::setsockopt(fd, SOL_SCTP, SCTP_DELAYED_ACK_TIME, &sack).unwrap();
    assert_eq!(
        sys::getsockopt(fd, SOL_SCTP, SCTP_DELAYED_ACK_TIME, SctpSackInfo::default()).unwrap(),
        sack
    );

    let pp = SctpPaddrparams {
        spp_hbinterval: 5000,
        spp_pathmaxrxt: 3,
        spp_flags: SPP_HB_ENABLE,
        ..Default::default()
    };
    sys::setsockopt(fd, SOL_SCTP, SCTP_PEER_ADDR_PARAMS, &pp).unwrap();
    let got = sys::getsockopt(
        fd,
        SOL_SCTP,
        SCTP_PEER_ADDR_PARAMS,
        SctpPaddrparams::default(),
    )
    .unwrap();
    let (hb, max) = (got.spp_hbinterval, got.spp_pathmaxrxt);
    assert_eq!((hb, max), (5000, 3));

    let ap = SctpAssocparams {
        sasoc_asocmaxrxt: 6,
        ..SctpAssocparams::default()
    };
    sys::setsockopt(fd, SOL_SCTP, SCTP_ASSOCINFO, &ap).unwrap();
    assert_eq!(
        sys::getsockopt(fd, SOL_SCTP, SCTP_ASSOCINFO, SctpAssocparams::default())
            .unwrap()
            .sasoc_asocmaxrxt,
        6
    );

    sys::setsockopt(fd, SOL_SCTP, SCTP_RECVRCVINFO, &1i32).unwrap();
    for t in [
        SCTP_ASSOC_CHANGE,
        SCTP_PEER_ADDR_CHANGE,
        SCTP_SHUTDOWN_EVENT,
        SCTP_SEND_FAILED_EVENT,
        SCTP_REMOTE_ERROR,
    ] {
        sys::set_event(fd, t, true).unwrap();
    }
    // a bogus notification type must be rejected, proving the SctpEvent layout reaches the kernel intact
    assert!(sys::set_event(fd, 0x1234, true).is_err());
}

#[test]
fn bindx_adds_a_second_local_address() {
    require_sctp!();
    let s = new_socket();
    sys::bind(s.as_fd(), &lo(0)).unwrap();
    let port = sys::local_addr(s.as_fd()).unwrap().port();
    assert_ne!(port, 0);
    sys::bindx(s.as_fd(), &[lo2(port)], SCTP_BINDX_ADD_ADDR).unwrap();
    sys::listen(s.as_fd(), 4).unwrap();
    let mut addrs = sys::local_addrs(s.as_fd()).unwrap();
    addrs.sort();
    assert_eq!(addrs, vec![lo(port), lo2(port)]);
}

/// Listener on two loopback addresses, client connecting with `connectx` to both; returns (listener, client, server-side).
fn associate(client_streams: u16, server_streams: u16) -> (OwnedFd, OwnedFd, OwnedFd, u16) {
    let l = new_socket();
    let init = SctpInitmsg {
        sinit_num_ostreams: server_streams,
        sinit_max_instreams: server_streams,
        ..Default::default()
    };
    sys::setsockopt(l.as_fd(), SOL_SCTP, SCTP_INITMSG, &init).unwrap();
    sys::bind(l.as_fd(), &lo(0)).unwrap();
    let port = sys::local_addr(l.as_fd()).unwrap().port();
    sys::bindx(l.as_fd(), &[lo2(port)], SCTP_BINDX_ADD_ADDR).unwrap();
    sys::listen(l.as_fd(), 8).unwrap();

    let c = new_socket();
    let init = SctpInitmsg {
        sinit_num_ostreams: client_streams,
        sinit_max_instreams: client_streams,
        ..Default::default()
    };
    sys::setsockopt(c.as_fd(), SOL_SCTP, SCTP_INITMSG, &init).unwrap();
    for fd in [&l, &c] {
        sys::setsockopt(fd.as_fd(), SOL_SCTP, SCTP_RECVRCVINFO, &1i32).unwrap();
        sys::set_event(fd.as_fd(), SCTP_ASSOC_CHANGE, true).unwrap();
        sys::set_event(fd.as_fd(), SCTP_SHUTDOWN_EVENT, true).unwrap();
    }
    match sys::connectx(c.as_fd(), &[lo(port), lo2(port)]) {
        Ok(()) => {}
        Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => {}
        Err(e) => panic!("connectx: {e}"),
    }
    wait_writable(&c);
    assert!(sys::take_error(c.as_fd()).unwrap().is_none());
    wait_readable(&l);
    let srv = sys::accept(l.as_fd()).unwrap();
    (l, c, srv, port)
}

/// Read until a non-notification arrives; returns the notifications seen on the way and the message pieces.
fn recv_message(fd: &OwnedFd, bufsize: usize) -> (Vec<Vec<u8>>, Vec<u8>, SctpRcvinfo, usize) {
    let mut notes = Vec::new();
    let mut data = Vec::new();
    let mut pieces = 0;
    let mut info = None;
    let mut buf = vec![0u8; bufsize];
    loop {
        wait_readable(fd);
        let r = sys::recvmsg(fd.as_fd(), &mut buf, 0).unwrap();
        if r.is_notification() {
            notes.push(buf[..r.len].to_vec());
            continue;
        }
        pieces += 1;
        data.extend_from_slice(&buf[..r.len]);
        info = r.rcvinfo.or(info);
        if r.end_of_record() {
            return (notes, data, info.expect("SCTP_RCVINFO"), pieces);
        }
    }
}

fn note_type(n: &[u8]) -> u16 {
    u16::from_ne_bytes([n[0], n[1]])
}

#[test]
fn association_carries_stream_and_ppid_and_notifications() {
    require_sctp!();
    let (_l, c, srv, port) = associate(8, 4);

    // multi-homing: the client learns both listener addresses
    let mut peers = sys::peer_addrs(c.as_fd()).unwrap();
    peers.sort();
    assert!(
        peers.contains(&lo(port)) && peers.contains(&lo2(port)),
        "{peers:?}"
    );

    // negotiated streams = min(out, peer in)
    let st = sys::getsockopt(c.as_fd(), SOL_SCTP, SCTP_STATUS, SctpStatus::default()).unwrap();
    let (state, out_s, in_s) = (st.sstat_state, st.sstat_outstrms, st.sstat_instrms);
    assert_eq!((state, out_s, in_s), (SCTP_ESTABLISHED, 4, 4));

    // NGAP-like message: stream 3, PPID 60 given in host order
    let info = SctpSndinfo::new(3, 0, 60);
    assert_eq!(info.snd_ppid, 60u32.to_be());
    assert_eq!(
        sys::sendmsg(c.as_fd(), b"ngap-bytes", Some(&info), 0).unwrap(),
        10
    );
    let (notes, data, ri, _) = recv_message(&srv, 4096);
    assert_eq!(data, b"ngap-bytes");
    let sid = ri.rcv_sid;
    assert_eq!(sid, 3);
    assert_eq!(ri.ppid(), 60);
    assert_eq!(
        ri.rcv_ppid,
        60u32.to_be(),
        "the kernel hands the PPID through untouched, in network order"
    );
    assert!(
        notes.iter().any(|n| note_type(n) == SCTP_ASSOC_CHANGE),
        "COMM_UP expected, got {} notes",
        notes.len()
    );
    let up = notes
        .iter()
        .find(|n| note_type(n) == SCTP_ASSOC_CHANGE)
        .unwrap();
    assert_eq!(u16::from_ne_bytes([up[8], up[9]]), SCTP_COMM_UP);

    // a message bigger than the receive buffer comes in pieces, EOR only on the last
    let big: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    let mut sent = 0;
    while sent < big.len() {
        wait_writable(&c);
        match sys::sendmsg(
            c.as_fd(),
            &big[sent..],
            Some(&SctpSndinfo::new(1, 0, 60)),
            0,
        ) {
            Ok(n) => {
                assert_eq!(n, big.len(), "SCTP sends a message whole or not at all");
                sent += n;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => panic!("{e}"),
        }
    }
    let (_, got, ri, pieces) = recv_message(&srv, 4096);
    assert_eq!(got, big);
    assert!(
        pieces > 1,
        "expected partial delivery, got {pieces} piece(s)"
    );
    let sid = ri.rcv_sid;
    assert_eq!(sid, 1);

    // an out-of-range stream is refused by the kernel
    let bad = SctpSndinfo::new(40, 0, 60);
    assert!(sys::sendmsg(c.as_fd(), b"x", Some(&bad), 0).is_err());
}

#[test]
fn graceful_shutdown_and_abort_are_notified() {
    require_sctp!();
    // one-to-one sockets: SCTP_EOF / SCTP_ABORT in the send flags are rejected, shutdown(2) and SO_LINGER(0)+close do the job
    let (_l, c, srv, _) = associate(4, 4);
    let eof = SctpSndinfo::new(0, SCTP_EOF, 0);
    assert_eq!(
        sys::sendmsg(c.as_fd(), &[], Some(&eof), 0)
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EINVAL)
    );

    let mut buf = [0u8; 256];
    sys::shutdown(c.as_fd(), libc::SHUT_WR).unwrap();
    let mut seen = Vec::new();
    for _ in 0..8 {
        wait_readable(&srv);
        match sys::recvmsg(srv.as_fd(), &mut buf, 0) {
            Ok(r) if r.is_notification() => seen.push(note_type(&buf)),
            Ok(_) => {}
            Err(_) => break,
        }
        if seen.contains(&SCTP_SHUTDOWN_EVENT) {
            break;
        }
    }
    assert!(
        seen.contains(&SCTP_SHUTDOWN_EVENT),
        "notifications: {seen:x?}"
    );

    // abort: linger 0 + close -> the peer sees COMM_LOST
    let (_l, c, srv, _) = associate(4, 4);
    sys::set_linger_abort(c.as_fd()).unwrap();
    drop(c);
    let mut lost = false;
    for _ in 0..8 {
        wait_readable(&srv);
        match sys::recvmsg(srv.as_fd(), &mut buf, 0) {
            Ok(r) if r.is_notification() && note_type(&buf) == SCTP_ASSOC_CHANGE => {
                if u16::from_ne_bytes([buf[8], buf[9]]) == SCTP_COMM_LOST {
                    lost = true;
                    break;
                }
            }
            Ok(_) => {}
            Err(_) => {
                lost = true;
                break;
            }
        }
    }
    assert!(lost, "COMM_LOST (or a reset error) expected after ABORT");
}
