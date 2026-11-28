//! Notification parsing on hand-built buffers (layouts written out from RFC 6458 / `linux/sctp.h`, independently of
//! the `repr(C)` structs the parser uses), plus truncation and garbage sweeps: the parser must never panic.

use onwai_sctp::*;
use std::net::SocketAddr;

fn u16b(v: u16) -> [u8; 2] {
    v.to_ne_bytes()
}
fn u32b(v: u32) -> [u8; 4] {
    v.to_ne_bytes()
}

fn header(kind: u16, flags: u16, len: usize) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend(u16b(kind));
    v.extend(u16b(flags));
    v.extend(u32b(len as u32));
    v
}

fn assoc_change(state: u16, out: u16, inn: u16, info: &[u8]) -> Vec<u8> {
    let mut v = header(0x8001, 0, 20 + info.len());
    v.extend(u16b(state));
    v.extend(u16b(0)); // error
    v.extend(u16b(out));
    v.extend(u16b(inn));
    v.extend(u32b(7)); // assoc id
    v.extend(info);
    v
}

fn paddr_change(addr: &[u8], state: i32) -> Vec<u8> {
    let mut v = header(0x8002, 0, 148);
    let mut st = [0u8; 128];
    st[..addr.len()].copy_from_slice(addr);
    v.extend(st);
    v.extend(state.to_ne_bytes());
    v.extend(0i32.to_ne_bytes());
    v.extend(7i32.to_ne_bytes());
    v
}

fn sockaddr_v4(ip: [u8; 4], port: u16) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend(2u16.to_ne_bytes());
    v.extend(port.to_be_bytes());
    v.extend(ip);
    v.extend([0u8; 8]);
    v
}

#[test]
fn assoc_change_all_states() {
    let cases = [
        (0, AssocState::CommUp),
        (1, AssocState::CommLost),
        (2, AssocState::Restart),
        (3, AssocState::ShutdownComplete),
        (4, AssocState::CantStartAssoc),
        (99, AssocState::Unknown(99)),
    ];
    for (raw, want) in cases {
        match parse_notification(&assoc_change(raw, 8, 4, &[1, 2, 3])).unwrap() {
            Notification::AssocChange(a) => {
                assert_eq!(a.state, want);
                assert_eq!((a.out_streams, a.in_streams, a.assoc_id), (8, 4, 7));
                assert_eq!(&a.info[..], &[1, 2, 3]);
            }
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn peer_addr_change_states_and_address() {
    let a = sockaddr_v4([10, 0, 1, 1], 38412);
    let want: SocketAddr = "10.0.1.1:38412".parse().unwrap();
    let cases = [
        (0, PeerAddrState::Available),
        (1, PeerAddrState::Unreachable),
        (2, PeerAddrState::Removed),
        (3, PeerAddrState::Added),
        (4, PeerAddrState::MadePrimary),
        (5, PeerAddrState::Confirmed),
        (6, PeerAddrState::PotentiallyFailed),
        (42, PeerAddrState::Unknown(42)),
    ];
    for (raw, state) in cases {
        match parse_notification(&paddr_change(&a, raw)).unwrap() {
            Notification::PeerAddrChange(p) => {
                assert_eq!((p.addr, p.state, p.assoc_id), (want, state, 7))
            }
            other => panic!("{other:?}"),
        }
    }
    // unknown family is reported, not guessed
    assert_eq!(
        parse_notification(&paddr_change(&[1, 0, 0, 0], 0)),
        Err(NotifyError::BadAddress)
    );
}

#[test]
fn shutdown_adaptation_partial_delivery_remote_error_send_failed() {
    let mut v = header(0x8005, 0, 12);
    v.extend(9i32.to_ne_bytes());
    assert_eq!(
        parse_notification(&v).unwrap(),
        Notification::Shutdown { assoc_id: 9 }
    );

    let mut v = header(0x8007, 0, 16);
    v.extend(u32b(0xabcd));
    v.extend(9i32.to_ne_bytes());
    assert_eq!(
        parse_notification(&v).unwrap(),
        Notification::AdaptationIndication {
            indication: 0xabcd,
            assoc_id: 9
        }
    );

    let mut v = header(0x8006, 0, 24);
    v.extend(u32b(0)); // SCTP_PARTIAL_DELIVERY_ABORTED
    v.extend(9i32.to_ne_bytes());
    v.extend(u32b(3));
    v.extend(u32b(77));
    match parse_notification(&v).unwrap() {
        Notification::PartialDelivery(p) => {
            assert_eq!((p.aborted, p.stream, p.seq, p.assoc_id), (true, 3, 77, 9))
        }
        other => panic!("{other:?}"),
    }

    // remote error: cause code is in network order, 2 padding bytes before the association id
    let mut v = header(0x8004, 0, 16 + 2);
    v.extend(12u16.to_be_bytes());
    v.extend([0, 0]);
    v.extend(9i32.to_ne_bytes());
    v.extend([0xde, 0xad]);
    match parse_notification(&v).unwrap() {
        Notification::RemoteError(e) => assert_eq!(
            (e.error, e.assoc_id, &e.data[..]),
            (12, 9, &[0xde, 0xad][..])
        ),
        other => panic!("{other:?}"),
    }

    // send failed (event form): flags=SENT, error, sndinfo {sid, flags, ppid(be), context, assoc}, assoc id, data
    let mut v = header(0x800d, 1, 32 + 3);
    v.extend(u32b(5)); // error
    v.extend(u16b(2)); // stream
    v.extend(u16b(0));
    v.extend(60u32.to_be_bytes());
    v.extend(u32b(0));
    v.extend(9i32.to_ne_bytes()); // sndinfo assoc
    v.extend(9i32.to_ne_bytes()); // ssf_assoc_id
    v.extend([7, 8, 9]);
    match parse_notification(&v).unwrap() {
        Notification::SendFailed(f) => {
            assert!(f.sent);
            assert_eq!((f.error, f.stream, f.ppid, f.assoc_id), (5, 2, 60, 9));
            assert_eq!(&f.data[..], &[7, 8, 9]);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn unknown_type_is_kept_raw() {
    let mut v = header(0x8009, 0, 12);
    v.extend(u32b(1));
    match parse_notification(&v).unwrap() {
        Notification::Other { kind, raw } => assert_eq!((kind, raw.len()), (0x8009, 12)),
        other => panic!("{other:?}"),
    }
}

#[test]
fn length_field_is_checked() {
    // declared longer than received
    let mut v = assoc_change(0, 1, 1, &[]);
    v[4..8].copy_from_slice(&u32b(500));
    assert!(matches!(
        parse_notification(&v),
        Err(NotifyError::BadLength { .. })
    ));
    // declared shorter than the fixed part
    let mut v = assoc_change(0, 1, 1, &[]);
    v[4..8].copy_from_slice(&u32b(10));
    assert!(matches!(
        parse_notification(&v),
        Err(NotifyError::BadLength { .. })
    ));
}

fn samples() -> Vec<Vec<u8>> {
    let mut s = vec![
        assoc_change(0, 8, 4, &[1, 2, 3]),
        paddr_change(&sockaddr_v4([127, 0, 0, 2], 1), 6),
    ];
    let mut v = header(0x8005, 0, 12);
    v.extend(9i32.to_ne_bytes());
    s.push(v);
    s
}

#[test]
fn every_truncation_is_an_error_or_a_value() {
    for full in samples() {
        for n in 0..=full.len() {
            let _ = parse_notification(&full[..n]); // must not panic
        }
        // a strictly shorter buffer than the declared length is always an error
        for n in 0..full.len() {
            assert!(
                parse_notification(&full[..n]).is_err(),
                "len {n} of {}",
                full.len()
            );
        }
    }
}

#[test]
fn garbage_never_panics() {
    let mut x = 0x2545_f491_4f6c_dd1du64;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let bases = samples();
    for round in 0..20_000 {
        let mut b = bases[round % bases.len()].clone();
        for _ in 0..(1 + next() % 6) {
            let i = (next() as usize) % b.len();
            b[i] = next() as u8;
        }
        if next() % 4 == 0 {
            b.truncate((next() as usize) % (b.len() + 1));
        }
        let _ = parse_notification(&b);
    }
    for _ in 0..5_000 {
        let n = (next() % 200) as usize;
        let b: Vec<u8> = (0..n).map(|_| next() as u8).collect();
        let _ = parse_notification(&b);
    }
}

/// Random bodies under a header of a real notification type, with a correct, short, long or random length field and
/// plausible address families sprinkled in: reaches the length checks and the embedded-address parsing, which plain random
/// bytes (almost always an unknown type) do not. A one-off run of 5.5 million such inputs, with and without overflow
/// checks, found no panic; this keeps a bounded part of it.
#[test]
fn structured_garbage_never_panics() {
    let mut x = 0x1234_5678_9abc_def1u64;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let (mut parsed, mut refused) = (0u32, 0u32);
    for round in 0..200_000u32 {
        let len = 8 + (next() % 240) as usize;
        let mut b: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        let kind = 0x8000 + (next() % 20) as u16; // SCTP_SN_TYPE_BASE + 0..20
        b[..2].copy_from_slice(&kind.to_ne_bytes());
        let declared = match next() % 4 {
            0 => len as u32,
            1 => (len as u32).saturating_sub(1 + (next() % 20) as u32),
            2 => len as u32 + (next() % 20) as u32,
            _ => next() as u32,
        };
        b[4..8].copy_from_slice(&declared.to_ne_bytes());
        if round % 2 == 0 {
            for o in (8..len - 2).step_by(2) {
                if next() % 8 == 0 {
                    let family: u16 = if next() % 2 == 0 { 2 } else { 10 }; // AF_INET, AF_INET6
                    b[o..o + 2].copy_from_slice(&family.to_ne_bytes());
                }
            }
        }
        match parse_notification(&b) {
            Ok(_) => parsed += 1,
            Err(_) => refused += 1,
        }
    }
    // both outcomes must be common, or the generator no longer exercises the parser
    assert!(parsed > 10_000 && refused > 10_000, "{parsed} / {refused}");
}
