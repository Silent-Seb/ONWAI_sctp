//! The async API against the real kernel on loopback. Needs the `sctp` module (skips without it; fails when `CI` is set).

mod common;

use std::os::fd::AsFd;
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::*;
use onwai_sctp::*;
use sctp_sys::sys;
use sctp_sys::*;

#[tokio::test(flavor = "multi_thread")]
async fn echo_with_ppid_stream_and_notifications() {
    require_sctp!();
    within(async {
        let cfg = SctpConfig::builder()
            .local([lo()])
            .init(InitParams::default().streams(8, 8))
            .build()
            .unwrap();
        let (_l, c, s, info) = pair(&cfg, &cfg).await;
        assert_eq!((c.out_streams(), c.in_streams()), (8, 8));
        assert_eq!(info.out_streams, 8);
        assert!(info.primary.ip().is_loopback());

        c.send(&OutMessage::new(2, 60, Bytes::from_static(b"hello")))
            .await
            .unwrap();
        let mut notes = Vec::new();
        let m = next_message(&s, &mut notes).await;
        assert_eq!(
            (m.stream, m.ppid, &m.data[..], m.unordered),
            (2, 60, &b"hello"[..], false)
        );
        assert_eq!(m.assoc_id, s.assoc_id());
        let up = notes.iter().find_map(|n| match n {
            Notification::AssocChange(a) if a.state == AssocState::CommUp => Some(a.clone()),
            _ => None,
        });
        let up =
            up.expect("COMM_UP before the first message (events are inherited from the listener)");
        assert_eq!((up.out_streams, up.in_streams), (8, 8));

        s.send(&OutMessage::new(m.stream, m.ppid, m.data.clone()))
            .await
            .unwrap();
        let echoed = next_message(&c, &mut Vec::new()).await;
        assert_eq!(
            (echoed.stream, echoed.ppid, &echoed.data[..]),
            (2, 60, &b"hello"[..])
        );
    })
    .await;
}

/// The kernel carries the PPID as an opaque word; we must hand it over in network order and read it back the same way.
#[tokio::test(flavor = "multi_thread")]
async fn ppid_byte_order_against_a_raw_peer() {
    require_sctp!();
    within(async {
        let l = SctpListener::bind(&cfg_local()).unwrap();
        let addr = l.local_addrs().unwrap()[0];

        // raw client built straight from sctp-sys, PPID written by hand in network order
        let raw = sys::socket(sys::Family::V4).unwrap();
        sys::setsockopt(raw.as_fd(), SOL_SCTP, SCTP_RECVRCVINFO, &1i32).unwrap();
        let _ = sys::connectx(raw.as_fd(), &[addr]);
        let (srv, _) = l.accept().await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let info = SctpSndinfo {
            snd_sid: 1,
            snd_ppid: 60u32.to_be(),
            ..Default::default()
        };
        sys::sendmsg(raw.as_fd(), b"raw->wrapper", Some(&info), 0).unwrap();
        let m = next_message(&srv, &mut Vec::new()).await;
        assert_eq!(
            (m.stream, m.ppid),
            (1, 60),
            "wrapper must convert a network-order 60 to host order"
        );

        // and the other way round
        srv.send(&OutMessage::new(1, 60, Bytes::from_static(b"wrapper->raw")))
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let r = loop {
            sys::poll(raw.as_fd(), libc_pollin(), 5000).unwrap();
            let r = sys::recvmsg(raw.as_fd(), &mut buf, 0).unwrap();
            if !r.is_notification() {
                break r;
            }
        };
        assert_eq!(&buf[..r.len], b"wrapper->raw");
        assert_eq!(
            r.rcvinfo.unwrap().rcv_ppid,
            60u32.to_be(),
            "wrapper must put 60 on the wire in network order"
        );
    })
    .await;
}

fn libc_pollin() -> i16 {
    1 // POLLIN
}

#[tokio::test(flavor = "multi_thread")]
async fn ordering_is_kept_per_stream() {
    require_sctp!();
    within(async {
        let cfg = SctpConfig::builder()
            .local([lo()])
            .init(InitParams::default().streams(8, 8))
            .build()
            .unwrap();
        let (_l, c, s, _) = pair(&cfg, &cfg).await;
        let sender = tokio::spawn(async move {
            for i in 0..200u32 {
                let stream = (i % 4) as u16;
                c.send(&OutMessage::new(stream, 60, i.to_be_bytes().to_vec()))
                    .await
                    .unwrap();
            }
            c
        });
        let mut last = [None::<u32>; 4];
        let mut notes = Vec::new();
        for _ in 0..200 {
            let m = next_message(&s, &mut notes).await;
            let n = u32::from_be_bytes(m.data[..4].try_into().unwrap());
            assert_eq!(n % 4, u32::from(m.stream), "message went to its stream");
            if let Some(prev) = last[m.stream as usize] {
                assert!(
                    n > prev,
                    "stream {} went backwards: {prev} then {n}",
                    m.stream
                );
            }
            last[m.stream as usize] = Some(n);
        }
        let _c = sender.await.unwrap();
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn unordered_flag_round_trips() {
    require_sctp!();
    within(async {
        let (_l, c, s, _) = pair(&cfg_local(), &SctpConfig::default()).await;
        c.send(&OutMessage::new(1, 60, Bytes::from_static(b"u")).unordered(true))
            .await
            .unwrap();
        let m = next_message(&s, &mut Vec::new()).await;
        assert!(m.unordered);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn larger_messages_arrive_whole_up_to_the_send_buffer() {
    require_sctp!();
    within(async {
        // SCTP refuses a message larger than the send buffer, and SO_SNDBUF is capped by net.core.wmem_max, so the
        // largest message is whatever the kernel really granted (reported by `applied_options`)
        let cfg = SctpConfig::builder()
            .local([lo()])
            .max_message_len(8 << 20)
            .send_buffer(Some(1 << 22))
            .recv_buffer(Some(1 << 22))
            .build()
            .unwrap();
        let (_l, c, s, _) = pair(&cfg, &cfg).await;
        let granted = c.applied_options().unwrap().send_buffer;
        assert!(granted >= 200_000, "{granted}");
        let data: Vec<u8> = (0..(granted / 2) as u32).map(|i| (i % 251) as u8).collect();
        c.send(&OutMessage::new(1, 60, data.clone())).await.unwrap();
        let m = next_message(&s, &mut Vec::new()).await;
        assert_eq!(m.data.len(), data.len());
        assert_eq!(&m.data[..], &data[..]);

        let err = c
            .send(&OutMessage::new(1, 60, vec![0u8; granted + 1000]))
            .await
            .unwrap_err();
        assert!(
            matches!(err, Error::MessageTooLarge { limit, .. } if limit == granted),
            "{err:?}"
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn oversize_message_is_reported_and_the_next_one_still_arrives() {
    require_sctp!();
    within(async {
        let small = SctpConfig::builder()
            .local([lo()])
            .max_message_len(1000)
            .build()
            .unwrap();
        let (_l, c, s, _) = pair(&small, &SctpConfig::default()).await;
        c.send(&OutMessage::new(1, 60, vec![7u8; 5000]))
            .await
            .unwrap();
        c.send(&OutMessage::new(1, 60, vec![9u8; 10]))
            .await
            .unwrap();
        loop {
            match s.recv().await {
                Err(Error::MessageTooLarge { len, limit }) => {
                    assert_eq!((len, limit), (5000, 1000));
                    break;
                }
                Ok(Event::Notification(_)) => {}
                other => panic!("{other:?}"),
            }
        }
        let m = next_message(&s, &mut Vec::new()).await;
        assert_eq!(
            &m.data[..],
            &[9u8; 10][..],
            "stream stayed in sync after discarding"
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn send_checks_are_made_before_the_kernel() {
    require_sctp!();
    within(async {
        let cfg = SctpConfig::builder()
            .local([lo()])
            .init(InitParams::default().streams(4, 4))
            .max_message_len(100)
            .build()
            .unwrap();
        let (_l, c, _s, _) = pair(&cfg, &cfg).await;
        assert!(matches!(
            c.send(&OutMessage::new(0, 60, Bytes::new())).await,
            Err(Error::InvalidMessage(_))
        ));
        assert!(matches!(
            c.send(&OutMessage::new(0, 60, vec![0u8; 101])).await,
            Err(Error::MessageTooLarge {
                len: 101,
                limit: 100
            })
        ));
        assert!(matches!(
            c.send(&OutMessage::new(4, 60, vec![0u8; 1])).await,
            Err(Error::InvalidStream {
                stream: 4,
                streams: 4
            })
        ));
        c.send(&OutMessage::new(3, 60, vec![0u8; 1])).await.unwrap();
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn negotiated_streams_are_the_minimum() {
    require_sctp!();
    within(async {
        let server = SctpConfig::builder()
            .local([lo()])
            .init(InitParams::default().streams(4, 4))
            .build()
            .unwrap();
        let client = SctpConfig::builder()
            .init(InitParams::default().streams(8, 8))
            .build()
            .unwrap();
        let (_l, c, s, _) = pair(&server, &client).await;
        assert_eq!((c.out_streams(), c.in_streams()), (4, 4));
        assert_eq!((s.out_streams(), s.in_streams()), (4, 4));
        assert!(matches!(
            c.send(&OutMessage::new(5, 60, vec![1u8])).await,
            Err(Error::InvalidStream { .. })
        ));
        let st = c.status().unwrap();
        assert_eq!(st.state, LocalState::Established);
        assert_eq!((st.out_streams, st.in_streams), (4, 4));
        assert!(st.fragmentation_point > 0 && st.primary.is_some());
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn accepted_associations_inherit_the_listener_options() {
    require_sctp!();
    within(async {
        let cfg = SctpConfig::builder()
            .local([lo()])
            .rto(
                Rto::default()
                    .initial(Duration::from_millis(500))
                    .min(Duration::from_millis(200))
                    .max(Duration::from_secs(4)),
            )
            .path_max_retrans(3)
            .heartbeat(Duration::from_secs(5))
            .nodelay(false)
            .build()
            .unwrap();
        let (l, _c, s, _) = pair(&cfg, &SctpConfig::default()).await;
        let o = s.applied_options().unwrap();
        assert_eq!(o.rto_initial, Duration::from_millis(500));
        assert_eq!(o.path_max_retrans, 3);
        assert!(!o.nodelay);
        assert!(o.recv_rcvinfo);
        drop(l);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn multi_homing_listener_and_client() {
    require_sctp!();
    within(async {
        let server = SctpConfig::builder()
            .local([
                "127.0.0.1:0".parse().unwrap(),
                "127.0.0.2:0".parse().unwrap(),
            ])
            .build()
            .unwrap();
        let l = SctpListener::bind(&server).unwrap();
        let addrs = l.local_addrs().unwrap();
        assert_eq!(addrs.len(), 2);
        assert_eq!(addrs[0].port(), addrs[1].port());
        let client_cfg = SctpConfig::default();
        let (c, s) = tokio::join!(SctpAssociation::connect(&client_cfg, &addrs), l.accept());
        let (c, (s, info)) = (c.unwrap(), s.unwrap());
        let mut peers = c.peer_addrs().unwrap();
        peers.sort();
        let mut want = addrs.clone();
        want.sort();
        assert_eq!(peers, want, "client learns both listener addresses");
        assert!(!info.addrs.is_empty());
        assert!(!c.local_addrs().unwrap().is_empty());
        drop(s);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn fifty_associations_on_one_listener() {
    require_sctp!();
    within(async {
        let l = std::sync::Arc::new(SctpListener::bind(&cfg_local()).unwrap());
        let addrs = l.local_addrs().unwrap();
        let acceptor = {
            let l = l.clone();
            tokio::spawn(async move {
                for _ in 0..50 {
                    let (a, _) = l.accept().await.unwrap();
                    tokio::spawn(async move {
                        loop {
                            match a.recv().await {
                                Ok(Event::Message(m)) => a
                                    .send(&OutMessage::new(m.stream, m.ppid, m.data))
                                    .await
                                    .unwrap(),
                                Ok(_) => {}
                                Err(_) => break,
                            }
                        }
                    });
                }
            })
        };
        let mut clients = Vec::new();
        for i in 0..50u8 {
            let addrs = addrs.clone();
            clients.push(tokio::spawn(async move {
                let c = SctpAssociation::connect(&SctpConfig::default(), &addrs)
                    .await
                    .unwrap();
                c.send(&OutMessage::new(1, 60, vec![i; 8])).await.unwrap();
                let m = next_message(&c, &mut Vec::new()).await;
                assert_eq!(&m.data[..], &[i; 8]);
            }));
        }
        for c in clients {
            c.await.unwrap();
        }
        acceptor.await.unwrap();
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn graceful_shutdown_is_seen_by_the_peer() {
    require_sctp!();
    within(async {
        let (_l, c, s, _) = pair(&cfg_local(), &SctpConfig::default()).await;
        c.send(&OutMessage::new(1, 60, vec![1u8; 4])).await.unwrap();
        c.shutdown().await.unwrap();
        // data sent before the shutdown is still delivered, then the shutdown is announced, then the end
        let mut notes = Vec::new();
        let m = next_message(&s, &mut notes).await;
        assert_eq!(&m.data[..], &[1u8; 4]);
        let mut saw_shutdown = notes
            .iter()
            .any(|n| matches!(n, Notification::Shutdown { .. }));
        loop {
            match s.recv().await {
                Ok(Event::Notification(Notification::Shutdown { .. })) => saw_shutdown = true,
                Ok(Event::Notification(_)) => {}
                Ok(other) => panic!("{other:?}"),
                Err(e) => {
                    assert!(e.is_closed(), "{e}");
                    break;
                }
            }
        }
        assert!(saw_shutdown, "SCTP_SHUTDOWN_EVENT expected");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn abort_is_seen_as_comm_lost() {
    require_sctp!();
    within(async {
        let (_l, c, s, _) = pair(&cfg_local(), &SctpConfig::default()).await;
        c.abort();
        let mut lost = false;
        loop {
            match s.recv().await {
                Ok(Event::Notification(Notification::AssocChange(a)))
                    if a.state == AssocState::CommLost =>
                {
                    lost = true
                }
                Ok(_) => {}
                Err(e) => {
                    assert!(e.is_closed(), "{e}");
                    break;
                }
            }
        }
        assert!(lost, "COMM_LOST expected after ABORT");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn connecting_to_a_closed_port_fails_fast() {
    require_sctp!();
    within(async {
        // grab a free port, then close it again
        let port = {
            let l = SctpListener::bind(&cfg_local()).unwrap();
            l.local_addrs().unwrap()[0].port()
        };
        let cfg = SctpConfig::builder()
            .connect_timeout(Duration::from_secs(10))
            .build()
            .unwrap();
        let t = Instant::now();
        let r =
            SctpAssociation::connect(&cfg, &[format!("127.0.0.1:{port}").parse().unwrap()]).await;
        assert!(matches!(r, Err(Error::Io(_))), "{r:?}");
        assert!(
            t.elapsed() < Duration::from_secs(5),
            "an ABORT from the peer must not wait for the timeout"
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_arguments_are_refused() {
    require_sctp!();
    let cfg = SctpConfig::default();
    assert!(matches!(
        SctpAssociation::connect(&cfg, &[]).await,
        Err(Error::Config(ConfigError::NoPeerAddress))
    ));
    assert!(matches!(
        SctpAssociation::connect(
            &cfg,
            &["10.0.0.1:1".parse().unwrap(), "[::1]:1".parse().unwrap()]
        )
        .await,
        Err(Error::Config(ConfigError::MixedFamilies))
    ));
    assert!(matches!(
        SctpListener::bind(&cfg),
        Err(Error::Config(ConfigError::NoLocalAddress))
    ));
}

/// `recv` may be dropped at any await point without losing data: the message arrives in pieces (small receive buffer),
/// the reader is cancelled over and over, and the whole message must still come out intact.
#[tokio::test(flavor = "multi_thread")]
async fn recv_is_cancel_safe() {
    require_sctp!();
    within(async {
        let rx_cfg = SctpConfig::builder()
            .local([lo()])
            .recv_buffer(Some(8192))
            .max_message_len(1 << 20)
            .build()
            .unwrap();
        let tx_cfg = SctpConfig::builder()
            .max_message_len(1 << 20)
            .send_buffer(Some(1 << 21))
            .build()
            .unwrap();
        let (_l, c, s, _) = pair(&rx_cfg, &tx_cfg).await;
        let data: Vec<u8> = (0..150_000u32)
            .map(|i| (i.wrapping_mul(31) % 256) as u8)
            .collect();
        let expected = data.clone();
        let sender = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            c.send(&OutMessage::new(1, 60, data)).await.unwrap();
            c
        });
        let mut cancelled = 0u32;
        let got = loop {
            match tokio::time::timeout(Duration::from_micros(200), s.recv()).await {
                Ok(Ok(Event::Message(m))) => break m,
                Ok(Ok(_)) => {}
                Ok(Err(e)) => panic!("{e}"),
                Err(_elapsed) => cancelled += 1,
            }
            tokio::task::yield_now().await;
        };
        assert_eq!(got.data.len(), expected.len());
        assert_eq!(&got.data[..], &expected[..]);
        assert!(
            cancelled > 0,
            "the reader was never cancelled; the test proves nothing"
        );
        let _c = sender.await.unwrap();
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn send_waits_when_the_peer_does_not_read() {
    require_sctp!();
    within(async {
        let rx_cfg = SctpConfig::builder()
            .local([lo()])
            .recv_buffer(Some(8192))
            .build()
            .unwrap();
        let tx_cfg = SctpConfig::builder()
            .send_buffer(Some(8192))
            .build()
            .unwrap();
        let (_l, c, s, _) = pair(&rx_cfg, &tx_cfg).await;
        let mut sent = 0usize;
        let mut blocked = false;
        for _ in 0..20_000 {
            match tokio::time::timeout(
                Duration::from_millis(100),
                c.send(&OutMessage::new(1, 60, vec![0xabu8; 1024])),
            )
            .await
            {
                Ok(r) => {
                    r.unwrap();
                    sent += 1;
                }
                Err(_) => {
                    blocked = true;
                    break;
                }
            }
        }
        assert!(blocked, "send never had to wait (sent {sent})");
        assert!(sent > 0);
        // the reader drains; every fully sent message arrives
        let mut got = 0usize;
        let mut notes = Vec::new();
        while got < sent {
            next_message(&s, &mut notes).await;
            got += 1;
        }
        assert_eq!(got, sent);
    })
    .await;
}

/// Everything the peer's `recv` reports until the association is over.
async fn notifications_until_closed(a: &SctpAssociation) -> Vec<Notification> {
    let mut notes = Vec::new();
    loop {
        match a.recv().await {
            Ok(Event::Notification(n)) => notes.push(n),
            Ok(Event::Message(_)) => {}
            Ok(other) => panic!("{other:?}"),
            Err(e) if e.is_closed() => return notes,
            Err(e) => panic!("{e}"),
        }
    }
}

fn comm_lost(notes: &[Notification]) -> bool {
    notes
        .iter()
        .any(|n| matches!(n, Notification::AssocChange(a) if a.state == AssocState::CommLost))
}

/// Pins what `SctpAssociation`'s docs say about closing with user data still unread (the kernel's rule for
/// `close(2)`): dropping the handle aborts, `shutdown()` stays graceful.
#[tokio::test(flavor = "multi_thread")]
async fn dropping_with_unread_data_aborts_but_shutdown_stays_graceful() {
    require_sctp!();
    within(async {
        // dropped with a message nobody read: the peer sees the association lost
        let (_l, c, s, _) = pair(&cfg_local(), &cfg_local()).await;
        c.send(&OutMessage::new(0, 60, Bytes::from_static(b"unread")))
            .await
            .unwrap();
        // loopback delivery is immediate; give the kernel time to queue it on the server's socket
        tokio::time::sleep(Duration::from_millis(300)).await;
        drop(s);
        assert!(comm_lost(&notifications_until_closed(&c).await));

        // the same situation closed with shutdown(): no loss reported
        let (_l, c, s, _) = pair(&cfg_local(), &cfg_local()).await;
        c.send(&OutMessage::new(0, 60, Bytes::from_static(b"unread")))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        s.shutdown().await.unwrap();
        drop(s);
        let notes = notifications_until_closed(&c).await;
        assert!(!comm_lost(&notes), "{notes:?}");
        assert!(
            notes
                .iter()
                .any(|n| matches!(n, Notification::Shutdown { .. })),
            "{notes:?}"
        );
    })
    .await;
}
