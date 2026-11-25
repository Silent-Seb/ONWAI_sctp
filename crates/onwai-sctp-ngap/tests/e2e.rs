//! NGAP over a real SCTP association on loopback: NG Setup, transparent transport of every sample PDU, faulty PDUs,
//! stream selection, association loss. Needs the `sctp` kernel module (skips without it; fails when `CI` is set).

mod common;

use std::time::Duration;

use common::*;
use onwai_sctp_ngap::ngap::{Reaction, decode_pdu, encode_pdu};
use onwai_sctp_ngap::*;

#[tokio::test(flavor = "multi_thread")]
async fn ng_setup_o_cu_to_amf_and_back() {
    require_sctp!();
    within(async {
        let (_srv, ocu, amf) = connected(8).await;
        assert_eq!(ocu.peer().out_streams, 8);

        ocu.send_pdu(&ng_setup_request(), StreamSelect::NonUe)
            .await
            .unwrap();
        match amf.recv_pdu().await.unwrap() {
            NgapEvent::Pdu { decoded, stream } => {
                assert_eq!(
                    stream, NON_UE_STREAM,
                    "non-UE-associated signalling uses stream 0"
                );
                assert_eq!(decoded.pdu, ng_setup_request());
                assert!(decoded.issues.is_empty());
            }
            other => panic!("{other:?}"),
        }
        amf.send_pdu(&ng_setup_response(), StreamSelect::NonUe)
            .await
            .unwrap();
        match ocu.recv_pdu().await.unwrap() {
            NgapEvent::Pdu { decoded, stream } => {
                assert_eq!((stream, decoded.pdu), (0, ng_setup_response()));
            }
            other => panic!("{other:?}"),
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn every_sample_pdu_survives_the_transport_byte_for_byte() {
    require_sctp!();
    within(async {
        let (_srv, ocu, amf) = connected(8).await;
        let all = vectors();
        assert!(all.len() >= 13);
        for (name, bytes) in &all {
            ocu.send_raw(raw(bytes), StreamSelect::NonUe).await.unwrap();
            match amf.recv_pdu().await.unwrap() {
                NgapEvent::Pdu { decoded, .. } => {
                    assert_eq!(
                        &encode_pdu(&decoded.pdu).unwrap(),
                        bytes,
                        "{name}: decode -> encode must give the same octets"
                    );
                    assert!(decoded.issues.is_empty(), "{name}");
                }
                other => panic!("{name}: {other:?}"),
            }
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_faulty_pdu_is_reported_with_its_reaction_and_the_association_survives() {
    require_sctp!();
    within(async {
        let (_srv, ocu, amf) = connected(8).await;
        let good = vectors()
            .into_iter()
            .find(|(n, _)| n == "InitialUEMessage.r1")
            .unwrap()
            .1;

        ocu.send_raw(raw(&[0xff, 0xff, 0xff, 0xff, 0xff]), StreamSelect::NonUe)
            .await
            .unwrap();
        match amf.recv_pdu().await.unwrap() {
            NgapEvent::Invalid { error, raw, .. } => {
                assert_eq!(&raw[..], &[0xff; 5]);
                assert_ne!(error.reaction(), Reaction::Ignore);
                if error.reaction() == Reaction::ErrorIndication {
                    assert!(
                        error.error_indication().is_some(),
                        "the Error Indication to send is built for the caller"
                    );
                }
            }
            other => panic!("{other:?}"),
        }
        // a valid PDU cut short
        ocu.send_raw(raw(&good[..good.len() / 2]), StreamSelect::NonUe)
            .await
            .unwrap();
        assert!(matches!(
            amf.recv_pdu().await.unwrap(),
            NgapEvent::Invalid { .. }
        ));
        // and the association still works
        ocu.send_raw(raw(&good), StreamSelect::NonUe).await.unwrap();
        assert!(matches!(
            amf.recv_pdu().await.unwrap(),
            NgapEvent::Pdu { .. }
        ));
        assert!(decode_pdu(&good).is_ok());
    })
    .await;
}

/// The payload of these messages is not NGAP: only the stream they arrive on matters, and the first octet names the UE.
#[tokio::test(flavor = "multi_thread")]
async fn ue_messages_keep_one_stream_per_ue_and_non_ue_uses_stream_zero() {
    require_sctp!();
    within(async {
        let (_srv, ocu, amf) = connected(8).await;
        let mut expected = std::collections::HashMap::new();
        let mut order = Vec::new();
        for round in 0..6u8 {
            for ue in 1..=5u8 {
                ocu.send_raw(raw(&[ue, round]), StreamSelect::Ue(u64::from(ue)))
                    .await
                    .unwrap();
                expected
                    .entry(ue)
                    .or_insert_with(|| ocu.stream_for(StreamSelect::Ue(u64::from(ue))));
                order.push(ue);
            }
            ocu.send_raw(raw(&[0xee, round]), StreamSelect::NonUe)
                .await
                .unwrap();
        }
        let mut seen = std::collections::HashMap::<u8, u16>::new();
        for _ in 0..(order.len() + 6) {
            match amf.recv_pdu().await.unwrap() {
                NgapEvent::Invalid { raw, stream, .. } => {
                    if raw[0] == 0xee {
                        assert_eq!(stream, 0);
                    } else {
                        assert!(
                            (1..8).contains(&stream),
                            "UE-associated signalling must not use stream 0 here"
                        );
                        assert_eq!(
                            *seen.entry(raw[0]).or_insert(stream),
                            stream,
                            "UE {} changed stream",
                            raw[0]
                        );
                    }
                }
                other => panic!("{other:?}"),
            }
        }
        for (ue, s) in expected {
            assert_eq!(seen[&ue], s, "the sender's choice is what the receiver saw");
        }
        // an explicit stream is honoured, one that does not exist is refused
        ocu.send_raw(raw(&[1]), StreamSelect::Explicit(3))
            .await
            .unwrap();
        assert!(matches!(
            amf.recv_pdu().await.unwrap(),
            NgapEvent::Invalid { stream: 3, .. }
        ));
        assert!(
            ocu.send_raw(raw(&[1]), StreamSelect::Explicit(8))
                .await
                .is_err()
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn one_negotiated_stream_means_everything_on_stream_zero() {
    require_sctp!();
    within(async {
        let (_srv, ocu, amf) = connected(1).await;
        ocu.send_raw(raw(&[7]), StreamSelect::Ue(7)).await.unwrap();
        assert!(matches!(
            amf.recv_pdu().await.unwrap(),
            NgapEvent::Invalid { stream: 0, .. }
        ));
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn round_robin_policy_pins_and_forgets() {
    require_sctp!();
    within(async {
        let server = NgapServer::bind(
            amf_cfg()
                .streams(4)
                .stream_policy(StreamPolicy::RoundRobinPinned),
        )
        .unwrap();
        let client_cfg = ocu_cfg(&server)
            .streams(4)
            .stream_policy(StreamPolicy::RoundRobinPinned);
        let (c, s) = tokio::join!(NgapClient::connect(&client_cfg), server.accept());
        let (c, _s) = (c.unwrap(), s.unwrap());
        let first: Vec<u16> = (10..13)
            .map(|k| c.stream_for(StreamSelect::Ue(k)))
            .collect();
        assert_eq!(first, vec![1, 2, 3]);
        assert_eq!(c.stream_for(StreamSelect::Ue(10)), 1);
        c.forget_ue(10);
        assert_eq!(
            c.stream_for(StreamSelect::Ue(99)),
            1,
            "the wrap-around continues; 10 would get a new stream now"
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_foreign_ppid_is_handed_over_not_decoded() {
    require_sctp!();
    within(async {
        let server = NgapServer::bind(amf_cfg()).unwrap();
        let addrs = server.local_addrs().unwrap();
        let raw_cfg = onwai_sctp::SctpConfig::default();
        let (c, s) = tokio::join!(
            onwai_sctp::SctpAssociation::connect(&raw_cfg, &addrs),
            server.accept()
        );
        let (c, amf) = (c.unwrap(), s.unwrap());
        c.send(&onwai_sctp::OutMessage::new(1, 18, vec![1u8, 2, 3]))
            .await
            .unwrap();
        match amf.recv_pdu().await.unwrap() {
            NgapEvent::ForeignPpid { ppid, stream, data } => {
                assert_eq!((ppid, stream, &data[..]), (18, 1, &[1u8, 2, 3][..]))
            }
            other => panic!("{other:?}"),
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn loss_of_the_association_is_reported_once() {
    require_sctp!();
    within(async {
        // abort
        let (_srv, ocu, amf) = connected(8).await;
        ocu.abort_on_drop().unwrap();
        drop(ocu);
        assert!(matches!(
            amf.recv_pdu().await.unwrap(),
            NgapEvent::AssociationLost(LostCause::CommLost { .. })
        ));
        assert!(
            amf.recv_pdu().await.is_err(),
            "after the loss was reported, recv fails"
        );

        // graceful
        let (_srv, ocu, amf) = connected(8).await;
        ocu.shutdown().await.unwrap();
        let mut lost = None;
        for _ in 0..8 {
            match amf.recv_pdu().await {
                Ok(NgapEvent::AssociationLost(c)) => {
                    lost = Some(c);
                    break;
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
        assert_eq!(lost, Some(LostCause::PeerShutdown));
    })
    .await;
}

/// A client that is refused: either its connect sees the ABORT and gives up after a few tries, or it gets an association
/// that is then lost. Both are fine; what matters is that the AMF's `accept` never returns it.
async fn refused_client(cfg: &NgapConfig) {
    let cfg = cfg.clone().retry(
        onwai_sctp::Backoff::fixed(Duration::from_millis(30))
            .jitter(0.0)
            .max_attempts(3),
    );
    if let Ok(c) = NgapClient::connect(&cfg).await {
        loop {
            match c.recv_pdu().await {
                Ok(NgapEvent::AssociationLost(_)) | Err(_) => break,
                Ok(_) => {}
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn peers_outside_the_allow_list_never_reach_the_application() {
    require_sctp!();
    within(async {
        let server = std::sync::Arc::new(
            NgapServer::bind(amf_cfg().peer_allow_list(["10.0.0.0/8".parse().unwrap()])).unwrap(),
        );
        let cfg = ocu_cfg(&server);
        // the AMF keeps accepting; every peer outside 10.0.0.0/8 is aborted inside accept()
        let acceptor = tokio::spawn({
            let server = server.clone();
            async move { server.accept().await.map(|_| ()) }
        });
        refused_client(&cfg).await;
        assert!(
            !acceptor.is_finished(),
            "a refused peer must not be returned by accept()"
        );
        assert_eq!(server.active_associations(), 0);
        acceptor.abort();
        let _ = acceptor.await;

        // widen the list at run time
        server.set_allow_list(vec!["127.0.0.0/8".parse().unwrap()]);
        let (c, s) = tokio::join!(NgapClient::connect(&cfg), server.accept());
        let (_c, _s) = (c.unwrap(), s.unwrap());
        assert_eq!(server.active_associations(), 1);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_association_limit_is_enforced_and_freed_again() {
    require_sctp!();
    within(async {
        let server = std::sync::Arc::new(NgapServer::bind(amf_cfg().max_associations(1)).unwrap());
        let cfg = ocu_cfg(&server);
        let (c1, s1) = tokio::join!(NgapClient::connect(&cfg), server.accept());
        let (_c1, s1) = (c1.unwrap(), s1.unwrap());
        assert_eq!(server.active_associations(), 1);

        let acceptor = tokio::spawn({
            let server = server.clone();
            async move { server.accept().await.map(|_| ()) }
        });
        refused_client(&cfg).await; // the second peer is refused
        assert!(!acceptor.is_finished());
        assert_eq!(server.associations().len(), 1);
        acceptor.abort();
        let _ = acceptor.await;

        drop(s1); // frees the slot
        assert_eq!(server.active_associations(), 0);
        let (c3, s3) = tokio::join!(NgapClient::connect(&cfg), server.accept());
        let (_c3, _s3) = (c3.unwrap(), s3.unwrap());
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn tnla_metadata_is_stored_and_server_can_close_an_association() {
    require_sctp!();
    within(async {
        let (server, ocu, amf) = connected(8).await;
        assert_eq!(amf.tnla(), TnlaInfo::default());
        amf.set_tnla(TnlaInfo {
            usage: TnlaUsage::Ue,
            weight: 200,
        });
        assert_eq!(
            amf.tnla(),
            TnlaInfo {
                usage: TnlaUsage::Ue,
                weight: 200
            }
        );
        assert_eq!(server.associations().len(), 1);
        assert!(server.close_association(amf.peer().assoc_id).await.unwrap());
        assert!(!server.close_association(12345).await.unwrap());
        // the O-CU sees the peer's shutdown
        let mut lost = false;
        for _ in 0..8 {
            if matches!(ocu.recv_pdu().await, Ok(NgapEvent::AssociationLost(_))) {
                lost = true;
                break;
            }
        }
        assert!(lost);
    })
    .await;
}
