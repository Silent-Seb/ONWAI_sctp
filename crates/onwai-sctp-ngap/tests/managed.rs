//! The supervised O-CU client: connect, report `Up { generation }`, notice loss, reconnect, follow changed peers.
//! Needs the `sctp` kernel module (skips without it; fails when `CI` is set).

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use common::*;
use onwai_sctp::Backoff;
use onwai_sctp_ngap::*;
use tokio::sync::mpsc::Receiver;

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn fast_retry() -> Backoff {
    Backoff::exponential(ms(20), ms(100)).jitter(0.0)
}

/// Skip events until `pred` matches; fail after 10 s listing what was skipped.
async fn next(
    rx: &mut Receiver<ClientEvent>,
    what: &str,
    pred: impl Fn(&ClientEvent) -> bool,
) -> ClientEvent {
    let mut skipped = Vec::new();
    loop {
        match tokio::time::timeout(Duration::from_secs(10), rx.recv()).await {
            Ok(Some(ev)) if pred(&ev) => return ev,
            Ok(Some(ev)) => skipped.push(format!("{ev:?}")),
            Ok(None) => panic!("channel closed while waiting for {what}; skipped: {skipped:#?}"),
            Err(_) => panic!("timed out waiting for {what}; skipped: {skipped:#?}"),
        }
    }
}

async fn free_port() -> u16 {
    let s = NgapServer::bind(amf_cfg()).unwrap();
    s.local_addrs().unwrap()[0].port()
}

fn addr(port: u16) -> SocketAddr {
    format!("127.0.0.1:{port}").parse().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn connects_when_the_amf_appears_and_every_up_has_a_generation() {
    require_sctp!();
    within(async {
        let port = free_port().await;
        let (client, mut rx) =
            ManagedClient::spawn(NgapConfig::o_cu().peers([addr(port)]).retry(fast_retry()))
                .unwrap();
        // the AMF is not there yet: failures are reported, sending says so
        next(&mut rx, "a failed attempt", |e| {
            matches!(e, ClientEvent::ConnectFailed { .. })
        })
        .await;
        assert!(matches!(
            client
                .send_pdu(&ng_setup_request(), StreamSelect::NonUe)
                .await,
            Err(NgapError::NotConnected)
        ));
        assert_eq!(client.generation(), 0);

        let server = NgapServer::bind(NgapConfig::amf().local([addr(port)])).unwrap();
        let amf = tokio::spawn(async move { (server.accept().await.unwrap(), server) });
        match next(&mut rx, "Up", |e| matches!(e, ClientEvent::Up { .. })).await {
            ClientEvent::Up { generation, peer } => {
                assert_eq!((generation, peer.primary.port()), (1, port))
            }
            _ => unreachable!(),
        }
        let (amf, _server) = amf.await.unwrap();

        // NG Setup goes out, the answer comes back as an event
        client
            .send_pdu(&ng_setup_request(), StreamSelect::NonUe)
            .await
            .unwrap();
        assert!(matches!(
            amf.recv_pdu().await.unwrap(),
            NgapEvent::Pdu { .. }
        ));
        amf.send_pdu(&ng_setup_response(), StreamSelect::NonUe)
            .await
            .unwrap();
        match next(&mut rx, "the response", |e| {
            matches!(e, ClientEvent::Pdu { .. })
        })
        .await
        {
            ClientEvent::Pdu { decoded, stream } => {
                assert_eq!((decoded.pdu, stream), (ng_setup_response(), 0))
            }
            _ => unreachable!(),
        }
        assert_eq!(client.generation(), 1);
        client.close();
        next(&mut rx, "Closed", |e| matches!(e, ClientEvent::Closed)).await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lost_association_is_followed_by_a_new_generation() {
    require_sctp!();
    within(async {
        let server = NgapServer::bind(amf_cfg()).unwrap();
        let (client, mut rx) = ManagedClient::spawn(ocu_cfg(&server).retry(fast_retry())).unwrap();
        let first = server.accept().await.unwrap();
        next(&mut rx, "Up 1", |e| {
            matches!(e, ClientEvent::Up { generation: 1, .. })
        })
        .await;

        first.abort_on_drop().unwrap();
        drop(first);
        match next(&mut rx, "Down 1", |e| matches!(e, ClientEvent::Down { .. })).await {
            ClientEvent::Down { generation, cause } => {
                assert_eq!(generation, 1);
                assert!(
                    matches!(cause, LostCause::CommLost { .. } | LostCause::Closed),
                    "{cause:?}"
                );
            }
            _ => unreachable!(),
        }
        let second = server.accept().await.unwrap();
        next(&mut rx, "Up 2", |e| {
            matches!(e, ClientEvent::Up { generation: 2, .. })
        })
        .await;
        assert_eq!(client.generation(), 2);

        // the new association works, and the NF is expected to run NG Setup again on it
        client
            .send_pdu(&ng_setup_request(), StreamSelect::NonUe)
            .await
            .unwrap();
        assert!(matches!(
            second.recv_pdu().await.unwrap(),
            NgapEvent::Pdu { .. }
        ));
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn update_peers_reconnects_only_when_the_address_set_changes() {
    require_sctp!();
    within(async {
        let a = NgapServer::bind(amf_cfg()).unwrap();
        let b = NgapServer::bind(amf_cfg()).unwrap();
        let (pa, pb) = (a.local_addrs().unwrap(), b.local_addrs().unwrap());
        let (client, mut rx) =
            ManagedClient::spawn(NgapConfig::o_cu().peers(pa.clone()).retry(fast_retry())).unwrap();
        let _on_a = a.accept().await.unwrap();
        next(&mut rx, "Up 1", |e| {
            matches!(e, ClientEvent::Up { generation: 1, .. })
        })
        .await;

        // same set (even reordered / repeated): nothing happens
        client
            .update_peers(pa.iter().chain(pa.iter()).copied().collect())
            .unwrap();
        assert!(
            tokio::time::timeout(ms(400), rx.recv()).await.is_err(),
            "no event expected for an unchanged set"
        );
        assert_eq!(client.generation(), 1);

        // a different AMF
        client.update_peers(pb.clone()).unwrap();
        match next(&mut rx, "Down 1", |e| matches!(e, ClientEvent::Down { .. })).await {
            ClientEvent::Down { generation, cause } => {
                assert_eq!((generation, cause), (1, LostCause::Local))
            }
            _ => unreachable!(),
        }
        let _on_b = b.accept().await.unwrap();
        match next(&mut rx, "Up 2", |e| matches!(e, ClientEvent::Up { .. })).await {
            ClientEvent::Up { generation, peer } => {
                assert_eq!((generation, peer.primary.port()), (2, pb[0].port()))
            }
            _ => unreachable!(),
        }
        assert!(client.update_peers(vec![]).is_err());
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn close_ends_the_association_and_the_task() {
    require_sctp!();
    within(async {
        let server = NgapServer::bind(amf_cfg()).unwrap();
        let (client, mut rx) = ManagedClient::spawn(ocu_cfg(&server).retry(fast_retry())).unwrap();
        let amf = server.accept().await.unwrap();
        next(&mut rx, "Up", |e| matches!(e, ClientEvent::Up { .. })).await;
        client.close();
        match next(&mut rx, "Down", |e| matches!(e, ClientEvent::Down { .. })).await {
            ClientEvent::Down { cause, .. } => assert_eq!(cause, LostCause::Local),
            _ => unreachable!(),
        }
        next(&mut rx, "Closed", |e| matches!(e, ClientEvent::Closed)).await;
        assert!(rx.recv().await.is_none(), "no events after Closed");
        assert!(client.current().is_none());
        assert!(matches!(
            client.send_raw(raw(&[1]), StreamSelect::NonUe).await,
            Err(NgapError::NotConnected)
        ));
        // the AMF saw a graceful shutdown
        let mut lost = false;
        for _ in 0..8 {
            if matches!(
                amf.recv_pdu().await,
                Ok(NgapEvent::AssociationLost(LostCause::PeerShutdown))
            ) {
                lost = true;
                break;
            }
        }
        assert!(lost);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_retry_schedule_can_run_out() {
    require_sctp!();
    within(async {
        let port = free_port().await;
        let cfg = NgapConfig::o_cu().peers([addr(port)]).retry(
            Backoff::exponential(ms(10), ms(40))
                .jitter(0.0)
                .max_attempts(3),
        );
        let (_client, mut rx) = ManagedClient::spawn(cfg).unwrap();
        let mut failures = 0;
        loop {
            match next(&mut rx, "failure or give-up", |e| {
                matches!(
                    e,
                    ClientEvent::ConnectFailed { .. } | ClientEvent::GaveUp { .. }
                )
            })
            .await
            {
                ClientEvent::ConnectFailed { .. } => failures += 1,
                ClientEvent::GaveUp { error } => {
                    assert!(error.contains("3 attempt"), "{error}");
                    break;
                }
                _ => unreachable!(),
            }
        }
        assert_eq!(failures, 3);
        next(&mut rx, "Closed", |e| matches!(e, ClientEvent::Closed)).await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn dropping_the_last_handle_closes_the_client() {
    require_sctp!();
    within(async {
        let server = NgapServer::bind(amf_cfg()).unwrap();
        let (client, mut rx) = ManagedClient::spawn(ocu_cfg(&server).retry(fast_retry())).unwrap();
        let _amf = server.accept().await.unwrap();
        next(&mut rx, "Up", |e| matches!(e, ClientEvent::Up { .. })).await;
        drop(client);
        next(&mut rx, "Closed", |e| matches!(e, ClientEvent::Closed)).await;
    })
    .await;
}

#[test]
fn spawn_validates_the_configuration() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        assert!(
            ManagedClient::spawn(NgapConfig::o_cu()).is_err(),
            "no peers"
        );
        assert!(ManagedClient::spawn(NgapConfig::o_cu().peers([addr(1)]).streams(0)).is_err());
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_client_backs_off_instead_of_reconnecting_at_full_speed() {
    require_sctp!();
    // the AMF accepts every association and aborts it at once (the peer is outside the allow-list)
    let server = std::sync::Arc::new(
        NgapServer::bind(amf_cfg().peer_allow_list(["10.0.0.0/8".parse().unwrap()])).unwrap(),
    );
    let acceptor = tokio::spawn({
        let server = server.clone();
        async move {
            loop {
                let _ = server.accept().await;
            }
        }
    });
    let (client, mut rx) = ManagedClient::spawn(ocu_cfg(&server)).unwrap(); // default back-off: 100 ms, doubling
    let mut ups = 0;
    let end = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    while let Ok(Some(ev)) = tokio::time::timeout_at(end, rx.recv()).await {
        if matches!(ev, ClientEvent::Up { .. }) {
            ups += 1;
        }
    }
    // 100 + 200 + 400 + 800 + 1600 ms: about six tries in three seconds, where the old behaviour made over thirty
    assert!(
        (2..=10).contains(&ups),
        "{ups} Up events in 3 s: the back-off must grow while the association keeps being lost"
    );
    client.close();
    acceptor.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_keeps_being_refused_gives_up_when_attempts_run_out() {
    require_sctp!();
    let server = std::sync::Arc::new(
        NgapServer::bind(amf_cfg().peer_allow_list(["10.0.0.0/8".parse().unwrap()])).unwrap(),
    );
    let acceptor = tokio::spawn({
        let server = server.clone();
        async move {
            loop {
                let _ = server.accept().await;
            }
        }
    });
    let cfg = ocu_cfg(&server).retry(
        Backoff::exponential(ms(10), ms(40))
            .jitter(0.0)
            .max_attempts(4),
    );
    let (_client, mut rx) = ManagedClient::spawn(cfg).unwrap();
    within(async {
        loop {
            match rx.recv().await {
                Some(ClientEvent::GaveUp { .. }) => break,
                Some(_) => {}
                None => panic!("the client ended without GaveUp"),
            }
        }
    })
    .await;
    acceptor.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unusable_peer_list_is_refused_and_the_association_stays_up() {
    require_sctp!();
    within(async {
        // refused when the client is started
        let bad = |peers: &[&str]| -> Vec<SocketAddr> {
            peers.iter().map(|p| p.parse().unwrap()).collect()
        };
        assert!(matches!(
            ManagedClient::spawn(NgapConfig::o_cu().peers(bad(&["10.0.0.1:38412", "[::1]:38412"]))),
            Err(NgapError::Config(_))
        ));

        let a = NgapServer::bind(amf_cfg()).unwrap();
        let b = NgapServer::bind(amf_cfg()).unwrap();
        let (pa, pb) = (a.local_addrs().unwrap(), b.local_addrs().unwrap());
        let (client, mut rx) =
            ManagedClient::spawn(NgapConfig::o_cu().peers(pa).retry(fast_retry())).unwrap();
        let _on_a = a.accept().await.unwrap();
        next(&mut rx, "Up 1", |e| {
            matches!(e, ClientEvent::Up { generation: 1, .. })
        })
        .await;

        // mixed families, different ports, an empty list: all refused with an error ...
        for list in [
            bad(&["127.0.0.1:38412", "[::1]:38412"]),
            bad(&["127.0.0.1:38412", "127.0.0.2:38413"]),
            vec![],
        ] {
            assert!(
                matches!(client.update_peers(list.clone()), Err(NgapError::Config(_))),
                "{list:?}"
            );
        }
        // ... and nothing happened: no Down, no new generation, the association is still there
        assert!(
            tokio::time::timeout(ms(400), rx.recv()).await.is_err(),
            "a refused update must not disturb the association"
        );
        assert_eq!(client.generation(), 1);
        assert!(client.current().is_some());

        // a valid update still works afterwards
        client.update_peers(pb).unwrap();
        next(&mut rx, "Down 1", |e| matches!(e, ClientEvent::Down { .. })).await;
        let _on_b = b.accept().await.unwrap();
        next(&mut rx, "Up 2", |e| {
            matches!(e, ClientEvent::Up { generation: 2, .. })
        })
        .await;
    })
    .await;
}
