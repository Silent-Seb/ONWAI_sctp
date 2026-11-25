//! The O-CU (CU-CP) side of N2: connect to the AMF, send NG Setup Request on every `Up`, print what comes back.
//!
//! `cargo run -p onwai-sctp-ngap --example ocu_client [amf-addr ...]`   (default 127.0.0.1:38412). Start `amf_server`
//! first or later: the client keeps trying. Exits 0 after the NG Setup Response, 1 after 15 s without one.

use std::time::Duration;

use ngap_aper::BitString;
use onwai_sctp::Backoff;
use onwai_sctp_ngap::ngap::types::*;
use onwai_sctp_ngap::{ClientEvent, ManagedClient, NgapConfig, StreamSelect};

fn ng_setup_request() -> NgapPdu {
    let plmn = PlmnIdentity(vec![0x00, 0xf1, 0x10]);
    let slices = SliceSupportList(vec![SliceSupportItem::new(SNssai::new(Sst(vec![1])))]);
    let mut request = NgSetupRequest::new(
        GlobalRanNodeId::GlobalGnbId(GlobalGnbId::new(
            plmn.clone(),
            GnbId::GnbId(BitString::new(vec![0, 0, 0x40], 22).unwrap()),
        )),
        SupportedTaList(vec![SupportedTaItem::new(
            Tac(vec![0, 0, 1]),
            BroadcastPlmnList(vec![BroadcastPlmnItem::new(plmn, slices)]),
        )]),
        PagingDrx::V128,
    );
    request.ran_node_name = Some(RanNodeName("o-cu-1".into()));
    NgapPdu::InitiatingMessage(InitiatingMessage::NgSetupRequest(request))
}

async fn run(amf: Vec<std::net::SocketAddr>) -> Result<bool, Box<dyn std::error::Error>> {
    let cfg = NgapConfig::o_cu().peers(amf).retry(Backoff::exponential(
        Duration::from_millis(100),
        Duration::from_secs(5),
    ));
    let (client, mut events) = ManagedClient::spawn(cfg)?;

    while let Some(event) = events.recv().await {
        match event {
            ClientEvent::Up { generation, peer } => {
                // NG Setup is the first procedure after the TNL association is up: do it on every Up
                println!(
                    "up (generation {generation}) to {:?}, {} streams",
                    peer.addrs, peer.out_streams
                );
                client
                    .send_pdu(&ng_setup_request(), StreamSelect::NonUe)
                    .await?;
            }
            ClientEvent::Pdu { decoded, stream } => {
                println!("{} on stream {stream}", decoded.pdu.message_name());
                if matches!(
                    decoded.pdu,
                    NgapPdu::SuccessfulOutcome(SuccessfulOutcome::NgSetupResponse(_))
                ) {
                    client.close();
                    return Ok(true);
                }
            }
            ClientEvent::ConnectFailed { attempts, error } => {
                println!("attempt {attempts} failed: {error}")
            }
            ClientEvent::Down { generation, cause } => {
                println!("down (generation {generation}): {cause:?}")
            }
            ClientEvent::Closed | ClientEvent::GaveUp { .. } => break,
            other => println!("{other:?}"),
        }
    }
    Ok(false)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut amf: Vec<std::net::SocketAddr> = std::env::args()
        .skip(1)
        .map(|a| a.parse())
        .collect::<Result<_, _>>()?;
    if amf.is_empty() {
        amf.push("127.0.0.1:38412".parse()?);
    }
    match tokio::time::timeout(Duration::from_secs(15), run(amf)).await {
        Ok(Ok(true)) => println!("NG Setup done"),
        Ok(Ok(false)) | Err(_) => {
            eprintln!("no NG Setup Response");
            std::process::exit(1);
        }
        Ok(Err(e)) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
    Ok(())
}
