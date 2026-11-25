//! The AMF side of N2: accept NG-RAN nodes and answer NG Setup Request with NG Setup Response.
//!
//! `cargo run -p onwai-sctp-ngap --example amf_server [listen-addr] [--once]`   (default 127.0.0.1:38412; `--once` serves
//! one NG Setup and exits). Pair it with the `ocu_client` example. Needs the kernel `sctp` module.

use ngap_aper::BitString;
use onwai_sctp_ngap::ngap::types::*;
use onwai_sctp_ngap::{NgapAssociation, NgapConfig, NgapEvent, NgapServer, StreamSelect};

fn ng_setup_response() -> NgapPdu {
    let plmn = PlmnIdentity(vec![0x00, 0xf1, 0x10]);
    let slices = SliceSupportList(vec![SliceSupportItem::new(SNssai::new(Sst(vec![1])))]);
    let guami = Guami::new(
        plmn.clone(),
        AmfRegionId(BitString::new(vec![1], 8).unwrap()),
        AmfSetId(BitString::new(vec![0, 0x40], 10).unwrap()),
        AmfPointer(BitString::new(vec![4], 6).unwrap()),
    );
    NgapPdu::SuccessfulOutcome(SuccessfulOutcome::NgSetupResponse(NgSetupResponse::new(
        AmfName("amf-1".into()),
        ServedGuamiList(vec![ServedGuamiItem::new(guami)]),
        RelativeAmfCapacity(255),
        PlmnSupportList(vec![PlmnSupportItem::new(plmn, slices)]),
    )))
}

/// One NG-RAN node. Returns after answering an NG Setup Request when `once` is set.
async fn serve(gnb: NgapAssociation, once: bool) {
    loop {
        match gnb.recv_pdu().await {
            Ok(NgapEvent::Pdu { decoded, stream }) => {
                println!("{} on stream {stream}", decoded.pdu.message_name());
                if let NgapPdu::InitiatingMessage(InitiatingMessage::NgSetupRequest(req)) =
                    decoded.pdu
                {
                    println!(
                        "  NG Setup Request from {:?}",
                        req.ran_node_name.map(|n| n.0)
                    );
                    // non-UE-associated signalling: stream 0
                    if let Err(e) = gnb
                        .send_pdu(&ng_setup_response(), StreamSelect::NonUe)
                        .await
                    {
                        println!("  cannot answer: {e}");
                        return;
                    }
                    println!("  NG Setup Response sent");
                    if once {
                        return;
                    }
                }
            }
            Ok(NgapEvent::Invalid { error, stream, raw }) => {
                // the codec says what clause 10 requires; sending it is the application's decision
                println!(
                    "invalid PDU ({} bytes, stream {stream}): {error} -> {:?}",
                    raw.len(),
                    error.reaction()
                );
            }
            Ok(NgapEvent::AssociationLost(cause)) => {
                println!("association lost: {cause:?}");
                return;
            }
            Ok(other) => println!("{other:?}"),
            Err(e) => {
                println!("receive failed: {e}");
                return;
            }
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let once = args.iter().any(|a| a == "--once");
    let addr = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .map_or("127.0.0.1:38412", String::as_str);

    let server = NgapServer::bind(NgapConfig::amf().local([addr.parse()?]))?;
    println!("AMF listening on {:?}", server.local_addrs()?);
    loop {
        let gnb = server.accept().await?;
        println!(
            "NG-RAN node connected from {:?} ({} streams)",
            gnb.peer().addrs,
            gnb.peer().out_streams
        );
        if once {
            serve(gnb, true).await;
            return Ok(());
        }
        tokio::spawn(serve(gnb, false));
    }
}
