//! Helpers for the kernel-backed tests of the adapter.
#![allow(dead_code)]

use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use ngap_aper::BitString;
use onwai_sctp::SctpSocket;
use onwai_sctp_ngap::ngap::types::*;
use onwai_sctp_ngap::*;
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

pub async fn within<T>(f: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(20), f)
        .await
        .expect("test timed out")
}

pub fn amf_cfg() -> NgapConfig {
    NgapConfig::amf().local([lo()])
}

pub fn ocu_cfg(server: &NgapServer) -> NgapConfig {
    NgapConfig::o_cu().peers(server.local_addrs().unwrap())
}

/// An O-CU connected to a fresh AMF: (server, client side, AMF side).
pub async fn connected(streams: u16) -> (NgapServer, NgapAssociation, NgapAssociation) {
    let server = NgapServer::bind(amf_cfg().streams(streams)).unwrap();
    let cfg = ocu_cfg(&server).streams(streams);
    let (c, s) = tokio::join!(NgapClient::connect(&cfg), server.accept());
    (server, c.unwrap(), s.unwrap())
}

/// The vectors file: (name, bytes).
pub fn vectors() -> Vec<(String, Vec<u8>)> {
    include_str!("../data/ngap_vectors.txt")
        .lines()
        .filter(|l| !l.starts_with('#') && l.contains('|'))
        .map(|l| {
            let (n, h) = l.split_once(" | ").unwrap();
            let bytes = (0..h.len() / 2)
                .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
                .collect();
            (n.to_string(), bytes)
        })
        .collect()
}

pub fn ng_setup_request() -> NgapPdu {
    let plmn = PlmnIdentity(vec![0x00, 0xf1, 0x10]);
    let slices = SliceSupportList(vec![SliceSupportItem::new(SNssai::new(Sst(vec![1])))]);
    let mut r = NgSetupRequest::new(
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
    r.ran_node_name = Some(RanNodeName("o-cu-1".into()));
    NgapPdu::InitiatingMessage(InitiatingMessage::NgSetupRequest(r))
}

pub fn ng_setup_response() -> NgapPdu {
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

pub fn raw(b: &[u8]) -> Bytes {
    Bytes::copy_from_slice(b)
}
