//! The configuration as a network function would write it in its own file (TOML here), with the `serde` feature.
#![cfg(feature = "serde")]

use std::time::Duration;

use onwai_sctp_ngap::*;

const AMF: &str = r#"
role = "amf"
streams = 16
stream_policy = "round_robin_pinned"
max_associations = 64
peer_allow_list = ["10.0.0.0/8", "192.0.2.7", "2001:db8::/32"]

[sctp]
local = ["10.0.0.1:38412", "10.0.1.1:38412"]
heartbeat = 5000
path_max_retrans = 3
dscp = 46
max_message_len = 131072
"#;

const OCU: &str = r#"
role = "ocu"
peers = ["10.0.0.1:38412", "10.0.1.1:38412"]

[retry]
initial = 200
max = 8000
max_attempts = 20
jitter = 0.1

[sctp]
connect_timeout = 3000
"#;

#[test]
fn amf_file() {
    let c: NgapConfig = toml::from_str(AMF).unwrap();
    c.validate().unwrap();
    assert_eq!(c.role, Role::Amf);
    assert_eq!(
        (c.streams, c.stream_policy, c.max_associations),
        (16, StreamPolicy::RoundRobinPinned, Some(64))
    );
    assert_eq!(c.peer_allow_list.len(), 3);
    assert!(c.peer_allow_list[0].contains("10.9.9.9".parse().unwrap()));
    assert_eq!(c.sctp.local.len(), 2);
    assert_eq!(c.sctp.dscp, Some(46));
    assert_eq!(
        c.effective_sctp().init.out_streams,
        16,
        "`streams` wins over sctp.init"
    );
}

#[test]
fn ocu_file() {
    let c: NgapConfig = toml::from_str(OCU).unwrap();
    c.validate().unwrap();
    assert_eq!(c.role, Role::Ocu);
    assert_eq!(c.peers.len(), 2);
    assert_eq!(
        (c.retry.initial, c.retry.max, c.retry.max_attempts),
        (Duration::from_millis(200), Duration::from_secs(8), Some(20))
    );
    assert_eq!(c.sctp.connect_timeout, Duration::from_secs(3));
    assert_eq!(c.streams, 8, "default");
}

#[test]
fn round_trip_and_errors() {
    for text in [AMF, OCU] {
        let c: NgapConfig = toml::from_str(text).unwrap();
        let back: NgapConfig = serde_json::from_str(&serde_json::to_string(&c).unwrap()).unwrap();
        assert_eq!(back, c);
    }
    assert!(
        toml::from_str::<NgapConfig>("strems = 4").is_err(),
        "unknown keys are rejected"
    );
    assert!(toml::from_str::<NgapConfig>(r#"peer_allow_list = ["10.0.0.0/40"]"#).is_err());
    assert!(toml::from_str::<NgapConfig>(r#"role = "gnb""#).is_err());
    // a value the builder would refuse still needs validate()
    let c: NgapConfig = toml::from_str("streams = 0").unwrap();
    assert!(c.validate().is_err());
}

/// The defaults of a file depend on the role: an O-CU that names no `[sctp]` table must not inherit the AMF's
/// listening address (`[::]:38412`), and an AMF that names no `local` still listens on all addresses.
#[test]
fn defaults_follow_the_role() {
    let c: NgapConfig = toml::from_str("role = \"ocu\"\npeers = [\"10.0.0.1:38412\"]\n").unwrap();
    assert!(c.sctp.local.is_empty(), "{:?}", c.sctp.local);
    c.validate().unwrap();

    let c: NgapConfig =
        toml::from_str("role = \"ocu\"\npeers = [\"[2001:db8::1]:38412\"]\n").unwrap();
    assert!(c.sctp.local.is_empty());
    c.validate().unwrap();

    let all = vec!["[::]:38412".parse().unwrap()];
    let c: NgapConfig = toml::from_str("role = \"amf\"\n").unwrap();
    assert_eq!(c.sctp.local, all);
    let c: NgapConfig = toml::from_str("role = \"amf\"\n[sctp]\nheartbeat = 5000\n").unwrap();
    assert_eq!(c.sctp.local, all);
    c.validate().unwrap();
    assert_eq!(toml::from_str::<NgapConfig>("").unwrap(), NgapConfig::amf());
}
