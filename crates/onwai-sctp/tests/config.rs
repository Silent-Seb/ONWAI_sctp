//! Defaults, validation and (with the `serde` feature) the serialised form of the configuration.

use std::time::Duration;

use onwai_sctp::*;

fn a(s: &str) -> std::net::SocketAddr {
    s.parse().unwrap()
}

#[test]
fn defaults_are_pinned() {
    let c = SctpConfig::default();
    assert!(c.local.is_empty());
    assert_eq!((c.init.out_streams, c.init.max_in_streams), (16, 16));
    assert_eq!(c.init.max_attempts, None);
    assert_eq!(c.heartbeat, Heartbeat::Every(Duration::from_secs(30)));
    assert!(c.nodelay && c.reuse_addr && !c.ipv6_only);
    assert_eq!(c.max_message_len, 256 * 1024);
    assert_eq!(c.backlog, 128);
    assert_eq!(
        (c.connect_timeout, c.shutdown_timeout),
        (Duration::from_secs(5), Duration::from_secs(3))
    );
    assert_eq!((c.dscp, c.send_buffer, c.recv_buffer), (None, None, None));
    assert_eq!(c.bind_device, None);
    c.validate().unwrap();
}

#[test]
fn builder_sets_fields() {
    let c = SctpConfig::builder()
        .local([a("10.0.0.1:38412"), a("10.0.1.1:38412")])
        .heartbeat(Duration::from_secs(5))
        .path_max_retrans(3)
        .assoc_max_retrans(8)
        .dscp(Some(0x2e))
        .max_message_len(1 << 20)
        .init(InitParams::default().streams(8, 8))
        .build()
        .unwrap();
    assert_eq!(c.local.len(), 2);
    assert_eq!(c.heartbeat, Heartbeat::Every(Duration::from_secs(5)));
    assert_eq!(
        (c.path_max_retrans, c.assoc_max_retrans, c.dscp),
        (Some(3), Some(8), Some(0x2e))
    );
    assert_eq!(c.init.out_streams, 8);
}

fn rejects(f: impl FnOnce(&mut SctpConfig)) -> ConfigError {
    let mut c = SctpConfig::default();
    f(&mut c);
    c.validate().expect_err("should be rejected")
}

#[test]
fn validation_rejects_bad_values() {
    assert_eq!(
        rejects(|c| c.local = vec![a("10.0.0.1:1"), a("[::1]:1")]),
        ConfigError::MixedFamilies
    );
    assert!(matches!(
        rejects(|c| c.local = vec![a("10.0.0.1:1"), a("10.0.0.2:2")]),
        ConfigError::DifferentPorts(1, 2)
    ));
    assert!(matches!(
        rejects(|c| c.local = vec![a("10.0.0.1:1"), a("10.0.0.1:1")]),
        ConfigError::DuplicateAddress(_)
    ));
    for f in [
        (|c: &mut SctpConfig| c.init.out_streams = 0) as fn(&mut SctpConfig),
        |c| c.init.max_in_streams = 0,
        |c| c.init.max_attempts = Some(0),
        |c| c.init.max_init_timeout = Some(Duration::ZERO),
        |c| c.init.max_init_timeout = Some(Duration::from_secs(70)),
        |c| c.rto.initial = Some(Duration::ZERO),
        |c| {
            c.rto.min = Some(Duration::from_secs(2));
            c.rto.max = Some(Duration::from_secs(1));
        },
        |c| {
            c.rto.initial = Some(Duration::from_secs(9));
            c.rto.max = Some(Duration::from_secs(1));
        },
        |c| {
            c.rto.initial = Some(Duration::from_millis(10));
            c.rto.min = Some(Duration::from_millis(100));
        },
        |c| c.assoc_max_retrans = Some(0),
        |c| c.path_max_retrans = Some(0),
        |c| c.heartbeat = Heartbeat::Every(Duration::ZERO),
        |c| c.heartbeat = Heartbeat::Every(Duration::from_micros(500)),
        |c| c.sack_delay = Some(Duration::from_millis(501)),
        |c| c.sack_freq = Some(0),
        |c| c.max_message_len = 0,
        |c| c.max_message_len = 300 * 1024 * 1024,
        |c| c.dscp = Some(64),
        |c| c.send_buffer = Some(0),
        |c| c.bind_device = Some(String::new()),
        |c| c.bind_device = Some("a-very-long-interface-name".into()),
        |c| c.backlog = 0,
        |c| c.connect_timeout = Duration::ZERO,
        |c| c.shutdown_timeout = Duration::ZERO,
    ] {
        let mut c = SctpConfig::default();
        f(&mut c);
        assert!(c.validate().is_err(), "{c:?}");
    }
    // the builder refuses the same things
    assert!(SctpConfig::builder().dscp(Some(99)).build().is_err());
}

#[cfg(feature = "serde")]
mod serde_form {
    use super::*;

    const TOML: &str = r#"
local = ["10.0.0.1:38412", "10.0.1.1:38412"]
heartbeat = 5000
path_max_retrans = 3
assoc_max_retrans = 6
sack_delay = 100
nodelay = true
max_message_len = 524288
dscp = 46
connect_timeout = 2000

[init]
out_streams = 8
max_in_streams = 8
max_attempts = 4
max_init_timeout = 3000

[rto]
initial = 500
min = 200
max = 4000
"#;

    #[test]
    fn toml_sample_parses_and_validates() {
        let c: SctpConfig = toml::from_str(TOML).unwrap();
        c.validate().unwrap();
        assert_eq!(c.local, vec![a("10.0.0.1:38412"), a("10.0.1.1:38412")]);
        assert_eq!(c.heartbeat, Heartbeat::Every(Duration::from_secs(5)));
        assert_eq!(c.init.out_streams, 8);
        assert_eq!(c.init.max_init_timeout, Some(Duration::from_secs(3)));
        assert_eq!(c.rto.min, Some(Duration::from_millis(200)));
        assert_eq!(c.sack_delay, Some(Duration::from_millis(100)));
        assert_eq!(c.connect_timeout, Duration::from_secs(2));
        // fields not mentioned keep their defaults
        assert_eq!(c.backlog, 128);
        assert_eq!(c.shutdown_timeout, Duration::from_secs(3));
    }

    #[test]
    fn json_round_trip() {
        let c: SctpConfig = toml::from_str(TOML).unwrap();
        let back: SctpConfig = serde_json::from_str(&serde_json::to_string(&c).unwrap()).unwrap();
        assert_eq!(back, c);
        let d = SctpConfig::default();
        assert_eq!(
            serde_json::from_str::<SctpConfig>(&serde_json::to_string(&d).unwrap()).unwrap(),
            d
        );
    }

    #[test]
    fn heartbeat_forms() {
        let h = |s: &str| {
            serde_json::from_str::<SctpConfig>(&format!(r#"{{"heartbeat": {s}}}"#))
                .map(|c| c.heartbeat)
        };
        assert_eq!(h("\"kernel\"").unwrap(), Heartbeat::Kernel);
        assert_eq!(h("\"disabled\"").unwrap(), Heartbeat::Disabled);
        assert_eq!(
            h("1500").unwrap(),
            Heartbeat::Every(Duration::from_millis(1500))
        );
        assert!(h("\"sometimes\"").is_err());
    }

    #[test]
    fn unknown_fields_are_rejected_and_bad_values_survive_until_validate() {
        assert!(toml::from_str::<SctpConfig>("heartbeet = 1").is_err());
        assert!(toml::from_str::<SctpConfig>("[init]\nstreams = 2").is_err());
        let c: SctpConfig = toml::from_str("dscp = 99").unwrap();
        assert!(
            c.validate().is_err(),
            "deserialising does not validate; bind/connect and validate() do"
        );
    }
}
