//! Every configuration row must reach the kernel: apply, then read the options back with `getsockopt`.
//! Needs the `sctp` kernel module (skips without it; fails when `CI` is set).

use std::time::Duration;

use onwai_sctp::*;
use sctp_sys::sys::Family;

fn available() -> bool {
    match SctpSocket::new(Family::V4) {
        Ok(_) => true,
        Err(e) => {
            if std::env::var_os("CI").is_some() {
                panic!("SCTP unavailable under CI: {e}");
            }
            eprintln!("SKIPPED: {e}");
            false
        }
    }
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

#[test]
fn defaults_reach_the_kernel() {
    if !available() {
        return;
    }
    let s = SctpSocket::configured(&[], &SctpConfig::default()).unwrap();
    let o = s.applied().unwrap();
    assert_eq!((o.out_streams, o.max_in_streams), (16, 16));
    assert!(o.heartbeat_enabled);
    assert_eq!(o.heartbeat_interval, Duration::from_secs(30));
    assert!(o.nodelay && o.reuse_addr && o.recv_rcvinfo);
    assert_eq!(o.fragment_interleave, 1);
}

#[test]
fn every_parameter_reaches_the_kernel() {
    if !available() {
        return;
    }
    let cfg = SctpConfig::builder()
        .init(
            InitParams::default()
                .streams(8, 6)
                .max_attempts(4)
                .max_init_timeout(ms(3000)),
        )
        .rto(Rto::default().initial(ms(500)).min(ms(200)).max(ms(4000)))
        .assoc_max_retrans(7)
        .path_max_retrans(3)
        .heartbeat(ms(5000))
        .sack_delay(Some(ms(100)))
        .sack_freq(Some(2))
        .nodelay(false)
        .send_buffer(Some(100_000))
        .recv_buffer(Some(200_000))
        .dscp(Some(46))
        .reuse_addr(false)
        .build()
        .unwrap();
    let o = SctpSocket::configured(&[], &cfg)
        .unwrap()
        .applied()
        .unwrap();
    assert_eq!(
        (
            o.out_streams,
            o.max_in_streams,
            o.max_init_attempts,
            o.max_init_timeout
        ),
        (8, 6, 4, ms(3000))
    );
    assert_eq!(
        (o.rto_initial, o.rto_min, o.rto_max),
        (ms(500), ms(200), ms(4000))
    );
    assert_eq!((o.assoc_max_retrans, o.path_max_retrans), (7, 3));
    assert_eq!(
        (o.heartbeat_enabled, o.heartbeat_interval),
        (true, ms(5000))
    );
    assert_eq!((o.sack_delay, o.sack_freq), (ms(100), 2));
    assert!(!o.nodelay && !o.reuse_addr);
    assert!(
        o.send_buffer >= 100_000 && o.recv_buffer >= 200_000,
        "{o:?}"
    ); // the kernel doubles the request
    assert_eq!(o.dscp, 46);
}

#[test]
fn heartbeat_can_be_disabled_and_kernel_default_kept() {
    if !available() {
        return;
    }
    let cfg = SctpConfig::builder()
        .heartbeat_policy(Heartbeat::Disabled)
        .build()
        .unwrap();
    assert!(
        !SctpSocket::configured(&[], &cfg)
            .unwrap()
            .applied()
            .unwrap()
            .heartbeat_enabled
    );
    let cfg = SctpConfig::builder()
        .heartbeat_policy(Heartbeat::Kernel)
        .path_max_retrans(4)
        .build()
        .unwrap();
    let o = SctpSocket::configured(&[], &cfg)
        .unwrap()
        .applied()
        .unwrap();
    assert_eq!(o.path_max_retrans, 4);
    assert_eq!(
        o.heartbeat_interval,
        Duration::from_secs(30),
        "the kernel's own default is untouched"
    );
}

#[test]
fn ipv6_socket_options() {
    if !available() {
        return;
    }
    let addr: std::net::SocketAddr = "[::1]:0".parse().unwrap();
    let cfg = SctpConfig::builder()
        .ipv6_only(true)
        .dscp(Some(10))
        .build()
        .unwrap();
    match SctpSocket::configured(&[addr], &cfg) {
        Ok(s) => {
            assert_eq!(s.family(), Family::V6);
            assert_eq!(s.applied().unwrap().dscp, 10);
            s.bind_local(&[addr]).unwrap();
        }
        Err(e) => eprintln!("SKIPPED: no IPv6 on this host ({e})"),
    }
}

#[test]
fn bind_local_shares_an_ephemeral_port_across_addresses() {
    if !available() {
        return;
    }
    let s = SctpSocket::configured(&[], &SctpConfig::default()).unwrap();
    let list = [
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.2:0".parse().unwrap(),
    ];
    // ports are equal (both 0), so the list is valid; the second address must follow the port the kernel chose
    s.bind_local(&list).unwrap();
    let local = sctp_sys::sys::local_addrs(s.fd()).unwrap();
    assert_eq!(local.len(), 2);
    assert_eq!(local[0].port(), local[1].port());
    assert_ne!(local[0].port(), 0);
}

#[test]
fn invalid_configuration_is_refused_before_any_socket_call() {
    if !available() {
        return;
    }
    let mut cfg = SctpConfig::default();
    cfg.init.out_streams = 0; // a deserialised config can bypass the builder
    assert!(matches!(
        SctpSocket::configured(&[], &cfg),
        Err(Error::Config(_))
    ));
    assert!(matches!(
        SctpSocket::require_local(&SctpConfig::default()),
        Err(Error::Config(ConfigError::NoLocalAddress))
    ));
}
