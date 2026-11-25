//! The back-off schedule (pure) and `connect_with_retry` against the kernel (a listener that appears late, one that never does).

mod common;

use std::time::{Duration, Instant};

use common::*;
use onwai_sctp::*;

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn delays(b: &Backoff, n: usize) -> Vec<Duration> {
    let mut s = b.start();
    (0..n).map_while(|_| s.next_delay()).collect()
}

#[test]
fn exponential_schedule_without_jitter() {
    let b = Backoff::exponential(ms(100), ms(1000)).jitter(0.0);
    assert_eq!(
        delays(&b, 7),
        vec![
            ms(100),
            ms(200),
            ms(400),
            ms(800),
            ms(1000),
            ms(1000),
            ms(1000)
        ]
    );
    assert_eq!(delays(&Backoff::fixed(ms(50)), 3), vec![ms(50); 3]);
    let tripled = Backoff::exponential(ms(10), ms(1000))
        .factor(3.0)
        .jitter(0.0);
    assert_eq!(delays(&tripled, 4), vec![ms(10), ms(30), ms(90), ms(270)]);
}

#[test]
fn jitter_only_shortens_and_is_reproducible() {
    let b = Backoff::exponential(ms(100), ms(1000)).jitter(0.5).seed(42);
    let a = delays(&b, 50);
    assert_eq!(a, delays(&b, 50), "same seed, same schedule");
    let plain = delays(&Backoff::exponential(ms(100), ms(1000)).jitter(0.0), 50);
    for (j, p) in a.iter().zip(&plain) {
        assert!(
            *j <= *p && *j >= *p / 2,
            "{j:?} outside [{:?}, {p:?}]",
            *p / 2
        );
    }
    assert!(
        a.iter().zip(&plain).any(|(j, p)| j < p),
        "jitter had no effect"
    );
    assert_ne!(a, delays(&b.clone().seed(43), 50));
}

#[test]
fn max_attempts_and_reset() {
    let b = Backoff::exponential(ms(1), ms(8))
        .jitter(0.0)
        .max_attempts(3);
    let mut s = b.start();
    assert_eq!(s.next_delay(), Some(ms(1)));
    assert_eq!(s.next_delay(), Some(ms(2)));
    assert_eq!(s.next_delay(), None, "the third failure uses up 3 attempts");
    assert_eq!(s.attempts(), 3);
    s.reset();
    assert_eq!(s.next_delay(), Some(ms(1)), "reset starts over");
}

#[test]
fn invalid_schedules_are_rejected() {
    let ok = Backoff::default();
    ok.validate().unwrap();
    for b in [
        Backoff::exponential(Duration::ZERO, ms(10)),
        Backoff::exponential(ms(10), ms(5)),
        ok.clone().factor(0.5),
        ok.clone().factor(f64::NAN),
        ok.clone().jitter(1.5),
        ok.clone().jitter(-0.1),
        ok.clone().max_attempts(0),
    ] {
        assert!(b.validate().is_err(), "{b:?}");
    }
}

#[cfg(feature = "serde")]
#[test]
fn backoff_serde_form() {
    let b: Backoff =
        serde_json::from_str(r#"{"initial": 250, "max": 5000, "max_attempts": 7}"#).unwrap();
    assert_eq!(
        (b.initial, b.max, b.max_attempts, b.factor),
        (ms(250), ms(5000), Some(7), 2.0)
    );
    assert_eq!(
        serde_json::from_str::<Backoff>(&serde_json::to_string(&b).unwrap()).unwrap(),
        b
    );
    assert!(serde_json::from_str::<Backoff>(r#"{"initial": 1, "bogus": 2}"#).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_listener_that_starts_late_is_reached() {
    require_sctp!();
    within(async {
        // learn a free port, release it, and bring the listener back after a while
        let port = {
            let l = SctpListener::bind(&cfg_local()).unwrap();
            l.local_addrs().unwrap()[0].port()
        };
        let server_cfg = SctpConfig::builder()
            .local([format!("127.0.0.1:{port}").parse().unwrap()])
            .build()
            .unwrap();
        let server = tokio::spawn(async move {
            tokio::time::sleep(ms(400)).await;
            let l = SctpListener::bind(&server_cfg).unwrap();
            l.accept().await.unwrap()
        });
        let t = Instant::now();
        let backoff = Backoff::exponential(ms(20), ms(100)).jitter(0.0);
        let c = connect_with_retry(
            &SctpConfig::default(),
            &[format!("127.0.0.1:{port}").parse().unwrap()],
            &backoff,
        )
        .await
        .unwrap();
        assert!(
            t.elapsed() >= ms(350),
            "connected before the listener existed? {:?}",
            t.elapsed()
        );
        assert_eq!(c.status().unwrap().state, LocalState::Established);
        let _ = server.await.unwrap();
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn gives_up_after_max_attempts_and_follows_the_schedule() {
    require_sctp!();
    within(async {
        let port = {
            let l = SctpListener::bind(&cfg_local()).unwrap();
            l.local_addrs().unwrap()[0].port()
        };
        let backoff = Backoff::exponential(ms(50), ms(400))
            .jitter(0.0)
            .max_attempts(4); // waits 50 + 100 + 200
        let t = Instant::now();
        let r = connect_with_retry(
            &SctpConfig::default(),
            &[format!("127.0.0.1:{port}").parse().unwrap()],
            &backoff,
        )
        .await;
        let el = t.elapsed();
        match r {
            Err(Error::RetriesExhausted { attempts, source }) => {
                assert_eq!(attempts, 4);
                assert!(matches!(*source, Error::Io(_)), "{source:?}");
            }
            other => panic!("{other:?}"),
        }
        assert!(el >= ms(350) && el < ms(3000), "{el:?}");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn configuration_errors_are_not_retried() {
    require_sctp!();
    let t = Instant::now();
    let r = connect_with_retry(&SctpConfig::default(), &[], &Backoff::fixed(ms(500))).await;
    assert!(
        matches!(r, Err(Error::Config(ConfigError::NoPeerAddress))),
        "{r:?}"
    );
    assert!(t.elapsed() < ms(400));
    let bad = Backoff::exponential(Duration::ZERO, ms(1));
    assert!(matches!(
        connect_with_retry(
            &SctpConfig::default(),
            &["127.0.0.1:9".parse().unwrap()],
            &bad
        )
        .await,
        Err(Error::Config(_))
    ));
}
