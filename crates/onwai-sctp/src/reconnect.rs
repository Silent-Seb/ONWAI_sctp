//! Retry with exponential back-off: [`Backoff`] describes the schedule, [`connect_with_retry`] uses it.
//!
//! The supervised O-CU client (`onwai-sctp-ngap`) walks the same schedule with [`Backoff::start`].

use std::net::SocketAddr;
use std::time::Duration;

use crate::assoc::SctpAssociation;
use crate::config::SctpConfig;
use crate::error::{ConfigError, Error, Result};

/// An exponential back-off schedule: `initial`, `initial * factor`, ... capped at `max`, each delay reduced by a random
/// fraction of at most `jitter` (so it never exceeds `max`), for at most `max_attempts` tries.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(default, deny_unknown_fields))]
pub struct Backoff {
    /// First delay.
    #[cfg_attr(feature = "serde", serde(with = "crate::config::ms"))]
    pub initial: Duration,
    /// Largest delay.
    #[cfg_attr(feature = "serde", serde(with = "crate::config::ms"))]
    pub max: Duration,
    /// Growth per attempt (at least 1.0).
    pub factor: f64,
    /// Fraction (0.0..=1.0) by which a delay may be randomly shortened.
    pub jitter: f64,
    /// Total number of tries (the first one included); `None` retries forever.
    pub max_attempts: Option<u32>,
    /// Seed for the jitter; `None` = taken from the clock.
    pub seed: Option<u64>,
}

impl Default for Backoff {
    /// 100 ms growing by 2 up to 10 s, 20 % jitter, no limit on attempts.
    fn default() -> Self {
        Self::exponential(Duration::from_millis(100), Duration::from_secs(10))
    }
}

impl Backoff {
    /// `initial`, doubling up to `max`, 20 % jitter, unlimited attempts.
    pub fn exponential(initial: Duration, max: Duration) -> Self {
        Self {
            initial,
            max,
            factor: 2.0,
            jitter: 0.2,
            max_attempts: None,
            seed: None,
        }
    }
    /// A constant delay (`initial == max`, factor 1).
    pub fn fixed(delay: Duration) -> Self {
        Self {
            initial: delay,
            max: delay,
            factor: 1.0,
            jitter: 0.0,
            max_attempts: None,
            seed: None,
        }
    }
    /// Growth factor.
    #[must_use]
    pub fn factor(mut self, f: f64) -> Self {
        self.factor = f;
        self
    }
    /// Jitter fraction.
    #[must_use]
    pub fn jitter(mut self, j: f64) -> Self {
        self.jitter = j;
        self
    }
    /// Limit the number of tries.
    #[must_use]
    pub fn max_attempts(mut self, n: u32) -> Self {
        self.max_attempts = Some(n);
        self
    }
    /// Fix the jitter seed (reproducible schedules in tests).
    #[must_use]
    pub fn seed(mut self, seed: u64) -> Self {
        self.seed = Some(seed);
        self
    }

    /// Reject schedules that cannot work.
    pub fn validate(&self) -> std::result::Result<(), ConfigError> {
        let bad = |reason| {
            Err(ConfigError::Invalid {
                field: "retry",
                reason,
            })
        };
        if self.initial.is_zero() {
            return bad("initial must be greater than zero");
        }
        if self.max < self.initial {
            return bad("max must not be below initial");
        }
        if !(self.factor >= 1.0 && self.factor.is_finite()) {
            return bad("factor must be a finite number >= 1");
        }
        if !(0.0..=1.0).contains(&self.jitter) {
            return bad("jitter must be within 0..=1");
        }
        if self.max_attempts == Some(0) {
            return bad("max_attempts must be at least 1");
        }
        Ok(())
    }

    /// Begin walking the schedule.
    pub fn start(&self) -> BackoffState {
        let seed = self.seed.unwrap_or_else(|| {
            let t = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos() as u64);
            t ^ (std::process::id() as u64).rotate_left(32)
        });
        BackoffState {
            cfg: self.clone(),
            attempt: 0,
            rng: splitmix64(seed).max(1),
        }
    }
}

/// A walk through a [`Backoff`] schedule.
#[derive(Clone, Debug)]
pub struct BackoffState {
    cfg: Backoff,
    attempt: u32,
    rng: u64,
}

impl BackoffState {
    /// Tries made so far.
    pub fn attempts(&self) -> u32 {
        self.attempt
    }

    /// Record a failed try and return how long to wait before the next one, or `None` when `max_attempts` is used up.
    pub fn next_delay(&mut self) -> Option<Duration> {
        self.attempt = self.attempt.saturating_add(1);
        if self.cfg.max_attempts.is_some_and(|m| self.attempt >= m) {
            return None;
        }
        let n = (self.attempt - 1).min(63) as i32;
        let grown = self.cfg.initial.as_secs_f64() * self.cfg.factor.powi(n);
        let base = grown.min(self.cfg.max.as_secs_f64());
        let shorten = if self.cfg.jitter > 0.0 {
            self.cfg.jitter * self.unit()
        } else {
            0.0
        };
        Some(Duration::from_secs_f64((base * (1.0 - shorten)).max(0.0)))
    }

    /// Start over (call after a success so the next failure begins at `initial` again).
    pub fn reset(&mut self) {
        self.attempt = 0;
    }

    /// xorshift64*, mapped to `[0, 1)`.
    fn unit(&mut self) -> f64 {
        let mut x = self.rng;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng = x;
        (x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 11) as f64 / (1u64 << 53) as f64
    }
}

/// One round of splitmix64: spreads neighbouring seeds (42, 43, ...) over the whole state space.
fn splitmix64(x: u64) -> u64 {
    let mut z = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Connect to `peers`, retrying according to `backoff` after every failure that another attempt could fix.
///
/// A configuration error is returned at once. When `max_attempts` is used up the result is
/// [`Error::RetriesExhausted`] holding the last error. Dropping the future stops the retries.
pub async fn connect_with_retry(
    cfg: &SctpConfig,
    peers: &[SocketAddr],
    backoff: &Backoff,
) -> Result<SctpAssociation> {
    backoff.validate()?;
    let mut state = backoff.start();
    loop {
        match SctpAssociation::connect(cfg, peers).await {
            Ok(a) => return Ok(a),
            Err(e @ (Error::Config(_) | Error::KernelSctpUnavailable(_))) => return Err(e),
            Err(e) => match state.next_delay() {
                Some(d) => tokio::time::sleep(d).await,
                None => {
                    return Err(Error::RetriesExhausted {
                        attempts: state.attempts(),
                        source: Box::new(e),
                    });
                }
            },
        }
    }
}
