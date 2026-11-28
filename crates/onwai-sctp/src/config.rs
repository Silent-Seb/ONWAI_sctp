//! Transport configuration: what a network function (AMF or CU-CP) can set.
//!
//! Every struct is `#[non_exhaustive]`, has a `Default` that is safe for N2 signalling, and is checked by
//! [`SctpConfig::validate`] (called by [`SctpConfigBuilder::build`] and again by `bind` / `connect`, because a value
//! deserialised with the `serde` feature skips the builder). Parameters left `None` keep the kernel default.
//! Durations are milliseconds in serialised form.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::Duration;

use crate::error::ConfigError;

#[cfg(feature = "serde")]
pub(crate) mod ms {
    //! `Duration` <-> integer milliseconds.
    use std::time::Duration;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(d: &Duration, s: S) -> Result<S::Ok, S::Error> {
        (d.as_millis().min(u64::MAX as u128) as u64).serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Duration, D::Error> {
        Ok(Duration::from_millis(u64::deserialize(d)?))
    }
    pub mod opt {
        use super::*;
        pub fn serialize<S: Serializer>(d: &Option<Duration>, s: S) -> Result<S::Ok, S::Error> {
            d.map(|d| d.as_millis().min(u64::MAX as u128) as u64)
                .serialize(s)
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Duration>, D::Error> {
            Ok(Option::<u64>::deserialize(d)?.map(Duration::from_millis))
        }
    }
}

/// SCTP association set-up parameters (`SCTP_INITMSG`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(default, deny_unknown_fields))]
pub struct InitParams {
    /// Outbound streams to request (the association gets `min(this, peer's max_in_streams)`).
    pub out_streams: u16,
    /// Inbound streams to accept.
    pub max_in_streams: u16,
    /// INIT retransmissions before giving up; `None` = kernel default.
    pub max_attempts: Option<u16>,
    /// Maximum INIT retransmission timeout; `None` = kernel default.
    #[cfg_attr(feature = "serde", serde(with = "ms::opt"))]
    pub max_init_timeout: Option<Duration>,
}

impl Default for InitParams {
    fn default() -> Self {
        Self {
            out_streams: 16,
            max_in_streams: 16,
            max_attempts: None,
            max_init_timeout: None,
        }
    }
}

impl InitParams {
    /// Request `out` outbound streams and accept `max_in` inbound ones.
    #[must_use]
    pub fn streams(mut self, out: u16, max_in: u16) -> Self {
        self.out_streams = out;
        self.max_in_streams = max_in;
        self
    }
    /// INIT retransmissions before giving up.
    #[must_use]
    pub fn max_attempts(mut self, n: u16) -> Self {
        self.max_attempts = Some(n);
        self
    }
    /// Maximum INIT retransmission timeout.
    #[must_use]
    pub fn max_init_timeout(mut self, d: Duration) -> Self {
        self.max_init_timeout = Some(d);
        self
    }
}

/// Retransmission timeout bounds (`SCTP_RTOINFO`); `None` keeps the kernel value.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(default, deny_unknown_fields))]
pub struct Rto {
    /// Initial RTO.
    #[cfg_attr(feature = "serde", serde(with = "ms::opt"))]
    pub initial: Option<Duration>,
    /// Lower bound.
    #[cfg_attr(feature = "serde", serde(with = "ms::opt"))]
    pub min: Option<Duration>,
    /// Upper bound.
    #[cfg_attr(feature = "serde", serde(with = "ms::opt"))]
    pub max: Option<Duration>,
}

impl Rto {
    /// Initial RTO.
    #[must_use]
    pub fn initial(mut self, d: Duration) -> Self {
        self.initial = Some(d);
        self
    }
    /// Lower bound.
    #[must_use]
    pub fn min(mut self, d: Duration) -> Self {
        self.min = Some(d);
        self
    }
    /// Upper bound.
    #[must_use]
    pub fn max(mut self, d: Duration) -> Self {
        self.max = Some(d);
        self
    }
}

/// Heartbeat policy for the paths of an association.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Heartbeat {
    /// Leave the kernel default (30 s on Linux).
    Kernel,
    /// Send a HEARTBEAT on idle paths every interval.
    Every(Duration),
    /// No heartbeats (failure is then only detected through retransmissions).
    Disabled,
}

#[cfg(feature = "serde")]
mod heartbeat_serde {
    //! `"kernel"`, `"disabled"` or a number of milliseconds.
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::Heartbeat;
    use std::time::Duration;

    #[derive(Serialize, Deserialize)]
    #[serde(untagged)]
    enum Repr {
        Ms(u64),
        Word(String),
    }

    impl Serialize for Heartbeat {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            match self {
                Heartbeat::Kernel => Repr::Word("kernel".into()),
                Heartbeat::Disabled => Repr::Word("disabled".into()),
                Heartbeat::Every(d) => Repr::Ms(d.as_millis().min(u64::MAX as u128) as u64),
            }
            .serialize(s)
        }
    }

    impl<'de> Deserialize<'de> for Heartbeat {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            match Repr::deserialize(d)? {
                Repr::Ms(ms) => Ok(Heartbeat::Every(Duration::from_millis(ms))),
                Repr::Word(w) if w == "kernel" => Ok(Heartbeat::Kernel),
                Repr::Word(w) if w == "disabled" => Ok(Heartbeat::Disabled),
                Repr::Word(w) => Err(serde::de::Error::custom(format!(
                    "heartbeat: expected \"kernel\", \"disabled\" or milliseconds, got {w:?}"
                ))),
            }
        }
    }
}

/// Transport configuration shared by the AMF and the CU-CP.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(default, deny_unknown_fields))]
pub struct SctpConfig {
    /// Local addresses (multi-homed; one port for all). The AMF listens on them; a CU-CP may leave this empty
    /// (ephemeral port, kernel-chosen addresses) or use it to pin its source addresses.
    pub local: Vec<SocketAddr>,
    /// `SCTP_INITMSG`.
    pub init: InitParams,
    /// `SCTP_RTOINFO`.
    pub rto: Rto,
    /// Retransmissions over the whole association before it is declared lost (`SCTP_ASSOCINFO`).
    pub assoc_max_retrans: Option<u16>,
    /// Retransmissions on one path before it is declared unreachable (`SCTP_PEER_ADDR_PARAMS`).
    pub path_max_retrans: Option<u16>,
    /// Heartbeat policy (`SCTP_PEER_ADDR_PARAMS`); default every 30 s.
    pub heartbeat: Heartbeat,
    /// Delayed-SACK timer (`SCTP_DELAYED_SACK`).
    #[cfg_attr(feature = "serde", serde(with = "ms::opt"))]
    pub sack_delay: Option<Duration>,
    /// Send a SACK every this many packets (`SCTP_DELAYED_SACK`).
    pub sack_freq: Option<u32>,
    /// Disable Nagle-style bundling delay (`SCTP_NODELAY`); default on, signalling is latency-sensitive.
    pub nodelay: bool,
    /// `SO_SNDBUF`; `None` = kernel default.
    pub send_buffer: Option<usize>,
    /// `SO_RCVBUF`; `None` = kernel default.
    pub recv_buffer: Option<usize>,
    /// Largest user message that will be reassembled and delivered; larger ones are drained and reported.
    pub max_message_len: usize,
    /// DSCP (0..=63) for outgoing packets (`IP_TOS` / `IPV6_TCLASS`).
    pub dscp: Option<u8>,
    /// Restrict an IPv6 socket to IPv6 (`IPV6_V6ONLY`).
    pub ipv6_only: bool,
    /// `SO_REUSEADDR`; default on.
    pub reuse_addr: bool,
    /// `SO_BINDTODEVICE`.
    pub bind_device: Option<String>,
    /// `listen(2)` backlog (listeners only).
    pub backlog: i32,
    /// How long `connect` waits for the association to come up.
    #[cfg_attr(feature = "serde", serde(with = "ms"))]
    pub connect_timeout: Duration,
    /// How long a graceful shutdown waits before the association is aborted.
    #[cfg_attr(feature = "serde", serde(with = "ms"))]
    pub shutdown_timeout: Duration,
}

impl Default for SctpConfig {
    fn default() -> Self {
        Self {
            local: Vec::new(),
            init: InitParams::default(),
            rto: Rto::default(),
            assoc_max_retrans: None,
            path_max_retrans: None,
            heartbeat: Heartbeat::Every(Duration::from_secs(30)),
            sack_delay: None,
            sack_freq: None,
            nodelay: true,
            send_buffer: None,
            recv_buffer: None,
            max_message_len: 256 * 1024,
            dscp: None,
            ipv6_only: false,
            reuse_addr: true,
            bind_device: None,
            backlog: 128,
            connect_timeout: Duration::from_secs(5),
            shutdown_timeout: Duration::from_secs(3),
        }
    }
}

fn invalid(field: &'static str, reason: &'static str) -> ConfigError {
    ConfigError::Invalid { field, reason }
}

/// Check an address list for the rules of SCTP multi-homing: one family, no duplicates, one port. An empty list passes.
pub fn check_addr_list(addrs: &[SocketAddr]) -> Result<(), ConfigError> {
    let Some(first) = addrs.first() else {
        return Ok(());
    };
    let mut seen = HashSet::new();
    for a in addrs {
        if a.is_ipv4() != first.is_ipv4() {
            return Err(ConfigError::MixedFamilies);
        }
        if a.port() != first.port() {
            return Err(ConfigError::DifferentPorts(first.port(), a.port()));
        }
        if !seen.insert(*a) {
            return Err(ConfigError::DuplicateAddress(*a));
        }
    }
    Ok(())
}

impl SctpConfig {
    /// Start a builder with the defaults.
    pub fn builder() -> SctpConfigBuilder {
        SctpConfigBuilder(Self::default())
    }

    /// Check the whole configuration (see the module documentation).
    pub fn validate(&self) -> Result<(), ConfigError> {
        check_addr_list(&self.local)?;
        if self.init.out_streams == 0 {
            return Err(invalid("init.out_streams", "must be at least 1"));
        }
        if self.init.max_in_streams == 0 {
            return Err(invalid("init.max_in_streams", "must be at least 1"));
        }
        if self
            .init
            .max_init_timeout
            .is_some_and(|d| d.is_zero() || d.as_millis() > u16::MAX as u128)
        {
            return Err(invalid("init.max_init_timeout", "must be 1..=65535 ms"));
        }
        if self.init.max_attempts == Some(0) {
            return Err(invalid(
                "init.max_attempts",
                "0 means kernel default; leave it unset",
            ));
        }
        let ms = |d: Option<Duration>| d.map(|d| d.as_millis());
        for (name, v) in [
            ("rto.initial", self.rto.initial),
            ("rto.min", self.rto.min),
            ("rto.max", self.rto.max),
        ] {
            if let Some(v) = ms(v) {
                if v == 0 {
                    return Err(invalid(name, "must be greater than zero"));
                }
                if v > u32::MAX as u128 {
                    return Err(invalid(name, "too large"));
                }
            }
        }
        if let (Some(min), Some(max)) = (self.rto.min, self.rto.max)
            && min > max
        {
            return Err(invalid("rto", "min must not exceed max"));
        }
        if let (Some(i), Some(max)) = (self.rto.initial, self.rto.max)
            && i > max
        {
            return Err(invalid("rto", "initial must not exceed max"));
        }
        if let (Some(i), Some(min)) = (self.rto.initial, self.rto.min)
            && i < min
        {
            return Err(invalid("rto", "initial must not be below min"));
        }
        if self.assoc_max_retrans == Some(0) {
            return Err(invalid("assoc_max_retrans", "must be at least 1"));
        }
        if self.path_max_retrans == Some(0) {
            return Err(invalid("path_max_retrans", "must be at least 1"));
        }
        if let Heartbeat::Every(d) = self.heartbeat {
            // the kernel takes milliseconds: below 1 ms the interval would be sent as 0, which means "unchanged"
            if d.as_millis() == 0 {
                return Err(invalid(
                    "heartbeat",
                    "interval must be at least 1 ms (use Disabled to switch it off)",
                ));
            }
            if d.as_millis() > u32::MAX as u128 {
                return Err(invalid("heartbeat", "interval too large"));
            }
        }
        if let Some(d) = self.sack_delay
            && d.as_millis() > 500
        {
            return Err(invalid("sack_delay", "RFC 9260 allows at most 500 ms"));
        }
        if self.sack_freq == Some(0) {
            return Err(invalid("sack_freq", "must be at least 1"));
        }
        if self.max_message_len == 0 {
            return Err(invalid("max_message_len", "must be at least 1"));
        }
        if self.max_message_len > 256 * 1024 * 1024 {
            return Err(invalid("max_message_len", "must not exceed 256 MiB"));
        }
        if self.dscp.is_some_and(|d| d > 63) {
            return Err(invalid("dscp", "must be in 0..=63"));
        }
        if self.send_buffer == Some(0) || self.recv_buffer == Some(0) {
            return Err(invalid(
                "send_buffer/recv_buffer",
                "must be greater than zero",
            ));
        }
        if let Some(dev) = &self.bind_device
            && (dev.is_empty() || dev.len() > 15 || dev.contains('\0'))
        {
            return Err(invalid(
                "bind_device",
                "interface name must be 1..=15 characters without NUL",
            ));
        }
        if self.backlog < 1 {
            return Err(invalid("backlog", "must be at least 1"));
        }
        if self.connect_timeout.is_zero() {
            return Err(invalid("connect_timeout", "must be greater than zero"));
        }
        if self.shutdown_timeout.is_zero() {
            return Err(invalid("shutdown_timeout", "must be greater than zero"));
        }
        Ok(())
    }
}

/// Builder for [`SctpConfig`].
#[derive(Clone, Debug)]
pub struct SctpConfigBuilder(SctpConfig);

macro_rules! setters {
    ($($(#[$m:meta])* $name:ident: $t:ty => $field:ident;)*) => {
        $( $(#[$m])* #[must_use] pub fn $name(mut self, v: $t) -> Self { self.0.$field = v; self } )*
    };
}

impl SctpConfigBuilder {
    /// Local addresses (multi-homed).
    #[must_use]
    pub fn local(mut self, addrs: impl IntoIterator<Item = SocketAddr>) -> Self {
        self.0.local = addrs.into_iter().collect();
        self
    }
    /// Maximum retransmission timeout etc.; see [`Rto`].
    #[must_use]
    pub fn rto(mut self, rto: Rto) -> Self {
        self.0.rto = rto;
        self
    }
    /// Heartbeat interval (use [`SctpConfigBuilder::heartbeat_policy`] for the other policies).
    #[must_use]
    pub fn heartbeat(mut self, interval: Duration) -> Self {
        self.0.heartbeat = Heartbeat::Every(interval);
        self
    }
    /// Heartbeat policy.
    #[must_use]
    pub fn heartbeat_policy(mut self, h: Heartbeat) -> Self {
        self.0.heartbeat = h;
        self
    }
    /// Retransmissions on one path before it is declared unreachable.
    #[must_use]
    pub fn path_max_retrans(mut self, n: u16) -> Self {
        self.0.path_max_retrans = Some(n);
        self
    }
    /// Retransmissions over the association before it is declared lost.
    #[must_use]
    pub fn assoc_max_retrans(mut self, n: u16) -> Self {
        self.0.assoc_max_retrans = Some(n);
        self
    }
    /// DSCP value, `None` leaves the kernel default.
    #[must_use]
    pub fn dscp(mut self, dscp: Option<u8>) -> Self {
        self.0.dscp = dscp;
        self
    }
    setters! {
        /// Stream counts and INIT behaviour.
        init: InitParams => init;
        /// `SCTP_NODELAY`.
        nodelay: bool => nodelay;
        /// Largest message delivered to the application.
        max_message_len: usize => max_message_len;
        /// `IPV6_V6ONLY`.
        ipv6_only: bool => ipv6_only;
        /// `SO_REUSEADDR`.
        reuse_addr: bool => reuse_addr;
        /// `listen(2)` backlog.
        backlog: i32 => backlog;
        /// Connect timeout.
        connect_timeout: Duration => connect_timeout;
        /// Graceful shutdown timeout.
        shutdown_timeout: Duration => shutdown_timeout;
        /// Delayed SACK timer.
        sack_delay: Option<Duration> => sack_delay;
        /// SACK frequency.
        sack_freq: Option<u32> => sack_freq;
        /// `SO_SNDBUF`.
        send_buffer: Option<usize> => send_buffer;
        /// `SO_RCVBUF`.
        recv_buffer: Option<usize> => recv_buffer;
        /// `SO_BINDTODEVICE`.
        bind_device: Option<String> => bind_device;
    }
    /// Validate and return the configuration.
    pub fn build(self) -> Result<SctpConfig, ConfigError> {
        self.0.validate()?;
        Ok(self.0)
    }
}
