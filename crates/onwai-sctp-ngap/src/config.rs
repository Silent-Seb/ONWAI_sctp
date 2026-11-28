//! Configuration of the NGAP adapter: the transport configuration plus the role, peers, streams, retry and the AMF's
//! admission rules. Loaded by the network function from its own file (`serde` feature); this crate reads no file.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use onwai_sctp::config::check_addr_list;
use onwai_sctp::{Backoff, ConfigError, SctpConfig};

use crate::consts::{DEFAULT_STREAMS, NGAP_SCTP_PORT};
use crate::streams::StreamPolicy;

/// An IP network such as `10.0.0.0/8` or `2001:db8::/32`; a bare address means a single host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// A network; the prefix must fit the address family.
    pub fn new(addr: IpAddr, prefix: u8) -> Result<Self, String> {
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return Err(format!("prefix /{prefix} is longer than {max} bits"));
        }
        Ok(Self { addr, prefix })
    }

    /// `true` if `ip` is inside the network (an IPv4-mapped IPv6 address matches the IPv4 network it maps).
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
            v4 => v4,
        };
        match (self.addr, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                masked(u32::from(n).into(), u32::from(a).into(), self.prefix, 32)
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                masked(u128::from(n), u128::from(a), self.prefix, 128)
            }
            _ => false,
        }
    }
}

fn masked(net: u128, addr: u128, prefix: u8, bits: u32) -> bool {
    if prefix == 0 {
        return true;
    }
    let shift = bits - u32::from(prefix);
    (net >> shift) == (addr >> shift)
}

impl FromStr for Cidr {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let (a, p) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = a.parse().map_err(|e| format!("{s:?}: {e}"))?;
        let prefix = match p {
            Some(p) => p.parse::<u8>().map_err(|e| format!("{s:?}: {e}"))?,
            None => {
                if addr.is_ipv4() {
                    32
                } else {
                    128
                }
            }
        };
        Self::new(addr, prefix)
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for Cidr {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for Cidr {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Which end of the N2 interface this node is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum Role {
    /// The AMF: listens, accepts associations.
    #[default]
    Amf,
    /// The NG-RAN node (O-CU, CU-CP): connects to the AMF.
    Ocu,
}

/// Configuration of an AMF or CU-CP endpoint. Build it with [`NgapConfig::amf`] or [`NgapConfig::o_cu`].
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(from = "RawNgapConfig"))]
pub struct NgapConfig {
    /// AMF or O-CU.
    pub role: Role,
    /// Transport parameters (`local`, timers, buffers, ...). `init` stream counts are overridden by [`NgapConfig::streams`].
    pub sctp: SctpConfig,
    /// O-CU: the AMF's addresses (one association, multi-homed). Ignored by the AMF.
    pub peers: Vec<SocketAddr>,
    /// Streams per direction to request (stream 0 plus `streams - 1` for UE-associated signalling).
    pub streams: u16,
    /// How UE-associated messages are spread over the streams.
    pub stream_policy: StreamPolicy,
    /// O-CU: reconnect schedule.
    pub retry: Backoff,
    /// AMF: refuse (abort) associations beyond this number.
    pub max_associations: Option<usize>,
    /// AMF: only accept peers inside one of these networks; empty = everyone.
    pub peer_allow_list: Vec<Cidr>,
}

/// What a configuration file may contain. The defaults depend on `role`, so they are applied in `From` and not by
/// `serde(default)`: an O-CU file without `[sctp]` must not inherit the AMF's listening address.
#[cfg(feature = "serde")]
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNgapConfig {
    #[serde(default)]
    role: Role,
    sctp: Option<SctpConfig>,
    #[serde(default)]
    peers: Vec<SocketAddr>,
    #[serde(default = "default_streams")]
    streams: u16,
    #[serde(default)]
    stream_policy: StreamPolicy,
    #[serde(default)]
    retry: Backoff,
    #[serde(default)]
    max_associations: Option<usize>,
    #[serde(default)]
    peer_allow_list: Vec<Cidr>,
}

#[cfg(feature = "serde")]
fn default_streams() -> u16 {
    DEFAULT_STREAMS
}

#[cfg(feature = "serde")]
impl From<RawNgapConfig> for NgapConfig {
    fn from(r: RawNgapConfig) -> Self {
        let mut sctp = r.sctp.unwrap_or_default();
        // An AMF that names no listening address listens on all of them (as `NgapConfig::amf()` does). An O-CU keeps
        // an empty `local`: its source address is chosen by the kernel.
        if r.role == Role::Amf && sctp.local.is_empty() {
            sctp.local = vec![amf_default_local()];
        }
        Self {
            role: r.role,
            sctp,
            peers: r.peers,
            streams: r.streams,
            stream_policy: r.stream_policy,
            retry: r.retry,
            max_associations: r.max_associations,
            peer_allow_list: r.peer_allow_list,
        }
    }
}

/// `[::]:38412`: all addresses, dual stack.
fn amf_default_local() -> SocketAddr {
    SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, NGAP_SCTP_PORT))
}

impl Default for NgapConfig {
    fn default() -> Self {
        Self::amf()
    }
}

/// Check the AMF addresses an O-CU connects to: at least one, one address family, one port, no duplicates, and the same
/// family as the local source addresses if any are set. [`ManagedClient::update_peers`](crate::ManagedClient::update_peers)
/// applies the same rules to a new list, after dropping repeated addresses.
pub fn check_peers(peers: &[SocketAddr], local: &[SocketAddr]) -> Result<(), ConfigError> {
    if peers.is_empty() {
        return Err(ConfigError::NoPeerAddress);
    }
    check_addr_list(peers)?;
    if let Some(l) = local.first()
        && l.is_ipv4() != peers[0].is_ipv4()
    {
        return Err(ConfigError::MixedFamilies);
    }
    Ok(())
}

impl NgapConfig {
    /// An AMF listening on `[::]:38412` (all addresses, dual stack); change it with [`NgapConfig::local`].
    pub fn amf() -> Self {
        let mut sctp = SctpConfig::default();
        sctp.local = vec![amf_default_local()];
        Self {
            role: Role::Amf,
            sctp,
            peers: Vec::new(),
            streams: DEFAULT_STREAMS,
            stream_policy: StreamPolicy::default(),
            retry: Backoff::default(),
            max_associations: None,
            peer_allow_list: Vec::new(),
        }
    }

    /// An O-CU / CU-CP: no listening address; set the AMF with [`NgapConfig::peers`].
    pub fn o_cu() -> Self {
        Self {
            role: Role::Ocu,
            sctp: SctpConfig::default(),
            ..Self::amf()
        }
    }

    /// Local addresses (AMF: where to listen; O-CU: optional source addresses).
    #[must_use]
    pub fn local(mut self, addrs: impl IntoIterator<Item = SocketAddr>) -> Self {
        self.sctp.local = addrs.into_iter().collect();
        self
    }
    /// The AMF's addresses (O-CU).
    #[must_use]
    pub fn peers(mut self, addrs: impl IntoIterator<Item = SocketAddr>) -> Self {
        self.peers = addrs.into_iter().collect();
        self
    }
    /// Streams per direction.
    #[must_use]
    pub fn streams(mut self, n: u16) -> Self {
        self.streams = n;
        self
    }
    /// Stream policy.
    #[must_use]
    pub fn stream_policy(mut self, p: StreamPolicy) -> Self {
        self.stream_policy = p;
        self
    }
    /// Reconnect schedule (O-CU).
    #[must_use]
    pub fn retry(mut self, b: Backoff) -> Self {
        self.retry = b;
        self
    }
    /// Replace the whole transport configuration.
    #[must_use]
    pub fn sctp(mut self, c: SctpConfig) -> Self {
        self.sctp = c;
        self
    }
    /// Limit the number of associations (AMF).
    #[must_use]
    pub fn max_associations(mut self, n: usize) -> Self {
        self.max_associations = Some(n);
        self
    }
    /// Only accept these networks (AMF).
    #[must_use]
    pub fn peer_allow_list(mut self, nets: impl IntoIterator<Item = Cidr>) -> Self {
        self.peer_allow_list = nets.into_iter().collect();
        self
    }

    /// The transport configuration actually used: `sctp` with the stream counts of `streams`.
    pub fn effective_sctp(&self) -> SctpConfig {
        let mut c = self.sctp.clone();
        c.init.out_streams = self.streams;
        c.init.max_in_streams = self.streams;
        c
    }

    /// Check what this layer adds on top of [`SctpConfig::validate`]. An O-CU's `peers` must be a usable multi-homed
    /// address list (see [`check_peers`]).
    ///
    /// Anything wrong here would otherwise only show up when the connection is attempted.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let bad = |field, reason| Err(ConfigError::Invalid { field, reason });
        if self.streams == 0 {
            return bad("streams", "must be at least 1");
        }
        if self.max_associations == Some(0) {
            return bad("max_associations", "must be at least 1");
        }
        self.retry.validate()?;
        self.effective_sctp().validate()?;
        match self.role {
            Role::Amf if self.sctp.local.is_empty() => Err(ConfigError::NoLocalAddress),
            Role::Ocu => check_peers(&self.peers, &self.sctp.local),
            Role::Amf => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_parse_display_and_match() {
        let n: Cidr = "10.1.0.0/16".parse().unwrap();
        assert_eq!(n.to_string(), "10.1.0.0/16");
        assert!(n.contains("10.1.200.3".parse().unwrap()));
        assert!(!n.contains("10.2.0.1".parse().unwrap()));
        assert!(!n.contains("::1".parse().unwrap()));
        let host: Cidr = "192.0.2.7".parse().unwrap();
        assert!(
            host.contains("192.0.2.7".parse().unwrap())
                && !host.contains("192.0.2.8".parse().unwrap())
        );
        let v6: Cidr = "2001:db8::/32".parse().unwrap();
        assert!(
            v6.contains("2001:db8:ffff::1".parse().unwrap())
                && !v6.contains("2001:db9::1".parse().unwrap())
        );
        let all: Cidr = "0.0.0.0/0".parse().unwrap();
        assert!(all.contains("8.8.8.8".parse().unwrap()));
        // an IPv4 peer seen through a dual-stack socket
        assert!(n.contains("::ffff:10.1.2.3".parse().unwrap()));
        for bad in ["10.0.0.0/33", "nope", "::1/129", "10.0.0.0/x", "/8"] {
            assert!(bad.parse::<Cidr>().is_err(), "{bad}");
        }
    }

    #[test]
    fn role_defaults() {
        let a = NgapConfig::amf();
        assert_eq!(a.sctp.local, vec!["[::]:38412".parse().unwrap()]);
        assert_eq!(a.streams, 8);
        assert_eq!(a.effective_sctp().init.out_streams, 8);
        assert!(NgapConfig::o_cu().sctp.local.is_empty());
        a.validate().unwrap();
    }

    #[test]
    fn validation() {
        assert_eq!(
            NgapConfig::o_cu().validate(),
            Err(ConfigError::NoPeerAddress)
        );
        NgapConfig::o_cu()
            .peers(["10.0.0.1:38412".parse().unwrap()])
            .validate()
            .unwrap();
        assert_eq!(
            NgapConfig::amf().local([]).validate(),
            Err(ConfigError::NoLocalAddress)
        );
        assert!(NgapConfig::amf().streams(0).validate().is_err());
        assert!(NgapConfig::amf().max_associations(0).validate().is_err());
        let mut c = NgapConfig::amf();
        c.retry.factor = 0.0;
        assert!(c.validate().is_err());
    }

    #[test]
    fn an_o_cu_peer_list_is_checked_like_a_local_list() {
        let a = |s: &str| -> SocketAddr { s.parse().unwrap() };
        let ocu = |peers: &[&str]| NgapConfig::o_cu().peers(peers.iter().map(|p| a(p)));
        ocu(&["10.0.0.1:38412", "10.0.1.1:38412"])
            .validate()
            .unwrap();
        assert_eq!(
            ocu(&["10.0.0.1:38412", "[::1]:38412"]).validate(),
            Err(ConfigError::MixedFamilies)
        );
        assert_eq!(
            ocu(&["10.0.0.1:38412", "10.0.1.1:38413"]).validate(),
            Err(ConfigError::DifferentPorts(38412, 38413))
        );
        assert!(matches!(
            ocu(&["10.0.0.1:38412", "10.0.0.1:38412"]).validate(),
            Err(ConfigError::DuplicateAddress(_))
        ));
        // a source address of the other family cannot reach the AMF
        assert_eq!(
            ocu(&["10.0.0.1:38412"]).local([a("[::1]:0")]).validate(),
            Err(ConfigError::MixedFamilies)
        );
        // an AMF does not use `peers`
        NgapConfig::amf()
            .peers([a("10.0.0.1:1"), a("[::1]:1")])
            .validate()
            .unwrap();
    }
}
