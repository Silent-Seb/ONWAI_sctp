//! A configured SCTP socket (no I/O yet): creation, option application, local binding and read-back.
//!
//! This is the synchronous half of the crate. The async layer wraps the descriptor with the tokio reactor.

use std::net::SocketAddr;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::time::Duration;

use sctp_sys::sys::{self, Family};
use sctp_sys::*;

use crate::config::{Heartbeat, SctpConfig, check_addr_list};
use crate::error::{ConfigError, Error, Result};

/// A non-blocking one-to-one SCTP socket with the options of an [`SctpConfig`] applied.
#[derive(Debug)]
pub struct SctpSocket {
    fd: OwnedFd,
    family: Family,
}

/// The notifications the crate subscribes to on every socket.
pub(crate) const SUBSCRIBED_EVENTS: [u16; 6] = [
    SCTP_ASSOC_CHANGE,
    SCTP_PEER_ADDR_CHANGE,
    SCTP_SEND_FAILED_EVENT,
    SCTP_REMOTE_ERROR,
    SCTP_SHUTDOWN_EVENT,
    SCTP_PARTIAL_DELIVERY_EVENT,
];

/// Option values as the kernel reports them (see [`SctpSocket::applied`]); used to confirm that a configuration
/// reached the kernel, and handy when diagnosing a deployment.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AppliedOptions {
    /// `SCTP_INITMSG`: requested outbound streams.
    pub out_streams: u16,
    /// `SCTP_INITMSG`: accepted inbound streams.
    pub max_in_streams: u16,
    /// `SCTP_INITMSG`: INIT retransmissions.
    pub max_init_attempts: u16,
    /// `SCTP_INITMSG`: maximum INIT timeout.
    pub max_init_timeout: Duration,
    /// `SCTP_RTOINFO`.
    pub rto_initial: Duration,
    /// `SCTP_RTOINFO`.
    pub rto_min: Duration,
    /// `SCTP_RTOINFO`.
    pub rto_max: Duration,
    /// `SCTP_ASSOCINFO`.
    pub assoc_max_retrans: u16,
    /// `SCTP_PEER_ADDR_PARAMS`.
    pub path_max_retrans: u16,
    /// `SCTP_PEER_ADDR_PARAMS`: the interval, and whether heartbeats are enabled.
    pub heartbeat_interval: Duration,
    /// Heartbeats enabled (`SPP_HB_ENABLE`).
    pub heartbeat_enabled: bool,
    /// `SCTP_DELAYED_SACK`.
    pub sack_delay: Duration,
    /// `SCTP_DELAYED_SACK`.
    pub sack_freq: u32,
    /// `SCTP_NODELAY`.
    pub nodelay: bool,
    /// `SO_SNDBUF` (the kernel reports twice the requested value).
    pub send_buffer: usize,
    /// `SO_RCVBUF` (the kernel reports twice the requested value).
    pub recv_buffer: usize,
    /// DSCP from `IP_TOS` / `IPV6_TCLASS`.
    pub dscp: u8,
    /// `SO_REUSEADDR`.
    pub reuse_addr: bool,
    /// `SCTP_FRAGMENT_INTERLEAVE` level.
    pub fragment_interleave: u32,
    /// `SCTP_RECVRCVINFO`.
    pub recv_rcvinfo: bool,
}

fn ms(d: Duration) -> u32 {
    d.as_millis().min(u32::MAX as u128) as u32
}

impl SctpSocket {
    /// Create a socket of the given family.
    pub fn new(family: Family) -> Result<Self> {
        Ok(Self {
            fd: sys::socket(family)
                .map_err(|e| Error::from_socket_creation_in(e, family == Family::V6))?,
            family,
        })
    }

    /// Create a socket for `addrs` (all one family) and apply `cfg`. Use [`SctpSocket::new`] for the wildcard case.
    pub fn configured(addrs: &[SocketAddr], cfg: &SctpConfig) -> Result<Self> {
        cfg.validate()?;
        check_addr_list(addrs)?;
        let family = addrs
            .first()
            .or(cfg.local.first())
            .map_or(Family::V4, Family::of);
        let s = Self::new(family)?;
        s.configure(cfg)?;
        Ok(s)
    }

    /// The address family.
    pub fn family(&self) -> Family {
        self.family
    }
    /// Borrow the descriptor.
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
    /// Take the descriptor.
    pub fn into_fd(self) -> OwnedFd {
        self.fd
    }
    /// Wrap a descriptor that is already an SCTP socket (an accepted association).
    pub fn from_fd(fd: OwnedFd, family: Family) -> Self {
        Self { fd, family }
    }

    /// Apply every option of `cfg` that belongs on the socket (before `bind` / `connect`). A failing option is
    /// reported by name ([`Error::SocketOption`]).
    pub fn configure(&self, cfg: &SctpConfig) -> Result<()> {
        cfg.validate()?;
        let fd = self.fd();
        let on = |b: bool| i32::from(b);
        let opt = |name: &'static str, r: std::io::Result<()>| {
            r.map_err(|source| Error::SocketOption {
                option: name,
                source,
            })
        };
        fn get<T>(name: &'static str, r: std::io::Result<T>) -> Result<T> {
            r.map_err(|source| Error::SocketOption {
                option: name,
                source,
            })
        }

        opt(
            "SO_REUSEADDR",
            sys::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                &on(cfg.reuse_addr),
            ),
        )?;
        if self.family == Family::V6 {
            opt(
                "IPV6_V6ONLY",
                sys::setsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_V6ONLY,
                    &on(cfg.ipv6_only),
                ),
            )?;
        }
        if let Some(n) = cfg.send_buffer {
            opt(
                "SO_SNDBUF",
                sys::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    &(n.min(i32::MAX as usize) as i32),
                ),
            )?;
        }
        if let Some(n) = cfg.recv_buffer {
            opt(
                "SO_RCVBUF",
                sys::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    &(n.min(i32::MAX as usize) as i32),
                ),
            )?;
        }
        if let Some(dev) = &cfg.bind_device {
            opt(
                "SO_BINDTODEVICE",
                sys::setsockopt_bytes(fd, libc::SOL_SOCKET, libc::SO_BINDTODEVICE, dev.as_bytes()),
            )?;
        }
        if let Some(dscp) = cfg.dscp {
            let tos = i32::from(dscp) << 2;
            match self.family {
                Family::V4 => opt(
                    "IP_TOS",
                    sys::setsockopt(fd, libc::IPPROTO_IP, libc::IP_TOS, &tos),
                )?,
                Family::V6 => opt(
                    "IPV6_TCLASS",
                    sys::setsockopt(fd, libc::IPPROTO_IPV6, libc::IPV6_TCLASS, &tos),
                )?,
            }
        }

        // SCTP_INITMSG: zero fields mean "keep the kernel value"
        let init = SctpInitmsg {
            sinit_num_ostreams: cfg.init.out_streams,
            sinit_max_instreams: cfg.init.max_in_streams,
            sinit_max_attempts: cfg.init.max_attempts.unwrap_or(0),
            sinit_max_init_timeo: cfg
                .init
                .max_init_timeout
                .map_or(0, |d| d.as_millis() as u16),
        };
        opt(
            "SCTP_INITMSG",
            sys::setsockopt(fd, SOL_SCTP, SCTP_INITMSG, &init),
        )?;

        if cfg.rto.initial.is_some() || cfg.rto.min.is_some() || cfg.rto.max.is_some() {
            let mut r: SctpRtoinfo = get(
                "SCTP_RTOINFO",
                sys::getsockopt(fd, SOL_SCTP, SCTP_RTOINFO, SctpRtoinfo::default()),
            )?;
            if let Some(v) = cfg.rto.initial {
                r.srto_initial = ms(v);
            }
            if let Some(v) = cfg.rto.min {
                r.srto_min = ms(v);
            }
            if let Some(v) = cfg.rto.max {
                r.srto_max = ms(v);
            }
            opt(
                "SCTP_RTOINFO",
                sys::setsockopt(fd, SOL_SCTP, SCTP_RTOINFO, &r),
            )?;
        }
        if let Some(n) = cfg.assoc_max_retrans {
            let mut a: SctpAssocparams = get(
                "SCTP_ASSOCINFO",
                sys::getsockopt(fd, SOL_SCTP, SCTP_ASSOCINFO, SctpAssocparams::default()),
            )?;
            a.sasoc_asocmaxrxt = n;
            opt(
                "SCTP_ASSOCINFO",
                sys::setsockopt(fd, SOL_SCTP, SCTP_ASSOCINFO, &a),
            )?;
        }
        if cfg.heartbeat != Heartbeat::Kernel || cfg.path_max_retrans.is_some() {
            let mut p = SctpPaddrparams::default();
            match cfg.heartbeat {
                Heartbeat::Kernel => {}
                Heartbeat::Disabled => p.spp_flags |= SPP_HB_DISABLE,
                Heartbeat::Every(d) => {
                    p.spp_flags |= SPP_HB_ENABLE;
                    p.spp_hbinterval = ms(d);
                }
            }
            p.spp_pathmaxrxt = cfg.path_max_retrans.unwrap_or(0);
            opt(
                "SCTP_PEER_ADDR_PARAMS",
                sys::setsockopt(fd, SOL_SCTP, SCTP_PEER_ADDR_PARAMS, &p),
            )?;
        }
        if cfg.sack_delay.is_some() || cfg.sack_freq.is_some() {
            let mut s: SctpSackInfo = get(
                "SCTP_DELAYED_SACK",
                sys::getsockopt(fd, SOL_SCTP, SCTP_DELAYED_ACK_TIME, SctpSackInfo::default()),
            )?;
            if let Some(d) = cfg.sack_delay {
                s.sack_delay = ms(d);
            }
            if let Some(f) = cfg.sack_freq {
                s.sack_freq = f;
            }
            opt(
                "SCTP_DELAYED_SACK",
                sys::setsockopt(fd, SOL_SCTP, SCTP_DELAYED_ACK_TIME, &s),
            )?;
        }
        opt(
            "SCTP_NODELAY",
            sys::setsockopt(fd, SOL_SCTP, SCTP_NODELAY, &on(cfg.nodelay)),
        )?;

        // what the wrapper itself relies on, independent of the configuration
        opt(
            "SCTP_RECVRCVINFO",
            sys::setsockopt(fd, SOL_SCTP, SCTP_RECVRCVINFO, &1i32),
        )?;
        // a plain int on Linux (0, 1 or 2), not the `sctp_assoc_value` some documents show
        opt(
            "SCTP_FRAGMENT_INTERLEAVE",
            sys::setsockopt(fd, SOL_SCTP, SCTP_FRAGMENT_INTERLEAVE, &1i32),
        )?;
        for t in SUBSCRIBED_EVENTS {
            opt("SCTP_EVENT", sys::set_event(fd, t, true))?;
        }
        Ok(())
    }

    /// Bind the first address with `bind(2)` and add the others with `bindx`. An empty list leaves the socket unbound.
    pub fn bind_local(&self, addrs: &[SocketAddr]) -> Result<()> {
        check_addr_list(addrs)?;
        let Some((first, rest)) = addrs.split_first() else {
            return Ok(());
        };
        sys::bind(self.fd(), first)?;
        if !rest.is_empty() {
            // an ephemeral port chosen by the first bind() must be shared by the others
            let port = sys::local_addr(self.fd())?.port();
            let rest: Vec<SocketAddr> = rest
                .iter()
                .map(|a| {
                    let mut a = *a;
                    a.set_port(port);
                    a
                })
                .collect();
            sys::bindx(self.fd(), &rest, SCTP_BINDX_ADD_ADDR)?;
        }
        Ok(())
    }

    /// Read the options back from the kernel.
    pub fn applied(&self) -> Result<AppliedOptions> {
        read_applied(self.fd(), self.family)
    }

    /// The configured addresses a listener must have: errors if `local` is empty.
    pub fn require_local(cfg: &SctpConfig) -> Result<()> {
        if cfg.local.is_empty() {
            return Err(ConfigError::NoLocalAddress.into());
        }
        Ok(())
    }
}

/// Read the options of any SCTP socket back from the kernel.
pub fn read_applied(fd: BorrowedFd<'_>, family: Family) -> Result<AppliedOptions> {
    {
        let init = sys::getsockopt(fd, SOL_SCTP, SCTP_INITMSG, SctpInitmsg::default())?;
        let rto = sys::getsockopt(fd, SOL_SCTP, SCTP_RTOINFO, SctpRtoinfo::default())?;
        let assoc = sys::getsockopt(fd, SOL_SCTP, SCTP_ASSOCINFO, SctpAssocparams::default())?;
        let pp = sys::getsockopt(
            fd,
            SOL_SCTP,
            SCTP_PEER_ADDR_PARAMS,
            SctpPaddrparams::default(),
        )?;
        let sack = sys::getsockopt(fd, SOL_SCTP, SCTP_DELAYED_ACK_TIME, SctpSackInfo::default())?;
        let int = |level, opt| sys::getsockopt(fd, level, opt, 0i32);
        let tos = match family {
            Family::V4 => int(libc::IPPROTO_IP, libc::IP_TOS)?,
            Family::V6 => int(libc::IPPROTO_IPV6, libc::IPV6_TCLASS)?,
        };
        let (hb, flags, path) = (pp.spp_hbinterval, pp.spp_flags, pp.spp_pathmaxrxt);
        let d = |v: u32| Duration::from_millis(u64::from(v));
        Ok(AppliedOptions {
            out_streams: init.sinit_num_ostreams,
            max_in_streams: init.sinit_max_instreams,
            max_init_attempts: init.sinit_max_attempts,
            max_init_timeout: d(u32::from(init.sinit_max_init_timeo)),
            rto_initial: d(rto.srto_initial),
            rto_min: d(rto.srto_min),
            rto_max: d(rto.srto_max),
            assoc_max_retrans: assoc.sasoc_asocmaxrxt,
            path_max_retrans: path,
            heartbeat_interval: d(hb),
            heartbeat_enabled: flags & SPP_HB_ENABLE != 0,
            sack_delay: d(sack.sack_delay),
            sack_freq: sack.sack_freq,
            nodelay: int(SOL_SCTP, SCTP_NODELAY)? != 0,
            send_buffer: int(libc::SOL_SOCKET, libc::SO_SNDBUF)?.max(0) as usize,
            recv_buffer: int(libc::SOL_SOCKET, libc::SO_RCVBUF)?.max(0) as usize,
            dscp: (tos >> 2) as u8,
            reuse_addr: int(libc::SOL_SOCKET, libc::SO_REUSEADDR)? != 0,
            fragment_interleave: int(SOL_SCTP, SCTP_FRAGMENT_INTERLEAVE)? as u32,
            recv_rcvinfo: int(SOL_SCTP, SCTP_RECVRCVINFO)? != 0,
        })
    }
}
