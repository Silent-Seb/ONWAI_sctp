//! Socket addresses in the byte layout the kernel uses (`sockaddr_in`, `sockaddr_in6`, `sockaddr_storage`).
//!
//! Pure safe code: the layouts are written out by hand (Linux, `AF_INET` = 2, `AF_INET6` = 10, host-order family,
//! network-order port) so no raw pointer casts are needed anywhere but at the syscall boundary.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use crate::types::SockaddrStorage;

/// `AF_INET`.
pub const AF_INET: u16 = 2;
/// `AF_INET6`.
pub const AF_INET6: u16 = 10;
/// `sizeof(struct sockaddr_in)`.
pub const SOCKADDR_IN_LEN: usize = 16;
/// `sizeof(struct sockaddr_in6)`.
pub const SOCKADDR_IN6_LEN: usize = 28;

/// Append the kernel layout of `addr` to `out`; returns the number of bytes written (16 or 28).
pub fn push_sockaddr(out: &mut Vec<u8>, addr: &SocketAddr) -> usize {
    let start = out.len();
    match addr {
        SocketAddr::V4(a) => {
            out.extend_from_slice(&AF_INET.to_ne_bytes());
            out.extend_from_slice(&a.port().to_be_bytes());
            out.extend_from_slice(&a.ip().octets());
            out.extend_from_slice(&[0u8; 8]);
        }
        SocketAddr::V6(a) => {
            out.extend_from_slice(&AF_INET6.to_ne_bytes());
            out.extend_from_slice(&a.port().to_be_bytes());
            out.extend_from_slice(&a.flowinfo().to_be_bytes());
            out.extend_from_slice(&a.ip().octets());
            out.extend_from_slice(&a.scope_id().to_ne_bytes());
        }
    }
    out.len() - start
}

/// The kernel layout of one address.
pub fn sockaddr_bytes(addr: &SocketAddr) -> Vec<u8> {
    let mut v = Vec::with_capacity(SOCKADDR_IN6_LEN);
    push_sockaddr(&mut v, addr);
    v
}

/// Concatenated kernel layouts of `addrs`, as `bindx` and `connectx` expect them ("packed" array of sockaddrs).
pub fn pack_addrs(addrs: &[SocketAddr]) -> Vec<u8> {
    let mut v = Vec::with_capacity(addrs.len() * SOCKADDR_IN6_LEN);
    for a in addrs {
        push_sockaddr(&mut v, a);
    }
    v
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Decode one address from the start of `buf`; returns it and the number of bytes it occupied.
pub fn parse_sockaddr(buf: &[u8]) -> io::Result<(SocketAddr, usize)> {
    let family = u16::from_ne_bytes(
        buf.get(0..2)
            .ok_or_else(|| invalid("short sockaddr"))?
            .try_into()
            .unwrap(),
    );
    match family {
        AF_INET => {
            let b = buf
                .get(..SOCKADDR_IN_LEN)
                .ok_or_else(|| invalid("short sockaddr_in"))?;
            let port = u16::from_be_bytes([b[2], b[3]]);
            let ip = Ipv4Addr::new(b[4], b[5], b[6], b[7]);
            Ok((SocketAddr::V4(SocketAddrV4::new(ip, port)), SOCKADDR_IN_LEN))
        }
        AF_INET6 => {
            let b = buf
                .get(..SOCKADDR_IN6_LEN)
                .ok_or_else(|| invalid("short sockaddr_in6"))?;
            let port = u16::from_be_bytes([b[2], b[3]]);
            let flow = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);
            let mut o = [0u8; 16];
            o.copy_from_slice(&b[8..24]);
            let scope = u32::from_ne_bytes([b[24], b[25], b[26], b[27]]);
            Ok((
                SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(o), port, flow, scope)),
                SOCKADDR_IN6_LEN,
            ))
        }
        _ => Err(invalid("unsupported address family")),
    }
}

/// Decode `count` addresses laid out back to back (the result of `SCTP_GET_PEER_ADDRS` / `SCTP_GET_LOCAL_ADDRS`).
pub fn unpack_addrs(mut buf: &[u8], count: usize) -> io::Result<Vec<SocketAddr>> {
    let mut v = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        let (a, n) = parse_sockaddr(buf)?;
        v.push(a);
        buf = &buf[n..];
    }
    Ok(v)
}

/// Fill a `sockaddr_storage`-sized array with `addr` (rest zero).
pub fn to_storage(addr: &SocketAddr) -> SockaddrStorage {
    let mut s = [0u8; 128];
    let b = sockaddr_bytes(addr);
    s[..b.len()].copy_from_slice(&b);
    s
}

/// Read a `sockaddr_storage` back into a [`SocketAddr`].
pub fn from_storage(s: &SockaddrStorage) -> io::Result<SocketAddr> {
    parse_sockaddr(s).map(|(a, _)| a)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v4_layout_is_sockaddr_in() {
        let a: SocketAddr = "10.1.2.3:38412".parse().unwrap();
        let b = sockaddr_bytes(&a);
        assert_eq!(b.len(), 16);
        assert_eq!(&b[..2], &AF_INET.to_ne_bytes());
        assert_eq!(&b[2..4], &[0x96, 0x0c]); // 38412 = 0x960c, network order
        assert_eq!(&b[4..8], &[10, 1, 2, 3]);
        assert_eq!(&b[8..], &[0u8; 8]);
    }

    #[test]
    fn round_trip_mixed_list() {
        let list: Vec<SocketAddr> = vec![
            "127.0.0.1:1".parse().unwrap(),
            "[fe80::1%3]:2"
                .parse()
                .unwrap_or_else(|_| "[::1]:2".parse().unwrap()),
            "[2001:db8::7]:65535".parse().unwrap(),
        ];
        let packed = pack_addrs(&list);
        assert_eq!(packed.len(), 16 + 28 + 28);
        assert_eq!(unpack_addrs(&packed, 3).unwrap(), list);
    }

    #[test]
    fn v6_keeps_flowinfo_and_scope() {
        let a = SocketAddr::V6(SocketAddrV6::new("::1".parse().unwrap(), 9, 0x12345, 7));
        assert_eq!(parse_sockaddr(&sockaddr_bytes(&a)).unwrap().0, a);
    }

    #[test]
    fn storage_round_trip() {
        let a: SocketAddr = "192.0.2.9:4242".parse().unwrap();
        assert_eq!(from_storage(&to_storage(&a)).unwrap(), a);
    }

    #[test]
    fn truncated_and_unknown_are_errors() {
        let a: SocketAddr = "[::1]:5".parse().unwrap();
        let b = sockaddr_bytes(&a);
        for n in 0..b.len() {
            assert!(parse_sockaddr(&b[..n]).is_err(), "len {n}");
        }
        assert!(parse_sockaddr(&[1, 0, 0, 0]).is_err()); // AF_UNIX
        assert!(unpack_addrs(&b, 2).is_err());
    }
}
