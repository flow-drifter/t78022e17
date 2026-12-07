//! The UDP source-endpoint policy (edge.md §16 "Not an open resolver"; issue #193): a datagram
//! whose source can't be an ordinary unicast DNS client is dropped before it is parsed or
//! answered, and counted as `rejected`. Replying to such a source would aim the reply at a whole
//! segment, at no one, or back at this host, so it is never generated.
//!
//! Rejected sources, judged on the canonical address (an IPv4-mapped IPv6 address from a
//! dual-stack socket as its IPv4 address):
//! - port 0, which no socket sends from;
//! - the unspecified addresses `0.0.0.0` and `::`, and the rest of `0.0.0.0/8` ("this host on
//!   this network", a source only while a host learns its address, RFC 1122 §3.2.1.3);
//! - multicast addresses (`224.0.0.0/4`, `ff00::/8`), never a source (RFC 1122 §3.2.1.3,
//!   RFC 4291 §2.7);
//! - the IPv4 limited broadcast `255.255.255.255`, and the directed broadcast address of any
//!   subnet configured on this host, whatever interface the datagram arrived on: the kernel's own
//!   source validation rejects these too, since a broadcast route isn't per interface. They come
//!   from the interface table, so they count once it has been read; it is read every 30 s, so a
//!   subnet added since counts within 30 s. /31 and /32 networks have no broadcast address
//!   (RFC 3021).
//!
//! Loopback, link-local, private and global unicast sources pass, so LAN clients, local tools and
//! the watchdog's loopback test query are untouched. Stream listeners need no such check: a TCP
//! connection completes only with a reachable unicast peer.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use crate::dns::interfaces::{Interfaces, Snapshot};

/// Why a datagram's source was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadSource {
    PortZero,
    Unspecified,
    Multicast,
    Broadcast,
}

/// The policy for a datagram from `src`. `Ok` when the source may be a unicast DNS client.
pub fn check(src: SocketAddr, interfaces: &Interfaces) -> Result<(), BadSource> {
    check_in(src, &interfaces.snapshot())
}

/// [`check`] evaluated against a pre-captured interface [`Snapshot`] so callers combining source
/// validation with another interface lookup observe one consistent generation.
pub fn check_in(src: SocketAddr, interfaces: &Snapshot) -> Result<(), BadSource> {
    classify(src, |v4| interfaces.is_local_broadcast(v4))
}

/// [`check`] with the directed-broadcast test supplied: `directed(ip)` is true when `ip` is the
/// broadcast address of a local subnet.
pub fn classify(src: SocketAddr, directed: impl FnOnce(Ipv4Addr) -> bool) -> Result<(), BadSource> {
    if src.port() == 0 {
        return Err(BadSource::PortZero);
    }
    match src.ip().to_canonical() {
        IpAddr::V4(v4) => {
            if v4.octets()[0] == 0 {
                Err(BadSource::Unspecified)
            } else if v4.is_multicast() {
                Err(BadSource::Multicast)
            } else if v4.is_broadcast() || directed(v4) {
                Err(BadSource::Broadcast)
            } else {
                Ok(())
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() {
                Err(BadSource::Unspecified)
            } else if v6.is_multicast() {
                Err(BadSource::Multicast)
            } else {
                Ok(())
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;

    use super::*;

    pub(crate) fn at(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn judge(s: &str) -> Result<(), BadSource> {
        classify(at(s), |ip| ip == Ipv4Addr::new(192, 168, 1, 255))
    }

    #[test]
    fn unicast_clients_pass() {
        for s in [
            "192.168.1.20:53000",
            "10.0.0.1:1",
            "127.0.0.1:40000",
            "169.254.3.4:5353",
            "93.184.216.34:443",
            "[::1]:40000",
            "[fe80::1]:53000",
            "[fd00::20]:53000",
            "[2001:db8::1]:53000",
            "[::ffff:192.168.1.20]:53000",
            // A subnet's all-zeros host address isn't a broadcast address: only broadcasts are
            // ruled out as sources (RFC 1122 §3.2.1.3).
            "192.168.1.0:53000",
        ] {
            assert_eq!(judge(s), Ok(()), "{s}");
        }
    }

    #[test]
    fn invalid_sources_are_rejected() {
        for (s, why) in [
            ("192.168.1.20:0", BadSource::PortZero),
            ("[::1]:0", BadSource::PortZero),
            ("0.0.0.0:53000", BadSource::Unspecified),
            ("0.1.2.3:53000", BadSource::Unspecified),
            ("[::]:53000", BadSource::Unspecified),
            ("[::ffff:0.0.0.0]:53000", BadSource::Unspecified),
            ("224.0.0.251:5353", BadSource::Multicast),
            ("239.255.255.250:1900", BadSource::Multicast),
            ("[ff02::fb]:5353", BadSource::Multicast),
            ("[::ffff:224.0.0.1]:53000", BadSource::Multicast),
            ("255.255.255.255:53000", BadSource::Broadcast),
            ("[::ffff:255.255.255.255]:53000", BadSource::Broadcast),
            ("192.168.1.255:53000", BadSource::Broadcast),
            ("[::ffff:192.168.1.255]:53000", BadSource::Broadcast),
        ] {
            assert_eq!(judge(s), Err(why), "{s}");
        }
    }

    /// The interface table: br0 192.168.1.0/24 and 10.9.0.0/31, wg0 10.10.0.0/24 and
    /// 10.10.1.7/32, fd00::/64.
    pub(crate) fn table() -> Arc<Interfaces> {
        let ifs = Interfaces::new();
        let mut t = crate::dns::interfaces::Table::default();
        t.names.insert(2, "br0".into());
        t.names.insert(3, "wg0".into());
        t.nets.push(("192.168.1.0/24".parse().unwrap(), 2));
        t.nets.push(("10.9.0.0/31".parse().unwrap(), 2));
        t.nets.push(("10.10.0.0/24".parse().unwrap(), 3));
        t.nets.push(("10.10.1.7/32".parse().unwrap(), 3));
        t.nets.push(("fd00::/64".parse().unwrap(), 2));
        ifs.set(t);
        ifs
    }

    #[test]
    fn directed_broadcasts_of_any_local_subnet_are_rejected() {
        let ifs = table();
        // Each local subnet's broadcast, whatever interface it arrives on.
        for s in [
            "192.168.1.255:53000",
            "10.10.0.255:53000",
            "[::ffff:10.10.0.255]:53000",
        ] {
            assert_eq!(check(at(s), &ifs), Err(BadSource::Broadcast), "{s}");
        }
        // A broadcast address of a subnet that isn't local is an ordinary address here.
        assert_eq!(check(at("172.16.0.255:53000"), &ifs), Ok(()));
        // /31 and /32 networks have no broadcast address (RFC 3021).
        assert_eq!(check(at("10.9.0.1:53000"), &ifs), Ok(()));
        assert_eq!(check(at("10.10.1.7:53000"), &ifs), Ok(()));
        // Before the table is read, only the fixed rules apply.
        let empty = Interfaces::new();
        assert_eq!(check(at("192.168.1.255:53000"), &empty), Ok(()));
        assert_eq!(check(at("0.0.0.0:53"), &empty), Err(BadSource::Unspecified));
    }
}
