//! Makes the kernel resolve an on-link address the neighbour table has no MAC for, so that the
//! first DNS query from a device's new address can be told whose it is (#2175).
//!
//! Adding a neighbour entry over netlink needs `CAP_NET_ADMIN`, which the edge doesn't have. Any
//! process can have the kernel resolve an address by sending to it, as the `REFUSED` reply does. So
//! the edge sends one empty datagram to the discard port, on the link the query came in on and
//! with a hop limit of 1: no router forwards it. The neighbour watch then reports the MAC.
//!
//! The source of a UDP query can be forged, so what this costs is bounded ([`MAX_ADDRESSES`],
//! [`MAX_QUERIES`], [`WAIT`]). Past a bound the query is refused at once. The
//! refusal itself makes the kernel resolve the same address, so a forged source adds no neighbour
//! entries this way, only one empty datagram per attempt.

use std::io;
use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::os::fd::AsRawFd as _;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use nix::libc;
use nix::sys::socket::{ControlMessage, MsgFlags, SockaddrStorage, sendmsg};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::sync::broadcast::error::RecvError;
use tokio::time::Instant;

use crate::neighbours::Neighbours;

/// How long a query waits for its source's MAC. A device that has just sent a query answers within
/// milliseconds, or at a Wi-Fi access point's next multicast delivery (some 100 to 200 ms). The kernel
/// asks again only after 1 s, and resolvers retry after a second or more, so waiting longer gains
/// little.
pub const WAIT: Duration = Duration::from_millis(250);
/// Most addresses being resolved at once.
pub const MAX_ADDRESSES: usize = 32;
/// Most queries that wait for one address: a device asks for A, AAAA and HTTPS at once, often for
/// more than one name.
pub const MAX_QUERIES: u32 = 8;
/// The discard service: nothing answers there.
const PORT: u16 = 9;

struct Attempt {
    link: u32,
    ip: IpAddr,
    /// When its queries stop waiting. It keeps its place until then, resolved or not, which also
    /// bounds the datagrams sent over time.
    until: Instant,
    queries: u32,
}

/// The addresses being resolved.
#[derive(Default)]
pub struct Resolving(Mutex<Vec<Attempt>>);

impl Resolving {
    /// Joins the attempt for `ip` on `link`, or starts one with `send`: when to stop waiting.
    /// `None` past a bound, or when nothing could be sent.
    fn join(&self, link: u32, ip: IpAddr, send: impl FnOnce() -> io::Result<()>) -> Option<Instant> {
        let now = Instant::now();
        let mut attempts = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        attempts.retain(|a| a.until > now);
        if let Some(a) = attempts.iter_mut().find(|a| a.link == link && a.ip == ip) {
            if a.queries >= MAX_QUERIES {
                return None;
            }
            a.queries += 1;
            return Some(a.until);
        }
        if attempts.len() >= MAX_ADDRESSES {
            return None;
        }
        if let Err(e) = send() {
            tracing::debug!("resolving a neighbour: {e}");
            return None;
        }
        let until = now + WAIT;
        attempts.push(Attempt {
            link,
            ip,
            until,
            queries: 1,
        });
        Some(until)
    }
}

/// Has the kernel resolve `ip` on `link` and waits until `neighbours` holds its MAC there, for
/// [`WAIT`] at most. The caller looks at the table again, whatever came of it.
pub async fn resolve(neighbours: &Neighbours, link: u32, ip: IpAddr) {
    // Before anything is sent: no event is missed.
    let mut events = neighbours.subscribe();
    let Some(until) = neighbours
        .resolving
        .join(link, ip, || send(link, SocketAddr::new(ip, PORT)))
    else {
        return;
    };
    // The time is checked here too: `timeout_at` alone lets a queue of other addresses' events run on.
    while Instant::now() < until && neighbours.snapshot().mac_on(link, &ip).is_none() {
        match tokio::time::timeout_at(until, events.recv()).await {
            Ok(Ok(_) | Err(RecvError::Lagged(_))) => {}
            Ok(Err(RecvError::Closed)) | Err(_) => return,
        }
    }
}

/// Sends an empty datagram to `to` out of `link`, never past it.
fn send(link: u32, to: SocketAddr) -> io::Result<()> {
    let s = Socket::new(Domain::for_address(to), Type::DGRAM, Some(Protocol::UDP))?;
    s.set_nonblocking(true)?;
    let flags = MsgFlags::empty();
    // `IP_PKTINFO` names the link: `SO_BINDTODEVICE` needs `CAP_NET_RAW` before Linux 5.7.
    match to {
        SocketAddr::V4(_) => {
            s.set_ttl_v4(1)?;
            let info = libc::in_pktinfo {
                ipi_ifindex: i32::try_from(link).map_err(io::Error::other)?,
                ipi_spec_dst: libc::in_addr { s_addr: 0 },
                ipi_addr: libc::in_addr { s_addr: 0 },
            };
            let control = [ControlMessage::Ipv4PacketInfo(&info)];
            sendmsg(
                s.as_raw_fd(),
                &[],
                &control,
                flags,
                Some(&SockaddrStorage::from(to)),
            )?;
        }
        SocketAddr::V6(v6) => {
            s.set_unicast_hops_v6(1)?;
            let info = libc::in6_pktinfo {
                ipi6_addr: libc::in6_addr { s6_addr: [0; 16] },
                ipi6_ifindex: link,
            };
            let control = [ControlMessage::Ipv6PacketInfo(&info)];
            // A link-local address means nothing without its link.
            let to = SocketAddrV6::new(*v6.ip(), v6.port(), 0, link);
            sendmsg(
                s.as_raw_fd(),
                &[],
                &control,
                flags,
                Some(&SockaddrStorage::from(to)),
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: usize) -> IpAddr {
        IpAddr::from([192, 0, 2, u8::try_from(n).unwrap()])
    }

    /// One datagram per address at a time, whose wait later queries share, and an immediate
    /// refusal past either bound. A place is free again once its wait is over.
    #[tokio::test(start_paused = true)]
    async fn attempts_are_shared_and_bounded() {
        let r = Resolving::default();
        let mut sent = 0;
        let mut join = |link, n| {
            r.join(link, ip(n), || {
                sent += 1;
                Ok(())
            })
        };
        let start = Instant::now();
        assert_eq!(join(1, 0), Some(start + WAIT));
        tokio::time::advance(WAIT / 2).await;
        for _ in 1..MAX_QUERIES {
            assert_eq!(join(1, 0), Some(start + WAIT), "shares the first one's wait");
        }
        assert_eq!(join(1, 0), None, "too many queries for one address");
        // The same address on another link is another device's.
        assert_eq!(join(2, 0), Some(Instant::now() + WAIT));
        for n in 2..MAX_ADDRESSES {
            assert!(join(1, n).is_some());
        }
        assert_eq!(join(1, MAX_ADDRESSES), None, "too many addresses");
        tokio::time::advance(WAIT / 2).await;
        assert!(join(1, MAX_ADDRESSES).is_some(), "the first one's place");
        assert_eq!(join(1, 0), None, "full again");
        assert_eq!(sent, MAX_ADDRESSES + 1);
    }

    #[test]
    fn a_failed_send_holds_no_place() {
        let r = Resolving::default();
        assert_eq!(
            r.join(1, ip(0), || Err(io::ErrorKind::NetworkUnreachable.into())),
            None
        );
        assert!(r.0.lock().unwrap().is_empty());
    }

    /// The datagram is empty and leaves by the link named, or not at all.
    #[test]
    fn the_datagram_is_held_to_its_link() {
        let lo = nix::net::if_::if_nametoindex("lo").unwrap();
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let to = std::net::UdpSocket::bind(bind).unwrap();
            to.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let at = to.local_addr().unwrap();
            send(lo, at).unwrap();
            assert_eq!(to.recv_from(&mut [0; 8]).unwrap().0, 0, "{bind}");
            assert!(send(i32::MAX as u32, at).is_err(), "{bind}: no such link");
        }
    }
}
