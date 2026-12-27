//! Who owns a local socket, as the kernel says (`NETLINK_SOCK_DIAG`, `inet_diag`): its owner's
//! UID, its inode and, where the kernel reports it, its cgroup (v2) id.
//!
//! A query from a loopback or own address came from a socket on this host. The kernel's socket
//! table names that socket's owner; nothing a remote sender controls appears there. Only what
//! the kernel answers counts: no answer (the socket closed, a kernel without the lookup, a
//! read that failed) proves nothing.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use rustix::fd::OwnedFd;
use rustix::net::netlink::{self, SocketAddrNetlink};
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};

/// The transport of a socket to look up.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Transport {
    Udp,
    Tcp,
}

/// A local socket's owner as the kernel reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Owner {
    pub uid: u32,
    pub inode: u32,
    /// The socket's cgroup v2 id (`INET_DIAG_CGROUP_ID`); `None` where the kernel doesn't say.
    pub cgroup: Option<u64>,
}

/// A bound or listening socket: its local address and owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bound {
    pub transport: Transport,
    pub local: SocketAddr,
    pub owner: Owner,
}

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_DUMP_INTR: u16 = 0x10;
const NLM_F_DUMP: u16 = 0x300;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
const TCP_ESTABLISHED: u32 = 1;
const TCP_CLOSE: u32 = 7;
const TCP_LISTEN: u32 = 10;
const INET_DIAG_CGROUP_ID: u16 = 21;
const HDR: usize = 16;
const REQ: usize = 56;
const MSG: usize = 72;
/// How long one kernel answer may take.
const TIMEOUT: Duration = Duration::from_millis(200);

fn family(ip: IpAddr) -> u8 {
    if ip.is_ipv4() { AF_INET } else { AF_INET6 }
}

fn proto(t: Transport) -> u8 {
    match t {
        Transport::Udp => IPPROTO_UDP,
        Transport::Tcp => IPPROTO_TCP,
    }
}

/// The 16 address bytes of `inet_diag_sockid` (IPv4 in the first four).
fn addr_bytes(ip: IpAddr) -> [u8; 16] {
    let mut b = [0u8; 16];
    match ip {
        IpAddr::V4(v4) => b[..4].copy_from_slice(&v4.octets()),
        IpAddr::V6(v6) => b = v6.octets(),
    }
    b
}

/// One `SOCK_DIAG_BY_FAMILY` request: `inet_diag_req_v2` for `family`/`transport` in `states`,
/// with `src`/`dst` as `inet_diag_sockid` gives them (ports big-endian, no cookie).
fn request(
    family: u8,
    transport: Transport,
    states: u32,
    dump: bool,
    src: Option<SocketAddr>,
    dst: Option<SocketAddr>,
) -> Vec<u8> {
    let mut b = Vec::with_capacity(HDR + REQ);
    let len = u32::try_from(HDR + REQ).unwrap_or(u32::MAX);
    b.extend_from_slice(&len.to_ne_bytes());
    b.extend_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    let flags = if dump {
        NLM_F_REQUEST | NLM_F_DUMP
    } else {
        NLM_F_REQUEST
    };
    b.extend_from_slice(&flags.to_ne_bytes());
    b.extend_from_slice(&1u32.to_ne_bytes()); // seq
    b.extend_from_slice(&0u32.to_ne_bytes()); // pid: the kernel's
    b.push(family);
    b.push(proto(transport));
    b.push(0); // idiag_ext
    b.push(0);
    b.extend_from_slice(&states.to_ne_bytes());
    b.extend_from_slice(&src.map_or(0, |s| s.port()).to_be_bytes());
    b.extend_from_slice(&dst.map_or(0, |s| s.port()).to_be_bytes());
    b.extend_from_slice(&src.map_or([0; 16], |s| addr_bytes(s.ip())));
    b.extend_from_slice(&dst.map_or([0; 16], |s| addr_bytes(s.ip())));
    b.extend_from_slice(&0u32.to_ne_bytes()); // idiag_if
    b.extend_from_slice(&u32::MAX.to_ne_bytes()); // INET_DIAG_NOCOOKIE
    b.extend_from_slice(&u32::MAX.to_ne_bytes());
    b
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn ip_at(family: u8, b: &[u8], at: usize) -> Option<IpAddr> {
    let raw: [u8; 16] = b.get(at..at + 16)?.try_into().ok()?;
    match family {
        AF_INET => Some(IpAddr::from([raw[0], raw[1], raw[2], raw[3]])),
        AF_INET6 => Some(IpAddr::from(raw).to_canonical()),
        _ => None,
    }
}

/// One `inet_diag_msg` with its attributes: (local address, owner).
fn parse_msg(m: &[u8]) -> Option<(SocketAddr, Owner)> {
    if m.len() < MSG {
        return None;
    }
    let fam = m[0];
    let sport = u16::from_be_bytes([m[4], m[5]]);
    let local = SocketAddr::new(ip_at(fam, m, 8)?, sport);
    let uid = u32_at(m, 64)?;
    let inode = u32_at(m, 68)?;
    let mut cgroup = None;
    let mut at = MSG;
    while at + 4 <= m.len() {
        let len = usize::from(u16_at(m, at)?);
        let kind = u16_at(m, at + 2)?;
        if len < 4 || at + len > m.len() {
            break;
        }
        if kind == INET_DIAG_CGROUP_ID && len >= 12 {
            cgroup = Some(u64::from_ne_bytes(m.get(at + 4..at + 12)?.try_into().ok()?));
        }
        at += (len + 3) & !3;
    }
    Some((local, Owner { uid, inode, cgroup }))
}

/// What one netlink reply carried.
#[derive(Debug, Default, PartialEq, Eq)]
struct Parsed {
    sockets: Vec<(SocketAddr, Owner)>,
    /// `NLMSG_DONE`, or an error: no more parts.
    done: bool,
    /// The kernel's error (negated errno), other than "none found".
    error: Option<i32>,
}

/// Parses the netlink messages in `buf`.
fn parse(buf: &[u8], dump: bool) -> Parsed {
    let mut p = Parsed::default();
    let mut at = 0;
    while at + HDR <= buf.len() {
        let (Some(len), Some(kind), Some(flags)) =
            (u32_at(buf, at), u16_at(buf, at + 4), u16_at(buf, at + 6))
        else {
            break;
        };
        let len = usize::try_from(len).unwrap_or(0);
        if len < HDR || at + len > buf.len() {
            break;
        }
        if dump && (flags & NLM_F_DUMP_INTR) != 0 && p.error.is_none() {
            p.error = Some(-4); // EINTR: dump was interrupted and may be incomplete
        }
        let body = &buf[at + HDR..at + len];
        match kind {
            NLMSG_DONE => {
                p.done = true;
                let code = body
                    .get(..4)
                    .and_then(|b| b.try_into().ok())
                    .map(i32::from_ne_bytes);
                match code {
                    Some(0) => {}
                    Some(e) => p.error = Some(e),
                    None => p.error = Some(-5), // EIO: truncated NLMSG_DONE
                }
            }
            NLMSG_ERROR => {
                p.done = true;
                let errno = body
                    .get(..4)
                    .and_then(|b| b.try_into().ok())
                    .map(i32::from_ne_bytes);
                match errno {
                    Some(0) => {}
                    // ENOENT means "no such socket" only for single-socket lookups; on a dump
                    // it indicates a missing diag module or failure to list sockets.
                    Some(-2) if !dump => {}
                    Some(e) => p.error = Some(e),
                    None => p.error = Some(-5), // EIO: truncated NLMSG_ERROR
                }
            }
            SOCK_DIAG_BY_FAMILY => p.sockets.extend(parse_msg(body)),
            _ => {}
        }
        at += (len + 3) & !3;
    }
    p
}

/// Why the kernel couldn't be asked.
#[derive(Debug, PartialEq, Eq)]
pub struct Unavailable(pub String);

fn open() -> Result<OwnedFd, Unavailable> {
    let fd = rustix::net::socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        Some(netlink::SOCK_DIAG),
    )
    .map_err(|e| Unavailable(format!("sock_diag socket: {e}")))?;
    rustix::net::sockopt::set_socket_timeout(&fd, rustix::net::sockopt::Timeout::Recv, Some(TIMEOUT))
        .map_err(|e| Unavailable(format!("sock_diag timeout: {e}")))?;
    Ok(fd)
}

/// Sends `req` and collects every socket the replies name.
fn exchange(req: &[u8], dump: bool) -> Result<Vec<(SocketAddr, Owner)>, Unavailable> {
    let fd = open()?;
    rustix::net::sendto(&fd, req, SendFlags::empty(), &SocketAddrNetlink::new(0, 0))
        .map_err(|e| Unavailable(format!("sock_diag send: {e}")))?;
    let mut out = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let (n, _) = rustix::net::recv(&fd, &mut buf[..], RecvFlags::empty())
            .map_err(|e| Unavailable(format!("sock_diag receive: {e}")))?;
        let p = parse(&buf[..n.min(buf.len())], dump);
        if let Some(e) = p.error {
            return Err(Unavailable(format!("sock_diag error {e}")));
        }
        out.extend(p.sockets);
        if p.done || !dump {
            return Ok(out);
        }
        if n == 0 {
            return Err(Unavailable("sock_diag dump ended without NLMSG_DONE".into()));
        }
    }
}

/// The owner of the local socket that sent from `peer` to `ours` (the address the query
/// arrived at) over `transport`: `Ok(None)` when the kernel knows no such socket on this host.
pub fn owner_of(
    transport: Transport,
    peer: SocketAddr,
    ours: SocketAddr,
) -> Result<Option<Owner>, Unavailable> {
    let (peer, ours) = (canonical(peer), canonical(ours));
    if family(peer.ip()) != family(ours.ip()) {
        return Ok(None);
    }
    // UDP's lookup takes the socket's remote side as `src` (swapped "for historical reasons");
    // TCP's takes its local side.
    let (src, dst, states) = match transport {
        Transport::Udp => (ours, peer, u32::MAX),
        Transport::Tcp => (peer, ours, 1 << TCP_ESTABLISHED),
    };
    let req = request(family(peer.ip()), transport, states, false, Some(src), Some(dst));
    let found = exchange(&req, false)?;
    // The socket must be the sender's own: bound at the peer's address (or a wildcard) and port.
    Ok(found
        .into_iter()
        .find(|(local, _)| {
            local.port() == peer.port() && (local.ip() == peer.ip() || picket_api::is_unspecified(local.ip()))
        })
        .map(|(_, o)| o)
        // A closed TCP socket has no inode, and a moment later UID 0, root's. One that has only
        // finished sending keeps both.
        .filter(|o| o.inode != 0))
}

/// Every TCP listener and every bound UDP socket of both families: who could be serving DNS on
/// this host.
pub fn bound() -> Result<Vec<Bound>, Unavailable> {
    let mut out = Vec::new();
    for fam in [AF_INET, AF_INET6] {
        for (t, states) in [
            (Transport::Tcp, 1u32 << TCP_LISTEN),
            (Transport::Udp, (1u32 << TCP_CLOSE) | (1u32 << TCP_ESTABLISHED)),
        ] {
            let req = request(fam, t, states, true, None, None);
            out.extend(exchange(&req, true)?.into_iter().map(|(local, owner)| Bound {
                transport: t,
                local,
                owner,
            }));
        }
    }
    Ok(out)
}

fn canonical(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(a.ip().to_canonical(), a.port())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream, UdpSocket};

    #[test]
    fn requests_have_the_kernel_layout() {
        let src: SocketAddr = "127.0.0.1:53".parse().unwrap();
        let dst: SocketAddr = "[::1]:4000".parse().unwrap();
        let r = request(AF_INET, Transport::Udp, 7, false, Some(src), Some(dst));
        assert_eq!(r.len(), HDR + REQ);
        assert_eq!(u32_at(&r, 0), Some(72));
        assert_eq!(u16_at(&r, 4), Some(SOCK_DIAG_BY_FAMILY));
        assert_eq!(u16_at(&r, 6), Some(NLM_F_REQUEST));
        assert_eq!(&r[16..20], &[AF_INET, IPPROTO_UDP, 0, 0]);
        assert_eq!(u32_at(&r, 20), Some(7));
        assert_eq!(&r[24..28], &[0, 53, 0x0f, 0xa0]);
        assert_eq!(&r[28..32], &[127, 0, 0, 1]);
        assert_eq!(r[44 + 15], 1, "::1");
        assert_eq!(u32_at(&r, 64), Some(u32::MAX));
    }

    #[test]
    fn replies_parse_with_and_without_a_cgroup() {
        let mut m = vec![0u8; MSG];
        m[0] = AF_INET;
        m[4..6].copy_from_slice(&5353u16.to_be_bytes());
        m[8..12].copy_from_slice(&[127, 0, 0, 1]);
        m[64..68].copy_from_slice(&1000u32.to_ne_bytes());
        m[68..72].copy_from_slice(&42u32.to_ne_bytes());
        let (local, o) = parse_msg(&m).unwrap();
        assert_eq!(local, "127.0.0.1:5353".parse().unwrap());
        assert_eq!(
            o,
            Owner {
                uid: 1000,
                inode: 42,
                cgroup: None
            }
        );
        let mut with = m.clone();
        with.extend_from_slice(&12u16.to_ne_bytes());
        with.extend_from_slice(&INET_DIAG_CGROUP_ID.to_ne_bytes());
        with.extend_from_slice(&77u64.to_ne_bytes());
        assert_eq!(parse_msg(&with).unwrap().1.cgroup, Some(77));
        // A truncated attribute is ignored, a short message refused.
        let mut cut = m.clone();
        cut.extend_from_slice(&12u16.to_ne_bytes());
        cut.extend_from_slice(&INET_DIAG_CGROUP_ID.to_ne_bytes());
        assert_eq!(parse_msg(&cut).unwrap().1.cgroup, None);
        assert!(parse_msg(&m[..MSG - 1]).is_none());
        // Framed: a message, then an error that is "none found", then one that isn't.
        let frame_with = |kind: u16, flags: u16, body: &[u8]| {
            let mut f = Vec::new();
            f.extend_from_slice(&u32::try_from(HDR + body.len()).unwrap().to_ne_bytes());
            f.extend_from_slice(&kind.to_ne_bytes());
            f.extend_from_slice(&flags.to_ne_bytes());
            f.extend_from_slice(&[0; 8]);
            f.extend_from_slice(body);
            f
        };
        let frame = |kind: u16, body: &[u8]| frame_with(kind, 0, body);
        let mut buf = frame(SOCK_DIAG_BY_FAMILY, &with);
        buf.extend(frame(NLMSG_ERROR, &(-2i32).to_ne_bytes()));
        let p = parse(&buf, false);
        assert_eq!(p.sockets.len(), 1);
        assert!(p.done && p.error.is_none());
        // ENOENT on a dump must be treated as an error, not a complete empty list.
        assert_eq!(parse(&buf, true).error, Some(-2));
        assert_eq!(
            parse(&frame(NLMSG_ERROR, &(-13i32).to_ne_bytes()), false).error,
            Some(-13)
        );
        // NLMSG_DONE carries an i32 status: 0 completes the dump, negative errno or truncation fails.
        let mut ok_done = frame(SOCK_DIAG_BY_FAMILY, &with);
        ok_done.extend(frame(NLMSG_DONE, &0i32.to_ne_bytes()));
        let p = parse(&ok_done, true);
        assert_eq!(p.sockets.len(), 1);
        assert!(p.done && p.error.is_none());

        let mut err_done = frame(SOCK_DIAG_BY_FAMILY, &with);
        err_done.extend(frame(NLMSG_DONE, &(-12i32).to_ne_bytes()));
        let p = parse(&err_done, true);
        assert!(p.done);
        assert_eq!(p.error, Some(-12));

        let trunc_done = frame(NLMSG_DONE, &[]);
        assert!(parse(&trunc_done, true).error.is_some());

        let intr_dump = frame_with(SOCK_DIAG_BY_FAMILY, NLM_F_DUMP_INTR, &with);
        assert!(parse(&intr_dump, true).error.is_some());
    }

    fn uid() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    /// The kernel names the owner of a local UDP sender, connected or not, and of a TCP client,
    /// in both families; a socket that isn't there is none.
    #[test]
    fn the_kernel_names_local_senders() {
        for host in ["127.0.0.1", "::1"] {
            let Ok(server) = UdpSocket::bind((host, 0)) else {
                continue; // no IPv6 loopback here
            };
            let ours = server.local_addr().unwrap();
            let unconnected = UdpSocket::bind((host, 0)).unwrap();
            unconnected.send_to(b"q", ours).unwrap();
            let peer = unconnected.local_addr().unwrap();
            let o = owner_of(Transport::Udp, peer, ours).unwrap().expect("the sender");
            assert_eq!(o.uid, uid(), "{host}");
            assert_ne!(o.inode, 0);
            // On a held port, so no other socket gets the address once it closes.
            let (_hold, port) = picket_proxy::testkit::ports::hold_idle_port(host);
            let connected = UdpSocket::bind((host, port)).unwrap();
            connected.connect(ours).unwrap();
            let peer2 = connected.local_addr().unwrap();
            let o2 = owner_of(Transport::Udp, peer2, ours)
                .unwrap()
                .expect("a connected sender");
            assert_ne!(o.inode, o2.inode, "each socket its own");
            drop(connected);
            assert_eq!(
                owner_of(Transport::Udp, peer2, ours).unwrap(),
                None,
                "closed: none"
            );

            let listener = TcpListener::bind((host, 0)).unwrap();
            let ours = listener.local_addr().unwrap();
            let client = TcpStream::connect(ours).unwrap();
            let (_conn, peer) = listener.accept().unwrap();
            let o = owner_of(Transport::Tcp, peer, ours)
                .unwrap()
                .expect("the TCP client");
            assert_eq!(o.uid, uid());
            client.shutdown(std::net::Shutdown::Write).unwrap();
            assert_eq!(
                owner_of(Transport::Tcp, peer, ours).unwrap(),
                Some(o),
                "half closed"
            );
            drop(client);
            assert_eq!(
                owner_of(Transport::Tcp, peer, ours).unwrap(),
                None,
                "closed: none"
            );
        }
    }

    /// Listeners and bound sockets are listed with their owners.
    #[test]
    fn bound_sockets_are_listed() {
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let all = bound().unwrap();
        let find = |t, a: SocketAddr| all.iter().find(|b| b.transport == t && b.local == a);
        assert_eq!(
            find(Transport::Tcp, tcp.local_addr().unwrap()).unwrap().owner.uid,
            uid()
        );
        assert_eq!(
            find(Transport::Udp, udp.local_addr().unwrap()).unwrap().owner.uid,
            uid()
        );
    }
}
