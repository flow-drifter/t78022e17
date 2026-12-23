//! Loopback ports that stay a test's own: tests run in parallel, here and in other runs, and any of
//! them can take a port that is free for a moment.

use std::net::SocketAddr;

use tokio::net::{TcpListener, TcpSocket};

/// A socket on a loopback port that never listens: connections to it are refused, and nothing else
/// gets the port while it lives.
pub fn closed_port() -> TcpSocket {
    let s = TcpSocket::new_v4().expect("a socket");
    s.bind(([127, 0, 0, 1], 0).into()).expect("a free port");
    s
}

/// A socket bound to `at` that another of these may share. Until one listens, connections there are
/// refused.
pub fn bind_shared(at: SocketAddr) -> TcpSocket {
    let s = if at.is_ipv4() {
        TcpSocket::new_v4()
    } else {
        TcpSocket::new_v6()
    }
    .expect("a socket");
    s.set_reuseaddr(true).expect("SO_REUSEADDR");
    s.bind(at).expect("the address is free");
    s
}

/// A listener at `at`. A second socket bound to its address never listens and stays until the test's
/// runtime ends: once the listener closes, connections there are refused and nothing else gets the
/// port.
#[expect(
    clippy::unused_async,
    reason = "awaited like the `TcpListener::bind` it stands in for"
)]
pub async fn listen_keeping_port(at: SocketAddr) -> TcpListener {
    let port = bind_shared(at);
    let listener = bind_shared(port.local_addr().expect("its address"))
        .listen(1024)
        .expect("listens");
    tokio::spawn(async move {
        let _port = port;
        std::future::pending::<()>().await
    });
    listener
}

/// Every port outside the ephemeral range, in random order: no socket bound to port 0 gets one, and
/// parallel tests search differently.
pub fn fixed_ports() -> Vec<u16> {
    use rand::seq::SliceRandom;

    let ephemeral = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|range| {
            let mut bounds = range.split_whitespace();
            let low = bounds.next()?.parse::<u16>().ok()?;
            let high = bounds.next()?.parse::<u16>().ok()?;
            (low <= high).then_some(low..=high)
        })
        // Without procfs, avoid the usual Linux ephemeral range and all higher ports.
        .unwrap_or(32768..=u16::MAX);
    let mut ports: Vec<_> = (1024..=u16::MAX).filter(|p| !ephemeral.contains(p)).collect();
    ports.shuffle(&mut rand::rng());
    ports
}

/// One of [`fixed_ports`] with nothing bound to it over UDP on `host` and nothing listening over
/// TCP, for a socket the test opens itself. The socket given keeps other tests that call this, or
/// look for a port free over TCP, from picking it too. It is on IPv4 for either family: a
/// resolver's port counts in both.
#[expect(clippy::panic, reason = "a test helper: no port is the test's report")]
pub fn hold_idle_port(host: &str) -> (TcpSocket, u16) {
    for port in fixed_ports() {
        let hold = TcpSocket::new_v4().expect("a socket");
        if hold.bind(([127, 0, 0, 1], port).into()).is_ok() && std::net::UdpSocket::bind((host, port)).is_ok()
        {
            return (hold, port);
        }
    }
    panic!("no idle port outside the ephemeral range");
}
