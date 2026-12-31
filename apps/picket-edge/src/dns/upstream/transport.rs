//! The transports to one DNS server, shared by upstreams (edge.md §6) and the `dns` lookup
//! module's servers (providers.md §5, through [`super::super::lookups`]'s server client): UDP
//! (retried over TCP when the answer has TC set), TCP, DoT and DoH. Each takes a query with the
//! caller's ID and returns the raw answer with that ID, unchecked: the caller checks it with
//! picket-wire's upstream-answer code.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::net::UdpSocket;

use picket_api::edge_config::UpstreamProtocol;

use super::doh::DohTransport;
use super::places::{Asker, Places};
use super::route::Route;
use super::stream::{StreamTransport, TlsTarget};

/// Largest answer read (the DNS maximum).
pub const MAX_ANSWER: usize = picket_wire::MAX_MESSAGE;
/// Most UDP queries in flight to one server.
pub const MAX_UDP_INFLIGHT: usize = 512;
/// The UDP receive buffer. Every query the edge sends advertises a UDP size of
/// [`picket_wire::EDGE_UDP_PAYLOAD`] (1232); a datagram that fills this buffer broke that limit and
/// may have been cut, so it is retried over TCP like a TC answer.
pub const UDP_RECV: usize = 4096;

/// Why a server gave no answer.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TxError {
    #[error("timed out")]
    Timeout,
    #[error("connect failed: {0}")]
    Connect(String),
    /// Not tried: an earlier connect failed and the next isn't due yet.
    #[error("connect failed: reconnect backing off")]
    BackingOff,
    #[error("transport error: {0}")]
    Transport(String),
    #[error("answer over the size limit")]
    TooLarge,
    /// An answer with our ID but another question (edge.md §6: matched on ID plus question).
    #[error("answer for another question")]
    Mismatch,
}

/// The length of the question section of a query this crate (or a lookup module) wrote: an
/// uncompressed name plus QTYPE and QCLASS. 0 when it can't be read.
pub fn question_len(msg: &[u8]) -> usize {
    let mut at = 12usize;
    loop {
        let Some(&l) = msg.get(at) else { return 0 };
        if l == 0 {
            at += 1;
            break;
        }
        if l & 0xC0 != 0 {
            return 0;
        }
        at += 1 + usize::from(l);
    }
    if at + 4 > msg.len() { 0 } else { at + 4 - 12 }
}

/// True when the answer's question section equals `question` (ASCII case-insensitively).
pub fn question_matches(answer: &[u8], question: &[u8]) -> bool {
    if question.is_empty() {
        return true;
    }
    match answer.get(12..12 + question.len()) {
        Some(q) => q.eq_ignore_ascii_case(question),
        None => false,
    }
}

/// When a query without an answer is sent again, from its first packet on: one lost packet mustn't fail
/// it. A dead server gets at most these packets more for each query, and few queries once its breaker
/// is open and another server works.
const UDP_RESEND: [Duration; 2] = [Duration::from_millis(500), Duration::from_millis(1_000)];

/// A UDP server; TC answers are retried over TCP to the same address. Each query uses a new
/// socket on a random port (RFC 5452 §9.2: source port randomisation against off-path spoofing):
/// a socket is never reused across queries.
pub struct UdpTransport {
    addr: SocketAddr,
    tcp: Arc<StreamTransport>,
    places: Arc<Places>,
}

impl UdpTransport {
    pub fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            tcp: Arc::new(StreamTransport::new(addr, None)),
            places: Places::new(MAX_UDP_INFLIGHT),
        }
    }

    /// Sends `msg`; returns the raw answer and whether it came over the TCP retry (where TC
    /// fails the attempt, owner decision S6).
    pub async fn query(
        &self,
        msg: &[u8],
        timeout: Duration,
        asker: Asker,
    ) -> Result<(Vec<u8>, bool), TxError> {
        if msg.len() < 12 {
            return Err(TxError::Transport("query size".into()));
        }
        // Tokio's clock, which a test can pause.
        let deadline = tokio::time::Instant::now() + timeout;
        let _place = tokio::time::timeout_at(deadline, self.places.take(asker.clone()))
            .await
            .map_err(|_| TxError::Timeout)?;
        let local: SocketAddr = match self.addr.ip() {
            IpAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
            IpAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
        };
        let sock = UdpSocket::bind(local)
            .await
            .map_err(|e| TxError::Connect(crate::diag::cap(e)))?;
        sock.connect(self.addr)
            .await
            .map_err(|e| TxError::Connect(crate::diag::cap(e)))?;
        let id: u16 = rand::random();
        let mut q = msg.to_vec();
        q[..2].copy_from_slice(&id.to_be_bytes());
        let qlen = question_len(&q);
        sock.send(&q)
            .await
            .map_err(|e| TxError::Connect(crate::diag::cap(e)))?;
        let sent = tokio::time::Instant::now();
        let mut resends = UDP_RESEND.iter().map(|d| sent + *d).filter(|t| *t < deadline);
        let mut wait = resends.next();
        let mut buf = vec![0u8; UDP_RECV];
        loop {
            let until = wait.unwrap_or(deadline);
            let n = match tokio::time::timeout_at(until, sock.recv(&mut buf)).await {
                // The same packet from the same port: the answer to any of them is the answer.
                Err(_) if wait.is_some() => {
                    sock.send(&q)
                        .await
                        .map_err(|e| TxError::Transport(crate::diag::cap(e)))?;
                    wait = resends.next();
                    continue;
                }
                Err(_) => return Err(TxError::Timeout),
                Ok(Err(e)) => return Err(TxError::Transport(crate::diag::cap(e))),
                Ok(Ok(n)) => n,
            };
            let a = &buf[..n];
            // A datagram with another ID or question isn't the answer (a late or spoofed one).
            if n < 12 || a[..2] != id.to_be_bytes() || !question_matches(a, &q[12..12 + qlen]) {
                continue;
            }
            if picket_wire::answer::is_truncated_response(a, id) || n >= UDP_RECV {
                // RFC 7766 §5: retry over TCP.
                let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                return self.tcp.query(msg, left, None, asker).await.map(|a| (a, true));
            }
            let mut out = a.to_vec();
            out[..2].copy_from_slice(&msg[..2]);
            return Ok((out, false));
        }
    }
}

/// One server, by IP plus TLS name, over its protocol.
pub enum Transport {
    Udp(UdpTransport),
    Tcp(Arc<StreamTransport>),
    Dot(Arc<StreamTransport>),
    Doh(Arc<DohTransport>),
}

/// Where a server is and how to reach it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Endpoint {
    pub protocol: UpstreamProtocol,
    pub ip: IpAddr,
    pub port: u16,
    pub tls_host: Option<String>,
    pub trust_store: Option<String>,
    /// With `trust_store`: the Mozilla roots too (#73).
    pub mozilla_roots: bool,
    pub path: Option<String>,
}

impl Transport {
    /// Builds the transport for `ep`, dialed through `route` when one is given (#66). Only DoT
    /// and DoH are routed: a proxy could read and change plain answers. With `tls13_only`
    /// (upstreams) the server must offer TLS 1.3; without it (lookup providers' servers) TLS 1.2
    /// is accepted too (`docs/decisions/0380-tls-versions-of-lookup-providers.md`).
    pub fn routed(ep: &Endpoint, route: Option<Arc<Route>>, tls13_only: bool) -> Result<Arc<Transport>> {
        let addr = SocketAddr::new(ep.ip.to_canonical(), ep.port);
        if let Some(r) = &route
            && !ep.protocol.is_encrypted()
        {
            anyhow::bail!(
                "{:?} can't go through proxy {}: a routed group takes only DoT and DoH members",
                ep.protocol,
                r.id()
            );
        }
        Ok(Arc::new(match ep.protocol {
            UpstreamProtocol::Udp => Transport::Udp(UdpTransport::new(addr)),
            UpstreamProtocol::Tcp => Transport::Tcp(Arc::new(StreamTransport::new(addr, None))),
            UpstreamProtocol::Dot => {
                let config =
                    super::tls::client_config(ep.trust_store.as_deref(), ep.mozilla_roots, &[], tls13_only)?;
                let name = super::tls::server_name(ep.tls_host.as_deref(), ep.ip)?;
                Transport::Dot(Arc::new(StreamTransport::routed(
                    addr,
                    Some(TlsTarget { config, name }),
                    route,
                )))
            }
            UpstreamProtocol::Doh => Transport::Doh(
                DohTransport::new(
                    addr,
                    ep.tls_host.as_deref(),
                    ep.path.as_deref().unwrap_or("/dns-query"),
                    ep.trust_store.as_deref(),
                    ep.mozilla_roots,
                    tls13_only,
                )?
                .routed(route)
                .into(),
            ),
        }))
    }

    /// True for DoT and DoH: queries are padded (edge.md §6).
    pub fn encrypted(&self) -> bool {
        matches!(self, Transport::Dot(_) | Transport::Doh(_))
    }

    /// Sends `msg` and returns the raw answer with `msg`'s ID. `p99` feeds the DoT idle-suspect
    /// check.
    pub async fn query(
        &self,
        msg: &[u8],
        timeout: Duration,
        p99: Option<Duration>,
    ) -> Result<Vec<u8>, TxError> {
        self.query_leg(msg, timeout, p99, Asker::default())
            .await
            .map(|(a, _)| a)
    }

    /// [`Self::query`], also saying whether the answer came over a stream (TCP, DoT, DoH, or a
    /// UDP query's TCP retry): there an answer with TC set fails the attempt (owner
    /// decision S6).
    pub async fn query_leg(
        &self,
        msg: &[u8],
        timeout: Duration,
        p99: Option<Duration>,
        asker: Asker,
    ) -> Result<(Vec<u8>, bool), TxError> {
        match self {
            Transport::Udp(t) => t.query(msg, timeout, asker).await,
            Transport::Tcp(t) | Transport::Dot(t) => {
                t.query(msg, timeout, p99, asker).await.map(|a| (a, true))
            }
            Transport::Doh(t) => t.query(msg, timeout, asker).await.map(|a| (a, true)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn question_bounds() {
        let q = picket_wire::QName::from_text("example.com").unwrap();
        let mut buf = [0u8; 512];
        let n = picket_wire::upstream::write_query(
            &mut buf,
            q.as_name(),
            1,
            1,
            &picket_wire::upstream::QueryParams {
                id: 1,
                cd: false,
                do_bit: false,
                pad: true,
            },
        )
        .unwrap();
        let msg = &buf[..n];
        assert_eq!(question_len(msg), q.wire().len() + 4);
        let mut upper = msg.to_vec();
        upper[13] = b'E';
        assert!(question_matches(&upper, &msg[12..12 + question_len(msg)]));
        assert!(!question_matches(&msg[..20], &msg[12..12 + question_len(msg)]));
        assert_eq!(question_len(&[0u8; 12]), 0);
        assert_eq!(
            question_len(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xC0, 12, 0, 1, 0, 1]),
            0
        );
    }

    /// The IDs of queries vary, and a reply with another ID is ignored.
    #[tokio::test]
    async fn udp_query_ids_vary_and_must_match() {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let udp = UdpTransport::new(server.local_addr().unwrap());
        let q = picket_wire::QName::from_text("example.com").unwrap();
        let mut msg = [0u8; 512];
        let params = picket_wire::upstream::QueryParams {
            id: 0,
            cd: false,
            do_bit: false,
            pad: false,
        };
        let n = picket_wire::upstream::write_query(&mut msg, q.as_name(), 1, 1, &params).unwrap();
        let answer = async {
            let mut ids = std::collections::HashSet::new();
            for _ in 0..16 {
                let mut buf = [0u8; 512];
                let (n, from) = server.recv_from(&mut buf).await.unwrap();
                ids.insert([buf[0], buf[1]]);
                buf[2] |= 0x80;
                buf[1] ^= 1;
                buf[3] = 3; // the forged one says NXDOMAIN
                server.send_to(&buf[..n], from).await.unwrap();
                buf[1] ^= 1;
                buf[3] = 0;
                server.send_to(&buf[..n], from).await.unwrap();
            }
            ids
        };
        let ask = async {
            for _ in 0..16 {
                let (reply, _) = udp
                    .query(&msg[..n], Duration::from_secs(5), Asker::default())
                    .await
                    .unwrap();
                assert_eq!(reply[3] & 0x0F, 0, "the reply with another ID was taken");
            }
        };
        let (ids, ()) = tokio::join!(answer, ask);
        assert!(ids.len() > 1, "{ids:?}");
    }
}
