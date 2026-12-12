//! Encrypted DNS load: DNS over TLS (RFC 7858: two-byte length, then the message, over TLS
//! 1.3) and DNS over HTTPS (RFC 8484: POST `application/dns-message` to `/dns-query`).
//!
//! Each client is one connection from its own loopback address, so the edge counts it as a
//! client of its own. It sends its share of the rate on schedule, one query at a time (the next
//! waits for the reply, as a stub resolver without pipelining does). Every `reconnect_every`
//! queries it opens a new connection, so handshakes, admission and connection setup are part of
//! the load and are timed separately. Latency runs from the send to the reply, and the delay
//! against the schedule is recorded as `lag_us`, as for the UDP load.
//!
//! The listeners' certificates come from core's LAN CA, which the harness doesn't trust. The
//! client checks the handshake's signatures and accepts any certificate, which only affects
//! client-side cost.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::dns::{self, Outcome};
use crate::load::{QueryGen, Recorded, Sample, TIMEOUT};

/// The TLS name the harness's listeners are managed under (a LAN-CA certificate).
pub const TLS_NAME: &str = "dns.home.arpa";

/// What one transport's load produced.
#[derive(Default)]
pub struct TlsLoad {
    pub rec: Recorded,
    /// DoT: TCP connect plus TLS handshake. DoH: a new client's first exchange, handshake
    /// included (the HTTP client doesn't expose the handshake alone). Microseconds.
    pub connects_us: Vec<u32>,
    /// Connections or handshakes that failed.
    pub connect_errors: u64,
}

#[derive(Debug)]
struct AnyCert(Arc<CryptoProvider>);

impl ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn connector() -> Result<TlsConnector> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCert(provider)))
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

/// Client `i`'s loopback address (127.0.1.x, apart from the UDP clients' 127.0.0.x).
fn client_ip(i: usize) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(127, 0, 1, u8::try_from(i % 250 + 2).unwrap_or(2)))
}

async fn dot_connect(c: &TlsConnector, from: IpAddr, to: SocketAddr) -> Result<TlsStream<TcpStream>> {
    let sock = TcpSocket::new_v4()?;
    // A loopback address of its own where it binds; 127.0.0.1 otherwise.
    if sock.bind(SocketAddr::new(from, 0)).is_err() {
        sock.bind(SocketAddr::from(([127, 0, 0, 1], 0)))?;
    }
    let tcp = sock.connect(to).await?;
    tcp.set_nodelay(true)?;
    let name = ServerName::try_from(TLS_NAME)?;
    Ok(c.connect(name, tcp).await?)
}

async fn dot_exchange(s: &mut TlsStream<TcpStream>, msg: &[u8]) -> Result<Vec<u8>> {
    let len = u16::try_from(msg.len()).context("query too long")?;
    let mut framed = Vec::with_capacity(msg.len() + 2);
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(msg);
    s.write_all(&framed).await?;
    s.flush().await?;
    let n = usize::from(s.read_u16().await?);
    let mut reply = vec![0u8; n];
    s.read_exact(&mut reply).await?;
    Ok(reply)
}

/// Waits for client `i`'s next scheduled send; `None` once the load's time is up.
async fn next_slot(
    start: Instant,
    interval: f64,
    n: u64,
    i: usize,
    clients: usize,
    secs: f64,
) -> Option<(Instant, u32)> {
    let offset = interval * (n as f64) + interval * (i as f64) / (clients as f64);
    if offset >= secs {
        return None;
    }
    let at = start + Duration::from_secs_f64(offset);
    tokio::time::sleep_until(at).await;
    let at_ms = u32::try_from(Duration::from_secs_f64(offset).as_millis()).unwrap_or(u32::MAX);
    Some((at, at_ms))
}

fn sample(
    at_ms: u32,
    sched: Instant,
    sent: Instant,
    kind: crate::load::Kind,
    reply: Option<&[u8]>,
    id: u16,
) -> Sample {
    let lag_us = u32::try_from(sent.saturating_duration_since(sched).as_micros()).unwrap_or(u32::MAX);
    match reply.and_then(dns::classify) {
        Some((rid, outcome)) if rid == id || id == 0 => Sample {
            at_ms,
            latency_us: u32::try_from(sent.elapsed().as_micros()).unwrap_or(u32::MAX),
            lag_us,
            kind,
            outcome,
        },
        Some(_) => Sample {
            at_ms,
            latency_us: u32::try_from(sent.elapsed().as_micros()).unwrap_or(u32::MAX),
            lag_us,
            kind,
            outcome: Outcome::Other,
        },
        None => Sample {
            at_ms,
            latency_us: u32::MAX,
            lag_us,
            kind,
            outcome: Outcome::Timeout,
        },
    }
}

fn merge(parts: Vec<TlsLoad>, secs: f64) -> TlsLoad {
    let mut out = TlsLoad::default();
    for p in parts {
        out.rec.samples.extend(p.rec.samples);
        out.rec.sent += p.rec.sent;
        out.rec.send_errors += p.rec.send_errors;
        out.connects_us.extend(p.connects_us);
        out.connect_errors += p.connect_errors;
    }
    out.rec.samples.sort_by_key(|s| s.at_ms);
    out.rec.secs = secs;
    out
}

/// DoT load: `clients` connections to `target` sharing `rate` queries a second for `secs`.
pub async fn dot(
    target: SocketAddr,
    clients: usize,
    rate: f64,
    secs: f64,
    reconnect_every: u64,
    qgen: &QueryGen,
    seed: u64,
) -> Result<TlsLoad> {
    let connector = connector()?;
    let clients = clients.max(1);
    let interval = clients as f64 / rate.max(0.001);
    let start = Instant::now();
    let mut tasks = Vec::new();
    for i in 0..clients {
        let (c, mut g) = (connector.clone(), qgen.fork(seed, &format!("dot-{i}")));
        tasks.push(tokio::spawn(async move {
            let mut out = TlsLoad::default();
            let mut conn: Option<TlsStream<TcpStream>> = None;
            let mut on_conn = 0u64;
            let mut id: u16 = 1;
            let mut n = 0u64;
            while let Some((sched, at_ms)) = next_slot(start, interval, n, i, clients, secs).await {
                n += 1;
                if conn.is_none() || on_conn >= reconnect_every.max(1) {
                    let t = Instant::now();
                    match tokio::time::timeout(TIMEOUT, dot_connect(&c, client_ip(i), target)).await {
                        Ok(Ok(s)) => {
                            out.connects_us
                                .push(u32::try_from(t.elapsed().as_micros()).unwrap_or(u32::MAX));
                            conn = Some(s);
                            on_conn = 0;
                        }
                        _ => {
                            out.connect_errors += 1;
                            conn = None;
                            continue;
                        }
                    }
                }
                let Some(s) = conn.as_mut() else { continue };
                let (kind, name, qtype) = g.next();
                id = id.wrapping_add(1).max(1);
                let msg = dns::query(id, &name, qtype);
                let sent = Instant::now();
                out.rec.sent += 1;
                on_conn += 1;
                let reply = tokio::time::timeout(TIMEOUT, dot_exchange(s, &msg)).await;
                let reply = match reply {
                    Ok(Ok(r)) => Some(r),
                    _ => {
                        // A connection that failed or timed out isn't reused.
                        conn = None;
                        None
                    }
                };
                out.rec
                    .samples
                    .push(sample(at_ms, sched, sent, kind, reply.as_deref(), id));
            }
            out
        }));
    }
    let mut parts = Vec::new();
    for t in tasks {
        parts.push(t.await.map_err(|e| anyhow!("DoT client: {e}"))?);
    }
    Ok(merge(
        parts,
        start
            .elapsed()
            .as_secs_f64()
            .min(secs.max(0.0) + TIMEOUT.as_secs_f64()),
    ))
}

// The CLI and tests both build clients. Install reqwest's provider before the first one.
pub fn http_client_builder() -> reqwest::ClientBuilder {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        // Installation only fails if another thread has already set the default.
        drop(rustls::crypto::aws_lc_rs::default_provider().install_default());
    }
    reqwest::Client::builder().no_proxy()
}

fn doh_client(i: usize) -> Result<reqwest::Client> {
    Ok(http_client_builder()
        .local_address(client_ip(i))
        .tls_danger_accept_invalid_certs(true)
        .pool_max_idle_per_host(1)
        .timeout(TIMEOUT)
        .build()?)
}

/// DoH load: `clients` HTTP clients posting to `url`, sharing `rate` queries a second for `secs`.
pub async fn doh(
    url: &str,
    clients: usize,
    rate: f64,
    secs: f64,
    reconnect_every: u64,
    qgen: &QueryGen,
    seed: u64,
) -> Result<TlsLoad> {
    let clients = clients.max(1);
    let interval = clients as f64 / rate.max(0.001);
    let start = Instant::now();
    let mut tasks = Vec::new();
    for i in 0..clients {
        let (url, mut g) = (url.to_string(), qgen.fork(seed, &format!("doh-{i}")));
        tasks.push(tokio::spawn(async move {
            let mut out = TlsLoad::default();
            let mut client: Option<reqwest::Client> = None;
            let mut on_conn = 0u64;
            let mut n = 0u64;
            while let Some((sched, at_ms)) = next_slot(start, interval, n, i, clients, secs).await {
                n += 1;
                let first = client.is_none() || on_conn >= reconnect_every.max(1);
                if first {
                    match doh_client(i) {
                        Ok(c) => client = Some(c),
                        Err(_) => {
                            out.connect_errors += 1;
                            continue;
                        }
                    }
                    on_conn = 0;
                }
                let Some(c) = client.as_ref() else { continue };
                let (kind, name, qtype) = g.next();
                // RFC 8484 §4.1: id 0 keeps answers cacheable.
                let msg = dns::query(0, &name, qtype);
                let sent = Instant::now();
                out.rec.sent += 1;
                on_conn += 1;
                let r = c
                    .post(&url)
                    .header("content-type", "application/dns-message")
                    .header("accept", "application/dns-message")
                    .body(msg)
                    .send()
                    .await;
                let reply = match r {
                    Ok(r) if r.status().is_success() => r.bytes().await.ok().map(|b| b.to_vec()),
                    _ => None,
                };
                if first {
                    match reply {
                        Some(_) => out
                            .connects_us
                            .push(u32::try_from(sent.elapsed().as_micros()).unwrap_or(u32::MAX)),
                        None => {
                            out.connect_errors += 1;
                            client = None;
                        }
                    }
                }
                out.rec
                    .samples
                    .push(sample(at_ms, sched, sent, kind, reply.as_deref(), 0));
            }
            out
        }));
    }
    let mut parts = Vec::new();
    for t in tasks {
        parts.push(t.await.map_err(|e| anyhow!("DoH client: {e}"))?);
    }
    Ok(merge(
        parts,
        start
            .elapsed()
            .as_secs_f64()
            .min(secs.max(0.0) + TIMEOUT.as_secs_f64()),
    ))
}

/// One DoT query on a fresh connection (readiness probe): its outcome.
pub async fn dot_probe(target: SocketAddr, name: &str) -> Option<Outcome> {
    let c = connector().ok()?;
    let mut s = tokio::time::timeout(TIMEOUT, dot_connect(&c, IpAddr::V4(Ipv4Addr::LOCALHOST), target))
        .await
        .ok()?
        .ok()?;
    let reply = tokio::time::timeout(TIMEOUT, dot_exchange(&mut s, &dns::query(7, name, dns::TYPE_A)))
        .await
        .ok()?
        .ok()?;
    dns::classify(&reply).map(|(_, o)| o)
}

/// One DoH query (readiness probe): its outcome.
pub async fn doh_probe(url: &str, name: &str) -> Option<Outcome> {
    let c = doh_client(0).ok()?;
    let r = c
        .post(url)
        .header("content-type", "application/dns-message")
        .body(dns::query(0, name, dns::TYPE_A))
        .send()
        .await
        .ok()?;
    if !r.status().is_success() {
        return None;
    }
    let b = r.bytes().await.ok()?;
    dns::classify(&b).map(|(_, o)| o)
}
