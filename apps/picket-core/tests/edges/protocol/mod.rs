//! The edge API against an in-process fake edge (build-and-test.md §5 rows: mTLS / TOFU (the
//! bucket's access rules, a raw-download blob), Convergence (core side), Edge requests (core
//! side), Edge conditions, Metrics, LAN CA (a CSR for another edge's listener), Independence (a
//! batch with a record core parses but can't store), and log ingest (api.md §2, §5; core.md §6)).

use crate::common;

use std::time::Duration;

use common::edge::{
    FakeEdge, answer, closed, eventually, heartbeat, hello, query, recv_changed, recv_type, send,
};
use jiff::Timestamp;
use picket_core::config::model::EntityKind;
use picket_core::config::{Actor, Op};
use rusqlite::OptionalExtension;
use serde_json::{Value, json};

fn plain() -> Option<Value> {
    Some(json!({"web": {"tls": "off"}}))
}

fn ts(t: Timestamp) -> String {
    picket_api::time::format_micros(&t)
}

async fn add_client(c: &common::Core, name: &str) {
    let mac = format!("02:00:00:00:00:{:02x}", name.len() as u8 + name.as_bytes()[0]);
    c.state
        .config
        .apply(
            EntityKind::Client,
            Op::Create(json!({"name": name, "macs": [mac]})),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
}

async fn q1<T: rusqlite::types::FromSql + Send + 'static>(
    c: &common::Core,
    sql: &'static str,
    p: Vec<String>,
) -> Option<T> {
    c.state
        .db
        .read(move |conn| {
            Ok::<_, anyhow::Error>(
                conn.query_row(sql, rusqlite::params_from_iter(p.iter()), |r| r.get(0))
                    .optional()?,
            )
        })
        .await
        .unwrap()
}

async fn alert_open(c: &common::Core, key: &str) -> bool {
    c.state
        .alerts
        .get_by_key(key)
        .await
        .unwrap()
        .is_some_and(|a| a.state == picket_core::alerts::AlertState::Open)
}

/// Replaces `edge`'s key with `fp` (Edges → the edge → key).
async fn replace_key(c: &common::Core, edge: &str, fp: &str) {
    let m = c.state.config.model().await.unwrap();
    let mut def = m.edges[edge].clone();
    def.key = fp.to_string();
    c.state
        .config
        .apply(
            EntityKind::Edge,
            Op::Update(edge.to_string(), serde_json::to_value(&def).unwrap()),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
}

/// A raw TLS connection to core's edge port as `e`.
async fn connect_tls(e: &FakeEdge) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", e.port))
        .await
        .unwrap();
    tokio_rustls::TlsConnector::from(std::sync::Arc::new(e.tls_config()))
        .connect(rustls_pki_types::ServerName::try_from("core").unwrap(), tcp)
        .await
        .unwrap()
}

/// Sends one HTTP/1.1 request on an open connection and reads its response (head and body).
async fn exchange(
    s: &mut tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
    method: &str,
    path: &str,
    body: &[u8],
) -> String {
    use tokio::io::AsyncWriteExt;
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: core\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).await.unwrap();
    s.write_all(body).await.unwrap();
    s.flush().await.unwrap();
    response_within(s, Duration::from_secs(10)).await
}

/// Opens a raw HTTP/1.1 `POST path` with `headers` (each line ending in CRLF) and a `body` of
/// known length, sending only its first `sent` bytes.
async fn partial_post(
    e: &FakeEdge,
    path: &str,
    headers: &str,
    body: &[u8],
    sent: usize,
) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    use tokio::io::AsyncWriteExt;
    let mut tls = connect_tls(e).await;
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: core\r\n{headers}Content-Length: {}\r\n\r\n",
        body.len()
    );
    tls.write_all(head.as_bytes()).await.unwrap();
    tls.write_all(&body[..sent]).await.unwrap();
    tls.flush().await.unwrap();
    tls
}

/// Reads one HTTP/1.1 response (head and `Content-Length` body) within `wait`; what arrived.
async fn response_within(
    s: &mut tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
    wait: Duration,
) -> String {
    use tokio::io::AsyncReadExt;
    let mut got = Vec::new();
    let read = async {
        let mut buf = [0u8; 1024];
        loop {
            let n = s.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                return;
            }
            got.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&got);
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let len = head
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                    })
                    .unwrap_or(0);
                if body.len() >= len {
                    return;
                }
            }
        }
    };
    #[expect(
        clippy::let_underscore_must_use,
        reason = "a timeout leaves what arrived to assert on"
    )]
    let _ = tokio::time::timeout(wait, read).await;
    String::from_utf8_lossy(&got).into_owned()
}

mod conditions;
mod config;
mod csr;
mod log_ingest;
mod sessions;
mod tls_refusals;
