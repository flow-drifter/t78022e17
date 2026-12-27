//! An in-process fake edge (api.md §1–§5): an Ed25519 identity like `picket-edge` makes, a
//! rustls client that pins core's key and presents the edge's certificate, the REST calls and
//! the WebSocket session.

use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use super::wait::Retry;

use futures_util::{SinkExt, StreamExt};
use rcgen::{CertificateParams, DnType, KeyPair, PKCS_ED25519, PublicKeyData};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use serde_json::{Value, json};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::error::ProtocolError;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

use super::Core;
use jiff::Timestamp;

/// How long [`FakeEdge::post_logs`] resends a batch core answers `503` (a real edge resends from
/// its spool until core acks).
pub const LOG_RETRY_FOR: Duration = Duration::from_secs(60);

/// Accepts the server certificate whose SPKI hash is pinned (api.md §1).
#[derive(Debug)]
pub struct PinCore {
    provider: Arc<rustls::crypto::CryptoProvider>,
    fingerprint: String,
}

impl ServerCertVerifier for PinCore {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let (_, c) = x509_parser::parse_x509_certificate(end_entity.as_ref())
            .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        if picket_api::ids::fingerprint_spki(c.tbs_certificate.subject_pki.raw) == self.fingerprint {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.provider.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.provider.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub type Ws = WebSocketStream<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>;

/// A fake edge.
pub struct FakeEdge {
    pub name: String,
    pub cert: CertificateDer<'static>,
    key_der: Vec<u8>,
    pub fingerprint: String,
    /// The fingerprint's path form (`configs/<fp>.json`).
    pub fp_path: String,
    pub port: u16,
    pub core_fp: String,
    pub http: reqwest::Client,
    /// The id core gave it (empty until registered).
    pub id: String,
}

impl FakeEdge {
    /// A new identity for `core` (not registered yet).
    pub fn new(core: &Core, name: &str) -> Self {
        let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.distinguished_name = rcgen::DistinguishedName::new();
        p.distinguished_name.push(DnType::CommonName, name);
        let cert = p.self_signed(&key).unwrap();
        let fingerprint = picket_api::ids::fingerprint_spki(&key.subject_public_key_info());
        let fp_path =
            picket_api::ids::fingerprint_path(&picket_api::ids::parse_fingerprint(&fingerprint).unwrap());
        let mut e = Self {
            name: name.to_string(),
            cert: cert.der().clone(),
            key_der: key.serialize_der(),
            fingerprint,
            fp_path,
            port: core.info.edge.port(),
            core_fp: core.info.fingerprint.clone(),
            http: reqwest::Client::new(),
            id: String::new(),
        };
        e.http = reqwest::Client::builder()
            .no_proxy()
            .tls_backend_preconfigured(e.tls_config())
            .timeout(Duration::from_secs(20))
            .build()
            .unwrap();
        e
    }

    /// A new identity, registered on `core` under its name.
    pub async fn registered(core: &Core, name: &str) -> Self {
        let mut e = Self::new(core, name);
        let out = picket_core::edges::add(
            &core.state.config,
            picket_core::config::model::EdgeDef {
                name: name.into(),
                key: e.fingerprint.clone(),
                ..Default::default()
            },
            picket_core::config::Actor::cli(),
        )
        .await
        .unwrap();
        e.id = out.id;
        e
    }

    pub fn key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.clone()))
    }

    /// TLS 1.3, core's key pinned, the edge's certificate presented.
    pub fn tls_config(&self) -> rustls::ClientConfig {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinCore {
                provider,
                fingerprint: self.core_fp.clone(),
            }))
            .with_client_auth_cert(vec![self.cert.clone()], self.key())
            .unwrap();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        cfg
    }

    pub fn url(&self, path: &str) -> String {
        format!("https://127.0.0.1:{}{path}", self.port)
    }

    /// The edge's own config object key.
    pub fn config_path(&self) -> String {
        format!("/objects/configs/{}.json", self.fp_path)
    }

    pub async fn get(&self, path: &str) -> reqwest::Response {
        self.http.get(self.url(path)).send().await.unwrap()
    }

    /// Fetches the edge's manifest and the config it names, as one JSON (what the edge acts on;
    /// decision record 0131): (status, the manifest's ETag, the config's fields with the
    /// manifest's `bundles`, `verdict_sets`, `release`, `secrets` and `requests` beside them, and
    /// `config_id`). A `304` or an error gives the manifest's answer.
    pub async fn config(&self, if_none_match: Option<&str>) -> (u16, Option<String>, Value) {
        let (status, etag, manifest) = self.manifest(if_none_match).await;
        let Some(id) = manifest["config"].as_str().filter(|_| status == 200) else {
            return (status, etag, manifest);
        };
        let r = self
            .get(&format!("/objects/configs/{}/{id}.json", self.fp_path))
            .await;
        assert_eq!(r.status(), 200, "the config the manifest names");
        let bytes = r.bytes().await.unwrap();
        assert_eq!(
            picket_api::ids::object_id(&bytes),
            id,
            "the config's id is its BLAKE3"
        );
        let mut v: Value = serde_json::from_slice(&bytes).unwrap();
        let obj = v.as_object_mut().unwrap();
        for (k, x) in manifest.as_object().into_iter().flatten() {
            if k != "config" {
                obj.insert(k.clone(), x.clone());
            }
        }
        obj.insert("config_id".into(), id.into());
        (status, etag, v)
    }

    /// Fetches the edge's manifest (`configs/<fp>.json`): (status, ETag, parsed body).
    pub async fn manifest(&self, if_none_match: Option<&str>) -> (u16, Option<String>, Value) {
        let (status, etag, body, _) = self.manifest_with_receipt(if_none_match).await;
        (status, etag, body)
    }

    pub async fn manifest_with_receipt(
        &self,
        if_none_match: Option<&str>,
    ) -> (u16, Option<String>, Value, Option<i64>) {
        let mut req = self.http.get(self.url(&self.config_path()));
        if let Some(e) = if_none_match {
            req = req.header("If-None-Match", format!("\"{e}\""));
        }
        let r = req.send().await.unwrap();
        let status = r.status().as_u16();
        let etag = r
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim_matches('"').to_string());
        let receipt = r
            .headers()
            .get(picket_api::session::RELEASE_RECEIPT)
            .map(|v| v.to_str().unwrap().parse().unwrap());
        let body = r.bytes().await.unwrap();
        let v = serde_json::from_slice(&body).unwrap_or(Value::Null);
        (status, etag, v, receipt)
    }

    /// `POST /v1/logs` with the lines gzip-compressed, resent while core answers `503`, as the
    /// edge's spool resends (core.md §6: a failure that isn't the record's, such as a partition
    /// still busy past its `busy_timeout` under load, gets `503` and the edge retries), for up to
    /// [`LOG_RETRY_FOR`]. A test that expects a `503` uses [`FakeEdge::post_logs_once`].
    pub async fn post_logs(&self, lines: &[Value]) -> reqwest::Response {
        let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
        let body = gzip(text.as_bytes());
        let mut retry = Retry::new(LOG_RETRY_FOR, Duration::from_millis(100), Duration::from_secs(2));
        loop {
            let r = self.post_raw_logs(body.clone()).await;
            if r.status() != reqwest::StatusCode::SERVICE_UNAVAILABLE || !retry.again().await {
                return r;
            }
        }
    }

    /// `POST /v1/logs` once, with the lines gzip-compressed (a test of the `503` itself).
    pub async fn post_logs_once(&self, lines: &[Value]) -> reqwest::Response {
        let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
        self.post_raw_logs(gzip(text.as_bytes())).await
    }

    pub async fn post_raw_logs(&self, body: Vec<u8>) -> reqwest::Response {
        self.http
            .post(self.url("/v1/logs"))
            .header("Content-Encoding", "gzip")
            .header("Content-Type", "application/jsonl")
            .body(body)
            .send()
            .await
            .unwrap()
    }

    /// Opens the WebSocket session.
    pub async fn connect(&self) -> Ws {
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", self.port))
            .await
            .unwrap();
        let tls = tokio_rustls::TlsConnector::from(Arc::new(self.tls_config()))
            .connect(ServerName::try_from("core").unwrap(), tcp)
            .await
            .unwrap();
        let req = format!("wss://127.0.0.1:{}/v1/session", self.port)
            .into_client_request()
            .unwrap();
        let (ws, _) = tokio_tungstenite::client_async(req, tls).await.unwrap();
        ws
    }

    /// Records the built-in lookup modules as this edge's report, as its hello would (the hub's
    /// live copy, and `edge_status.hello_json` bound to its key), without a session: for tests
    /// whose synchronous providers must render and be served for an edge that never connects
    /// (core authorizes no module before an edge has reported it).
    pub async fn report_modules(&self, core: &Core) {
        let info = picket_core::edges::hub::HelloInfo {
            edge_version: picket_api::VERSION.into(),
            lookup_modules: picket_core::modules::lookup::builtin()
                .ids()
                .map(str::to_string)
                .collect(),
            ..Default::default()
        };
        let key = self.fingerprint.clone();
        core.state.edges.hub.update_live(&self.id, |l| {
            l.hello = Some(info.clone());
            l.hello_key = Some(key.clone());
        });
        let mut stored = serde_json::to_value(&info).unwrap();
        stored["reported_key"] = json!(key);
        let id = self.id.clone();
        core.state
            .db
            .write(move |c| {
                c.execute(
                    "INSERT INTO edge_status(edge_id, hello_json) VALUES (?1, ?2)
                     ON CONFLICT(edge_id) DO UPDATE SET hello_json = excluded.hello_json",
                    rusqlite::params![id, stored.to_string()],
                )?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
    }

    /// Opens a session and sends `hello`; returns the stream and the `welcome`.
    pub async fn session(&self, hello: Value) -> (Ws, Value) {
        let mut ws = self.connect().await;
        send(&mut ws, json!({"type": "hello", "data": hello})).await;
        let welcome = recv_type(&mut ws, "welcome").await.expect("welcome");
        (ws, welcome)
    }
}

/// A minimal hello sent now, reporting the built-in lookup modules as a real edge does.
pub fn hello(boot: &str) -> Value {
    json!({"ts": picket_api::time::format_micros(&Timestamp::now()), "edge_version": picket_api::VERSION, "arch": "x86_64", "os": "unifi", "kernel": "6.1",
           "boot": boot, "updates_enabled": true,
           "lookup_modules": picket_core::modules::lookup::builtin().ids().collect::<Vec<_>>(),
           "have": {}, "starts": 0, "conditions": [], "applied": {}})
}

/// A minimal heartbeat at `ts` with `queries` total.
pub fn heartbeat(boot: &str, ts: Timestamp, up_ms: u64, queries: u64) -> Value {
    json!({"ts": picket_api::time::format_micros(&ts), "boot": boot, "up_ms": up_ms,
           "metrics": {"queries": queries, "by_decision": {"allow": queries}},
           "have": {}, "conditions": [], "applied": {}})
}

pub async fn send(ws: &mut Ws, v: Value) {
    ws.send(Message::Text(v.to_string().into())).await.unwrap();
}

/// Why [`recv_type`] or [`recv_changed`] got no message.
#[derive(Debug)]
pub enum NoMessage {
    /// Core closed the session (the close frame's code and reason, when it has them).
    Closed(Option<(u16, String)>),
    /// The stream ended without a close frame.
    Ended,
    Read(WsError),
    /// A text message that isn't JSON.
    NotJson(serde_json::Error, String),
    /// A `changed` whose `etag` is missing or not a string (its data).
    NoEtag(Value),
    /// None of the kind within 10 s.
    TimedOut,
}

impl NoMessage {
    /// The code core closed the session with.
    pub fn close_code(&self) -> Option<u16> {
        match self {
            Self::Closed(Some((code, _))) => Some(*code),
            _ => None,
        }
    }
}

/// The next message of `kind` within 10 s (other messages are skipped).
pub async fn recv_type(ws: &mut Ws, kind: &str) -> Result<Value, NoMessage> {
    let end = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let m = tokio::time::timeout_at(end, ws.next())
            .await
            .map_err(|_| NoMessage::TimedOut)?;
        match m {
            Some(Ok(Message::Text(t))) => {
                let v: Value = serde_json::from_str(t.as_str())
                    .map_err(|e| NoMessage::NotJson(e, t.as_str().to_string()))?;
                if v["type"] == kind {
                    return Ok(v["data"].clone());
                }
            }
            Some(Ok(Message::Close(f))) => {
                return Err(NoMessage::Closed(
                    f.map(|f| (u16::from(f.code), f.reason.as_str().to_string())),
                ));
            }
            None | Some(Err(WsError::Protocol(ProtocolError::ResetWithoutClosingHandshake))) => {
                return Err(NoMessage::Ended);
            }
            // Core dropped the connection: TLS reports the missing `close_notify`.
            Some(Err(WsError::Io(e))) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(NoMessage::Ended);
            }
            Some(Err(e)) => return Err(NoMessage::Read(e)),
            Some(Ok(_)) => {}
        }
    }
}

/// The next `changed` announcing an ETag other than `old` (an edge may be told about the object
/// it already holds, e.g. the first publication of a new edge's config).
pub async fn recv_changed(ws: &mut Ws, old: &str) -> Result<String, NoMessage> {
    loop {
        let v = recv_type(ws, "changed").await?;
        let Some(etag) = v["etag"].as_str() else {
            return Err(NoMessage::NoEtag(v));
        };
        if etag != old {
            return Ok(etag.to_string());
        }
    }
}

/// True when the session gets closed within 10 s.
pub async fn closed(ws: &mut Ws) -> bool {
    let end = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        match tokio::time::timeout_at(end, ws.next()).await {
            Err(_) => return false,
            Ok(None) | Ok(Some(Err(_))) | Ok(Some(Ok(Message::Close(_)))) => return true,
            Ok(Some(Ok(_))) => {}
        }
    }
}

/// The close code the session ends with within 10 s (other messages are skipped; 1005 for a
/// close without one, or the stream ending); None if it stays open.
pub async fn close_code(ws: &mut Ws) -> Option<u16> {
    let end = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        match tokio::time::timeout_at(end, ws.next()).await {
            Err(_) => return None,
            Ok(Some(Ok(Message::Close(Some(f))))) => return Some(u16::from(f.code)),
            Ok(None) | Ok(Some(Err(_))) | Ok(Some(Ok(Message::Close(None)))) => return Some(1005),
            Ok(Some(Ok(_))) => {}
        }
    }
}

/// Waits until one of the edge's requests has `turn` ([`picket_core::logs::ingest::Ingest::admit`]).
pub async fn turn_taken(core: &Core, turn: &str) {
    super::wait::poll("the request to have its turn", || async {
        let free = tokio::time::timeout(Duration::ZERO, core.state.logs.admit(turn));
        free.await.is_err()
    })
    .await;
}

pub fn gzip(b: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    e.write_all(b).unwrap();
    e.finish().unwrap()
}

/// Polls `f` until it is true or 60 s pass: generous, since CI runs the suite as root on a slower
/// shared machine and the dev host can stall every process for seconds (only the time to a
/// failure grows).
pub async fn eventually<F, Fut>(f: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    super::wait::poll_within(Duration::from_secs(60), f).await
}

/// A real edge's config file and directories, in a temporary directory of its own.
pub struct Dirs {
    _tmp: tempfile::TempDir,
    pub config: std::path::PathBuf,
    pub data: std::path::PathBuf,
    pub run: std::path::PathBuf,
    pub result: std::path::PathBuf,
}

pub fn dirs() -> Dirs {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    Dirs {
        config: root.join("dev/edge.json"),
        data: root.join("dev/edge"),
        run: root.join("dev/run"),
        result: root.join("bin/update-result.json"),
        _tmp: tmp,
    }
}

/// Short waits and a fixed clock, for a real edge in `d`.
pub fn tuning(d: &Dirs) -> picket_edge::service::Tuning {
    let mut t = picket_edge::service::Tuning {
        clock: Some(picket_edge::clock::Clock::fixed(true)),
        update_result: Some(d.result.clone()),
        service: Some(false),
        firmware_file: d.data.join("no-such-version-file"),
        import_every: Duration::from_millis(200),
        ..Default::default()
    };
    picket_edge::testkit::simulate(&mut t);
    t.session.heartbeat = Duration::from_millis(300);
    t.session.backoff_min = Duration::from_millis(50);
    t.session.backoff_max = Duration::from_millis(300);
    t.convergence.retry_min = Duration::from_millis(50);
    t.convergence.retry_max = Duration::from_millis(300);
    t.shipper.tick = Duration::from_millis(50);
    t.shipper.retry_min = Duration::from_millis(20);
    t.shipper.retry_max = Duration::from_millis(100);
    t.supervisor.min = Duration::from_millis(20);
    t
}

/// Starts the real edge against `c`, with its config file and directories where given, and
/// approves it. Returns it with its id.
pub async fn start_real(
    c: &super::Core,
    config: &std::path::Path,
    data: &std::path::Path,
    run: &std::path::Path,
    tuning: picket_edge::service::Tuning,
) -> (picket_edge::service::Running, String) {
    std::fs::create_dir_all(config.parent().unwrap()).unwrap();
    std::fs::write(
        config,
        serde_json::to_vec_pretty(&json!({
            "core_url": format!("https://127.0.0.1:{}", c.info.edge.port()),
            "core_key": c.info.fingerprint,
            "updates_enabled": false,
        }))
        .unwrap(),
    )
    .unwrap();
    let r = picket_edge::service::start(
        picket_edge::service::Options {
            config: Some(config.to_owned()),
            data_dir: Some(data.to_owned()),
            runtime_dir: run.to_owned(),
        },
        tuning,
        |_| {},
    )
    .await
    .unwrap();
    let fp = r.edge.identity.fingerprint.clone();
    assert!(
        eventually(|| async {
            picket_core::edges::list_pending(&c.state.db)
                .await
                .unwrap()
                .iter()
                .any(|p| p.key == fp)
        })
        .await
    );
    let approved = picket_core::edges::approve_pending(
        &c.state.config,
        &fp,
        picket_core::config::model::EdgeDef {
            name: "ucg".into(),
            ..Default::default()
        },
        picket_core::config::Actor::cli(),
    )
    .await
    .unwrap();
    (r, approved.id)
}

/// The reply the DNS listener at `addr` sends to `q`, within five seconds. A datagram from anyone
/// else is passed over: it may be a late reply to the port's last owner.
pub async fn udp(addr: std::net::SocketAddr, q: &[u8]) -> Option<Vec<u8>> {
    let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.send_to(q, addr).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let reply = async {
        loop {
            let (n, from) = s.recv_from(&mut buf).await.ok()?;
            if from == addr {
                return Some(n);
            }
        }
    };
    let n = tokio::time::timeout(std::time::Duration::from_secs(5), reply)
        .await
        .ok()??;
    Some(buf[..n].to_vec())
}

/// An `answer` record and its id.
pub fn answer(boot: &str, seq: u64, ts: &str, wire: &[u8]) -> (Value, String) {
    use base64::Engine as _;
    let id = picket_api::ids::short_id(&picket_api::ids::object_id(wire)).to_string();
    (
        json!({"t": "answer", "ts": ts, "boot": boot, "seq": seq, "id": id,
               "wire": base64::engine::general_purpose::STANDARD.encode(wire)}),
        id,
    )
}

/// A `q` record.
pub fn query(boot: &str, seq: u64, ts: &str, qname: &str, answer_id: Option<&str>) -> Value {
    let mut v = json!({"t": "q", "ts": ts, "boot": boot, "seq": seq, "listener": "lan-dns", "proto": "udp",
        "source_addr": "192.168.1.140", "device": "emma-tablet", "profile": "kids", "qname": qname, "qtype": "A",
        "do": false, "rcode": "NOERROR", "decision": "allow", "answers": ["192.0.2.1"], "targets": [],
        "truncated": false, "cname": [], "lookups": [], "upstream": {"group": "cloudflare", "upstream": "cf-dot", "ms": 3, "cached": false, "stale": false, "ip": "1.1.1.1", "tls_host": "one.one.one.one", "operator": "cloudflare"},
        "fw": null, "us": {"total": 41, "filter": 6},
        "versions": {"config": "9f3a91c27d0e4b6a", "bundles": {"allow-common": "4be1d2a07c9e3f15"}}});
    if let Some(a) = answer_id {
        v["answer_id"] = json!(a);
    }
    v
}
