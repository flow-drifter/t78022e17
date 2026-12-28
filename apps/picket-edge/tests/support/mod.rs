//! An in-process mock of picket-core's edge API (api.md §2, §3): TLS 1.3 with a self-signed
//! Ed25519 identity, client certificates required (any key accepted and recorded), the
//! `objects` bucket for the edge's manifest, the config and secrets envelopes it names (decision
//! record 0131), `POST /v1/logs` and the WebSocket session.

#![allow(
    dead_code,
    reason = "shared test helpers: each test binary that includes them uses only part"
)]

use std::collections::VecDeque;
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http::{Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, PublicKeyData};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName as TlsDn, SignatureScheme};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::Role;

use picket_api::session::{Heartbeat, Hello, SessionMessage, Welcome};
use picket_api::time::Timestamp;

/// Core's identity.
pub struct CoreIdentity {
    pub cert: CertificateDer<'static>,
    pub key: PrivatePkcs8KeyDer<'static>,
    pub fingerprint: String,
}

impl CoreIdentity {
    /// The same identity again (a core restarted with its key).
    pub fn same(&self) -> CoreIdentity {
        CoreIdentity {
            cert: self.cert.clone(),
            key: self.key.clone_key(),
            fingerprint: self.fingerprint.clone(),
        }
    }
}

pub fn core_identity() -> CoreIdentity {
    let kp = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "picket-core");
    p.distinguished_name = dn;
    let cert = p.self_signed(&kp).unwrap();
    CoreIdentity {
        cert: cert.der().clone(),
        key: PrivatePkcs8KeyDer::from(kp.serialize_der()),
        fingerprint: picket_api::ids::fingerprint_spki(&kp.subject_public_key_info()),
    }
}

#[derive(Debug)]
struct AnyClient {
    seen: Arc<Mutex<Vec<String>>>,
}

impl ClientCertVerifier for AnyClient {
    fn root_hint_subjects(&self) -> &[TlsDn] {
        &[]
    }
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let (_, c) = x509_parser::parse_x509_certificate(end_entity.as_ref()).unwrap();
        self.seen.lock().unwrap().push(picket_api::ids::fingerprint_spki(
            c.tbs_certificate.subject_pki.raw,
        ));
        Ok(ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            m,
            c,
            d,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            m,
            c,
            d,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A config GET's If-None-Match and the signal that lets its response through.
pub type ConfigFetch = (Option<String>, oneshot::Sender<()>);
type LogPost = (Vec<serde_json::Value>, oneshot::Sender<()>);

/// What the mock recorded and what it serves.
#[derive(Default)]
pub struct MockState {
    pub hellos: Vec<Hello>,
    pub heartbeats: Vec<Heartbeat>,
    pub logs: Vec<serde_json::Value>,
    pub log_batches: usize,
    /// Total `POST /v1/logs` attempts received (including non-200 responses).
    pub log_attempts: usize,
    /// The edge's manifest (`configs/<fp>.json`); `None` → 404.
    pub config: Option<Vec<u8>>,
    /// The configs and secrets envelopes manifests name, by id (`configs/<fp>/<id>.json`,
    /// `secrets/<fp>/<id>.json`).
    pub by_id: std::collections::HashMap<String, Vec<u8>>,
    /// The id of the config the last [`MockCore::set_config`] named.
    pub config_id: Option<String>,
    /// Answer 403 to config fetches.
    pub forbid_config: bool,
    /// Answer 503 with Retry-After to config manifest fetches (`/objects/configs/<fp>.json`).
    pub config_unavailable: bool,
    /// Override HTTP status returned for `GET /v1/session` instead of upgrading (e.g. 503 or 403).
    pub session_status: Option<u16>,
    /// Each config fetch's `If-None-Match` header.
    pub fetches: Vec<Option<String>>,
    config_steps: Option<mpsc::UnboundedSender<ConfigFetch>>,
    log_steps: Option<mpsc::UnboundedSender<LogPost>>,
    /// Status codes for the next log posts (default 200).
    pub log_script: VecDeque<u16>,
    /// The default log status once the script is empty.
    pub log_default: u16,
    pub sessions: u32,
    pub client_fps: Vec<String>,
    /// `objects/<key>` → bytes, for keys other than configs.
    pub objects: std::collections::HashMap<String, Vec<u8>>,
    /// How many times each object other than configs was asked for.
    pub object_gets: std::collections::HashMap<String, u32>,
    /// How many of those only asked whether it is there (`HEAD`).
    pub object_heads: std::collections::HashMap<String, u32>,
    /// Objects answered only after a delay (a slow download).
    pub object_delays: std::collections::HashMap<String, std::time::Duration>,
    /// Objects answered only once the test notifies: a GET waits there.
    pub object_gates: std::collections::HashMap<String, Arc<tokio::sync::Notify>>,
    /// Objects of which the second half is sent only once the test notifies (a download under way).
    pub object_stalls: std::collections::HashMap<String, Arc<tokio::sync::Notify>>,
    /// Objects answered 503 (a fault core recovers from), unlike one it lacks (404, a lost blob:
    /// the edge makes no attempt under the same object until it is there).
    pub unavailable: std::collections::HashSet<String>,
    /// CSR bodies received.
    pub csrs: Vec<serde_json::Value>,
    /// When set, CSRs are signed by a test CA (key PEM, cert PEM) with these SANs and validity;
    /// otherwise the answer is a placeholder.
    pub csr_signer: Option<CsrSigner>,
    /// Answer the next CSRs with 503.
    pub csr_fail: u32,
    /// `diag_reply` messages received.
    pub diag_replies: Vec<picket_api::diag::Reply>,
    /// What `cleanup-unifi` said is gone (`POST /v1/unifi/nat-gone`).
    pub nat_gone: Vec<picket_api::unifi_nat::GoneRules>,
    /// How many rules the answer to it says core still lists.
    pub nat_left: u32,
    /// What it says from the next report on, when set.
    pub nat_left_next: Option<u32>,
    /// Controller reads the edge sent (`POST /v1/unifi/inventory`, #729).
    pub inventories: Vec<picket_api::unifi::Inventory>,
    /// The pictures the answer to the next complete read asks for.
    pub wanted_pictures: Vec<picket_api::unifi::WantedPicture>,
    /// The pictures it sent (`POST /v1/unifi/pictures`).
    pub pictures: Vec<picket_api::unifi::Pictures>,
    /// Answer the next complete reads as not stored (core kept the snapshot it had).
    pub keep_snapshot: u32,
    /// Can't tell whose console complete reads are of.
    pub unclear: Option<picket_api::unifi::ControllerError>,
    /// Refuse the next reads as a core whose clock isn't synchronised does.
    pub clock_refusals: u32,
    /// Topology batches it sent (`POST /v1/unifi/topology`, #729), acknowledged.
    pub topologies: Vec<picket_api::unifi::Topology>,
    /// Answer the next topology batches with 503.
    pub topology_fail: u32,
    /// The status each controller read is refused with.
    pub refuse_inventory: Option<u16>,
}

/// A LAN CA stand-in for CSR tests.
#[derive(Clone)]
pub struct CsrSigner {
    pub ca_key_pem: String,
    pub ca_cert_pem: String,
    pub dns_names: Vec<String>,
    /// (year, month, day) of `not_before`; `not_after` is 397 days later.
    pub not_before: (i32, u8, u8),
}

impl CsrSigner {
    pub fn new(names: &[&str], not_before: (i32, u8, u8)) -> Self {
        let kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "test LAN CA");
        p.distinguished_name = dn;
        let cert = p.self_signed(&kp).unwrap();
        Self {
            ca_key_pem: kp.serialize_pem(),
            ca_cert_pem: cert.pem(),
            dns_names: names.iter().map(ToString::to_string).collect(),
            not_before,
        }
    }

    /// Signs a CSR: the key from the CSR, the SANs and validity from the signer (core takes
    /// them from the listener's config, api.md §2).
    pub fn sign(&self, csr_pem: &str) -> Option<(String, String)> {
        let mut req = rcgen::CertificateSigningRequestParams::from_pem(csr_pem).ok()?;
        req.params.subject_alt_names = self
            .dns_names
            .iter()
            .map(|n| rcgen::SanType::DnsName(n.clone().try_into().unwrap()))
            .collect();
        let (y, m, d) = self.not_before;
        req.params.not_before = rcgen::date_time_ymd(y, m, d);
        req.params.not_after = req.params.not_before + std::time::Duration::from_secs(397 * 86_400);
        let ca_kp = KeyPair::from_pem(&self.ca_key_pem).ok()?;
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "test LAN CA");
        ca_params.distinguished_name = dn;
        let issuer = rcgen::Issuer::new(ca_params, ca_kp);
        let cert = req.signed_by(&issuer).ok()?;
        Some((cert.pem(), self.ca_cert_pem.clone()))
    }
}

pub struct MockCore {
    pub addr: SocketAddr,
    pub id: CoreIdentity,
    pub state: Arc<Mutex<MockState>>,
    /// Messages to send on every open session.
    changed: broadcast::Sender<SessionMessage>,
    kick: broadcast::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for MockCore {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockCore {
    pub async fn start() -> Self {
        Self::start_with(core_identity(), None).await
    }

    /// `bad_signer`: present `id`'s certificate but sign the handshake with another key.
    pub async fn start_with(id: CoreIdentity, bad_signer: Option<()>) -> Self {
        let state = Arc::new(Mutex::new(MockState {
            log_default: 200,
            ..Default::default()
        }));
        let seen = Arc::new(Mutex::new(vec![]));
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(Arc::new(AnyClient {
                seen: Arc::clone(&seen),
            }));
        let mut cfg = if bad_signer.is_some() {
            let other = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
            let signer = rustls::crypto::aws_lc_rs::sign::any_supported_type(&PrivateKeyDer::Pkcs8(
                PrivatePkcs8KeyDer::from(other.serialize_der()),
            ))
            .unwrap();
            let ck = Arc::new(rustls::sign::CertifiedKey::new(vec![id.cert.clone()], signer));
            builder.with_cert_resolver(Arc::new(Fixed(ck)))
        } else {
            builder
                .with_single_cert(vec![id.cert.clone()], PrivateKeyDer::Pkcs8(id.key.clone_key()))
                .unwrap()
        };
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let listener =
            picket_proxy::testkit::ports::listen_keeping_port("127.0.0.1:0".parse().unwrap()).await;
        let addr = listener.local_addr().unwrap();
        let (changed, _) = broadcast::channel(16);
        let (kick, _) = broadcast::channel(4);
        let st = Arc::clone(&state);
        let ch = changed.clone();
        let kk = kick.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                let st = Arc::clone(&st);
                let ch = ch.clone();
                let kk = kk.clone();
                let seen = Arc::clone(&seen);
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    st.lock().unwrap().client_fps = seen.lock().unwrap().clone();
                    let svc = service_fn(move |req| handle(req, Arc::clone(&st), ch.clone(), kk.clone()));
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "test mock server/client I/O where peer may disconnect"
                    )]
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), svc)
                        .with_upgrades()
                        .await;
                });
            }
        });
        Self {
            addr,
            id,
            state,
            changed,
            kick,
            task,
        }
    }

    /// Drops every open session (the edge reconnects).
    pub fn kick(&self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test synchronization channel where peer may already have exited"
        )]
        let _ = self.kick.send(());
    }

    pub fn url(&self) -> String {
        format!("https://{}", self.addr)
    }

    /// Serves `v` as what core asks the edge to run: `v` is a config with its targets and
    /// requests beside it, split as core serves them ([`split_config`]). Returns the manifest's
    /// id; [`Self::config_id`] gives the config's.
    ///
    /// `lan` puts the edge on the simulated LAN ([`lan_assignment`]).
    pub fn set_config(&self, v: &serde_json::Value) -> String {
        let mut v = v.clone();
        let lan = lan_assignment(&mut v);
        let (manifest, config_id, config) = split_config(&v);
        let id = picket_api::ids::object_id(&manifest);
        let mut s = self.state.lock().unwrap();
        s.by_id.extend(lan);
        s.by_id.insert(config_id.clone(), config);
        s.config_id = Some(config_id);
        s.config = Some(manifest);
        id
    }

    pub fn update_only(&self, offer: serde_json::Value, request: serde_json::Value) -> String {
        let body = picket_api::ids::canonical_json(&serde_json::json!({
            "config": null, "release": offer, "requests": {"install_now":request}
        }));
        let id = picket_api::ids::object_id(&body);
        self.with(|s| s.config = Some(body));
        self.changed(&id);
        id
    }

    /// The id of the config the last [`Self::set_config`] named (`versions.config`,
    /// `have.config`).
    pub fn config_id(&self) -> String {
        self.with(|s| s.config_id.clone()).unwrap_or_default()
    }

    /// The secrets key the edge reported last (`have.secrets_key`), if any.
    pub fn edge_secrets_key(&self) -> Option<picket_api::envelope::PublicKey> {
        self.with(|s| {
            s.heartbeats
                .iter()
                .rev()
                .map(|h| &h.have)
                .chain(s.hellos.iter().rev().map(|h| &h.have))
                .find_map(|h| h.secrets_key.as_ref())
                .and_then(picket_api::envelope::reported_public)
        })
    }

    /// Seals `values` (name → (revision, value)) for edge `e-01` to `key` and serves the
    /// envelope; returns its id.
    pub fn seal_secrets(
        &self,
        key: &picket_api::envelope::PublicKey,
        values: &[(&str, &str, &str)],
    ) -> String {
        let revs = values
            .iter()
            .map(|(n, r, _)| (n.to_string(), r.to_string()))
            .collect();
        let vals = values
            .iter()
            .map(|(n, _, v)| (n.to_string(), v.to_string()))
            .collect();
        let bytes = picket_api::envelope::seal("e-01", key, &revs, &vals)
            .unwrap()
            .to_bytes();
        let id = picket_api::ids::object_id(&bytes);
        self.with(|s| s.by_id.insert(id.clone(), bytes));
        id
    }

    /// Hands `POST /v1/logs` batches to the test before acknowledging them.
    pub fn step_log_posts(&self) -> mpsc::UnboundedReceiver<LogPost> {
        let (tx, rx) = mpsc::unbounded_channel();
        self.with(|s| s.log_steps = Some(tx));
        rx
    }

    /// Stops holding `POST /v1/logs` batches; later ones are acknowledged immediately.
    pub fn resume_log_posts(&self) {
        self.with(|s| s.log_steps = None);
    }

    /// Hands config GETs to the test before responding to them.
    pub fn step_config_fetches(&self) -> mpsc::UnboundedReceiver<ConfigFetch> {
        let (tx, rx) = mpsc::unbounded_channel();
        self.with(|s| s.config_steps = Some(tx));
        rx
    }

    /// Stops handing config GETs to the test: later ones are answered at once. A GET already
    /// held waits for its permit, or for the receiver [`Self::step_config_fetches`] returned to
    /// be dropped.
    pub fn resume_config_fetches(&self) {
        self.with(|s| s.config_steps = None);
    }

    /// Sends `changed` on every open session.
    pub fn changed(&self, etag: &str) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test synchronization channel where peer may already have exited"
        )]
        let _ = self
            .changed
            .send(SessionMessage::Changed(picket_api::session::Changed {
                etag: etag.to_owned(),
            }));
    }

    /// Sends `msg` on every open session.
    pub fn send(&self, msg: SessionMessage) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test synchronization channel where peer may already have exited"
        )]
        let _ = self.changed.send(msg);
    }

    pub fn with<R>(&self, f: impl FnOnce(&mut MockState) -> R) -> R {
        f(&mut self.state.lock().unwrap())
    }
}

#[derive(Debug)]
struct Fixed(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for Fixed {
    fn resolve(&self, _hello: rustls::server::ClientHello<'_>) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

type Body = http_body_util::combinators::UnsyncBoxBody<Bytes, std::convert::Infallible>;

fn full(b: Bytes) -> Body {
    Full::new(b).boxed_unsync()
}

/// `b` in two halves, the second only once `rest` is notified.
fn halves(b: Vec<u8>, rest: Arc<tokio::sync::Notify>) -> Body {
    let mut first = Bytes::from(b);
    let second = first.split_off(first.len() / 2);
    let parts = futures_util::stream::unfold(0, move |i| {
        let (first, second, rest) = (first.clone(), second.clone(), Arc::clone(&rest));
        async move {
            let part = match i {
                0 => first,
                1 => {
                    rest.notified().await;
                    second
                }
                _ => return None,
            };
            Some((Ok(hyper::body::Frame::data(part)), i + 1))
        }
    });
    http_body_util::StreamBody::new(parts).boxed_unsync()
}

fn resp(status: u16, body: impl Into<Bytes>) -> Response<Body> {
    Response::builder()
        .status(status)
        .body(full(body.into()))
        .unwrap()
}

fn registration_status_resp(status: u16) -> Response<Body> {
    if status == 503 {
        Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::RETRY_AFTER, "5")
            .body(full(Bytes::from_static(
                br#"{"error":{"code":"unavailable","message":"the edge's registration can't be checked now; retry later"}}"#,
            )))
            .unwrap()
    } else {
        resp(status, "")
    }
}

fn manifest_response(cfg: Vec<u8>, inm: Option<&str>) -> Response<Body> {
    let id = picket_api::ids::object_id(&cfg);
    let unchanged = inm == Some(&id);
    Response::builder()
        .status(if unchanged { 304 } else { 200 })
        .header(header::ETAG, format!("\"{id}\""))
        .header(header::CACHE_CONTROL, "no-store")
        .header(
            picket_api::session::RELEASE_RECEIPT,
            if unchanged { 42 } else { 41 },
        )
        .body(full(if unchanged { Bytes::new() } else { Bytes::from(cfg) }))
        .unwrap()
}

/// Answers `req`; an error, without recording it, when its body breaks off.
async fn handle(
    req: Request<Incoming>,
    st: Arc<Mutex<MockState>>,
    changed: broadcast::Sender<SessionMessage>,
    kick: broadcast::Sender<()>,
) -> Result<Response<Body>, hyper::Error> {
    let path = req.uri().path().to_owned();
    if path == "/v1/session" {
        if let Some(code) = st.lock().unwrap().session_status {
            return Ok(registration_status_resp(code));
        }
        let key = req
            .headers()
            .get("sec-websocket-key")
            .map(|v| v.as_bytes().to_vec())
            .unwrap_or_default();
        let accept = tokio_tungstenite::tungstenite::handshake::derive_accept_key(&key);
        let st2 = Arc::clone(&st);
        let rx = changed.subscribe();
        let kick_rx = kick.subscribe();
        tokio::spawn(async move {
            if let Ok(up) = hyper::upgrade::on(req).await {
                let ws = WebSocketStream::from_raw_socket(TokioIo::new(up), Role::Server, None).await;
                session(ws, st2, rx, kick_rx).await;
            }
        });
        return Ok(Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header(header::CONNECTION, "Upgrade")
            .header(header::UPGRADE, "websocket")
            .header("sec-websocket-accept", accept)
            .body(full(Bytes::new()))
            .unwrap());
    }
    if path == "/v1/logs" {
        let body = req.into_body().collect().await?.to_bytes();
        let mut text = String::new();
        if flate2::read::GzDecoder::new(&body[..])
            .read_to_string(&mut text)
            .is_err()
        {
            return Ok(resp(400, ""));
        }
        let (code, steps) = {
            let mut s = st.lock().unwrap();
            s.log_attempts += 1;
            (
                s.log_script.pop_front().unwrap_or(s.log_default),
                s.log_steps.clone(),
            )
        };
        if code != 200 {
            return Ok(registration_status_resp(code));
        }
        let mut parsed = Vec::new();
        let mut max = 0;
        for l in text.lines() {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            max = max.max(v["seq"].as_u64().unwrap_or(0));
            parsed.push(v);
        }
        if let Some(steps) = steps {
            let (tx, rx) = oneshot::channel();
            if steps.send((parsed.clone(), tx)).is_ok() {
                drop(rx.await);
            }
        }
        let mut s = st.lock().unwrap();
        s.log_batches += 1;
        s.logs.extend(parsed);
        return Ok(resp(200, format!(r#"{{"acked":{{"boot":"x","seq":{max}}}}}"#)));
    }
    if let Some(key) = path.strip_prefix("/objects/") {
        let inm = req
            .headers()
            .get(header::IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim_matches('"').to_owned());
        // A config or secrets envelope, by id.
        if let Some(rest) = key
            .strip_prefix("configs/")
            .or_else(|| key.strip_prefix("secrets/"))
            && let Some((_, file)) = rest.split_once('/')
        {
            let body = {
                let mut s = st.lock().unwrap();
                *s.object_gets.entry(key.to_owned()).or_default() += 1;
                file.strip_suffix(".json").and_then(|id| s.by_id.get(id).cloned())
            };
            return Ok(match body {
                Some(b) => {
                    let id = picket_api::ids::object_id(&b);
                    Response::builder()
                        .status(200)
                        .header(header::ETAG, format!("\"{id}\""))
                        .body(full(Bytes::from(b)))
                        .unwrap()
                }
                None => resp(404, ""),
            });
        }
        if key.starts_with("configs/") {
            // The gate and the config under one lock: with the gate shut this hands the GET to
            // the test and waits, and without it the answer is the config of this instant. Read
            // separately, a GET that found no gate could answer with a config the test offered
            // while it had let the lock go (#54, the superseded object).
            let (steps, ungated) = {
                let mut s = st.lock().unwrap();
                match s.config_steps.clone() {
                    Some(steps) => (Some(steps), None),
                    None => {
                        s.fetches.push(inm.clone());
                        (
                            None,
                            Some((s.forbid_config, s.config_unavailable, s.config.clone())),
                        )
                    }
                }
            };
            if let Some((forbidden, unavailable, config)) = ungated {
                if unavailable {
                    return Ok(registration_status_resp(503));
                }
                if forbidden {
                    return Ok(resp(403, ""));
                }
                let Some(cfg) = config else {
                    return Ok(resp(404, ""));
                };
                return Ok(manifest_response(cfg, inm.as_deref()));
            }
            if let Some(steps) = steps {
                let (reply, permit) = oneshot::channel();
                if steps.send((inm.clone(), reply)).is_ok() {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "test synchronization channel where peer may already have exited"
                    )]
                    let _ = permit.await;
                }
            }
            let mut s = st.lock().unwrap();
            s.fetches.push(inm.clone());
            if s.config_unavailable {
                return Ok(registration_status_resp(503));
            }
            if s.forbid_config {
                return Ok(resp(403, ""));
            }
            let Some(cfg) = s.config.clone() else {
                return Ok(resp(404, ""));
            };
            return Ok(manifest_response(cfg, inm.as_deref()));
        }
        let (body, delay, gate, stall) = {
            let mut s = st.lock().unwrap();
            *s.object_gets.entry(key.to_owned()).or_default() += 1;
            if req.method() == http::Method::HEAD {
                *s.object_heads.entry(key.to_owned()).or_default() += 1;
            }
            if s.unavailable.contains(key) {
                return Ok(resp(503, ""));
            }
            // The simulated LAN's assignment ([`lan_assignment`]) is kept by id.
            let lan = key
                .strip_prefix("assignments/")
                .and_then(|k| k.split_once('/')?.1.strip_suffix(".json"));
            let body = s.objects.get(key).or_else(|| s.by_id.get(lan?));
            (
                body.cloned(),
                s.object_delays.get(key).copied(),
                s.object_gates.get(key).cloned(),
                s.object_stalls.get(key).cloned(),
            )
        };
        if let Some(gate) = gate {
            gate.notified().await;
        }
        if let Some(d) = delay {
            tokio::time::sleep(d).await;
        }
        return Ok(match body {
            Some(b) if let Some(rest) = stall => {
                Response::builder().status(200).body(halves(b, rest)).unwrap()
            }
            Some(b) => resp(200, b),
            None => resp(404, ""),
        });
    }
    if path == picket_api::edge_api::paths::UNIFI_INVENTORY
        || path == picket_api::edge_api::paths::UNIFI_TOPOLOGY
        || path == picket_api::edge_api::paths::UNIFI_NAT_GONE
        || path == picket_api::edge_api::paths::UNIFI_PICTURES
    {
        if req.method() != http::Method::POST {
            return Ok(resp(405, ""));
        }
        let ct_ok = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| {
                v.split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .eq_ignore_ascii_case("application/json")
            });
        let gz_ok = req
            .headers()
            .get(header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("gzip"));
        if !ct_ok || !gz_ok {
            return Ok(resp(400, ""));
        }
        let body = req.into_body().collect().await?.to_bytes();
        if body.len() > picket_api::unifi::MAX_INVENTORY_BYTES {
            return Ok(resp(413, ""));
        }
        let mut raw = Vec::new();
        let limit = picket_api::unifi::MAX_INVENTORY_BYTES as u64 + 1;
        if flate2::read::GzDecoder::new(&body[..])
            .take(limit)
            .read_to_end(&mut raw)
            .is_err()
        {
            return Ok(resp(400, ""));
        }
        if raw.len() > picket_api::unifi::MAX_INVENTORY_BYTES {
            return Ok(resp(413, ""));
        }
        if path == picket_api::edge_api::paths::UNIFI_NAT_GONE {
            let Ok(gone) = serde_json::from_slice(&raw) else {
                return Ok(resp(400, ""));
            };
            let mut s = st.lock().unwrap();
            s.nat_gone.push(gone);
            let left = s.nat_left;
            s.nat_left = s.nat_left_next.take().unwrap_or(left);
            return Ok(resp(200, serde_json::json!({ "left": left }).to_string()));
        }
        if path == picket_api::edge_api::paths::UNIFI_PICTURES {
            let Ok(found) = serde_json::from_slice(&raw) else {
                return Ok(resp(400, ""));
            };
            st.lock().unwrap().pictures.push(found);
            return Ok(resp(200, "{}"));
        }
        if path == picket_api::edge_api::paths::UNIFI_INVENTORY {
            if picket_api::unifi::inventory_fits(&raw).is_err() {
                return Ok(resp(413, ""));
            }
            if let Some(status) = st.lock().unwrap().refuse_inventory {
                return Ok(resp(status, ""));
            }
            let Ok(inv) = serde_json::from_slice::<picket_api::unifi::Inventory>(&raw) else {
                return Ok(resp(400, ""));
            };
            if inv.check().is_err() {
                return Ok(resp(422, ""));
            }
            let mut s = st.lock().unwrap();
            if s.clock_refusals > 0 {
                s.clock_refusals -= 1;
                let e = serde_json::json!({"error": {"code": picket_api::unifi::CLOCK_UNSYNCED}});
                return Ok(resp(503, e.to_string()));
            }
            let unclear = s.unclear.clone().filter(|_| inv.complete);
            let kept = inv.complete && (s.keep_snapshot > 0 || unclear.is_some());
            s.keep_snapshot -= u32::from(kept && unclear.is_none());
            let mut ack = serde_json::json!({"read_id": inv.read_id, "stored": inv.complete && !kept, "unclear": unclear});
            if inv.complete {
                ack["pictures"] = serde_json::json!(std::mem::take(&mut s.wanted_pictures));
            }
            s.inventories.push(inv);
            return Ok(resp(200, ack.to_string()));
        }
        let Ok(t) = serde_json::from_slice::<picket_api::unifi::Topology>(&raw) else {
            return Ok(resp(400, ""));
        };
        if t.check().is_err() {
            return Ok(resp(422, ""));
        }
        let mut s = st.lock().unwrap();
        if s.topology_fail > 0 {
            s.topology_fail -= 1;
            return Ok(resp(503, ""));
        }
        let ack = serde_json::json!({"batch_id": t.batch_id, "stored": t.events.len(), "duplicates": 0});
        s.topologies.push(t);
        return Ok(resp(200, ack.to_string()));
    }
    if path == "/v1/csr" {
        let body = req.into_body().collect().await?.to_bytes();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
        let (signer, fail) = {
            let mut g = st.lock().unwrap();
            g.csrs.push(v.clone());
            let fail = g.csr_fail > 0;
            if fail {
                g.csr_fail -= 1;
            }
            (g.csr_signer.clone(), fail)
        };
        if fail {
            return Ok(resp(503, ""));
        }
        if let Some(s) = signer {
            return Ok(match s.sign(v["csr_pem"].as_str().unwrap_or("")) {
                Some((cert, chain)) => resp(
                    200,
                    serde_json::to_string(&serde_json::json!({
                        "cert_pem": cert, "chain_pem": chain, "not_after": "2030-01-01T00:00:00Z"
                    }))
                    .unwrap(),
                ),
                None => resp(400, ""),
            });
        }
        return Ok(resp(
            200,
            r#"{"cert_pem":"-----BEGIN CERTIFICATE-----","chain_pem":"","not_after":"2027-12-01T00:00:00Z"}"#,
        ));
    }
    Ok(resp(404, ""))
}

async fn session(
    ws: WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>,
    st: Arc<Mutex<MockState>>,
    mut changed: broadcast::Receiver<SessionMessage>,
    mut kick: broadcast::Receiver<()>,
) {
    let (mut sink, mut stream) = ws.split();
    st.lock().unwrap().sessions += 1;
    loop {
        tokio::select! {
            _ = kick.recv() => {
                #[expect(clippy::let_underscore_must_use, reason = "test mock server/client I/O where peer may disconnect")]
                let _ = sink.send(Message::Close(None)).await;
                return;
            }
            m = stream.next() => {
                let Some(Ok(m)) = m else { return };
                if let Message::Text(t) = m {
                    match serde_json::from_str::<SessionMessage>(&t) {
                        Ok(SessionMessage::Hello(h)) => {
                            st.lock().unwrap().hellos.push(*h);
                            let w = SessionMessage::Welcome(Welcome {
                                core_version: "0.1.0".into(),
                                edge_id: "e-01".into(),
                                edge_name: "test-edge".into(),
                                server_time: Timestamp::now(),
                            });
                            #[expect(clippy::let_underscore_must_use, reason = "test mock server/client I/O where peer may disconnect")]
                            let _ = sink.send(Message::Text(serde_json::to_string(&w).unwrap().into())).await;
                        }
                        Ok(SessionMessage::Heartbeat(h)) => st.lock().unwrap().heartbeats.push(*h),
                        Ok(SessionMessage::DiagReply(r)) => st.lock().unwrap().diag_replies.push(*r),
                        _ => {}
                    }
                }
            }
            e = changed.recv() => {
                let Ok(m) = e else { continue };
                #[expect(clippy::let_underscore_must_use, reason = "test mock server/client I/O where peer may disconnect")]
                let _ = sink.send(Message::Text(serde_json::to_string(&m).unwrap().into())).await;
            }
        }
    }
}

/// Takes a test config's `lan` out: the profile the simulated LAN's clients get
/// (`picket_edge::testkit`), or `{"profile", "additional": […], "clients": {"127.0.0.2":
/// {"profiles": […]}}}`, with the network's id as `network` where it matters. A null `profile` gives them none, and null instead of the whole object
/// leaves the LAN out of the assignment, so it knows no network. The config gets a controller,
/// and a lease on the assignment this returns with its id.
pub fn lan_assignment(v: &mut serde_json::Value) -> Option<(String, Vec<u8>)> {
    static NOW: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    let lan = v.as_object_mut()?.remove("lan")?;
    let texts =
        |v: &serde_json::Value| -> Vec<String> { serde_json::from_value(v.clone()).unwrap_or_default() };
    let profile: Option<String> = serde_json::from_value(lan.get("profile").unwrap_or(&lan).clone()).unwrap();
    let mut a = picket_edge::testkit::assignment("", texts(&lan["additional"]));
    a.networks[0].profile = profile;
    if let Some(id) = lan["network"].as_str() {
        a.networks[0].id = id.into();
    }
    if lan.is_null() {
        a.networks.clear();
    }
    for (ip, c) in lan["clients"].as_object().into_iter().flatten() {
        a.clients.push(picket_api::unifi::ClientAssignment {
            mac: picket_edge::neighbours::format_mac(&picket_edge::testkit::mac(ip.parse().unwrap())),
            profiles: texts(&c["profiles"]),
            ..Default::default()
        });
    }
    let bytes = serde_json::to_vec(&a).unwrap();
    let id = picket_api::ids::object_id(&bytes);
    // One time for the whole run: the same config keeps its manifest's id.
    let now = *NOW.get_or_init(|| jiff::Timestamp::now().as_second());
    v["unifi"]["controller"] = serde_json::json!({"generation": picket_edge::testkit::GENERATION});
    v["assignment"] = serde_json::json!({"id": id, "observed_at": now, "expires_at": now + 86_400});
    Some((id, bytes))
}

/// Whether the edge runs what manifest `id` names, and serves its clients: its config is live
/// and, once the config names a controller, its assignment is applied.
pub fn live(edge: &picket_edge::edge::Edge, id: &str) -> bool {
    let active = edge.active();
    active.object_id.as_deref() == Some(id)
        && (active
            .config
            .as_ref()
            .is_none_or(|c| c.policy.unifi.controller.is_none())
            || edge
                .assignment
                .held()
                .is_some_and(|h| h.paired.grants_under(active.config_version.as_deref())))
}

/// Splits a config written with its targets and requests beside it (the shape these tests
/// build) into what core serves (decision record 0131): the manifest's bytes, and the id and
/// bytes of the config it names. `bundles`, `verdict_sets`, `release` and `secrets` (a
/// reference to an envelope) and `assignment` (a UniFi lease) go to the manifest; `flush`,
/// `revoked_allows`, `granted_allows`, `controller_writes`, `controller_refresh` and
/// `release.install_now` become its requests.
pub fn split_config(v: &serde_json::Value) -> (Vec<u8>, String, Vec<u8>) {
    use serde_json::{Map, Value};
    let mut policy = v.as_object().cloned().unwrap_or_default();
    let mut manifest = Map::new();
    let mut requests = Map::new();
    for k in ["bundles", "verdict_sets", "secrets", "assignment"] {
        if let Some(x) = policy.remove(k) {
            manifest.insert(k.into(), x);
        }
    }
    if let Some(mut r) = policy.remove("release") {
        if let Some(i) = r.as_object_mut().and_then(|o| o.remove("install_now")) {
            requests.insert("install_now".into(), i);
        }
        manifest.insert("release".into(), r);
    }
    if let Some(f) = policy.remove("flush") {
        if let Some(d) = f.get("dns").filter(|d| !d.is_null()) {
            requests.insert("flush_dns".into(), d.clone());
        }
        if let Some(l) = f.get("lookups").filter(|l| !l.is_null()) {
            requests.insert("flush_lookups".into(), l.clone());
        }
    }
    for k in [
        "revoked_allows",
        "granted_allows",
        "controller_writes",
        "controller_refresh",
        "controller_authority",
        "controller_nat",
        "controller_nat_rules",
    ] {
        if let Some(x) = policy.remove(k) {
            requests.insert(k.into(), x);
        }
    }
    // Core grants writes at the controller's address in force, unless the test names another.
    let url = policy.get("unifi").map(|u| u["controller"]["url"].clone());
    if let (Some(a), Some(url)) = (requests.get_mut("controller_authority"), url)
        && a.get("url").is_none()
    {
        a["url"] = url;
    }
    let config = serde_json::to_vec(&Value::Object(policy)).unwrap();
    let config_id = picket_api::ids::object_id(&config);
    manifest.insert("config".into(), config_id.clone().into());
    if !requests.is_empty() {
        manifest.insert("requests".into(), Value::Object(requests));
    }
    (
        serde_json::to_vec(&Value::Object(manifest)).unwrap(),
        config_id,
        config,
    )
}

/// Polls `f` until it is true or `timeout` passes.
pub async fn wait_until(timeout: Duration, mut f: impl FnMut() -> bool) -> bool {
    let end = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < end {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    f()
}

/// Writes an `edge.json` pinning `core`.
pub fn write_edge_json(path: &Path, core: Option<&MockCore>, extra: serde_json::Value) {
    let mut v = serde_json::json!({"updates_enabled": false});
    if let Some(c) = core {
        v["core_url"] = c.url().into();
        v["core_key"] = c.id.fingerprint.clone().into();
    }
    if let (Some(m), Some(e)) = (v.as_object_mut(), extra.as_object()) {
        for (k, x) in e {
            m.insert(k.clone(), x.clone());
        }
    }
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, serde_json::to_vec_pretty(&v).unwrap()).unwrap();
}

/// Block saves even as root. Hold the state writer while replacing the file so a background
/// save cannot recreate it between removal and mkdir. Remove the directory to allow saves again.
pub fn block_state_writes(edge: &picket_edge::edge::Edge) -> PathBuf {
    let path = edge.layout.state_json();
    edge.state
        .update(|_| {
            std::fs::remove_file(&path).unwrap();
            std::fs::create_dir(&path).unwrap();
        })
        .unwrap();
    path
}

/// A development edge's paths in fresh temporary directories.
pub struct Dirs {
    _tmp: tempfile::TempDir,
    /// Sockets need a short path: see `picket_api::socket_test_base`.
    _run: tempfile::TempDir,
    pub config: PathBuf,
    pub data: PathBuf,
    pub run: PathBuf,
    pub result: PathBuf,
}

impl Dirs {
    pub fn options(&self) -> picket_edge::service::Options {
        picket_edge::service::Options {
            config: Some(self.config.clone()),
            data_dir: Some(self.data.clone()),
            runtime_dir: self.run.clone(),
        }
    }
}

pub fn dirs() -> Dirs {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let run = tempfile::tempdir_in(picket_api::socket_test_base()).unwrap();
    Dirs {
        config: root.join("dev/edge.json"),
        data: root.join("dev/edge"),
        run: run.path().join("run"),
        result: root.join("bin/update-result.json"),
        _tmp: tmp,
        _run: run,
    }
}

/// Base test [`picket_edge::service::Tuning`] shared across edge integration tests: fixed
/// synced clock, isolated update-result and firmware paths, no host service, and short
/// session/convergence backoffs.
pub fn base_tuning(data: &Path) -> picket_edge::service::Tuning {
    let mut t = picket_edge::service::Tuning {
        clock: Some(picket_edge::clock::Clock::fixed(true)),
        update_result: Some(data.join("no-update-result.json")),
        service: Some(false),
        firmware_file: data.join("no-such-version-file"),
        ..Default::default()
    };
    t.session.backoff_min = Duration::from_millis(50);
    t.session.backoff_max = Duration::from_millis(300);
    t.convergence.retry_min = Duration::from_millis(50);
    t.convergence.retry_max = Duration::from_millis(300);
    t
}

/// [`base_tuning`] with the simulated LAN harness (`testkit::simulate`) and fast
/// heartbeat, shipper and supervisor intervals.
pub fn simulated_tuning(data: &Path) -> picket_edge::service::Tuning {
    let mut t = base_tuning(data);
    picket_edge::testkit::simulate(&mut t);
    t.session.heartbeat = Duration::from_millis(300);
    t.shipper.tick = Duration::from_millis(50);
    t.shipper.retry_min = Duration::from_millis(20);
    t.shipper.retry_max = Duration::from_millis(100);
    t.supervisor.min = Duration::from_millis(20);
    t
}

/// [`base_tuning`] with 200 ms session, convergence and update-result import intervals,
/// pointing `update_result` at `d.result`, plus fast shipper and supervisor ticks.
pub fn fast_tuning(d: &Dirs) -> picket_edge::service::Tuning {
    let mut t = base_tuning(&d.data);
    t.update_result = Some(d.result.clone());
    t.import_every = Duration::from_millis(200);
    t.session.heartbeat = Duration::from_millis(200);
    t.session.backoff_max = Duration::from_millis(200);
    t.convergence.retry_max = Duration::from_millis(200);
    t.shipper.tick = Duration::from_millis(50);
    t.shipper.retry_min = Duration::from_millis(20);
    t.shipper.retry_max = Duration::from_millis(100);
    t.supervisor.min = Duration::from_millis(20);
    t
}

/// What the edge logs on this thread, as the writer of a test's subscriber.
#[derive(Clone, Default)]
pub struct Lines(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Lines {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Lines {
    pub fn containing(&self, what: &str) -> Vec<String> {
        String::from_utf8_lossy(&self.0.lock().unwrap())
            .lines()
            .filter(|l| l.contains(what))
            .map(str::to_owned)
            .collect()
    }
}
