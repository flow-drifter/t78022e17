//! Core-driven AP guard deployment, updates, and LAN HTTPS health check-in receiver.
//!
//! When `edge.json` configures `ap_guard`:
//! - A LAN-facing TLS 1.3/1.2 receiver (`POST /ap-guard/report`) accepts per-AP bearer-authenticated
//!   `HealthStatusReport` JSON from deployed `picket-unifi-guard` AP instances, pins each report's
//!   `name` server-side to that token's MAC (`picket-unifi-guard-ap-<mac12>`), and atomically writes
//!   it into `<data_dir>/ap-guards/reports/` where [`crate::external_health`] picks it up for both
//!   positive Core status/version visibility and failure/repair/staleness alerts.
//! - A background worker reconciles Core's `manifest.guard_release` and
//!   `manifest.requests.ap_guard_targets` (strictly filtered to [`TESTED_AP_GUARD_MODELS`]):
//!   downloads & verifies the signed `picket-unifi-guard` binary from Core via `GET /objects/`,
//!   deploys or updates eligible APs over SSH (zero ongoing SSH traffic once up-to-date), records
//!   results in `applied.ap_guard`, and manages `ap_guard_deploy_failed`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use arc_swap::ArcSwap;
use base64::Engine as _;
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use picket_api::edge_api::keys;
use picket_api::edge_config::{ApGuardTarget, GuardReleaseOffer};
use picket_api::session::{
    ApGuardDeployState, ApGuardResult, ExternalHealthEntry, condition_kind::AP_GUARD_DEPLOY_FAILED,
};
use picket_api::time::Timestamp;
use picket_api::unifi::{TESTED_AP_GUARD_MODELS, ap_guard_report_name};
use picket_release::{GUARD_BINARY, GuardManifest};
use picket_unifi::api::{Legacy, WMgmtSetting, WSite, legacy, sites_path};
use picket_unifi::client::sha256;
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::{Notify, Semaphore};
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;

use crate::conditions::Source;
use crate::controller::client::ControllerClient;
use crate::edge::Edge;
use crate::fsutil::{self, WriteOpts};

/// Subdirectory under `<data_dir>` holding AP guard TLS cert, tokens, cached binaries, and reports.
pub const DIR_NAME: &str = "ap-guards";
pub const REPORTS_SUBDIR: &str = "reports";
pub const REPORT_PATH: &str = "/ap-guard/report";
pub const DEFAULT_LISTEN_PORT: u16 = 8444;
const MAX_CONNECTIONS: usize = 16;
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_REPORT_BODY: usize = 64 << 10;
const REPORT_EVERY: Duration = Duration::from_secs(2);
const REPORT_BURST: u32 = 8;
const REFUSAL_EVERY: Duration = Duration::from_secs(10);
const REFUSAL_BURST: u32 = 4;
const INITIAL_RETRY_BACKOFF: Duration = Duration::from_secs(30);
const MAX_RETRY_BACKOFF: Duration = Duration::from_secs(15 * 60);
const PERIODIC_RECONCILE: Duration = Duration::from_secs(60);
const SSH_TIMEOUT: Duration = Duration::from_secs(90);

/// `ap_guard` block in `edge.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApGuardConfig {
    /// Enable automatic AP guard deployment/updates for Core-targeted tested models.
    pub enabled: bool,
    /// Optional LAN bind address for the AP health check-in HTTPS listener (e.g. `192.0.2.1:8444`).
    /// When omitted, bound lazily on `<route-ip>:8444` once Core targets a tested AP.
    pub listen: Option<SocketAddr>,
    /// Optional HTTPS URL written into deployed AP configs (`https://<gateway-ip>:<port>/ap-guard/report`).
    /// Defaults to `https://<listen>/ap-guard/report` when `listen` is a concrete IP.
    pub report_url: Option<String>,
    /// Optional SSH username override; when `None`, uses the controller's `mgmt.x_ssh_username`.
    pub ssh_user: Option<String>,
    /// Optional SSH private key path; when `None`, uses controller `mgmt` SSH credentials via
    /// temporary `SSH_ASKPASS`.
    pub ssh_key_path: Option<PathBuf>,
    /// Optional local fallback `picket-unifi-guard` binary path when Core has not offered one.
    pub binary_path: Option<PathBuf>,
}

impl Default for ApGuardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: None,
            report_url: None,
            ssh_user: None,
            ssh_key_path: None,
            binary_path: None,
        }
    }
}

impl ApGuardConfig {
    pub fn validate(&self) -> Result<()> {
        if let Some(listen) = self.listen {
            if listen.port() == 0 {
                bail!("ap_guard.listen needs a fixed non-zero port");
            }
            if picket_api::is_unspecified(listen.ip()) && self.report_url.is_none() {
                bail!("ap_guard.report_url is required when ap_guard.listen uses an unspecified IP");
            }
        }
        if let Some(ref report_url) = self.report_url {
            let u = url::Url::parse(report_url.trim())
                .with_context(|| format!("ap_guard.report_url {report_url:?} is not a valid URL"))?;
            let is_https = u.scheme() == "https";
            let is_loopback_http = u.scheme() == "http"
                && u.host_str()
                    .and_then(|h| h.parse::<IpAddr>().ok())
                    .is_some_and(|ip| ip.is_loopback());
            if !is_https && !is_loopback_http {
                bail!("ap_guard.report_url must use https (or http only on loopback)");
            }
            if !u.username().is_empty()
                || u.password().is_some()
                || u.query().is_some()
                || u.fragment().is_some()
            {
                bail!("ap_guard.report_url must not contain user info, query, or fragment");
            }
            if u.path() != REPORT_PATH {
                bail!("ap_guard.report_url path must be {REPORT_PATH}");
            }
        }
        if let Some(ref user) = self.ssh_user
            && (user.is_empty()
                || user.len() > 64
                || !user
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')))
        {
            bail!("ap_guard.ssh_user contains disallowed characters");
        }
        if let Some(ref key) = self.ssh_key_path
            && !key.is_absolute()
        {
            bail!("ap_guard.ssh_key_path must be an absolute path");
        }
        if let Some(ref bin) = self.binary_path
            && !bin.is_absolute()
        {
            bail!("ap_guard.binary_path must be an absolute path");
        }
        Ok(())
    }
}

fn report_host(report_url: &str) -> Option<String> {
    url::Url::parse(report_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
}

fn route_source_ipv4(dest: Ipv4Addr) -> Result<Ipv4Addr> {
    let sock = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .context("binding probe UDP socket for AP guard listener address")?;
    sock.connect((dest, 443))
        .with_context(|| format!("determining gateway source IP towards AP {dest}"))?;
    match sock.local_addr()?.ip() {
        IpAddr::V4(v4) if !v4.is_unspecified() => Ok(v4),
        other => bail!("unexpected non-IPv4 route source {other} towards AP {dest}"),
    }
}

/// Core's latest AP guard desired state from the manifest.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApGuardDesired {
    /// True once at least one policy manifest has populated AP guard desired state.
    pub received: bool,
    pub guard_release: Option<GuardReleaseOffer>,
    pub targets: Vec<ApGuardTarget>,
}

/// Shared coordinator between convergence (`manifest`) and the AP guard background worker.
#[derive(Default)]
pub struct ApGuard {
    desired: ArcSwap<ApGuardDesired>,
    wake: Notify,
}

impl ApGuard {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn set_desired(&self, next: ApGuardDesired) {
        if **self.desired.load() != next {
            self.desired.store(Arc::new(next));
            self.wake.notify_one();
        }
    }

    pub fn desired(&self) -> Arc<ApGuardDesired> {
        self.desired.load_full()
    }

    pub fn wake(&self) {
        self.wake.notify_one();
    }
}

/// Directory containing AP guard reports read by [`crate::external_health`].
pub fn reports_dir(data_dir: &Path) -> PathBuf {
    data_dir.join(DIR_NAME).join(REPORTS_SUBDIR)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct TokenRecord {
    token: String,
    report_name: String,
}

#[derive(Default)]
struct TokenStore {
    path: PathBuf,
    /// AP MAC (lowercase) -> TokenRecord.
    by_mac: BTreeMap<String, TokenRecord>,
    /// BLAKE3(token) -> report_name for constant-time auth lookup.
    by_hash: BTreeMap<[u8; 32], String>,
}

impl TokenStore {
    fn load(path: PathBuf) -> Result<Self> {
        let mut store = Self {
            path,
            by_mac: BTreeMap::new(),
            by_hash: BTreeMap::new(),
        };
        match fsutil::read_bounded(&store.path, 256 << 10) {
            Ok(bytes) => {
                let parsed: BTreeMap<String, TokenRecord> =
                    serde_json::from_slice(&bytes).context("invalid ap-guard tokens.json")?;
                for (mac, rec) in parsed {
                    let h = *blake3::hash(rec.token.as_bytes()).as_bytes();
                    store.by_hash.insert(h, rec.report_name.clone());
                    store.by_mac.insert(mac, rec);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("reading {}", store.path.display())),
        }
        Ok(store)
    }

    fn lookup_report_name(&self, token: &str) -> Option<String> {
        if token.is_empty() || token.len() > 256 {
            return None;
        }
        let h = *blake3::hash(token.as_bytes()).as_bytes();
        self.by_hash.get(&h).cloned()
    }

    fn ensure_token(&mut self, mac: &str, report_name: &str) -> Result<String> {
        if let Some(rec) = self.by_mac.get(mac)
            && rec.report_name == report_name
        {
            return Ok(rec.token.clone());
        }
        let raw: [u8; 32] = rand::random();
        let token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
        let h = *blake3::hash(token.as_bytes()).as_bytes();
        self.by_mac.insert(
            mac.to_owned(),
            TokenRecord {
                token: token.clone(),
                report_name: report_name.to_owned(),
            },
        );
        self.by_hash.insert(h, report_name.to_owned());
        self.save()?;
        Ok(token)
    }

    fn save(&self) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(&self.by_mac)?;
        fsutil::atomic_write(&self.path, &bytes, WriteOpts::mode(0o600))
            .with_context(|| format!("writing {}", self.path.display()))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct ApDeployRecord {
    device_id: Option<String>,
    version: String,
    blake3: String,
    report_url: String,
    pin_sha256: String,
    deployed_at_unix: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct ApDeployStateFile {
    last_listen: Option<SocketAddr>,
    last_report_url: Option<String>,
    by_mac: BTreeMap<String, ApDeployRecord>,
}

impl ApDeployStateFile {
    fn load(path: &Path) -> Self {
        fsutil::read_bounded(path, 256 << 10)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    fn save(&self, path: &Path) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(self)?;
        fsutil::atomic_write(path, &bytes, WriteOpts::mode(0o600))
            .with_context(|| format!("writing {}", path.display()))
    }
}

struct ListenerIdentity {
    tls: Arc<ServerConfig>,
    pin_sha256: String,
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        #[expect(clippy::let_underscore_must_use, reason = "String fmt::Write is infallible")]
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn load_or_create_listener_tls(base_dir: &Path, san_host: Option<&str>) -> Result<ListenerIdentity> {
    let cert_path = base_dir.join("listener.crt");
    let key_path = base_dir.join("listener.key");
    let (cert_pem, key_pem) = match (
        fsutil::read_bounded(&cert_path, 64 << 10),
        fsutil::read_bounded(&key_path, 64 << 10),
    ) {
        (Ok(c), Ok(k)) => (c, k),
        _ => {
            let mut sans = vec!["localhost".to_owned(), "127.0.0.1".to_owned()];
            if let Some(h) = san_host
                && !sans.iter().any(|s| s == h)
            {
                sans.push(h.to_owned());
            }
            let cert = rcgen::generate_simple_self_signed(sans)
                .context("generating AP guard receiver self-signed TLS certificate")?;
            let cert_pem = cert.cert.pem().into_bytes();
            let key_pem = cert.signing_key.serialize_pem().into_bytes();
            fsutil::atomic_write(&cert_path, &cert_pem, WriteOpts::mode(0o644))?;
            fsutil::atomic_write(&key_path, &key_pem, WriteOpts::mode(0o600))?;
            (cert_pem, key_pem)
        }
    };

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<std::result::Result<_, _>>()
        .context("parsing AP guard receiver certificate PEM")?;
    let leaf = certs
        .first()
        .ok_or_else(|| anyhow!("AP guard receiver certificate PEM contains no certificate"))?;
    let pin_sha256 = hex_lower(&sha256(leaf.as_ref()));
    let key = PrivateKeyDer::from_pem_slice(&key_pem).context("parsing AP guard receiver key PEM")?;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .context("configuring TLS versions for AP guard receiver")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("loading AP guard receiver TLS cert/key")?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(ListenerIdentity {
        tls: Arc::new(cfg),
        pin_sha256,
    })
}

struct Bucket {
    tokens: f64,
    burst: f64,
    every: Duration,
    at: Instant,
}

impl Bucket {
    fn new(burst: u32, every: Duration) -> Self {
        Self {
            tokens: f64::from(burst),
            burst: f64::from(burst),
            every,
            at: Instant::now(),
        }
    }

    fn take(&mut self, now: Instant) -> bool {
        let refill = now.saturating_duration_since(self.at).as_secs_f64() / self.every.as_secs_f64();
        self.tokens = (self.tokens + refill).min(self.burst);
        self.at = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

struct ReceiverState {
    tokens: Arc<Mutex<TokenStore>>,
    reports_dir: PathBuf,
    accepts: Mutex<Bucket>,
    refusals: Mutex<Bucket>,
    on_report: Arc<dyn Fn() + Send + Sync>,
}

fn reply(status: StatusCode, body: &'static str) -> Response<Full<Bytes>> {
    let mut r = Response::new(Full::new(Bytes::from_static(body.as_bytes())));
    *r.status_mut() = status;
    r
}

fn presented_bearer(req: &Request<Incoming>) -> Option<String> {
    req.headers()
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(str::to_owned)
}

fn sanitize_and_pin_report(raw: &[u8], report_name: &str) -> Result<Vec<u8>> {
    let mut val: serde_json::Value = serde_json::from_slice(raw).context("invalid JSON body")?;
    let obj = val
        .as_object_mut()
        .ok_or_else(|| anyhow!("health report must be a JSON object"))?;
    if obj.get("version").and_then(serde_json::Value::as_u64) != Some(1) {
        bail!("unsupported health report version");
    }
    let status = obj
        .get("status")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow!("missing status"))?;
    if !matches!(status, "ok" | "repaired" | "failed") {
        bail!("invalid health report status");
    }
    if obj
        .get("checked_at_unix")
        .and_then(serde_json::Value::as_u64)
        .is_none()
    {
        bail!("missing checked_at_unix");
    }
    // Pin `name` server-side to the bearer token's bound AP report name so an AP can never forge
    // another AP's or the gateway's external health report.
    obj.insert(
        "name".to_owned(),
        serde_json::Value::String(report_name.to_owned()),
    );
    Ok(serde_json::to_vec(&val)?)
}

impl ReceiverState {
    async fn handle(&self, req: Request<Incoming>) -> Response<Full<Bytes>> {
        if req.uri().path() != REPORT_PATH || req.uri().query().is_some() {
            return reply(StatusCode::NOT_FOUND, "");
        }
        if req.method() != Method::POST {
            return reply(StatusCode::METHOD_NOT_ALLOWED, "");
        }
        let report_name = presented_bearer(&req).and_then(|tok| {
            self.tokens
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .lookup_report_name(&tok)
        });
        let Some(report_name) = report_name else {
            let allowed = self
                .refusals
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .take(Instant::now());
            return reply(
                if allowed {
                    StatusCode::UNAUTHORIZED
                } else {
                    StatusCode::TOO_MANY_REQUESTS
                },
                "",
            );
        };
        let allowed = self
            .accepts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take(Instant::now());
        if !allowed {
            return reply(StatusCode::TOO_MANY_REQUESTS, "");
        }
        let Ok(collected) = Limited::new(req.into_body(), MAX_REPORT_BODY).collect().await else {
            return reply(StatusCode::PAYLOAD_TOO_LARGE, "");
        };
        let bytes = collected.to_bytes();
        let Ok(pinned) = sanitize_and_pin_report(&bytes, &report_name) else {
            return reply(StatusCode::BAD_REQUEST, "");
        };
        let dest = self.reports_dir.join(format!("{report_name}.json"));
        if let Err(e) = fsutil::atomic_write(&dest, &pinned, WriteOpts::mode(0o644)) {
            tracing::warn!(error = %crate::diag::cap(e), "failed storing AP guard report");
            return reply(StatusCode::INTERNAL_SERVER_ERROR, "");
        }
        (self.on_report)();
        reply(StatusCode::OK, r#"{"ok":true}"#)
    }
}

async fn serve_receiver(listener: TcpListener, tls: Arc<ServerConfig>, state: Arc<ReceiverState>) {
    let acceptor = TlsAcceptor::from(tls);
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok(permit) = Arc::clone(&permits).acquire_owned().await else {
            return;
        };
        let (stream, _) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e) => {
                drop(permit);
                tracing::warn!(error = %e, "AP guard receiver accept failed");
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        let acceptor = acceptor.clone();
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(tls_stream)) = tokio::time::timeout(HEADER_TIMEOUT, acceptor.accept(stream)).await
            else {
                return;
            };
            let service = hyper::service::service_fn(move |req| {
                let s = Arc::clone(&state);
                async move { Ok::<_, std::convert::Infallible>(s.handle(req).await) }
            });
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_TIMEOUT)
                .keep_alive(false);
            #[expect(clippy::let_underscore_must_use, reason = "client disconnects are expected")]
            let _ = builder.serve_connection(TokioIo::new(tls_stream), service).await;
        });
    }
}

/// Evaluates whether `target` needs an SSH deploy or update right now.
fn needs_deploy(
    target: &ApGuardTarget,
    desired_version: &str,
    desired_blake3: &str,
    report_url: &str,
    pin_sha256: &str,
    record: Option<&ApDeployRecord>,
    health: Option<&ExternalHealthEntry>,
) -> bool {
    let Some(rec) = record else {
        return true;
    };
    if rec.device_id != target.device_id
        || rec.version != desired_version
        || rec.blake3 != desired_blake3
        || rec.report_url != report_url
        || rec.pin_sha256 != pin_sha256
    {
        return true;
    }
    if let Some(entry) = health {
        if entry.version.as_deref() != Some(desired_version) {
            return true;
        }
        if entry.status == "stale" {
            return true;
        }
    }
    false
}

/// Renders the AP-mode `egress.json` uploaded to a managed UniFi OS AP.
pub fn render_ap_guard_config(report_url: &str, report_name: &str, pin_sha256: &str) -> serde_json::Value {
    serde_json::json!({
        "role": "ap",
        "bluetooth_block": {
            "enabled": true
        },
        "log_filters": {
            "systemd": false,
            "syslog_ng": false
        },
        "health_report": {
            "enabled": true,
            "url": report_url,
            "token_file": "/data/picket-unifi-guard/ap-report-token",
            "report_name": report_name,
            "pin_sha256": pin_sha256
        },
        "check": {
            "status_file": "/run/picket-health/picket-unifi-guard.json"
        }
    })
}

/// Removes any `known_hosts` lines matching `ip` so a freshly re-adopted AP (new `device_id`
/// after factory reset) can pin its new SSH host key cleanly.
fn remove_known_host_ip(known_hosts: &Path, ip: Ipv4Addr) -> Result<()> {
    let ip_s = ip.to_string();
    let text = match std::fs::read_to_string(known_hosts) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("reading {}", known_hosts.display())),
    };
    let filtered: String = text
        .lines()
        .filter(|line| {
            let first = line.split_whitespace().next().unwrap_or("");
            !first.split(',').any(|host| host == ip_s)
        })
        .map(|l| format!("{l}\n"))
        .collect();
    fsutil::atomic_write(known_hosts, filtered.as_bytes(), WriteOpts::mode(0o600))
        .with_context(|| format!("writing {}", known_hosts.display()))
}

struct TempAskpass {
    path: PathBuf,
}

impl TempAskpass {
    fn create(password: &str) -> Result<Self> {
        let suffix: [u8; 8] = rand::random();
        let path = std::env::temp_dir().join(format!("picket-ap-askpass-{}.sh", hex_lower(&suffix)));
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .with_context(|| format!("creating temp askpass {}", path.display()))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))?;
        let escaped = password.replace('\'', "'\\''");
        writeln!(f, "#!/bin/sh\nprintf '%s\\n' '{escaped}'")?;
        f.sync_all()?;
        Ok(Self { path })
    }
}

impl Drop for TempAskpass {
    fn drop(&mut self) {
        #[expect(clippy::let_underscore_must_use, reason = "best-effort cleanup in Drop")]
        let _ = std::fs::remove_file(&self.path);
    }
}

struct SshAuth {
    user: String,
    key_path: Option<PathBuf>,
    password: Option<String>,
}

async fn resolve_ssh_auth(edge: &Edge, cfg: &ApGuardConfig) -> Result<SshAuth> {
    if let Some(ref key_path) = cfg.ssh_key_path {
        let user = match cfg.ssh_user.clone() {
            Some(u) => u,
            None => fetch_controller_mgmt(edge)
                .await
                .ok()
                .and_then(|m| m.x_ssh_username)
                .filter(|u| !u.is_empty())
                .unwrap_or_else(|| "root".to_owned()),
        };
        return Ok(SshAuth {
            user,
            key_path: Some(key_path.clone()),
            password: None,
        });
    }
    let mgmt = fetch_controller_mgmt(edge).await?;
    if mgmt.x_ssh_enabled != Some(true) {
        bail!("UniFi controller device SSH is disabled (enable device SSH or set ap_guard.ssh_key_path)");
    }
    let user = cfg
        .ssh_user
        .clone()
        .or(mgmt.x_ssh_username)
        .filter(|u| !u.is_empty())
        .ok_or_else(|| anyhow!("UniFi controller mgmt setting has no x_ssh_username"))?;
    let password = mgmt
        .x_ssh_password
        .filter(|p| !p.is_empty())
        .ok_or_else(|| anyhow!("UniFi controller mgmt setting has no x_ssh_password"))?;
    Ok(SshAuth {
        user,
        key_path: None,
        password: Some(password),
    })
}

async fn fetch_controller_mgmt(edge: &Edge) -> Result<WMgmtSetting> {
    let active = edge.active();
    let cfg = active
        .config
        .as_ref()
        .and_then(|d| d.unifi.controller.as_ref())
        .ok_or_else(|| anyhow!("edge has no configured UniFi controller"))?;
    let secret_name = cfg
        .api_key
        .strip_prefix("${secret:")
        .and_then(|s| s.strip_suffix('}'))
        .ok_or_else(|| anyhow!("invalid controller api_key reference"))?;
    let held = edge.secrets.held();
    let api_key = held
        .values
        .get(secret_name)
        .ok_or_else(|| anyhow!("controller API key secret is unavailable"))?;
    let client = ControllerClient::new(cfg, api_key)
        .map_err(|e| anyhow!("controller client setup failed ({}): {}", e.code, e.detail))?;
    let sites_p = sites_path();
    let sites_reply: Legacy<WSite> = client
        .get(&sites_p, 2 << 20)
        .await
        .map_err(|e| anyhow!("controller api/self/sites failed ({}): {}", e.code, e.detail))?;
    let sites = sites_reply
        .ok(&sites_p)
        .map_err(|e| anyhow!("controller api/self/sites error ({}): {}", e.code, e.detail))?;
    let site = match sites.as_slice() {
        [one] if !one.name.is_empty() => one.name.clone(),
        [] => bail!("controller lists no site"),
        [_] => bail!("controller site has empty name"),
        _ => bail!("multi-site UniFi controller is not supported for AP guard"),
    };
    let path = legacy(&site, "get/setting");
    let reply: Legacy<WMgmtSetting> = client
        .get(&path, 2 << 20)
        .await
        .map_err(|e| anyhow!("controller get/setting failed ({}): {}", e.code, e.detail))?;
    let items = reply
        .ok(&path)
        .map_err(|e| anyhow!("controller get/setting error ({}): {}", e.code, e.detail))?;
    items
        .into_iter()
        .find(|s| s.key == "mgmt")
        .ok_or_else(|| anyhow!("controller get/setting returned no mgmt object"))
}

async fn run_ssh_command(
    ip: Ipv4Addr,
    auth: &SshAuth,
    known_hosts: &Path,
    accept_new_hostkey: bool,
    remote_cmd: &str,
    stdin_bytes: &[u8],
) -> Result<()> {
    let askpass = auth.password.as_deref().map(TempAskpass::create).transpose()?;
    let mut cmd = tokio::process::Command::new("ssh");
    let host_check = if accept_new_hostkey {
        "StrictHostKeyChecking=accept-new"
    } else {
        "StrictHostKeyChecking=yes"
    };
    cmd.args([
        "-F",
        "/dev/null",
        "-o",
        host_check,
        "-o",
        &format!("UserKnownHostsFile={}", known_hosts.display()),
        "-o",
        "ConnectTimeout=15",
        "-o",
        "ServerAliveInterval=10",
        "-o",
        "ServerAliveCountMax=3",
    ]);
    if let Some(ref key) = auth.key_path {
        cmd.args([
            "-i",
            &key.to_string_lossy(),
            "-o",
            "BatchMode=yes",
            "-o",
            "IdentitiesOnly=yes",
        ]);
    } else if let Some(ref ap) = askpass {
        cmd.args(["-o", "PubkeyAuthentication=no"])
            .env("DISPLAY", "none")
            .env("SSH_ASKPASS", &ap.path)
            .env("SSH_ASKPASS_REQUIRE", "force");
    }
    cmd.arg(format!("{}@{ip}", auth.user))
        .arg(remote_cmd)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    let mut child = cmd.spawn().context("spawning ssh for AP guard deploy")?;
    if let Some(mut stdin) = child.stdin.take() {
        use tokio::io::AsyncWriteExt as _;
        stdin.write_all(stdin_bytes).await.context("writing ssh stdin")?;
        stdin.shutdown().await.context("closing ssh stdin")?;
    }
    let out = tokio::time::timeout(SSH_TIMEOUT, child.wait_with_output())
        .await
        .context("ssh deploy command timed out")?
        .context("waiting for ssh deploy command")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        bail!(
            "ssh deploy to {ip} failed ({}): {}",
            out.status,
            crate::diag::truncate(detail, 300)
        );
    }
    Ok(())
}

async fn deploy_ap_over_ssh(
    target: &ApGuardTarget,
    binary_bytes: &[u8],
    ap_config_json: &[u8],
    token: &str,
    auth: &SshAuth,
    known_hosts: &Path,
    accept_new_hostkey: bool,
) -> Result<()> {
    // Step 1: upload stripped binary atomically.
    run_ssh_command(
        target.ip,
        auth,
        known_hosts,
        accept_new_hostkey,
        "mkdir -p /data/picket-unifi-guard && cat > /data/picket-unifi-guard/picket-unifi-guard.new && chmod 0755 /data/picket-unifi-guard/picket-unifi-guard.new && mv -f /data/picket-unifi-guard/picket-unifi-guard.new /data/picket-unifi-guard/picket-unifi-guard",
        binary_bytes,
    )
    .await
    .context("uploading picket-unifi-guard binary")?;

    // Step 2: upload per-AP 0600 bearer token atomically (strict host key now pinned).
    run_ssh_command(
        target.ip,
        auth,
        known_hosts,
        false,
        "umask 077 && cat > /data/picket-unifi-guard/ap-report-token.new && chmod 0600 /data/picket-unifi-guard/ap-report-token.new && mv -f /data/picket-unifi-guard/ap-report-token.new /data/picket-unifi-guard/ap-report-token",
        format!("{token}\n").as_bytes(),
    )
    .await
    .context("uploading AP report token")?;

    // Step 3: upload AP config and run install + apply-files + check --repair.
    run_ssh_command(
        target.ip,
        auth,
        known_hosts,
        false,
        "umask 027 && cat > /data/picket-unifi-guard/egress.json.new && chmod 0640 /data/picket-unifi-guard/egress.json.new && mv -f /data/picket-unifi-guard/egress.json.new /data/picket-unifi-guard/egress.json && /data/picket-unifi-guard/picket-unifi-guard --config /data/picket-unifi-guard/egress.json install --role ap && /data/picket-unifi-guard/picket-unifi-guard --config /data/picket-unifi-guard/egress.json apply-files && /data/picket-unifi-guard/picket-unifi-guard --config /data/picket-unifi-guard/egress.json check --repair",
        ap_config_json,
    )
    .await
    .context("installing and verifying AP guard")?;
    Ok(())
}

async fn ensure_verified_guard_binary(
    edge: &Edge,
    base_dir: &Path,
    offer: &GuardReleaseOffer,
) -> Result<PathBuf> {
    if offer.arch != "aarch64" || !picket_api::ids::is_object_id(&offer.binary_blake3) {
        bail!(
            "unsupported guard release offer ({} {})",
            offer.version,
            offer.arch
        );
    }
    let bin_dir = base_dir.join("bin").join(&offer.binary_blake3);
    let bin_path = bin_dir.join(GUARD_BINARY);
    if let Ok(existing) = std::fs::read(&bin_path)
        && blake3::hash(&existing).to_hex().as_str() == offer.binary_blake3
    {
        return Ok(bin_path);
    }
    let core = edge
        .core
        .load_full()
        .ok_or_else(|| anyhow!("core client not ready to download AP guard release"))?;
    let fetch_bytes = |file: &str| {
        let key = keys::guard_release(&offer.version, &offer.arch, file);
        let core = Arc::clone(&core);
        async move {
            match core.get_object(&key, None, picket_release::MAX_BINARY).await? {
                crate::core_client::ObjectReply::Body { bytes, .. } => Ok(bytes),
                crate::core_client::ObjectReply::NotModified => bail!("unexpected 304 for {key}"),
            }
        }
    };
    let manifest_bytes = fetch_bytes("manifest.json")
        .await
        .context("downloading guard manifest.json")?;
    let sig_bytes = fetch_bytes("manifest.json.minisig")
        .await
        .context("downloading guard manifest.json.minisig")?;
    let manifest = GuardManifest::verify(
        manifest_bytes.as_ref(),
        sig_bytes.as_ref(),
        &edge.local.release_keys,
        &offer.version,
        &offer.arch,
    )
    .context("verifying signed guard release manifest")?;
    if manifest.id().to_hex().as_str() != offer.manifest_blake3
        || manifest.blake3() != offer.binary_blake3
        || manifest.size() != offer.size
    {
        bail!("downloaded guard manifest does not match Core's offer");
    }
    let bin_bytes = fetch_bytes(GUARD_BINARY)
        .await
        .context("downloading guard binary")?;
    if !manifest
        .matches(bin_bytes.as_ref())
        .context("hashing guard binary")?
    {
        bail!("downloaded guard binary failed BLAKE3 verification");
    }
    std::fs::create_dir_all(&bin_dir)?;
    fsutil::atomic_write(&bin_path, &bin_bytes, WriteOpts::mode(0o755))?;
    Ok(bin_path)
}

async fn resolve_local_fallback_binary(path: &Path) -> Result<(String, String, PathBuf)> {
    let bytes =
        std::fs::read(path).with_context(|| format!("reading local guard binary {}", path.display()))?;
    let hash = blake3::hash(&bytes).to_hex().to_string();
    let out = tokio::process::Command::new(path)
        .arg("--version")
        .output()
        .await
        .with_context(|| format!("running {} --version", path.display()))?;
    if !out.status.success() {
        bail!("{} --version failed ({})", path.display(), out.status);
    }
    let version = String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .last()
        .unwrap_or("0.0.0")
        .trim()
        .to_owned();
    Ok((version, hash, path.to_path_buf()))
}

struct BackoffEntry {
    failures: u32,
    next_try: Instant,
}

struct ActiveReceiver {
    report_url: String,
    pin_sha256: String,
    tokens: Arc<Mutex<TokenStore>>,
    task: tokio::task::JoinHandle<()>,
}

fn resolve_listen_and_url(
    cfg: &ApGuardConfig,
    deploy_state: &ApDeployStateFile,
    first_target: Option<&ApGuardTarget>,
) -> Result<Option<(SocketAddr, String)>> {
    let listen = if let Some(l) = cfg.listen {
        Some(l)
    } else if let Some(l) = deploy_state.last_listen {
        Some(l)
    } else if let Some(t) = first_target {
        let ip = route_source_ipv4(t.ip)?;
        Some(SocketAddr::new(IpAddr::V4(ip), DEFAULT_LISTEN_PORT))
    } else {
        None
    };
    let Some(listen) = listen else {
        return Ok(None);
    };
    let report_url = if let Some(ref u) = cfg.report_url {
        u.clone()
    } else if cfg.listen.is_none()
        && let Some(ref u) = deploy_state.last_report_url
    {
        u.clone()
    } else {
        if picket_api::is_unspecified(listen.ip()) {
            bail!("ap_guard.report_url is required when ap_guard.listen is unspecified");
        }
        format!("https://{listen}{REPORT_PATH}")
    };
    Ok(Some((listen, report_url)))
}

async fn start_receiver(
    edge: &Arc<Edge>,
    base_dir: &Path,
    rep_dir: &Path,
    listen: SocketAddr,
    report_url: String,
) -> Result<ActiveReceiver> {
    std::fs::create_dir_all(rep_dir)?;
    let identity = load_or_create_listener_tls(base_dir, report_host(&report_url).as_deref())?;
    let pin_sha256 = identity.pin_sha256.clone();
    let tokens = Arc::new(Mutex::new(TokenStore::load(base_dir.join("tokens.json"))?));

    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("binding AP guard report listener on {listen}"))?;
    tracing::info!(
        listen = %listen,
        report_url = %report_url,
        "AP guard HTTPS report receiver listening"
    );

    let on_report_edge = Arc::clone(edge);
    let recv_state = Arc::new(ReceiverState {
        tokens: Arc::clone(&tokens),
        reports_dir: rep_dir.to_path_buf(),
        accepts: Mutex::new(Bucket::new(REPORT_BURST, REPORT_EVERY)),
        refusals: Mutex::new(Bucket::new(REFUSAL_BURST, REFUSAL_EVERY)),
        on_report: Arc::new(move || {
            on_report_edge.external_health.wake();
            on_report_edge.heartbeat_now.notify_one();
        }),
    });
    let task = tokio::spawn(serve_receiver(listener, identity.tls, recv_state));
    Ok(ActiveReceiver {
        report_url,
        pin_sha256,
        tokens,
        task,
    })
}

/// Runs the AP guard LAN HTTPS report receiver and Core-driven SSH deploy/update worker.
/// Stays completely idle (no files created, no ports bound) until `cfg.listen` is configured,
/// persisted AP state exists, or Core targets at least one tested AP model.
pub async fn run(edge: Arc<Edge>, cfg: ApGuardConfig) -> Result<()> {
    let base_dir = edge.layout.root.join(DIR_NAME);
    let rep_dir = reports_dir(&edge.layout.root);
    let state_path = base_dir.join("state.json");
    let known_hosts = base_dir.join("known_hosts");
    let mut deploy_state = ApDeployStateFile::load(&state_path);
    let mut backoff: BTreeMap<String, BackoffEntry> = BTreeMap::new();
    let mut receiver: Option<ActiveReceiver> = None;

    loop {
        let desired = edge.ap_guard.desired();
        let eligible: Vec<&ApGuardTarget> = desired
            .targets
            .iter()
            .filter(|t| TESTED_AP_GUARD_MODELS.contains(&t.model.as_str()))
            .collect();

        if receiver.is_none()
            && let Some((listen, report_url)) =
                resolve_listen_and_url(&cfg, &deploy_state, eligible.first().copied())?
        {
            let active = start_receiver(&edge, &base_dir, &rep_dir, listen, report_url.clone()).await?;
            if deploy_state.last_listen != Some(listen)
                || deploy_state.last_report_url.as_deref() != Some(report_url.as_str())
            {
                deploy_state.last_listen = Some(listen);
                deploy_state.last_report_url = Some(report_url);
                if let Err(e) = deploy_state.save(&state_path) {
                    tracing::warn!(
                        error = %crate::diag::cap_chain(&e),
                        "saving AP guard listener state failed"
                    );
                }
            }
            receiver = Some(active);
        }

        if let Some(ref recv) = receiver {
            reconcile_once(
                &edge,
                &cfg,
                &desired,
                &eligible,
                &base_dir,
                &rep_dir,
                &state_path,
                &known_hosts,
                &recv.report_url,
                &recv.pin_sha256,
                &recv.tokens,
                &mut deploy_state,
                &mut backoff,
            )
            .await;
            if recv.task.is_finished() {
                bail!("AP guard report receiver task exited unexpectedly");
            }
        }

        if receiver.is_some() {
            tokio::select! {
                () = edge.ap_guard.wake.notified() => {}
                () = tokio::time::sleep(PERIODIC_RECONCILE) => {}
            }
        } else {
            edge.ap_guard.wake.notified().await;
        }
    }
}

fn prune_removed_reports(rep_dir: &Path, active_reports: &BTreeSet<String>) {
    let Ok(rd) = std::fs::read_dir(rep_dir) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let Some(stem) = p.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if !active_reports.contains(stem) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cleanup of unadopted AP report"
            )]
            let _ = std::fs::remove_file(&p);
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "reconciliation passes explicit state handles for testability"
)]
async fn reconcile_once(
    edge: &Edge,
    cfg: &ApGuardConfig,
    desired: &ApGuardDesired,
    eligible: &[&ApGuardTarget],
    base_dir: &Path,
    rep_dir: &Path,
    state_path: &Path,
    known_hosts: &Path,
    report_url: &str,
    pin_sha256: &str,
    tokens: &Arc<Mutex<TokenStore>>,
    deploy_state: &mut ApDeployStateFile,
    backoff: &mut BTreeMap<String, BackoffEntry>,
) {
    let active_macs: BTreeSet<&str> = eligible.iter().map(|t| t.mac.as_str()).collect();
    backoff.retain(|m, _| active_macs.contains(m.as_str()));

    if desired.received {
        let active_reports: BTreeSet<String> = eligible
            .iter()
            .map(|t| {
                if t.report_name.is_empty() {
                    ap_guard_report_name(&t.mac)
                } else {
                    t.report_name.clone()
                }
            })
            .collect();
        prune_removed_reports(rep_dir, &active_reports);
        let had_stale = edge
            .state
            .get()
            .applied
            .ap_guard
            .keys()
            .any(|m| !active_macs.contains(m.as_str()));
        if had_stale {
            let keep: BTreeSet<String> = active_macs.iter().map(|m| (*m).to_owned()).collect();
            if let Err(e) = edge
                .state
                .update_async(move |s| {
                    s.applied.ap_guard.retain(|m, _| keep.contains(m));
                })
                .await
            {
                tracing::warn!(error = %crate::diag::cap_chain(&e), "pruning applied.ap_guard failed");
            }
            edge.external_health.wake();
        }
    }

    if eligible.is_empty() {
        edge.conditions
            .sync_kinds(Source::ApGuard, &[AP_GUARD_DEPLOY_FAILED], &[]);
        return;
    }

    let resolved_bin = match (&desired.guard_release, &cfg.binary_path) {
        (Some(offer), _) => match ensure_verified_guard_binary(edge, base_dir, offer).await {
            Ok(p) => Some((offer.version.clone(), offer.binary_blake3.clone(), p)),
            Err(e) => {
                tracing::warn!(error = %crate::diag::cap_chain(&e), "AP guard binary download/verify failed");
                None
            }
        },
        (None, Some(local_bin)) => match resolve_local_fallback_binary(local_bin).await {
            Ok(v) => Some(v),
            Err(e) => {
                tracing::warn!(error = %crate::diag::cap_chain(&e), "local AP guard binary unavailable");
                None
            }
        },
        (None, None) => None,
    };
    let Some((target_version, target_blake3, bin_path)) = resolved_bin else {
        return;
    };

    let binary_bytes = match std::fs::read(&bin_path) {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(error = %e, path = %bin_path.display(), "cannot read verified AP guard binary");
            return;
        }
    };

    let mut failed_conditions = Vec::new();
    let mut ssh_auth_cache: Option<Result<SshAuth, String>> = None;

    for target in eligible {
        let report_name = if target.report_name.is_empty() {
            ap_guard_report_name(&target.mac)
        } else {
            target.report_name.clone()
        };
        let health = edge.external_health.get(&report_name);
        let prev = deploy_state.by_mac.get(&target.mac);
        if !needs_deploy(
            target,
            &target_version,
            &target_blake3,
            report_url,
            pin_sha256,
            prev,
            health.as_ref(),
        ) {
            backoff.remove(&target.mac);
            continue;
        }

        let now_mono = Instant::now();
        if let Some(b) = backoff.get(&target.mac)
            && now_mono < b.next_try
        {
            failed_conditions.push((
                AP_GUARD_DEPLOY_FAILED.to_owned(),
                Some(target.mac.clone()),
                Some(serde_json::json!({
                    "name": target.name,
                    "model": target.model,
                    "version": target_version,
                    "failures": b.failures,
                })),
            ));
            continue;
        }

        let auth = ssh_auth_cache.get_or_insert_with(|| Err(String::new()));
        if auth.is_err() && auth.as_ref().err().is_some_and(String::is_empty) {
            *auth = resolve_ssh_auth(edge, cfg)
                .await
                .map_err(|e| crate::diag::cap_chain(&e));
        }

        let outcome: Result<()> = match auth {
            Ok(ssh_auth) => {
                let device_changed = prev.is_none_or(|p| p.device_id != target.device_id);
                if device_changed && let Err(e) = remove_known_host_ip(known_hosts, target.ip) {
                    tracing::warn!(
                        ip = %target.ip,
                        error = %crate::diag::cap_chain(&e),
                        "evicting stale AP known_hosts entry failed"
                    );
                }
                let token_res = tokens
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .ensure_token(&target.mac, &report_name);
                match token_res {
                    Ok(token) => {
                        let cfg_json = render_ap_guard_config(report_url, &report_name, pin_sha256);
                        match serde_json::to_vec_pretty(&cfg_json) {
                            Ok(cfg_bytes) => {
                                deploy_ap_over_ssh(
                                    target,
                                    &binary_bytes,
                                    &cfg_bytes,
                                    &token,
                                    ssh_auth,
                                    known_hosts,
                                    device_changed,
                                )
                                .await
                            }
                            Err(e) => Err(e.into()),
                        }
                    }
                    Err(e) => Err(e),
                }
            }
            Err(msg) => Err(anyhow!("{msg}")),
        };

        let now_ts = Timestamp::now();
        match outcome {
            Ok(()) => {
                tracing::info!(
                    mac = %target.mac,
                    model = %target.model,
                    version = %target_version,
                    "deployed AP picket-unifi-guard"
                );
                backoff.remove(&target.mac);
                deploy_state.by_mac.insert(
                    target.mac.clone(),
                    ApDeployRecord {
                        device_id: target.device_id.clone(),
                        version: target_version.clone(),
                        blake3: target_blake3.clone(),
                        report_url: report_url.to_owned(),
                        pin_sha256: pin_sha256.to_owned(),
                        deployed_at_unix: now_ts.as_second(),
                    },
                );
                if let Err(e) = deploy_state.save(state_path) {
                    tracing::warn!(error = %crate::diag::cap_chain(&e), "saving AP guard deploy state failed");
                }
                let mac = target.mac.clone();
                let res = ApGuardResult {
                    state: ApGuardDeployState::Deployed,
                    version: target_version.clone(),
                    blake3: target_blake3.clone(),
                    at: now_ts,
                    error: None,
                };
                if let Err(e) = edge
                    .state
                    .update_async(move |s| {
                        s.applied.ap_guard.insert(mac, res);
                    })
                    .await
                {
                    tracing::warn!(error = %crate::diag::cap_chain(&e), "saving applied.ap_guard failed");
                }
                edge.external_health.wake();
                edge.heartbeat_now.notify_one();
            }
            Err(e) => {
                let err_text = crate::diag::cap_chain(&e);
                tracing::warn!(
                    mac = %target.mac,
                    model = %target.model,
                    error = %err_text,
                    "AP picket-unifi-guard deploy/update failed"
                );
                let prev_failures = backoff.get(&target.mac).map_or(0, |b| b.failures);
                let failures = prev_failures.saturating_add(1);
                let wait = INITIAL_RETRY_BACKOFF
                    .saturating_mul(1_u32.checked_shl(failures.saturating_sub(1).min(6)).unwrap_or(64))
                    .min(MAX_RETRY_BACKOFF);
                backoff.insert(
                    target.mac.clone(),
                    BackoffEntry {
                        failures,
                        next_try: Instant::now() + wait,
                    },
                );
                failed_conditions.push((
                    AP_GUARD_DEPLOY_FAILED.to_owned(),
                    Some(target.mac.clone()),
                    Some(serde_json::json!({
                        "name": target.name,
                        "model": target.model,
                        "version": target_version,
                        "error": err_text,
                        "failures": failures,
                    })),
                ));
                let mac = target.mac.clone();
                let res = ApGuardResult {
                    state: ApGuardDeployState::Failed,
                    version: target_version.clone(),
                    blake3: target_blake3.clone(),
                    at: now_ts,
                    error: Some(err_text),
                };
                if let Err(e) = edge
                    .state
                    .update_async(move |s| {
                        s.applied.ap_guard.insert(mac, res);
                    })
                    .await
                {
                    tracing::warn!(error = %crate::diag::cap_chain(&e), "saving applied.ap_guard failed");
                }
                edge.heartbeat_now.notify_one();
            }
        }
    }

    edge.conditions
        .sync_kinds(Source::ApGuard, &[AP_GUARD_DEPLOY_FAILED], &failed_conditions);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_target(device_id: Option<&str>) -> ApGuardTarget {
        ApGuardTarget {
            mac: "02:00:00:00:00:01".to_owned(),
            device_id: device_id.map(str::to_owned),
            name: "Office AP".to_owned(),
            model: "UX".to_owned(),
            ip: Ipv4Addr::new(192, 0, 2, 53),
            report_name: ap_guard_report_name("02:00:00:00:00:01"),
        }
    }

    #[test]
    fn needs_deploy_detects_initial_update_factory_reset_and_steady_state() {
        let target = sample_target(Some("dev-1"));
        let pin = "ab".repeat(32);
        let url = "https://192.0.2.1:8444/ap-guard/report";
        let hash = "11".repeat(32);

        // Initial deploy required when no prior record exists.
        assert!(needs_deploy(&target, "0.1.0", &hash, url, &pin, None, None));

        let rec = ApDeployRecord {
            device_id: Some("dev-1".to_owned()),
            version: "0.1.0".to_owned(),
            blake3: hash.clone(),
            report_url: url.to_owned(),
            pin_sha256: pin.clone(),
            deployed_at_unix: 1000,
        };
        let ok_health = ExternalHealthEntry {
            name: target.report_name.clone(),
            status: "ok".to_owned(),
            version: Some("0.1.0".to_owned()),
            summary: None,
            checked_at_unix: 1000,
            max_age_secs: Some(1800),
        };
        // Steady state: zero SSH needed.
        assert!(!needs_deploy(
            &target,
            "0.1.0",
            &hash,
            url,
            &pin,
            Some(&rec),
            Some(&ok_health)
        ));
        // Version/hash bump triggers update.
        assert!(needs_deploy(
            &target,
            "0.2.0",
            &"22".repeat(32),
            url,
            &pin,
            Some(&rec),
            Some(&ok_health)
        ));
        // Factory reset + re-adoption assigns a new device_id -> triggers re-deploy.
        let reset_target = sample_target(Some("dev-2"));
        assert!(needs_deploy(
            &reset_target,
            "0.1.0",
            &hash,
            url,
            &pin,
            Some(&rec),
            Some(&ok_health)
        ));
        // Stale AP health triggers re-deploy/repair.
        let stale_health = ExternalHealthEntry {
            status: "stale".to_owned(),
            ..ok_health
        };
        assert!(needs_deploy(
            &target,
            "0.1.0",
            &hash,
            url,
            &pin,
            Some(&rec),
            Some(&stale_health)
        ));
    }

    #[test]
    fn sanitize_and_pin_report_prevents_name_spoofing() {
        let forged = serde_json::json!({
            "version": 1,
            "name": "picket-unifi-guard",
            "status": "ok",
            "checked_at_unix": 1_700_000_000_u64,
            "guard_version": "0.1.0"
        });
        let pinned = sanitize_and_pin_report(
            &serde_json::to_vec(&forged).unwrap(),
            "picket-unifi-guard-ap-020000000001",
        )
        .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&pinned).unwrap();
        assert_eq!(parsed["name"], "picket-unifi-guard-ap-020000000001");
        assert_eq!(parsed["guard_version"], "0.1.0");
    }

    #[test]
    fn listener_tls_persists_stable_pin_and_known_hosts_eviction_targets_only_matching_ip() {
        let tmp = tempfile::tempdir().unwrap();
        let first = load_or_create_listener_tls(tmp.path(), Some("192.0.2.1")).unwrap();
        let second = load_or_create_listener_tls(tmp.path(), Some("192.0.2.1")).unwrap();
        assert_eq!(first.pin_sha256.len(), 64);
        assert_eq!(first.pin_sha256, second.pin_sha256);

        let kh = tmp.path().join("known_hosts");
        std::fs::write(
            &kh,
            "192.0.2.53 ssh-ed25519 AAAA1\n192.0.2.54 ssh-ed25519 AAAA2\n",
        )
        .unwrap();
        remove_known_host_ip(&kh, Ipv4Addr::new(192, 0, 2, 53)).unwrap();
        let remaining = std::fs::read_to_string(&kh).unwrap();
        assert!(!remaining.contains("192.0.2.53"));
        assert!(remaining.contains("192.0.2.54"));
    }

    #[tokio::test]
    async fn https_receiver_accepts_pinned_bearer_report_and_rejects_bad_tokens() {
        let tmp = tempfile::tempdir().unwrap();
        let rep_dir = tmp.path().join("reports");
        std::fs::create_dir_all(&rep_dir).unwrap();
        let id = load_or_create_listener_tls(tmp.path(), Some("127.0.0.1")).unwrap();
        let mut store = TokenStore::load(tmp.path().join("tokens.json")).unwrap();
        let report_name = ap_guard_report_name("02:00:00:00:00:01");
        let token = store.ensure_token("02:00:00:00:00:01", &report_name).unwrap();
        let tokens = Arc::new(Mutex::new(store));

        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_cb = Arc::clone(&hits);
        let state = Arc::new(ReceiverState {
            tokens,
            reports_dir: rep_dir.clone(),
            accepts: Mutex::new(Bucket::new(REPORT_BURST, REPORT_EVERY)),
            refusals: Mutex::new(Bucket::new(REFUSAL_BURST, REFUSAL_EVERY)),
            on_report: Arc::new(move || {
                hits_cb.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(serve_receiver(listener, id.tls, state));

        let pin = picket_unifi::client::parse_pin_sha256(&id.pin_sha256).unwrap();
        let ok_client = picket_unifi::client::Client::new_bearer(
            &format!("https://{addr}"),
            &token,
            picket_unifi::client::Trust::Pin(pin),
            "test/1",
        )
        .unwrap();
        let body = serde_json::json!({
            "version": 1,
            "name": "spoofed-name",
            "status": "ok",
            "checked_at_unix": 1_700_000_000_u64,
            "max_age_secs": 1800,
            "guard_version": "0.1.0",
            "summary": "AP guard check passed (role=ap)"
        });
        let reply = ok_client
            .post_json(REPORT_PATH, &body, picket_unifi::client::MAX_SMALL)
            .await
            .unwrap();
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        let stored: serde_json::Value =
            serde_json::from_slice(&std::fs::read(rep_dir.join(format!("{report_name}.json"))).unwrap())
                .unwrap();
        assert_eq!(stored["name"], report_name);
        assert_eq!(stored["guard_version"], "0.1.0");

        // Wrong bearer token is rejected with 401.
        let bad_client = picket_unifi::client::Client::new_bearer(
            &format!("https://{addr}"),
            "wrong-token",
            picket_unifi::client::Trust::Pin(pin),
            "test/1",
        )
        .unwrap();
        let bad_reply = bad_client
            .post_json(REPORT_PATH, &body, picket_unifi::client::MAX_SMALL)
            .await
            .unwrap();
        assert_eq!(bad_reply.status, StatusCode::UNAUTHORIZED);

        server.abort();
    }
}
