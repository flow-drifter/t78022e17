//! Core-driven AP guard deployment, updates, and LAN HTTPS health check-in receiver.
//!
//! When `edge.json` enables `ap_guard` (default: enabled, lazy until Core targets a tested AP):
//! - A LAN-facing TLS 1.3 receiver (`POST /ap-guard/report`) accepts `HealthStatusReport`
//!   JSON over mutual TLS from deployed `picket-unifi-guard` AP instances, each known by the SHA-256
//!   fingerprint of the certificate the edge made for it, pins each report's `name` server-side to
//!   that certificate's MAC (`picket-unifi-guard-ap-<mac12>`), and atomically writes it into `<data_dir>/ap-guards/reports/` where [`crate::external_health`] picks it up for both
//!   positive Core status/version visibility and failure/repair/staleness alerts.
//! - A background worker reconciles Core's `manifest.guard_release` and
//!   `manifest.requests.ap_guard_targets` (strictly filtered to [`TESTED_AP_GUARD_MODELS`]):
//!   downloads & verifies the signed `picket-unifi-guard` binary from Core via `GET /objects/`,
//!   verifies the AP's identity & host key before sending credentials, pins host keys under
//!   `HostKeyAlias=picket-ap-<mac12>-<device_id>` (immune to DHCP IP changes), deploys or updates
//!   eligible APs over SSH (zero ongoing SSH traffic once up-to-date), records results in
//!   `applied.ap_guard`, and manages `ap_guard_deploy_failed`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use arc_swap::ArcSwap;
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use picket_api::edge_api::keys;
use picket_api::edge_config::{ApGuardTarget, GuardReleaseOffer};
use picket_api::session::{
    ApGuardDeployState, ApGuardResult, ExternalHealthEntry, ExternalHealthStatus,
    condition_kind::AP_GUARD_DEPLOY_FAILED,
};
use picket_api::time::Timestamp;
use picket_api::unifi::{TESTED_AP_GUARD_MODELS, ap_guard_report_name};
use picket_release::{GUARD_BINARY, GuardManifest};
use picket_unifi::api::{Legacy, WDevice, WMgmtSetting, WSite, legacy, sites_path};
use picket_unifi::client::sha256;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{CertificateError, DigitallySignedStruct, DistinguishedName, ServerConfig, SignatureScheme};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, UnixTime, pem::PemObject};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::{Notify, Semaphore};
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;

use crate::conditions::Source;
use crate::controller::client::ControllerClient;
use crate::edge::Edge;
use crate::fsutil::{self, WriteOpts, blocking};

mod former;
pub mod remove;
pub mod summary;

/// Subdirectory under `<data_dir>` holding AP guard TLS certs, cached binaries, and reports.
pub const DIR_NAME: &str = "ap-guards";
/// The certificates of the APs in [`DIR_NAME`], with their keys.
const CERTS_FILE: &str = "certificates.json";
pub const REPORTS_SUBDIR: &str = "reports";
pub const REPORT_PATH: &str = "/ap-guard/report";
pub const DEFAULT_LISTEN_PORT: u16 = 8449;
/// Keys of `ap_guard_deploy_failed` that stand for all access points instead of one's MAC address: the report
/// receiver, and the download of the release.
const RECEIVER_KEY: &str = "receiver";
const RELEASE_KEY: &str = "release";
const MAX_CONNECTIONS: usize = 16;
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const BODY_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_REPORT_BODY: usize = 64 << 10;
const REPORT_EVERY: Duration = Duration::from_secs(2);
const REPORT_BURST: u32 = 8;
const REFUSAL_EVERY: Duration = Duration::from_secs(10);
const REFUSAL_BURST: u32 = 4;
const INITIAL_RETRY_BACKOFF: Duration = Duration::from_secs(30);
const MAX_RETRY_BACKOFF: Duration = Duration::from_secs(15 * 60);
const PERIODIC_RECONCILE: Duration = Duration::from_secs(60);
const SSH_TIMEOUT: Duration = Duration::from_secs(90);
const KEYSCAN_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_SSH_OUTPUT: u64 = 64 << 10;
/// Grace period after deployment before a missing AP health report is treated as a repair trigger.
const MISSING_REPORT_GRACE_SECS: i64 = 180;
/// The deploy's restart of the AP's files unit ([`deploy_ap_over_ssh`] step 3). A failure exits 1
/// with systemctl's reason and, when the unit has an invocation, the last lines that run logged.
const RESTART_FILES_UNIT: &str = "u=picket-unifi-guard-files.service; \
    if ! err=$(systemctl restart \"$u\" 2>&1); then \
      echo \"$u failed: $(printf '%s\\n' \"$err\" | head -n 1)\" >&2; \
      inv=$(systemctl show -p InvocationID --value \"$u\" 2>/dev/null || true); \
      if [ -n \"$inv\" ]; then journalctl -n 3 --no-pager -o cat _SYSTEMD_INVOCATION_ID=\"$inv\" >&2 || true; fi; \
      exit 1; \
    fi";
/// Starts the AP's check timer, failing the deploy with systemctl's reason when it can't.
const START_CHECK_TIMER: &str = "t=picket-unifi-guard-check.timer; \
    if ! err=$(systemctl start \"$t\" 2>&1); then \
      echo \"$t failed to start: $(printf '%s\\n' \"$err\" | head -n 1)\" >&2; \
      exit 1; \
    fi";

/// Activates the guard on an AP once its binary, certificate and config are in place: install the units
/// (enabled, not started), write the Bluetooth block files through their unit, run the first
/// check (which pushes its report), and only then start the check timer. Started any earlier, the
/// timer's overdue `OnBootSec=` run on an AP up for minutes would race the files unit, find the
/// files missing and report a repair. The first check failing is reported by the check itself
/// and doesn't stop the timer; a failed install, files restart or timer start fails the deploy.
/// Only a failing step writes to stderr, so its reason leads the deploy's (truncated) error.
fn ap_activation_cmd(bin: &str, cfg: &str) -> String {
    format!(
        "if ! out=$({bin} --config {cfg} install --role ap 2>&1); then \
           printf '%s\\n' \"$out\" >&2; exit 1; \
         fi; \
         {RESTART_FILES_UNIT}; \
         {bin} --config {cfg} check --repair >/dev/null 2>&1 || true; \
         {START_CHECK_TIMER}"
    )
}

/// Minimum cooldown between health-driven repair redeploys so a blocked report push or stamped
/// version difference never loops every 60 seconds.
const HEALTH_REDEPLOY_COOLDOWN_SECS: i64 = 15 * 60;
/// How far ahead of the clock a deploy may be dated and still count as just made.
const MAX_AHEAD_SECS: i64 = 60;

/// Validates an SSH username from either `edge.json` or the UniFi controller (`x_ssh_username`).
/// Rejects empty strings, leading hyphens (SSH option injection), and non-POSIX characters.
pub fn validate_ssh_user(user: &str, source: &str) -> Result<()> {
    if user.is_empty() || user.len() > 64 {
        bail!("{source} must be 1–64 characters");
    }
    if user.starts_with('-') {
        bail!("{source} must not start with '-'");
    }
    if !user
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        bail!("{source} contains disallowed characters");
    }
    Ok(())
}

/// `ap_guard` block in `edge.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApGuardConfig {
    /// Enable automatic AP guard deployment/updates for Core-targeted tested models. Turned off,
    /// guards already installed stay until `picket-edge remove-ap-guards --yes` is run.
    pub enabled: bool,
    /// Optional LAN bind address for the AP health check-in HTTPS listener (e.g. `192.0.2.1:8449`).
    /// When omitted, bound lazily on `<route-ip>:8449` once Core targets a tested AP.
    pub listen: Option<SocketAddr>,
    /// Optional HTTPS URL written into deployed AP configs (`https://<gateway-ip>:<port>/ap-guard/report`).
    /// Defaults to `https://<listen>/ap-guard/report` when `listen` is a concrete IP.
    pub report_url: Option<String>,
    /// Optional SSH username override; when `None`, uses the controller's `mgmt.x_ssh_username`.
    pub ssh_user: Option<String>,
    /// Optional SSH private key path; when `None`, uses controller `mgmt` SSH credentials via
    /// temporary `SSH_ASKPASS`.
    pub ssh_key_path: Option<PathBuf>,
}

impl Default for ApGuardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: None,
            report_url: None,
            ssh_user: None,
            ssh_key_path: None,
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
            if u.scheme() != "https" {
                bail!("ap_guard.report_url must use https");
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
        if let Some(ref user) = self.ssh_user {
            validate_ssh_user(user, "ap_guard.ssh_user")?;
        }
        if let Some(ref key) = self.ssh_key_path
            && !key.is_absolute()
        {
            bail!("ap_guard.ssh_key_path must be an absolute path");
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
    pub guard_release: Option<GuardReleaseOffer>,
    /// `None` while controller authority is unavailable, withdrawn, or snapshot is expired;
    /// `Some(targets)` is the authoritative set of adopted tested APs.
    pub targets: Option<Vec<ApGuardTarget>>,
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

    /// Withdraws AP guard deployment authority when a release-only reply supersedes the last
    /// policy manifest.
    pub fn withdraw(&self) {
        self.set_desired(ApGuardDesired::default());
    }

    pub fn desired(&self) -> Arc<ApGuardDesired> {
        self.desired.load_full()
    }

    pub fn wake(&self) {
        self.wake.notify_one();
    }
}

/// Where the receiver stores the reports of the guard that is called `report_name`.
fn report_file(reports_dir: &Path, report_name: &str) -> PathBuf {
    reports_dir.join(format!("{report_name}.json"))
}

/// Directory containing AP guard reports read by [`crate::external_health`].
pub fn reports_dir(data_dir: &Path) -> PathBuf {
    data_dir.join(DIR_NAME).join(REPORTS_SUBDIR)
}

/// The certificate one AP's guard reports with, made here and installed over SSH.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CertRecord {
    /// SHA-256 of the certificate's DER, in lowercase hex.
    fingerprint: String,
    certificate_pem: String,
    /// Kept so that an update installs the same certificate again, and one cut short leaves the AP
    /// with a certificate that works.
    key_pem: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device_id: Option<String>,
    report_name: String,
}

impl std::fmt::Debug for CertRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertRecord")
            .field("fingerprint", &self.fingerprint)
            .field("device_id", &self.device_id)
            .field("report_name", &self.report_name)
            .finish_non_exhaustive()
    }
}

impl CertRecord {
    fn generate(device_id: Option<&str>, report_name: &str) -> Result<Self> {
        let cert = rcgen::generate_simple_self_signed(vec![report_name.to_owned()])
            .context("generating an AP guard certificate")?;
        Ok(Self {
            fingerprint: hex_lower(&sha256(cert.cert.der())),
            certificate_pem: cert.cert.pem(),
            key_pem: cert.signing_key.serialize_pem(),
            device_id: device_id.map(str::to_owned),
            report_name: report_name.to_owned(),
        })
    }
}

/// The certificates the receiver accepts.
#[derive(Debug, Default)]
struct CertStore {
    path: PathBuf,
    /// AP MAC (lowercase) -> CertRecord.
    by_mac: BTreeMap<String, CertRecord>,
}

impl CertStore {
    fn load(path: PathBuf) -> Result<Self> {
        let by_mac = match fsutil::read_bounded(&path, 1 << 20) {
            // The parser's own message may quote what it read, and that holds keys.
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| anyhow!("invalid {} (line {})", path.display(), e.line()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        Ok(Self { path, by_mac })
    }

    fn report_name(&self, fingerprint: &str) -> Option<String> {
        self.by_mac
            .values()
            .find(|rec| rec.fingerprint == fingerprint)
            .map(|rec| rec.report_name.clone())
    }

    fn has_cert(&self, mac: &str, device_id: Option<&str>, report_name: &str) -> bool {
        self.by_mac
            .get(mac)
            .is_some_and(|rec| rec.report_name == report_name && rec.device_id.as_deref() == device_id)
    }

    /// Whether the certificate for `target` was made for an earlier adoption: a factory reset takes the guard
    /// with it. Without both device IDs that isn't known.
    fn adopted_again(&self, target: &ApGuardTarget) -> bool {
        let made_for = self
            .by_mac
            .get(&target.mac)
            .and_then(|rec| rec.device_id.as_ref());
        made_for
            .zip(target.device_id.as_ref())
            .is_some_and(|(before, now)| before != now)
    }

    /// Returns the existing certificate for `(mac, device_id)`, or replaces it with a new one when
    /// `device_id` changed (factory reset / re-adoption). Persists to disk before updating
    /// in-memory state so a save failure never leaves phantom active certificates.
    fn ensure(&mut self, mac: &str, device_id: Option<&str>, report_name: &str) -> Result<CertRecord> {
        if let Some(rec) = self.by_mac.get(mac)
            && rec.report_name == report_name
            && rec.device_id.as_deref() == device_id
        {
            return Ok(rec.clone());
        }
        let rec = CertRecord::generate(device_id, report_name)?;
        self.restore(mac, rec.clone())?;
        Ok(rec)
    }

    /// Accepts `rec` for `mac`: a new one, or one revoked while its AP was no target.
    fn restore(&mut self, mac: &str, rec: CertRecord) -> Result<()> {
        let mut next = self.by_mac.clone();
        next.insert(mac.to_owned(), rec);
        self.replace(next)
    }

    /// Revokes the certificate of any MAC no longer in `active_macs`.
    fn retain_macs(&mut self, active_macs: &BTreeSet<&str>) -> Result<()> {
        if self.by_mac.keys().all(|m| active_macs.contains(m.as_str())) {
            return Ok(());
        }
        let mut next = self.by_mac.clone();
        next.retain(|m, _| active_macs.contains(m.as_str()));
        self.replace(next)
    }

    fn replace(&mut self, next: BTreeMap<String, CertRecord>) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(&next)?;
        fsutil::atomic_write(&self.path, &bytes, WriteOpts::mode(0o600))
            .with_context(|| format!("writing {}", self.path.display()))?;
        self.by_mac = next;
        Ok(())
    }
}

/// Lets in only a client whose certificate is in the store. Its names, issuer and dates don't
/// matter: the edge made that very certificate, and either clock may be wrong. The handshake
/// signature is checked, so the client holds the certificate's key.
#[derive(Debug)]
struct ApCertVerifier {
    certs: Arc<Mutex<CertStore>>,
    algs: WebPkiSupportedAlgorithms,
}

impl ClientCertVerifier for ApCertVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let fingerprint = hex_lower(&sha256(end_entity));
        // A write of the store holds the lock while it syncs.
        blocking(|| {
            self.certs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .report_name(&fingerprint)
        })
        .map(|_| ClientCertVerified::assertion())
        .ok_or(rustls::Error::InvalidCertificate(
            CertificateError::ApplicationVerificationFailure,
        ))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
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
    /// When the deploy started: a report made since then comes from the binary it installed.
    deployed_at_unix: i64,
    /// Its name in UniFi, for messages once it is no target.
    name: String,
    /// The edge deleted its report since the deploy, as it was no target for a while. So until the next one,
    /// which can take ten minutes, none is missing.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    report_dropped: bool,
    /// Set while Core doesn't name the AP as a target ([`former`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    former: Option<former::Former>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct ApDeployStateFile {
    by_mac: BTreeMap<String, ApDeployRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_listen: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_report_url: Option<String>,
}

impl ApDeployStateFile {
    /// A file that can't be read is an error, never an empty state: it is all that says which APs
    /// have the guard.
    fn load(path: &Path) -> Result<Self> {
        match fsutil::read_bounded(path, 1 << 20) {
            // The parser's own message may quote what it read, and a former target's key is in here.
            Ok(b) => serde_json::from_slice(&b)
                .map_err(|e| anyhow!("invalid {} (line {})", path.display(), e.line())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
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
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        #[expect(clippy::let_underscore_must_use, reason = "String fmt::Write is infallible")]
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Loads or creates the persistent self-signed ECDSA P-256 certificate for the LAN AP guard
/// HTTPS report receiver, returning its `rustls::ServerConfig`, which lets in only `certs`, and
/// 64-hex SHA-256 leaf pin. A failed read of an existing one is an error: the access points pin it, and
/// each would refuse a new one until the edge has set it up again. A damaged one is replaced, as no access
/// point can report to it: they are set up again, since the pin changed ([`needs_deploy`]).
fn load_or_create_listener_tls(
    dir: &Path,
    san_host: Option<&str>,
    certs: Arc<Mutex<CertStore>>,
) -> Result<ListenerIdentity> {
    let cert_path = dir.join("listener.crt");
    let key_path = dir.join("listener.key");
    match (
        fsutil::read_bounded(&cert_path, 64 << 10),
        fsutil::read_bounded(&key_path, 64 << 10),
    ) {
        (Ok(c), Ok(k)) => match listener_identity(&c, &k, Arc::clone(&certs)) {
            Ok(identity) => return Ok(identity),
            Err(e) => tracing::warn!(
                "the AP guard receiver's certificate or key is damaged, so a new one is made and the access \
                 points are set up again: {}",
                crate::diag::cap_chain(&e)
            ),
        },
        (Err(e), _) | (_, Err(e))
            if !matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::InvalidData
            ) =>
        {
            return Err(e).context("reading the AP guard receiver's certificate and key");
        }
        _ => {}
    }
    std::fs::create_dir_all(dir).with_context(|| format!("creating AP guard directory {}", dir.display()))?;
    let mut sans = vec!["127.0.0.1".to_owned()];
    if let Some(h) = san_host
        && !h.is_empty()
        && !sans.iter().any(|s| s == h)
    {
        sans.push(h.to_owned());
    }
    let cert = rcgen::generate_simple_self_signed(sans)
        .context("generating AP guard receiver self-signed TLS certificate")?;
    let cert_pem = cert.cert.pem().into_bytes();
    let key_pem = cert.signing_key.serialize_pem().into_bytes();
    fsutil::atomic_write(&key_path, &key_pem, WriteOpts::mode(0o600))
        .with_context(|| format!("writing {}", key_path.display()))?;
    fsutil::atomic_write(&cert_path, &cert_pem, WriteOpts::mode(0o644))
        .with_context(|| format!("writing {}", cert_path.display()))?;
    listener_identity(&cert_pem, &key_pem, certs)
}

/// The receiver's identity from its certificate and key. An error if they are damaged or don't belong together.
fn listener_identity(
    cert_pem: &[u8],
    key_pem: &[u8],
    certs: Arc<Mutex<CertStore>>,
) -> Result<ListenerIdentity> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("parsing AP guard receiver certificate PEM")?;
    let leaf = chain
        .first()
        .ok_or_else(|| anyhow!("AP guard receiver certificate PEM is empty"))?;
    let pin_sha256 = hex_lower(&sha256(leaf.as_ref()));
    let key = PrivateKeyDer::from_pem_slice(key_pem).context("parsing AP guard receiver key PEM")?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = Arc::new(ApCertVerifier {
        certs,
        algs: provider.signature_verification_algorithms,
    });
    let mut tls = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("configuring TLS versions for AP guard receiver")?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .context("configuring AP guard receiver TLS")?;
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(ListenerIdentity {
        tls: Arc::new(tls),
        pin_sha256,
    })
}

/// Token bucket rate limiter (matches `controller/webhook.rs`).
struct Bucket {
    burst: f64,
    rate: f64,
    tokens: f64,
    at: Instant,
}

impl Bucket {
    fn new(burst: u32, every: Duration) -> Self {
        Self {
            burst: f64::from(burst),
            rate: 1.0 / every.as_secs_f64(),
            tokens: f64::from(burst),
            at: Instant::now(),
        }
    }

    fn take(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.at).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.rate).min(self.burst);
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
    certs: Arc<Mutex<CertStore>>,
    reports_dir: PathBuf,
    accepts: Mutex<Bucket>,
    refusals: Mutex<Bucket>,
    on_report: Arc<dyn Fn() + Send + Sync>,
}

fn reply(status: StatusCode, body: &'static str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONNECTION, "close")
        .body(Full::new(Bytes::from_static(body.as_bytes())))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

/// Validates a submitted AP guard report JSON and overwrites `name` server-side with `report_name`.
pub(crate) fn sanitize_and_pin_report(raw: &[u8], report_name: &str) -> Result<Vec<u8>> {
    let mut val: serde_json::Value =
        serde_json::from_slice(raw).context("AP guard report is not valid JSON")?;
    let Some(obj) = val.as_object_mut() else {
        bail!("AP guard report must be a JSON object");
    };
    if obj.get("version").and_then(serde_json::Value::as_u64) != Some(1) {
        bail!("unsupported AP guard health report version");
    }
    let status = obj
        .get("status")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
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
    // Pin `name` server-side to the report name bound to the certificate so an AP can never forge
    // another AP's or the gateway's external health report.
    obj.insert(
        "name".to_owned(),
        serde_json::Value::String(report_name.to_owned()),
    );
    Ok(serde_json::to_vec(&val)?)
}

impl ReceiverState {
    fn report_name(&self, fingerprint: &str) -> Option<String> {
        // As in the handshake.
        blocking(|| {
            self.certs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .report_name(fingerprint)
        })
    }

    /// `fingerprint` is that of the certificate the client proved to hold. It is looked up again
    /// here, as it may have been revoked since the handshake.
    async fn handle(&self, fingerprint: &str, req: Request<Incoming>) -> Response<Full<Bytes>> {
        if req.method() != Method::POST || req.uri().path() != REPORT_PATH {
            return reply(StatusCode::NOT_FOUND, "");
        }
        let Some(report_name) = self.report_name(fingerprint) else {
            let allow_refusal = self
                .refusals
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take(Instant::now());
            return reply(
                if allow_refusal {
                    StatusCode::UNAUTHORIZED
                } else {
                    StatusCode::TOO_MANY_REQUESTS
                },
                "",
            );
        };
        // Defense in depth: ensure report_name is a bare filename with no path separators.
        if report_name.is_empty()
            || report_name.contains('/')
            || report_name.contains('\\')
            || report_name.contains("..")
        {
            return reply(StatusCode::INTERNAL_SERVER_ERROR, "");
        }
        let allowed = self
            .accepts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take(Instant::now());
        if !allowed {
            return reply(StatusCode::TOO_MANY_REQUESTS, "");
        }
        let Ok(body_res) = tokio::time::timeout(
            BODY_TIMEOUT,
            Limited::new(req.into_body(), MAX_REPORT_BODY).collect(),
        )
        .await
        else {
            return reply(StatusCode::REQUEST_TIMEOUT, "");
        };
        let Ok(collected) = body_res else {
            return reply(StatusCode::PAYLOAD_TOO_LARGE, "");
        };
        // Revoked while its report came in.
        if self.report_name(fingerprint).as_ref() != Some(&report_name) {
            return reply(StatusCode::UNAUTHORIZED, "");
        }
        let bytes = collected.to_bytes();
        let Ok(pinned) = sanitize_and_pin_report(&bytes, &report_name) else {
            return reply(StatusCode::BAD_REQUEST, "");
        };
        let dest = report_file(&self.reports_dir, &report_name);
        if let Err(e) = blocking(|| fsutil::atomic_write(&dest, &pinned, WriteOpts::mode(0o644))) {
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
            let peer = tls_stream.get_ref().1.peer_certificates();
            let Some(cert) = peer.and_then(<[_]>::first) else {
                return;
            };
            let fingerprint: Arc<str> = hex_lower(&sha256(cert)).into();
            let service = hyper::service::service_fn(move |req| {
                let s = Arc::clone(&state);
                let fingerprint = Arc::clone(&fingerprint);
                async move { Ok::<_, std::convert::Infallible>(s.handle(&fingerprint, req).await) }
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
///
/// Immediate triggers: no prior record, factory reset / re-adoption (`device_id` changed), or
/// offered version/hash/listener/pin change.
/// Health-driven repair triggers (stale report, missing report past grace period, or a version
/// mismatch in a report from before the deploy) are gated by [`HEALTH_REDEPLOY_COOLDOWN_SECS`] so
/// a blocked report push can never cause a 60 s SSH deploy loop. A report made since the deploy
/// that names another version is no trigger: the deployed binary reports that version itself, so
/// pushing it again can't change it ([`reports_other_version`] raises a condition instead).
#[expect(
    clippy::too_many_arguments,
    reason = "explicit pure decision inputs for testing"
)]
fn needs_deploy(
    target: &ApGuardTarget,
    desired_version: &str,
    desired_blake3: &str,
    report_url: &str,
    pin_sha256: &str,
    has_cert: bool,
    record: Option<&ApDeployRecord>,
    health: Option<&ExternalHealthEntry>,
    now_unix: i64,
) -> bool {
    if !has_cert {
        return true;
    }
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
    // A deploy dated ahead, while the clock was, tells nothing of when it was: no wait for it.
    let elapsed = now_unix.saturating_sub(rec.deployed_at_unix);
    if (-MAX_AHEAD_SECS..HEALTH_REDEPLOY_COOLDOWN_SECS).contains(&elapsed) {
        return false;
    }
    match health {
        None => true,
        Some(entry) => {
            entry.status == ExternalHealthStatus::Stale
                || (entry.version.as_deref() != Some(desired_version) && !reported_since(rec, entry))
        }
    }
}

/// Whether `entry` was made at or after the start of the deploy `rec` records, so by the binary
/// that deploy installed (its first report comes from the deploy's own `check --repair`).
fn reported_since(rec: &ApDeployRecord, entry: &ExternalHealthEntry) -> bool {
    i64::try_from(entry.checked_at_unix).is_ok_and(|at| at >= rec.deployed_at_unix)
}

/// The version a current report made by the deployed binary names, when it isn't the version that
/// was deployed: a redeploy of the same binary can't fix that, so it is a failed deploy.
fn reports_other_version<'a>(
    rec: &ApDeployRecord,
    health: Option<&'a ExternalHealthEntry>,
    deployed_version: &str,
) -> Option<&'a str> {
    let entry = health?;
    (entry.status != ExternalHealthStatus::Stale
        && entry.version.as_deref() != Some(deployed_version)
        && reported_since(rec, entry))
    .then(|| entry.version.as_deref().unwrap_or("no version"))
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
            "identity_file": "/data/picket-unifi-guard/ap-report.pem",
            "report_name": report_name,
            "pin_sha256": pin_sha256
        },
        "check": {
            "status_file": "/run/picket-health/picket-unifi-guard.json"
        }
    })
}

/// Deterministic `HostKeyAlias` binding an AP's SSH host key to `(mac, device_id)` rather than
/// its DHCP IP address.
fn host_key_alias(mac: &str, device_id: Option<&str>) -> String {
    let mac12: String = mac.chars().filter(char::is_ascii_hexdigit).collect();
    let id_part: String = device_id
        .unwrap_or("none")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        .take(48)
        .collect();
    format!(
        "picket-ap-{mac12}-{}",
        if id_part.is_empty() { "none" } else { &id_part }
    )
}

fn host_key_mac_prefix(mac: &str) -> String {
    let mac12: String = mac.chars().filter(char::is_ascii_hexdigit).collect();
    format!("picket-ap-{mac12}-")
}

/// Returns true when `known_hosts` already contains a pinned entry for `alias`.
fn known_hosts_has_alias(known_hosts: &Path, alias: &str) -> Result<bool> {
    let text = match std::fs::read_to_string(known_hosts) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e).with_context(|| format!("reading {}", known_hosts.display())),
    };
    Ok(text.lines().any(|line| {
        let trimmed = line.trim();
        !trimmed.is_empty()
            && !trimmed.starts_with('#')
            && trimmed
                .split_whitespace()
                .next()
                .is_some_and(|hosts| hosts.split(',').any(|h| h == alias))
    }))
}

/// Stores `key_lines` under `alias` in `known_hosts` while pruning any older aliases for `mac`
/// (e.g. from a prior adoption before a factory reset).
fn upsert_known_host_alias(known_hosts: &Path, mac: &str, alias: &str, key_lines: &[String]) -> Result<()> {
    let prefix = host_key_mac_prefix(mac);
    let existing = match std::fs::read_to_string(known_hosts) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).with_context(|| format!("reading {}", known_hosts.display())),
    };
    let mut out: Vec<String> = existing
        .lines()
        .filter(|line| {
            let first = line.split_whitespace().next().unwrap_or("");
            !first.split(',').any(|h| h == alias || h.starts_with(&prefix))
        })
        .map(str::to_owned)
        .collect();
    for line in key_lines {
        out.push(format!("{alias} {line}"));
    }
    let body = if out.is_empty() {
        String::new()
    } else {
        format!("{}\n", out.join("\n"))
    };
    fsutil::atomic_write(known_hosts, body.as_bytes(), WriteOpts::mode(0o600))
        .with_context(|| format!("writing {}", known_hosts.display()))
}

/// Prunes `known_hosts` entries belonging to MACs no longer in `active_macs`.
fn prune_known_hosts(known_hosts: &Path, active_macs: &BTreeSet<&str>) {
    let Ok(text) = std::fs::read_to_string(known_hosts) else {
        return;
    };
    let active_prefixes: Vec<String> = active_macs.iter().map(|m| host_key_mac_prefix(m)).collect();
    let mut kept = Vec::new();
    let mut changed = false;
    for line in text.lines() {
        let first = line.split_whitespace().next().unwrap_or("");
        let is_managed = first.starts_with("picket-ap-");
        if is_managed && !active_prefixes.iter().any(|p| first.starts_with(p)) {
            changed = true;
            continue;
        }
        kept.push(line);
    }
    if changed {
        let body = if kept.is_empty() {
            String::new()
        } else {
            format!("{}\n", kept.join("\n"))
        };
        #[expect(clippy::let_underscore_must_use, reason = "best-effort known_hosts prune")]
        let _ = fsutil::atomic_write(known_hosts, body.as_bytes(), WriteOpts::mode(0o600));
    }
}

/// UniFi OS devices commonly report a synthetic `ba:d0:ba:d0:...` placeholder for
/// `x_ssh_hostkey_fingerprint` instead of their OpenSSH host key fingerprint.
fn is_placeholder_hostkey_fingerprint(fp: &str) -> bool {
    let cleaned = fp.trim().to_ascii_lowercase();
    if cleaned.is_empty() {
        return true;
    }
    let hex_only: String = cleaned.chars().filter(char::is_ascii_hexdigit).collect();
    hex_only.len() == 32
        && hex_only
            .as_bytes()
            .as_chunks::<4>()
            .0
            .iter()
            .all(|c| c == b"bad0")
}

/// The fingerprint the controller gives for a device's host key, if it is a real one.
fn controller_fingerprint(given: Option<&str>) -> Option<&str> {
    given.filter(|fp| !is_placeholder_hostkey_fingerprint(fp))
}

/// The keys in `ssh-keyscan`'s output, each as its type and data. Comments and lines without a key are
/// left out.
fn scanned_keys(stdout: &str) -> Vec<String> {
    let key = |line: &str| {
        let line = line.trim();
        if line.starts_with('#') {
            return None;
        }
        let mut parts = line.split_whitespace();
        let _host = parts.next()?;
        let key_type = parts.next()?;
        let key_data = parts.next()?;
        Some(format!("{key_type} {key_data}"))
    };
    stdout.lines().filter_map(key).collect()
}

/// The scanned `keys` to pin. With a fingerprint from the controller (`wanted`), only those it fits, never
/// the device's other ones; `fingerprints` are then those of each key. Without one, all of them: the first
/// contact is trusted once the neighbour table confirms the device's MAC.
fn keys_to_pin(keys: Vec<String>, fingerprints: &[Vec<String>], wanted: Option<&str>) -> Vec<String> {
    let Some(wanted) = wanted else { return keys };
    keys.into_iter()
        .zip(fingerprints)
        .filter_map(|(key, own)| fingerprint_matches(wanted, own).then_some(key))
        .collect()
}

/// Reads `/proc/net/arp` as a fast fallback for immediate post-probe IPv4 -> MAC resolution on Linux.
fn read_proc_arp_mac(ip: Ipv4Addr) -> Option<String> {
    let text = std::fs::read_to_string("/proc/net/arp").ok()?;
    let ip_s = ip.to_string();
    for line in text.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let addr = cols.next()?;
        let _hw_type = cols.next()?;
        let flags = cols.next()?;
        let mac = cols.next()?;
        if addr == ip_s && flags != "0x0" && mac != "00:00:00:00:00:00" {
            return Some(mac.to_ascii_lowercase());
        }
    }
    None
}

fn verify_neighbor_mac(edge: &Edge, ip: Ipv4Addr, expected_mac: &str) -> Result<()> {
    let snap = edge.neighbours.snapshot();
    let expected = crate::neighbours::parse_mac(expected_mac)
        .ok_or_else(|| anyhow!("invalid target MAC {expected_mac:?}"))?;
    if let Some(observed) = snap.by_ip.get(&IpAddr::V4(ip)) {
        if *observed != expected {
            bail!(
                "refusing SSH to {ip}: neighbor table maps {ip} to {} instead of target {expected_mac}",
                crate::neighbours::format_mac(observed)
            );
        }
        return Ok(());
    }
    if let Some(arp_mac) = read_proc_arp_mac(ip) {
        if arp_mac != expected_mac {
            bail!("refusing SSH to {ip}: ARP maps {ip} to {arp_mac} instead of target {expected_mac}");
        }
        return Ok(());
    }
    // Fail closed when neither the gateway neighbor table nor /proc/net/arp confirms `ip -> mac`.
    bail!("refusing unpinned SSH to {ip}: unable to verify L2 neighbor MAC {expected_mac}");
}

/// Extracts `MD5:...` and `SHA256:...` fingerprints for a scanned OpenSSH public key line via
/// `ssh-keygen -lf -`.
async fn key_fingerprints(key_line: &str) -> Result<Vec<String>> {
    let mut fps = Vec::new();
    for alg in ["md5", "sha256"] {
        let mut cmd = tokio::process::Command::new("ssh-keygen");
        cmd.args(["-lf", "-", "-E", alg])
            .kill_on_drop(true)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let mut child = cmd.spawn().context("spawning ssh-keygen")?;
        let mut stdin = child.stdin.take();
        let line_bytes = format!("{key_line}\n").into_bytes();
        let res = tokio::time::timeout(KEYSCAN_TIMEOUT, async {
            if let Some(mut s) = stdin.take() {
                s.write_all(&line_bytes).await?;
                s.shutdown().await?;
            }
            let out = child.wait_with_output().await?;
            Ok::<_, std::io::Error>(out)
        })
        .await
        .context("ssh-keygen timed out")?
        .context("running ssh-keygen")?;
        if res.status.success() {
            let stdout = String::from_utf8_lossy(&res.stdout);
            if let Some(tok) = stdout.split_whitespace().nth(1) {
                fps.push(tok.trim().to_owned());
            }
        }
    }
    Ok(fps)
}

fn fingerprint_matches(expected_raw: &str, observed: &[String]) -> bool {
    let exp = expected_raw.trim();
    if let Some(exp_b64) = exp.strip_prefix("SHA256:") {
        let exp_trimmed = exp_b64.trim_end_matches('=');
        return observed.iter().any(|fp| {
            fp.strip_prefix("SHA256:")
                .is_some_and(|obs_b64| obs_b64.trim_end_matches('=') == exp_trimmed)
        });
    }
    let exp_lower = exp.to_ascii_lowercase();
    if let Some(exp_md5) = exp_lower.strip_prefix("md5:") {
        return observed.iter().any(|fp| {
            fp.to_ascii_lowercase()
                .strip_prefix("md5:")
                .is_some_and(|obs| obs == exp_md5)
        });
    }
    // Bare colon-hex MD5 fingerprint (e.g. `11:22:...`) vs bare case-sensitive base64 SHA256.
    let is_colon_hex = !exp.is_empty() && exp.bytes().all(|b| b.is_ascii_hexdigit() || b == b':');
    if is_colon_hex {
        return observed.iter().any(|fp| {
            fp.to_ascii_lowercase()
                .strip_prefix("md5:")
                .is_some_and(|obs| obs == exp_lower)
        });
    }
    let exp_trimmed = exp.trim_end_matches('=');
    observed.iter().any(|fp| {
        fp.strip_prefix("SHA256:")
            .is_some_and(|obs_b64| obs_b64.trim_end_matches('=') == exp_trimmed)
    })
}

/// Confirms live Core controller write authority (`controller::may_write`) and live UniFi
/// controller `stat/device` state before every SSH deployment (even when `known_hosts` already
/// holds a pin for this `(mac, device_id)`).
async fn verify_live_authority_and_device(edge: &Edge, target: &ApGuardTarget) -> Result<WDevice> {
    let controller_cfg = edge
        .active()
        .config
        .as_ref()
        .and_then(|d| d.unifi.controller.clone())
        .ok_or_else(|| anyhow!("edge has no active UniFi controller config"))?;
    crate::controller::may_write(edge, &controller_cfg, None)
        .await
        .map_err(|e| anyhow!("controller write authority refused ({}): {}", e.code, e.detail))?;

    let live_dev = fetch_controller_device(edge, &target.mac).await?;
    if live_dev.adopted != Some(true) {
        bail!("controller reports AP {} is not adopted", target.mac);
    }
    if !crate::controller::read::is_online(live_dev.state) {
        bail!("controller reports AP {} is not connected", target.mac);
    }
    if live_dev.kind != "udm" || !TESTED_AP_GUARD_MODELS.contains(&live_dev.model.as_str()) {
        bail!(
            "controller reports AP {} has unsupported kind/model ({}/{})",
            target.mac,
            live_dev.kind,
            live_dev.model
        );
    }
    let live_ip: Option<Ipv4Addr> = live_dev.ip.as_deref().and_then(|s| s.parse().ok());
    if live_ip != Some(target.ip) {
        bail!(
            "controller live IP ({live_ip:?}) for AP {} differs from target IP {}",
            target.mac,
            target.ip
        );
    }
    if live_dev.id.as_deref() != target.device_id.as_deref() {
        bail!(
            "controller live device_id changed for AP {} during deploy; retrying on next sync",
            target.mac
        );
    }
    Ok(live_dev)
}

/// Unauthenticated host-key discovery and verification prior to first SSH login for `(mac, device_id)`.
///
/// 1. Scans the host's public keys with `ssh-keyscan` (sends no credentials and populates ARP).
/// 2. Verifies the gateway's L2 neighbor table / ARP maps `target.ip` to `target.mac` (fail-closed).
/// 3. If the controller provides a real (non-`ba:d0:...` placeholder) `x_ssh_hostkey_fingerprint`,
///    requires an exact cryptographic match and pins ONLY the matching key line(s). Without one, all
///    scanned keys are pinned ([`keys_to_pin`]).
/// 4. Pins the verified host key(s) in `known_hosts` under `HostKeyAlias=picket-ap-<mac12>-<device_id>`
///    so every subsequent authenticated SSH command runs with `StrictHostKeyChecking=yes`.
async fn ensure_verified_host_key(
    edge: &Edge,
    target: &ApGuardTarget,
    live_dev: &WDevice,
    known_hosts: &Path,
    alias: &str,
) -> Result<()> {
    if known_hosts_has_alias(known_hosts, alias)? {
        return Ok(());
    }

    // Unauthenticated keyscan (also triggers ARP resolution on the LAN segment).
    let mut cmd = tokio::process::Command::new("ssh-keyscan");
    cmd.args(["-T", "5", "-t", "ed25519,rsa", &target.ip.to_string()])
        .kill_on_drop(true)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let out = tokio::time::timeout(KEYSCAN_TIMEOUT, cmd.output())
        .await
        .context("ssh-keyscan timed out")?
        .context("running ssh-keyscan")?;
    if !out.status.success() {
        bail!(
            "ssh-keyscan failed for {} ({}): {}",
            target.ip,
            out.status,
            crate::diag::truncate(String::from_utf8_lossy(&out.stderr).trim(), 200)
        );
    }
    let keys = scanned_keys(&String::from_utf8_lossy(&out.stdout));
    if keys.is_empty() {
        bail!("ssh-keyscan returned no host keys for {}", target.ip);
    }

    // Always verify L2 neighbor MAC mapping for the target IP before trusting scanned keys.
    verify_neighbor_mac(edge, target.ip, &target.mac)?;

    let wanted = controller_fingerprint(live_dev.x_ssh_hostkey_fingerprint.as_deref());
    let mut fingerprints = Vec::new();
    if wanted.is_some() {
        for key in &keys {
            fingerprints.push(key_fingerprints(key).await?);
        }
    }
    let lines_to_pin = keys_to_pin(keys, &fingerprints, wanted);
    if lines_to_pin.is_empty() {
        bail!(
            "SSH host key for AP {} ({}) does not match controller x_ssh_hostkey_fingerprint",
            target.mac,
            target.ip
        );
    }

    blocking(|| upsert_known_host_alias(known_hosts, &target.mac, alias, &lines_to_pin))?;
    Ok(())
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
            .mode(0o700)
            .open(&path)
            .with_context(|| format!("creating temp askpass {}", path.display()))?;
        let guard = Self { path };
        let escaped = password.replace('\'', "'\\''");
        writeln!(f, "#!/bin/sh\nprintf '%s\\n' '{escaped}'")?;
        f.sync_all()?;
        Ok(guard)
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

/// Builds a [`ControllerClient`] only after verifying that the held API key secret matches the
/// active controller configuration's `api_key_revision` (matching `controller/mod.rs`).
async fn controller_client_and_site(edge: &Edge) -> Result<(ControllerClient, String)> {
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
    if cfg.api_key_revision.is_empty() || held.revisions.get(secret_name) != Some(&cfg.api_key_revision) {
        bail!("controller API key secret is not at the revision the active config requires");
    }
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
    Ok((client, site))
}

async fn fetch_controller_mgmt(edge: &Edge) -> Result<WMgmtSetting> {
    let (client, site) = controller_client_and_site(edge).await?;
    read_mgmt(&client, &site).await
}

async fn read_mgmt(client: &ControllerClient, site: &str) -> Result<WMgmtSetting> {
    let path = legacy(site, "get/setting");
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

async fn fetch_controller_device(edge: &Edge, mac: &str) -> Result<WDevice> {
    let (client, site) = controller_client_and_site(edge).await?;
    read_devices(&client, &site)
        .await?
        .into_iter()
        .find(|d| d.mac.trim().eq_ignore_ascii_case(mac))
        .ok_or_else(|| anyhow!("controller stat/device no longer lists AP {mac}"))
}

pub(crate) async fn read_devices(client: &ControllerClient, site: &str) -> Result<Vec<WDevice>> {
    let path = legacy(site, "stat/device");
    let reply: Legacy<WDevice> = client
        .get(&path, 16 << 20)
        .await
        .map_err(|e| anyhow!("controller stat/device failed ({}): {}", e.code, e.detail))?;
    reply
        .ok(&path)
        .map_err(|e| anyhow!("controller stat/device error ({}): {}", e.code, e.detail))
}

/// The SSH login for access points: `edge.json`'s, filled in from the controller's settings, which
/// `mgmt` reads only if they are needed.
async fn ssh_auth(cfg: &ApGuardConfig, mgmt: impl Future<Output = Result<WMgmtSetting>>) -> Result<SshAuth> {
    if let Some(ref key_path) = cfg.ssh_key_path {
        let user = match cfg.ssh_user.clone() {
            Some(u) => u,
            None => mgmt
                .await
                .ok()
                .and_then(|m| m.x_ssh_username)
                .filter(|u| !u.is_empty())
                .unwrap_or_else(|| "root".to_owned()),
        };
        validate_ssh_user(&user, "SSH username")?;
        return Ok(SshAuth {
            user,
            key_path: Some(key_path.clone()),
            password: None,
        });
    }
    let mgmt = mgmt.await?;
    if mgmt.x_ssh_enabled != Some(true) {
        bail!("UniFi controller device SSH is disabled (enable device SSH or set ap_guard.ssh_key_path)");
    }
    let user = cfg
        .ssh_user
        .clone()
        .or(mgmt.x_ssh_username)
        .filter(|u| !u.is_empty())
        .ok_or_else(|| anyhow!("UniFi controller mgmt setting has no x_ssh_username"))?;
    validate_ssh_user(&user, "UniFi controller x_ssh_username")?;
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

/// Reads up to `limit` bytes into memory and drains any remaining bytes to EOF so the remote
/// command does not receive `SIGPIPE` on verbose output.
async fn read_capped<R: tokio::io::AsyncRead + Unpin>(mut reader: R, limit: u64) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 4096];
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        let room = limit.saturating_sub(buf.len());
        if room > 0 {
            buf.extend_from_slice(&chunk[..n.min(room)]);
        }
    }
    Ok(buf)
}

async fn run_ssh_command(
    ip: Ipv4Addr,
    alias: &str,
    auth: &SshAuth,
    known_hosts: &Path,
    remote_cmd: &str,
    stdin_bytes: &[u8],
) -> Result<()> {
    validate_ssh_user(&auth.user, "SSH username")?;
    let askpass = blocking(|| auth.password.as_deref().map(TempAskpass::create).transpose())?;
    let mut cmd = tokio::process::Command::new("ssh");
    cmd.kill_on_drop(true);
    cmd.args([
        "-F",
        "/dev/null",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "CheckHostIP=no",
        "-o",
        &format!("HostKeyAlias={alias}"),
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
    cmd.args(["-l", &auth.user, "--", &ip.to_string(), remote_cmd])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    let mut child = cmd.spawn().context("spawning ssh")?;
    let stdin = child.stdin.take();
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let (status, out_bytes, err_bytes, write_res) = tokio::time::timeout(SSH_TIMEOUT, async {
        let write_fut = async move {
            if let Some(mut s) = stdin {
                s.write_all(stdin_bytes).await.context("writing ssh stdin")?;
                s.shutdown().await.context("closing ssh stdin")?;
            }
            Ok::<_, anyhow::Error>(())
        };
        let stdout_fut = async move {
            match stdout {
                Some(r) => read_capped(r, MAX_SSH_OUTPUT).await,
                None => Ok(Vec::new()),
            }
        };
        let stderr_fut = async move {
            match stderr {
                Some(r) => read_capped(r, MAX_SSH_OUTPUT).await,
                None => Ok(Vec::new()),
            }
        };
        let (write_res, out_res, err_res) = tokio::join!(write_fut, stdout_fut, stderr_fut);
        let status = child.wait().await.context("waiting for ssh")?;
        Ok::<_, anyhow::Error>((
            status,
            out_res.unwrap_or_default(),
            err_res.unwrap_or_default(),
            write_res,
        ))
    })
    .await
    .context("ssh timed out")??;

    if !status.success() {
        let stderr_s = String::from_utf8_lossy(&err_bytes);
        let stdout_s = String::from_utf8_lossy(&out_bytes);
        let detail = if !stderr_s.trim().is_empty() {
            stderr_s.trim()
        } else {
            stdout_s.trim()
        };
        bail!(
            "ssh to {ip} failed ({status}): {}",
            crate::diag::truncate(detail, 300)
        );
    }
    write_res?;
    Ok(())
}

async fn deploy_ap_over_ssh(
    target: &ApGuardTarget,
    alias: &str,
    binary_bytes: &[u8],
    ap_config_json: &[u8],
    cert: &CertRecord,
    auth: &SshAuth,
    known_hosts: &Path,
) -> Result<()> {
    // Step 0: Read-only hardware verification BEFORE writing any files on the remote host.
    run_ssh_command(
        target.ip,
        alias,
        auth,
        known_hosts,
        "grep -Eq '^systemid=a667$' /proc/ubnthal/system.info && grep -Eq '^shortname=UX$' /proc/ubnthal/system.info",
        b"",
    )
    .await
    .context("remote AP hardware model check failed (expected UX / systemid=a667)")?;

    // Step 1: Upload stripped binary to a mktemp staging file, verify exact byte count, then mv.
    let bin_len = binary_bytes.len();
    let upload_bin_cmd = format!(
        "set -e; mkdir -p /data/picket-unifi-guard; \
         tmp=$(mktemp /data/picket-unifi-guard/.picket-unifi-guard.XXXXXX); \
         trap 'rm -f \"$tmp\"' EXIT; \
         cat > \"$tmp\"; \
         test \"$(wc -c < \"$tmp\")\" -eq {bin_len}; \
         chmod 0755 \"$tmp\"; \
         mv -f \"$tmp\" /data/picket-unifi-guard/picket-unifi-guard; \
         trap - EXIT"
    );
    run_ssh_command(target.ip, alias, auth, known_hosts, &upload_bin_cmd, binary_bytes)
        .await
        .context("uploading picket-unifi-guard binary")?;

    // Step 2: Upload the AP's certificate and key as one 0600 file via mktemp + byte-count check.
    let pem = format!("{}{}", cert.certificate_pem, cert.key_pem);
    let pem_len = pem.len();
    let upload_pem_cmd = format!(
        "set -e; umask 077; \
         tmp=$(mktemp /data/picket-unifi-guard/.ap-report.pem.XXXXXX); \
         trap 'rm -f \"$tmp\"' EXIT; \
         cat > \"$tmp\"; \
         test \"$(wc -c < \"$tmp\")\" -eq {pem_len}; \
         chmod 0600 \"$tmp\"; \
         mv -f \"$tmp\" /data/picket-unifi-guard/ap-report.pem; \
         trap - EXIT"
    );
    run_ssh_command(
        target.ip,
        alias,
        auth,
        known_hosts,
        &upload_pem_cmd,
        pem.as_bytes(),
    )
    .await
    .context("uploading AP report certificate")?;

    // Step 3: Upload AP config via mktemp, then activate the guard ([`ap_activation_cmd`]).
    // Restarting the files unit rather than running `apply-files` directly clears a failure left
    // from an earlier boot (the binary missing, say), so the unit's state matches the result.
    // Failing checks report via external_health rather than marking the deployment itself failed.
    let cfg_len = ap_config_json.len();
    let activate = ap_activation_cmd(
        "/data/picket-unifi-guard/picket-unifi-guard",
        "/data/picket-unifi-guard/egress.json",
    );
    let install_cmd = format!(
        "set -e; umask 027; \
         tmp=$(mktemp /data/picket-unifi-guard/.egress.json.XXXXXX); \
         trap 'rm -f \"$tmp\"' EXIT; \
         cat > \"$tmp\"; \
         test \"$(wc -c < \"$tmp\")\" -eq {cfg_len}; \
         chmod 0640 \"$tmp\"; \
         mv -f \"$tmp\" /data/picket-unifi-guard/egress.json; \
         trap - EXIT; \
         {activate}"
    );
    run_ssh_command(target.ip, alias, auth, known_hosts, &install_cmd, ap_config_json)
        .await
        .context("installing and starting AP guard")?;
    Ok(())
}

/// Fetches (or loads cached) `manifest.json`, `manifest.json.minisig`, and `picket-unifi-guard`
/// and ALWAYS verifies the minisign signature against current `edge.local.release_keys`,
/// `offer.version`, `offer.arch`, `offer.manifest_blake3`, `offer.binary_blake3`, and `offer.size`,
/// returning the verified binary bytes directly without a TOCTOU reopen.
pub(crate) async fn fetch_verified_guard_binary(
    edge: &Edge,
    base_dir: &Path,
    offer: &GuardReleaseOffer,
) -> Result<Vec<u8>> {
    if offer.arch != "aarch64"
        || !picket_api::update::is_release_version(&offer.version)
        || !picket_api::ids::is_object_id(&offer.manifest_blake3)
        || !picket_api::ids::is_object_id(&offer.binary_blake3)
    {
        bail!(
            "unsupported guard release offer ({} {})",
            offer.version,
            offer.arch
        );
    }
    let cache_dir = base_dir.join("bin").join(&offer.manifest_blake3);
    let manifest_path = cache_dir.join("manifest.json");
    let sig_path = cache_dir.join("manifest.json.minisig");
    let bin_path = cache_dir.join(GUARD_BINARY);

    let verify_triplet = |manifest_bytes: &[u8], sig_bytes: &[u8], bin_bytes: &[u8]| -> Result<()> {
        if blake3::hash(manifest_bytes).to_hex().as_str() != offer.manifest_blake3 {
            bail!("guard manifest.json BLAKE3 does not match offer");
        }
        let manifest = GuardManifest::verify(
            manifest_bytes,
            sig_bytes,
            &edge.local.release_keys,
            &offer.version,
            &offer.arch,
        )
        .context("verifying signed guard manifest")?;
        if manifest.blake3() != offer.binary_blake3 || manifest.size() != offer.size {
            bail!("guard manifest binary metadata does not match Core offer");
        }
        if !manifest
            .matches(std::io::Cursor::new(bin_bytes))
            .context("hashing guard binary")?
        {
            bail!("guard binary failed signed BLAKE3/size verification");
        }
        Ok(())
    };

    let cached = blocking(|| {
        let m = fsutil::read_bounded(&manifest_path, picket_release::MAX_MANIFEST).ok()?;
        let s = fsutil::read_bounded(&sig_path, picket_release::MAX_SIGNATURE).ok()?;
        let b = fsutil::read_bounded(&bin_path, picket_release::MAX_BINARY).ok()?;
        verify_triplet(&m, &s, &b).is_ok().then_some(b)
    });
    if let Some(b) = cached {
        return Ok(b);
    }

    let core = edge
        .core
        .load_full()
        .ok_or_else(|| anyhow!("core client not ready to download AP guard release"))?;
    let fetch_bytes = |file: &str, max: u64| {
        let key = keys::guard_release(&offer.version, &offer.arch, file);
        let core = Arc::clone(&core);
        async move {
            match core.get_object(&key, None, max).await? {
                crate::core_client::ObjectReply::Body { bytes, .. } => Ok(bytes),
                crate::core_client::ObjectReply::NotModified => bail!("unexpected 304 for {key}"),
            }
        }
    };
    let manifest_bytes = fetch_bytes("manifest.json", picket_release::MAX_MANIFEST)
        .await
        .context("downloading guard manifest.json")?;
    let sig_bytes = fetch_bytes("manifest.json.minisig", picket_release::MAX_SIGNATURE)
        .await
        .context("downloading guard manifest.json.minisig")?;
    let bin_bytes = fetch_bytes(GUARD_BINARY, picket_release::MAX_BINARY)
        .await
        .context("downloading picket-unifi-guard binary")?;

    verify_triplet(&manifest_bytes, &sig_bytes, &bin_bytes)?;

    tokio::fs::create_dir_all(&cache_dir).await?;
    blocking(|| -> std::io::Result<()> {
        fsutil::atomic_write(&manifest_path, &manifest_bytes, WriteOpts::mode(0o600))?;
        fsutil::atomic_write(&sig_path, &sig_bytes, WriteOpts::mode(0o600))?;
        fsutil::atomic_write(&bin_path, &bin_bytes, WriteOpts::mode(0o600))?;
        prune_old_cached_binaries(&base_dir.join("bin"), &offer.manifest_blake3);
        Ok(())
    })?;
    Ok(bin_bytes.to_vec())
}

fn prune_old_cached_binaries(bin_root: &Path, keep_dir: &str) {
    let Ok(rd) = std::fs::read_dir(bin_root) else {
        return;
    };
    for ent in rd.flatten() {
        if ent.file_name().to_str() != Some(keep_dir) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cleanup of superseded cached guard binary"
            )]
            let _ = std::fs::remove_dir_all(ent.path());
        }
    }
}

struct BackoffEntry {
    failures: u32,
    next_try: Instant,
    last_error: String,
    /// What the failed attempt ran with: an attempt with other inputs ignores this entry.
    inputs: AttemptInputs,
}

/// What a backed-off attempt ran with.
#[derive(Debug, PartialEq, Eq)]
enum AttemptInputs {
    /// The release download every AP's deploy shares.
    Release(GuardReleaseOffer),
    /// One AP's deploy.
    Deploy {
        offer: GuardReleaseOffer,
        device_id: Option<String>,
        ip: Ipv4Addr,
        report_url: String,
        pin_sha256: String,
    },
}

impl AttemptInputs {
    fn deploy(ctx: &ReconcileCtx<'_>, target: &ApGuardTarget, offer: &GuardReleaseOffer) -> Self {
        Self::Deploy {
            offer: offer.clone(),
            device_id: target.device_id.clone(),
            ip: target.ip,
            report_url: ctx.report_url.to_owned(),
            pin_sha256: ctx.pin_sha256.to_owned(),
        }
    }
}

struct ActiveReceiver {
    listen: SocketAddr,
    report_url: String,
    pin_sha256: String,
    certs: Arc<Mutex<CertStore>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for ActiveReceiver {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Resolves the LAN bind address and report URL. When `cfg.listen` is omitted, prefers fresh route
/// detection towards the first eligible AP so gateway LAN renumbering recovers automatically,
/// falling back to `deploy_state.last_listen` only when no target is present or route probing fails.
fn resolve_listen_and_url(
    cfg: &ApGuardConfig,
    deploy_state: &ApDeployStateFile,
    first_target: Option<&ApGuardTarget>,
) -> Result<Option<(SocketAddr, String)>> {
    let listen = if let Some(l) = cfg.listen {
        Some(l)
    } else if let Some(t) = first_target {
        match route_source_ipv4(t.ip) {
            Ok(ip) => Some(SocketAddr::new(IpAddr::V4(ip), DEFAULT_LISTEN_PORT)),
            Err(_) => deploy_state.last_listen,
        }
    } else {
        deploy_state.last_listen
    };
    let Some(listen) = listen else {
        return Ok(None);
    };
    let report_url = if let Some(ref u) = cfg.report_url {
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
    tokio::fs::create_dir_all(rep_dir).await?;
    let (certs, identity) = blocking(|| -> Result<_> {
        let certs = Arc::new(Mutex::new(CertStore::load(base_dir.join(CERTS_FILE))?));
        let host = report_host(&report_url);
        let identity = load_or_create_listener_tls(base_dir, host.as_deref(), Arc::clone(&certs))?;
        Ok((certs, identity))
    })?;
    let pin_sha256 = identity.pin_sha256.clone();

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
        certs: Arc::clone(&certs),
        reports_dir: rep_dir.to_path_buf(),
        accepts: Mutex::new(Bucket::new(REPORT_BURST, REPORT_EVERY)),
        refusals: Mutex::new(Bucket::new(REFUSAL_BURST, REFUSAL_EVERY)),
        on_report: Arc::new(move || {
            // external_health::run rescans and notifies heartbeat_now once the updated report is
            // loaded into the store so the heartbeat carries the new AP status immediately.
            on_report_edge.external_health.wake();
        }),
    });
    let task = tokio::spawn(serve_receiver(listener, identity.tls, recv_state));
    Ok(ActiveReceiver {
        listen,
        report_url,
        pin_sha256,
        certs,
        task,
    })
}

/// Reads the deploy state, reporting and trying again while it can't be read.
async fn load_deploy_state(edge: &Edge, path: &Path) -> ApDeployStateFile {
    loop {
        match ApDeployStateFile::load(path) {
            Ok(s) => return s,
            Err(e) => {
                let err_text = crate::diag::cap_chain(&e);
                tracing::warn!(error = %err_text, "loading AP guard deploy state failed");
                report_receiver_failure(edge, Some(err_text));
                tokio::time::sleep(PERIODIC_RECONCILE).await;
            }
        }
    }
}

/// The receiver's certificates, or without one those it would start with.
fn current_certs(receiver: Option<&ActiveReceiver>, base_dir: &Path) -> Option<Arc<Mutex<CertStore>>> {
    if let Some(r) = receiver {
        return Some(Arc::clone(&r.certs));
    }
    match CertStore::load(base_dir.join(CERTS_FILE)) {
        Ok(t) => Some(Arc::new(Mutex::new(t))),
        Err(e) => {
            tracing::warn!(error = %crate::diag::cap_chain(&e), "loading AP guard certificates failed");
            None
        }
    }
}

/// The targets with a model that the guard was tested on.
fn eligible_targets(desired: &ApGuardDesired) -> Vec<&ApGuardTarget> {
    desired
        .targets
        .iter()
        .flatten()
        .filter(|t| TESTED_AP_GUARD_MODELS.contains(&t.model.as_str()))
        .collect()
}

/// Looks after the access points' guards, and tells the gateway's guard how they are.
pub async fn run(edge: Arc<Edge>, cfg: ApGuardConfig) -> Result<()> {
    tokio::select! {
        ended = reconcile(Arc::clone(&edge), cfg) => ended,
        // On its own, as one deploy can take minutes.
        () = summary::run(&edge) => Ok(()),
    }
}

/// Runs the AP guard LAN HTTPS report receiver and Core-driven SSH deploy/update worker.
/// Stays completely idle (no files created, no ports bound) until `cfg.listen` is configured,
/// persisted AP state exists, or Core targets at least one tested AP model.
async fn reconcile(edge: Arc<Edge>, cfg: ApGuardConfig) -> Result<()> {
    let base_dir = edge.layout.root.join(DIR_NAME);
    let rep_dir = reports_dir(&edge.layout.root);
    let state_path = base_dir.join("state.json");
    let known_hosts = base_dir.join("known_hosts");
    let mut deploy_state = load_deploy_state(&edge, &state_path).await;
    former::report(&edge, &deploy_state);
    let mut backoff: BTreeMap<String, BackoffEntry> = BTreeMap::new();
    let mut former_next = None;
    let mut receiver: Option<ActiveReceiver> = None;

    loop {
        let desired = edge.ap_guard.desired();
        let eligible = eligible_targets(&desired);

        // If the gateway's LAN IP changed (auto-detected listen shifted), rebind cleanly.
        let mut receiver_failed = false;
        let resolved_listen = resolve_listen_and_url(&cfg, &deploy_state, eligible.first().copied());
        match resolved_listen {
            Ok(Some((listen, report_url))) => {
                let need_rebind = receiver
                    .as_ref()
                    .is_none_or(|r| r.listen != listen || r.task.is_finished());
                if need_rebind {
                    receiver = None;
                    match start_receiver(&edge, &base_dir, &rep_dir, listen, report_url.clone()).await {
                        Ok(active) => {
                            if deploy_state.last_listen != Some(listen)
                                || deploy_state.last_report_url.as_deref() != Some(report_url.as_str())
                            {
                                deploy_state.last_listen = Some(listen);
                                deploy_state.last_report_url = Some(report_url);
                                if let Err(e) = blocking(|| deploy_state.save(&state_path)) {
                                    tracing::warn!(
                                        error = %crate::diag::cap_chain(&e),
                                        "saving AP guard listener state failed"
                                    );
                                }
                            }
                            receiver = Some(active);
                            report_receiver_failure(&edge, None);
                        }
                        Err(e) => {
                            receiver_failed = true;
                            let err_text = crate::diag::cap_chain(&e);
                            tracing::warn!(error = %err_text, "AP guard receiver bind failed");
                            report_receiver_failure(&edge, Some(err_text));
                        }
                    }
                }
            }
            // No listener to bind, so no receiver has failed.
            Ok(None) => report_receiver_failure(&edge, None),
            Err(e) => {
                receiver_failed = true;
                let err_text = crate::diag::cap_chain(&e);
                tracing::warn!(error = %err_text, "resolving AP guard listener failed");
                report_receiver_failure(&edge, Some(err_text));
            }
        }

        // Without a receiver nothing can be deployed, but former targets are settled still.
        let certs = current_certs(receiver.as_ref(), &base_dir);
        if let Some(certs) = &certs {
            let mut ctx = ReconcileCtx {
                edge: &edge,
                cfg: &cfg,
                base_dir: &base_dir,
                rep_dir: &rep_dir,
                state_path: &state_path,
                known_hosts: &known_hosts,
                report_url: receiver.as_ref().map_or("", |r| &r.report_url),
                pin_sha256: receiver.as_ref().map_or("", |r| &r.pin_sha256),
                certs,
                deploy_state: &mut deploy_state,
                backoff: &mut backoff,
                former_next: &mut former_next,
            };
            reconcile_once(&mut ctx, &desired, &eligible).await;
        }

        let has_former = deploy_state.by_mac.values().any(|r| r.former.is_some());
        if receiver.is_some() || has_former || !eligible.is_empty() || receiver_failed {
            tokio::select! {
                () = edge.ap_guard.wake.notified() => {}
                () = tokio::time::sleep(PERIODIC_RECONCILE) => {}
            }
        } else {
            edge.ap_guard.wake.notified().await;
        }
    }
}

/// Sets the receiver's `ap_guard_deploy_failed` (keyed `receiver`) to `error`, or clears it. It has
/// a source of its own: [`reconcile_once`] runs only with a receiver and with a target list, and its
/// per-AP findings must outlive a receiver failure and recovery.
fn report_receiver_failure(edge: &Edge, error: Option<String>) {
    let current = match error {
        Some(e) => vec![(
            AP_GUARD_DEPLOY_FAILED.to_owned(),
            Some(RECEIVER_KEY.to_owned()),
            Some(serde_json::json!({ "error": e })),
        )],
        None => Vec::new(),
    };
    edge.conditions
        .sync_kinds(Source::ApGuardReceiver, &[AP_GUARD_DEPLOY_FAILED], &current);
}

fn prune_removed_reports(rep_dir: &Path, active_reports: &BTreeSet<String>) {
    let Ok(rd) = std::fs::read_dir(rep_dir) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.extension().and_then(std::ffi::OsStr::to_str) != Some("json") {
            continue;
        }
        let Some(stem) = p.file_stem().and_then(std::ffi::OsStr::to_str) else {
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

struct ReconcileCtx<'a> {
    edge: &'a Edge,
    cfg: &'a ApGuardConfig,
    base_dir: &'a Path,
    rep_dir: &'a Path,
    state_path: &'a Path,
    known_hosts: &'a Path,
    /// Empty without a receiver.
    report_url: &'a str,
    pin_sha256: &'a str,
    certs: &'a Arc<Mutex<CertStore>>,
    deploy_state: &'a mut ApDeployStateFile,
    backoff: &'a mut BTreeMap<String, BackoffEntry>,
    /// When the former targets are tried next; `None`: now.
    former_next: &'a mut Option<Instant>,
}

type FailedCondition = (String, Option<String>, Option<serde_json::Value>);

/// The entry `key` holds for an attempt with `inputs`. One left by an attempt with other inputs (an
/// older release offer; the AP under another device id or address; another report URL or pin)
/// counts as none, so its delay, failure count and error don't carry over.
fn retry_backoff<'b>(
    backoff: &'b BTreeMap<String, BackoffEntry>,
    key: &str,
    inputs: &AttemptInputs,
) -> Option<&'b BackoffEntry> {
    backoff.get(key).filter(|b| b.inputs == *inputs)
}

fn compute_retry_backoff(prev_failures: u32) -> (u32, Instant) {
    let failures = prev_failures.saturating_add(1);
    let wait = INITIAL_RETRY_BACKOFF
        .saturating_mul(1_u32.checked_shl(failures.saturating_sub(1).min(6)).unwrap_or(64))
        .min(MAX_RETRY_BACKOFF);
    (failures, Instant::now() + wait)
}

/// Drops what the edge holds for APs Core no longer names, but for the record that they had the
/// guard ([`former`]).
async fn prune_former_targets(ctx: &mut ReconcileCtx<'_>, targets: &[ApGuardTarget]) {
    let active_macs: BTreeSet<&str> = targets.iter().map(|t| t.mac.as_str()).collect();
    // Written before anything is dropped, so no failure or restart in between loses an AP.
    if let Err(e) = blocking(|| former::mark(ctx, targets)) {
        tracing::warn!(error = %crate::diag::cap_chain(&e), "recording former AP guard targets failed");
        return;
    }
    ctx.backoff
        .retain(|k, _| k == RELEASE_KEY || active_macs.contains(k.as_str()));

    // Nor is a report from before a factory reset one of the guard that it is to get.
    let active_reports: BTreeSet<String> = {
        let certs = ctx
            .certs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        targets
            .iter()
            .filter(|t| !certs.adopted_again(t))
            .map(|t| ap_guard_report_name(&t.mac))
            .collect()
    };
    prune_removed_reports(ctx.rep_dir, &active_reports);
    let known: BTreeSet<&str> = ctx
        .deploy_state
        .by_mac
        .keys()
        .map(String::as_str)
        .chain(active_macs.iter().copied())
        .collect();
    blocking(|| prune_known_hosts(ctx.known_hosts, &known));
    if let Err(e) = blocking(|| {
        ctx.certs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain_macs(&active_macs)
    }) {
        tracing::warn!(error = %crate::diag::cap_chain(&e), "revoking removed AP guard certificates failed");
    }
    let had_stale = ctx
        .edge
        .state
        .get()
        .applied
        .ap_guard
        .keys()
        .any(|m| !active_macs.contains(m.as_str()));
    if had_stale {
        let keep: BTreeSet<String> = active_macs.iter().map(|m| (*m).to_owned()).collect();
        if let Err(e) = ctx
            .edge
            .state
            .update_async(move |s| {
                s.applied.ap_guard.retain(|m, _| keep.contains(m));
            })
            .await
        {
            tracing::warn!(error = %crate::diag::cap_chain(&e), "pruning applied.ap_guard failed");
        }
        ctx.edge.external_health.wake();
    }
}

async fn handle_steady_ap(
    ctx: &mut ReconcileCtx<'_>,
    target: &ApGuardTarget,
    offer: &GuardReleaseOffer,
    prev: Option<ApDeployRecord>,
    health: Option<&ExternalHealthEntry>,
    now_unix: i64,
    failed_conditions: &mut Vec<FailedCondition>,
) {
    ctx.backoff.remove(&target.mac);
    let target_version = offer.version.as_str();
    let failures_before = failed_conditions.len();
    if let Some(ref rec) = prev
        && health.is_none()
        && !rec.report_dropped
        && now_unix.saturating_sub(rec.deployed_at_unix) >= MISSING_REPORT_GRACE_SECS
    {
        failed_conditions.push((
            AP_GUARD_DEPLOY_FAILED.to_owned(),
            Some(target.mac.clone()),
            Some(serde_json::json!({
                "name": target.name,
                "model": target.model,
                "version": target_version,
                "error": format!(
                    "AP guard deployed but no health report received within {MISSING_REPORT_GRACE_SECS}s"
                ),
            })),
        ));
    }
    if let Some(ref rec) = prev
        && let Some(reported) = reports_other_version(rec, health, target_version)
    {
        failed_conditions.push((
            AP_GUARD_DEPLOY_FAILED.to_owned(),
            Some(target.mac.clone()),
            Some(serde_json::json!({
                "name": target.name,
                "model": target.model,
                "version": target_version,
                "error": format!(
                    "AP guard {target_version} was deployed but reports {reported}; \
                     deploying the same binary again can't change that"
                ),
            })),
        ));
    }
    // The deploy `prev` records stands, so it is what `applied` reports: also over a `Failed` left
    // by a later attempt that failed before changing the AP (no active controller yet, say).
    // Not while this AP has a failure of its own, or for a record of another release.
    let Some(rec) = prev else {
        return;
    };
    if failed_conditions.len() != failures_before
        || rec.version != target_version
        || rec.blake3 != offer.binary_blake3
    {
        return;
    }
    let reported = ctx
        .edge
        .state
        .get()
        .applied
        .ap_guard
        .get(&target.mac)
        .is_some_and(|r| {
            r.state == ApGuardDeployState::Deployed
                && r.version == rec.version
                && r.blake3 == rec.blake3
                && r.error.is_none()
        });
    if !reported {
        let mac = target.mac.clone();
        let restored = ApGuardResult {
            state: ApGuardDeployState::Deployed,
            version: rec.version,
            blake3: rec.blake3,
            at: Timestamp::from_second(rec.deployed_at_unix).unwrap_or_else(|_| Timestamp::now()),
            error: None,
        };
        if let Err(e) = ctx
            .edge
            .state
            .update_async(move |s| {
                s.applied.ap_guard.insert(mac, restored);
            })
            .await
        {
            tracing::warn!(error = %crate::diag::cap_chain(&e), "restoring applied.ap_guard failed");
        } else {
            ctx.edge.heartbeat_now.notify_one();
        }
    }
}

async fn ensure_guard_binary_cached<'a>(
    ctx: &mut ReconcileCtx<'_>,
    offer: &GuardReleaseOffer,
    cache: &'a mut Option<Result<Vec<u8>, String>>,
    now_mono: Instant,
) -> Option<&'a [u8]> {
    if cache.is_none() {
        let inputs = AttemptInputs::Release(offer.clone());
        if let Some(b) = retry_backoff(ctx.backoff, RELEASE_KEY, &inputs)
            && now_mono < b.next_try
        {
            *cache = Some(Err(b.last_error.clone()));
        } else {
            match fetch_verified_guard_binary(ctx.edge, ctx.base_dir, offer).await {
                Ok(bytes) => {
                    ctx.backoff.remove(RELEASE_KEY);
                    *cache = Some(Ok(bytes));
                }
                Err(e) => {
                    let err_text = crate::diag::cap_chain(&e);
                    tracing::warn!(error = %err_text, "AP guard binary download/verify failed");
                    let prev = retry_backoff(ctx.backoff, RELEASE_KEY, &inputs);
                    let (failures, next_try) = compute_retry_backoff(prev.map_or(0, |b| b.failures));
                    ctx.backoff.insert(
                        RELEASE_KEY.to_owned(),
                        BackoffEntry {
                            failures,
                            next_try,
                            last_error: err_text.clone(),
                            inputs,
                        },
                    );
                    *cache = Some(Err(err_text));
                }
            }
        }
    }
    cache.as_ref()?.as_deref().ok()
}

async fn execute_ap_deploy(
    ctx: &ReconcileCtx<'_>,
    target: &ApGuardTarget,
    report_name: &str,
    binary_bytes: &[u8],
    ssh_auth: &SshAuth,
) -> Result<()> {
    let alias = host_key_alias(&target.mac, target.device_id.as_deref());
    let live_dev = verify_live_authority_and_device(ctx.edge, target).await?;
    ensure_verified_host_key(ctx.edge, target, &live_dev, ctx.known_hosts, &alias).await?;
    let cert = blocking(|| {
        ctx.certs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .ensure(&target.mac, target.device_id.as_deref(), report_name)
    })?;
    let cfg_json = render_ap_guard_config(ctx.report_url, report_name, ctx.pin_sha256);
    let cfg_bytes = serde_json::to_vec_pretty(&cfg_json)?;
    deploy_ap_over_ssh(
        target,
        &alias,
        binary_bytes,
        &cfg_bytes,
        &cert,
        ssh_auth,
        ctx.known_hosts,
    )
    .await
}

async fn record_ap_deploy_outcome(
    ctx: &mut ReconcileCtx<'_>,
    target: &ApGuardTarget,
    offer: &GuardReleaseOffer,
    started: Timestamp,
    outcome: Result<()>,
    failed_conditions: &mut Vec<FailedCondition>,
) {
    let now_ts = Timestamp::now();
    match outcome {
        Ok(()) => {
            tracing::info!(
                mac = %target.mac,
                model = %target.model,
                version = %offer.version,
                "deployed AP picket-unifi-guard"
            );
            ctx.backoff.remove(&target.mac);
            ctx.deploy_state.by_mac.insert(
                target.mac.clone(),
                ApDeployRecord {
                    device_id: target.device_id.clone(),
                    version: offer.version.clone(),
                    blake3: offer.binary_blake3.clone(),
                    report_url: ctx.report_url.to_owned(),
                    pin_sha256: ctx.pin_sha256.to_owned(),
                    deployed_at_unix: started.as_second(),
                    name: target.name.clone(),
                    report_dropped: false,
                    former: None,
                },
            );
            if let Err(e) = blocking(|| ctx.deploy_state.save(ctx.state_path)) {
                tracing::warn!(error = %crate::diag::cap_chain(&e), "saving AP guard deploy state failed");
            }
            let mac = target.mac.clone();
            let res = ApGuardResult {
                state: ApGuardDeployState::Deployed,
                version: offer.version.clone(),
                blake3: offer.binary_blake3.clone(),
                at: now_ts,
                error: None,
            };
            if let Err(e) = ctx
                .edge
                .state
                .update_async(move |s| {
                    s.applied.ap_guard.insert(mac, res);
                })
                .await
            {
                tracing::warn!(error = %crate::diag::cap_chain(&e), "saving applied.ap_guard failed");
            }
            ctx.edge.external_health.wake();
            ctx.edge.heartbeat_now.notify_one();
        }
        Err(e) => {
            let err_text = crate::diag::cap_chain(&e);
            tracing::warn!(
                mac = %target.mac,
                model = %target.model,
                error = %err_text,
                "AP picket-unifi-guard deploy/update failed"
            );
            let inputs = AttemptInputs::deploy(ctx, target, offer);
            let prev = retry_backoff(ctx.backoff, &target.mac, &inputs);
            let (failures, next_try) = compute_retry_backoff(prev.map_or(0, |b| b.failures));
            ctx.backoff.insert(
                target.mac.clone(),
                BackoffEntry {
                    failures,
                    next_try,
                    last_error: err_text.clone(),
                    inputs,
                },
            );
            failed_conditions.push((
                AP_GUARD_DEPLOY_FAILED.to_owned(),
                Some(target.mac.clone()),
                Some(serde_json::json!({
                    "name": target.name,
                    "model": target.model,
                    "version": offer.version,
                    "error": err_text,
                    "failures": failures,
                })),
            ));
            let mac = target.mac.clone();
            let res = ApGuardResult {
                state: ApGuardDeployState::Failed,
                version: offer.version.clone(),
                blake3: offer.binary_blake3.clone(),
                at: now_ts,
                error: Some(err_text),
            };
            if let Err(e) = ctx
                .edge
                .state
                .update_async(move |s| {
                    s.applied.ap_guard.insert(mac, res);
                })
                .await
            {
                tracing::warn!(error = %crate::diag::cap_chain(&e), "saving applied.ap_guard failed");
            }
            ctx.edge.heartbeat_now.notify_one();
        }
    }
}

fn target_still_authorized(edge: &Edge, target: &ApGuardTarget, offer: &GuardReleaseOffer) -> bool {
    let latest = edge.ap_guard.desired();
    latest.guard_release.as_ref() == Some(offer)
        && latest.targets.as_deref().is_some_and(|list| {
            list.iter().any(|t| {
                t.connected && t.mac == target.mac && t.device_id == target.device_id && t.ip == target.ip
            })
        })
}

/// Whether the active config names the UniFi controller every deploy checks its authority and
/// the AP against ([`verify_live_authority_and_device`]).
fn controller_configured(edge: &Edge) -> bool {
    edge.active()
        .config
        .as_ref()
        .is_some_and(|d| d.unifi.controller.is_some())
}

async fn reconcile_once(ctx: &mut ReconcileCtx<'_>, desired: &ApGuardDesired, eligible: &[&ApGuardTarget]) {
    // When Core has not supplied an authoritative AP target list (controller refused, snapshot
    // expired, or release-only withdrawal), pause SSH deploys WITHOUT pruning existing host-key
    // pins, certificates, deploy records, or health reports.
    let Some(targets) = desired.targets.as_deref() else {
        return;
    };

    prune_former_targets(ctx, targets).await;
    former::retire(ctx).await;
    if ctx.report_url.is_empty() {
        return;
    }

    let Some(offer) = desired.guard_release.as_ref().filter(|_| !eligible.is_empty()) else {
        ctx.edge
            .conditions
            .sync_kinds(Source::ApGuard, &[AP_GUARD_DEPLOY_FAILED], &[]);
        return;
    };

    let mut failed_conditions = Vec::new();
    let mut binary_bytes_cache: Option<Result<Vec<u8>, String>> = None;
    let mut ssh_auth_cache: Option<Result<SshAuth, String>> = None;

    for target in eligible {
        if !target.connected || !target_still_authorized(ctx.edge, target, offer) {
            continue;
        }

        let report_name = ap_guard_report_name(&target.mac);
        let health = ctx.edge.external_health.get(&report_name);
        let prev = ctx.deploy_state.by_mac.get(&target.mac).cloned();
        let has_cert = ctx
            .certs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .has_cert(&target.mac, target.device_id.as_deref(), &report_name);
        let now_unix = Timestamp::now().as_second();

        if !needs_deploy(
            target,
            &offer.version,
            &offer.binary_blake3,
            ctx.report_url,
            ctx.pin_sha256,
            has_cert,
            prev.as_ref(),
            health.as_ref(),
            now_unix,
        ) {
            handle_steady_ap(
                ctx,
                target,
                offer,
                prev,
                health.as_ref(),
                now_unix,
                &mut failed_conditions,
            )
            .await;
            continue;
        }

        // Core can name targets before the edge activates the config that names their controller
        // (stored config activation deferred at startup, a fresh edge). A deploy now could only
        // fail, so wait for that config without raising a failure, backing off or recording one:
        // activating it wakes this worker ([`Edge::publish_active`]).
        if !controller_configured(ctx.edge) {
            continue;
        }

        let now_mono = Instant::now();
        let inputs = AttemptInputs::deploy(ctx, target, offer);
        if let Some(b) = retry_backoff(ctx.backoff, &target.mac, &inputs)
            && now_mono < b.next_try
        {
            failed_conditions.push((
                AP_GUARD_DEPLOY_FAILED.to_owned(),
                Some(target.mac.clone()),
                Some(serde_json::json!({
                    "name": target.name,
                    "model": target.model,
                    "version": offer.version,
                    "error": b.last_error,
                    "failures": b.failures,
                })),
            ));
            continue;
        }

        // Without the release this AP can't be deployed to, but the APs after it still need their
        // own state looked at.
        let Some(binary_bytes) =
            ensure_guard_binary_cached(ctx, offer, &mut binary_bytes_cache, now_mono).await
        else {
            continue;
        };

        if ssh_auth_cache.is_none() {
            ssh_auth_cache = Some(
                ssh_auth(ctx.cfg, fetch_controller_mgmt(ctx.edge))
                    .await
                    .map_err(|e| crate::diag::cap_chain(&e)),
            );
        }
        let started = Timestamp::now();
        let outcome = match ssh_auth_cache.as_ref() {
            Some(Ok(ssh_auth)) => execute_ap_deploy(ctx, target, &report_name, binary_bytes, ssh_auth).await,
            Some(Err(msg)) => Err(anyhow!("{msg}")),
            None => Err(anyhow!("SSH credentials unavailable")),
        };
        record_ap_deploy_outcome(ctx, target, offer, started, outcome, &mut failed_conditions).await;
    }

    if let Some(Err(err_text)) = &binary_bytes_cache {
        failed_conditions.push((
            AP_GUARD_DEPLOY_FAILED.to_owned(),
            Some(RELEASE_KEY.to_owned()),
            Some(serde_json::json!({
                "version": offer.version,
                "error": err_text,
            })),
        ));
    }

    ctx.edge
        .conditions
        .sync_kinds(Source::ApGuard, &[AP_GUARD_DEPLOY_FAILED], &failed_conditions);
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(super) fn sample_target(device_id: Option<&str>) -> ApGuardTarget {
        ApGuardTarget {
            mac: "02:00:00:00:00:01".to_owned(),
            device_id: device_id.map(str::to_owned),
            name: "Office AP".to_owned(),
            model: "UX".to_owned(),
            ip: Ipv4Addr::new(192, 0, 2, 53),
            connected: true,
        }
    }

    /// A file that isn't there holds nothing yet. One that can't be read may hold keys, and isn't taken for
    /// an empty one.
    #[test]
    fn only_a_missing_file_starts_empty() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing");
        assert!(CertStore::load(missing.clone()).unwrap().by_mac.is_empty());
        assert!(ApDeployStateFile::load(&missing).is_ok());
        // A directory in its place opens, but is refused as no regular file.
        assert!(CertStore::load(dir.path().to_owned()).is_err());
        assert!(ApDeployStateFile::load(dir.path()).is_err());
    }

    #[test]
    fn needs_deploy_handles_initial_update_reset_cooldown_and_missing_report() {
        let target = sample_target(Some("dev-1"));
        let pin = "ab".repeat(32);
        let url = "https://192.0.2.1:8449/ap-guard/report";
        let hash = "11".repeat(32);

        // Initial deploy required when no prior record exists.
        assert!(needs_deploy(
            &target, "0.1.0", &hash, url, &pin, true, None, None, 1000
        ));

        let rec = ApDeployRecord {
            device_id: Some("dev-1".to_owned()),
            version: "0.1.0".to_owned(),
            blake3: hash.clone(),
            report_url: url.to_owned(),
            pin_sha256: pin.clone(),
            deployed_at_unix: 1000,
            ..Default::default()
        };
        let ok_health = ExternalHealthEntry {
            name: ap_guard_report_name(&target.mac),
            status: ExternalHealthStatus::Ok,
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
            true,
            Some(&rec),
            Some(&ok_health),
            5000,
        ));
        // Dated ahead while the clock was, and no report: no wait of days. A small step back
        // right after a deploy is no reason to repeat it.
        for (now, redeploy) in [(1000 - 2 * 86_400, true), (1000 - 30, false)] {
            let due = needs_deploy(&target, "0.1.0", &hash, url, &pin, true, Some(&rec), None, now);
            assert_eq!(due, redeploy, "{now}");
        }
        // Missing certificate triggers immediate redeploy regardless of cooldown.
        assert!(needs_deploy(
            &target,
            "0.1.0",
            &hash,
            url,
            &pin,
            false,
            Some(&rec),
            Some(&ok_health),
            1005,
        ));
        // So does a new certificate of the receiver: the access point would refuse it.
        let new = "cd".repeat(32);
        let health = Some(&ok_health);
        assert!(needs_deploy(
            &target,
            "0.1.0",
            &hash,
            url,
            &new,
            true,
            Some(&rec),
            health,
            1005
        ));
        // Version/hash bump triggers immediate update.
        assert!(needs_deploy(
            &target,
            "0.2.0",
            &"22".repeat(32),
            url,
            &pin,
            true,
            Some(&rec),
            Some(&ok_health),
            1010,
        ));
        // Factory reset + re-adoption assigns a new device_id -> triggers immediate re-deploy.
        let reset_target = sample_target(Some("dev-2"));
        assert!(needs_deploy(
            &reset_target,
            "0.1.0",
            &hash,
            url,
            &pin,
            true,
            Some(&rec),
            Some(&ok_health),
            1010,
        ));
        // Stale AP health is suppressed during cooldown (no 60s loop), then triggers repair.
        let stale_health = ExternalHealthEntry {
            status: ExternalHealthStatus::Stale,
            ..ok_health
        };
        assert!(!needs_deploy(
            &target,
            "0.1.0",
            &hash,
            url,
            &pin,
            true,
            Some(&rec),
            Some(&stale_health),
            1000 + 60,
        ));
        assert!(needs_deploy(
            &target,
            "0.1.0",
            &hash,
            url,
            &pin,
            true,
            Some(&rec),
            Some(&stale_health),
            1000 + HEALTH_REDEPLOY_COOLDOWN_SECS,
        ));
        // Missing report is suppressed during cooldown, then triggers repair once cooldown passes.
        assert!(!needs_deploy(
            &target,
            "0.1.0",
            &hash,
            url,
            &pin,
            true,
            Some(&rec),
            None,
            1000 + 60,
        ));
        assert!(needs_deploy(
            &target,
            "0.1.0",
            &hash,
            url,
            &pin,
            true,
            Some(&rec),
            None,
            1000 + HEALTH_REDEPLOY_COOLDOWN_SECS,
        ));
    }

    #[test]
    fn a_deployed_binary_reporting_another_version_is_a_failure_not_a_redeploy() {
        let target = sample_target(Some("dev-1"));
        let pin = "ab".repeat(32);
        let url = "https://192.0.2.1:8449/ap-guard/report";
        let hash = "11".repeat(32);
        let rec = ApDeployRecord {
            device_id: Some("dev-1".to_owned()),
            version: "0.1.1".to_owned(),
            blake3: hash.clone(),
            report_url: url.to_owned(),
            pin_sha256: pin.clone(),
            deployed_at_unix: 1000,
            ..Default::default()
        };
        let after_cooldown = 1000 + HEALTH_REDEPLOY_COOLDOWN_SECS;
        let decide = |health: &ExternalHealthEntry| {
            needs_deploy(
                &target,
                "0.1.1",
                &hash,
                url,
                &pin,
                true,
                Some(&rec),
                Some(health),
                after_cooldown,
            )
        };

        // The binary deployed at 1000 reports 0.1.0 at 1000 and later: deploying it again can't
        // change that, so no redeploy and a deploy failure instead.
        let fresh = ExternalHealthEntry {
            name: ap_guard_report_name(&target.mac),
            status: ExternalHealthStatus::Ok,
            version: Some("0.1.0".to_owned()),
            summary: None,
            checked_at_unix: 1000,
            max_age_secs: Some(1800),
        };
        assert!(!decide(&fresh));
        assert_eq!(reports_other_version(&rec, Some(&fresh), "0.1.1"), Some("0.1.0"));
        let failed = ExternalHealthEntry {
            status: ExternalHealthStatus::Failed,
            version: None,
            ..fresh.clone()
        };
        assert!(!decide(&failed));
        assert_eq!(
            reports_other_version(&rec, Some(&failed), "0.1.1"),
            Some("no version")
        );

        // The right version, or a report from before the deploy: no failure. The old binary's
        // report, still there after the cooldown, means the new one never reported: redeploy.
        let matching = ExternalHealthEntry {
            version: Some("0.1.1".to_owned()),
            ..fresh.clone()
        };
        assert!(!decide(&matching));
        assert_eq!(reports_other_version(&rec, Some(&matching), "0.1.1"), None);
        let before = ExternalHealthEntry {
            checked_at_unix: 999,
            ..fresh.clone()
        };
        assert!(decide(&before));
        assert_eq!(reports_other_version(&rec, Some(&before), "0.1.1"), None);

        // A stale report is no evidence of the version: redeploy after the cooldown, as before.
        let stale = ExternalHealthEntry {
            status: ExternalHealthStatus::Stale,
            ..fresh
        };
        assert!(decide(&stale));
        assert_eq!(reports_other_version(&rec, Some(&stale), "0.1.1"), None);
        assert_eq!(reports_other_version(&rec, None, "0.1.1"), None);
    }

    /// Runs the deploy's files-unit restart, then a marker, under `sh -e` with stand-ins for
    /// `systemctl` and `journalctl` that keep the unit's state in a file, as systemd does: a
    /// restart runs the unit again whatever its state, failed included.
    fn restart_files_unit(dir: &Path, start_ok: bool, invocation: &str) -> std::process::Output {
        let state = dir.join("state");
        std::fs::write(&state, "failed\n").unwrap();
        let systemctl = format!(
            "#!/bin/sh\n\
             case \"$1\" in\n\
             restart) if [ \"$START_OK\" = 1 ]; then echo active > {state}; exit 0; fi\n\
               echo failed > {state}\n\
               echo \"Job for $2 failed because the control process exited with error code.\" >&2\n\
               echo 'See \"systemctl status\" for details.' >&2; exit 1 ;;\n\
             show) echo \"$INVOCATION\" ;;\n\
             esac\n",
            state = state.display()
        );
        let journalctl = "#!/bin/sh\n\
             for a; do [ \"$a\" = \"_SYSTEMD_INVOCATION_ID=$INVOCATION\" ] && echo 'ERROR: binary missing'; done\n\
             exit 0\n";
        for (name, body) in [("systemctl", systemctl.as_str()), ("journalctl", journalctl)] {
            let path = dir.join(name);
            std::fs::write(&path, body).unwrap();
            std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        }
        std::process::Command::new("sh")
            .args(["-ec", &format!("{RESTART_FILES_UNIT}; echo deploy continues")])
            .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
            .env("START_OK", if start_ok { "1" } else { "0" })
            .env("INVOCATION", invocation)
            .output()
            .unwrap()
    }

    #[test]
    fn deploy_restarts_a_failed_files_unit_and_fails_when_it_fails_again() {
        let dir = tempfile::tempdir().unwrap();
        let state = || std::fs::read_to_string(dir.path().join("state")).unwrap();

        // A unit failed at an earlier boot: the restart makes it active and the deploy goes on.
        let out = restart_files_unit(dir.path(), true, "inv-2");
        assert!(out.status.success(), "{out:?}");
        assert_eq!(String::from_utf8_lossy(&out.stdout), "deploy continues\n");
        assert_eq!(state(), "active\n");

        // It fails again: the deploy stops with systemctl's reason and what that run logged.
        let out = restart_files_unit(dir.path(), false, "inv-2");
        assert!(!out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout), "");
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            err,
            "picket-unifi-guard-files.service failed: Job for picket-unifi-guard-files.service \
             failed because the control process exited with error code.\nERROR: binary missing\n"
        );
        assert_eq!(state(), "failed\n");

        // No invocation to read: only systemctl's reason.
        let out = restart_files_unit(dir.path(), false, "");
        assert!(!out.status.success());
        assert!(!String::from_utf8_lossy(&out.stderr).contains("ERROR"), "{out:?}");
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

    /// The receiver takes `burst` reports at once, then one every `every`.
    #[test]
    fn reports_are_limited_to_a_burst_and_a_rate() {
        let mut b = Bucket::new(2, Duration::from_secs(10));
        let start = b.at;
        let mut take = |s: u64| b.take(start + Duration::from_secs(s));
        assert_eq!([take(0), take(0), take(0)], [true, true, false]);
        assert_eq!([take(9), take(10), take(10)], [false, true, false]);
        // Never more than the burst, however long it was quiet.
        assert_eq!([take(500), take(500), take(500)], [true, true, false]);
    }

    /// The URL goes into every AP's config: only the report path over HTTPS, and nothing secret.
    #[test]
    fn the_report_url_is_https_to_the_report_path_and_nothing_else() {
        let check = |url: String| {
            ApGuardConfig {
                report_url: Some(url),
                ..ApGuardConfig::default()
            }
            .validate()
            .is_ok()
        };
        let good = format!("https://gw.example:8449{REPORT_PATH}");
        assert!(check(good.clone()));
        for bad in [
            format!("http://gw.example{REPORT_PATH}"),
            format!("https://user@gw.example{REPORT_PATH}"),
            format!("https://:password@gw.example{REPORT_PATH}"),
            format!("{good}?q=1"),
            format!("{good}#f"),
            "https://gw.example/other".to_owned(),
        ] {
            assert!(!check(bad.clone()), "{bad}");
        }
    }

    #[test]
    fn ssh_user_validation_and_placeholder_fingerprint_detection() {
        assert!(validate_ssh_user("admin", "test").is_ok());
        assert!(validate_ssh_user("ubnt_1.a-b", "test").is_ok());
        assert!(validate_ssh_user("-oProxyCommand=true", "test").is_err());
        assert!(validate_ssh_user("", "test").is_err());
        assert!(validate_ssh_user("root;id", "test").is_err());
        assert!(validate_ssh_user(&"u".repeat(64), "test").is_ok());
        assert!(validate_ssh_user(&"u".repeat(65), "test").is_err());

        assert!(is_placeholder_hostkey_fingerprint(
            "ba:d0:ba:d0:ba:d0:ba:d0:ba:d0:ba:d0:ba:d0:ba:d0"
        ));
        assert!(!is_placeholder_hostkey_fingerprint(
            "11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00"
        ));
        assert!(fingerprint_matches(
            "11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00",
            &["MD5:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00".to_owned()]
        ));
        // SHA256 base64 fingerprints must be compared case-sensitively.
        assert!(fingerprint_matches(
            "SHA256:AbCdEf123456",
            &["SHA256:AbCdEf123456".to_owned()]
        ));
        assert!(!fingerprint_matches(
            "SHA256:AbCdEf123456",
            &["SHA256:abcdef123456".to_owned()]
        ));
    }

    #[test]
    fn scanned_host_keys_are_read_from_the_lines_that_hold_one() {
        let out = "# 192.0.2.7:22 SSH-2.0-dropbear\n\
                   192.0.2.7 ssh-ed25519 AAAAed\n\
                   \n  \n\
                   192.0.2.7\n\
                   192.0.2.7 ssh-rsa\n\
                   \t192.0.2.7\tssh-rsa  AAAArsa a comment\r\n\
                   \x20 #192.0.2.7 ssh-rsa AAAAno";
        assert_eq!(scanned_keys(out), ["ssh-ed25519 AAAAed", "ssh-rsa AAAArsa"]);
        for none in ["", "\n", "# only a comment\n", "192.0.2.7 ssh-rsa\n"] {
            assert_eq!(scanned_keys(none), Vec::<String>::new(), "{none:?}");
        }
    }

    /// With a real fingerprint from the controller only the key that has it is pinned. Without one, or with
    /// UniFi's placeholder, all scanned keys are: trusting the first contact is on purpose.
    #[test]
    fn the_keys_to_pin_follow_the_controllers_fingerprint() {
        const MD5: &str = "11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00";
        const OTHER: &str = "00:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00";
        let keys = ["ssh-ed25519 AAAAed", "ssh-rsa AAAArsa"]
            .map(str::to_owned)
            .to_vec();
        let own = |md5: &str, sha256: &str| vec![format!("MD5:{md5}"), format!("SHA256:{sha256}")];
        let fingerprints = [own(OTHER, "EdEd"), own(MD5, "RsaRsa")];
        let pinned = |given: Option<&str>| {
            let wanted = controller_fingerprint(given);
            keys_to_pin(keys.clone(), &fingerprints, wanted)
        };
        let placeholder = "ba:d0:ba:d0:ba:d0:ba:d0:ba:d0:ba:d0:ba:d0:ba:d0";
        for none in [
            None,
            Some(""),
            Some("  "),
            Some(placeholder),
            Some("BAD0BAD0BAD0BAD0BAD0BAD0BAD0BAD0"),
        ] {
            assert_eq!(pinned(none), keys, "{none:?}");
        }
        // Their own fingerprints aren't read then.
        assert_eq!(keys_to_pin(keys.clone(), &[], None), keys);
        let md5 = format!("MD5:{MD5}");
        for rsa in [
            MD5,
            &md5,
            &MD5.to_uppercase(),
            "SHA256:RsaRsa",
            "SHA256:RsaRsa=",
            "RsaRsa",
        ] {
            assert_eq!(pinned(Some(rsa)), keys[1..], "{rsa}");
        }
        assert_eq!(pinned(Some("SHA256:EdEd")), keys[..1]);
        for other in [
            "22:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00",
            "SHA256:rsarsa",
            "SHA256:",
            "x",
        ] {
            assert_eq!(pinned(Some(other)), Vec::<String>::new(), "{other}");
        }
        // A key whose fingerprints couldn't be told is never pinned against one.
        assert_eq!(
            keys_to_pin(keys.clone(), &[vec![], vec![]], Some(MD5)),
            Vec::<String>::new()
        );
    }

    #[test]
    fn host_key_alias_pinning_rotation_and_pruning_and_certificate_lifecycle() {
        let tmp = tempfile::tempdir().unwrap();
        let listener = || load_or_create_listener_tls(tmp.path(), Some("192.0.2.1"), Arc::default()).unwrap();
        let (first, second) = (listener(), listener());
        assert_eq!(first.pin_sha256.len(), 64);
        assert_eq!(first.pin_sha256, second.pin_sha256);

        let kh = tmp.path().join("known_hosts");
        let alias1 = host_key_alias("02:00:00:00:00:01", Some("dev1"));
        let alias2 = host_key_alias("02:00:00:00:00:01", Some("dev2"));
        let other = host_key_alias("02:00:00:00:00:02", Some("dev9"));
        upsert_known_host_alias(
            &kh,
            "02:00:00:00:00:01",
            &alias1,
            &["ssh-ed25519 AAAA1".to_owned()],
        )
        .unwrap();
        upsert_known_host_alias(
            &kh,
            "02:00:00:00:00:02",
            &other,
            &["ssh-ed25519 AAAA9".to_owned()],
        )
        .unwrap();
        assert!(known_hosts_has_alias(&kh, &alias1).unwrap());

        // Factory reset rotates alias for MAC 01 without touching MAC 02.
        upsert_known_host_alias(
            &kh,
            "02:00:00:00:00:01",
            &alias2,
            &["ssh-ed25519 AAAA2".to_owned()],
        )
        .unwrap();
        assert!(!known_hosts_has_alias(&kh, &alias1).unwrap());
        assert!(known_hosts_has_alias(&kh, &alias2).unwrap());
        assert!(known_hosts_has_alias(&kh, &other).unwrap());

        // Pruning removed MACs drops MAC 02.
        prune_known_hosts(&kh, &BTreeSet::from(["02:00:00:00:00:01"]));
        assert!(known_hosts_has_alias(&kh, &alias2).unwrap());
        assert!(!known_hosts_has_alias(&kh, &other).unwrap());

        // A failed read is no missing file: neither the pinned certificate nor a pinned host key is replaced.
        let mode = |name: &str, mode| {
            std::fs::set_permissions(
                tmp.path().join(name),
                std::os::unix::fs::PermissionsExt::from_mode(mode),
            )
            .unwrap();
        };
        for (name, before) in [("listener.crt", 0o644), ("listener.key", 0o600)] {
            mode(name, 0o000);
            assert!(load_or_create_listener_tls(tmp.path(), Some("192.0.2.1"), Arc::default()).is_err());
            mode(name, before);
            assert_eq!(listener().pin_sha256, first.pin_sha256, "{name}");
        }
        // Damaged, or not made for each other: a new pair, which is kept, and a new pin.
        let other = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
        let mut pin = first.pin_sha256;
        for (name, damaged) in [
            ("listener.crt", String::new()),
            (
                "listener.crt",
                "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".to_owned(),
            ),
            ("listener.crt", other.cert.pem()),
            ("listener.key", "-----BEGIN PRIVATE KEY-----\n".to_owned()),
            ("listener.key", other.signing_key.serialize_pem()),
        ] {
            std::fs::write(tmp.path().join(name), &damaged).unwrap();
            let new = listener().pin_sha256;
            assert_ne!(new, pin, "{name}: {damaged}");
            assert_eq!(listener().pin_sha256, new);
            pin = new;
        }
        mode("known_hosts", 0o000);
        known_hosts_has_alias(&kh, &alias2).unwrap_err();
        mode("known_hosts", 0o600);

        // Certificate rotation on device_id change and revocation on removal.
        let mut store = CertStore::load(tmp.path().join(CERTS_FILE)).unwrap();
        let rep = ap_guard_report_name("02:00:00:00:00:01");
        let t1 = store.ensure("02:00:00:00:00:01", Some("dev1"), &rep).unwrap();
        assert_eq!(store.ensure("02:00:00:00:00:01", Some("dev1"), &rep).unwrap(), t1);
        let t2 = store.ensure("02:00:00:00:00:01", Some("dev2"), &rep).unwrap();
        assert_ne!(t1, t2);
        assert_ne!(t1.key_pem, t2.key_pem);
        assert!(store.report_name(&t1.fingerprint).is_none());
        assert_eq!(store.report_name(&t2.fingerprint).as_deref(), Some(rep.as_str()));
        let path = tmp.path().join(CERTS_FILE);
        let mode = std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&path).unwrap().permissions());
        assert_eq!(mode & 0o777, 0o600);
        // Neither what is logged nor an unreadable file's error shows a key.
        let key = t2.key_pem.lines().nth(1).unwrap();
        assert!(!format!("{store:?}").contains(key));
        std::fs::write(&path, format!("{{\"02:00:00:00:00:01\": \"{key}\"}}")).unwrap();
        let err = CertStore::load(path.clone()).unwrap_err();
        assert!(!format!("{err:#}").contains(key), "{err:#}");

        store.retain_macs(&BTreeSet::new()).unwrap();
        assert!(store.report_name(&t2.fingerprint).is_none());
        assert!(CertStore::load(path.clone()).unwrap().by_mac.is_empty());
        let former = serde_json::json!({ "by_mac": { AP1: { "former": { "cert": key } } } });
        std::fs::write(&path, former.to_string()).unwrap();
        let err = ApDeployStateFile::load(&path).unwrap_err();
        assert!(!format!("{err:#}").contains(key), "{err:#}");
    }

    const AP1: &str = "02:00:00:00:00:01";
    const AP2: &str = "02:00:00:00:00:02";

    /// A receiver that knows the certificates of AP1 and AP2.
    struct Receiver {
        dir: tempfile::TempDir,
        addr: SocketAddr,
        pin: [u8; 32],
        certs: Arc<Mutex<CertStore>>,
        server: tokio::task::JoinHandle<()>,
        state: Arc<ReceiverState>,
    }

    impl Drop for Receiver {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    type TlsClient = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;

    /// Presents a certificate with whatever key it is given, also another one's.
    #[derive(Debug)]
    struct Presents(Arc<rustls::sign::CertifiedKey>);

    impl rustls::client::ResolvesClientCert for Presents {
        fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(Arc::clone(&self.0))
        }
        fn has_certs(&self) -> bool {
            true
        }
    }

    impl Receiver {
        async fn start() -> Self {
            let dir = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(dir.path().join("reports")).unwrap();
            let mut store = CertStore::load(dir.path().join(CERTS_FILE)).unwrap();
            for mac in [AP1, AP2] {
                store
                    .ensure(mac, Some("dev"), &ap_guard_report_name(mac))
                    .unwrap();
            }
            let certs = Arc::new(Mutex::new(store));
            let id = load_or_create_listener_tls(dir.path(), Some("127.0.0.1"), Arc::clone(&certs)).unwrap();
            let state = Arc::new(ReceiverState {
                certs: Arc::clone(&certs),
                reports_dir: dir.path().join("reports"),
                accepts: Mutex::new(Bucket::new(REPORT_BURST, REPORT_EVERY)),
                refusals: Mutex::new(Bucket::new(REFUSAL_BURST, REFUSAL_EVERY)),
                on_report: Arc::new(|| {}),
            });
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            Self {
                addr: listener.local_addr().unwrap(),
                pin: picket_unifi::client::parse_pin_sha256(&id.pin_sha256).unwrap(),
                server: tokio::spawn(serve_receiver(listener, id.tls, Arc::clone(&state))),
                state,
                dir,
                certs,
            }
        }

        fn cert(&self, mac: &str) -> CertRecord {
            self.certs.lock().unwrap().by_mac[mac].clone()
        }

        fn revoke(&self, mac: &str) {
            let mut certs = self.certs.lock().unwrap();
            let keep: Vec<String> = certs.by_mac.keys().filter(|m| *m != mac).cloned().collect();
            certs
                .retain_macs(&keep.iter().map(String::as_str).collect())
                .unwrap();
        }

        /// The names in the stored reports, by file.
        fn stored(&self) -> Vec<(String, String)> {
            let mut out: Vec<_> = std::fs::read_dir(self.dir.path().join("reports"))
                .unwrap()
                .map(|e| {
                    let p = e.unwrap().path();
                    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
                    let stem = p.file_stem().unwrap().to_str().unwrap().to_owned();
                    (stem, v["name"].as_str().unwrap().to_owned())
                })
                .collect();
            out.sort();
            out
        }

        /// The TLS settings of a client with this certificate and key, or none.
        fn client(&self, identity: Option<(&str, &str)>) -> Arc<rustls::ClientConfig> {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let mut roots = rustls::RootCertStore::empty();
            let listener = std::fs::read(self.dir.path().join("listener.crt")).unwrap();
            roots
                .add(CertificateDer::from_pem_slice(&listener).unwrap())
                .unwrap();
            let builder = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots);
            Arc::new(match identity {
                None => builder.with_no_client_auth(),
                Some((cert, key)) => {
                    let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap();
                    let key = provider.key_provider.load_private_key(key).unwrap();
                    let cert = CertificateDer::from_pem_slice(cert.as_bytes()).unwrap();
                    let presents = rustls::sign::CertifiedKey::new(vec![cert], key);
                    builder.with_client_cert_resolver(Arc::new(Presents(Arc::new(presents))))
                }
            })
        }

        async fn connect(&self, cfg: &Arc<rustls::ClientConfig>) -> TlsClient {
            let tcp = tokio::net::TcpStream::connect(self.addr).await.unwrap();
            let name = rustls_pki_types::ServerName::from(self.addr.ip());
            // In TLS 1.3 the client is done before the server has checked its certificate.
            tokio_rustls::TlsConnector::from(Arc::clone(cfg))
                .connect(name, tcp)
                .await
                .unwrap()
        }
    }

    fn report_body() -> serde_json::Value {
        serde_json::json!({
            "version": 1,
            "name": "spoofed-name",
            "status": "ok",
            "checked_at_unix": 1_700_000_000_u64,
        })
    }

    /// One with a single worker, where a task that keeps its thread holds up every other.
    fn one_worker() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap()
    }

    /// Runs `test` on a current-thread runtime, and on the worker of a multi-thread one.
    pub(super) fn on_both_runtimes<F: Future<Output = ()> + Send + 'static>(test: fn() -> F) {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(test());
        let rt = one_worker();
        rt.block_on(rt.spawn(test())).unwrap();
    }

    /// Reports over `tls`; the reply's status line, or nothing if the connection just ends.
    async fn report(mut tls: TlsClient) -> String {
        let body = report_body().to_string();
        let head = format!(
            "POST {REPORT_PATH} HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        // A refused connection may be closed by now.
        if tls.write_all((head + &body).as_bytes()).await.is_err() {
            return String::new();
        }
        read_status(&mut tls).await
    }

    async fn read_status(tls: &mut TlsClient) -> String {
        let mut got = Vec::new();
        while !got.ends_with(b"\r\n") {
            match tls.read_u8().await {
                Ok(b) => got.push(b),
                Err(_) => break,
            }
        }
        String::from_utf8(got).unwrap().trim().to_owned()
    }

    #[test]
    fn a_report_is_stored_under_the_name_its_certificate_belongs_to() {
        on_both_runtimes(stores_reports);
    }

    async fn stores_reports() {
        let r = Receiver::start().await;
        for mac in [AP1, AP2] {
            let cert = r.cert(mac);
            let client = picket_unifi::client::Client::with_certificate(
                &format!("https://{}", r.addr),
                format!("{}{}", cert.certificate_pem, cert.key_pem).as_bytes(),
                picket_unifi::client::Trust::Pin(r.pin),
                "test/1",
            )
            .unwrap();
            let reply = client
                .post_json(REPORT_PATH, &report_body(), picket_unifi::client::MAX_SMALL)
                .await
                .unwrap();
            assert_eq!(reply.status, StatusCode::OK);
        }
        let named = |mac| (ap_guard_report_name(mac), ap_guard_report_name(mac));
        assert_eq!(r.stored(), [named(AP1), named(AP2)]);
    }

    #[tokio::test]
    async fn no_unknown_or_borrowed_certificate_gets_a_report_in() {
        let r = Receiver::start().await;
        let unknown = CertRecord::generate(Some("dev"), &ap_guard_report_name(AP1)).unwrap();
        let (ap1, ap2) = (r.cert(AP1), r.cert(AP2));
        for (what, identity) in [
            ("none", None),
            ("unknown", Some((&unknown.certificate_pem, &unknown.key_pem))),
            // Known certificates aren't secret: without its own key one is worth nothing.
            ("another's key", Some((&ap1.certificate_pem, &ap2.key_pem))),
            ("unknown key", Some((&ap1.certificate_pem, &unknown.key_pem))),
        ] {
            let cfg = r.client(identity.map(|(c, k)| (c.as_str(), k.as_str())));
            assert_eq!(report(r.connect(&cfg).await).await, "", "{what}");
        }
        assert!(r.stored().is_empty());
        let cfg = r.client(Some((&ap1.certificate_pem, &ap1.key_pem)));
        // Nor does a known one at another path, or by another method.
        for line in [
            format!("GET {REPORT_PATH}"),
            format!("POST {REPORT_PATH}/x"),
            "POST /".into(),
        ] {
            let mut tls = r.connect(&cfg).await;
            let body = report_body().to_string();
            let head = format!(
                "{line} HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            tls.write_all((head + &body).as_bytes()).await.unwrap();
            assert_eq!(read_status(&mut tls).await, "HTTP/1.1 404 Not Found", "{line}");
        }
        assert!(r.stored().is_empty());
        assert_eq!(report(r.connect(&cfg).await).await, "HTTP/1.1 200 OK");
    }

    #[test]
    fn a_revoked_certificate_stops_working_at_once_on_open_and_resumed_connections() {
        on_both_runtimes(revokes_a_certificate);
    }

    async fn revokes_a_certificate() {
        const REFUSED: &str = "HTTP/1.1 401 Unauthorized";
        let r = Receiver::start().await;
        let cert = r.cert(AP1);
        let cfg = r.client(Some((&cert.certificate_pem, &cert.key_pem)));
        // Reading the reply also takes in the tickets to resume with.
        assert_eq!(report(r.connect(&cfg).await).await, "HTTP/1.1 200 OK");
        let stored = r
            .dir
            .path()
            .join("reports")
            .join(format!("{}.json", cert.report_name));
        std::fs::remove_file(&stored).unwrap();

        let mut sending = r.connect(&cfg).await;
        let body = report_body().to_string();
        let head = format!(
            "POST {REPORT_PATH} HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        sending.write_all(head.as_bytes()).await.unwrap();
        // Sent once the receiver accepted the certificate and waits for the report.
        assert_eq!(read_status(&mut sending).await, "HTTP/1.1 100 Continue");
        assert_eq!(read_status(&mut sending).await, "");

        r.revoke(AP1);
        sending.write_all(body.as_bytes()).await.unwrap();
        assert_eq!(read_status(&mut sending).await, REFUSED);
        // A resumed handshake doesn't check the certificate again.
        let resumed = r.connect(&cfg).await;
        let kind = resumed.get_ref().1.handshake_kind();
        assert_eq!(kind, Some(rustls::HandshakeKind::Resumed));
        assert_eq!(report(resumed).await, REFUSED);
        let anew = r.client(Some((&cert.certificate_pem, &cert.key_pem)));
        assert_eq!(report(r.connect(&anew).await).await, "");
        assert!(r.stored().is_empty());

        // AP2's still works, and AP1's does again once it is put back.
        let ap2 = r.cert(AP2);
        let other = r.client(Some((&ap2.certificate_pem, &ap2.key_pem)));
        assert_eq!(report(r.connect(&other).await).await, "HTTP/1.1 200 OK");
        r.certs.lock().unwrap().restore(AP1, cert).unwrap();
        assert_eq!(report(r.connect(&anew).await).await, "HTTP/1.1 200 OK");
    }

    /// A write of the certificates holds their lock while it syncs.
    #[test]
    fn waiting_for_the_certificates_holds_up_no_other_task() {
        type Lookup = Box<dyn FnOnce() -> bool + Send>;
        let rt = one_worker();
        let r = rt.block_on(Receiver::start());
        let cert = CertificateDer::from_pem_slice(r.cert(AP1).certificate_pem.as_bytes()).unwrap();
        let fingerprint = r.cert(AP1).fingerprint;
        let verifier = ApCertVerifier {
            certs: Arc::clone(&r.certs),
            algs: rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        };
        let state = Arc::clone(&r.state);
        let lookups: [(&str, Lookup); 2] = [
            (
                "handshake",
                Box::new(move || {
                    let now = UnixTime::since_unix_epoch(Duration::ZERO);
                    verifier.verify_client_cert(&cert, &[], now).is_ok()
                }),
            ),
            (
                "report",
                Box::new(move || state.report_name(&fingerprint).is_some()),
            ),
        ];
        for (what, found) in lookups {
            let held = r.certs.lock().unwrap();
            let (done, other) = std::sync::mpsc::channel();
            let lookup = rt.spawn(async move {
                // Queued on this only worker, which the lookup then keeps or gives away.
                tokio::spawn(async move { done.send(()).unwrap() });
                found()
            });
            let went_on = other.recv_timeout(Duration::from_secs(30)).is_ok();
            drop(held);
            assert!(went_on, "{what}");
            assert!(rt.block_on(lookup).unwrap(), "{what}");
        }
    }

    #[tokio::test]
    async fn a_certificates_dates_do_not_matter() {
        let r = Receiver::start().await;
        for (from, to) in [(1980, 1990), (4000, 4001)] {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            params.not_before = rcgen::date_time_ymd(from, 1, 1);
            params.not_after = rcgen::date_time_ymd(to, 1, 1);
            let cert = params.self_signed(&key).unwrap();
            let rec = CertRecord {
                fingerprint: hex_lower(&sha256(cert.der())),
                certificate_pem: cert.pem(),
                key_pem: key.serialize_pem(),
                ..r.cert(AP1)
            };
            let cfg = r.client(Some((&rec.certificate_pem, &rec.key_pem)));
            r.certs.lock().unwrap().restore(AP1, rec).unwrap();
            assert_eq!(report(r.connect(&cfg).await).await, "HTTP/1.1 200 OK");
        }
    }

    /// Runs [`ap_activation_cmd`] under `sh -e` with stand-ins for the guard binary and
    /// `systemctl` that log each call, the check exiting with `check_status` and the timer start
    /// failing unless `timer_ok`.
    fn run_activation(
        dir: &Path,
        install_ok: bool,
        check_status: u8,
        timer_ok: bool,
    ) -> (std::process::Output, String) {
        let log = dir.join("calls");
        std::fs::write(&log, "").unwrap();
        let guard = format!(
            "#!/bin/sh\n\
             echo \"guard $3 $4 $5\" >> {log}\n\
             echo \"$3: noise on stdout\"\n\
             echo \"$3: noise on stderr\" >&2\n\
             [ \"$3\" = install ] && [ \"$INSTALL_OK\" != 1 ] && exit 1\n\
             [ \"$3\" = check ] && exit {check_status}\n\
             exit 0\n",
            log = log.display()
        );
        let systemctl = format!(
            "#!/bin/sh\n\
             echo \"systemctl $*\" >> {log}\n\
             if [ \"$1\" = start ] && [ \"$TIMER_OK\" != 1 ]; then\n\
               echo 'Failed to start picket-unifi-guard-check.timer: Unit not found.' >&2; exit 5\n\
             fi\n\
             exit 0\n",
            log = log.display()
        );
        for (name, body) in [("guard", guard.as_str()), ("systemctl", systemctl.as_str())] {
            let path = dir.join(name);
            std::fs::write(&path, body).unwrap();
            std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        }
        let cmd = ap_activation_cmd(&dir.join("guard").display().to_string(), "/cfg/egress.json");
        let out = std::process::Command::new("sh")
            .args(["-ec", &format!("{cmd}; echo deploy done")])
            .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
            .env("INSTALL_OK", if install_ok { "1" } else { "0" })
            .env("TIMER_OK", if timer_ok { "1" } else { "0" })
            .output()
            .unwrap();
        (out, std::fs::read_to_string(&log).unwrap())
    }

    #[test]
    fn activation_starts_the_check_timer_only_after_the_files_and_the_first_check() {
        let dir = tempfile::tempdir().unwrap();
        let order = "guard install --role ap\n\
                     systemctl restart picket-unifi-guard-files.service\n\
                     guard check --repair \n\
                     systemctl start picket-unifi-guard-check.timer\n";

        let (out, calls) = run_activation(dir.path(), true, 0, true);
        assert!(out.status.success(), "{out:?}");
        assert_eq!(calls, order);
        assert_eq!(String::from_utf8_lossy(&out.stdout), "deploy done\n");
        assert_eq!(String::from_utf8_lossy(&out.stderr), "");

        // A failing first check reports itself; the timer still starts so later checks run.
        let (out, calls) = run_activation(dir.path(), true, 1, true);
        assert!(out.status.success(), "{out:?}");
        assert_eq!(calls, order);

        // A timer that can't start fails the deploy with systemctl's reason alone, unburied by
        // what the steps before it printed.
        let (out, calls) = run_activation(dir.path(), true, 0, false);
        assert!(!out.status.success());
        assert_eq!(calls, order);
        assert_eq!(String::from_utf8_lossy(&out.stdout), "");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            "picket-unifi-guard-check.timer failed to start: \
             Failed to start picket-unifi-guard-check.timer: Unit not found.\n"
        );

        // A failed install stops the deploy with what it printed.
        let (out, calls) = run_activation(dir.path(), false, 0, true);
        assert!(!out.status.success());
        assert_eq!(calls, "guard install --role ap\n");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            "install: noise on stdout\ninstall: noise on stderr\n"
        );
    }

    pub(crate) struct Harness {
        _dir: tempfile::TempDir,
        running: crate::service::Running,
        base_dir: PathBuf,
        rep_dir: PathBuf,
        pub(super) state_path: PathBuf,
        pub(super) known_hosts: PathBuf,
        pub(super) certs: Arc<Mutex<CertStore>>,
        pub(super) deploy_state: ApDeployStateFile,
        backoff: BTreeMap<String, BackoffEntry>,
        former_next: Option<Instant>,
        pub(super) cfg: ApGuardConfig,
    }

    impl Harness {
        /// An edge without a core or an active config, its own AP guard worker off so the test
        /// drives [`reconcile_once`].
        pub(super) async fn start() -> Self {
            Self::start_trusting(None).await
        }

        /// [`Self::start`], trusting `release_key` for releases when given.
        pub(crate) async fn start_trusting(release_key: Option<String>) -> Self {
            let mut config = serde_json::json!({"ap_guard": {"enabled": false}});
            if let Some(key) = release_key {
                config["release_keys"] = serde_json::json!([key]);
            }
            let dir = tempfile::tempdir().unwrap();
            let cfg_path = dir.path().join("edge.json");
            let data_dir = dir.path().join("data");
            let run_dir = dir.path().join("run");
            std::fs::create_dir_all(&data_dir).unwrap();
            std::fs::create_dir_all(&run_dir).unwrap();
            std::fs::write(&cfg_path, config.to_string()).unwrap();
            let running = crate::service::start(
                crate::service::Options {
                    config: Some(cfg_path),
                    data_dir: Some(data_dir),
                    runtime_dir: run_dir,
                },
                crate::service::Tuning {
                    interfaces: Some(crate::dns::interfaces::Interfaces::simulated(Default::default())),
                    neighbours: Some(crate::neighbours::Neighbours::new()),
                    ..Default::default()
                },
                |_| {},
            )
            .await
            .unwrap();
            let base_dir = dir.path().join("ap-guard");
            std::fs::create_dir_all(&base_dir).unwrap();
            let certs = Arc::new(Mutex::new(CertStore::load(base_dir.join(CERTS_FILE)).unwrap()));
            Self {
                rep_dir: base_dir.join("reports"),
                state_path: base_dir.join("state.json"),
                known_hosts: base_dir.join("known_hosts"),
                base_dir,
                certs,
                deploy_state: ApDeployStateFile::default(),
                backoff: BTreeMap::new(),
                former_next: None,
                cfg: ApGuardConfig::default(),
                running,
                _dir: dir,
            }
        }

        pub(super) fn edge_arc(&self) -> Arc<Edge> {
            Arc::clone(&self.running.edge)
        }

        pub(crate) fn edge(&self) -> &Edge {
            &self.running.edge
        }

        pub(super) fn ctx(&mut self) -> ReconcileCtx<'_> {
            ReconcileCtx {
                edge: &self.running.edge,
                cfg: &self.cfg,
                base_dir: &self.base_dir,
                rep_dir: &self.rep_dir,
                state_path: &self.state_path,
                known_hosts: &self.known_hosts,
                report_url: "https://192.0.2.1:8449/ap-guard/report",
                pin_sha256: "pin",
                certs: &self.certs,
                deploy_state: &mut self.deploy_state,
                backoff: &mut self.backoff,
                former_next: &mut self.former_next,
            }
        }

        pub(super) async fn reconcile(&mut self, desired: &ApGuardDesired) {
            let eligible: Vec<&ApGuardTarget> = desired.targets.as_deref().unwrap_or(&[]).iter().collect();
            reconcile_once(&mut self.ctx(), desired, &eligible).await;
        }

        /// Core offers `offer` for `targets`, and the worker reconciles that.
        async fn reconcile_offer(&mut self, offer: &GuardReleaseOffer, targets: &[ApGuardTarget]) {
            let desired = ApGuardDesired {
                guard_release: Some(offer.clone()),
                targets: Some(targets.to_vec()),
            };
            self.edge().ap_guard.set_desired(desired.clone());
            self.reconcile(&desired).await;
        }

        /// Records a deploy of `offer` to `target` failing, as an SSH error would.
        async fn fail_deploy(&mut self, target: &ApGuardTarget, offer: &GuardReleaseOffer) {
            record_ap_deploy_outcome(
                &mut self.ctx(),
                target,
                offer,
                Timestamp::now(),
                Err(anyhow!("ssh refused")),
                &mut Vec::new(),
            )
            .await;
        }

        fn deploy_failures(&self) -> Vec<Option<String>> {
            self.edge()
                .conditions
                .snapshot()
                .into_iter()
                .filter(|c| c.kind == AP_GUARD_DEPLOY_FAILED)
                .map(|c| c.key)
                .collect()
        }

        fn failure_detail(&self, key: &str) -> serde_json::Value {
            self.edge()
                .conditions
                .snapshot()
                .into_iter()
                .filter(|c| c.kind == AP_GUARD_DEPLOY_FAILED)
                .find(|c| c.key.as_deref() == Some(key))
                .and_then(|c| c.detail)
                .unwrap()
        }

        fn applied(&self, mac: &str) -> Option<ApGuardResult> {
            self.edge().state.get().applied.ap_guard.get(mac).cloned()
        }

        async fn set_applied(&self, mac: &str, res: ApGuardResult) {
            let mac = mac.to_owned();
            self.edge()
                .state
                .update_async(move |s| {
                    s.applied.ap_guard.insert(mac, res);
                })
                .await
                .unwrap();
        }

        /// Takes the AP guard worker's pending wakeup, if there is one.
        async fn woken(&self) -> bool {
            tokio::time::timeout(Duration::ZERO, self.edge().ap_guard.wake.notified())
                .await
                .is_ok()
        }

        /// Publishes an active config naming a UniFi controller (or none).
        fn activate(&self, controller: bool) {
            let mut policy = picket_api::edge_config::EdgeConfig::default();
            if controller {
                policy.unifi.controller = Some(picket_api::unifi::ControllerConfig {
                    generation: "gen-1".into(),
                    url: "https://192.0.2.10".into(),
                    api_key: "${secret:unifi}".into(),
                    ..Default::default()
                });
            }
            let prev = self.edge().active();
            self.edge().publish_active(Arc::new(crate::edge::ActiveState {
                config: Some(Arc::new(crate::desired::Desired::from_policy(policy))),
                ..(*prev).clone()
            }));
        }
    }

    fn ap_target() -> ApGuardTarget {
        ApGuardTarget {
            mac: "02:00:00:00:00:01".into(),
            device_id: Some("dev-1".into()),
            name: "AP".into(),
            model: "UX".into(),
            ip: Ipv4Addr::new(192, 0, 2, 20),
            connected: true,
        }
    }

    /// An offer whose download fails at once: an attempted deploy shows as a `release` failure.
    fn undeliverable_offer() -> GuardReleaseOffer {
        GuardReleaseOffer {
            version: "0.1.1".into(),
            arch: "none".into(),
            manifest_blake3: "m".into(),
            binary_blake3: "b".into(),
            size: 1,
        }
    }

    /// What the edge would run as root on an access point is only what the trusted key signed for the
    /// release that core offers. The files are taken from the cache here, and without a core there is no
    /// other source for one that doesn't fit.
    #[tokio::test]
    async fn a_guard_release_is_taken_only_as_signed_and_offered() {
        const VERSION: &str = "1.2.3";
        let pair =
            || minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519).unwrap();
        let (trusted, other) = (pair(), pair());
        let h = Harness::start_trusting(Some(trusted.pk.to_base64())).await;
        let binary = b"guard 1.2.3".as_slice();
        let manifest = picket_release::generate_guard(VERSION, "aarch64", || Ok(binary)).unwrap();
        let sign = |keys: &minisign::KeyPair, manifest: &[u8]| {
            let comment = format!("picket-unifi-guard-manifest {VERSION} aarch64");
            minisign::sign(Some(&keys.pk), &keys.sk, manifest, Some(&comment), None)
                .unwrap()
                .into_string()
        };
        let hash = |b: &[u8]| blake3::hash(b).to_hex().to_string();
        let offer = GuardReleaseOffer {
            version: VERSION.into(),
            arch: "aarch64".into(),
            manifest_blake3: hash(&manifest),
            binary_blake3: hash(binary),
            size: binary.len() as u64,
        };
        let fetch = async |offer: &GuardReleaseOffer, manifest: &[u8], signature: &str, binary: &[u8]| {
            let dir = h.base_dir.join("bin").join(&offer.manifest_blake3);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("manifest.json"), manifest).unwrap();
            std::fs::write(dir.join("manifest.json.minisig"), signature).unwrap();
            std::fs::write(dir.join(GUARD_BINARY), binary).unwrap();
            fetch_verified_guard_binary(h.edge(), &h.base_dir, offer)
                .await
                .map_err(|e| format!("{e:#}"))
        };
        let good = sign(&trusted, &manifest);
        assert_eq!(fetch(&offer, &manifest, &good, binary).await.unwrap(), binary);

        let refused = |r: Result<Vec<u8>, String>, what: &str, why: &str| {
            let e = r.expect_err(what);
            assert!(e.contains(why), "{what}: {e}");
        };
        let not_cached = "core client not ready";
        let foreign = sign(&other, &manifest);
        refused(
            fetch(&offer, &manifest, &foreign, binary).await,
            "another key",
            not_cached,
        );
        refused(
            fetch(&offer, &manifest, &good, b"guard 1.2.4").await,
            "another binary",
            not_cached,
        );
        let mut spaced = manifest.clone();
        spaced.push(b' ');
        let signed = sign(&trusted, &spaced);
        refused(
            fetch(&offer, &spaced, &signed, binary).await,
            "another manifest",
            not_cached,
        );
        for (what, offer) in [
            (
                "another version",
                GuardReleaseOffer {
                    version: "1.2.4".into(),
                    ..offer.clone()
                },
            ),
            (
                "another size",
                GuardReleaseOffer {
                    size: offer.size + 1,
                    ..offer.clone()
                },
            ),
            (
                "another binary's hash",
                GuardReleaseOffer {
                    binary_blake3: hash(b"x"),
                    ..offer.clone()
                },
            ),
        ] {
            refused(fetch(&offer, &manifest, &good, binary).await, what, not_cached);
        }
        // Nor does an offer choose the folder, or a processor no access point has.
        for (what, offer) in [
            (
                "a path in the version",
                GuardReleaseOffer {
                    version: "1.2.3-a/b".into(),
                    ..offer.clone()
                },
            ),
            (
                "another processor",
                GuardReleaseOffer {
                    arch: "x86_64".into(),
                    ..offer.clone()
                },
            ),
            (
                "no manifest hash",
                GuardReleaseOffer {
                    manifest_blake3: "../x".into(),
                    ..offer.clone()
                },
            ),
            (
                "no binary hash",
                GuardReleaseOffer {
                    binary_blake3: "b".into(),
                    ..offer.clone()
                },
            ),
        ] {
            refused(
                fetch(&offer, &manifest, &good, binary).await,
                what,
                "unsupported guard release offer",
            );
        }
        h.running.shutdown().await;
    }

    #[tokio::test]
    async fn deploys_wait_for_an_active_controller_and_never_outlive_withdrawn_authority() {
        let mut h = Harness::start().await;
        let target = ap_target();
        let desired = ApGuardDesired {
            guard_release: Some(undeliverable_offer()),
            targets: Some(vec![target.clone()]),
        };
        h.edge().ap_guard.set_desired(desired.clone());
        assert!(h.woken().await);

        // Targets before the config naming their controller is active: nothing fails, backs off
        // or is recorded, and no deploy starts.
        h.reconcile(&desired).await;
        assert_eq!(h.deploy_failures(), Vec::<Option<String>>::new());
        assert!(h.backoff.is_empty());
        assert!(h.applied(&target.mac).is_none());
        assert!(h.deploy_state.by_mac.is_empty());

        // A config without a controller doesn't wake the worker; one with a controller does.
        h.activate(false);
        assert!(!h.woken().await);
        h.activate(true);
        assert!(h.woken().await);
        h.activate(true);
        assert!(!h.woken().await, "republishing the same controller is no change");

        // Authority withdrawn as the controller activates: the worker woken with the targets it
        // read before deploys to none of them.
        h.edge().ap_guard.withdraw();
        h.reconcile(&desired).await;
        assert_eq!(h.deploy_failures(), Vec::<Option<String>>::new());
        assert!(h.backoff.is_empty());
        assert!(h.applied(&target.mac).is_none());

        // Authority back with the controller active: the deploy is attempted (and here fails at
        // the download).
        h.edge().ap_guard.set_desired(desired.clone());
        h.reconcile(&desired).await;
        assert_eq!(h.deploy_failures(), vec![Some("release".to_owned())]);

        h.running.shutdown().await;
    }

    /// An AP's host key is trusted only at an address its own MAC answers for: another device
    /// there, or none known, gets no login.
    #[tokio::test]
    async fn an_address_must_belong_to_the_aps_mac() {
        let h = Harness::start().await;
        let target = ap_target();
        let check = || verify_neighbor_mac(h.edge(), target.ip, &target.mac).is_ok();
        assert!(!check(), "nothing known about the address");
        let seen = |mac: &str| {
            let mac = crate::neighbours::parse_mac(mac).unwrap();
            h.edge().neighbours.replace_on(&[(IpAddr::V4(target.ip), mac, 2)]);
        };
        seen("02:00:00:00:00:09");
        assert!(!check(), "another device has it");
        seen(&target.mac);
        assert!(check());
        h.running.shutdown().await;
    }

    /// Before its first login to an access point the edge pins the device's host keys. It refuses, and
    /// pins nothing, unless the scan gives keys, the neighbour table has the device's own MAC at the
    /// address, and a real fingerprint from the controller fits one of the keys.
    ///
    /// `ssh-keyscan` is found through `PATH`: the test runs itself in a child process that finds a stand-in
    /// there. The stand-in prints what the test put in `keys`, or fails without that file.
    #[tokio::test]
    async fn a_host_key_is_pinned_only_for_the_right_device() {
        const DIR: &str = "PICKET_TEST_KEYSCAN_DIR";
        const TEST: &str = "ap_guard::tests::a_host_key_is_pinned_only_for_the_right_device";
        let Some(dir) = std::env::var_os(DIR).map(PathBuf::from) else {
            let dir = tempfile::tempdir().unwrap();
            let scan = dir.path().join("ssh-keyscan");
            let script =
                "#!/bin/sh\ncd \"$PICKET_TEST_KEYSCAN_DIR\" || exit 1\necho \"$*\" >> calls\ncat keys\n";
            std::fs::write(&scan, script).unwrap();
            std::fs::set_permissions(&scan, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
            let path = format!("{}:{}", dir.path().display(), std::env::var("PATH").unwrap());
            let out = tokio::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--nocapture"])
                .env(DIR, dir.path())
                .env("PATH", path)
                .output()
                .await
                .unwrap();
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success() && text.contains("1 passed"),
                "{text}{}",
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        };

        const ED25519: &str =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGxJpvYfmtC54BjjXmXVeq2bHraRmJgVtaktEvDRsTZa";
        const ED25519_PRINT: &str = "SHA256:KimBA8/8rJ8d02stJKHLQHxzUQkcjPNrG021e/kydOE";
        const ECDSA: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBM/+7OBA/aTlubvquRLG7jX2obw6zzosiMVLshsX9keLD+UHy6729gQdr5Cng2Db4FzmvevROCdiavEOvtOaGQo=";
        const PLACEHOLDER: &str = "ba:d0:ba:d0:ba:d0:ba:d0:ba:d0:ba:d0:ba:d0:ba:d0";
        let h = Harness::start().await;
        let target = ap_target();
        let alias = host_key_alias(&target.mac, target.device_id.as_deref());
        let own = crate::neighbours::parse_mac(&target.mac).unwrap();
        let other = crate::neighbours::parse_mac("02:00:00:00:00:09").unwrap();
        let at_target = |mac| h.edge().neighbours.replace(&[(IpAddr::V4(target.ip), mac)]);
        let scan_gives = |keys: &[&str]| {
            let lines: String = keys.iter().map(|k| format!("{} {k}\n", target.ip)).collect();
            std::fs::write(dir.join("keys"), format!("# {}:22 SSH-2.0\n{lines}", target.ip)).unwrap();
        };
        let scans = || {
            let calls = std::fs::read_to_string(dir.join("calls")).unwrap();
            let own = format!(" {}", target.ip);
            assert!(
                calls.lines().all(|c| c.ends_with(&own)),
                "only its address: {calls}"
            );
            calls.lines().count()
        };
        let pins = || std::fs::read_to_string(&h.known_hosts).unwrap();
        let ensure = async |fingerprint: Option<&str>| {
            let device = serde_json::json!({"mac": target.mac, "x_ssh_hostkey_fingerprint": fingerprint});
            let device: WDevice = serde_json::from_value(device).unwrap();
            ensure_verified_host_key(h.edge(), &target, &device, &h.known_hosts, &alias)
                .await
                .map_err(|e| format!("{e:#}"))
        };
        // Another device's pin, which stays as it is throughout.
        let others = "picket-ap-020000000009-dev-9 ssh-ed25519 AAAA9\n";
        std::fs::write(&h.known_hosts, others).unwrap();
        let refused = |r: Result<(), String>, why: &str| {
            let e = r.expect_err(why);
            assert!(e.contains(why), "{e}");
            assert_eq!(pins(), others, "nothing is pinned: {why}");
        };

        // The scan fails, or gives no key.
        at_target(own);
        refused(ensure(None).await, "ssh-keyscan failed");
        scan_gives(&[]);
        refused(ensure(None).await, "returned no host keys");
        // The address is another device's, or nobody's as far as the edge knows. A fitting fingerprint
        // doesn't help.
        scan_gives(&[ED25519, ECDSA]);
        at_target(other);
        refused(ensure(None).await, "neighbor table maps");
        refused(ensure(Some(ED25519_PRINT)).await, "neighbor table maps");
        h.edge().neighbours.replace(&[]);
        refused(ensure(None).await, "unable to verify L2 neighbor MAC");
        // None of the keys has the controller's fingerprint.
        at_target(own);
        scan_gives(&[ECDSA]);
        refused(ensure(Some(ED25519_PRINT)).await, "does not match controller");

        // The right device: of its keys the one with the fingerprint is pinned under its alias.
        scan_gives(&[ED25519, ECDSA]);
        ensure(Some(ED25519_PRINT)).await.unwrap();
        assert_eq!(pins(), format!("{others}{alias} {ED25519}\n"));
        // It isn't scanned again, whatever it would answer now.
        let before = scans();
        assert_eq!(before, 7);
        scan_gives(&[ECDSA]);
        ensure(None).await.unwrap();
        assert_eq!(
            (scans(), pins()),
            (before, format!("{others}{alias} {ED25519}\n"))
        );

        // Without a real fingerprint, all of its keys.
        std::fs::write(&h.known_hosts, others).unwrap();
        scan_gives(&[ED25519, ECDSA]);
        ensure(Some(PLACEHOLDER)).await.unwrap();
        assert_eq!(pins(), format!("{others}{alias} {ED25519}\n{alias} {ECDSA}\n"));
        h.running.shutdown().await;
    }

    /// The fingerprint UniFi shows for an AP, in either form, matches its own key and no other.
    #[tokio::test]
    async fn a_host_key_is_told_by_its_fingerprint() {
        let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGxJpvYfmtC54BjjXmXVeq2bHraRmJgVtaktEvDRsTZa";
        let md5 = "bf:29:05:14:2f:ad:00:1a:de:bd:95:20:5c:15:f7:cf";
        let sha256 = "KimBA8/8rJ8d02stJKHLQHxzUQkcjPNrG021e/kydOE";
        let seen = key_fingerprints(key).await.expect("ssh-keygen runs");
        for own in [
            md5.to_owned(),
            format!("MD5:{md5}"),
            sha256.to_owned(),
            format!("SHA256:{sha256}"),
        ] {
            assert!(fingerprint_matches(&own, &seen), "{own}");
        }
        let (md5, sha256) = (md5.replace("bf", "be"), sha256.replace("Kim", "Kin"));
        for other in [
            md5.clone(),
            format!("MD5:{md5}"),
            sha256.clone(),
            format!("SHA256:{sha256}"),
        ] {
            assert!(!fingerprint_matches(&other, &seen), "{other}");
        }
    }

    /// The login for the APs: `edge.json`'s key, else the password UniFi has for them.
    #[tokio::test]
    async fn the_ssh_login_comes_from_edge_json_or_unifi() {
        let mgmt = |user: &str, password: &str| WMgmtSetting {
            x_ssh_enabled: Some(true),
            x_ssh_username: Some(user.into()),
            x_ssh_password: Some(password.into()),
            ..WMgmtSetting::default()
        };
        let login = |cfg: ApGuardConfig, m: Result<WMgmtSetting>| async move {
            ssh_auth(&cfg, std::future::ready(m))
                .await
                .ok()
                .map(|a| (a.user, a.key_path.is_some(), a.password))
        };
        let own = ApGuardConfig::default;
        let with_key = || ApGuardConfig {
            ssh_key_path: Some("/etc/picket/ap.key".into()),
            ..own()
        };
        let named = |cfg: ApGuardConfig| ApGuardConfig {
            ssh_user: Some("picket".into()),
            ..cfg
        };
        let password = |user: &str| Some((user.to_owned(), false, Some("pw".to_owned())));
        let key = |user: &str| Some((user.to_owned(), true, None));
        assert_eq!(login(own(), Ok(mgmt("ubnt", "pw"))).await, password("ubnt"));
        assert_eq!(
            login(named(own()), Ok(mgmt("ubnt", "pw"))).await,
            password("picket")
        );
        for bad in [mgmt("", "pw"), mgmt("ubnt", ""), mgmt("-oProxyCommand=x", "pw")] {
            assert_eq!(login(own(), Ok(bad)).await, None);
        }
        for enabled in [None, Some(false)] {
            let off = WMgmtSetting {
                x_ssh_enabled: enabled,
                ..mgmt("ubnt", "pw")
            };
            assert_eq!(login(own(), Ok(off)).await, None, "SSH is off in UniFi");
        }
        assert_eq!(login(own(), Err(anyhow!("no answer"))).await, None);
        // A key needs nothing from UniFi, and never sends a password.
        assert_eq!(login(with_key(), Ok(mgmt("ubnt", "pw"))).await, key("ubnt"));
        assert_eq!(login(with_key(), Ok(mgmt("", "pw"))).await, key("root"));
        assert_eq!(login(with_key(), Err(anyhow!("no answer"))).await, key("root"));
        assert_eq!(
            login(named(with_key()), Err(anyhow!("no answer"))).await,
            key("picket")
        );
    }

    /// The password reaches `ssh` as it is through a file only its owner can read, for as long as
    /// the login takes.
    #[test]
    fn the_password_file_is_private_and_goes_away() {
        use std::os::unix::fs::PermissionsExt as _;
        let password = r#"a'b"c $HOME \n %s"#;
        let file = TempAskpass::create(password).unwrap();
        let path = file.path.clone();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let out = std::process::Command::new("sh").arg(&path).output().unwrap();
        assert_eq!(String::from_utf8(out.stdout).unwrap(), format!("{password}\n"));
        drop(file);
        assert!(!path.exists());
    }

    /// Output past the limit is read to its end, so the command isn't cut off, but not kept.
    #[tokio::test]
    async fn remote_output_is_kept_up_to_a_limit() {
        for (len, limit, kept) in [(10, 20, 10), (20, 20, 20), (10_000, 5_000, 5_000)] {
            let mut left = &vec![b'x'; len][..];
            assert_eq!(read_capped(&mut left, limit).await.unwrap().len(), kept);
            assert!(left.is_empty());
        }
    }

    /// Asked again right before a deploy logs in to an AP: the release and the AP, by all that
    /// identifies it, must still be what core wants.
    #[tokio::test]
    async fn a_deploy_needs_the_same_release_and_the_same_ap_as_core_wants_now() {
        let h = Harness::start().await;
        let (target, offer) = (ap_target(), undeliverable_offer());
        let wants = |t: ApGuardTarget| {
            h.edge().ap_guard.set_desired(ApGuardDesired {
                guard_release: Some(offer.clone()),
                targets: Some(vec![t]),
            });
            target_still_authorized(h.edge(), &target, &offer)
        };
        let changed = |change: &dyn Fn(&mut ApGuardTarget)| {
            let mut t = target.clone();
            change(&mut t);
            t
        };
        assert!(wants(target.clone()));
        assert!(wants(changed(&|t| t.name = "Renamed".into())));
        assert!(!wants(changed(&|t| t.connected = false)));
        assert!(!wants(changed(&|t| t.mac = "02:00:00:00:00:02".into())));
        assert!(!wants(changed(&|t| t.device_id = Some("dev-2".into()))));
        assert!(!wants(changed(&|t| t.ip = Ipv4Addr::new(192, 0, 2, 21))));
        assert!(wants(target.clone()));
        let other = GuardReleaseOffer {
            version: "0.1.2".into(),
            ..offer.clone()
        };
        assert!(!target_still_authorized(h.edge(), &target, &other));
        h.edge().ap_guard.withdraw();
        assert!(!target_still_authorized(h.edge(), &target, &offer));
        h.running.shutdown().await;
    }

    #[tokio::test]
    async fn a_steady_ap_reports_its_standing_deploy_only_without_a_failure_of_its_own() {
        let mut h = Harness::start().await;
        let target = ap_target();
        let offer = undeliverable_offer();
        let desired = ApGuardDesired {
            guard_release: Some(offer.clone()),
            targets: Some(vec![target.clone()]),
        };
        h.edge().ap_guard.set_desired(desired.clone());
        let report_name = ap_guard_report_name(&target.mac);
        h.certs
            .lock()
            .unwrap()
            .ensure(&target.mac, target.device_id.as_deref(), &report_name)
            .unwrap();
        let now = Timestamp::now().as_second();
        let record = |deployed_at_unix| ApDeployRecord {
            device_id: target.device_id.clone(),
            version: offer.version.clone(),
            blake3: offer.binary_blake3.clone(),
            report_url: "https://192.0.2.1:8449/ap-guard/report".into(),
            pin_sha256: "pin".into(),
            deployed_at_unix,
            ..Default::default()
        };
        let failed = ApGuardResult {
            state: ApGuardDeployState::Failed,
            version: offer.version.clone(),
            blake3: offer.binary_blake3.clone(),
            at: Timestamp::now(),
            error: Some("edge has no configured UniFi controller".into()),
        };

        // Deployed long enough ago that its missing report is a failure: `Failed` stands.
        h.deploy_state
            .by_mac
            .insert(target.mac.clone(), record(now - MISSING_REPORT_GRACE_SECS - 1));
        h.set_applied(&target.mac, failed.clone()).await;
        h.reconcile(&desired).await;
        assert_eq!(h.deploy_failures(), vec![Some(target.mac.clone())]);
        assert_eq!(h.applied(&target.mac).unwrap().state, ApGuardDeployState::Failed);

        // A standing deploy with nothing wrong: the stale `Failed` gives way to it.
        h.deploy_state.by_mac.insert(target.mac.clone(), record(now));
        h.reconcile(&desired).await;
        assert_eq!(h.deploy_failures(), Vec::<Option<String>>::new());
        let restored = h.applied(&target.mac).unwrap();
        assert_eq!(restored.state, ApGuardDeployState::Deployed);
        assert_eq!(
            (restored.version.as_str(), restored.blake3.as_str()),
            ("0.1.1", "b")
        );
        assert_eq!(restored.error, None);
        assert_eq!(restored.at.as_second(), now);

        // Already reported: left alone.
        let reported = ApGuardResult {
            at: Timestamp::from_second(now - 5).unwrap(),
            ..restored
        };
        h.set_applied(&target.mac, reported.clone()).await;
        h.reconcile(&desired).await;
        assert_eq!(h.applied(&target.mac), Some(reported));

        h.running.shutdown().await;
    }

    #[tokio::test]
    async fn a_new_release_offer_is_fetched_at_once_and_counts_its_failures_afresh() {
        let mut h = Harness::start().await;
        h.activate(true);
        let target = ap_target();
        let targets = std::slice::from_ref(&target);
        let old = undeliverable_offer();

        // A failed download backs off: the same offer again waits, its failure count unchanged.
        h.reconcile_offer(&old, targets).await;
        h.reconcile_offer(&old, targets).await;
        assert_eq!(h.backoff["release"].failures, 1);
        assert_eq!(h.backoff["release"].inputs, AttemptInputs::Release(old.clone()));
        assert_eq!(h.failure_detail("release")["version"], "0.1.1");

        // Once its delay is out, the same offer is tried again and counts on.
        h.backoff.get_mut("release").unwrap().next_try = Instant::now();
        h.reconcile_offer(&old, targets).await;
        assert_eq!(h.backoff["release"].failures, 2);

        // A new offer while that waits: fetched at once, its first failure counted from the
        // initial delay, and shown with its own error only.
        let new = GuardReleaseOffer {
            version: "0.1.2".into(),
            ..old.clone()
        };
        h.reconcile_offer(&new, targets).await;
        let entry = &h.backoff["release"];
        assert_eq!(entry.inputs, AttemptInputs::Release(new.clone()));
        assert_eq!(entry.failures, 1);
        assert!(entry.next_try <= Instant::now() + INITIAL_RETRY_BACKOFF);
        let detail = h.failure_detail("release");
        assert_eq!(detail["version"], "0.1.2");
        let error = detail["error"].as_str().unwrap();
        assert!(error.contains("0.1.2") && !error.contains("0.1.1"), "{error}");

        // Another binary under the same version is a new offer too.
        let rebuilt = GuardReleaseOffer {
            binary_blake3: "c".into(),
            ..new.clone()
        };
        h.reconcile_offer(&rebuilt, targets).await;
        assert_eq!(h.backoff["release"].inputs, AttemptInputs::Release(rebuilt));
        assert_eq!(h.backoff["release"].failures, 1);

        h.running.shutdown().await;
    }

    /// The next report takes up to ten minutes, and the one before went when Core no longer named the AP.
    #[tokio::test]
    async fn an_ap_that_is_a_target_again_misses_no_report_that_the_edge_deleted() {
        let mut h = Harness::start().await;
        let (ap, offer) = (ap_target(), undeliverable_offer());
        let targets = std::slice::from_ref(&ap);
        let report_name = ap_guard_report_name(&ap.mac);
        let report = report_file(&h.rep_dir, &report_name);
        h.certs
            .lock()
            .unwrap()
            .ensure(&ap.mac, ap.device_id.as_deref(), &report_name)
            .unwrap();
        let deployed = ApDeployRecord {
            device_id: ap.device_id.clone(),
            version: offer.version.clone(),
            blake3: offer.binary_blake3.clone(),
            report_url: h.ctx().report_url.to_owned(),
            pin_sha256: h.ctx().pin_sha256.to_owned(),
            deployed_at_unix: Timestamp::now().as_second() - 2 * MISSING_REPORT_GRACE_SECS,
            ..Default::default()
        };

        // One that never reported is a failure, whether it stays a target or comes back.
        h.deploy_state.by_mac.insert(ap.mac.clone(), deployed.clone());
        h.reconcile_offer(&offer, targets).await;
        assert_eq!(h.deploy_failures(), [Some(ap.mac.clone())]);
        h.reconcile_offer(&offer, &[]).await;
        h.reconcile_offer(&offer, targets).await;
        assert_eq!(h.deploy_failures(), [Some(ap.mac.clone())]);

        std::fs::create_dir_all(&h.rep_dir).unwrap();
        std::fs::write(&report, "{}").unwrap();
        // Left out for several rounds, and again before its next report.
        for _ in 0..2 {
            h.reconcile_offer(&offer, &[]).await;
            h.reconcile_offer(&offer, &[]).await;
            assert!(!report.try_exists().unwrap());
            // As after a restart of the edge.
            h.deploy_state = ApDeployStateFile::load(&h.state_path).unwrap();
            h.reconcile_offer(&offer, targets).await;
            assert_eq!(h.deploy_failures(), []);
        }

        // The next deploy has to bring a report of its own.
        record_ap_deploy_outcome(
            &mut h.ctx(),
            &ap,
            &offer,
            Timestamp::from_second(deployed.deployed_at_unix).unwrap(),
            Ok(()),
            &mut Vec::new(),
        )
        .await;
        h.reconcile_offer(&offer, targets).await;
        assert_eq!(h.deploy_failures(), [Some(ap.mac.clone())]);
        h.running.shutdown().await;
    }

    #[tokio::test]
    async fn a_report_from_before_a_factory_reset_goes_even_while_the_ap_is_offline() {
        let mut h = Harness::start().await;
        let ap = ap_target();
        let name = ap_guard_report_name(&ap.mac);
        let report = report_file(&h.rep_dir, &name);
        let adopted_as = |id: Option<&str>| ApGuardTarget {
            device_id: id.map(str::to_owned),
            connected: false,
            ..ap.clone()
        };
        let certify = |h: &Harness, id| {
            let mut certs = h.certs.lock().unwrap();
            certs.ensure(&ap.mac, Some(id), &name).unwrap();
        };
        std::fs::create_dir_all(&h.rep_dir).unwrap();
        std::fs::write(&report, "{}").unwrap();
        certify(&h, "dev-1");

        // The same adoption, and one that Core can't tell.
        for id in [Some("dev-1"), None] {
            h.reconcile_offer(&undeliverable_offer(), &[adopted_as(id)]).await;
            assert!(report.try_exists().unwrap(), "{id:?}");
        }
        let again = [adopted_as(Some("dev-2"))];
        h.reconcile_offer(&undeliverable_offer(), &again).await;
        assert!(!report.try_exists().unwrap());

        // The deploy gives it a new certificate, and what comes with that stays.
        certify(&h, "dev-2");
        std::fs::write(&report, "{}").unwrap();
        h.reconcile_offer(&undeliverable_offer(), &again).await;
        assert!(report.try_exists().unwrap());
        h.running.shutdown().await;
    }

    #[tokio::test]
    async fn a_changed_target_or_release_is_deployed_at_once_and_only_its_backoff_restarts() {
        let mut h = Harness::start().await;
        h.activate(true);
        let offer = undeliverable_offer();
        let a = ap_target();
        let b = ApGuardTarget {
            mac: "02:00:00:00:00:02".into(),
            device_id: Some("dev-2".into()),
            ip: Ipv4Addr::new(192, 0, 2, 21),
            ..ap_target()
        };
        for t in [&a, &a, &b, &b] {
            h.fail_deploy(t, &offer).await;
        }
        let failures = |h: &Harness| (h.backoff[&a.mac].failures, h.backoff[&b.mac].failures);
        assert_eq!(failures(&h), (2, 2));

        // Unchanged, both wait out their delay, each showing its own failure; no deploy starts.
        h.reconcile_offer(&offer, &[b.clone(), a.clone()]).await;
        let mut failing = h.deploy_failures();
        failing.sort();
        assert_eq!(failing, vec![Some(a.mac.clone()), Some(b.mac.clone())]);
        assert!(!h.backoff.contains_key("release"));
        assert_eq!(h.failure_detail(&b.mac)["error"], "ssh refused");
        assert_eq!(h.failure_detail(&b.mac)["failures"], 2);

        // A at a new address is tried at once (failing here at the download), with no failure of
        // its old address shown, while B still waits.
        let a_moved = ApGuardTarget {
            ip: Ipv4Addr::new(192, 0, 2, 30),
            ..a.clone()
        };
        h.reconcile_offer(&offer, &[b.clone(), a_moved.clone()]).await;
        let mut failing = h.deploy_failures();
        failing.sort();
        assert_eq!(failing, vec![Some(b.mac.clone()), Some("release".to_owned())]);

        // In the other order too: the failed download doesn't hide the failure of the AP after it.
        h.reconcile_offer(&offer, &[a_moved.clone(), b.clone()]).await;
        let mut failing = h.deploy_failures();
        failing.sort();
        assert_eq!(failing, vec![Some(b.mac.clone()), Some("release".to_owned())]);
        assert_eq!(h.backoff["release"].failures, 1);

        // A's next failure counts from the initial delay; B's count stands.
        h.fail_deploy(&a_moved, &offer).await;
        assert_eq!(failures(&h), (1, 2));

        // So does B's under a new device id (the AP re-adopted).
        let b_readopted = ApGuardTarget {
            device_id: Some("dev-3".into()),
            ..b.clone()
        };
        h.fail_deploy(&b_readopted, &offer).await;
        assert_eq!(failures(&h), (1, 1));

        // A new release while both wait: deployed at once, no old error shown against it.
        let new = GuardReleaseOffer {
            version: "0.1.2".into(),
            ..offer.clone()
        };
        h.reconcile_offer(&new, &[b_readopted.clone(), a_moved.clone()])
            .await;
        assert_eq!(h.deploy_failures(), vec![Some("release".to_owned())]);
        assert_eq!(h.failure_detail("release")["version"], "0.1.2");

        h.running.shutdown().await;
    }

    /// Waits until `edge` holds `ap_guard_deploy_failed` keyed `key`, or no longer does.
    async fn wait_deploy_failure(edge: &Edge, key: &str, held: bool) {
        tokio::time::timeout(Duration::from_secs(30), async {
            while edge.conditions.is_set(AP_GUARD_DEPLOY_FAILED, Some(key)) != held {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("ap_guard_deploy_failed[{key}] never became held={held}"));
    }

    /// Seeds a per-AP failure as [`reconcile_once`] reports it.
    fn seed_ap_failure(edge: &Edge, mac: &str) {
        edge.conditions.sync_kinds(
            Source::ApGuard,
            &[AP_GUARD_DEPLOY_FAILED],
            &[(
                AP_GUARD_DEPLOY_FAILED.to_owned(),
                Some(mac.to_owned()),
                Some(serde_json::json!({ "error": "deploy failed" })),
            )],
        );
    }

    #[tokio::test]
    async fn a_receiver_bound_again_without_targets_clears_its_failure_and_keeps_ap_failures() {
        let h = Harness::start().await;
        let edge = Arc::clone(&h.running.edge);
        let mac = ap_target().mac;
        seed_ap_failure(&edge, &mac);

        // Core sends no target list, and the configured listen address is taken.
        assert!(edge.ap_guard.desired().targets.is_none());
        let blocker = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let listen = blocker.local_addr().unwrap();
        let cfg = ApGuardConfig {
            listen: Some(listen),
            ..ApGuardConfig::default()
        };
        let worker = tokio::spawn(run(Arc::clone(&edge), cfg));
        wait_deploy_failure(&edge, "receiver", true).await;
        assert!(edge.conditions.is_set(AP_GUARD_DEPLOY_FAILED, Some(mac.as_str())));

        // The address is free again: the receiver binds it and its failure clears.
        drop(blocker);
        edge.ap_guard.wake();
        wait_deploy_failure(&edge, "receiver", false).await;
        tokio::net::TcpStream::connect(listen)
            .await
            .expect("the receiver listens");
        assert!(edge.conditions.is_set(AP_GUARD_DEPLOY_FAILED, Some(mac.as_str())));

        worker.abort();
        h.running.shutdown().await;
    }

    #[tokio::test]
    async fn a_receiver_failure_clears_when_withdrawn_targets_leave_no_listener() {
        let h = Harness::start().await;
        let edge = Arc::clone(&h.running.edge);
        let mac = ap_target().mac;
        seed_ap_failure(&edge, &mac);

        // The receiver fails before it binds anything: its reports directory is a file.
        let rep_dir = reports_dir(&edge.layout.root);
        std::fs::create_dir_all(rep_dir.parent().unwrap()).unwrap();
        std::fs::write(&rep_dir, b"").unwrap();

        // No configured or remembered listener: a target on loopback routes to 127.0.0.1.
        let target = ApGuardTarget {
            ip: Ipv4Addr::LOCALHOST,
            ..ap_target()
        };
        assert!(TESTED_AP_GUARD_MODELS.contains(&target.model.as_str()));
        edge.ap_guard.set_desired(ApGuardDesired {
            guard_release: None,
            targets: Some(vec![target]),
        });
        let worker = tokio::spawn(run(Arc::clone(&edge), ApGuardConfig::default()));
        wait_deploy_failure(&edge, "receiver", true).await;
        assert!(edge.conditions.is_set(AP_GUARD_DEPLOY_FAILED, Some(mac.as_str())));

        // Withdrawn, no receiver is wanted: its failure clears.
        edge.ap_guard.withdraw();
        wait_deploy_failure(&edge, "receiver", false).await;
        assert!(edge.conditions.is_set(AP_GUARD_DEPLOY_FAILED, Some(mac.as_str())));

        worker.abort();
        h.running.shutdown().await;
    }
}
