//! Settings (core.md §11) with their defaults, typed accessors and validation.
//!
//! Stored in `core.db` `settings(key, value_json)`, one row per setting key in [`KEYS`] (dotted
//! paths such as `web.port`, or whole objects such as `resolver`). A missing row means the
//! default, so a setting nobody set follows a release's new default (#71). The UI API reads the
//! whole nested [`Settings`] and writes a partial nested object; `null` at a setting key resets
//! it to its default. `null` at the cross-check's section (`{"crosscheck": null}`, [`NULL_RESETS`])
//! resets each of its keys; at any other section it is refused.
//!
//! Cross-entity rules (`dnssec.group`, `web.names` under `lanca.zones`,
//! the cross-check resolver's independence from the upstreams) are checked with the whole model
//! in `config::validate`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use anyhow::{Context, Result, anyhow, bail};
use picket_api::DurationStr;
use picket_api::edge_limits::CORE_NAMES;
use rusqlite::Connection;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

// Compiled-in release public keys (`release_keys`, core.md §11; build-and-test.md §1),
// populated at build time from `PICKET_RELEASE_PUB` / `PICKET_RELEASE_PUB_FILE`.
include!(concat!(env!("OUT_DIR"), "/release_keys.rs"));

/// The compiled-in firmware minimums (`packaging/firmware.json`, see build.rs).
pub const FIRMWARE_JSON: &str = include_str!(concat!(env!("OUT_DIR"), "/firmware.json"));

/// Every stored setting key. A key is the dotted path of a field of [`Settings`].
pub const KEYS: &[&str] = &[
    "web.port",
    "web.tls",
    "web.cert_file",
    "web.key_file",
    "web.names",
    "web.addresses",
    "web.bind",
    "web.session_idle",
    "web.session_lifetime",
    "downloads.port",
    "downloads.bind",
    "downloads.http_port",
    "downloads.public_url",
    "lists.profile_recheck_interval",
    "metrics.enabled",
    "metrics.port",
    "metrics.bind",
    "edge_api.port",
    "edge_api.bind",
    "edge_dns.name",
    "edge_dns.port",
    "edge_dns.dot_port",
    "edge_dns.doh_port",
    "firewall.grace_s",
    "lanca.zones",
    "retention.short_term",
    "retention.long_term",
    "retention.raw_downloads_previous",
    "resolver",
    "feeds.max_download_mib",
    "feeds.max_per_provider",
    "lookups.verdict_delta_s",
    "dnssec.audit.enabled",
    "dnssec.group",
    "dnssec.dedupe_window",
    "dnssec.max_per_minute",
    "crosscheck.enabled",
    "crosscheck.group",
    "crosscheck.negative",
    "crosscheck.sinkhole",
    "crosscheck.dedupe_window",
    "crosscheck.max_per_minute",
    "alerts.evidence_per_alert",
    "alerts.evidence_total_mib",
    "alerts.delays",
    "alerts.feed_stale_days",
    "safety_checks.security",
    "safety_checks.privacy",
    "safety_checks.mixed",
    "safety_checks.major_sites",
];

/// Sections stored per field that `null` resets whole in a patch (`{"crosscheck": null}`): the
/// cross-check was one key before #71, and a reset of it stays one. `null` at any other section
/// is refused, as before.
pub const NULL_RESETS: &[&str] = &["crosscheck"];

/// Keys a plain settings patch may not change: `lanca.zones` stays with the LAN CA's root, so
/// only a rotation changes it, with the new root (core.md §11, `lanca::rotation`).
pub const READ_ONLY_KEYS: &[&str] = &["lanca.zones"];

/// All settings.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Settings {
    pub web: WebSettings,
    pub downloads: DownloadsSettings,
    pub lists: ListsSettings,
    pub metrics: MetricsSettings,
    pub edge_api: EdgeApiSettings,
    pub edge_dns: EdgeDnsSettings,
    pub firewall: FirewallSettings,
    pub lanca: LancaSettings,
    pub retention: RetentionSettings,
    /// Core's own resolver for feed, SQS and lookup-provider hostnames: `system` (the host's), or
    /// `{"group": "<id>"}`, a shared upstream group whose members are all DoT or DoH.
    pub resolver: Resolver,
    pub feeds: FeedsSettings,
    pub lookups: LookupsSettings,
    pub dnssec: DnssecSettings,
    pub crosscheck: Crosscheck,
    pub alerts: AlertsSettings,
    pub safety_checks: SafetyChecksSettings,
}

impl Settings {
    /// Core's own names, for its certificate, its `Host` allowlist and the DNS answers edges give:
    /// `web.names`, or `picket.` and the first LAN CA zone while none is set.
    pub fn web_names(&self) -> Vec<String> {
        let plain = |n: &String| n.trim().trim_end_matches('.').to_ascii_lowercase();
        let mut names: Vec<String> = self.web.names.iter().map(plain).collect();
        if names.is_empty() {
            let zone = self.lanca.zones.first().map_or("home.arpa".into(), plain);
            names.push(format!("picket.{zone}"));
        }
        names
    }
}

/// Global destination-firewall settings shared across all gateways and networks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct FirewallSettings {
    /// Seconds a destination-firewall entry stays open after the DNS answer's TTL expires
    /// (0–86,400, default 120).
    pub grace_s: u32,
}

impl Default for FirewallSettings {
    fn default() -> Self {
        Self {
            grace_s: picket_api::edge_config::DEFAULT_FIREWALL_GRACE_S,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum WebTls {
    /// A certificate from the LAN CA for core's names.
    #[default]
    Managed,
    /// `web.cert_file` and `web.key_file`.
    File,
    /// Plain HTTP: credentials cross the network in clear.
    Off,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct WebSettings {
    /// The administration port: the UI, the UI API and `/healthz`.
    #[schemars(extend("x-picket" = {"applies": "restart"}))]
    pub port: u16,
    /// The address the administration port listens on; none (the default) listens on every
    /// address. Who may reach it is the network's to decide (a firewall, a Core VLAN).
    #[schemars(extend("x-picket" = {"applies": "restart"}))]
    pub bind: Option<IpAddr>,
    /// TLS of every HTTPS port: administration, downloads and metrics.
    #[schemars(extend("x-picket" = {"applies": "restart"}))]
    pub tls: WebTls,
    /// PEM certificate chain for `web.tls = file`.
    #[schemars(extend("x-picket" = {"applies": "restart"}))]
    pub cert_file: Option<String>,
    /// PEM private key for `web.tls = file`.
    #[schemars(extend("x-picket" = {"applies": "restart"}))]
    pub key_file: Option<String>,
    /// Core's own names, under `lanca.zones`: in the web certificate and the `Host` allowlist, and
    /// answered by edges with core's address. Empty: `picket.` and the first zone.
    pub names: Vec<String>,
    /// Additional reachable IP literals for the Host allowlist. Edges answer core's names with
    /// them in place of core's own addresses. This does not change binding or client access.
    pub addresses: Vec<String>,
    /// A UI sign-in ends this long after the last request it made, from any open tab (the UI's
    /// live updates don't count): 5m to 7d. Applies at once, to current sessions too.
    pub session_idle: DurationStr,
    /// A UI sign-in ends this long after it began, however active: at least `web.session_idle`,
    /// at most 30d. Applies at once: a value shorter than this browser's session has lasted signs
    /// it out at its next request.
    pub session_lifetime: DurationStr,
}

impl Default for WebSettings {
    fn default() -> Self {
        Self {
            port: picket_api::edge_api::DEFAULT_WEB_PORT,
            tls: WebTls::Managed,
            cert_file: None,
            key_file: None,
            bind: None,
            names: vec![],
            addresses: vec![],
            session_idle: DurationStr::hours(1),
            session_lifetime: DurationStr::hours(12),
        }
    }
}

/// The downloads port's default.
pub const DEFAULT_DOWNLOADS_PORT: u16 = 8444;
/// The metrics port's default.
pub const DEFAULT_METRICS_PORT: u16 = 9464;

/// The downloads port: what devices and browsers fetch without signing in.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct DownloadsSettings {
    /// The downloads port (`web.tls`): browser lists, the LAN CA root and the browser extension.
    #[schemars(extend("x-picket" = {"applies": "restart"}))]
    pub port: u16,
    /// The address the downloads ports listen on; none (the default) listens on every address.
    #[schemars(extend("x-picket" = {"applies": "restart"}))]
    pub bind: Option<IpAddr>,
    /// Optional plain-HTTP port for `/lists/*` and the LAN CA root only, for devices that don't
    /// trust the LAN CA yet.
    #[schemars(extend("x-picket" = {"applies": "restart"}))]
    pub http_port: Option<u16>,
    /// HTTPS origin advertised for downloads behind a reverse proxy. Does not change the listener.
    pub public_url: Option<String>,
}

impl Default for DownloadsSettings {
    fn default() -> Self {
        Self {
            port: DEFAULT_DOWNLOADS_PORT,
            bind: None,
            http_port: None,
            public_url: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ListsSettings {
    /// The most often a DNS change rebuilds a profile's pruned browser list.
    pub profile_recheck_interval: DurationStr,
}

impl Default for ListsSettings {
    fn default() -> Self {
        Self {
            profile_recheck_interval: DurationStr::minutes(30),
        }
    }
}

/// The Prometheus export (`GET /metrics`) on a port of its own.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct MetricsSettings {
    /// Off (the default): no metrics port listens at all.
    #[schemars(extend("x-picket" = {"applies": "restart"}))]
    pub enabled: bool,
    /// The metrics port (`web.tls`), serving `/metrics` only.
    #[schemars(extend("x-picket" = {"applies": "restart"}))]
    pub port: u16,
    /// The address the metrics port listens on; none (the default) listens on every address.
    #[schemars(extend("x-picket" = {"applies": "restart"}))]
    pub bind: Option<IpAddr>,
}

impl Default for MetricsSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            port: DEFAULT_METRICS_PORT,
            bind: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct EdgeApiSettings {
    /// The edge API port (mTLS).
    #[schemars(extend("x-picket" = {"applies": "restart"}))]
    pub port: u16,
    /// The address the edge API port listens on; none (the default) listens on every address.
    #[schemars(extend("x-picket" = {"applies": "restart"}))]
    pub bind: Option<IpAddr>,
}

impl Default for EdgeApiSettings {
    fn default() -> Self {
        Self {
            port: picket_api::edge_api::DEFAULT_EDGE_PORT,
            bind: None,
        }
    }
}

/// DNS on every edge.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct EdgeDnsSettings {
    /// The name devices use for encrypted DNS (DoT and DoH), the same on every edge: each answers
    /// it with its own address on the client's network. It must be under `lanca.zones`. Unless
    /// set, it is `dns.` and the first of `lanca.zones`. Empty turns DoT and DoH off, and with
    /// them the browser extension's temporary allows.
    pub name: String,
    /// The port every edge answers plain DNS on, over UDP and TCP. Picket's redirects in UniFi
    /// send port 53 there. After a change an edge answers on the old port too, until its redirects
    /// name the new one, unless DNS over TLS or HTTPS takes the old one.
    pub port: u16,
    /// The port every edge answers DNS over TLS on.
    pub dot_port: u16,
    /// The port every edge answers DNS over HTTPS and temporary allow requests on.
    pub doh_port: u16,
}

impl EdgeDnsSettings {
    /// The edges' name unless one is set.
    pub fn default_name(zones: &[String]) -> String {
        format!("dns.{}", zones.first().map_or("home.arpa", String::as_str))
    }

    /// The edges' name as certificates and DNS use it, or `None` while DoT and DoH are off.
    pub fn tls_name(&self) -> Option<String> {
        let name = self.name.trim();
        (!name.is_empty()).then(|| name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase())
    }
}

impl Default for EdgeDnsSettings {
    fn default() -> Self {
        use picket_api::edge_config as edge;
        Self {
            name: Self::default_name(&LancaSettings::default().zones),
            port: edge::DEFAULT_DNS_PORT,
            dot_port: edge::DEFAULT_DOT_PORT,
            doh_port: edge::DEFAULT_DOH_PORT,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct LancaSettings {
    /// The DNS names the LAN CA may sign (default `home.arpa`), first set at `init`.
    /// Changing them rotates the LAN CA to a new root that every device must trust again: a
    /// `PUT settings` with other zones and `lanca.rotate_from` naming the current root
    /// (`lanca.fingerprint`). Nothing holds a rotation up: each edge re-issues from the new root,
    /// an offline one when it reconnects (`lanca.listeners` shows where each listener stands).
    pub zones: Vec<String>,
}

impl Default for LancaSettings {
    fn default() -> Self {
        Self {
            zones: vec!["home.arpa".into()],
        }
    }
}

/// Shared short-term and long-term retention windows (defaults 72h and 60d), plus the
/// per-feed count limit for previous raw downloads (kept separate from time windows).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct RetentionSettings {
    /// Short-term history (default 72h): query logs, edge spools, trial matches, metrics,
    /// superseded bundle and verdict-set versions, feed runs, closed feed entries, earlier raw
    /// downloads, lookup blocks, DNSSEC results, ended temporary allows and expired grants,
    /// configuration changes, edge events, UniFi topology and resolved safety findings.
    pub short_term: DurationStr,
    /// Long-term history (default 60d): feed provider checks, feed checks, feed change
    /// summaries and resolved alerts (aged from resolution time).
    pub long_term: DurationStr,
    /// The most earlier raw downloads kept per feed (0 to 64), the newest first. The download
    /// its entries were last read from is always kept.
    #[schemars(range(max = 64))]
    pub raw_downloads_previous: u32,
}

impl Default for RetentionSettings {
    fn default() -> Self {
        Self {
            short_term: DurationStr::hours(72),
            long_term: DurationStr::days(60),
            raw_downloads_previous: 2,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ResolverName {
    /// The host's resolver.
    #[default]
    System,
}

pub use picket_download::client::resolver::{EncryptedProtocol, ResolverGroup, ResolverUpstream};

/// A shared upstream group by id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GroupRef {
    /// The upstream group's id.
    #[schemars(extend("x-picket-ref" = "upstream_group"))]
    pub group: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum Resolver {
    Named(ResolverName),
    /// An upstream group whose members are all DoT or DoH: core asks them in the group's order
    /// (`failover`) or fastest first (`fastest`), skipping one that failed for 30 s.
    Group(GroupRef),
}

impl Resolver {
    /// The upstream group named, if any.
    pub fn group(&self) -> Option<&str> {
        match self {
            Self::Group(g) => Some(&g.group),
            Self::Named(_) => None,
        }
    }
}

impl Default for Resolver {
    fn default() -> Self {
        Self::Named(ResolverName::System)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct FeedsSettings {
    /// The most MiB of one list, counted decoded. An archive that lists come in has its provider's
    /// `archive_limits`.
    pub max_download_mib: u32,
    /// The most feeds one feed provider may have.
    pub max_per_provider: u32,
}

impl Default for FeedsSettings {
    fn default() -> Self {
        Self {
            max_download_mib: 256,
            max_per_provider: 100,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct LookupsSettings {
    /// The verdict-set delta interval in seconds.
    pub verdict_delta_s: u32,
}

impl Default for LookupsSettings {
    fn default() -> Self {
        Self { verdict_delta_s: 300 }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct DnssecSettings {
    pub audit: DnssecAudit,
    /// The upstream group the audit's chain and fallback queries go to, from core: all DoT or DoH
    /// members, asked in the group's order (#72). It sees every audited name unfiltered. By
    /// default the system `cloudflare` group.
    #[schemars(extend("x-picket-ref" = "upstream_group"))]
    pub group: String,
    /// How long a result is reused for a name core has to look up again, as its answer wasn't logged.
    /// `retention.short_term` limits it. Logged answers are each validated.
    pub dedupe_window: DurationStr,
    /// Network requests per minute (chain lookups and fallback queries).
    pub max_per_minute: u32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct DnssecAudit {
    pub enabled: bool,
}

impl Default for DnssecAudit {
    fn default() -> Self {
        Self { enabled: true }
    }
}

impl Default for DnssecSettings {
    fn default() -> Self {
        Self {
            audit: DnssecAudit::default(),
            group: crate::config::system::CLOUDFLARE_GROUP.into(),
            dedupe_window: DurationStr::hours(24),
            max_per_minute: 120,
        }
    }
}

/// The cross-check of unsigned answers. Off by default: the resolver sees every
/// name checked.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Crosscheck {
    pub enabled: bool,
    /// The upstream group that answers the cross-check: all DoT or DoH members, asked in the
    /// group's order. Each member must be independent of every upstream that forwards queries
    /// (a profile's or a forward zone's group): another operator, IP and registrable TLS domain,
    /// and not one of them.
    #[schemars(extend("x-picket-ref" = "upstream_group"))]
    pub group: Option<String>,
    /// Check unsigned NXDOMAIN and NODATA answers. The DNSSEC audit tells which answers are
    /// unsigned: with `dnssec.audit.enabled` off nothing is checked.
    pub negative: bool,
    pub sinkhole: bool,
    pub dedupe_window: DurationStr,
    pub max_per_minute: u32,
}

impl Default for Crosscheck {
    fn default() -> Self {
        Self {
            enabled: false,
            group: None,
            negative: true,
            sinkhole: true,
            dedupe_window: DurationStr::hours(24),
            max_per_minute: 60,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct AlertsSettings {
    pub evidence_per_alert: u32,
    pub evidence_total_mib: u32,
    /// Alert kind → how long its condition must hold before it fires, 0 (at once)
    /// to 7d; 0 never disables an alert. Only kinds that wait on a condition take one
    /// (`delay.applicable` in GET alert-kinds); a delay for any other kind is refused (422).
    /// Kinds not listed use these defaults: `edge_offline` 5 min; `edge_upstream_down`,
    /// `edge_redirect_missing`, `edge_fw_layout_unknown`, `edge_fw_catch_all` and `edge_name_reader_down` 2 min;
    /// `edge_helper_unreachable`, `edge_proxy_unreachable`, `edge_unifi_assignment`, `edge_unifi_controller`, `edge_unifi_nat`, `edge_state_not_saved`, `edge_update_result_unread` and `edge_activation_failed` 1 min; `edge_ssd_unavailable`, `edge_diag_off_ssd`,
    /// `edge_spool_off_ssd`, `edge_bundles_off_ssd` and `lanca_listener_other_root` 10 min; `edge_cold_unchecked` and `upstream_invalid_spike` 5 min; `feed_down`,
    /// `feed_provider_down`, `feed_files_failing`, `sqs_queue_down` and `dnssec_unavailable` 60 min;
    /// `lookup_provider_down` 15 min; any other kind at once.
    /// A redirect rule that went missing unexpectedly raises `edge_redirect_missing` at once,
    /// whatever its delay, until the edge verifies the redirect again.
    // The defaults: alerts::delayed (a test checks the list above).
    pub delays: BTreeMap<String, DurationStr>,
    /// The days per false `feed_stale` alert its threshold allows.
    pub feed_stale_days: u32,
}

impl Default for AlertsSettings {
    fn default() -> Self {
        Self {
            evidence_per_alert: 1000,
            evidence_total_mib: 128,
            delays: BTreeMap::new(),
            feed_stale_days: 30,
        }
    }
}

impl AlertsSettings {
    /// The effective delay of `kind`: the stored one, else its default (`crate::alerts::kinds`:
    /// only a kind that waits for one can ask).
    pub fn threshold(&self, kind: crate::alerts::Delayed) -> std::time::Duration {
        self.delays
            .get(kind.kind())
            .map(|d| d.as_duration())
            .unwrap_or_else(|| std::time::Duration::from_secs(kind.default_s()))
    }

    /// Whether `kind` has a stored delay.
    pub fn overridden(&self, kind: &str) -> bool {
        self.delays.contains_key(kind)
    }
}

/// Global safety checks: the reference bundles per feed category, and the major sites.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct SafetyChecksSettings {
    /// Reference bundles checked against `security` feeds (unassigned or in block bundles).
    #[schemars(extend("x-picket-ref" = "bundle"))]
    pub security: Vec<String>,
    /// Reference bundles checked against `privacy` feeds (unassigned or in block bundles).
    #[schemars(extend("x-picket-ref" = "bundle"))]
    pub privacy: Vec<String>,
    /// Reference bundles checked against `mixed` feeds (unassigned or in block bundles).
    #[schemars(extend("x-picket-ref" = "bundle"))]
    pub mixed: Vec<String>,
    /// Raise an alert when a feed of a block bundle blocks a site much of the web needs, such as
    /// `google.com` or names below `gstatic.com`, by any of its rules. Default true. It changes no
    /// decision.
    pub major_sites: bool,
}

impl Default for SafetyChecksSettings {
    fn default() -> Self {
        Self {
            security: vec!["warn-common".into()],
            privacy: Vec::new(),
            mixed: Vec::new(),
            major_sites: true,
        }
    }
}

impl SafetyChecksSettings {
    /// Reference bundles configured for feeds of `category`.
    pub fn for_category(&self, category: crate::config::model::Category) -> &[String] {
        match category {
            crate::config::model::Category::Security => &self.security,
            crate::config::model::Category::Privacy => &self.privacy,
            crate::config::model::Category::Mixed => &self.mixed,
        }
    }
}

/// The oldest UniFi OS this release supports on one device model, or the oldest UniFi Network application.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct FirmwareMin {
    /// The UniFi hardware target (e.g. `UCGF`), or `UniFi Network`.
    pub target: String,
    /// The minimum version.
    pub min: String,
}

/// The compiled-in `packaging/firmware.json`.
#[expect(
    clippy::expect_used,
    reason = "build.rs fails the build unless firmware.json is a non-empty array of {target, min}"
)]
pub fn compiled_min_firmware() -> Vec<FirmwareMin> {
    serde_json::from_str(FIRMWARE_JSON).expect("build.rs validated firmware.json")
}

/// The oldest UniFi Network application this release supports.
pub fn min_network_version() -> Option<String> {
    let mut mins = compiled_min_firmware().into_iter();
    mins.find(|m| m.target == "UniFi Network").map(|m| m.min)
}

/// Compiled-in release keys (minisign public key lines), for display and verification.
pub fn release_keys() -> Vec<String> {
    RELEASE_KEYS.iter().map(|l| (*l).to_string()).collect()
}

// ---------------------------------------------------------------------------------------------
// Storage

/// Settings whose default is more open than what an admin may have set: the resolver core asks
/// (system DNS), the group the DNSSEC audit sends every audited name to (Cloudflare's by default,
/// where an admin may have chosen a resolver of their own to keep those names), and the service
/// bind addresses (`None` binds every interface, where an admin may have bound a specific address).
/// A stored row of one that can't be read must never fall back to its default:
/// [`unreadable_fail_closed`].
pub const FAIL_CLOSED: &[&str] = &[
    "resolver",
    "dnssec.group",
    "web.bind",
    "downloads.bind",
    "metrics.bind",
    "edge_api.bind",
];

/// The [`FAIL_CLOSED`] settings whose stored row can't be read (not JSON, or not a value of its
/// type): the shared references refuse to load while any is, so core's resolver builds no client
/// rather than using the open default (decision record 0220).
pub fn unreadable_fail_closed(conn: &Connection) -> Result<Vec<String>> {
    let mut st = conn.prepare("SELECT key, value_json FROM settings")?;
    let rows = st
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let defaults = serde_json::to_value(Settings::default())?;
    let mut bad: Vec<String> = rows
        .into_iter()
        .filter(|(k, _)| FAIL_CLOSED.contains(&k.as_str()))
        .filter(|(k, value)| {
            let Ok(v) = serde_json::from_str::<Value>(value) else {
                return true;
            };
            let mut trial = defaults.clone();
            set_path(&mut trial, k, v);
            serde_json::from_value::<Settings>(trial).is_err()
        })
        .map(|(k, _)| k)
        .collect();
    bad.sort();
    Ok(bad)
}

#[cfg(test)]
mod fail_closed_tests {
    use super::*;

    /// A stored resolver, DNSSEC audit group, or bind address that can't be read is reported, never
    /// its open default.
    #[test]
    fn unreadable_resolvers_are_reported() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch("CREATE TABLE settings (key TEXT PRIMARY KEY, value_json TEXT NOT NULL)")
            .unwrap();
        assert!(unreadable_fail_closed(&c).unwrap().is_empty());
        c.execute_batch(
            "INSERT INTO settings VALUES ('web.bind', '{oops'), ('downloads.bind', '\"not-an-ip\"'),
             ('metrics.bind', '123'), ('edge_api.bind', 'true'), ('resolver', '42'),
             ('dnssec.audit.enabled', 'nope'), ('dnssec.group', '42')",
        )
        .unwrap();
        assert_eq!(
            unreadable_fail_closed(&c).unwrap(),
            [
                "dnssec.group",
                "downloads.bind",
                "edge_api.bind",
                "metrics.bind",
                "resolver",
                "web.bind",
            ]
        );
    }
}

/// The settings in effect with the names of the keys stored in core.db, as one read or write saw
/// them: a key not in `stored` follows its default, even where another value would look the same.
/// Reads as the [`Settings`] it holds.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Snapshot {
    pub settings: Settings,
    /// The keys of [`KEYS`] with a stored value that loaded.
    pub stored: BTreeSet<String>,
}

impl std::ops::Deref for Snapshot {
    type Target = Settings;

    fn deref(&self) -> &Settings {
        &self.settings
    }
}

impl std::ops::DerefMut for Snapshot {
    fn deref_mut(&mut self) -> &mut Settings {
        &mut self.settings
    }
}

impl Snapshot {
    /// The settings' version (`SettingsView.version`, `PUT settings?base_version=…`; ui/API-NEEDS
    /// A-50): a hash of the stored keys' names and every key's effective value. It changes with
    /// every write that changes a value (a LAN CA rotation included) or pins or unpins a key at
    /// its default (#249), and stays with one that changes nothing. The names only, not the
    /// stored values: one keeps the spelling it was saved with (`72h`, `3d`).
    pub fn version(&self) -> String {
        let bytes = serde_json::to_vec(&(&self.stored, flat(&self.settings))).unwrap_or_default();
        blake3::hash(&bytes).to_hex()[..16].to_string()
    }

    /// What the config-change journal compares (#373): every key's effective value, and the
    /// stored keys' names under `stored`, so pinning a key at its default or unpinning it shows
    /// although no value changes. No key of [`KEYS`] is named `stored`.
    pub fn journal_value(&self) -> Value {
        let mut v = serde_json::to_value(flat(&self.settings)).unwrap_or_default();
        if let Value::Object(m) = &mut v {
            m.insert("stored".into(), serde_json::json!(self.stored));
        }
        v
    }

    /// [`apply_patch`] on this snapshot: the one after the patch, and the rows to write.
    pub fn patched(&self, patch: &Value, allow_read_only: bool) -> Result<(Self, Vec<RowChange>)> {
        let (settings, rows) = apply_patch(&self.settings, patch, allow_read_only)?;
        let mut stored = self.stored.clone();
        for (key, v) in &rows {
            if v.is_some() {
                stored.insert(key.clone());
            } else {
                stored.remove(key);
            }
        }
        Ok((Self { settings, stored }.follow_zones(), rows))
    }

    /// The edges' name follows `lanca.zones` unless it is set.
    fn follow_zones(mut self) -> Self {
        if !self.stored.contains("edge_dns.name") {
            self.settings.edge_dns.name = EdgeDnsSettings::default_name(&self.settings.lanca.zones);
        }
        self
    }
}

/// Reads every setting row over the defaults, with the keys whose row loaded.
pub fn load(conn: &Connection) -> Result<Snapshot> {
    let mut st = conn.prepare("SELECT key, value_json FROM settings")?;
    let rows = st
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut tree = serde_json::to_value(Settings::default())?;
    let mut stored = BTreeSet::new();
    for (key, value) in rows {
        if !KEYS.contains(&key.as_str()) {
            // Another release's: kept in the table, ignored here.
            crate::config::unreadable::note(&key);
            continue;
        }
        let v: Value = match serde_json::from_str(&value) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(key, error = %e, "unreadable setting; using its default");
                crate::config::unreadable::note(&key);
                continue;
            }
        };
        set_path(&mut tree, &key, v);
        stored.insert(key);
    }
    match serde_json::from_value::<Settings>(tree.clone()) {
        Ok(settings) => Ok(Snapshot { settings, stored }.follow_zones()),
        Err(e) => {
            // One bad row must not stop core: fall back per key.
            tracing::warn!(error = %e, "stored settings don't parse together; dropping bad keys");
            let mut tree = serde_json::to_value(Settings::default())?;
            let mut stored = BTreeSet::new();
            let mut st = conn.prepare("SELECT key, value_json FROM settings")?;
            let rows = st
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for (key, value) in rows {
                if !KEYS.contains(&key.as_str()) {
                    continue;
                }
                let Ok(v) = serde_json::from_str::<Value>(&value) else {
                    continue;
                };
                let mut trial = tree.clone();
                set_path(&mut trial, &key, v);
                if serde_json::from_value::<Settings>(trial.clone()).is_ok() {
                    tree = trial;
                    stored.insert(key);
                } else {
                    crate::config::unreadable::note(&key);
                }
            }
            Ok(Snapshot {
                settings: serde_json::from_value(tree)?,
                stored,
            }
            .follow_zones())
        }
    }
}

/// One stored row change: `None` deletes the row (back to the default).
pub type RowChange = (String, Option<Value>);

/// Applies a partial nested settings object. Returns the new settings and the rows to write.
pub fn apply_patch(
    current: &Settings,
    patch: &Value,
    allow_read_only: bool,
) -> Result<(Settings, Vec<RowChange>)> {
    let mut changes = Vec::new();
    collect_changes(patch, "", &mut changes)?;
    let mut tree = serde_json::to_value(current)?;
    let defaults = serde_json::to_value(Settings::default())?;
    for (key, v) in &mut changes {
        if key == "web.addresses"
            && let Some(value) = v.as_mut()
        {
            let addresses: Vec<String> =
                serde_json::from_value(value.clone()).context("invalid web.addresses")?;
            *value = serde_json::to_value(normalize_web_addresses(&addresses)?)?;
        }
        if !allow_read_only && READ_ONLY_KEYS.contains(&key.as_str()) {
            bail!("{key} can't be changed here: it is fixed at init and stays with the LAN CA");
        }
        let value = match v {
            Some(v) => v.clone(),
            None => get_path(&defaults, key).cloned().unwrap_or(Value::Null),
        };
        set_path(&mut tree, key, value);
    }
    let new: Settings = serde_json::from_value(tree).context("invalid settings")?;
    Ok((new, changes))
}

fn collect_changes(v: &Value, prefix: &str, out: &mut Vec<RowChange>) -> Result<()> {
    let Value::Object(map) = v else {
        bail!("settings must be a JSON object");
    };
    for (k, val) in map {
        let key = if prefix.is_empty() {
            k.clone()
        } else {
            format!("{prefix}.{k}")
        };
        let section = format!("{key}.");
        if KEYS.contains(&key.as_str()) {
            out.push((key, if val.is_null() { None } else { Some(val.clone()) }));
        } else if KEYS.iter().any(|known| known.starts_with(&section)) && val.is_object() {
            collect_changes(val, &key, out)?;
        } else if val.is_null() && NULL_RESETS.contains(&key.as_str()) {
            // A section stored per field that a patch may reset whole: every key under it back
            // to its default (#71).
            out.extend(
                KEYS.iter()
                    .filter(|known| known.starts_with(&section))
                    .map(|known| ((*known).to_string(), None)),
            );
        } else {
            bail!("unknown setting {key}");
        }
    }
    Ok(())
}

/// Writes row changes inside the caller's transaction.
pub fn write_rows(tx: &rusqlite::Transaction<'_>, rows: &[RowChange]) -> Result<()> {
    for (key, v) in rows {
        match v {
            Some(v) => {
                tx.execute(
                    "INSERT INTO settings(key, value_json) VALUES (?1, ?2)
                     ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
                    rusqlite::params![key, serde_json::to_string(v)?],
                )?;
            }
            None => {
                tx.execute("DELETE FROM settings WHERE key = ?1", [key])?;
            }
        }
    }
    Ok(())
}

/// The effective value of every key, flat (used for config-change diffs).
pub fn flat(settings: &Settings) -> BTreeMap<String, Value> {
    let tree = serde_json::to_value(settings).unwrap_or(Value::Null);
    KEYS.iter()
        .map(|k| (k.to_string(), get_path(&tree, k).cloned().unwrap_or(Value::Null)))
        .collect()
}

fn set_path(tree: &mut Value, key: &str, v: Value) {
    let mut cur = tree;
    let parts: Vec<&str> = key.split('.').collect();
    for (i, p) in parts.iter().enumerate() {
        if i == parts.len() - 1 {
            if let Value::Object(m) = cur {
                m.insert((*p).to_string(), v);
            }
            return;
        }
        if !cur.get(*p).is_some_and(Value::is_object) {
            if let Value::Object(m) = cur {
                m.insert((*p).to_string(), Value::Object(Default::default()));
            } else {
                return;
            }
        }
        match cur.get_mut(*p) {
            Some(next) => cur = next,
            None => return,
        }
    }
}

fn get_path<'a>(tree: &'a Value, key: &str) -> Option<&'a Value> {
    key.split('.').try_fold(tree, |cur, p| cur.get(p))
}

// ---------------------------------------------------------------------------------------------
// Validation of settings on their own

/// Parse exact reachable address literals and normalize IPv4-mapped IPv6 to IPv4.
pub fn normalize_web_addresses(addresses: &[String]) -> Result<Vec<String>> {
    if addresses.len() > CORE_NAMES {
        bail!("web.addresses holds at most {CORE_NAMES}");
    }
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for address in addresses {
        let ip = address
            .parse::<IpAddr>()
            .map(crate::net::canonical_ip)
            .map_err(|_| anyhow!("{address:?} is not an IP address literal"))?;
        if picket_api::is_unspecified(ip)
            || ip.is_multicast()
            || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
        {
            bail!("{address:?} is not a unicast address");
        }
        let canonical = ip.to_string();
        if seen.insert(ip) {
            out.push(canonical);
        }
    }
    Ok(out)
}

/// Whether a port's bind address can be bound as written: one unicast address of this host's.
/// Every address is `null`, not `0.0.0.0` or `::`; an IPv6 link-local address would need an
/// interface, which an address alone doesn't name.
pub fn check_bind(ip: IpAddr) -> std::result::Result<(), String> {
    if picket_api::is_unspecified(ip) {
        return Err(format!(
            "{ip} is every address: leave the bind address empty instead"
        ));
    }
    if ip.is_multicast() || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast()) {
        return Err(format!("{ip} is not a unicast address"));
    }
    if let IpAddr::V6(v6) = ip {
        if v6.to_ipv4_mapped().is_some() {
            return Err(format!("write {ip} as its IPv4 address"));
        }
        if v6.is_unicast_link_local() {
            return Err(format!(
                "{ip} is link-local, which needs an interface: use another of core's addresses"
            ));
        }
    }
    Ok(())
}

/// A settings problem: the key and a message.
pub type SettingIssue = (String, String);

/// Each port (its key, what it is for, its number) is set and differs from the ones before it.
fn check_ports(ports: &[(&str, &str, u16)], err: &mut impl FnMut(&str, String)) {
    for (i, (key, what, port)) in ports.iter().enumerate() {
        if *port == 0 {
            err(key, format!("{what} can't be 0"));
        } else if let Some((_, other, _)) = ports[..i].iter().find(|(_, _, p)| p == port) {
            err(key, format!("{what} must differ from {other}"));
        }
    }
}

/// Why the edges can't use `name`: every edge gets a certificate for it and its `*.name`. Edges are
/// untrusted, so that must not cover a whole zone or one of core's own names
/// ([`Settings::web_names`]): an edge could then present a LAN CA certificate for core's UI.
pub fn edge_name_problem(dns: &EdgeDnsSettings, zones: &[String], web_names: &[String]) -> Option<String> {
    let name = dns.tls_name()?;
    if name.starts_with("*.") || !crate::lanca::is_dns_name(&name) {
        return Some(format!("{:?} is not a DNS name", dns.name));
    }
    if !crate::lanca::name_under_zones(&name, zones) {
        return Some(format!(
            "{name:?} is not under lanca.zones ({}); the LAN CA can't sign it",
            zones.join(", ")
        ));
    }
    if zones.contains(&name) {
        return Some(format!(
            "{name:?} is a lanca zone itself; its certificate's *.{name} would cover every name in the zone, \
             core's included: use a name under it (e.g. dns.{name})"
        ));
    }
    web_names.iter().find_map(|w| {
        (*w == name || w.split_once('.').is_some_and(|(_, parent)| parent == name))
            .then(|| format!("{name:?}'s certificate (with *.{name}) would cover core's own name {w:?}"))
    })
}

/// Checks every setting's range and syntax (cross-entity rules live in `config::validate`).
pub fn validate(s: &Settings) -> Vec<SettingIssue> {
    let mut out: Vec<SettingIssue> = Vec::new();
    let mut err = |k: &str, m: String| out.push((k.to_string(), m));

    // Every port core listens on: each set and each its own. A port is checked against the ones
    // listed before it, so the later key carries the message.
    let mut ports: Vec<(&str, &str, u16)> = vec![
        ("web.port", "the administration port", s.web.port),
        ("edge_api.port", "the edge API port", s.edge_api.port),
        ("downloads.port", "the downloads port", s.downloads.port),
    ];
    if let Some(p) = s.downloads.http_port {
        ports.push(("downloads.http_port", "the plain-HTTP downloads port", p));
    }
    if s.metrics.enabled {
        ports.push(("metrics.port", "the metrics port", s.metrics.port));
    }
    check_ports(&ports, &mut err);
    let d = &s.edge_dns;
    let mut ports = vec![("edge_dns.port", "the edges' DNS port", d.port)];
    if d.tls_name().is_some() {
        ports.push(("edge_dns.dot_port", "the edges' DoT port", d.dot_port));
        ports.push(("edge_dns.doh_port", "the edges' DoH port", d.doh_port));
    }
    check_ports(&ports, &mut err);
    for (key, bind) in [
        ("web.bind", s.web.bind),
        ("edge_api.bind", s.edge_api.bind),
        ("downloads.bind", s.downloads.bind),
        ("metrics.bind", s.metrics.bind),
    ] {
        if let Some(ip) = bind
            && let Err(e) = check_bind(ip)
        {
            err(key, e);
        }
    }
    if let Some(origin) = &s.downloads.public_url
        && !reqwest::Url::parse(origin).is_ok_and(|url| {
            url.scheme() == "https" && url.origin().ascii_serialization() == origin.trim_end_matches('/')
        })
    {
        err("downloads.public_url", "Use a canonical HTTPS origin such as https://downloads.example without a path, credentials, query or fragment.".into());
    }
    if s.web.tls == WebTls::File {
        for (k, v) in [
            ("web.cert_file", &s.web.cert_file),
            ("web.key_file", &s.web.key_file),
        ] {
            match v {
                Some(p) if p.starts_with('/') => {}
                _ => err(k, format!("{k} must be an absolute path when web.tls is file")),
            }
        }
    }
    if let Err(e) = normalize_web_addresses(&s.web.addresses) {
        err("web.addresses", e.to_string());
    }
    let (idle, lifetime) = (s.web.session_idle.as_secs(), s.web.session_lifetime.as_secs());
    if !(300..=7 * 86_400).contains(&idle) {
        err("web.session_idle", "must be between 5m and 7d".into());
    }
    if lifetime < idle || lifetime > 30 * 86_400 {
        err(
            "web.session_lifetime",
            "must be at least web.session_idle and at most 30d".into(),
        );
    }
    // The limit keeps the interval small enough to add to a clock's time.
    if !(60..=7 * 86_400).contains(&s.lists.profile_recheck_interval.as_secs()) {
        err(
            "lists.profile_recheck_interval",
            "must be between 1m and 7d".into(),
        );
    }
    match crate::lanca::normalize_zones(&s.lanca.zones) {
        Ok(z) => {
            // `picket.` in front of a zone can pass a name's longest.
            for n in s
                .web_names()
                .iter()
                .filter(|n| s.web.names.is_empty() && !crate::lanca::is_dns_name(n))
            {
                err(
                    "lanca.zones",
                    format!("core's name would be {n:?}, which is too long: set web.names"),
                );
            }
            if s.web.names.len() > CORE_NAMES {
                err("web.names", format!("web.names holds at most {CORE_NAMES}"));
            }
            for n in &s.web.names {
                if !crate::lanca::name_under_zones(n, &z) || n.starts_with("*.") {
                    err(
                        "web.names",
                        format!("{n:?} is not a name under lanca.zones ({})", z.join(", ")),
                    );
                }
            }
            if let Some(problem) = edge_name_problem(&s.edge_dns, &z, &s.web_names()) {
                err("edge_dns.name", problem);
            }
        }
        Err(e) => err("lanca.zones", e.to_string()),
    }
    let r = &s.retention;
    for (k, d) in [
        ("retention.short_term", r.short_term),
        ("retention.long_term", r.long_term),
    ] {
        if d.as_secs() < 3600 || d.as_secs() > 366 * 86_400 {
            err(k, "a retention window must be between 1h and 366d".into());
        }
    }
    // The group itself (that it exists and is all DoT or DoH) is checked with the model
    // (`config::validate`).
    if let Resolver::Group(g) = &s.resolver
        && g.group.trim().is_empty()
    {
        err("resolver", "name the upstream group".into());
    }
    if r.raw_downloads_previous > 64 {
        err(
            "retention.raw_downloads_previous",
            "must be between 0 and 64".into(),
        );
    }
    let max = crate::modules::download::MAX_DOWNLOAD_MIB;
    if !(1..=max).contains(&s.feeds.max_download_mib) {
        err("feeds.max_download_mib", format!("must be between 1 and {max}"));
    }
    if !(1..=1000).contains(&s.feeds.max_per_provider) {
        err("feeds.max_per_provider", "must be between 1 and 1000".into());
    }
    if !(10..=86_400).contains(&s.lookups.verdict_delta_s) {
        err("lookups.verdict_delta_s", "must be between 10 and 86400".into());
    }
    if s.dnssec.group.trim().is_empty() {
        err("dnssec.group", "name the upstream group".into());
    }
    check_window("dnssec.dedupe_window", s.dnssec.dedupe_window, &mut err);
    if !(1..=100_000).contains(&s.dnssec.max_per_minute) {
        err("dnssec.max_per_minute", "must be between 1 and 100000".into());
    }
    let c = &s.crosscheck;
    match c.group.as_deref().map(str::trim) {
        Some("") => err("crosscheck.group", "name the cross-check's upstream group".into()),
        None if c.enabled => err(
            "crosscheck.group",
            "the cross-check needs an upstream group".into(),
        ),
        _ => {}
    }
    check_window("crosscheck.dedupe_window", c.dedupe_window, &mut err);
    if !(1..=100_000).contains(&c.max_per_minute) {
        err("crosscheck.max_per_minute", "must be between 1 and 100000".into());
    }
    if !(10..=100_000).contains(&s.alerts.evidence_per_alert) {
        err(
            "alerts.evidence_per_alert",
            "must be between 10 and 100000".into(),
        );
    }
    if !(1..=65_536).contains(&s.alerts.evidence_total_mib) {
        err("alerts.evidence_total_mib", "must be between 1 and 65536".into());
    }
    if !(1..=3650).contains(&s.alerts.feed_stale_days) {
        err("alerts.feed_stale_days", "must be between 1 and 3650".into());
    }
    if s.firewall.grace_s > picket_api::edge_config::MAX_FIREWALL_GRACE_S {
        err(
            "firewall.grace_s",
            format!(
                "must be at most {}",
                picket_api::edge_config::MAX_FIREWALL_GRACE_S
            ),
        );
    }
    for (kind, d) in &s.alerts.delays {
        match crate::alerts::kinds::get(kind).map(|k| k.delay) {
            None => err("alerts.delays", format!("unknown alert kind {kind:?}")),
            // #127: a delay the kind's raise never reads would be accepted and change nothing.
            Some(crate::alerts::kinds::Delay::Immediate(why)) => err(
                "alerts.delays",
                format!("{kind} takes no delay: {why} Remove it from alerts.delays."),
            ),
            Some(crate::alerts::kinds::Delay::Waits(_)) => {}
        }
        if d.as_secs() > crate::alerts::kinds::MAX_DELAY_S {
            err("alerts.delays", format!("the threshold of {kind} is over 7d"));
        }
    }
    for (key, bundles) in [
        ("safety_checks.security", &s.safety_checks.security),
        ("safety_checks.privacy", &s.safety_checks.privacy),
        ("safety_checks.mixed", &s.safety_checks.mixed),
    ] {
        if bundles.len() > 64 {
            err(key, "at most 64 reference bundles per category".into());
        }
        let mut seen = BTreeSet::new();
        for b in bundles {
            if b.trim().is_empty() {
                err(key, "reference bundle id cannot be empty".into());
            } else if !seen.insert(b.as_str()) {
                err(key, format!("duplicate reference bundle {b:?}"));
            }
        }
    }
    out
}

fn check_window(key: &str, d: DurationStr, err: &mut impl FnMut(&str, String)) {
    if d.as_secs() < 60 || d.as_secs() > 30 * 86_400 {
        err(key, "the dedupe window must be between 1m and 30d".into());
    }
}

/// Parses a UniFi OS version such as `6.0.17` (leading `v` allowed) into numeric parts.
pub fn parse_firmware_version(s: &str) -> Option<Vec<u64>> {
    let s = s.trim().trim_start_matches('v');
    if s.is_empty() || s.len() > 64 {
        return None;
    }
    s.split('.')
        .map(|p| p.parse::<u64>().ok())
        .collect::<Option<Vec<_>>>()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn web_address_patch_canonicalizes_each_written_row() {
        let patch = serde_json::json!({"web": {"addresses": ["192.168.1.1"]}, "web.addresses": ["::ffff:192.168.1.2", "192.168.1.2"]});
        let (s, rows) = apply_patch(&Settings::default(), &patch, false).unwrap();
        assert_eq!(s.web.addresses, ["192.168.1.2"]);
        assert_eq!(rows.last().unwrap().1, Some(serde_json::json!(["192.168.1.2"])));
    }

    #[test]
    fn web_address_literals_are_validated_and_canonicalized() {
        let values = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            normalize_web_addresses(&values(&["192.168.1.5", "::ffff:192.168.1.5", "FD00:0:0::1"])).unwrap(),
            values(&["192.168.1.5", "fd00::1"])
        );
        for bad in [
            "example.com",
            "https://10.0.0.1",
            "10.0.0.1:443",
            "10.0.0.0/8",
            "0.0.0.0",
            "::",
            "::ffff:0.0.0.0",
            "224.0.0.1",
            "ff02::1",
            "255.255.255.255",
            " 10.0.0.1",
        ] {
            assert!(normalize_web_addresses(&values(&[bad])).is_err(), "{bad}");
        }
    }

    #[test]
    fn resolver_is_system_or_a_group() {
        let r: Resolver = serde_json::from_value(serde_json::json!({"group": "quad9"})).unwrap();
        assert_eq!(r.group(), Some("quad9"));
        let r: Resolver = serde_json::from_value(serde_json::json!("system")).unwrap();
        assert_eq!(r.group(), None);
        // The inline upstream form is gone (#11): an endpoint is a shared upstream now.
        assert!(
            serde_json::from_value::<Resolver>(
                serde_json::json!({"protocol": "dot", "ip": "9.9.9.9", "tls_host": "dns.quad9.net"})
            )
            .is_err()
        );
        let s = Settings {
            resolver: Resolver::Group(GroupRef { group: " ".into() }),
            ..Default::default()
        };
        assert!(validate(&s).iter().any(|(k, _)| k == "resolver"));
    }

    #[test]
    fn defaults_roundtrip_and_are_valid() {
        let s = Settings::default();
        assert_eq!(s.web.port, 8443);
        assert_eq!(s.edge_api.port, 7443);
        assert_eq!(s.lanca.zones, vec!["home.arpa"]);
        assert_eq!(s.retention.short_term.as_secs(), 72 * 3600);
        assert_eq!(s.retention.long_term.as_secs(), 60 * 86_400);
        assert_eq!(s.retention.raw_downloads_previous, 2);
        assert!(!s.crosscheck.enabled);
        assert!(validate(&s).is_empty(), "{:?}", validate(&s));
        let v = serde_json::to_value(&s).unwrap();
        let back: Settings = serde_json::from_value(v).unwrap();
        assert_eq!(s, back);
        assert_eq!(serde_json::to_value(&s.resolver).unwrap(), "system");
        assert_eq!(
            s.alerts.threshold(crate::alerts::delayed::EDGE_OFFLINE).as_secs(),
            300
        );
        assert_eq!(
            s.alerts
                .threshold(crate::alerts::delayed::EDGE_FW_DRIFT)
                .as_secs(),
            0
        );
    }

    #[test]
    fn every_key_is_a_path() {
        let tree = serde_json::to_value(Settings::default()).unwrap();
        for k in KEYS {
            assert!(get_path(&tree, k).is_some(), "{k}");
        }
    }

    #[test]
    fn patch_and_reset() {
        let s = Settings::default();
        let (s2, rows) = apply_patch(&s, &serde_json::json!({"web": {"port": 9443}}), false).unwrap();
        assert_eq!(s2.web.port, 9443);
        assert_eq!(
            rows,
            vec![("web.port".to_string(), Some(serde_json::json!(9443)))]
        );
        let (s3, rows) = apply_patch(&s2, &serde_json::json!({"web": {"port": null}}), false).unwrap();
        assert_eq!(s3.web.port, 8443);
        assert_eq!(rows[0].1, None);
        assert!(apply_patch(&s, &serde_json::json!({"web": {"nope": 1}}), false).is_err());
        assert!(apply_patch(&s, &serde_json::json!({"lanca": {"zones": ["x.arpa"]}}), false).is_err());
        assert!(apply_patch(&s, &serde_json::json!({"web": {"port": "x"}}), false).is_err());
        let (s4, _) = apply_patch(
            &s,
            &serde_json::json!({"crosscheck": {"enabled": true, "group": "quad9-10"}}),
            false,
        )
        .unwrap();
        assert!(s4.crosscheck.enabled);
        assert_eq!(s4.crosscheck.group.as_deref(), Some("quad9-10"));
        assert!(validate(&s4).is_empty());
        let (s5, rows) =
            apply_patch(&s, &serde_json::json!({"crosscheck": {"enabled": true}}), false).unwrap();
        assert!(
            validate(&s5)
                .iter()
                .any(|(k, m)| k == "crosscheck.group" && m.contains("upstream group"))
        );
        // #71: one field is one row; the others keep following their defaults.
        assert_eq!(
            rows,
            [("crosscheck.enabled".to_string(), Some(serde_json::json!(true)))]
        );
        // A section reset puts every key in it back.
        let (s6, rows) = apply_patch(&s4, &serde_json::json!({"crosscheck": null}), false).unwrap();
        assert_eq!(s6.crosscheck, Crosscheck::default());
        assert_eq!(rows.len(), 6);
        assert!(
            rows.iter()
                .all(|(k, v)| k.starts_with("crosscheck.") && v.is_none())
        );
        // Only the cross-check's: a null section anywhere else is refused, as before #71.
        for section in ["web", "retention", "dnssec", "alerts"] {
            assert!(
                apply_patch(&s4, &serde_json::json!({section: null}), false).is_err(),
                "{section}"
            );
        }
        // A field reset stays a field reset.
        let (_, rows) = apply_patch(&s4, &serde_json::json!({"crosscheck": {"group": null}}), false).unwrap();
        assert_eq!(rows, [("crosscheck.group".to_string(), None)]);
    }

    #[test]
    fn validation_catches_bad_values() {
        let mut s = Settings::default();
        s.web.names = vec!["core.example.com".into()];
        s.edge_api.port = 8443;
        s.crosscheck.enabled = true;
        let issues = validate(&s);
        let keys: Vec<&str> = issues.iter().map(|(k, _)| k.as_str()).collect();
        for k in ["web.names", "edge_api.port", "crosscheck.group"] {
            assert!(keys.contains(&k), "{k} in {issues:?}");
        }
        // A zone `picket.` doesn't fit in front of.
        let mut s = Settings::default();
        s.edge_dns.name.clear();
        s.lanca.zones = vec![format!("{0}.{0}.{0}.{1}", "a".repeat(61), "b".repeat(63))];
        let issues = validate(&s);
        assert!(issues.iter().any(|(k, _)| k == "lanca.zones"), "{issues:?}");
        s.web.names = vec![format!("ui.{}", s.lanca.zones[0])];
        assert_eq!(validate(&s), []);
    }

    #[test]
    fn every_listener_has_a_port_of_its_own() {
        let keys = |patch: Value| {
            let (s, _) = apply_patch(&Settings::default(), &patch, false).unwrap();
            validate(&s).into_iter().map(|(k, _)| k).collect::<Vec<_>>()
        };
        let d = Settings::default();
        assert_eq!(d.downloads.port, DEFAULT_DOWNLOADS_PORT);
        assert!(
            keys(serde_json::json!({"downloads":{"public_url":"https://files.example:8080/"}})).is_empty()
        );
        for invalid in [
            "https://x.example/list",
            "http://x.example",
            "https://x.example?q",
            "https://user@x.example",
        ] {
            assert_eq!(
                keys(serde_json::json!({"downloads":{"public_url":invalid}})),
                ["downloads.public_url"]
            );
        }
        assert!(!d.metrics.enabled, "metrics are off by default");
        assert_eq!(d.web.bind, None);
        // A disabled metrics port may share a number; an enabled one may not.
        assert!(keys(serde_json::json!({"metrics": {"port": 8443}})).is_empty());
        assert_eq!(
            keys(serde_json::json!({"metrics": {"enabled": true, "port": 8443}})),
            ["metrics.port"]
        );
        assert_eq!(
            keys(serde_json::json!({"downloads": {"port": 7443}})),
            ["downloads.port"]
        );
        assert_eq!(
            keys(serde_json::json!({"downloads": {"http_port": 8444}})),
            ["downloads.http_port"]
        );
        assert_eq!(
            keys(serde_json::json!({"downloads": {"http_port": 0}})),
            ["downloads.http_port"]
        );
        assert!(
            keys(serde_json::json!({"downloads": {"http_port": 8080}, "metrics": {"enabled": true}}))
                .is_empty()
        );
        // The retired keys are gone.
        for retired in [
            serde_json::json!({"web": {"allow_networks": []}}),
            serde_json::json!({"web": {"http_port": 8080}}),
            serde_json::json!({"lists": {"allow_networks": []}}),
            serde_json::json!({"metrics": {"allow_networks": []}}),
        ] {
            assert!(apply_patch(&d, &retired, false).is_err(), "{retired}");
        }
    }

    #[test]
    fn bind_addresses_are_one_unicast_address() {
        let keys = |patch: Value| {
            let (s, _) = apply_patch(&Settings::default(), &patch, false).unwrap();
            validate(&s).into_iter().map(|(k, _)| k).collect::<Vec<_>>()
        };
        for ok in ["127.0.0.1", "192.168.10.2", "::1", "fd00::2"] {
            assert!(keys(serde_json::json!({"web": {"bind": ok}, "edge_api": {"bind": ok}, "downloads": {"bind": ok}, "metrics": {"bind": ok}})).is_empty(), "{ok}");
        }
        for bad in [
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "255.255.255.255",
            "::ffff:10.0.0.1",
            "fe80::1",
        ] {
            assert_eq!(
                keys(serde_json::json!({"downloads": {"bind": bad}})),
                ["downloads.bind"],
                "{bad}"
            );
            assert_eq!(
                keys(serde_json::json!({"edge_api": {"bind": bad}})),
                ["edge_api.bind"],
                "{bad}"
            );
        }
        for bad in ["core.home.arpa", "10.0.0.1:8443", "10.0.0.0/24"] {
            assert!(
                apply_patch(
                    &Settings::default(),
                    &serde_json::json!({"web": {"bind": bad}}),
                    false
                )
                .is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn the_recheck_interval_is_bounded() {
        for (interval, valid) in [
            (DurationStr(59), false),
            (DurationStr::minutes(1), true),
            (DurationStr::days(7), true),
            (DurationStr::days(8), false),
            (DurationStr(u64::MAX), false),
        ] {
            let mut s = Settings::default();
            s.lists.profile_recheck_interval = interval;
            assert_eq!(validate(&s).is_empty(), valid, "{interval:?}");
        }
    }

    #[test]
    fn session_limits_are_bounded() {
        let check = |idle: DurationStr, lifetime: DurationStr| {
            let mut s = Settings::default();
            s.web.session_idle = idle;
            s.web.session_lifetime = lifetime;
            validate(&s).into_iter().map(|(k, _)| k).collect::<Vec<_>>()
        };
        assert!(validate(&Settings::default()).is_empty());
        assert!(check(DurationStr::minutes(5), DurationStr::minutes(5)).is_empty());
        assert!(check(DurationStr::days(7), DurationStr::days(30)).is_empty());
        assert_eq!(
            check(DurationStr::minutes(4), DurationStr::hours(1)),
            ["web.session_idle"]
        );
        assert_eq!(
            check(DurationStr::days(8), DurationStr::days(30)),
            ["web.session_idle"]
        );
        assert_eq!(
            check(DurationStr::hours(2), DurationStr::hours(1)),
            ["web.session_lifetime"]
        );
        assert_eq!(
            check(DurationStr::hours(1), DurationStr::days(31)),
            ["web.session_lifetime"]
        );
    }

    #[test]
    fn compiled_firmware_is_packaging_firmware_json() {
        // build.rs copies packaging/firmware.json verbatim (no fallback policy).
        assert_eq!(FIRMWARE_JSON, include_str!("../../../packaging/firmware.json"));
        assert!(!compiled_min_firmware().is_empty());
    }

    #[test]
    fn storage_roundtrip() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch("CREATE TABLE settings (key TEXT PRIMARY KEY, value_json TEXT NOT NULL)")
            .unwrap();
        let mut c = c;
        let (s, rows) = Snapshot::default()
            .patched(
                &serde_json::json!({"retention": {"short_term": "48h", "long_term": "30d"}}),
                false,
            )
            .unwrap();
        let tx = c.transaction().unwrap();
        write_rows(&tx, &rows).unwrap();
        tx.commit().unwrap();
        // A newer release's key and a bad row don't break loading, and aren't listed as stored.
        c.execute("INSERT INTO settings VALUES ('future.key', '1')", [])
            .unwrap();
        let loaded = load(&c).unwrap();
        assert_eq!(loaded, s);
        c.execute(
            "UPDATE settings SET value_json = '\"bogus\"' WHERE key = 'retention.short_term'",
            [],
        )
        .unwrap();
        let loaded = load(&c).unwrap();
        assert_eq!(loaded.retention.short_term.as_secs(), 72 * 3600);
        assert_eq!(loaded.retention.long_term.as_secs(), 30 * 86_400);
        assert_eq!(loaded.stored, BTreeSet::from(["retention.long_term".to_string()]));
    }

    /// The version follows the values and the stored keys' names, not a stored value's spelling.
    #[test]
    fn the_version_changes_with_a_pin_and_its_removal() {
        let patch = |s: &Snapshot, p: Value| s.patched(&p, false).unwrap().0;
        let inherited = Snapshot::default();
        let pinned = patch(
            &inherited,
            serde_json::json!({"retention": {"short_term": "72h"}}),
        );
        assert_eq!(pinned.settings, inherited.settings);
        assert_ne!(pinned.version(), inherited.version());
        let respelled = patch(&pinned, serde_json::json!({"retention": {"short_term": "3d"}}));
        assert_eq!(respelled.version(), pinned.version());
        let unpinned = patch(&pinned, serde_json::json!({"retention": {"short_term": null}}));
        assert_eq!(unpinned.version(), inherited.version());
    }

    #[test]
    fn compiled_release_keys_are_valid() {
        for k in release_keys() {
            assert!(minisign_verify::PublicKey::from_base64(&k).is_ok(), "{k:?}");
        }
    }

    #[allow(dead_code, reason = "build script entrypoints are called from build.rs")]
    mod release_key_build_support {
        include!("../../../build-support/release_keys.rs");

        #[test]
        fn parses_single_multi_and_pub_file_formats() {
            let k1 = minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519)
                .unwrap()
                .pk
                .to_base64();
            let k2 = minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519)
                .unwrap()
                .pk
                .to_base64();

            assert_eq!(parse_release_keys(&k1).unwrap(), vec![k1.clone()]);
            assert_eq!(
                parse_release_keys(&format!("untrusted comment: test\n{k1}\n")).unwrap(),
                vec![k1.clone()]
            );
            assert_eq!(
                parse_release_keys(&format!("{k1}, {k2}\n{k1}")).unwrap(),
                vec![k1.clone(), k2.clone()]
            );
            assert_eq!(
                parse_release_keys(&format!(
                    "untrusted comment: old\n{k1}\n\nuntrusted comment: new\n{k2}\n"
                ))
                .unwrap(),
                vec![k1, k2]
            );
            assert!(
                parse_release_keys("untrusted comment: only\n")
                    .unwrap()
                    .is_empty()
            );
        }

        #[test]
        fn rejects_invalid_keys_and_require_flags() {
            for bad in ["not-base64!", "Zm9v", "RWRn", "AAAA"] {
                assert!(parse_release_keys(bad).is_err(), "{bad:?}");
            }
            assert!(!parse_require_flag(None).unwrap());
            assert!(!parse_require_flag(Some("")).unwrap());
            assert!(!parse_require_flag(Some("0")).unwrap());
            assert!(!parse_require_flag(Some("false")).unwrap());
            assert!(parse_require_flag(Some("1")).unwrap());
            assert!(parse_require_flag(Some("TRUE")).unwrap());
            assert!(parse_require_flag(Some("yes")).is_err());
        }
    }

    mod firmware_build_support {
        include!("../../../build-support/firmware.rs");
        include!("../../../build-support/upgrade.rs");

        #[test]
        fn upgrade_floor_is_in_the_ordered_releases_ending_at_this_build() {
            let policy_for = |target: &str, floor: &str, versions: &[&str]| {
                let json = serde_json::json!({"upgrade_floor":floor, "releases":versions});
                upgrade_floor(&json.to_string(), target)
            };
            let policy = |floor: &str, versions: &[&str]| policy_for("2.0.0", floor, versions);
            let releases = ["1.0.2", "1.0.10", "2.0.0"];
            assert_eq!(policy("1.0.10", &releases).unwrap(), "1.0.10");
            assert!(policy("1.0.9", &releases).is_err());
            assert!(policy("1.0.2", &releases[..2]).is_err());
            assert!(policy("2.0.0", &["2.0.0", "2.0.0"]).is_err());
            assert!(policy("2.0.0", &["3.0.0", "2.0.0"]).is_err());
            assert!(policy("2.0.0", &["01.0.0", "2.0.0"]).is_err());
            assert!(policy("2.0.0", &["broken", "2.0.0"]).is_err());
            // A build of 2.0.0 leaves the list as it is, and is never in it.
            assert_eq!(policy_for("2.0.0-rc.1", "2.0.0", &releases).unwrap(), "2.0.0");
            assert!(policy_for("2.0.1-rc.1", "2.0.0", &releases).is_err());
            assert!(policy_for("2.0.0-rc.1", "1.0.2", &releases[..2]).is_err());
            assert!(policy_for("2.0.0-rc.1", "1.0.2", &["1.0.2", "2.0.0-rc.1"]).is_err());
            assert!(policy("2.0.0-rc.1", &["2.0.0-rc.1", "2.0.0"]).is_err());
            assert!(policy("2.0.0", &[]).is_err());
        }

        #[test]
        fn validates_three_component_bounded_versions() {
            let entry = |min: &str| serde_json::json!([{"target": "UCGF", "min": min}]).to_string();
            let max = u64::MAX.to_string();
            let over = (u128::from(u64::MAX) + 1).to_string();
            let valid = [
                "0.0.0".to_string(),
                "6.0.17".to_string(),
                format!("{max}.0.0"),
                format!("0.{max}.0"),
                format!("0.0.{max}"),
            ];
            for v in &valid {
                assert!(validate_firmware(&entry(v)).is_ok(), "{v:?}");
            }
            let invalid = [
                "".to_string(),
                "6".to_string(),
                "6.0".to_string(),
                "6.0.17.1".to_string(),
                "6..17".to_string(),
                "6.0.".to_string(),
                ".6.0".to_string(),
                "v6.0.17".to_string(),
                "+6.0.17".to_string(),
                "-6.0.17".to_string(),
                "6.0.17-rc1".to_string(),
                " 6.0.17".to_string(),
                "6.0.17 ".to_string(),
                "6.0.17\n".to_string(),
                format!("{over}.0.0"),
                format!("0.{over}.0"),
                format!("0.0.{over}"),
            ];
            for v in &invalid {
                assert!(validate_firmware(&entry(v)).is_err(), "{v:?}");
            }
        }

        #[test]
        fn rejects_invalid_firmware_json_shapes() {
            for bad in [
                "not json",
                "{}",
                "[]",
                "[42]",
                r#"[{"target": "UCGF", "min": "6.0.17", "extra": 1}]"#,
                r#"[{"target": "", "min": "6.0.17"}]"#,
                r#"[{"min": "6.0.17"}]"#,
                r#"[{"target": "UCGF"}]"#,
                r#"[{"target": "UCGF", "min": 6}]"#,
                r#"[{"target": "UCGF", "min": "6.0.17"}, {"target": "UCGF", "min": "6.0.18"}]"#,
            ] {
                assert!(validate_firmware(bad).is_err(), "{bad}");
            }
        }
    }
}
