//! The configuration model (core.md §2): every entity core stores in `core.db` and the UI API
//! edits. Field descriptions double as UI tooltips (they reach the OpenAPI document through
//! `schemars`).
//!
//! Shapes follow the edge's types where the edge consumes them (`picket_api::edge_config`), plus
//! the core-only fields: a profile's `trial_bundles`, `traffic_alerts.feed_categories`, `traffic_alerts.lookup_providers`,
//! A profile's `trial_bundles`, `traffic_alerts`; an upstream's `operator`; a lookup provider's `category`, `cache_generation`,
//! `preset`; an edge's budgets.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use picket_api::DurationStr;
use picket_api::edge_config::{
    CacheSettings, FirewallConfig, GroupStrategy, Limits, LoggingConfig, LookupSettings, MemoryConfig,
    Profile, UpstreamProtocol, ZoneFallback,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::settings::Snapshot;

/// The whole configuration, loaded at once for validation and rendering.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Model {
    pub modules: crate::modules::Catalogues,
    /// Providers whose last successful check exposed a file listing.
    pub listed_providers: std::collections::BTreeSet<String>,
    /// The settings in effect with the keys stored.
    pub settings: Snapshot,
    pub edges: BTreeMap<String, EdgeDef>,
    pub profiles: BTreeMap<String, ProfileDef>,
    pub proxies: BTreeMap<String, ProxyDef>,
    pub sqs_queues: BTreeMap<String, SqsQueueDef>,
    pub trust_stores: BTreeMap<String, TrustStoreDef>,
    pub upstreams: BTreeMap<String, UpstreamDef>,
    pub upstream_groups: BTreeMap<String, UpstreamGroupDef>,
    pub forward_zones: BTreeMap<String, ForwardZoneDef>,
    pub feed_providers: BTreeMap<String, FeedProviderDef>,
    pub feeds: BTreeMap<String, FeedDef>,
    pub bundles: BTreeMap<String, BundleDef>,
    pub lookup_providers: BTreeMap<String, LookupProviderDef>,
    /// Secret names and whether each has a value; values never live in the model.
    pub secrets: BTreeMap<String, SecretMeta>,
}

// ---------------------------------------------------------------------------------------------
// Edges (core.md §4)

/// A registered edge and its per-edge settings.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct EdgeDef {
    /// Stable id (`[a-z0-9-]`); generated when left out.
    pub id: String,
    pub name: String,
    /// The edge's key fingerprint, `SHA256:…` (from `picket-edge key`).
    pub key: String,
    #[serde(flatten)]
    pub settings: EdgeSettings,
    /// When the edge was added (read-only).
    pub created_at: Option<String>,
    /// What it stores (#71, `config::edge_live`): the settings the admin set, without what it
    /// inherits from the code defaults. Not part of the entity's JSON (`GET
    /// edges/{id}/resolved` serves it).
    #[serde(skip)]
    #[schemars(skip)]
    pub stored: Option<serde_json::Value>,
}

/// Per-edge settings rendered into its `EdgeConfig` (core.md §4, api.md §4).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct EdgeSettings {
    /// Install the offered release automatically.
    pub auto_update: bool,
    /// Read the names of new connections on the gateway, and alert when a device reaches one that
    /// Picket blocks for it (`docs/decisions/0330-names-seen-by-a-sensor.md`).
    pub name_reader: bool,
    /// Per-edge total of in-memory bundle data in MiB.
    pub bundle_budget_mib: u32,
    /// Per-edge total of bundle and verdict-set overlays in MiB.
    pub overlay_budget_mib: u32,
    /// The UI warns when the edge's sync lookup providers' `max_mib` total passes this.
    pub verdict_budget_mib: u32,
    /// How long an answer waits for its firewall entries.
    pub firewall: EdgeFirewall,
    pub unifi: UnifiSettings,
    pub cache: CacheSettings,
    /// Spool and batch settings; `retention_h` always follows core's `retention.short_term`.
    pub logging: LoggingConfig,
    pub limits: Limits,
}

impl Default for EdgeSettings {
    fn default() -> Self {
        Self {
            auto_update: true,
            name_reader: false,
            bundle_budget_mib: MemoryConfig::default().bundle_budget_mib,
            overlay_budget_mib: MemoryConfig::default().overlay_budget_mib,
            verdict_budget_mib: 16,
            firewall: EdgeFirewall::default(),
            unifi: UnifiSettings::default(),
            cache: CacheSettings::default(),
            logging: LoggingConfig::default(),
            limits: Limits::default(),
        }
    }
}

/// An edge's firewall settings (the edge's `FirewallConfig`). Permanent exceptions belong in
/// UniFi: Picket keeps no list of destinations or sources its rules let through.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct EdgeFirewall {
    /// How long an answer waits for the firewall to let its addresses through, in ms (0–2000).
    pub ack_wait_ms: u32,
}

impl Default for EdgeFirewall {
    fn default() -> Self {
        Self {
            ack_wait_ms: FirewallConfig::default().ack_wait_ms,
        }
    }
}

/// An edge's UniFi settings. Its controller and its networks' profiles are set apart
/// (`PUT unifi/controllers/{edge}`, `POST unifi/bindings`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct UnifiSettings {
    /// Destination access per network, by controller id. One with no entry has it off.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<picket_api::unifi_nat::NetworkPolicy>,
}

/// An unknown key that tried to connect (shown under UniFi Devices → New gateway).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PendingEdge {
    /// `SHA256:…`
    pub key: String,
    /// The key in path form (the hash as unpadded base64url), for `edges/pending/{fp}`.
    pub key_path: String,
    pub addr: Option<String>,
    /// The CN of the key's certificate (`picket-edge setup --name`).
    pub claimed_name: Option<String>,
    pub first_seen: String,
    pub last_seen: String,
}

// ---------------------------------------------------------------------------------------------
// Profiles

/// The colour a profile is shown in wherever it is named. None is a colour a state is shown in
/// (green, amber, red, blue, purple), so a profile never reads as working or failed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProfileColour {
    #[default]
    Teal,
    Indigo,
    Orange,
    Pink,
    Olive,
    Cyan,
    Magenta,
    Brown,
}

/// A profile: the edge's fields plus core-only ones.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ProfileDef {
    /// Internal identifier that never changes; UniFi groups and tags, policy tags (`$ctag`),
    /// browser lists and URLs key on it. Use `dns_name` to change the DoH URL and DoT name.
    pub id: String,
    pub name: String,
    /// What it is shown in on every page. Nothing but the UI reads it.
    pub colour: ProfileColour,
    /// System profiles can be edited but not deleted (read-only).
    pub system: bool,
    /// The edge's fields.
    #[serde(flatten)]
    pub edge: Profile,
    /// Block bundles on trial: compiled, never sent to an edge for this profile, checked
    /// against logged queries on core.
    pub trial_bundles: Vec<String>,
    /// Traffic alert rules include blocked queries and answered requests found bad later.
    pub traffic_alerts: TrafficAlerts,
    /// What it stores (#71, `config::profile_live`): the behaviour the admin set, without what it
    /// inherits. Not part of the entity's JSON (`GET profiles/{id}/resolved` serves it).
    #[serde(skip)]
    #[schemars(skip)]
    pub stored: Option<serde_json::Value>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct TrafficAlerts {
    /// Feed categories whose blocks alert (`security`, `privacy`, `mixed`); `[]` turns them off.
    pub feed_categories: Vec<String>,
    /// Lookup provider ids whose Blocks alert; null = every lookup provider whose category is
    /// `security`; `[]` turns them off.
    pub lookup_providers: Option<Vec<String>>,
}

impl Default for TrafficAlerts {
    fn default() -> Self {
        Self {
            feed_categories: vec!["security".into()],
            lookup_providers: None,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Upstreams and forward zones (edge.md §6)

/// Reserving the proxy field prevents API writes and portable imports from silently
/// routing directly on consumers which cannot apply an explicit route: an upstream's route is
/// its group's (#66).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DirectConnection;

impl<'de> Deserialize<'de> for DirectConnection {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if Option::<serde::de::IgnoredAny>::deserialize(deserializer)?.is_some() {
            return Err(serde::de::Error::custom(
                "this consumer does not yet support a proxy; only feed providers support outbound proxies",
            ));
        }
        Ok(Self)
    }
}

/// Protocol spoken to the proxy. Existing objects use SOCKS5.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ProxyProtocol {
    #[default]
    Socks5,
    Http,
    Https,
    /// A TLS relay that requires a client certificate and forwards every connection to one
    /// fixed origin (#327): no proxy protocol, and the destination is never sent.
    #[serde(rename = "mtls_tunnel")]
    MtlsTunnel,
}

/// Where a proxy can be reached from (#66): core, every edge, or listed edges, in any
/// combination. A consumer that runs somewhere outside it can't be saved with the proxy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReachableFrom {
    /// Core reaches it (feed providers, core's lookups and DNS clients); default true.
    #[serde(default = "reachable_from_core")]
    pub core: bool,
    /// The edges that reach it: `"all"`, or a list of edge ids (empty: none).
    #[serde(default)]
    pub edges: EdgeSet,
}

fn reachable_from_core() -> bool {
    true
}

impl Default for ReachableFrom {
    /// Core alone: feed providers on core were the only users of proxies before #66.
    fn default() -> Self {
        Self {
            core: true,
            edges: EdgeSet::default(),
        }
    }
}

impl ReachableFrom {
    pub fn reaches_edge(&self, edge: &str) -> bool {
        match &self.edges {
            EdgeSet::All(_) => true,
            EdgeSet::Listed(ids) => ids.iter().any(|e| e == edge),
        }
    }
}

/// Every edge (`"all"`), or the listed edge ids.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum EdgeSet {
    All(AllEdges),
    Listed(Vec<String>),
}

impl Default for EdgeSet {
    fn default() -> Self {
        Self::Listed(vec![])
    }
}

/// `"all"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum AllEdges {
    All,
}

/// A named outbound proxy. A literal address bootstraps without DNS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(transform = with_revision)]
pub struct ProxyDef {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub protocol: ProxyProtocol,
    /// DNS identity on the HTTPS proxy's or mTLS relay's certificate (sent as SNI, never looked
    /// up). Omit to verify the address IP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_server_name: Option<String>,
    /// Numeric IPv4 or bracketed IPv6 address and TCP port.
    #[serde(deserialize_with = "proxy_address")]
    pub address: std::net::SocketAddr,
    /// Omit for an unauthenticated proxy. An mTLS relay takes its client certificate here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authentication: Option<ProxyAuth>,
    /// HTTPS proxies and mTLS relays: the trust store that vouches for the proxy's own certificate (its
    /// certificates, beside Mozilla's roots unless the store turns those off); never for a
    /// destination inside its tunnel. Omit for the public roots (Mozilla's list).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_store: Option<String>,
    /// Where it can be reached from (#66); default core alone. A save that would run it
    /// somewhere outside this is refused.
    #[serde(default)]
    pub reachable_from: ReachableFrom,
}

/// The revision that a read returns with a definition (`store::for_ui`), for the API's schema.
fn with_revision(schema: &mut schemars::Schema) {
    if let Some(p) = schema.get_mut("properties").and_then(Value::as_object_mut) {
        p.insert("revision".into(), serde_json::json!({
            "type": ["string", "null"],
            "description": "Revision of this definition (32 lowercase hex digits): pass it as `base_revision` to a `PUT`, or a bundle's as `bundle_revision` to the end of a trial, so that the write is refused (`409`) if anything changed since this read (read-only; ignored on save).",
        }));
    }
}

fn proxy_address<'de, D: serde::Deserializer<'de>>(d: D) -> Result<std::net::SocketAddr, D::Error> {
    String::deserialize(d)?.parse().map_err(|_| {
        serde::de::Error::custom(
            "proxy address must be a numeric IPv4 or bracketed IPv6 address with a TCP port",
        )
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged, deny_unknown_fields)]
#[serde(
    expecting = "a proxy password secret reference and exactly one of username or username_secret, or a client_certificate and client_key_secret"
)]
pub enum ProxyAuth {
    SecretUsername {
        /// Global secret reference for the proxy username.
        #[serde(with = "proxy_secret")]
        #[schemars(with = "String")]
        username_secret: String,
        /// Global secret reference for the proxy password.
        #[serde(with = "proxy_secret")]
        #[schemars(with = "String")]
        password_secret: String,
    },
    PlainUsername {
        /// Literal proxy username, visible in configuration and portable exports.
        username: String,
        /// Global secret reference for the proxy password.
        #[serde(with = "proxy_secret")]
        #[schemars(with = "String")]
        password_secret: String,
    },
    /// An mTLS relay's client certificate (#327), shown to the relay only, never to a destination
    /// inside its tunnel.
    ClientCertificate {
        /// PEM certificate chain, visible in configuration and portable exports.
        client_certificate: String,
        /// Global secret reference for its PEM private key.
        #[serde(with = "proxy_secret")]
        #[schemars(with = "String")]
        client_key_secret: String,
    },
}

impl ProxyAuth {
    pub fn secret_fields(&self) -> impl Iterator<Item = (&'static str, &String)> {
        let (first, second) = match self {
            Self::SecretUsername {
                username_secret,
                password_secret,
            } => (
                Some(("authentication.username_secret", username_secret)),
                ("authentication.password_secret", password_secret),
            ),
            Self::PlainUsername { password_secret, .. } => {
                (None, ("authentication.password_secret", password_secret))
            }
            Self::ClientCertificate {
                client_key_secret, ..
            } => (None, ("authentication.client_key_secret", client_key_secret)),
        };
        first.into_iter().chain(std::iter::once(second))
    }

    /// The credentials these secrets give, `value` reading a secret's value by name: what a
    /// proxy is dialed with.
    pub fn credentials(
        &self,
        value: impl Fn(&str) -> Option<String>,
    ) -> Result<picket_proxy::Credentials, &'static str> {
        Ok(match self {
            Self::PlainUsername {
                username,
                password_secret,
            } => picket_proxy::Credentials::Basic(
                username.clone(),
                value(password_secret).ok_or("its password secret has no value")?,
            ),
            Self::SecretUsername {
                username_secret,
                password_secret,
            } => picket_proxy::Credentials::Basic(
                value(username_secret).ok_or("its username secret has no value")?,
                value(password_secret).ok_or("its password secret has no value")?,
            ),
            Self::ClientCertificate {
                client_key_secret, ..
            } => picket_proxy::Credentials::ClientKey(
                value(client_key_secret).ok_or("its client key secret has no value")?,
            ),
        })
    }
}

/// Store and export the same explicit reference syntax as module credentials. Internally
/// keep only the validated name for dependency discovery and secret-source reads.
mod proxy_secret {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(name: &str, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format!("${{secret:{name}}}"))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
        let reference = String::deserialize(deserializer)?;
        reference
            .strip_prefix(picket_lookup::secrets::SECRET_PREFIX)
            .and_then(|tail| tail.strip_suffix('}'))
            .filter(|name| super::super::validate::is_slug(name))
            .map(str::to_owned)
            .ok_or_else(|| {
                serde::de::Error::custom(
                    "proxy credentials must be named secret references of the form ${secret:name}",
                )
            })
    }
}

/// A named trust store (#11, decision record 0220; `config::trust`): PEM certificates that are
/// roots for whatever names it (an upstream, a feed provider's downloads, a lookup provider's
/// HTTPS requests, an HTTPS proxy's own certificate), beside Mozilla's roots unless
/// `mozilla_roots` is off (#73). Trust anchors only: never a key or other secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(transform = with_revision)]
pub struct TrustStoreDef {
    pub id: String,
    pub name: String,
    /// `-----BEGIN CERTIFICATE-----` blocks only (anything else is refused): up to 256
    /// certificates, at most 64 KiB; at least one unless `mozilla_roots` is on. The CA flag isn't
    /// required.
    #[serde(default)]
    pub pem: String,
    /// Mozilla's roots are trusted too (on by default): what names the store trusts Mozilla's
    /// roots plus its certificates. Off: its certificates only. It applies to every consumer of
    /// the store; one that needs the other policy names a second store.
    #[serde(default = "mozilla_roots_default")]
    pub mozilla_roots: bool,
    /// Each certificate as parsed: subject, issuer, validity (read-only; ignored on save).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub certificates: Vec<super::trust::CertificateSummary>,
}

fn mozilla_roots_default() -> bool {
    true
}

/// One resolver endpoint (#11), with live defaults (#12, `config::net_live`): it may name an
/// upstream preset (`preset: {"id", "params"}`, `config::presets`), whose fields apply wherever
/// the upstream doesn't set its own, as this release builds them. A group that names a group
/// preset owns its members (`owner`): built from their presets, read-only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct UpstreamDef {
    #[serde(default, skip_serializing)]
    #[schemars(skip)]
    pub proxy: DirectConnection,
    pub id: String,
    pub name: String,
    pub protocol: UpstreamProtocol,
    /// By IP; never resolved (hard rule 9).
    pub ip: IpAddr,
    pub port: u16,
    /// The TLS name for DoT and DoH.
    pub tls_host: Option<String>,
    /// The DoH path, default `/dns-query`.
    pub path: Option<String>,
    /// DoT and DoH: the id of the trust store this upstream's certificate is checked against (its
    /// certificates, beside Mozilla's roots unless the store turns those off); null = the public
    /// roots (Mozilla's list).
    pub trust_store: Option<String>,
    /// Who runs the service (`cloudflare`, `quad9`, `lan`, …); required for every upstream,
    /// whatever its protocol (`udp` and `tcp` too). One built from a preset inherits its preset's
    /// unless it sets its own, so only a custom upstream must name it. Keeps the cross-check
    /// resolver independent; edges log it with the answers it gives.
    pub operator: Option<String>,
    /// Addresses it answers with when it blocks a name (its block page), at most 16: the
    /// cross-check treats an answer holding one like a sinkhole answer, and an unsigned answer with nothing
    /// else counts as the upstream's block of the name. Its preset
    /// says what the service does; empty when it blocks without a block page.
    pub block_page_ips: Vec<IpAddr>,
    /// The upstream preset it inherits from, `{"id", "params"}`; null for none.
    pub preset: Option<serde_json::Value>,
    /// The group that owns it (read-only): a member of a group preset, `<group>--<slot>`.
    pub owner: Option<String>,
    /// What it stores (#12): the fields the admin set, without what it inherits. Not part of
    /// the entity's JSON (`GET upstreams/{id}/resolved` serves it).
    #[serde(skip)]
    #[schemars(skip)]
    pub stored: Option<serde_json::Value>,
}

impl Default for UpstreamDef {
    fn default() -> Self {
        Self {
            proxy: DirectConnection,
            id: String::new(),
            name: String::new(),
            protocol: UpstreamProtocol::Dot,
            ip: IpAddr::from([0, 0, 0, 0]),
            port: 853,
            tls_host: None,
            path: None,
            trust_store: None,
            operator: None,
            block_page_ips: vec![],
            preset: None,
            owner: None,
            stored: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct UpstreamGroupDef {
    /// Its route (#66): a proxy id its members' DoT and DoH connections are tunneled through,
    /// each to the member's own IP with its own TLS name and trust store; `null` for direct (the
    /// default). Saved, `null` is an explicit direct route and leaving it out inherits;
    /// `GET upstream-groups/{id}/resolved` shows which. A routed group takes only DoT and DoH
    /// members. Edges forwarding queries through the group follow it.
    pub proxy: Option<String>,
    pub id: String,
    pub name: String,
    /// Upstream ids, all plain (`udp`, `tcp`) or all encrypted (DoT, DoH). In the group's JSON:
    /// every member, its preset's members first; in what it stores: its own upstreams.
    pub upstreams: Vec<String>,
    pub strategy: GroupStrategy,
    pub optimistic: bool,
    /// The group preset it inherits from, `{"id", "params"}` (#12, `config::presets`): its
    /// members (owned upstreams `<group>--<slot>`) and strategy; null for none.
    pub preset: Option<serde_json::Value>,
    /// Slots of its preset's members it leaves out (`v6a`, `dot-v6b`, …).
    pub exclude: Vec<String>,
    /// The members its preset gives it (read-only), in order.
    pub members: Vec<String>,
    /// True for Core's built-in system groups (read-only; cannot be deleted).
    #[serde(default)]
    pub system: bool,
    /// What it stores (#12). Not part of the entity's JSON (`GET upstream-groups/{id}/resolved`).
    #[serde(skip)]
    #[schemars(skip)]
    pub stored: Option<serde_json::Value>,
    /// Its preset's members as last built (stored with the group): what it keeps serving if a
    /// release can't build its preset, as it keeps its last definition (`net_live::owned`).
    #[serde(skip)]
    #[schemars(skip)]
    pub owned_last: Vec<UpstreamDef>,
}

impl Default for UpstreamGroupDef {
    fn default() -> Self {
        Self {
            proxy: None,
            id: String::new(),
            name: String::new(),
            upstreams: vec![],
            strategy: GroupStrategy::Fastest,
            optimistic: true,
            preset: None,
            exclude: vec![],
            members: vec![],
            system: false,
            stored: None,
            owned_last: vec![],
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
#[schemars(transform = with_revision)]
pub struct ForwardZoneDef {
    pub id: String,
    /// The DNS zone, e.g. `localdomain` or `1.168.192.in-addr.arpa`.
    pub zone: String,
    /// Upstream group id.
    pub group: String,
    /// `none`: SERVFAIL while the group is down; `default`: fall back to the profile's group.
    pub fallback: ZoneFallback,
}

// ---------------------------------------------------------------------------------------------
// Feeds (feeds.md §1)

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    /// Threats.
    Security,
    /// Ads and tracking.
    Privacy,
    /// Both, or not known.
    #[default]
    Mixed,
}

impl Category {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Security => "security",
            Self::Privacy => "privacy",
            Self::Mixed => "mixed",
        }
    }
}

pub use picket_download::FeedFormat;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum DomainsAs {
    /// AdGuard semantics: the name itself.
    Exact,
    /// The name and its subdomains.
    Subdomains,
}

/// What a line that is only an address or a CIDR block does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum BareIps {
    /// It is an IP rule for exactly those addresses.
    Keep,
    /// It is no rule. The run counts it.
    Ignore,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct FormatOptions {
    /// Require IDNA2008 hostname literals when parsing this feed.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub strict_hostnames: bool,
    /// `plain`, `adblock` and `hosts` formats: how a bare name matches, a line that is only a name
    /// (maybe with stars, `ad*.example.com`) or a blocked name of a hosts list. Single labels and
    /// public suffixes (`com`, `github.io`) always match exactly, and rules that say what they
    /// cover (`||name^`) keep it. `*.name` covers the name too with `subdomains`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domains_as: Option<DomainsAs>,
    /// `plain` and `adblock` formats: what a line that is only an address or a CIDR block does.
    /// Other rules with an address (`||192.0.2.1^`, hosts lines) are not affected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bare_ips: Option<BareIps>,
    /// `plain`, `adblock` and `hosts` formats: block names with an `xn--` label that is no valid
    /// internationalized name as they are written. Without it they are skipped, and each run counts
    /// them as `InvalidPunycode`. An exception of the name (`@@||name^`) takes it either way, a redirect never
    /// does, and `strict_hostnames` refuses every one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub literal_punycode: Option<bool>,
    /// `adblock` format: `||name^` with `$all`, `$document` (or `$doc`) or `$popup`, or several of them, blocks
    /// the name, everything below it and what has it as a CNAME target in DNS too, not in browsers alone,
    /// and `@@||name^$all` exempts them there. Rules with `$important` have their own option, but either turns
    /// on an exception with it. Rules with a path or another option (`$all,domain=…`, `$third-party`), for a
    /// public suffix such as `com`, and exceptions with `$document` or `$popup` stay browser rules. Each run
    /// counts the rules in `all_rules`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub all_as_dns: Option<bool>,
    /// `adblock` format: the same for those with `$important` (`||name^$important,all`). Such a block keeps its priority: only
    /// an exception that is important too undoes it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub important_all_as_dns: Option<bool>,
}

/// An option of [`FormatOptions`] that makes DNS rules reach further than their lines say.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReachOption {
    /// `domains_as: subdomains`: a bare name covers what is below it.
    DomainsAs,
    /// `all_as_dns`: `||name^` with `$all`, `$document` or `$popup`, else a browser rule, covers the name and
    /// what is below it.
    AllAsDns,
    /// `important_all_as_dns`: the same for `||name^$important,all`.
    ImportantAllAsDns,
}

impl FormatOptions {
    /// The options as `format` reads a file: the ones it has, with their defaults (`exact` names,
    /// addresses kept, the others off) where they are left out. Two feeds read a file alike when their formats and
    /// effective options are equal, so comparisons (an import's, a re-ingest's) use these (#195).
    pub fn effective(&self, format: FeedFormat) -> FormatOptions {
        use FeedFormat::{Adblock, Hosts, Plain};
        FormatOptions {
            strict_hostnames: self.strict_hostnames,
            domains_as: matches!(format, Plain | Adblock | Hosts)
                .then(|| self.domains_as.unwrap_or(DomainsAs::Exact)),
            bare_ips: matches!(format, Plain | Adblock).then(|| self.bare_ips.unwrap_or(BareIps::Keep)),
            literal_punycode: matches!(format, Plain | Adblock | Hosts)
                .then(|| self.literal_punycode.unwrap_or(false)),
            all_as_dns: (format == Adblock).then(|| self.all_as_dns.unwrap_or(false)),
            important_all_as_dns: (format == Adblock).then(|| self.important_all_as_dns.unwrap_or(false)),
        }
    }

    /// [`Self::effective`] as a feed stores its settings: every option `format` has, by name.
    pub fn spelled_out(&self, format: FeedFormat) -> serde_json::Map<String, Value> {
        let mut out = serde_json::Map::new();
        out.insert("strict_hostnames".into(), self.strict_hostnames.into());
        out.extend(self.effective(format).set());
        out
    }

    /// What a new downloaded feed starts with where nothing says otherwise. A list of domains is
    /// published to block what is below them, also where some of its lines are Adblock rules; a hosts
    /// row means its one name. `$all`, `$document` and `$popup` rules and names with an invalid `xn--` label block in DNS, as
    /// the list says, but not `$important,all`: a public list has it for names that much of the web
    /// has as a CNAME target (`||cloudflare.net^$important,all`). Addresses among names are often
    /// noise, but not in a list of nothing else (`addresses_only`): left out while that is not known.
    pub fn for_download(format: FeedFormat, addresses_only: Option<bool>) -> FormatOptions {
        let start = FormatOptions {
            domains_as: matches!(format, FeedFormat::Plain | FeedFormat::Adblock)
                .then_some(DomainsAs::Subdomains),
            literal_punycode: Some(true),
            all_as_dns: Some(true),
            ..FormatOptions::default()
        }
        .effective(format);
        let bare_ips = addresses_only.map(|only| if only { BareIps::Keep } else { BareIps::Ignore });
        FormatOptions {
            bare_ips: start.bare_ips.and(bare_ips),
            ..start
        }
    }

    /// The options that make a DNS rule of `format` cover the subdomains of a name whose line does
    /// not say so in DNS.
    pub fn reaching(&self, format: FeedFormat) -> BTreeSet<ReachOption> {
        let read = self.effective(format);
        let domains = (read.domains_as == Some(DomainsAs::Subdomains)).then_some(ReachOption::DomainsAs);
        let all = (read.all_as_dns == Some(true)).then_some(ReachOption::AllAsDns);
        let important = (read.important_all_as_dns == Some(true)).then_some(ReachOption::ImportantAllAsDns);
        domains.into_iter().chain(all).chain(important).collect()
    }

    /// The options that are set, by name.
    pub fn set(&self) -> serde_json::Map<String, Value> {
        match serde_json::to_value(self) {
            Ok(Value::Object(set)) => set,
            _ => serde_json::Map::new(),
        }
    }

    /// The options as the parser takes them, for a file from a provider (`downloaded`) or one a
    /// person wrote.
    pub fn read(&self, downloaded: bool) -> picket_rules::formats::ReadOptions {
        use picket_rules::formats;
        formats::ReadOptions {
            domains_as: match self.domains_as {
                Some(DomainsAs::Subdomains) => formats::DomainsAs::Subdomains,
                _ => formats::DomainsAs::Exact,
            },
            bare_ips: match self.bare_ips {
                Some(BareIps::Ignore) => formats::BareIps::Ignore,
                _ => formats::BareIps::Keep,
            },
            strict_hostnames: self.strict_hostnames,
            literal_punycode: self.literal_punycode.unwrap_or(false),
            all_as_dns: self.all_as_dns.unwrap_or(false),
            important_all_as_dns: self.important_all_as_dns.unwrap_or(false),
            downloaded,
        }
    }

    /// True when `(fa, a)` and `(fb, b)` read a file alike (the same format and effective
    /// options).
    pub fn reads_alike(fa: FeedFormat, a: &FormatOptions, fb: FeedFormat, b: &FormatOptions) -> bool {
        fa == fb && a.effective(fa) == b.effective(fb)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum PolicyOption {
    Drop,
    Keep,
}

/// Which rules beyond plain blocks a feed keeps. Left-out options take the
/// default: `drop` for `redirects` and `client_rules`, `keep` for `browser_changes`; manual
/// feeds keep all three. A dropped rule is dropped whole, never weakened into another.
///
/// Each field's description is the UI's tooltip for its drop/keep switch: the
/// rules it covers with examples, what `keep` lets the feed do, and the default.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct RulePolicy {
    /// Redirects: hosts lines that map a name to another IP (`203.0.113.7 example.com`) and
    /// `$dnsrewrite` rules that return records (`||example.com^$dnsrewrite=203.0.113.7`). An
    /// rcode-only `$dnsrewrite` (`NXDOMAIN`, `REFUSED`, an empty `NOERROR`) is a block and
    /// `@@…$dnsrewrite` only cancels; neither counts. `keep` lets the feed answer a name with an
    /// address or record that no upstream sent. Default `drop` (manual feeds: `keep`).
    pub redirects: Option<PolicyOption>,
    /// Client rules: any rule with `$client` or `$ctag` (`||example.com^$client=192.168.1.20`,
    /// `||example.com^$ctag=picket_kids`). `$client` takes an address, a range or a MAC, never a
    /// client's name; `$ctag` takes the tag of the profile that answers, `picket_` and the profile's
    /// id with each `-` as `_`. `keep` lets the feed treat one client differently from another.
    /// Default `drop` (manual feeds: `keep`).
    pub client_rules: Option<PolicyOption>,
    /// Browser changes: `browser` rules that do more than block a request or hide an element:
    /// scriptlets and injections (`example.com##+js(set-constant, x, false)`, `#$#`), action
    /// operators such as `:style()`, modifiers that change a request or response instead of
    /// blocking it (`$redirect`, `$redirect-rule`, `$csp`, `$removeparam`, …) and exceptions
    /// (`@@||example.com^`, `#@#`, `#@?#`, `$badfilter`). `keep` lets the feed run scripts in
    /// pages, change requests and responses, and unblock what other subscribed lists block, in
    /// the browser lists built from it. No effect while the feed's `browser` mode is `drop`.
    /// Default `keep` (browser filter lists rely on scriptlets), for manual feeds too.
    pub browser_changes: Option<PolicyOption>,
}

impl RulePolicy {
    /// Fills left-out options with the defaults for a manual or downloaded feed.
    pub fn resolved(&self, manual: bool) -> RulePolicy {
        let keep = PolicyOption::Keep;
        let drop = PolicyOption::Drop;
        RulePolicy {
            redirects: Some(self.redirects.unwrap_or(if manual { keep } else { drop })),
            client_rules: Some(self.client_rules.unwrap_or(if manual { keep } else { drop })),
            browser_changes: Some(self.browser_changes.unwrap_or(keep)),
        }
    }
}

/// When a feed provider is checked. One check covers every enabled feed of
/// the provider.
/// A field it doesn't know (a typo, another kind's) is refused, never stored unread (#70).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum Trigger {
    /// When a change to one of its feeds is likely, learned from every successful check, never
    /// more often than `min_interval`.
    Dynamic {
        #[serde(default = "two_minutes")]
        min_interval: DurationStr,
    },
    /// A cron expression (UTC) with random jitter, never more often than `min_interval`.
    Cron {
        cron: String,
        #[serde(default)]
        jitter: DurationStr,
        #[serde(default = "two_minutes")]
        min_interval: DurationStr,
    },
    /// When a message on an SQS queue (an `sqs_queues` object) matches, and at least every
    /// `backstop`. Several providers may subscribe to one queue; core
    /// reads it once.
    Sqs {
        /// The `sqs_queues` object's id.
        queue: String,
        /// Conditions on the message body, all of which must hold for a message to nudge this
        /// provider (each `{path, is}`: a JSONPath query and an optional comparison, as
        /// `http_json` verdicts take). An SNS notification's `Message` is matched in place of its
        /// envelope. Empty: every message nudges it, one whose body isn't JSON included.
        #[serde(rename = "match", default, skip_serializing_if = "Vec::is_empty")]
        conditions: Vec<SqsMatch>,
        #[serde(default = "one_hour")]
        backstop: DurationStr,
        #[serde(default = "two_minutes")]
        min_interval: DurationStr,
    },
}

/// One condition of an `sqs` trigger's `match`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SqsMatch {
    /// A JSONPath query into the message body (`$.list`).
    pub path: String,
    /// A comparison a selected value must pass (`== "malware"`, `>= 3`); omit to need only
    /// that the path selects something.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is: Option<String>,
}

/// An AWS SQS queue that feed providers subscribe to: core long-polls it
/// once, whatever the number of subscribers. The secret access key takes only a
/// `${secret:name}` reference; the access key id, an identifier rather than a credential, is
/// typed or a reference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(transform = with_revision)]
pub struct SqsQueueDef {
    pub id: String,
    pub name: String,
    /// `https://sqs.<region>.amazonaws.com/<12-digit account>/<queue name>`.
    pub queue_url: String,
    /// An access key id allowed `sqs:ReceiveMessage` and `sqs:DeleteMessage` on that queue
    /// only: 16 to 128 letters and digits, or `${secret:name}`.
    pub access_key_id: String,
    /// `${secret:name}`.
    pub secret_access_key: String,
    /// The proxy its requests go through (no direct fallback). Omit for direct HTTPS. SQS keeps
    /// the public roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
}

impl SqsQueueDef {
    /// Secret names its AWS keys reference.
    pub fn secret_refs(&self) -> Vec<String> {
        let mut out = Vec::new();
        for v in [&self.access_key_id, &self.secret_access_key] {
            out.extend(secret_refs_in(&Value::String(v.clone())));
        }
        out.sort();
        out.dedup();
        out
    }
}

fn two_minutes() -> DurationStr {
    DurationStr::minutes(2)
}

fn one_hour() -> DurationStr {
    DurationStr::hours(1)
}

impl Trigger {
    /// The hard floor between two checks of the provider, whatever starts them
    /// (feed-scheduling.md).
    pub fn min_interval(&self) -> DurationStr {
        match self {
            Self::Dynamic { min_interval }
            | Self::Cron { min_interval, .. }
            | Self::Sqs { min_interval, .. } => *min_interval,
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Self::Dynamic { .. } => "dynamic",
            Self::Cron { .. } => "cron",
            Self::Sqs { .. } => "sqs",
        }
    }
}

impl Default for Trigger {
    fn default() -> Self {
        Self::Dynamic {
            min_interval: two_minutes(),
        }
    }
}

/// One entry of a feed provider's `files`: a glob for a module
/// that lists files, a path for one that doesn't, and the settings of the feeds it adds.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FileSelect {
    /// A glob (`*` within a path segment, `**` across segments) for a module that lists files,
    /// else a path.
    #[serde(rename = "match")]
    pub pattern: String,
    /// Settings of the feeds this entry adds (any feed setting; `format` is required); the
    /// rest take the defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feed: Option<Value>,
    /// Category assigned to feeds this rule creates. Existing feeds keep their category.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_category: Option<Category>,
}

impl FileSelect {
    pub fn new(pattern: String, mut feed: Option<Value>) -> Self {
        let default_category = feed
            .as_mut()
            .and_then(Value::as_object_mut)
            .and_then(|fields| fields.remove("category"))
            .and_then(|value| serde_json::from_value(value).ok());
        Self {
            pattern,
            feed,
            default_category,
        }
    }
}

/// A feed provider: a configured instance of a download module, which says
/// where files come from and when to check them. Each file its `files` selects (minus
/// `exclude`) is one feed.
///
/// Read, it is the effective definition. Saved (`POST`, `PUT`), the body is its intent (#12,
/// #70, `config::feed_live`): its own fields (`id`, `name`, `enabled`, `module`, `preset`,
/// `proxy`, `trust_store`, `files`, `exclude`) and only the `config` keys and `trigger` set on
/// it. What it leaves out inherits from the code defaults and the feed preset it names; what it
/// sends is set here, even when it equals the inherited value, and `null` is a value, not a
/// reset. `trigger` is replaced whole. `GET feed-providers/{id}/resolved` shows what it stores,
/// inherits and runs with.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct FeedProviderDef {
    /// Shared proxy route for downloads. Omit for direct HTTPS. An `sqs` trigger's requests take
    /// its queue's proxy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    /// The trust store this provider's downloads are checked against (its certificates, beside
    /// Mozilla's roots unless the store turns those off), through its proxy's tunnel when it has
    /// one (an HTTPS proxy's own certificate is checked against the proxy's trust store). Omit for
    /// the public roots (Mozilla's list).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_store: Option<String>,
    pub id: String,
    pub name: String,
    pub enabled: bool,
    /// System providers can be edited but not deleted (read-only).
    pub system: bool,
    /// The download module (`github`, `gitlab`, `http`, `emerging_threats`, `alphamountain_threat_1000`, `misp`).
    pub module: String,
    /// The module's settings: what the provider's files share (its `Config` JSON Schema).
    pub config: Value,
    pub trigger: Trigger,
    /// The files that are its feeds.
    pub files: Vec<FileSelect>,
    /// Files never to make feeds of: exact names and patterns. An entry with an unescaped `*` is a
    /// pattern: at most 256 of them, of up to 512 bytes each. Any other entry is an exact name,
    /// where `\*` stands for a `*` in it (and `\\` for a `\` beside one); their number isn't
    /// limited. A deleted provider feed's file goes here as an exact name.
    pub exclude: Vec<String>,
    /// The feed preset it inherits from, `{"id"}` (#70; feed presets take no parameters): the
    /// preset's `config` and `trigger` apply wherever the provider doesn't set its own, as this
    /// release ships them. Its `files` are copied once, when the preset is installed. Null for
    /// none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preset: Option<Value>,
    /// What the provider stores (#70, `config::feed_live`): the `config` keys and `trigger` the
    /// admin set, without what it inherits. Not part of the entity's JSON (`GET
    /// feed-providers/{id}/resolved` serves it).
    #[serde(skip)]
    #[schemars(skip)]
    pub stored: Option<Value>,
}

impl Default for FeedProviderDef {
    fn default() -> Self {
        Self {
            proxy: None,
            trust_store: None,
            id: String::new(),
            name: String::new(),
            enabled: true,
            system: false,
            module: String::new(),
            config: Value::Object(Default::default()),
            trigger: Trigger::default(),
            files: vec![],
            exclude: vec![],
            preset: None,
            stored: None,
        }
    }
}

impl FeedProviderDef {
    /// Secret names referenced as `${secret:name}` in the config (`github`'s `token`, an `http`
    /// header; providers.md §2). An `sqs` trigger's AWS keys are its queue's.
    pub fn secret_refs(&self) -> Vec<String> {
        secret_refs_in(&self.config)
    }

    /// The queue an `sqs` trigger subscribes to.
    pub fn sqs_queue(&self) -> Option<&str> {
        match &self.trigger {
            Trigger::Sqs { queue, .. } => Some(queue),
            Trigger::Dynamic { .. } | Trigger::Cron { .. } => None,
        }
    }

    /// The `match` patterns of `files` (the hint `check()` gets).
    pub fn select(&self) -> Vec<String> {
        self.files.iter().map(|f| f.pattern.clone()).collect()
    }

    /// True when `files` holds a glob (the provider keeps listing even without enabled feeds).
    pub fn has_globs(&self) -> bool {
        self.files
            .iter()
            .any(|f| crate::modules::download::glob::is_glob(&f.pattern))
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// The download is the complete set.
    #[default]
    Replace,
    /// Downloads add and refresh; missing entries stay (until `expire_after`).
    Aggregate,
    /// Not stored.
    Drop,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ModeSpec {
    pub mode: Mode,
    /// `aggregate` only: close an entry this long after the first applied run without it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expire_after: Option<DurationStr>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Modes {
    pub dns: ModeSpec,
    pub ip: ModeSpec,
    /// Defaults to `drop`; a manual feed's to `replace`.
    pub browser: ModeSpec,
    /// Original Suricata signatures kept for `/lists/<bundle>.rules` (`suricata` feeds only).
    /// Defaults to `replace`; `drop` (ignore) omits original signatures while still keeping
    /// extracted DNS and IP entries according to `dns` and `ip`.
    pub suricata: ModeSpec,
}

impl Default for Modes {
    fn default() -> Self {
        Self {
            dns: ModeSpec::default(),
            ip: ModeSpec::default(),
            browser: ModeSpec {
                mode: Mode::Drop,
                expire_after: None,
            },
            suricata: ModeSpec::default(),
        }
    }
}

impl Modes {
    /// The defaults of a manual or downloaded feed. Somebody wrote the rules of a manual one, so it
    /// stores them all.
    pub fn defaults(manual: bool) -> Modes {
        let mut modes = Modes::default();
        if manual {
            modes.browser.mode = Mode::Replace;
        }
        modes
    }
}

/// Update gates per feed run.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct UpdateGates {
    pub min_entries: Option<u64>,
    pub max_entries: Option<u64>,
    pub max_change_ratio: f64,
    pub min_change_allowance: u64,
    pub confirm_after: DurationStr,
    pub max_parse_error_ratio: f64,
    /// Rejects a download if the net removals (removed minus added) reach this share of
    /// a rule type's previous count. A full replacement also counts aggregate entries it
    /// removes. Null turns the gate off.
    pub reject_drop_ratio: Option<f64>,
    /// The drop gate applies to a type only from this many previous entries, so a small list
    /// can still lose its last few.
    pub reject_drop_min_entries: u64,
}

impl Default for UpdateGates {
    fn default() -> Self {
        Self {
            min_entries: Some(1),
            max_entries: None,
            max_change_ratio: 0.50,
            min_change_allowance: 100,
            confirm_after: DurationStr::hours(1),
            max_parse_error_ratio: 0.01,
            reject_drop_ratio: Some(0.99),
            reject_drop_min_entries: 100,
        }
    }
}

/// A feed definition. Core stores and validates it; checking and ingest are the
/// feeds module's.
///
/// Read, it is the effective definition. Saved (`POST`, `PUT`), the body is its intent (#70,
/// `config::feed_live`): its own fields (`id`, `name`, `category`,
/// `enabled`, `format`; `provider` and `file` are read-only) and only the parsing settings and
/// update gates set on it (`format_options`, `rule_policy`, `modes`, `update_gates`, key by
/// key; each rule type's `modes` entry is replaced whole). What it leaves out inherits the
/// release's code defaults; what it sends is set here, even when it equals the default. `GET
/// feeds/{id}/resolved` shows what it stores, inherits and runs with.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct FeedDef {
    pub id: String,
    pub name: String,
    pub category: Category,
    pub enabled: bool,
    /// Its feed provider, set when the provider adds the feed and never
    /// changed (read-only); null for a manual feed.
    pub provider: Option<String>,
    /// The provider's file it reads, in the module's terms (read-only); null for a manual feed.
    pub file: Option<String>,
    pub format: FeedFormat,
    pub format_options: FormatOptions,
    pub rule_policy: RulePolicy,
    pub modes: Modes,
    pub update_gates: UpdateGates,
    /// A system feed can't be deleted (read-only). It can be edited, unless it is one of Picket's own lists
    /// (`picket`).
    pub system: bool,
    /// One of Picket's own lists (read-only): a release keeps it up to date, and nobody else edits or deletes
    /// it. `GET feeds/{id}/picket-rules` has its rules and `PUT feeds/{id}/picket-rules/{rule}` switches one.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub picket: bool,
    /// What the feed stores (#70, `config::feed_live`): the parsing settings and update gates the
    /// admin set, without what it inherits. Not part of the entity's JSON (`GET
    /// feeds/{id}/resolved` serves it).
    #[serde(skip)]
    #[schemars(skip)]
    pub stored: Option<Value>,
}

impl Default for FeedDef {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            category: Category::Mixed,
            enabled: true,
            provider: None,
            file: None,
            format: FeedFormat::Adblock,
            format_options: FormatOptions::default(),
            rule_policy: RulePolicy::default(),
            modes: Modes::default(),
            update_gates: UpdateGates::default(),
            system: false,
            picket: false,
            stored: None,
        }
    }
}

impl FeedDef {
    /// A manual feed: no provider, its file stored on core.
    pub fn is_manual(&self) -> bool {
        self.provider.is_none()
    }
}

// ---------------------------------------------------------------------------------------------
// Bundles (bundles.md §1)

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BundlePurpose {
    #[default]
    Block,
    Allow,
    /// Names for lookup scopes; never allows or blocks.
    LookupScope,
    /// Reference data for list safety checks. Core only.
    Reference,
    /// A Suricata rules file for a firewall's IDS (`/lists/<bundle>.rules`); compiles nothing,
    /// so it never blocks or allows. Core only.
    Ids,
    /// Names, addresses and ranges whose block rules the block bundles that use it leave out of their feeds from a
    /// provider. It never allows or blocks. Core only.
    Ignore,
}

impl BundlePurpose {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Allow => "allow",
            Self::LookupScope => "lookup_scope",
            Self::Reference => "reference",
            Self::Ids => "ids",
            Self::Ignore => "ignore",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum RuleType {
    Dns,
    Ip,
    Browser,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Tier {
    Hot,
    Cold,
    Auto,
}

impl Tier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hot => "hot",
            Self::Cold => "cold",
            Self::Auto => "auto",
        }
    }
}

/// One feed a bundle takes. `feed` is required and an unknown field is refused, so a misspelt
/// `rule_types` or `tier` can't silently select every rule type or the default tier.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BundleFeed {
    pub feed: String,
    /// The feed's rule types the bundle takes; null = every type the feed stores.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_types: Option<Vec<RuleType>>,
    /// Block bundles only: `hot` (default), `cold` or `auto`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("x-picket" = {"applies_when": {"purpose": ["block"]}}))]
    pub tier: Option<Tier>,
}

/// The ignore bundle that a block bundle names itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IgnoreChoice {
    /// The bundle's id; null = none: every rule counts.
    pub bundle: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
#[schemars(transform = with_revision)]
pub struct BundleDef {
    pub id: String,
    pub name: String,
    /// What the bundle is for, in plain text: at most 500 characters, no control characters.
    /// Empty for none.
    pub description: String,
    pub purpose: BundlePurpose,
    /// The bundle's feeds, in order. In a system bundle some are Picket's (`picket`). One of those
    /// that a save leaves out stays where it was, and the save warns of it: `picket_off` switches it off. So a
    /// client that read the list before an update can't switch off what the update added.
    pub feeds: Vec<BundleFeed>,
    /// Which of `feeds` are Picket's defaults (read-only): a release adds and removes them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub picket: Vec<String>,
    /// Picket's defaults that are switched off. Saved, it is the whole list; left out, nothing changes. One that
    /// `feeds` names is on in any case.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub picket_off: Vec<String>,
    /// Keys per shard; 0 = one shard.
    pub max_shard_keys: u64,
    /// Block bundles only: the hot part's cap for `auto` feeds; null = no cap. It limits what the names
    /// take in a gateway's memory, about 3 to 26 bytes each depending on the list. When they don't all
    /// fit, they fill 95 % of it, which leaves room for new ones.
    #[schemars(extend("x-picket" = {"applies_when": {"purpose": ["block"]}}))]
    pub hot_max_mib: Option<u32>,
    /// Pattern matching budget including cache reserve, in MiB. Independent of gateway memory limits.
    #[schemars(range(min = 1, max = 1024))]
    pub pattern_budget_mib: u32,
    /// Block bundles only: the bundle of purpose `ignore` whose entries this one leaves out of its feeds from a
    /// provider. Left out or null = Picket's default, the bundle `ignore-common`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(extend("x-picket" = {"applies_when": {"purpose": ["block"]}}))]
    pub ignore: Option<IgnoreChoice>,
    /// System bundles can be edited but not deleted (read-only).
    pub system: bool,
    /// The profile whose feed trial created this bundle, otherwise null (read-only). Stop and
    /// promote delete an unused bundle. Removing the trial by editing or deleting the profile
    /// deletes it only if nobody edited it independently. A retained bundle becomes ordinary.
    pub trial_profile: Option<String>,
    /// The generated definition's revision. Private to cleanup and excluded from the hash itself.
    #[serde(skip)]
    #[schemars(skip)]
    pub trial_start_revision: Option<[u8; 16]>,
}

impl Default for BundleDef {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            description: String::new(),
            purpose: BundlePurpose::Block,
            feeds: vec![],
            picket: vec![],
            picket_off: vec![],
            max_shard_keys: 1_000_000,
            hot_max_mib: None,
            pattern_budget_mib: 224,
            ignore: None,
            system: false,
            trial_profile: None,
            trial_start_revision: None,
        }
    }
}

impl Model {
    /// The ignore bundle of block bundle `def`. `None`: it has none.
    pub fn ignore_bundle(&self, def: &BundleDef) -> Option<&BundleDef> {
        if def.purpose != BundlePurpose::Block {
            return None;
        }
        let id = match &def.ignore {
            Some(choice) => choice.bundle.as_deref()?,
            None => super::system::DEFAULT_IGNORE_BUNDLE,
        };
        // An admin's own bundle can have the default's id.
        self.bundles
            .get(id)
            .filter(|b| b.purpose == BundlePurpose::Ignore)
    }
}

impl BundleDef {
    /// A block bundle that can have a cold part: a feed with `tier: cold`, or
    /// `auto` with `hot_max_mib` set. Lookup scopes refuse these (edge.md §10).
    pub fn cold_capable(&self) -> bool {
        self.purpose == BundlePurpose::Block
            && self.feeds.iter().any(|f| match f.tier {
                Some(Tier::Cold) => true,
                Some(Tier::Auto) => self.hot_max_mib.is_some(),
                _ => false,
            })
    }
}

// ---------------------------------------------------------------------------------------------
// Lookup providers (providers.md §4)

/// A lookup provider. Read, it is the effective definition. Saved (`POST`, `PUT`), the body is
/// its intent (#12): `id`, `name`, `module`, `preset` and only the fields set on it. A field left
/// out inherits from the code defaults and the preset; a field sent is set here, even when it
/// equals the inherited value, and `null` is a value, not a reset. `GET
/// lookup-providers/{id}/resolved` shows what it stores, inherits and runs with.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct LookupProviderDef {
    /// HTTP modules (`http_json`): the proxy its HTTPS requests tunnel through, on core and on
    /// edges, the destination name resolved by the proxy (#66); `null` for direct (the
    /// default). Independent of `dns_group`'s route. Saved, `null` is an explicit direct route
    /// and leaving it out inherits.
    #[schemars(extend("x-picket-ref" = "proxy"))]
    pub proxy: Option<String>,
    /// HTTP modules: the upstream group its host names resolve through when it connects
    /// directly (#66), and so that group's route; `null` inherits (core's resolver on core; on
    /// an edge the group `cloudflare`, else `cloudflare-security`, else the first one it has).
    #[schemars(extend("x-picket-ref" = "upstream_group"))]
    pub dns_group: Option<String>,
    /// HTTP modules (`http_json`): the trust store the provider's HTTPS requests are checked
    /// against, on core and on edges (its certificates, beside Mozilla's roots unless the store
    /// turns those off); omit for the public roots (Mozilla's list). Managed: it never inherits
    /// from a preset.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_store: Option<String>,
    pub id: String,
    pub name: String,
    /// The lookup module id (`http_json`, `dns`, …).
    pub module: String,
    /// The module's config; `${secret:name}` references resolve against secrets.
    pub config: Value,
    #[serde(flatten)]
    pub settings: LookupSettings,
    /// As for feeds; default `security`.
    pub category: Category,
    /// The verdict cache generation, a random 64-bit id (read-only; moves on with a flush or a
    /// save with **Clear cached verdicts on save**).
    pub cache_generation: String,
    /// The preset the provider inherits from, `{"id", "params"}` (#12): its module config and
    /// suggested category apply wherever the provider doesn't set its own, as this release builds
    /// them; null for none.
    pub preset: Option<Value>,
    /// The last self-test's time, result and detail (read-only).
    pub last_self_test: Option<Value>,
    /// What the provider stores (#12, `config::live`): the settings and module config the admin
    /// set, without what it inherits. Not part of the entity's JSON (`GET
    /// lookup-providers/{id}/resolved` serves it).
    #[serde(skip)]
    #[schemars(skip)]
    pub stored: Option<Value>,
}

impl Default for LookupProviderDef {
    fn default() -> Self {
        Self {
            proxy: None,
            dns_group: None,
            trust_store: None,
            id: String::new(),
            name: String::new(),
            module: String::new(),
            config: Value::Object(Default::default()),
            settings: LookupSettings::default(),
            category: Category::Security,
            cache_generation: String::new(),
            preset: None,
            last_self_test: None,
            stored: None,
        }
    }
}

impl LookupProviderDef {
    /// Secret names referenced as `${secret:name}` anywhere in the config.
    pub fn secret_refs(&self) -> Vec<String> {
        secret_refs_in(&self.config)
    }
}

pub use picket_api::edge_config::secret_refs_in;

// ---------------------------------------------------------------------------------------------
// Secrets (security.md §4)

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecretMeta {
    pub name: String,
    /// Optional human-readable label for a local secret, separate from the `${secret:name}`
    /// reference key. Null when unset.
    #[serde(default)]
    pub display_name: Option<String>,
    /// The value itself is write-only and never returned.
    pub has_value: bool,
    /// Moves on with each stored value (`secrets.revision`): what a proxy route's identity
    /// names, so a rotation rebuilds the clients built for it (#66).
    #[serde(skip)]
    #[schemars(skip)]
    pub revision: String,
}

// ---------------------------------------------------------------------------------------------
// Entity kinds

/// The kinds of entity the UI API edits generically.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EntityKind {
    Edge,
    Profile,
    Upstream,
    UpstreamGroup,
    Proxy,
    SqsQueue,
    TrustStore,
    ForwardZone,
    FeedProvider,
    Feed,
    Bundle,
    LookupProvider,
    Secret,
    Settings,
}

impl EntityKind {
    #[deny(clippy::wildcard_enum_match_arm)]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Edge => "edge",
            Self::Profile => "profile",
            Self::Upstream => "upstream",
            Self::Proxy => "proxy",
            Self::SqsQueue => "sqs_queue",
            Self::TrustStore => "trust_store",
            Self::UpstreamGroup => "upstream_group",
            Self::ForwardZone => "forward_zone",
            Self::FeedProvider => "feed_provider",
            Self::Feed => "feed",
            Self::Bundle => "bundle",
            Self::LookupProvider => "lookup_provider",
            Self::Secret => "secret",
            Self::Settings => "settings",
        }
    }

    /// Parses the journal/database entity name back into an [`EntityKind`].
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "edge" => Some(Self::Edge),
            "profile" => Some(Self::Profile),
            "upstream" => Some(Self::Upstream),
            "proxy" => Some(Self::Proxy),
            "sqs_queue" => Some(Self::SqsQueue),
            "trust_store" => Some(Self::TrustStore),
            "upstream_group" => Some(Self::UpstreamGroup),
            "forward_zone" => Some(Self::ForwardZone),
            "feed_provider" => Some(Self::FeedProvider),
            "feed" => Some(Self::Feed),
            "bundle" => Some(Self::Bundle),
            "lookup_provider" => Some(Self::LookupProvider),
            "secret" => Some(Self::Secret),
            "settings" => Some(Self::Settings),
            _ => None,
        }
    }

    /// True when change-journal diffs of this entity kind get strict provider credential masking
    /// (`config::credentials::mask`, covering non-allowlisted headers, `*key` fields and strict
    /// URL query parameters). Exhaustive so adding a new `EntityKind` forces an explicit decision.
    #[deny(clippy::wildcard_enum_match_arm)]
    pub fn uses_strict_credential_masking(self) -> bool {
        match self {
            Self::FeedProvider | Self::Feed | Self::LookupProvider => true,
            Self::Edge
            | Self::Profile
            | Self::Upstream
            | Self::Proxy
            | Self::SqsQueue
            | Self::TrustStore
            | Self::UpstreamGroup
            | Self::ForwardZone
            | Self::Bundle
            | Self::Secret
            | Self::Settings => false,
        }
    }

    /// A read returns its revision with the definition (`revision`, [`super::store::for_ui`]): a kind
    /// without live defaults, which has no resolved view to give it.
    #[deny(clippy::wildcard_enum_match_arm)]
    pub fn returns_revision(self) -> bool {
        match self {
            Self::Bundle | Self::Proxy | Self::SqsQueue | Self::TrustStore | Self::ForwardZone => true,
            Self::Edge
            | Self::Profile
            | Self::Upstream
            | Self::UpstreamGroup
            | Self::FeedProvider
            | Self::Feed
            | Self::LookupProvider
            | Self::Secret
            | Self::Settings => false,
        }
    }

    /// Top-level JSON fields masked by [`super::store::for_ui`] when returning this entity to the
    /// UI or writing a config export. Exhaustive so adding a new `EntityKind` forces an explicit
    /// decision.
    #[deny(clippy::wildcard_enum_match_arm)]
    pub fn credential_masked_fields(self) -> &'static [&'static str] {
        match self {
            Self::FeedProvider => &["config", "trigger"],
            Self::LookupProvider => &["config", "preset"],
            Self::Edge
            | Self::Profile
            | Self::Upstream
            | Self::Proxy
            | Self::SqsQueue
            | Self::TrustStore
            | Self::UpstreamGroup
            | Self::ForwardZone
            | Self::Feed
            | Self::Bundle
            | Self::Secret
            | Self::Settings => &[],
        }
    }
}

impl Model {
    /// How many entities of `kind` the model holds.
    pub fn count(&self, kind: EntityKind) -> usize {
        match kind {
            EntityKind::Edge => self.edges.len(),
            EntityKind::Profile => self.profiles.len(),
            // A group preset's members are the group's, not entities of their own.
            EntityKind::Upstream => self.upstreams.values().filter(|u| u.owner.is_none()).count(),
            EntityKind::Proxy => self.proxies.len(),
            EntityKind::SqsQueue => self.sqs_queues.len(),
            EntityKind::TrustStore => self.trust_stores.len(),
            EntityKind::UpstreamGroup => self.upstream_groups.len(),
            EntityKind::ForwardZone => self.forward_zones.len(),
            EntityKind::FeedProvider => self.feed_providers.len(),
            EntityKind::Feed => self.feeds.len(),
            EntityKind::Bundle => self.bundles.len(),
            EntityKind::LookupProvider => self.lookup_providers.len(),
            EntityKind::Secret => self.secrets.len(),
            EntityKind::Settings => 1,
        }
    }

    /// The serialised form of one entity, for change diffs.
    pub fn entity_value(&self, kind: EntityKind, id: &str) -> Option<Value> {
        let v = match kind {
            EntityKind::Edge => serde_json::to_value(self.edges.get(id)?),
            EntityKind::Profile => serde_json::to_value(self.profiles.get(id)?),
            EntityKind::Upstream => serde_json::to_value(self.upstreams.get(id)?),
            EntityKind::Proxy => serde_json::to_value(self.proxies.get(id)?),
            EntityKind::SqsQueue => serde_json::to_value(self.sqs_queues.get(id)?),
            EntityKind::TrustStore => serde_json::to_value(self.trust_stores.get(id)?),
            EntityKind::UpstreamGroup => serde_json::to_value(self.upstream_groups.get(id)?),
            EntityKind::ForwardZone => serde_json::to_value(self.forward_zones.get(id)?),
            EntityKind::FeedProvider => serde_json::to_value(self.feed_providers.get(id)?),
            EntityKind::Feed => serde_json::to_value(self.feeds.get(id)?),
            EntityKind::Bundle => serde_json::to_value(self.bundles.get(id)?),
            EntityKind::LookupProvider => serde_json::to_value(self.lookup_providers.get(id)?),
            EntityKind::Secret => serde_json::to_value(self.secrets.get(id)?),
            EntityKind::Settings => Ok(serde_json::to_value(crate::settings::flat(&self.settings)).ok()?),
        };
        v.ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_flattens_edge_fields() {
        let p: ProfileDef = serde_json::from_str(
            r#"{"id": "kids", "name": "Kids", "block": ["block-common"], "trial_bundles": ["adult"], "upstream_group": "cloudflare"}"#,
        )
        .unwrap();
        assert_eq!(p.edge.block, vec!["block-common"]);
        assert_eq!(p.trial_bundles, vec!["adult"]);
        assert_eq!(p.traffic_alerts.feed_categories, vec!["security"]);
        let v = serde_json::to_value(&p).unwrap();
        assert_eq!(v["block"][0], "block-common");
        assert!(v.get("edge").is_none());
        let back: ProfileDef = serde_json::from_value(v).unwrap();
        assert_eq!(back, p);
    }

    #[test]
    fn rule_policy_defaults() {
        let r = RulePolicy::default().resolved(false);
        assert_eq!(r.redirects, Some(PolicyOption::Drop));
        assert_eq!(r.browser_changes, Some(PolicyOption::Keep));
        let m = RulePolicy::default().resolved(true);
        assert_eq!(m.client_rules, Some(PolicyOption::Keep));
    }

    #[test]
    fn secret_refs() {
        let lp = LookupProviderDef {
            config: serde_json::json!({"headers": {"Authorization": "Bearer ${secret:am_rt}"}, "x": ["${secret:b}${secret:a}"]}),
            ..Default::default()
        };
        assert_eq!(lp.secret_refs(), vec!["a", "am_rt", "b"]);
    }

    #[test]
    fn feed_and_provider_defaults() {
        let f: FeedDef = serde_json::from_str(
            r#"{"id": "x-a", "name": "X", "provider": "x", "file": "a.txt", "category": "security"}"#,
        )
        .unwrap();
        assert_eq!(f.category, Category::Security);
        assert_eq!(f.modes.browser.mode, Mode::Drop);
        assert!(!f.is_manual());
        let m: FeedDef = serde_json::from_str(r#"{"id": "m", "name": "M"}"#).unwrap();
        assert!(m.is_manual() && m.file.is_none());
        let p: FeedProviderDef = serde_json::from_str(
            r#"{"id": "hagezi", "module": "github", "config": {"owner": "hagezi", "repo": "dns-blocklists"},
                "files": [{"match": "adblock/*.txt", "feed": {"format": "adblock"}}], "exclude": ["adblock/*-onlydomains.txt"]}"#,
        )
        .unwrap();
        assert_eq!(p.trigger, Trigger::default());
        assert_eq!(p.trigger.min_interval().as_secs(), 120);
        assert!(p.enabled && p.has_globs());
        assert_eq!(p.select(), vec!["adblock/*.txt"]);
        let s: Trigger =
            serde_json::from_str(r#"{"kind": "cron", "cron": "17 */6 * * *", "jitter": "5m"}"#).unwrap();
        assert!(matches!(s, Trigger::Cron { .. }));
        let q: Trigger = serde_json::from_str(
            r#"{"kind": "sqs", "queue": "lists", "match": [{"path": "$.list", "is": "== \"a\""}, {"path": "$.v"}]}"#,
        )
        .unwrap();
        match &q {
            Trigger::Sqs {
                queue,
                conditions,
                backstop,
                min_interval,
            } => {
                assert_eq!(queue, "lists");
                assert_eq!(conditions.len(), 2);
                assert_eq!(conditions[1].is, None);
                assert_eq!((backstop.as_secs(), min_interval.as_secs()), (3600, 120));
            }
            _ => panic!(),
        }
        assert!(
            serde_json::from_str::<Trigger>(r#"{"kind": "sqs", "queue": "q", "queue_url": "x"}"#).is_err(),
            "the queue's own fields aren't the trigger's"
        );
        let p = FeedProviderDef {
            trigger: q,
            config: serde_json::json!({"token": "${secret:gh}"}),
            ..Default::default()
        };
        assert_eq!(p.secret_refs(), vec!["gh"]);
        assert_eq!(p.sqs_queue(), Some("lists"));
        let queue: SqsQueueDef = serde_json::from_str(
            r#"{"id": "lists", "name": "Lists", "queue_url": "https://sqs.eu-west-1.amazonaws.com/123456789012/lists",
                "access_key_id": "${secret:aws_id}", "secret_access_key": "${secret:aws_key}"}"#,
        )
        .unwrap();
        assert_eq!(queue.secret_refs(), vec!["aws_id", "aws_key"]);
    }

    #[test]
    fn cold_capable() {
        let mut b = BundleDef {
            feeds: vec![BundleFeed {
                feed: "f".into(),
                rule_types: None,
                tier: Some(Tier::Auto),
            }],
            ..Default::default()
        };
        assert!(!b.cold_capable());
        b.hot_max_mib = Some(64);
        assert!(b.cold_capable());
        b.purpose = BundlePurpose::Allow;
        assert!(!b.cold_capable());
    }

    #[test]
    fn entity_kind_parse_str_round_trips_all_variants() {
        let all = [
            EntityKind::Edge,
            EntityKind::Profile,
            EntityKind::Upstream,
            EntityKind::Proxy,
            EntityKind::SqsQueue,
            EntityKind::TrustStore,
            EntityKind::UpstreamGroup,
            EntityKind::ForwardZone,
            EntityKind::FeedProvider,
            EntityKind::Feed,
            EntityKind::Bundle,
            EntityKind::LookupProvider,
            EntityKind::Secret,
            EntityKind::Settings,
        ];
        for k in all {
            assert_eq!(EntityKind::parse_str(k.as_str()), Some(k));
        }
        assert_eq!(EntityKind::parse_str("account"), None);
    }
}
