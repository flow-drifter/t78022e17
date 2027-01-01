//! What core asks an edge to run (api.md §4; decision record 0131), in separate channels with
//! their own identities:
//!
//! - [`EdgeConfig`]: the edge's configuration (its policy), fully expanded: listeners,
//!   profiles, upstreams, lookup providers with `${secret:name}` references, never secret values.
//!   Its id is the BLAKE3 of its canonical bytes, served at `configs/<fp>/<id>.json` and stored
//!   as served by core and by the edge (`config/<id>.json`). `versions.config` and
//!   `have.config` report it.
//! - [`Manifest`]: `configs/<fp>.json`, small and mutable: the config's id, the secrets
//!   envelope's id ([`crate::envelope`]), the artifact targets (bundle and verdict-set heads, the
//!   release offered) and the control requests. Its id (the ETag) changes with any of them.
//!
//! Defaults here are the spec's defaults, so a document that leaves a field out means the
//! default.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::DurationStr;

/// The edge's configuration (decision record 0131): everything it should run, without the
/// artifact targets, requests and secret values the [`Manifest`] carries.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct EdgeConfig {
    pub edge: EdgeInfo,
    pub listeners: Vec<Listener>,
    /// Core's own names, which the edge answers itself.
    pub core: CoreNames,
    pub profiles: BTreeMap<String, Profile>,
    /// What core checks after the answer for profiles whose `query_log` keeps no `q` record of a query
    /// (edge.md §11; decision record 0042): derived by core from what each profile enables, so
    /// there is nothing to configure. The edge sends a `check` record (api.md §5) for such a query
    /// when one of its profile's checks takes it, and nothing for a profile not listed.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub checks: BTreeMap<String, ProfileChecks>,
    /// Ready trial bundles per profile: evaluated on answered queries for observation only (never
    /// altering DNS replies, firewall entries or block metrics) so trial hits are captured even
    /// when a profile's `query_log` is restricted.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub trials: BTreeMap<String, Vec<String>>,
    pub upstreams: BTreeMap<String, Upstream>,
    pub upstream_groups: BTreeMap<String, UpstreamGroup>,
    /// Only the proxies the upstream groups this edge runs route through (#66; decision record
    /// 0210). Credentials are `${secret:name}` references resolved against the secrets envelope
    /// the manifest names, as lookup providers' are.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub proxies: BTreeMap<String, Proxy>,
    /// Only the zones this edge's profiles list.
    pub forward_zones: BTreeMap<String, ForwardZone>,
    pub cache: CacheSettings,
    /// Only the lookup providers this edge's profiles attach `before_answer`. Their `${secret:name}`
    /// references resolve against the secrets envelope the manifest names.
    pub lookup_providers: BTreeMap<String, LookupProviderConfig>,
    pub firewall: FirewallConfig,
    pub unifi: UnifiConfig,
    /// A managed rule for a withdrawn network or family can still reach a held DNS listener.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub dns_cleanup_pending: bool,
    pub logging: LoggingConfig,
    pub limits: Limits,
    pub memory: MemoryConfig,
    /// Core's Web UI metadata so local integrations on the edge can link to Picket Core's UI.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub core_ui: Option<CoreUi>,
    /// The network sensor that may send this edge the names it sees
    /// (`docs/decisions/0330-names-seen-by-a-sensor.md`); `None`: the edge takes none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sensor: Option<SensorConfig>,
    /// Read the names of new connections on the gateway itself
    /// (`docs/decisions/0330-names-seen-by-a-sensor.md`).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub name_reader: bool,
    /// The fingerprint (`ids::cert_fingerprint`) of the LAN CA root that signs TLS listener
    /// certificates now. A `lanca.zones` change makes a new root (core.md §11); the edge then
    /// replaces each managed certificate another root issued (edge.md §5). Null: no check.
    pub lanca_root: Option<String>,
    /// The Chrome major version the `User-Agent` of the edge's lookup requests names: core's
    /// current one. A value the edge's build doesn't accept (0: none given) keeps its own.
    pub chrome_major: u16,
}

/// A network sensor's access to an edge.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct SensorConfig {
    /// BLAKE3 of the token it presents, in hex. Core doesn't keep the token.
    pub token_blake3: String,
}

/// Core's names and where the LAN reaches it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct CoreNames {
    pub names: Vec<String>,
    /// `web.addresses`, or core's own private addresses: those on one of the edge's UniFi
    /// networks, or all of them where none is.
    pub addresses: Vec<std::net::IpAddr>,
}

impl EdgeConfig {
    /// True when this config needs picket-edge-helper: any UniFi network whose DNS is redirected
    /// or whose destination access is checked.
    pub fn needs_helper(&self) -> bool {
        self.unifi
            .networks
            .iter()
            .any(crate::unifi_nat::AppliedNetwork::needs_helper)
    }

    /// The bundles in the scopes of the lookups that profiles make before they answer.
    pub fn scope_bundles(&self) -> BTreeSet<&str> {
        self.profiles
            .values()
            .flat_map(|p| &p.lookup_providers)
            .filter(|l| l.timing == LookupTiming::BeforeAnswer)
            .flat_map(|l| {
                let own = self.lookup_providers.get(&l.provider).map(|p| &p.settings.scope);
                let own = own
                    .into_iter()
                    .flat_map(|s| [&s.include_bundles, &s.exclude_bundles]);
                own.chain([&l.include_bundles, &l.exclude_bundles])
            })
            .flatten()
            .map(String::as_str)
            .collect()
    }

    /// The unique profile id whose DNS name (DoH path segment / DoT label) is `label`; `None`
    /// when none or several profiles share that DNS name.
    pub fn profile_id_for_dns_name(&self, label: &str) -> Option<&str> {
        let mut found = None;
        for (id, p) in &self.profiles {
            if p.effective_dns_name(id) == label {
                if found.is_some() {
                    return None;
                }
                found = Some(id.as_str());
            }
        }
        found
    }
}

/// One lowercase DNS label (RFC 1035 / 1123): 1–63 ASCII bytes of `a-z`, `0-9` and `-`, not
/// starting or ending with `-`.
pub fn is_dns_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// `configs/<fp>.json` (decision record 0131): what core asks one edge to run now, by
/// reference. Each channel has its own identity and lifecycle: the config and the secrets
/// envelope are immutable objects fetched by id; the targets name immutable heads and a
/// release; the requests are commands, each acknowledged by id in `applied` whether or not the
/// rest goes live.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Manifest {
    /// The [`EdgeConfig`]'s id: BLAKE3 of `configs/<fp>/<id>.json`.
    pub config: String,
    /// The secrets envelope its lookup providers' references resolve against; `None` when they
    /// reference none (or core can't seal them for this edge yet).
    pub secrets: Option<SecretsRef>,
    /// Bundle id → head id (BLAKE3 of its `head.json`) to run.
    pub bundles: BTreeMap<String, String>,
    /// Lookup provider id → verdict-set head id to run.
    pub verdict_sets: BTreeMap<String, String>,
    /// The release core offers this edge (a target). Installing it now is a request
    /// (`requests.install_now`), never part of the offer.
    pub release: Option<ReleaseOffer>,
    /// The signed `picket-unifi-guard` binary core offers for supported AP-mode UniFi OS devices.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guard_release: Option<GuardReleaseOffer>,
    pub requests: Requests,
    /// The UniFi assignment the edge applies (#729), fetched by id from
    /// `assignments/<fp>/<id>.json`, with the lease that bounds how long it may grant access.
    /// `None`: no complete read of the edge's controller yet; the edge then refuses DNS.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assignment: Option<crate::unifi::AssignmentLease>,
}

/// The secrets envelope a manifest names.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct SecretsRef {
    /// BLAKE3 of `secrets/<fp>/<id>.json`.
    pub id: String,
    /// The id of the edge key it is sealed to (`have.secrets_key.id`).
    pub key: String,
}

/// The control requests of a manifest (api.md §4): each carries an id the edge reports in
/// `applied` once done; ids compare only for equality. A request core can't deliver is refused
/// when it is made, and one that stops applying (its lookup provider no longer runs on the edge,
/// its release is no longer offered) is retired, never left pending (#154).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Requests {
    /// Flush the DNS cache.
    pub flush_dns: Option<String>,
    /// Provider id → request id: flush that provider's RAM tier. Only providers the config runs.
    pub flush_lookups: BTreeMap<String, String>,
    /// Install the offered release now (an operator's **Update**); only while `release` offers
    /// the release it names.
    pub install_now: Option<InstallNow>,
    pub revoked_allows: Option<RevokedAllows>,
    /// Temporary allows core asks the edge to make (UI need A-26; edge.md §12), at most
    /// [`MAX_GRANTED_ALLOWS`]: each made once, under its `id` as the allow id, and reported in
    /// `applied.grants` (made, or why not). Core lists a grant until the edge reports it, it
    /// expires or it is revoked. Left out when empty.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub granted_allows: Vec<GrantedAllow>,
    /// Controller writes for the edge to make on its controller (#729), at most
    /// [`crate::unifi::MAX_CONTROLLER_WRITES`]; each reported in `applied.controller_writes`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub controller_writes: Vec<crate::unifi::ControllerWrite>,
    /// Read the controller now: an id the edge reports in
    /// `applied.controller_refresh` once the read it started has been sent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub controller_refresh: Option<String>,
    /// The edge's right to write to its controller now (#729): writes, NAT rules
    /// and their removal need it as well as the config's `writes`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub controller_authority: Option<crate::unifi::ControllerAuthority>,
    /// The edge's NAT work (#729), at most [`crate::unifi_nat::MAX_NAT_INTENTS`]:
    /// the port-53 redirect of each of its networks that checks or manages one, each
    /// reported in `applied.controller_nat`. Desired state, not one-shot commands; a missing
    /// intent removes nothing.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub controller_nat: Vec<crate::unifi_nat::NatIntent>,
    /// Every NAT rule Picket created that core knows of, at most
    /// [`crate::unifi_nat::MAX_NAT_RULES`], with those no intent wants marked `remove`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub controller_nat_rules: Vec<crate::unifi_nat::NatRule>,
    /// Supported AP-mode UniFi OS devices core authorizes this edge to deploy or update
    /// `picket-unifi-guard` onto, at most [`MAX_AP_GUARD_TARGETS`].
    /// `None` means controller authority is unavailable or the snapshot is expired/unverified;
    /// edges pause deploys without revoking pins, certificates, or reports. `Some(targets)` is the
    /// authoritative set of adopted tested APs (each carrying its `connected` state).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ap_guard_targets: Option<Vec<ApGuardTarget>>,
}

/// Most AP guard deployment targets one manifest carries.
pub const MAX_AP_GUARD_TARGETS: usize = 64;

/// The signed `picket-unifi-guard` binary core offers for supported AP-mode UniFi OS devices.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct GuardReleaseOffer {
    pub version: String,
    /// Architecture (`aarch64`).
    pub arch: String,
    /// BLAKE3 of the signed `manifest.json` (`guard-releases/<version>/<arch>/manifest.json`).
    pub manifest_blake3: String,
    /// BLAKE3 of the stripped `picket-unifi-guard` binary.
    pub binary_blake3: String,
    pub size: u64,
}

/// One supported AP-mode UniFi OS device core authorizes the edge to deploy or update
/// `picket-unifi-guard` onto.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApGuardTarget {
    /// Lowercase `02:00:00:00:00:01`.
    pub mac: String,
    /// Controller's per-adoption record id (`_id`), if known; changes across factory resets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    pub name: String,
    pub model: String,
    pub ip: Ipv4Addr,
    /// Whether the controller currently reports the AP online (`connected`); edges skip SSH
    /// deploys while `false` without revoking its host-key pin, certificate, or health report.
    pub connected: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct EdgeInfo {
    pub id: String,
    pub name: String,
}

/// URL scheme for Picket Core's administration Web UI.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum CoreUiScheme {
    Http,
    Https,
}

/// Core's running Web UI metadata so local integrations on an edge can build a direct link to
/// Picket Core's UI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CoreUi {
    /// Whether core's running administration port serves HTTPS or plain HTTP.
    pub scheme: CoreUiScheme,
    /// Preferred UI hostname or bound IP literal; `None` lets local integrations combine `scheme`
    /// and `port` with the edge's own `core_url` host when core binds a wildcard address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// The administration port core actually bound.
    pub port: u16,
}

// ---------------------------------------------------------------------------------------------
// Listeners (edge.md §5)

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ListenerProto {
    /// UDP and TCP.
    #[default]
    Dns,
    Dot,
    Doh,
}

/// The ids of the listeners core gives an edge. Plain DNS is always there: on every address, over
/// IPv4 and IPv6. UniFi's redirects send port 53 to it, and the edge refuses a source on no known
/// network. DoT and DoH are there while the edges have a name.
pub const DNS_LISTENER: &str = "dns";
pub const DOT_LISTENER: &str = "dot";
pub const DOH_LISTENER: &str = "doh";
/// The ports they listen on unless `edge_dns` names others. UniFi OS holds ports 53 and 443 itself.
pub const DEFAULT_DNS_PORT: u16 = 5335;
pub const DEFAULT_DOT_PORT: u16 = 853;
pub const DEFAULT_DOH_PORT: u16 = 9853;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Listener {
    pub id: String,
    pub proto: ListenerProto,
    /// `ip:port`, e.g. `[::]:5335`.
    pub bind: String,
    /// The name DoT and DoH clients connect to. The edge answers DNS for it and its `*.name` (a
    /// profile's DoT name), and serves a LAN CA certificate for both.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

// ---------------------------------------------------------------------------------------------
// Profiles

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Profile {
    /// The DNS label that names this profile in DoH URLs (`/dns-query/<dns_name>`) and DoT names
    /// (`<dns_name>.<edge_dns.name>`). Defaults to the profile's id when omitted on creation,
    /// preserves the stored value when omitted on update, and can be edited separately from the
    /// immutable internal id.
    pub dns_name: String,
    /// Allow bundles, in order (ladder step 2).
    pub allow: Vec<String>,
    /// Block bundles, in order (ladder step 3).
    pub block: Vec<String>,
    pub forward_zones: Vec<String>,
    pub private_reverse: PrivateReverse,
    /// Lookup providers attached to this profile: `before_answer` waits up to `before_answer_budget_ms` on
    /// the edge before answering, `after_answer` checks on core after answering.
    pub lookup_providers: Vec<LookupAttachment>,
    /// Maximum time in milliseconds (1–10000) the edge waits for any of the profile's `before_answer`
    /// lookup providers before answering. Each provider has its own `before_answer_timeout_ms`, and the
    /// shorter of the two counts: the default is the longest that a provider can have, so that
    /// a profile that sets nothing leaves each provider its own time.
    pub before_answer_budget_ms: u32,
    /// Upstream group id. In a profile saved on core it is inherited when left out.
    pub upstream_group: String,
    pub ttl: TtlClamp,
    pub block_response: BlockResponse,
    pub response_checks: ResponseChecks,
    /// Which of the profile's queries core keeps as query records: what the query log, device
    /// views, traffic alerts, the DNSSEC audit, trials and alert evidence can see. Checks don't
    /// depend on it: lookups, and alerts for answers a provider marks bad, take the queries
    /// they need under every choice, from records with no client (decision record 0042). For
    /// answers it doesn't keep, an unset `traffic_alerts.lookup_providers` means the `security`
    /// providers the profile attaches.
    pub query_log: QueryLog,
    pub temporary_allows: TemporaryAllows,
}

impl Profile {
    /// The DNS label that names this profile in DoH paths and DoT server names: `dns_name` when
    /// set, else the profile's `id`.
    pub fn effective_dns_name<'a>(&'a self, id: &'a str) -> &'a str {
        if self.dns_name.is_empty() {
            id
        } else {
            &self.dns_name
        }
    }
}

/// The longest that an admin can have a query wait for a `before_answer` lookup: both
/// `LookupSettings::before_answer_timeout_ms` and `Profile::before_answer_budget_ms`.
pub const BEFORE_ANSWER_MAX_MS: u32 = 10_000;

impl Default for Profile {
    fn default() -> Self {
        Self {
            dns_name: String::new(),
            allow: vec![],
            block: vec![],
            forward_zones: vec![],
            private_reverse: PrivateReverse::default(),
            lookup_providers: vec![],
            before_answer_budget_ms: BEFORE_ANSWER_MAX_MS,
            upstream_group: "cloudflare-security".into(),
            ttl: TtlClamp::default(),
            block_response: BlockResponse::default(),
            response_checks: ResponseChecks::default(),
            query_log: QueryLog::default(),
            temporary_allows: TemporaryAllows::default(),
        }
    }
}

/// The checks core makes after the answer for a profile whose `query_log` keeps no `q` record of a
/// query (`EdgeConfig.checks`), each the queries it takes. Derived by core: an operator never sets
/// them (decision record 0042).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ProfileChecks {
    /// Queries allowed at ladder step 3 or later (`logs::allowed_late`) of these query types
    /// (uppercase mnemonics or `TYPEnnn`, sorted): the `scope.qtypes` of the lookup providers the
    /// profile attaches `after_answer` or with re-checks on, the types core's lookups take. Empty: none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allowed_late: Vec<String>,
    /// Real answers whose names a provider could block (`picket_wire::log::checked_answer`: not
    /// a managed name the edge answered or a forward zone's, nor a private-range reverse name): the
    /// profile alerts on the Blocks of a lookup provider it attaches or names in its
    /// `traffic_alerts.lookup_providers`
    /// (`category_answered`).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub answers: bool,
}

impl ProfileChecks {
    /// Some check takes queries.
    pub fn any(&self) -> bool {
        !self.allowed_late.is_empty() || self.answers
    }
}

/// What a private-range PTR query that none of the profile's forward zones covers gets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PrivateReverse {
    /// Answered locally with NXDOMAIN.
    #[default]
    Nxdomain,
    /// Sent to the profile's upstream group like any other name.
    Upstream,
}

/// When an attached lookup provider runs: inline on the edge (`before_answer`) or on core after answering
/// (`after_answer`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LookupTiming {
    /// Run on the edge before answering, waiting up to `before_answer_budget_ms`.
    #[default]
    BeforeAnswer,
    /// Run on core after the edge answers, whether or not the query log keeps the query.
    AfterAnswer,
}

/// One lookup provider attached to a profile.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct LookupAttachment {
    /// Lookup provider id (not the module id).
    pub provider: String,
    /// Whether this provider runs inline on the edge (`before_answer`) or on core after answering
    /// (`after_answer`).
    pub timing: LookupTiming,
    /// When non-empty, only names matching one of these bundles are sent to this provider (in
    /// addition to the provider's own `scope.include_bundles`).
    pub include_bundles: Vec<String>,
    /// Names matching any of these bundles are skipped for this provider (in addition to the
    /// provider's own `scope.exclude_bundles`).
    pub exclude_bundles: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct TtlClamp {
    pub min: u32,
    pub max: u32,
}

impl Default for TtlClamp {
    fn default() -> Self {
        Self { min: 0, max: 300 }
    }
}

impl TtlClamp {
    pub fn clamp(&self, ttl: u32) -> u32 {
        ttl.max(self.min).min(self.max.max(self.min))
    }

    /// These limits with no TTL over `cap`, below `min` too: how an answer that passed on a
    /// temporary allow is served, at most as long as the allow has left. The edge and core's
    /// rebuild of the reply share it.
    #[must_use]
    pub fn capped(self, cap: Option<u32>) -> Self {
        let cap = cap.unwrap_or(u32::MAX);
        Self {
            min: self.min.min(cap),
            max: self.max.min(cap),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BlockResponseType {
    /// 0.0.0.0 or :: for A/AAAA, NODATA for other types.
    #[default]
    NullIp,
    Nxdomain,
    Nodata,
    Refused,
    /// `ipv4`/`ipv6` for A/AAAA, NODATA for other types.
    CustomIp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct BlockResponse {
    #[serde(rename = "type")]
    pub kind: BlockResponseType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<Ipv4Addr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<Ipv6Addr>,
    pub ttl: u32,
}

impl Default for BlockResponse {
    fn default() -> Self {
        Self {
            kind: BlockResponseType::NullIp,
            ipv4: None,
            ipv6: None,
            ttl: 10,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ResponseChecks {
    #[default]
    SkipAfterAllow,
    All,
}

impl ResponseChecks {
    /// Whether the answer of a query that no block, rewrite or host mapping decided is checked.
    /// `allowed`: an allow bundle allowed the query name. A blocklist's exception isn't such an
    /// allow: it only cancels its own bundle's block of the name, and the answer's names
    /// and addresses are still checked. (A temporary allow of the query name skips the checks under
    /// either policy; the edge decides that.)
    pub fn apply(self, allowed: bool) -> bool {
        !allowed || self == Self::All
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FwGranularity {
    #[default]
    PerDevice,
    Global,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OnFull {
    #[default]
    ReplyAnyway,
    Servfail,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct NetworkFirewall {
    pub add_entries: bool,
    pub granularity: FwGranularity,
    pub grace_s: u32,
    pub on_full: OnFull,
    /// Where the edge's firewall decides what the client reaches (its network is in
    /// `enforce` and it isn't exempt), an answer carrying addresses leaves only once the helper
    /// has confirmed every firewall entry the answer needs, for at least as long as the client
    /// holds the answer; otherwise the client gets SERVFAIL, a full set included whatever
    /// `on_full` says. Off: the answer leaves after `firewall.ack_wait_ms`, confirmed or not.
    /// Needs `add_entries`. With it, an entry is held one second longer than the answer's TTL
    /// and global `firewall.grace_s`.
    pub confirm_before_answer: bool,
}

impl Default for NetworkFirewall {
    fn default() -> Self {
        Self {
            add_entries: true,
            granularity: FwGranularity::PerDevice,
            grace_s: DEFAULT_FIREWALL_GRACE_S,
            on_full: OnFull::ReplyAnyway,
            confirm_before_answer: false,
        }
    }
}

/// Default global DNS-expiry grace period (seconds) for destination firewall entries.
pub const DEFAULT_FIREWALL_GRACE_S: u32 = 120;
/// Maximum global DNS-expiry grace period (seconds) for destination firewall entries.
pub const MAX_FIREWALL_GRACE_S: u32 = 86_400;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum QueryLog {
    #[default]
    All,
    BlockedAndProblems,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct TemporaryAllows {
    pub self_service: bool,
    /// Maximum duration (1m–72h, or 0s to deny).
    pub max_duration: DurationStr,
    pub ips: bool,
}

impl Default for TemporaryAllows {
    fn default() -> Self {
        Self {
            self_service: false,
            max_duration: DurationStr::hours(24),
            ips: false,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Upstreams and forward zones (edge.md §6)

pub use picket_provider_sdk::upstream::UpstreamProtocol;

/// One resolver endpoint, by IP plus TLS name (hard rule 9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Upstream {
    pub protocol: UpstreamProtocol,
    pub ip: IpAddr,
    pub port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_host: Option<String>,
    /// DoH path, default `/dns-query` ([`is_doh_path`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// PEM certificates its certificate is checked against (core resolves the upstream's trust
    /// store to them): the only roots, or beside Mozilla's with `mozilla_roots`; `None` = the
    /// Mozilla roots (`roots::mozilla`).
    pub trust_store: Option<String>,
    /// With `trust_store`: Mozilla's roots are trusted too (the store's `mozilla_roots`, #73).
    /// Missing (an older core) means the store's certificates alone.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub mozilla_roots: bool,
    /// Who runs it (`cloudflare`, `quad9`, …), as core holds it: the edge logs it with each
    /// answer the upstream gave, so core's cross-check knows who answered as the edge saw it
    /// (core.md §8). Never used to reach the upstream. 1–64 of `a-z`, `0-9`, `.`, `_`, `-`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operator: Option<String>,
}

/// The longest block TTL the edge serves (`block_response.ttl`): the extension's shortest allow
/// choice (15 min) minus the 5 s hold slack ([`BLOCK_HOLD_SLACK_S`]) and the 5 s reload margin
/// ([`RELOAD_BEFORE_EXPIRY_S`]), so a cached block answer expires inside any allow of 15 min or
/// more and the reload after it gets the fresh answer. The edge lowers longer TTLs to this; core
/// accepts them with a warning. Shorter allows are possible (`temporary_allows.max_duration` down to 1 min,
/// or a short request): [`min_allow_for_block_s`] says which fit (#50).
pub const MAX_BLOCK_TTL_S: u32 = 890;

/// Seconds past the block TTL that a block's hold adds: a reload right at the TTL can still find
/// the browser's cached block answer unexpired, and Firefox then serves it to the extension's
/// second attempt too, while refreshing it (#15). With the slack the reload finds it expired.
pub const BLOCK_HOLD_SLACK_S: u64 = 5;

/// The shortest hold: browsers that resolve through the system resolver keep an answer for a
/// fixed minute whatever its TTL (Firefox's `network.dnsCacheExpiration`), and Firefox then
/// serves the expired entry once more while refreshing it. A reload right at 60 s can find the
/// entry unexpired, leaving the extension's second attempt to meet that stale copy (#51); 5 s
/// past the minute, the reload itself starts the refresh and the second attempt gets the answer.
pub const BLOCK_HOLD_MIN_S: u64 = 65;

/// How long before an allow ends its reload must happen at the latest: room for the reload and
/// the extension's second attempt 2 s later while the allow still holds.
pub const RELOAD_BEFORE_EXPIRY_S: u64 = 5;

/// A block's hold: how long after a block answer served with `ttl` a browser may still use its
/// cached copy, `max(65 s, TTL + 5 s)` (the `retry_after_s` the bypass API reports for a fresh
/// block).
pub fn block_hold_s(ttl: u32) -> u64 {
    BLOCK_HOLD_MIN_S.max(u64::from(ttl) + BLOCK_HOLD_SLACK_S)
}

/// The shortest temporary allow that lifts a block answer served just now with `ttl` (the edge
/// serves at most [`MAX_BLOCK_TTL_S`]): its hold, then the reload margin before the allow ends.
/// A shorter allow would end while the browser still uses the cached block answer, so the edge
/// refuses one (`403 too_short`) and core refuses a profile whose `temporary_allows.max_duration` is
/// shorter than this for its `block_response.ttl` (#50).
pub fn min_allow_for_block_s(ttl: u32) -> u64 {
    block_hold_s(ttl.min(MAX_BLOCK_TTL_S)) + RELOAD_BEFORE_EXPIRY_S
}

pub use picket_provider_sdk::upstream::{DOH_PATH_RULE, MAX_DOH_PATH, is_doh_path};

impl Default for Upstream {
    fn default() -> Self {
        Self {
            protocol: UpstreamProtocol::Dot,
            ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            port: 853,
            tls_host: None,
            path: None,
            trust_store: None,
            mozilla_roots: false,
            operator: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum GroupStrategy {
    #[default]
    Fastest,
    Failover,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct UpstreamGroup {
    pub upstreams: Vec<String>,
    pub strategy: GroupStrategy,
    pub optimistic: bool,
    /// The group's route (#66): an id in [`EdgeConfig::proxies`] its DoT and DoH members are
    /// dialed through (each member's own address, TLS name and trust store inside the tunnel),
    /// or `None` for direct. A routed group has only encrypted members. A proxy that can't be
    /// used fails the group's queries; nothing falls back to a direct connection.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
}

impl Default for UpstreamGroup {
    fn default() -> Self {
        Self {
            upstreams: vec![],
            strategy: GroupStrategy::Fastest,
            optimistic: true,
            proxy: None,
        }
    }
}

/// The protocol spoken to a proxy (decision record 0210).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ProxyProtocol {
    #[default]
    Socks5,
    Http,
    Https,
    /// A TLS relay that requires a client certificate and forwards every connection to one
    /// fixed origin (#327): the destination is never sent.
    #[serde(rename = "mtls_tunnel")]
    MtlsTunnel,
}

/// A named outbound proxy as an edge reaches it (#66): a numeric address, so reaching it never
/// needs a resolver.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Proxy {
    pub protocol: ProxyProtocol,
    /// Numeric IPv4 or IPv6 address and TCP port.
    pub address: std::net::SocketAddr,
    /// HTTPS proxies and mTLS relays: the DNS name on its certificate (SNI, never looked up);
    /// `None` verifies the address's IP.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_server_name: Option<String>,
    /// HTTPS proxies and mTLS relays: PEM certificates its own certificate is checked against (core resolves
    /// the proxy's trust store to them), alone or beside Mozilla's with `mozilla_roots`; `None` =
    /// the Mozilla roots. Never a destination's roots.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_store: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub mozilla_roots: bool,
    /// A username typed as it is (visible in configuration): taken literally, even text that
    /// reads like a reference. At most one of `username` and `username_secret`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// The username as a `${secret:name}` reference, resolved against the secrets envelope.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username_secret: Option<String>,
    /// Always a `${secret:name}` reference. With a username, none: an unauthenticated proxy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// mTLS relays: the PEM certificate chain shown to the relay (never to a destination).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_certificate: Option<String>,
    /// mTLS relays: its private key, always a `${secret:name}` reference.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_key: Option<String>,
}

impl Default for Proxy {
    fn default() -> Self {
        Self {
            protocol: ProxyProtocol::Socks5,
            address: std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
            tls_server_name: None,
            trust_store: None,
            mozilla_roots: false,
            username: None,
            username_secret: None,
            password: None,
            client_certificate: None,
            client_key: None,
        }
    }
}

impl Proxy {
    /// The secret names its credentials reference (never a typed username).
    pub fn secret_refs(&self) -> impl Iterator<Item = &str> {
        [
            self.username_secret.as_deref(),
            self.password.as_deref(),
            self.client_key.as_deref(),
        ]
        .into_iter()
        .flatten()
        .filter_map(|v| v.strip_prefix("${secret:")?.strip_suffix('}'))
    }
}

impl EdgeConfig {
    /// Every secret name it references: its lookup providers, proxies and UniFi controller.
    pub fn secret_names(&self) -> BTreeSet<String> {
        let mut out: BTreeSet<String> = self
            .lookup_providers
            .values()
            .flat_map(|p| secret_refs_in(&p.config))
            .collect();
        for p in self.proxies.values() {
            out.extend(p.secret_refs().map(str::to_owned));
        }
        if let Some(c) = &self.unifi.controller {
            let name = c
                .api_key
                .strip_prefix("${secret:")
                .and_then(|r| r.strip_suffix('}'));
            out.extend(name.map(str::to_owned));
        }
        out
    }
}

/// Secret names referenced as `${secret:name}` anywhere in `v`, sorted, once each.
pub fn secret_refs_in(v: &Value) -> Vec<String> {
    let mut out = Vec::new();
    collect_secret_refs(v, &mut out);
    out.sort();
    out.dedup();
    out
}

fn collect_secret_refs(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => {
            let mut rest = s.as_str();
            while let Some(i) = rest.find("${secret:") {
                let after = &rest[i + 9..];
                match after.find('}') {
                    Some(j) => {
                        out.push(after[..j].to_string());
                        rest = &after[j + 1..];
                    }
                    None => break,
                }
            }
        }
        Value::Array(a) => a.iter().for_each(|x| collect_secret_refs(x, out)),
        Value::Object(m) => m.values().for_each(|x| collect_secret_refs(x, out)),
        _ => {}
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ZoneFallback {
    #[default]
    None,
    Default,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ForwardZone {
    pub zone: String,
    /// Upstream group id.
    pub group: String,
    pub fallback: ZoneFallback,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct CacheSettings {
    pub size_mib: u32,
    pub stale_ttl_s: u32,
    pub stale_max_s: u32,
    pub prefetch_min_hits: u32,
}

impl Default for CacheSettings {
    fn default() -> Self {
        Self {
            size_mib: 8,
            stale_ttl_s: 30,
            stale_max_s: 86_400,
            prefetch_min_hits: 3,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Lookup providers (providers.md §4)

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum FailMode {
    #[default]
    Open,
    Closed,
}

/// The per-provider settings the `LookupClient` applies, on edge and core alike.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct LookupSettings {
    pub before_answer_timeout_ms: u32,
    pub after_answer_timeout_ms: u32,
    pub fail_mode: FailMode,
    pub retries: bool,
    pub after_answer_max_attempts: u32,
    pub recheck: Recheck,
    pub scope: LookupScope,
    pub cache: VerdictCacheSettings,
    pub limits: LookupLimits,
    pub breaker: BreakerSettings,
}

impl Default for LookupSettings {
    fn default() -> Self {
        Self {
            before_answer_timeout_ms: 150,
            after_answer_timeout_ms: 10_000,
            fail_mode: FailMode::Open,
            retries: true,
            after_answer_max_attempts: 5,
            recheck: Recheck::default(),
            scope: LookupScope::default(),
            cache: VerdictCacheSettings::default(),
            limits: LookupLimits::default(),
            breaker: BreakerSettings::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Recheck {
    pub enabled: bool,
    pub after: Vec<DurationStr>,
    pub jitter: DurationStr,
    pub max_per_day: Option<u32>,
}

impl Default for Recheck {
    fn default() -> Self {
        Self {
            enabled: true,
            after: vec![DurationStr::hours(24), DurationStr::hours(48)],
            jitter: DurationStr::hours(1),
            max_per_day: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct LookupScope {
    /// When non-empty, only names matching one of these bundles are sent to this provider.
    pub include_bundles: Vec<String>,
    /// Names matching any of these bundles are skipped for this provider.
    pub exclude_bundles: Vec<String>,
    /// Query types that call the provider (a live Block blocks every type in scope).
    pub qtypes: Vec<String>,
}

impl Default for LookupScope {
    fn default() -> Self {
        Self {
            include_bundles: vec![],
            exclude_bundles: vec!["lookup-exclude".into(), "allow-common".into()],
            qtypes: vec!["A".into(), "AAAA".into(), "HTTPS".into(), "CNAME".into()],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct VerdictCacheSettings {
    pub block_ttl_s: u32,
    pub clean_ttl_s: u32,
    pub unknown_ttl_s: u32,
    pub error_ttl_s: u32,
    /// Edge only: the RAM tier's size.
    pub max_mib: u32,
}

impl Default for VerdictCacheSettings {
    fn default() -> Self {
        Self {
            block_ttl_s: 86_400,
            clean_ttl_s: 21_600,
            unknown_ttl_s: 60,
            error_ttl_s: 30,
            max_mib: 2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct LookupLimits {
    pub max_inflight: u32,
    pub rps: u32,
    pub burst: u32,
}

impl Default for LookupLimits {
    fn default() -> Self {
        Self {
            max_inflight: 64,
            rps: 50,
            burst: 300,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct BreakerSettings {
    pub failures: u32,
    pub open_s: u32,
    pub half_open: u32,
}

impl Default for BreakerSettings {
    fn default() -> Self {
        Self {
            failures: 5,
            open_s: 30,
            half_open: 2,
        }
    }
}

/// One lookup provider as an edge runs it.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct LookupProviderConfig {
    /// The module id (`http_json`, `dns`, …).
    pub module: String,
    /// The module's config; `${secret:name}` references resolve against the secrets envelope
    /// the manifest names.
    pub config: serde_json::Value,
    pub cache_generation: String,
    /// PEM certificates for the provider's HTTPS requests (core resolves the provider's trust
    /// store to them): the only roots, or beside Mozilla's with `mozilla_roots`; `None` = the
    /// Mozilla roots.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_store: Option<String>,
    /// With `trust_store`: Mozilla's roots are trusted too (the store's `mozilla_roots`, #73).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub mozilla_roots: bool,
    /// HTTP modules: an id in [`EdgeConfig::proxies`] the provider's HTTPS requests tunnel
    /// through, destination names resolved by the proxy (#66); `None` for direct. Independent
    /// of `dns_group`'s route.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    /// HTTP modules: the upstream group its host names resolve through when it connects
    /// directly (#66); `None`: the edge's default (`cloudflare`, else
    /// `cloudflare-security`, else the first group it has).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_group: Option<String>,
    #[serde(flatten)]
    pub settings: LookupSettings,
}

// ---------------------------------------------------------------------------------------------
// Firewall and UniFi (edge-firewall.md, edge-unifi.md §3)

pub use picket_helper_api::FwMode;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct FirewallConfig {
    pub ack_wait_ms: u32,
    /// Global grace period (seconds, 0–86,400, default 120) added after DNS TTL expiry for
    /// destination firewall entries across all networks.
    pub grace_s: u32,
}

impl Default for FirewallConfig {
    fn default() -> Self {
        Self {
            ack_wait_ms: 20,
            grace_s: DEFAULT_FIREWALL_GRACE_S,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct UnifiConfig {
    /// The edge's UniFi networks whose DNS is redirected or that have a policy, by controller id.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<crate::unifi_nat::AppliedNetwork>,
    /// The edge's own UniFi controller (`PUT unifi/controllers/{edge}`). The edge's profile
    /// choice follows the assignment built from its controller's one site (networks, client
    /// groups, device tags). Unset until an operator connects it: the edge then refuses DNS.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub controller: Option<crate::unifi::ControllerConfig>,
}

impl UnifiConfig {
    /// The generation of the edge's controller, once it is connected: an assignment applies
    /// only under the generation it was built for.
    pub fn generation(&self) -> Option<&str> {
        self.controller.as_ref().map(|c| c.generation.as_str())
    }
}

// ---------------------------------------------------------------------------------------------
// Logging, limits, memory

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct LoggingConfig {
    /// Retain a request waterfall for queries admitted by their profile.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub query_waterfall: bool,
    pub spool_after_s: u32,
    pub spool_max_mib: u64,
    /// `None`: no cap beyond the SSD's free-space floor.
    pub ssd_spool_max_mib: Option<u64>,
    pub retention_h: u32,
    pub batch_max: u32,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            query_waterfall: false,
            spool_after_s: 5,
            spool_max_mib: 256,
            ssd_spool_max_mib: None,
            retention_h: 72,
            batch_max: 1000,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Limits {
    pub client_qps: u32,
    pub client_inflight: u32,
    /// The most records one RRset (name, type, class) the edge keeps from an upstream answer may
    /// hold; an answer over it is refused (`rrset_too_large`, SERVFAIL to the client). 0 = no
    /// limit beyond picket-wire's 1,024 records per section. Default 256, above BIND's 100,
    /// which real domains pass.
    pub max_rrset_records: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            client_qps: 100,
            client_inflight: 64,
            max_rrset_records: 256,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct MemoryConfig {
    /// Every bundle's memory together, updates included. The default leaves about 200 MiB of the
    /// UniFi unit's `MemoryHigh` for everything else (`docs/benchmarks/edge-memory-limits.md`).
    pub bundle_budget_mib: u32,
    pub overlay_budget_mib: u32,
}

impl Default for MemoryConfig {
    fn default() -> Self {
        Self {
            bundle_budget_mib: 512,
            overlay_budget_mib: 16,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Release and requests (api.md §4, edge.md §14)

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ReleaseOffer {
    pub auto_update: bool,
    pub version: String,
    /// BLAKE3 of the signed manifest for this edge's architecture.
    pub blake3: String,
    /// An operator's request to install this offer now. On the wire it is a request
    /// (`Manifest.requests.install_now`), never part of the offer core sends; the edge joins the
    /// two when the request names the offered release. An offer older than the release the edge
    /// runs is installed only through one that says so (`downgrade_from`); nothing else in an
    /// offer makes an edge install an older release, and `auto_update` never does (#184): a
    /// healthy edge keeps running its newer release until someone decides otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_now: Option<InstallNow>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct InstallNow {
    pub id: String,
    pub version: String,
    pub blake3: String,
    /// Set when an operator asked for this release, older than the one the edge runs, as a
    /// downgrade: the release the edge ran then. The edge installs an older release only while
    /// this names the release it runs now (#184), so a request made against another release, or
    /// by a core that doesn't know the field, downgrades nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub downgrade_from: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Flush {
    /// Request id: flush the DNS cache.
    pub dns: Option<String>,
    /// Provider id → request id: flush that provider's RAM tier.
    pub lookups: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct RevokedAllows {
    pub id: String,
    pub allows: Vec<String>,
}

/// Most `granted_allows` one manifest carries (and the edge reads).
pub const MAX_GRANTED_ALLOWS: usize = 64;

/// A temporary allow core asks an edge to make (UI need A-26): a DNS allow lifting one logged
/// block, for the device that made the query.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct GrantedAllow {
    /// The grant's id (`g-` and 12 hex digits): the id of the allow the edge makes, so it is
    /// never made twice.
    pub id: String,
    /// The blocked query's source address. While the device isn't there, the edge makes no refusal by
    /// its policy final: it may come back.
    pub source_addr: String,
    /// The ingress link index recorded on the blocked query, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<u32>,
    /// The MAC address of the device the allow is for. The edge refuses the grant (`unknown_device`)
    /// without one, and waits while the device is away.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    /// The blocked name (log text).
    pub target: String,
    /// The allow covers the names below `target` too.
    pub subdomains: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_id: Option<String>,
    /// The profile that blocked it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// When the block was logged, Unix seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_time: Option<i64>,
    /// When the allow ends, Unix seconds by core's clock. A grant past it is not made.
    pub expires_at: i64,
    /// How long it was asked for, in seconds. It lasts no longer than that from when the edge makes it,
    /// so it ends in time though core's clock was ahead when it was asked for.
    pub duration_s: u64,
}

/// `applied.grants` values besides refusal codes: the edge made the allow.
pub const GRANT_MADE: &str = "made";

#[cfg(test)]
mod tests {
    /// edge.md §6, providers.md §5: one DoH path rule, the same reading in `url` and `http`.
    #[test]
    fn doh_paths() {
        for ok in [
            "/dns-query",
            "/",
            "/a//b",
            "/resolve/v1:x@y/!$&'()*+,;=~_-.z",
            "/%2F%7e",
            "/a/...b/.c/d..",
        ] {
            assert!(super::is_doh_path(ok), "{ok}");
            // `url` and `http` keep it as written.
            let u = url::Url::parse(&format!("https://dns.example{ok}")).unwrap();
            assert_eq!(u.path(), ok, "url: {ok}");
            let h: http::Uri = format!("https://dns.example{ok}").parse().unwrap();
            assert_eq!(h.path(), ok, "http: {ok}");
        }
        let long = format!("/{}", "a".repeat(super::MAX_DOH_PATH));
        for bad in [
            "",
            "dns-query",
            "/dns-query#x",
            "/dns-query?dns=x",
            "/dns query",
            "/a\\b",
            "/a/../dns-query",
            "/a/./b",
            "/.",
            "/..",
            "/a/%2e%2E/b",
            "/a/.%2e",
            "/%2e",
            "/caf\u{e9}",
            "/%zz",
            "/%2",
            "/a\"b",
            "/{x}",
            long.as_str(),
        ] {
            assert!(!super::is_doh_path(bad), "{bad:?}");
        }
    }

    use super::*;

    #[test]
    fn example_parses_with_defaults() {
        let doc = r#"{
          "edge": {"id": "e-01", "name": "ucg-fiber"},
          "listeners": [
            {"id": "dns", "proto": "dns", "bind": "[::]:5335"},
            {"id": "doh", "proto": "doh", "bind": "[::]:9853", "name": "dns.home.arpa"}
          ],
          "profiles": {"adults": {"allow": ["allow-common"], "block": ["block-common"],
              "lookup_providers": [{"provider": "am-rt", "timing": "before_answer", "exclude_bundles": ["my-domains"]}],
              "temporary_allows": {"self_service": true, "max_duration": "24h", "ips": true}}},
          "upstreams": {"cf-dot": {"protocol": "dot", "ip": "1.1.1.1", "port": 853, "tls_host": "one.one.one.one", "trust_store": null}},
          "upstream_groups": {"cloudflare": {"upstreams": ["cf-dot"], "strategy": "fastest", "optimistic": true}},
          "lookup_providers": {"am-rt": {"module": "http_json", "config": {"url": "https://x/{domain}"},
              "cache_generation": "3f9a0c17d2e84b65", "before_answer_timeout_ms": 150, "fail_mode": "open"}},
          "unknown_future_field": 1
        }"#;
        let c: EdgeConfig = serde_json::from_str(doc).unwrap();
        let p = &c.profiles["adults"];
        assert_eq!(p.lookup_providers.len(), 1);
        assert_eq!(p.lookup_providers[0].provider, "am-rt");
        assert_eq!(p.before_answer_budget_ms, BEFORE_ANSWER_MAX_MS);
        assert_eq!(p.block_response.ttl, 10);
        assert!(p.temporary_allows.self_service);
        assert_eq!(p.temporary_allows.max_duration, DurationStr::hours(24));
        assert!(p.temporary_allows.ips);
        assert_eq!(c.listeners[0].name, None);
        assert_eq!(c.listeners[1].name.as_deref(), Some("dns.home.arpa"));
        let lp = &c.lookup_providers["am-rt"];
        assert_eq!(lp.module, "http_json");
        assert_eq!(lp.settings.after_answer_timeout_ms, 10_000);
        assert_eq!(
            lp.settings.scope.exclude_bundles,
            vec!["lookup-exclude", "allow-common"]
        );
        assert!(!c.needs_helper());
        let back = serde_json::to_string(&c).unwrap();
        let again: EdgeConfig = serde_json::from_str(&back).unwrap();
        assert_eq!(c, again);
    }

    /// The manifest carries the targets and requests, by reference to the config and the
    /// envelope; a config never carries secret values (decision record 0131).
    #[test]
    fn manifest_parses_with_defaults() {
        let doc = r#"{
          "config": "aaaa", "secrets": {"id": "bbbb", "key": "cccc"},
          "bundles": {"block-common": "dddd"},
          "release": {"auto_update": true, "version": "1.4.0", "blake3": "ab"},
          "requests": {
            "flush_dns": "e2a6b0c94f1d7358", "flush_lookups": {"am-rt": "07b3d9e15a4c62f8"},
            "install_now": {"id": "0123456789abcdef", "version": "1.4.0", "blake3": "ab"},
            "revoked_allows": {"id": "9c41e7a02b5d83f6", "allows": ["a-19"]},
            "granted_allows": [{"id": "g-0123456789ab", "source_addr": "192.168.1.20", "device": "office-pc",
              "target": "ads.example", "subdomains": false, "block_id": "k3j9q2", "profile": "adults",
              "block_time": 1764460800, "expires_at": 1764464400, "duration_s": 3600}]
          },
          "unknown_future_field": 1
        }"#;
        let m: Manifest = serde_json::from_str(doc).unwrap();
        assert_eq!(m.secrets.as_ref().unwrap().key, "cccc");
        assert!(m.release.as_ref().unwrap().install_now.is_none());
        assert_eq!(m.requests.install_now.as_ref().unwrap().version, "1.4.0");
        assert_eq!(m.requests.granted_allows[0].expires_at, 1_764_464_400);
        assert_eq!(m.requests.granted_allows[0].duration_s, 3600);
        // Empty grants and an offer without a request are left out of the bytes.
        let none = serde_json::to_value(Manifest {
            release: Some(ReleaseOffer::default()),
            ..Default::default()
        })
        .unwrap();
        assert!(none["requests"].get("granted_allows").is_none(), "{none}");
        assert!(none["release"].get("install_now").is_none(), "{none}");
        let cfg = serde_json::to_value(EdgeConfig::default()).unwrap();
        for runtime in [
            "secrets",
            "bundles",
            "verdict_sets",
            "release",
            "flush",
            "revoked_allows",
        ] {
            assert!(cfg.get(runtime).is_none(), "{runtime} in {cfg}");
        }
    }

    #[test]
    fn dns_label_and_profile_lookup_by_dns_name() {
        for ok in ["a", "kids", "kids-1", "kids-all", &"a".repeat(63)] {
            assert!(is_dns_label(ok), "{ok:?}");
        }
        for bad in ["", "-a", "a-", "Kids", "a_b", "a.b", &"a".repeat(64)] {
            assert!(!is_dns_label(bad), "{bad:?}");
        }
        let mut cfg = EdgeConfig::default();
        cfg.profiles.insert(
            "kids".into(),
            Profile {
                dns_name: "children".into(),
                ..Default::default()
            },
        );
        cfg.profiles.insert("adults".into(), Profile::default());
        assert_eq!(cfg.profile_id_for_dns_name("children"), Some("kids"));
        assert_eq!(cfg.profile_id_for_dns_name("kids"), None);
        assert_eq!(cfg.profile_id_for_dns_name("adults"), Some("adults"));
        // Colliding dns_name refuses both rather than picking arbitrarily.
        cfg.profiles.insert(
            "other".into(),
            Profile {
                dns_name: "children".into(),
                ..Default::default()
            },
        );
        assert_eq!(cfg.profile_id_for_dns_name("children"), None);
    }
}
