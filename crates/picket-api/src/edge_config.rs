//! What core asks an edge to run (api.md §4; decision record 0131), in separate channels with
//! their own identities:
//!
//! - [`EdgeConfig`]: the edge's configuration (its policy), fully expanded: listeners, clients,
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

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::DurationStr;

/// The edge's configuration (decision record 0131): everything it should run, without the
/// artifact targets, requests and secret values the [`Manifest`] carries.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct EdgeConfig {
    pub edge: EdgeInfo,
    pub listeners: Vec<Listener>,
    /// Profile for clients no DoH path, DoT name or client entry assigns (edge.md §5).
    pub default_profile: Option<String>,
    pub clients: Vec<Client>,
    pub profiles: BTreeMap<String, Profile>,
    /// What core checks after the answer for profiles whose `query_log` keeps no `q` record of a query
    /// (edge.md §11; decision record 0042): derived by core from what each profile enables, so
    /// there is nothing to configure. The edge sends a `check` record (api.md §5) for such a query
    /// when one of its profile's checks takes it, and nothing for a profile not listed.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub checks: BTreeMap<String, ProfileChecks>,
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
    /// A known limitation of the controller's gateway policy support.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gateway_unavailable: Option<String>,
    pub logging: LoggingConfig,
    pub limits: Limits,
    pub memory: MemoryConfig,
    /// The fingerprint (`ids::cert_fingerprint`) of the LAN CA root that signs managed listener
    /// certificates now. A `lanca.zones` change makes a new root (core.md §11); the edge then
    /// replaces each managed certificate another root issued (edge.md §5). Null: no check.
    pub lanca_root: Option<String>,
}

impl EdgeConfig {
    /// True when this config needs picket-edge-helper (edge.md §9): any firewall interface or a
    /// UniFi redirect, or a UniFi network policy that checks DNS or destination access.
    pub fn needs_helper(&self) -> bool {
        !self.firewall.interfaces.is_empty()
            || self.unifi.redirect.is_some()
            || self
                .unifi
                .networks
                .iter()
                .any(crate::unifi_nat::NetworkPolicy::needs_helper)
    }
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
    pub requests: Requests,
    /// The UniFi assignment an integrated edge applies (#729), fetched by id from
    /// `assignments/<fp>/<id>.json`, with the lease that bounds how long it may grant access.
    /// `None`: no complete controller read for the edge's site yet (or the edge isn't
    /// integrated); an integrated edge then refuses integrated access.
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
    /// Controller writes for an integrated edge to make on its controller (#729), at most
    /// [`crate::unifi::MAX_CONTROLLER_WRITES`]; each reported in `applied.controller_writes`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub controller_writes: Vec<crate::unifi::ControllerWrite>,
    /// Read the controller now (an integrated edge): an id the edge reports in
    /// `applied.controller_refresh` once the read it started has been sent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub controller_refresh: Option<String>,
    /// An integrated edge's right to write to its controller now (#729): writes, NAT rules
    /// and their removal need it as well as the config's `writes`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub controller_authority: Option<crate::unifi::ControllerAuthority>,
    /// An integrated edge's NAT work (#729), at most [`crate::unifi_nat::MAX_NAT_INTENTS`]:
    /// the port-53 redirect of each of its networks that checks or manages one, each
    /// reported in `applied.controller_nat`. Desired state, not one-shot commands; a missing
    /// intent removes nothing.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub controller_nat: Vec<crate::unifi_nat::NatIntent>,
    /// Every NAT rule Picket created that core knows of, at most
    /// [`crate::unifi_nat::MAX_NAT_RULES`], with those no intent wants marked `remove`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub controller_nat_rules: Vec<crate::unifi_nat::NatRule>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct EdgeInfo {
    pub id: String,
    pub name: String,
    pub platform: Platform,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    #[default]
    Unifi,
    Debian,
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

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Listener {
    pub id: String,
    pub proto: ListenerProto,
    /// `ip:port`, e.g. `[::]:5335` or `192.168.1.1:853`; matched exactly against `allowed_binds`.
    pub bind: String,
    /// Interfaces whose traffic the listener accepts; empty = all.
    pub interfaces: Vec<String>,
    pub tls: Option<ListenerTls>,
    /// Also serve the bypass API (DoH listeners).
    pub api: bool,
    /// The addresses clients reach this listener at, answered for its managed TLS name and its
    /// `*.name` (edge.md §4). Core fills it from a specific bind; set by hand for a wildcard bind.
    pub ips: Vec<IpAddr>,
    pub limits: ListenerLimits,
}

/// Either a managed certificate (`{"managed": "dns.home.arpa"}`) or files.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ListenerTls {
    /// The managed TLS name; the edge generates a P-256 key and sends a CSR to core.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub managed: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_file: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ListenerLimits {
    pub max_connections: u32,
    pub idle_timeout_ms: u32,
    pub udp_payload: u16,
}

impl Default for ListenerLimits {
    fn default() -> Self {
        Self {
            max_connections: 512,
            idle_timeout_ms: 10_000,
            udp_payload: 1232,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Clients and profiles (edge.md §5, rules.md §5)

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Client {
    pub name: String,
    /// Lowercase `aa:bb:cc:dd:ee:ff`.
    pub macs: Vec<String>,
    /// Address ranges (CIDR, or a bare address).
    pub source_ips: Vec<String>,
    /// `None`: the client only names its devices.
    pub profile: Option<String>,
    pub tags: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Profile {
    /// Address ranges, addresses and MACs admitted on a standalone edge; default everyone.
    pub admitted_sources: Vec<String>,
    /// Allow bundles, in order (ladder step 2).
    pub allow: Vec<String>,
    /// Block bundles, in order (ladder step 3).
    pub block: Vec<String>,
    pub forward_zones: Vec<String>,
    pub private_reverse: PrivateReverse,
    /// Lookup providers attached to this profile: `before_answer` waits up to `before_answer_budget_ms` on
    /// the edge before answering, `after_answer` checks on core after answering.
    pub lookup_providers: Vec<LookupAttachment>,
    /// Maximum time in milliseconds (1–10000) the edge waits for `before_answer` lookup providers before
    /// answering; each provider also has its own `before_answer_timeout_ms`.
    pub before_answer_budget_ms: u32,
    /// Upstream group id.
    pub upstream_group: String,
    pub ttl: TtlClamp,
    pub block_response: BlockResponse,
    pub response_checks: ResponseChecks,
    pub firewall: ProfileFirewall,
    /// Which of the profile's queries core keeps as query records: what the query log, device
    /// views, traffic alerts, the DNSSEC audit, trials and alert evidence can see. Checks don't
    /// depend on it: lookups, and alerts for answers a provider marks bad, take the queries
    /// they need under every choice, from records with no client (decision record 0042). For
    /// answers it doesn't keep, an unset `traffic_alerts.lookup_providers` means the `security`
    /// providers the profile attaches.
    pub query_log: QueryLog,
    pub temporary_allows: TemporaryAllows,
}

impl Default for Profile {
    fn default() -> Self {
        Self {
            admitted_sources: vec!["0.0.0.0/0".into(), "::/0".into()],
            allow: vec![],
            block: vec![],
            forward_zones: vec![],
            private_reverse: PrivateReverse::default(),
            lookup_providers: vec![],
            before_answer_budget_ms: 150,
            upstream_group: "cloudflare".into(),
            ttl: TtlClamp::default(),
            block_response: BlockResponse::default(),
            response_checks: ResponseChecks::default(),
            firewall: ProfileFirewall::default(),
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
    /// a managed name the edge answered, nor a private-range reverse name): the profile alerts on
    /// the Blocks of a lookup provider it attaches or names in its `traffic_alerts.lookup_providers`
    /// (`category_answered`).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub answers: bool,
    /// Sync lookups that asked for a retry (`lookups[].retry`): the profile attaches a provider
    /// `before_answer` with `retries` on. Also sends that profile's late answers (`lookup` records).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub retries: bool,
}

impl ProfileChecks {
    /// Some check takes queries.
    pub fn any(&self) -> bool {
        !self.allowed_late.is_empty() || self.answers || self.retries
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
pub struct ProfileFirewall {
    pub add_entries: bool,
    pub granularity: FwGranularity,
    pub grace_s: u32,
    pub on_full: OnFull,
    /// Where the edge's firewall decides what the client reaches (its interface is in
    /// `enforce` and it isn't exempt), an answer carrying addresses leaves only once the helper
    /// has confirmed every firewall entry the answer needs, for at least as long as the client
    /// holds the answer; otherwise the client gets SERVFAIL, a full set included whatever
    /// `on_full` says. Off: the answer leaves after `firewall.ack_wait_ms`, confirmed or not.
    /// Needs `add_entries`. With it, an entry is held one second longer than the answer's TTL
    /// and `grace_s`.
    pub confirm_before_answer: bool,
}

impl Default for ProfileFirewall {
    fn default() -> Self {
        Self {
            add_entries: true,
            granularity: FwGranularity::PerDevice,
            grace_s: 120,
            on_full: OnFull::ReplyAnyway,
            confirm_before_answer: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum QueryLog {
    #[default]
    All,
    BlockedAndProblems,
    None,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct TemporaryAllows {
    pub self_service: bool,
    pub max_duration: DurationStr,
    pub ips: bool,
    pub max_active: u32,
    pub rate_per_hour: u32,
}

impl Default for TemporaryAllows {
    fn default() -> Self {
        Self {
            self_service: false,
            max_duration: DurationStr::hours(24),
            ips: false,
            max_active: 50,
            rate_per_hour: 20,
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
    /// directly (#66); `None`: the edge's default (the default profile's group).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_group: Option<String>,
    #[serde(flatten)]
    pub settings: LookupSettings,
}

// ---------------------------------------------------------------------------------------------
// Firewall and UniFi (edge-firewall.md, edge-unifi.md §3)

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum FwMode {
    Enforce,
    #[default]
    Monitor,
    Off,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct FwInterface {
    pub name: String,
    pub mode: FwMode,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct FirewallConfig {
    pub interfaces: Vec<FwInterface>,
    pub ack_wait_ms: u32,
}

impl Default for FirewallConfig {
    fn default() -> Self {
        Self {
            interfaces: vec![],
            ack_wait_ms: 20,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct UnifiConfig {
    /// The port-53 redirect check by interface name, for an edge without `networks`.
    pub redirect: Option<Redirect>,
    /// An integrated edge's UniFi networks (#729), by controller id: DNS redirection, IPv6
    /// DNS and destination access per network, each off unless set. On an integrated edge, a
    /// non-empty list replaces `redirect` and `firewall.interfaces` (core refuses both at once).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<crate::unifi_nat::NetworkPolicy>,
    /// The edge's own UniFi controller (#729), which core renders from the controller set for
    /// this edge (`PUT unifi/controllers/{edge}`), never from its settings. Set, the edge is
    /// integrated: its profile choice follows the assignment built from its controller's one
    /// site (networks, client groups, device tags), and the default profile, client entries and
    /// `admitted_sources` don't apply. Unset: standalone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(skip)]
    pub controller: Option<crate::unifi::ControllerConfig>,
    /// The gateway's own destination access (#729): `off` unless set.
    #[serde(skip_serializing_if = "crate::gateway::GatewayDestination::is_default")]
    pub gateway: crate::gateway::GatewayDestination,
}

impl UnifiConfig {
    /// The edge is integrated: it has its own controller.
    pub fn integrated(&self) -> bool {
        self.controller.is_some()
    }

    /// The generation of the edge's controller, when it is integrated: an assignment applies
    /// only under the generation it was built for.
    pub fn generation(&self) -> Option<&str> {
        self.controller.as_ref().map(|c| c.generation.as_str())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Redirect {
    pub interfaces: Vec<String>,
    pub ipv6: bool,
}

impl Default for Redirect {
    fn default() -> Self {
        Self {
            interfaces: vec![],
            ipv6: true,
        }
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
    pub bundle_budget_mib: u32,
    pub overlay_budget_mib: u32,
}

impl Default for MemoryConfig {
    fn default() -> Self {
        Self {
            bundle_budget_mib: 384,
            overlay_budget_mib: 4,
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
/// block, for the device the block's source address belongs to.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct GrantedAllow {
    /// The grant's id (`g-` and 12 hex digits): the id of the allow the edge makes, so it is
    /// never made twice.
    pub id: String,
    /// The blocked query's source address: the edge works out the device from it, as for a
    /// bypass API request from that address.
    pub source_addr: String,
    /// The device the block's record named (its client name, else its MAC). The edge refuses
    /// the grant (`unknown_device`) when the address names another device now; null: no check.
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
    /// When the allow ends, Unix seconds. A grant past it is not made.
    pub expires_at: i64,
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
          "edge": {"id": "e-01", "name": "ucg-fiber", "platform": "unifi"},
          "listeners": [
            {"id": "lan-dns", "proto": "dns", "bind": "[::]:5335", "interfaces": ["br0"]},
            {"id": "lan-doh", "proto": "doh", "bind": "192.168.1.1:9853", "tls": {"managed": "dns.home.arpa"}, "api": true}
          ],
          "default_profile": "kids",
          "clients": [{"name": "office-pc", "macs": ["aa:bb:cc:dd:ee:01"], "profile": "adults", "tags": ["pc"]}],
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
        assert_eq!(p.admitted_sources, vec!["0.0.0.0/0", "::/0"]);
        assert_eq!(p.lookup_providers.len(), 1);
        assert_eq!(p.lookup_providers[0].provider, "am-rt");
        assert_eq!(p.before_answer_budget_ms, 150);
        assert_eq!(p.block_response.ttl, 10);
        assert!(p.temporary_allows.self_service);
        assert_eq!(p.temporary_allows.max_active, 50);
        assert_eq!(c.listeners[0].limits.udp_payload, 1232);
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
              "block_time": 1764460800, "expires_at": 1764464400}]
          },
          "unknown_future_field": 1
        }"#;
        let m: Manifest = serde_json::from_str(doc).unwrap();
        assert_eq!(m.secrets.as_ref().unwrap().key, "cccc");
        assert!(m.release.as_ref().unwrap().install_now.is_none());
        assert_eq!(m.requests.install_now.as_ref().unwrap().version, "1.4.0");
        assert_eq!(m.requests.granted_allows[0].expires_at, 1_764_464_400);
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
}
