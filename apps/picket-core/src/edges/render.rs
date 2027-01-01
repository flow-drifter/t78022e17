//! Rendering what core asks an edge to run (api.md §4, core.md §4–§5; decision record 0131).
//!
//! [`render`] is a pure function of a model snapshot, the edge's id and the per-edge state
//! (bundle heads, verdict-set heads, the release offer inputs, requests, what each secret's
//! source says, core's addresses). It gives the edge's config (its policy) and the manifest
//! naming it, without the secrets envelope, which the publisher seals ([`crate::edges::publish`]):
//! sealing takes randomness, and an envelope is reused while what it holds is current. Same
//! inputs, same bytes: every map is ordered and the bytes are canonical JSON (keys sorted, no
//! whitespace); a config's id is the BLAKE3 of its bytes, a manifest's likewise.
//!
//! What goes in the config: the edge's settings and assigned listeners, every profile,
//! and only what those profiles reference: their upstream groups (and the
//! groups of the forward zones they list) with those groups' upstreams, the forward zones they
//! list, and the lookup providers they attach `before_answer` with their `cache_generation` and their
//! `${secret:name}` references (never values). The manifest names the config, the heads of the
//! profiles' allow and block bundles, ready trial bundles admitted within remaining edge budget,
//! the scope bundles their `before_answer` attachments and those providers name, those providers'
//! verdict sets, the release offer and the requests.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use picket_api::EdgeConfig;
use picket_api::edge_config::{
    CoreNames, CoreUi, CoreUiScheme, DNS_LISTENER, DOH_LISTENER, DOT_LISTENER, EdgeInfo, FwGranularity,
    InstallNow, Listener, ListenerProto, LookupProviderConfig, LookupTiming, Manifest, MemoryConfig, OnFull,
    Profile, ReleaseOffer, RevokedAllows, Upstream, UpstreamGroup,
};
use picket_api::unifi_nat::AppliedNetwork;
use serde::{Deserialize, Serialize};

use crate::config::model::{EdgeDef, Model};
use crate::config::sources::Read;

/// Core offers its own version with one signed manifest per architecture.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseInput {
    pub version: String,
    /// Architecture (`aarch64`, `x86_64`) → BLAKE3 of the signed manifest.
    pub manifests: BTreeMap<String, String>,
}

/// What core knows about the release an edge runs (from its `hello`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeRunning {
    pub version: Option<String>,
    pub arch: Option<String>,
}

/// The `install_now` request row (`edge_requests`): rendered only while its release is offered.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallRequest {
    pub id: String,
    pub version: String,
    pub blake3: String,
    /// The newer release the edge ran when an operator asked for this older one (a deliberate
    /// downgrade); `None` for an ordinary update request.
    pub downgrade_from: Option<String>,
}

/// Requests carried as state in the manifest (api.md §4).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Requests {
    pub flush_dns: Option<String>,
    /// Provider id → request id.
    pub flush_lookups: BTreeMap<String, String>,
    pub install_now: Option<InstallRequest>,
    pub revoked_allows: Option<RevokedAllows>,
    /// The temporary allows core asks the edge to make (UI need A-26, `edges::grants`).
    pub granted_allows: Vec<picket_api::edge_config::GrantedAllow>,
    /// The UniFi assignment's lease (`crate::unifi::issue`).
    pub assignment: Option<picket_api::unifi::AssignmentLease>,
    /// Controller writes for the edge to make (`crate::unifi::listed_writes`).
    pub controller_writes: Vec<picket_api::unifi::ControllerWrite>,
    /// A read of its controller core asks the edge for (`crate::unifi::store::refresh_request`).
    pub controller_refresh: Option<String>,
    /// The edge's right to write to its controller in force
    /// (`crate::unifi::authority`).
    pub controller_authority: Option<picket_api::unifi::ControllerAuthority>,
    /// The edge's port-53 NAT intents and the rules Picket created on its controller
    /// (`crate::unifi::nat::requests`).
    pub controller_nat: Vec<picket_api::unifi_nat::NatIntent>,
    pub controller_nat_rules: Vec<picket_api::unifi_nat::NatRule>,
    /// Tested AP-mode UniFi OS devices that core authorizes AP guard on (`None` while controller
    /// authority is unavailable or snapshot is expired/unverified).
    pub ap_guard_targets: Option<Vec<picket_api::edge_config::ApGuardTarget>>,
}

/// Whether an edge may run a synchronous lookup provider of `module`: only once the edge has
/// reported its modules (`Hello::lookup_modules`, bound to its registered key) and named this
/// one. `None` (no report yet) authorizes no module, the built-in ones included.
pub fn supports_lookup(reported: Option<&[String]>, module: &str) -> bool {
    reported.is_some_and(|ids| ids.iter().any(|id| id == module))
}

/// The running administration listener this core process actually bound (`state.services`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoreWebListener {
    pub admin: SocketAddr,
    pub tls: bool,
    /// Its certificate is the LAN CA's, which covers core's names alone.
    pub managed: bool,
}

/// Per-edge inputs besides the model.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EdgeState {
    /// The lookup modules the edge reported in its current key's hello; `None` until it has
    /// reported (no synchronous provider renders for it then: [`supports_lookup`]).
    pub lookup_modules: Option<Vec<String>>,
    /// Bundle id → head id core names for this edge.
    pub bundle_heads: BTreeMap<String, String>,
    /// Lookup provider id → verdict-set head id.
    pub verdict_set_heads: BTreeMap<String, String>,
    /// The bundled, verified release (None: no release offered, e.g. `release_invalid`).
    pub release: Option<ReleaseInput>,
    /// The bundled, verified `picket-unifi-guard` release for AP deployments, if present.
    pub guard_release: Option<picket_api::edge_config::GuardReleaseOffer>,
    pub running: EdgeRunning,
    pub requests: Requests,
    /// What each secret's source says now, by name (values decrypted by the caller). Render
    /// reads only the revisions; the publisher seals the values.
    pub secrets: BTreeMap<String, Read>,
    /// The LAN CA's current root: edges replace managed certificates another root issued
    /// (`EdgeConfig.lanca_root`; core.md §11, edge.md §5).
    pub lanca_root: Option<String>,
    /// The administration port this core run actually bound, for `EdgeConfig.core_ui`.
    pub web_listener: Option<CoreWebListener>,
    /// Core's own private addresses.
    pub core_ips: Vec<std::net::IpAddr>,
    /// The edge's own UniFi controller, once it is connected (`crate::unifi::controller_config`).
    pub unifi_controller: Option<picket_api::unifi::ControllerConfig>,
    /// The UniFi controller in the edge's currently published configuration, used to preserve the
    /// last usable `api_key_revision` for the same generation when the secret is unreadable.
    pub previous_unifi_controller: Option<picket_api::unifi::ControllerConfig>,
    /// The UniFi assignment issued to the edge now, whose lease is `requests.assignment`.
    pub unifi_issued: Option<std::sync::Arc<crate::unifi::Issued>>,
    /// The edge's networks as it applies them now (`crate::unifi::nat::applied`).
    pub unifi_networks: Vec<picket_api::unifi_nat::AppliedNetwork>,
    pub dns_cleanup_pending: bool,
    /// The hash of the token of the edge's network sensor (`edges::sensor`).
    pub sensor_token: Option<String>,
    /// The edge's setting now, for a held config: off means off.
    pub name_reader: bool,
    /// The Chrome major version core's outbound `User-Agent` names now
    /// (`picket_provider_sdk::user_agent`), for `EdgeConfig.chrome_major`.
    pub chrome_major: u16,
}

/// The bundles in the scopes of the lookups that profiles make before they answer.
pub fn scope_bundles(model: &Model) -> BTreeSet<String> {
    model
        .profiles
        .values()
        .flat_map(|p| &p.edge.lookup_providers)
        .filter(|a| a.timing == LookupTiming::BeforeAnswer)
        .flat_map(|a| {
            let own = model.lookup_providers.get(&a.provider).map(|p| &p.settings.scope);
            let own = own
                .into_iter()
                .flat_map(|s| [&s.include_bundles, &s.exclude_bundles]);
            own.chain([&a.include_bundles, &a.exclude_bundles])
        })
        .flatten()
        .filter(|b| model.bundles.contains_key(*b))
        .cloned()
        .collect()
}

impl EdgeState {
    /// Inputs that give the largest config the model alone decides: a head for every bundle and
    /// verdict set an edge's manifest names, every lookup module, a value for every secret the
    /// providers reference (the config carries references either way), and no requests or
    /// release offer. Validation checks each edge's config against the edge's bounds with these
    /// (`config::validate`, #172).
    pub fn of_model(model: &Model) -> Self {
        let head = "0".repeat(64);
        let sync: BTreeSet<&str> = model
            .profiles
            .values()
            .flat_map(|p| p.edge.lookup_providers.iter())
            .filter(|a| a.timing == LookupTiming::BeforeAnswer)
            .map(|a| a.provider.as_str())
            .collect();
        EdgeState {
            lookup_modules: Some(
                model
                    .lookup_providers
                    .values()
                    .map(|p| p.module.clone())
                    .collect(),
            ),
            bundle_heads: edge_bundles(model)
                .into_iter()
                .chain(edge_trial_bundles(model))
                .map(|b| (b, head.clone()))
                .collect(),
            verdict_set_heads: sync.iter().map(|p| ((*p).to_owned(), head.clone())).collect(),
            secrets: model
                .lookup_providers
                .values()
                .flat_map(|p| p.secret_refs())
                .chain(proxy_secrets(model, &edge_proxies(model)))
                .map(|n| {
                    let v = Read::Value {
                        value: String::new(),
                        revision: String::new(),
                    };
                    (n, v)
                })
                .collect(),
            lanca_root: Some(head),
            web_listener: Some(CoreWebListener {
                admin: SocketAddr::new(
                    model
                        .settings
                        .web
                        .bind
                        .unwrap_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
                    model.settings.web.port,
                ),
                tls: model.settings.web.tls != crate::settings::WebTls::Off,
                managed: model.settings.web.tls == crate::settings::WebTls::Managed,
            }),
            chrome_major: u16::MAX,
            ..EdgeState::default()
        }
    }
}

/// What [`render`] gives: the config and the manifest naming it, without its envelope.
#[derive(Clone, Debug, PartialEq)]
pub struct Rendered {
    /// The edge's config (its policy).
    pub config: EdgeConfig,
    /// The canonical bytes served as `configs/<fp>/<id>.json`, and stored as they are.
    pub config_bytes: Vec<u8>,
    /// BLAKE3 of `config_bytes` (64 hex): the config's version.
    pub config_id: String,
    /// The manifest, `secrets` unset: the publisher fills it once it has the envelope.
    pub manifest: Manifest,
    /// Each secret the config references that has a value now: its revision (what the envelope
    /// must hold).
    pub secrets: BTreeMap<String, String>,
    /// Bundles the profiles reference that have no head yet (not named in `bundles`).
    pub missing_heads: Vec<String>,
    /// Sync lookup providers without a verdict-set head yet (not named in `verdict_sets`).
    pub missing_verdict_sets: Vec<String>,
    /// Secrets the sync providers reference that have no value.
    pub missing_secrets: Vec<String>,
    /// Secrets the sync providers reference whose source can't answer now (the edge keeps the
    /// values it has).
    pub unavailable_secrets: Vec<String>,
    /// Requests that stopped applying, so they aren't sent and are retired (#154).
    pub retire: Vec<Retire>,
}

/// A request that stopped applying: retired by its id, so a request made since (a new id under
/// the same kind and provider) stays as it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Retire {
    pub kind: &'static str,
    /// The lookup provider of a flush; empty otherwise.
    pub provider: String,
    pub request_id: String,
    /// One of [`retired`].
    pub reason: &'static str,
}

/// A manifest's canonical bytes and id.
pub fn manifest_bytes(m: &Manifest) -> Result<(Vec<u8>, String), RenderError> {
    let value = serde_json::to_value(m).map_err(|e| RenderError::Serialize(e.to_string()))?;
    let bytes = picket_api::ids::canonical_json(&value);
    let id = picket_api::ids::object_id(&bytes);
    Ok((bytes, id))
}

/// Request retire reasons (`edge_requests.retired_reason`, #154).
pub mod retired {
    /// A lookup flush whose provider no profile of this edge attaches `before_answer` any more (or that
    /// was deleted): the edge holds no cache of it to flush.
    pub const PROVIDER_NOT_ON_EDGE: &str = "provider_not_on_edge";
    /// An `install_now` whose release core no longer offers (core was updated since).
    pub const RELEASE_NOT_OFFERED: &str = "release_not_offered";
}

#[derive(Debug, thiserror::Error)]
pub enum RenderError {
    #[error("edge {edge:?} needs lookup module {module:?} for synchronous provider {provider:?}")]
    MissingModule {
        edge: String,
        module: String,
        provider: String,
    },
    #[error("no edge {0:?}")]
    UnknownEdge(String),
    #[error("cannot serialise the config: {0}")]
    Serialize(String),
    /// Past what an edge accepts (`picket_api::edge_limits::check_object`): the edge would refuse
    /// it whole, so core keeps serving the previous one (#172).
    #[error("edge {edge:?}'s configuration is larger than an edge accepts: {reason}")]
    TooLarge { edge: String, reason: String },
    /// Core can't seal the edge's secrets to the key it reported (`edges::publish`): the edge
    /// keeps the manifest it has.
    #[error("edge {edge:?}'s secrets can't be sealed: {reason}")]
    CannotSeal { edge: String, reason: String },
}

/// The upstream groups every edge's config object carries: each profile's, and those of the
/// forward zones the profiles list. Every edge renders every profile, so the set is the same for
/// each edge.
pub fn edge_groups(model: &Model) -> BTreeSet<String> {
    let mut groups = forwarding_groups(model);
    // And those its sync HTTP providers resolve their names through (`dns_group`, #66).
    for pid in sync_providers(model) {
        if let Some(g) = model
            .lookup_providers
            .get(&pid)
            .and_then(crate::config::shared::provider_dns_group)
            .filter(|g| model.upstream_groups.contains_key(*g))
        {
            groups.insert(g.to_owned());
        }
    }
    groups
}

/// The groups edges forward clients' queries through: each profile's, and those of the forward
/// zones the profiles list.
pub fn forwarding_groups(model: &Model) -> BTreeSet<String> {
    let mut groups = BTreeSet::new();
    for p in model.profiles.values() {
        groups.insert(p.edge.upstream_group.clone());
        for z in &p.edge.forward_zones {
            if let Some(def) = model.forward_zones.get(z) {
                groups.insert(def.group.clone());
            }
        }
    }
    groups
}

/// The proxies every edge routes through (#66): its groups' routes, those of the groups its
/// `dns` lookup providers ask, and its sync HTTP providers' own proxies. Every edge renders every
/// profile, so the set is the same for each edge.
pub fn edge_proxies(model: &Model) -> BTreeSet<String> {
    let sync = sync_providers(model);
    let providers = || sync.iter().filter_map(|p| model.lookup_providers.get(p));
    edge_groups(model)
        .into_iter()
        .chain(providers().filter_map(|p| crate::config::shared::lookup_group(p).map(str::to_owned)))
        .filter_map(|g| model.upstream_groups.get(&g)?.proxy.clone())
        .chain(providers().filter_map(|p| crate::config::shared::provider_proxy(p).map(str::to_owned)))
        .collect()
}

/// The secrets the credentials of proxies `ids` reference.
pub fn proxy_secrets(model: &Model, ids: &BTreeSet<String>) -> Vec<String> {
    ids.iter()
        .filter_map(|id| model.proxies.get(id)?.authentication.as_ref())
        .flat_map(|a| a.secret_fields().map(|(_, n)| n.clone()).collect::<Vec<_>>())
        .collect()
}

/// A proxy as an edge reaches it (#66): its credentials as `${secret:name}` references (a
/// typed username as itself, an mTLS relay's client certificate as its PEM), resolved against
/// the edge's sealed envelope; an HTTPS proxy's or relay's trust store as its certificates.
pub(crate) fn edge_proxy(
    model: &Model,
    p: &crate::config::model::ProxyDef,
) -> picket_api::edge_config::Proxy {
    let trust = crate::config::trust::roots_of(model, p.trust_store.as_deref());
    resolved_proxy(p, trust)
}

/// `p` with its trust store resolved to `trust`: as [`edge_proxy`] sends it, and as core builds its own
/// route.
pub(crate) fn resolved_proxy(
    p: &crate::config::model::ProxyDef,
    trust: crate::config::trust::Roots,
) -> picket_api::edge_config::Proxy {
    use crate::config::model::{ProxyAuth, ProxyProtocol};
    use picket_api::edge_config::ProxyProtocol as Wire;
    let reference = |name: &str| format!("{}{name}}}", picket_lookup::secrets::SECRET_PREFIX);
    let (mut client_certificate, mut client_key) = (None, None);
    let (username, username_secret, password) = match &p.authentication {
        None => (None, None, None),
        Some(ProxyAuth::ClientCertificate {
            client_certificate: certificate,
            client_key_secret,
        }) => {
            client_certificate = Some(certificate.clone());
            client_key = Some(reference(client_key_secret));
            (None, None, None)
        }
        // A typed username stays a literal, whatever it reads like.
        Some(ProxyAuth::PlainUsername {
            username,
            password_secret,
        }) => (Some(username.clone()), None, Some(reference(password_secret))),
        Some(ProxyAuth::SecretUsername {
            username_secret,
            password_secret,
        }) => (
            None,
            Some(reference(username_secret)),
            Some(reference(password_secret)),
        ),
    };
    picket_api::edge_config::Proxy {
        protocol: match p.protocol {
            ProxyProtocol::Socks5 => Wire::Socks5,
            ProxyProtocol::Http => Wire::Http,
            ProxyProtocol::Https => Wire::Https,
            ProxyProtocol::MtlsTunnel => Wire::MtlsTunnel,
        },
        address: p.address,
        tls_server_name: p.tls_server_name.clone(),
        trust_store: trust.pem,
        mozilla_roots: trust.mozilla_roots,
        username,
        username_secret,
        password,
        client_certificate,
        client_key,
    }
}

/// The mandatory bundles every edge's config object names heads for (the profiles' allow and block
/// bundles and the scope bundles their `before_answer` attachments and those providers name; never
/// warn bundles, and excluding optional trial bundles which are admitted separately inside remaining
/// edge budget). Every edge renders every profile, so the set is the same for each edge; the
/// compiler's budgets and compaction use it ([`crate::compiler::budget`]).
pub fn edge_bundles(model: &Model) -> BTreeSet<String> {
    let mut bundles: BTreeSet<String> = BTreeSet::new();
    let mut sync: BTreeSet<String> = BTreeSet::new();
    for p in model.profiles.values() {
        bundles.extend(p.edge.allow.iter().cloned());
        bundles.extend(p.edge.block.iter().cloned());
        for a in p
            .edge
            .lookup_providers
            .iter()
            .filter(|a| a.timing == LookupTiming::BeforeAnswer)
        {
            sync.insert(a.provider.clone());
            bundles.extend(a.include_bundles.iter().cloned());
            bundles.extend(a.exclude_bundles.iter().cloned());
        }
    }
    for pid in &sync {
        if let Some(lp) = model.lookup_providers.get(pid) {
            bundles.extend(lp.settings.scope.include_bundles.iter().cloned());
            bundles.extend(lp.settings.scope.exclude_bundles.iter().cloned());
        }
    }
    bundles.retain(|b| model.bundles.get(b).is_some_and(|d| !core_only(d.purpose)));
    bundles
}

/// True for a bundle that no edge gets. An edge refuses a config with a purpose it doesn't know.
fn core_only(purpose: crate::config::model::BundlePurpose) -> bool {
    use crate::config::model::BundlePurpose;
    matches!(purpose, BundlePurpose::Reference | BundlePurpose::Ignore)
}

/// Block bundles attached as trials on any profile. Delivered to edges only when built and
/// fitting within remaining memory/overlay budget so trial bundles never disrupt mandatory policy.
pub fn edge_trial_bundles(model: &Model) -> BTreeSet<String> {
    let mut bundles = BTreeSet::new();
    for p in model.profiles.values() {
        for b in p.trial_bundles.iter().take(crate::logs::trial::MAX_TRIAL_BUNDLES) {
            if model
                .bundles
                .get(b)
                .is_some_and(|d| d.purpose == crate::config::model::BundlePurpose::Block)
            {
                bundles.insert(b.clone());
            }
        }
    }
    bundles
}

/// The lookup providers every edge's config runs: those a profile attaches `before_answer` (every edge
/// renders every profile).
pub fn sync_providers(model: &Model) -> BTreeSet<String> {
    model
        .profiles
        .values()
        .flat_map(|p| p.edge.lookup_providers.iter())
        .filter(|a| {
            a.timing == LookupTiming::BeforeAnswer && model.lookup_providers.contains_key(&a.provider)
        })
        .map(|a| a.provider.clone())
        .collect()
}

/// The edge's spool keeps records for the log retention window, rounded up to whole hours so it
/// never drops a record core would still accept: every edge's `logging.retention_h`, whatever its
/// settings store (#71, `config::edge_live`).
pub fn log_retention_h(settings: &crate::settings::Settings) -> u32 {
    u32::try_from(settings.retention.short_term.as_secs().div_ceil(3600))
        .unwrap_or(72)
        .max(1)
}

/// `core`: the names this edge answers. With the LAN CA's certificate the link carries the first,
/// `web.names` or not, as by an address the browser would warn.
fn core_ui_of(
    web: &crate::settings::WebSettings,
    listener: Option<CoreWebListener>,
    core: &CoreNames,
) -> Option<CoreUi> {
    let listener = listener?;
    let bind_ip = listener.admin.ip().to_canonical();
    if bind_ip.is_loopback() {
        // Core only listens on loopback; no remote edge or LAN browser can reach it.
        return None;
    }
    let scheme = if listener.tls {
        CoreUiScheme::Https
    } else {
        CoreUiScheme::Http
    };
    let named_host = web
        .names
        .iter()
        .map(|s| s.trim().trim_end_matches('.'))
        .find(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| core.names.first().filter(|_| listener.managed).cloned());
    let host = if picket_api::is_unspecified(bind_ip) {
        named_host.or_else(|| {
            web.addresses
                .iter()
                .filter_map(|s| s.trim().parse::<IpAddr>().ok())
                .map(|ip| ip.to_canonical())
                .find(|ip| !ip.is_loopback() && !picket_api::is_unspecified(*ip))
                .map(|ip| ip.to_string())
        })
    } else {
        // Core bound a specific non-loopback address: prefer a configured DNS name and
        // otherwise use that bound address directly rather than an arbitrary web.addresses entry.
        named_host.or_else(|| Some(bind_ip.to_string()))
    };
    Some(CoreUi {
        scheme,
        host,
        port: listener.admin.port(),
    })
}

/// Renders `edge_id`'s config and manifest.
///
/// Model dependencies here and in [`EdgeState::of_model`] must stay covered by the affected-edge
/// input comparison in [`crate::config::validate::change_errors`].
pub fn render(model: &Model, edge_id: &str, state: &EdgeState) -> Result<Rendered, RenderError> {
    #[cfg(feature = "testkit")]
    testkit::count_render();
    let edge = model
        .edges
        .get(edge_id)
        .ok_or_else(|| RenderError::UnknownEdge(edge_id.into()))?;
    let settings = &model.settings;
    let mut cfg = EdgeConfig {
        edge: EdgeInfo {
            id: edge.id.clone(),
            name: edge.name.clone(),
        },
        lanca_root: state.lanca_root.clone(),
        chrome_major: state.chrome_major,
        ..EdgeConfig::default()
    };

    cfg.listeners = listeners(&settings.edge_dns);
    let addresses = core_addresses(&settings.web, state);
    // With no address to give (core on a public one), the names resolve as any other.
    if !addresses.is_empty() {
        cfg.core = CoreNames {
            names: settings.web_names(),
            addresses,
        };
    }
    cfg.core_ui = core_ui_of(&settings.web, state.web_listener, &cfg.core);

    // Profiles: the edge's fields, plus ready trial bundles in `cfg.trials`.
    let groups = edge_groups(model);
    let mut zones: BTreeSet<String> = BTreeSet::new();
    let mut bundles: BTreeSet<String> = BTreeSet::new();
    let mut trial_heads: BTreeMap<String, String> = BTreeMap::new();
    let mut sync: BTreeSet<String> = BTreeSet::new();
    for (id, p) in &model.profiles {
        let ep = p.edge.clone();
        zones.extend(ep.forward_zones.iter().cloned());
        bundles.extend(ep.allow.iter().cloned());
        bundles.extend(ep.block.iter().cloned());
        for a in ep
            .lookup_providers
            .iter()
            .filter(|a| a.timing == LookupTiming::BeforeAnswer)
        {
            sync.insert(a.provider.clone());
            bundles.extend(a.include_bundles.iter().cloned());
            bundles.extend(a.exclude_bundles.iter().cloned());
        }
        // What core checks after the answer when `query_log` keeps no record (decision record 0042).
        let checks = crate::lookups::profile_checks(model, p);
        if checks.any() {
            cfg.checks.insert(id.clone(), checks);
        }
        // Ready trial bundles: shipped only once built and admitted by the edge's remaining budget.
        let mut ready_trials = Vec::new();
        for b in p.trial_bundles.iter().take(crate::logs::trial::MAX_TRIAL_BUNDLES) {
            if model
                .bundles
                .get(b)
                .is_some_and(|d| d.purpose == crate::config::model::BundlePurpose::Block)
                && let Some(h) = state.bundle_heads.get(b)
            {
                ready_trials.push(b.clone());
                trial_heads.insert(b.clone(), h.clone());
            }
        }
        if !ready_trials.is_empty() {
            cfg.trials.insert(id.clone(), ready_trials);
        }
        cfg.profiles.insert(id.clone(), ep);
    }

    for z in &zones {
        if let Some(def) = model.forward_zones.get(z) {
            cfg.forward_zones.insert(
                z.clone(),
                picket_api::edge_config::ForwardZone {
                    zone: def.zone.clone(),
                    group: def.group.clone(),
                    fallback: def.fallback,
                },
            );
        }
    }
    for g in &groups {
        if let Some(def) = model.upstream_groups.get(g) {
            cfg.upstream_groups.insert(
                g.clone(),
                UpstreamGroup {
                    upstreams: def.upstreams.clone(),
                    strategy: def.strategy,
                    optimistic: def.optimistic,
                    proxy: def.proxy.clone(),
                },
            );
            // Edges get only the proxies of the groups they run (validation checks reachability).
            if let Some(p) = def.proxy.as_ref().and_then(|p| model.proxies.get(p)) {
                cfg.proxies.insert(p.id.clone(), edge_proxy(model, p));
            }
            for u in &def.upstreams {
                if let Some(ud) = model.upstreams.get(u) {
                    // The trust store as its certificates and whether Mozilla's roots go beside
                    // them (#73): an edge restarts without core.
                    let trust = crate::config::trust::roots_of(model, ud.trust_store.as_deref());
                    // `operator` goes too: the edge logs who answered (core.md §8).
                    cfg.upstreams.insert(
                        u.clone(),
                        Upstream {
                            protocol: ud.protocol,
                            ip: ud.ip,
                            port: ud.port,
                            tls_host: ud.tls_host.clone(),
                            path: ud.path.clone(),
                            trust_store: trust.pem,
                            mozilla_roots: trust.mozilla_roots,
                            operator: ud
                                .operator
                                .as_deref()
                                .map(|o| o.trim().to_ascii_lowercase())
                                .filter(|o| picket_api::logs::is_operator_token(o)),
                        },
                    );
                }
            }
        }
    }

    // Sync lookup providers and their scope bundles.
    let mut missing_verdict_sets = Vec::new();
    let mut verdict_sets = BTreeMap::new();
    for pid in &sync {
        if let Some(lp) = model.lookup_providers.get(pid) {
            if !supports_lookup(state.lookup_modules.as_deref(), &lp.module) {
                return Err(RenderError::MissingModule {
                    edge: edge_id.to_owned(),
                    module: lp.module.clone(),
                    provider: pid.clone(),
                });
            }
            bundles.extend(lp.settings.scope.include_bundles.iter().cloned());
            bundles.extend(lp.settings.scope.exclude_bundles.iter().cloned());
            cfg.lookup_providers.insert(pid.clone(), edge_provider(model, lp));
            if let Some(p) = crate::config::shared::provider_proxy(lp).and_then(|p| model.proxies.get(p)) {
                cfg.proxies.insert(p.id.clone(), edge_proxy(model, p));
            }
            // A `dns` provider's servers dial through their group's route.
            if let Some(p) = crate::config::shared::lookup_group(lp)
                .and_then(|g| model.upstream_groups.get(g)?.proxy.as_ref())
                .and_then(|p| model.proxies.get(p))
            {
                cfg.proxies.insert(p.id.clone(), edge_proxy(model, p));
            }
            match state.verdict_set_heads.get(pid) {
                Some(h) => {
                    verdict_sets.insert(pid.clone(), h.clone());
                }
                None => missing_verdict_sets.push(pid.clone()),
            }
        }
    }
    // Bundle heads: allow, block and scope bundles only; warn and ignore bundles never reach an edge.
    let mut missing_heads = Vec::new();
    let mut heads = BTreeMap::new();
    for b in &bundles {
        let Some(def) = model.bundles.get(b) else { continue };
        if core_only(def.purpose) {
            continue;
        }
        match state.bundle_heads.get(b) {
            Some(h) => {
                heads.insert(b.clone(), h.clone());
            }
            None => missing_heads.push(b.clone()),
        }
    }
    for (b, h) in trial_heads {
        heads.entry(b).or_insert(h);
    }

    let s = &edge.settings;
    cfg.cache = s.cache;
    cfg.firewall = picket_api::edge_config::FirewallConfig {
        ack_wait_ms: s.firewall.ack_wait_ms,
        grace_s: settings.firewall.grace_s,
    };
    cfg.unifi = picket_api::edge_config::UnifiConfig {
        networks: state.unifi_networks.clone(),
        controller: state.unifi_controller.clone(),
    };
    cfg.dns_cleanup_pending = state.dns_cleanup_pending;
    cfg.sensor = sensor_config(state);
    cfg.name_reader = s.name_reader;
    // The key's revision binds it to this config: the envelope travels apart, and a newer key
    // must not reach the controller an older config names. When the secret is temporarily
    // unavailable, preserve the last usable revision only for the same controller generation.
    if let Some(c) = cfg.unifi.controller.as_mut() {
        c.api_key_revision = api_key_revision(c, state)
            .or_else(|| preserved_key_revision(c, state))
            .unwrap_or_default();
    }
    cfg.logging = s.logging;
    cfg.logging.retention_h = log_retention_h(settings);
    cfg.limits = s.limits;
    cfg.memory = MemoryConfig {
        bundle_budget_mib: s.bundle_budget_mib,
        overlay_budget_mib: s.overlay_budget_mib,
    };
    let targets = Targets {
        bundles: heads,
        verdict_sets,
        missing_heads,
        missing_verdict_sets,
    };
    finish(edge, cfg, targets, state)
}

/// What a manifest names besides the config and the channels: the bundle and verdict-set heads,
/// with what has none yet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Targets {
    pub bundles: BTreeMap<String, String>,
    pub verdict_sets: BTreeMap<String, String>,
    pub missing_heads: Vec<String>,
    pub missing_verdict_sets: Vec<String>,
}

/// A lookup provider as an edge runs it. Saves refuse credentials written into its config instead of
/// a `${secret:…}` reference; should one be there anyway, it never leaves core in a config, so what is
/// served and what is stored are the same bytes.
fn edge_provider(model: &Model, lp: &crate::config::model::LookupProviderDef) -> LookupProviderConfig {
    let trust = crate::config::trust::roots_of(model, lp.trust_store.as_deref());
    let mut out = LookupProviderConfig {
        module: lp.module.clone(),
        // A shared upstream group in the config goes as its members (#11): the edge
        // never resolves a reference, and restarts without core. Validation refuses
        // a group that can't be resolved, so the fallback only keeps an invalid
        // stored config from stopping the render.
        config: crate::config::shared::runtime_lookup_config(model, lp).unwrap_or_else(|_| lp.config.clone()),
        cache_generation: lp.cache_generation.clone(),
        // The provider's trust store as its certificates and flag (#73): an edge
        // restarts without core, and a rotation is a new config.
        trust_store: trust.pem,
        mozilla_roots: trust.mozilla_roots,
        // Its own routes (#66): an inherited DNS group is none, the edge's default.
        proxy: crate::config::shared::provider_proxy(lp).map(str::to_owned),
        dns_group: crate::config::shared::provider_dns_group(lp).map(str::to_owned),
        settings: lp.settings.clone(),
    };
    out.config = crate::config::credentials::mask(&out.config);
    out
}

/// Clears the lookup caches of a held config that were cleared since: a provider takes its new
/// `cache_generation`, and its verdict set, made of the cleared verdicts, goes. A provider that was
/// edited too gets a generation of its own until the hold ends, as what the old definition answers
/// meanwhile must not count under the new one. Returns whether anything changed.
pub(super) fn clear_lookups(
    model: &Model,
    cfg: &mut EdgeConfig,
    verdict_sets: &mut BTreeMap<String, String>,
) -> bool {
    let mut changed = false;
    for (id, held) in &mut cfg.lookup_providers {
        let Some(lp) = model.lookup_providers.get(id) else {
            continue;
        };
        if held.cache_generation == lp.cache_generation {
            continue;
        }
        let mut next = held.clone();
        next.cache_generation.clone_from(&lp.cache_generation);
        if next != edge_provider(model, lp) {
            let own = serde_json::json!([next]);
            let id = picket_api::ids::object_id(&picket_api::ids::canonical_json(&own));
            next.cache_generation = id.chars().take(16).collect();
        }
        if *held != next {
            *held = next;
            verdict_sets.remove(id);
            changed = true;
        }
    }
    changed
}

/// Keeps `config` and `targets` (a config held while a bundle new to the edge doesn't fit its
/// budget) with this state's secrets, release offer and requests, withdrawing obsolete network
/// authority and ended trial assignments so a hold never keeps extra trial collection running.
pub fn keep(
    model: &Model,
    edge_id: &str,
    config: EdgeConfig,
    mut targets: Targets,
    state: &EdgeState,
) -> Result<Rendered, RenderError> {
    let edge = model
        .edges
        .get(edge_id)
        .ok_or_else(|| RenderError::UnknownEdge(edge_id.into()))?;
    let mut config = config;
    withdraw_networks(&mut config, state);
    follow_core(&model.settings, &mut config, state);
    withdraw_ended_trials(model, &mut config, &mut targets.bundles);
    clear_lookups(model, &mut config, &mut targets.verdict_sets);
    // Keep the controller in a held config in sync with the controller in force:
    // - same key secret and trust settings (ignoring `refresh_s`): adopt the address, and the
    //   rotated generation/key revision when readable, preserve the working revision while the same
    //   generation's secret is unavailable, or drop the controller if the generation changed while the
    //   secret is unreadable;
    // - replaced controller: adopt the new controller when its secret is readable, else remove the
    //   old one so the edge stops polling the replaced console;
    // - removed controller: remove it from the held config.
    match (config.unifi.controller.take(), state.unifi_controller.as_ref()) {
        (Some(mut held), Some(now)) if same_credentials(&held, now) => {
            held.url.clone_from(&now.url);
            if let Some(revision) = api_key_revision(now, state) {
                held.generation.clone_from(&now.generation);
                held.api_key_revision = revision;
                config.unifi.controller = Some(held);
            } else if held.generation == now.generation {
                if !controller_secret_unavailable(&held, state) {
                    held.api_key_revision.clear();
                }
                config.unifi.controller = Some(held);
            }
        }
        (_, Some(now)) => {
            if let Some(revision) = api_key_revision(now, state) {
                let mut next = now.clone();
                next.api_key_revision = revision;
                config.unifi.controller = Some(next);
            }
        }
        (_, None) => {}
    }
    finish(edge, config, targets, state)
}

/// Takes the LAN CA's new root into `cfg` (a held one), at which its edge asks for new certificates, and
/// core's addresses with the link to its console. Each only while the names are still the same: core signs for the edges' present name,
/// and the edge goes on answering to the one it has.
pub(super) fn follow_core(
    settings: &crate::settings::Settings,
    cfg: &mut EdgeConfig,
    state: &EdgeState,
) -> bool {
    let mut changed = false;
    let name = settings.edge_dns.tls_name();
    let mut encrypted = cfg.listeners.iter().filter(|l| l.id != DNS_LISTENER);
    if cfg.lanca_root != state.lanca_root && encrypted.all(|l| l.name == name) {
        cfg.lanca_root.clone_from(&state.lanca_root);
        changed = true;
    }
    let addresses = core_addresses(&settings.web, state);
    if !addresses.is_empty() && cfg.core.names == settings.web_names() {
        let before = (cfg.core.addresses.clone(), cfg.core_ui.clone());
        cfg.core.addresses = addresses;
        cfg.core_ui = core_ui_of(&settings.web, state.web_listener, &cfg.core);
        changed |= before != (cfg.core.addresses.clone(), cfg.core_ui.clone());
    }
    changed
}

/// The addresses an edge gives for core's names: `web.addresses`, or those of core's own on one of
/// the edge's networks (a container bridge's leads nowhere), or all of them where none is.
fn core_addresses(web: &crate::settings::WebSettings, state: &EdgeState) -> Vec<std::net::IpAddr> {
    if !web.addresses.is_empty() {
        return web.addresses.iter().filter_map(|a| a.parse().ok()).collect();
    }
    let all = &state.core_ips;
    let subnets: Vec<ipnet::IpNet> = state
        .unifi_issued
        .iter()
        .flat_map(|i| &i.assignment.networks)
        .flat_map(|n| n.subnets.iter().filter_map(|s| s.parse().ok()))
        .collect();
    let near: Vec<_> = all
        .iter()
        .copied()
        .filter(|ip| subnets.iter().any(|s| s.contains(ip)))
        .collect();
    let mut out = if near.is_empty() { all.clone() } else { near };
    out.truncate(picket_api::edge_limits::CORE_NAMES);
    out
}

/// Whether `name` is one of core's, which the edge answers with core's addresses.
pub fn is_core_name(core: &CoreNames, name: picket_wire::NameRef<'_>) -> bool {
    core.names
        .iter()
        .filter_map(|n| picket_wire::WireName::from_text(n).ok())
        .any(|n| n.as_name() == name)
}

/// What every edge listens on: plain DNS, and DoT and DoH while the edges have a name.
pub fn listeners(dns: &crate::settings::EdgeDnsSettings) -> Vec<Listener> {
    let listener = |id: &str, proto, port: u16, name: Option<String>| Listener {
        id: id.into(),
        proto,
        bind: format!("[::]:{port}"),
        name,
    };
    let mut out = vec![listener(DNS_LISTENER, ListenerProto::Dns, dns.port, None)];
    if let name @ Some(_) = dns.tls_name() {
        out.push(listener(
            DOT_LISTENER,
            ListenerProto::Dot,
            dns.dot_port,
            name.clone(),
        ));
        out.push(listener(DOH_LISTENER, ListenerProto::Doh, dns.doh_port, name));
    }
    out
}

/// Whether the edge answers `name` itself: it is the name of one of its `listeners`, or a direct
/// child of one (a profile's DNS name under it).
pub fn is_edge_name(listeners: &[Listener], name: picket_wire::NameRef<'_>) -> bool {
    listeners
        .iter()
        .filter_map(|l| picket_wire::WireName::from_text(l.name.as_deref()?).ok())
        .any(|own| {
            let own = own.as_name();
            name == own || name.parent().is_some_and(|p| p == own)
        })
}

/// Whether `a` and `b` name the same key secret and trust settings. The address may differ within a
/// generation.
pub(super) fn same_credentials(
    a: &picket_api::unifi::ControllerConfig,
    b: &picket_api::unifi::ControllerConfig,
) -> bool {
    (&a.api_key, &a.trust_store, a.mozilla_roots, &a.pin_sha256)
        == (&b.api_key, &b.trust_store, b.mozilla_roots, &b.pin_sha256)
}

/// Whether `c`'s API key secret is currently `Read::Unavailable`.
fn controller_secret_unavailable(c: &picket_api::unifi::ControllerConfig, state: &EdgeState) -> bool {
    crate::unifi::controller_secret(c)
        .is_some_and(|name| matches!(state.secrets.get(&name), Some(Read::Unavailable(_))))
}

/// The last usable `api_key_revision` for `c` when its secret is temporarily unavailable, only for
/// the exact same controller generation and credentials so a replacement controller never inherits
/// its predecessor's key.
fn preserved_key_revision(c: &picket_api::unifi::ControllerConfig, state: &EdgeState) -> Option<String> {
    if !controller_secret_unavailable(c, state) {
        return None;
    }
    let prev = state.previous_unifi_controller.as_ref()?;
    (prev.generation == c.generation && same_credentials(prev, c) && !prev.api_key_revision.is_empty())
        .then(|| prev.api_key_revision.clone())
}

/// Whether `cfg` references any secret (lookup providers, proxies, or UniFi controller).
pub(super) fn config_has_secrets(cfg: &EdgeConfig) -> bool {
    !cfg.secret_names().is_empty()
}

/// The revision of the secret holding `c`'s API key, when its value can be read now.
fn api_key_revision(c: &picket_api::unifi::ControllerConfig, state: &EdgeState) -> Option<String> {
    match state.secrets.get(&crate::unifi::controller_secret(c)?) {
        Some(Read::Value { revision, .. }) => Some(revision.clone()),
        _ => None,
    }
}

fn sensor_config(state: &EdgeState) -> Option<picket_api::edge_config::SensorConfig> {
    let token_blake3 = state.sensor_token.clone()?;
    Some(picket_api::edge_config::SensorConfig { token_blake3 })
}

/// Whether an edge with only `profiles` can serve all of `network` under the assignment `state` sends:
/// it has the profile the network gets there, and every one a group or tag gives a client or device.
/// An older assignment sent meanwhile may give the network none.
fn served(profiles: &BTreeMap<String, Profile>, state: &EdgeState, network: &str) -> bool {
    let has = |p: &String| p == picket_api::unifi::NONE_PROFILE || profiles.contains_key(p);
    let sent = state.requests.assignment.as_ref().map(|l| &l.id);
    let Some(issued) = state.unifi_issued.as_ref().filter(|i| Some(&i.lease.id) == sent) else {
        return false;
    };
    let a = &issued.assignment;
    let own = a.networks.iter().find(|n| n.id == network);
    own.and_then(|n| n.profile.as_ref()).is_some_and(has)
        && a.clients.iter().flat_map(|c| &c.profiles).all(has)
        && a.devices.iter().flat_map(|d| &d.profiles).all(has)
}

/// The held network `held` with the stricter of each setting: its own, or that of `now`, the same
/// network in force with the same destination access.
fn stricter(held: &AppliedNetwork, now: &AppliedNetwork, redirect: bool) -> AppliedNetwork {
    let both = [held, now];
    let add_entries = both.iter().all(|n| n.add_entries);
    AppliedNetwork {
        network: held.network.clone(),
        redirect,
        destination: held.destination,
        add_entries,
        granularity: if both.iter().all(|n| n.granularity == FwGranularity::Global) {
            FwGranularity::Global
        } else {
            FwGranularity::PerDevice
        },
        on_full: if both.iter().any(|n| n.on_full == OnFull::Servfail) {
            OnFull::Servfail
        } else {
            OnFull::ReplyAnyway
        },
        // Without entries there is nothing to confirm.
        confirm_before_answer: add_entries && both.iter().any(|n| n.confirm_before_answer),
    }
}

/// Takes back what `cfg` (a held one) does to a network and the edge's networks in force don't: a
/// hold can retain old bundles, but never authority over a withdrawn, changed or unconfirmed
/// network, even when another controller uses the same ids. No network is added before its config
/// goes out, and a redirect only if the edge has the profiles the network's clients get: without them
/// their DNS would stop. What limits a network's entries gets stricter at once and looser only with that config.
/// Only a sensor's token and the switch of the gateway's own reader follow the edge's state whole:
/// they need nothing of the held-back config.
pub(super) fn withdraw_networks(cfg: &mut EdgeConfig, state: &EdgeState) -> bool {
    let same_controller =
        cfg.unifi.generation() == state.unifi_controller.as_ref().map(|c| c.generation.as_str());
    let before = (
        cfg.dns_cleanup_pending,
        cfg.unifi.networks.clone(),
        cfg.sensor.clone(),
        cfg.name_reader,
    );
    cfg.dns_cleanup_pending = state.dns_cleanup_pending;
    cfg.sensor = sensor_config(state);
    cfg.name_reader = state.name_reader;
    for n in &mut cfg.unifi.networks {
        let now = state.unifi_networks.iter().find(|x| x.network == n.network);
        let now = now.filter(|_| same_controller);
        let redirect =
            now.is_some_and(|x| x.redirect) && (n.redirect || served(&cfg.profiles, state, &n.network));
        *n = match now.filter(|x| x.destination == n.destination) {
            Some(now) => stricter(n, now, redirect),
            None => AppliedNetwork {
                network: n.network.clone(),
                redirect,
                ..Default::default()
            },
        };
    }
    before
        != (
            cfg.dns_cleanup_pending,
            cfg.unifi.networks.clone(),
            cfg.sensor.clone(),
            cfg.name_reader,
        )
}

/// Removes ended trial assignments from a held config (`cfg.trials`) and drops any bundle head
/// from `bundle_targets` that was only carried for those ended trials, while preserving every
/// bundle referenced by the held mandatory policy (profile block/allow lists and lookup scopes).
pub(super) fn withdraw_ended_trials(
    model: &Model,
    cfg: &mut EdgeConfig,
    bundle_targets: &mut BTreeMap<String, String>,
) -> bool {
    let before_trials = cfg.trials.clone();
    let before_targets = bundle_targets.clone();
    cfg.trials.retain(|profile_id, held_bundles| {
        let Some(prof) = model.profiles.get(profile_id) else {
            return false;
        };
        held_bundles.retain(|b| {
            prof.trial_bundles.contains(b)
                && model
                    .bundles
                    .get(b)
                    .is_some_and(|def| def.purpose == crate::config::model::BundlePurpose::Block)
        });
        !held_bundles.is_empty()
    });
    if cfg.trials != before_trials {
        let mut needed: BTreeSet<&str> = BTreeSet::new();
        for p in cfg.profiles.values() {
            needed.extend(p.block.iter().map(String::as_str));
            needed.extend(p.allow.iter().map(String::as_str));
            for a in p
                .lookup_providers
                .iter()
                .filter(|a| a.timing == LookupTiming::BeforeAnswer)
            {
                needed.extend(a.include_bundles.iter().map(String::as_str));
                needed.extend(a.exclude_bundles.iter().map(String::as_str));
            }
        }
        for lp in cfg.lookup_providers.values() {
            needed.extend(lp.settings.scope.include_bundles.iter().map(String::as_str));
            needed.extend(lp.settings.scope.exclude_bundles.iter().map(String::as_str));
        }
        for ts in cfg.trials.values() {
            needed.extend(ts.iter().map(String::as_str));
        }
        bundle_targets.retain(|b, _| needed.contains(b.as_str()));
    }
    cfg.trials != before_trials || *bundle_targets != before_targets
}

/// The offer and request follow the same rules even when the policy cannot be published.
pub(super) fn release_channel(
    edge: &EdgeDef,
    state: &EdgeState,
) -> (Option<ReleaseOffer>, Option<InstallNow>, Option<Retire>) {
    let (release, install_now) = release_offer(edge, state);
    // The architecture can be unknown just after a restart. Keep a matching
    // request until the edge reports which binary it needs.
    let obsolete = if let Some(req) = &state.requests.install_now
        && install_now.is_none()
        && (state.running.arch.is_some() || state.release.as_ref().is_none_or(|r| r.version != req.version))
    {
        Some(Retire {
            kind: super::requests::kind::INSTALL_NOW,
            provider: String::new(),
            request_id: req.id.clone(),
            reason: retired::RELEASE_NOT_OFFERED,
        })
    } else {
        None
    };
    (release, install_now, obsolete)
}

/// The manifest for `cfg` and `targets`: the secrets `cfg` references, the release offer and
/// the requests that apply to `cfg`, with those that stopped applying retired.
fn finish(
    edge: &EdgeDef,
    cfg: EdgeConfig,
    targets: Targets,
    state: &EdgeState,
) -> Result<Rendered, RenderError> {
    let mut missing_secrets = Vec::new();
    let mut unavailable_secrets = Vec::new();
    let mut secrets = BTreeMap::new();
    // The proxies' credentials go in the same envelope as the providers' (#66).
    for n in cfg.secret_names() {
        match state.secrets.get(&n) {
            Some(Read::Value { revision, .. }) => {
                secrets.insert(n, revision.clone());
            }
            Some(Read::Unavailable(_)) => unavailable_secrets.push(n),
            Some(Read::Absent) | None => missing_secrets.push(n),
        }
    }

    let mut retire = Vec::new();
    // A lookup flush only for a provider this config runs: one for any other can't be applied,
    // so it is retired rather than left pending (#154).
    let mut flush_lookups = BTreeMap::new();
    for (p, id) in &state.requests.flush_lookups {
        if cfg.lookup_providers.contains_key(p) {
            flush_lookups.insert(p.clone(), id.clone());
        } else {
            retire.push(Retire {
                kind: super::requests::kind::FLUSH_LOOKUPS,
                provider: p.clone(),
                request_id: id.clone(),
                reason: retired::PROVIDER_NOT_ON_EDGE,
            });
        }
    }
    let (release, install_now, obsolete) = release_channel(edge, state);
    retire.extend(obsolete);

    let value = serde_json::to_value(&cfg).map_err(|e| RenderError::Serialize(e.to_string()))?;
    let config_bytes = picket_api::ids::canonical_json(&value);
    // Past what an edge accepts, the edge would refuse it whole (#172).
    let too_large = |reason: String| RenderError::TooLarge {
        edge: edge.id.clone(),
        reason,
    };
    picket_api::edge_limits::check_object(&config_bytes).map_err(too_large)?;
    let config_id = picket_api::ids::object_id(&config_bytes);
    let manifest = Manifest {
        config: config_id.clone(),
        secrets: None,
        bundles: targets.bundles,
        verdict_sets: targets.verdict_sets,
        release,
        guard_release: state.guard_release.clone(),
        requests: picket_api::edge_config::Requests {
            flush_dns: state.requests.flush_dns.clone(),
            flush_lookups,
            install_now,
            revoked_allows: state
                .requests
                .revoked_allows
                .clone()
                .filter(|r| !r.allows.is_empty()),
            granted_allows: state.requests.granted_allows.clone(),
            controller_writes: state.requests.controller_writes.clone(),
            controller_refresh: state.requests.controller_refresh.clone(),
            controller_authority: state.requests.controller_authority.clone(),
            controller_nat: state.requests.controller_nat.clone(),
            controller_nat_rules: state.requests.controller_nat_rules.clone(),
            ap_guard_targets: state.requests.ap_guard_targets.clone(),
        },
        assignment: state.requests.assignment.clone(),
    };
    // The manifest is bounded alike (its requests can be long). The publisher checks it again
    // once it names its envelope, and checks the envelope too (`publish::candidate`).
    picket_api::edge_limits::check_object(&manifest_bytes(&manifest)?.0)
        .map_err(|reason| too_large(format!("its manifest: {reason}")))?;
    Ok(Rendered {
        config: cfg,
        config_bytes,
        config_id,
        manifest,
        secrets,
        missing_heads: targets.missing_heads,
        missing_verdict_sets: targets.missing_verdict_sets,
        missing_secrets,
        unavailable_secrets,
        retire,
    })
}

/// How the release an edge runs relates to the one core offers it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseRelation {
    Same,
    /// The edge runs a newer release than core offers (core was rolled back, or the edge was
    /// updated by hand).
    EdgeNewer,
    EdgeOlder,
    /// The edge hasn't reported a version core can compare.
    Unknown,
}

/// Compares the release an edge reports with the offered one.
pub fn release_relation(running: Option<&str>, offered: &str) -> ReleaseRelation {
    use std::cmp::Ordering::{Equal, Greater, Less};
    match running.and_then(|v| picket_api::update::compare_versions(v, offered)) {
        Some(Equal) => ReleaseRelation::Same,
        Some(Greater) => ReleaseRelation::EdgeNewer,
        Some(Less) => ReleaseRelation::EdgeOlder,
        None => ReleaseRelation::Unknown,
    }
}

/// The release offer (core.md §5): core's version for the edge's architecture, and the
/// `install_now` request only while it names this exact release. The offer is a target; the
/// request a command sent beside it (decision record 0131).
///
/// An edge installs an offer older than what it runs only for an `install_now` whose
/// `downgrade_from` names the release it runs (#184). Core sends that field only for a request
/// an operator made as a downgrade, and only while the edge still reports the release the
/// operator asked to leave: once it runs anything else, the request is an ordinary one, which
/// downgrades nothing. An edge that reports a newer release is otherwise left alone: rolling
/// core back to recover core must not reinstall a router that serves DNS normally.
fn release_offer(edge: &EdgeDef, state: &EdgeState) -> (Option<ReleaseOffer>, Option<InstallNow>) {
    if state
        .running
        .version
        .as_deref()
        .and_then(crate::instance::unsupported_release)
        .is_some()
    {
        return (None, None);
    }
    let Some(rel) = state.release.as_ref() else {
        return (None, None);
    };
    let Some(blake3) = state
        .running
        .arch
        .as_deref()
        .and_then(|arch| rel.manifests.get(arch))
        .cloned()
    else {
        return (None, None);
    };
    let request = state
        .requests
        .install_now
        .as_ref()
        .filter(|r| r.version == rel.version && r.blake3 == blake3);
    let running = state.running.version.as_deref();
    let install_now = request.map(|r| InstallNow {
        id: r.id.clone(),
        version: r.version.clone(),
        blake3: r.blake3.clone(),
        downgrade_from: r
            .downgrade_from
            .clone()
            .filter(|from| running == Some(from.as_str())),
    });
    let offer = ReleaseOffer {
        auto_update: edge.settings.auto_update,
        version: rel.version.clone(),
        blake3,
        install_now: None,
    };
    (Some(offer), install_now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::model::*;
    use crate::config::system;
    use picket_api::edge_config::LookupAttachment;

    fn model() -> Model {
        let mut m = Model::default();
        for f in [
            "manual-allow",
            "manual-block",
            "manual-warn",
            "lookup-exclude",
            "canaries",
            "adult-feed",
            "trial-feed",
        ] {
            m.feeds.insert(
                f.into(),
                FeedDef {
                    id: f.into(),
                    name: f.into(),
                    ..Default::default()
                },
            );
        }
        let bundle = |id: &str, action, feed: &str| BundleDef {
            id: id.into(),
            name: id.into(),
            purpose: action,
            feeds: vec![BundleFeed {
                feed: feed.into(),
                rule_types: None,
                tier: None,
            }],
            ..Default::default()
        };
        m.bundles.insert(
            "allow-common".into(),
            bundle("allow-common", BundlePurpose::Allow, "manual-allow"),
        );
        m.bundles.insert(
            "block-common".into(),
            bundle("block-common", BundlePurpose::Block, "manual-block"),
        );
        m.bundles.insert(
            "warn-common".into(),
            bundle("warn-common", BundlePurpose::Reference, "manual-warn"),
        );
        m.bundles.insert(
            "lookup-exclude".into(),
            bundle("lookup-exclude", BundlePurpose::LookupScope, "lookup-exclude"),
        );
        m.bundles.insert(
            "adult".into(),
            bundle("adult", BundlePurpose::Block, "adult-feed"),
        );
        m.bundles.insert(
            "trial".into(),
            bundle("trial", BundlePurpose::Block, "trial-feed"),
        );
        m.bundles.insert(
            "unused".into(),
            bundle("unused", BundlePurpose::Block, "adult-feed"),
        );
        for u in system::cloudflare_upstreams() {
            m.upstreams.insert(u.id.clone(), u);
        }
        m.upstreams.insert(
            "dnsmasq".into(),
            UpstreamDef {
                id: "dnsmasq".into(),
                name: "dnsmasq".into(),
                protocol: picket_api::edge_config::UpstreamProtocol::Udp,
                ip: "127.0.0.1".parse().unwrap(),
                port: 53,
                ..Default::default()
            },
        );
        m.upstreams.insert(
            "unused-up".into(),
            UpstreamDef {
                id: "unused-up".into(),
                name: "x".into(),
                ip: "9.9.9.9".parse().unwrap(),
                tls_host: Some("dns.quad9.net".into()),
                operator: Some("quad9".into()),
                ..Default::default()
            },
        );
        m.upstream_groups
            .insert("cloudflare".into(), system::cloudflare_group());
        m.upstream_groups.insert(
            "local".into(),
            UpstreamGroupDef {
                id: "local".into(),
                name: "local".into(),
                upstreams: vec!["dnsmasq".into()],
                optimistic: false,
                ..Default::default()
            },
        );
        m.upstream_groups.insert(
            "quad9".into(),
            UpstreamGroupDef {
                id: "quad9".into(),
                name: "q".into(),
                upstreams: vec!["unused-up".into()],
                ..Default::default()
            },
        );
        m.forward_zones.insert(
            "localdomain".into(),
            ForwardZoneDef {
                id: "localdomain".into(),
                zone: "localdomain".into(),
                group: "local".into(),
                ..Default::default()
            },
        );
        m.forward_zones.insert(
            "unlisted".into(),
            ForwardZoneDef {
                id: "unlisted".into(),
                zone: "corp".into(),
                group: "local".into(),
                ..Default::default()
            },
        );
        m.lookup_providers.insert(
            "am-rt".into(),
            LookupProviderDef {
                id: "am-rt".into(),
                name: "am".into(),
                module: "http_json".into(),
                config: serde_json::json!({"headers": {"Authorization": "Bearer ${secret:am_rt}"}}),
                cache_generation: "3f9a0c17d2e84b65".into(),
                ..Default::default()
            },
        );
        m.lookup_providers.insert(
            "async-only".into(),
            LookupProviderDef {
                id: "async-only".into(),
                name: "a".into(),
                module: "http_json".into(),
                config: serde_json::json!({"k": "${secret:async_key}"}),
                cache_generation: "0000000000000001".into(),
                ..Default::default()
            },
        );
        let mut adults = ProfileDef {
            id: "adults".into(),
            name: "Adults".into(),
            ..Default::default()
        };
        adults.edge.dns_name = "adults".into();
        adults.edge.allow = vec!["allow-common".into()];
        adults.edge.block = vec!["block-common".into()];
        adults.edge.forward_zones = vec!["localdomain".into()];
        adults.edge.lookup_providers = vec![
            LookupAttachment {
                provider: "am-rt".into(),
                timing: LookupTiming::BeforeAnswer,
                include_bundles: vec![],
                exclude_bundles: vec!["lookup-exclude".into()],
            },
            LookupAttachment {
                provider: "async-only".into(),
                timing: LookupTiming::AfterAnswer,
                ..Default::default()
            },
        ];
        adults.trial_bundles = vec!["trial".into()];
        adults.edge.upstream_group = "cloudflare".into();
        m.profiles.insert("adults".into(), adults);
        let mut kids = ProfileDef {
            id: "kids".into(),
            name: "Kids".into(),
            ..Default::default()
        };
        kids.edge.dns_name = "kids".into();
        kids.edge.block = vec!["block-common".into(), "adult".into()];
        kids.edge.upstream_group = "cloudflare".into();
        m.profiles.insert("kids".into(), kids);
        let edge = EdgeDef {
            id: "e-01".into(),
            name: "ucg".into(),
            key: "SHA256:x".into(),
            ..Default::default()
        };
        m.edges.insert("e-01".into(), edge);
        m.edges.insert(
            "e-02".into(),
            EdgeDef {
                id: "e-02".into(),
                name: "attic".into(),
                key: "SHA256:y".into(),
                ..Default::default()
            },
        );
        m
    }

    fn value(v: &str, rev: &str) -> Read {
        Read::Value {
            value: v.into(),
            revision: rev.into(),
        }
    }

    fn state() -> EdgeState {
        let mut s = EdgeState::default();
        for b in [
            "allow-common",
            "block-common",
            "adult",
            "lookup-exclude",
            "trial",
            "warn-common",
            "unused",
        ] {
            s.bundle_heads
                .insert(b.into(), picket_api::ids::object_id(b.as_bytes()));
        }
        s.verdict_set_heads.insert("am-rt".into(), "5d0e".repeat(16));
        s.secrets.insert("am_rt".into(), value("token-value", "r-am"));
        s.secrets
            .insert("async_key".into(), value("must-not-leak", "r-async"));
        s.release = Some(ReleaseInput {
            version: "1.4.0".into(),
            manifests: [("aarch64".to_string(), "ab".repeat(32))].into(),
        });
        s.running = EdgeRunning {
            version: Some("1.3.0".into()),
            arch: Some("aarch64".into()),
        };
        s.lanca_root = Some(format!("SHA256:{}", "ab".repeat(32)));
        s.chrome_major = 163;
        // The edge has reported the built-in modules.
        s.lookup_modules = Some(vec!["dns".into(), "http_json".into()]);
        s
    }

    /// A synchronous provider renders for an edge only once the edge has reported its module:
    /// before any report nothing is authorized, the built-in modules included, and an empty
    /// report authorizes nothing either.
    #[test]
    fn synchronous_providers_wait_for_the_edges_module_report() {
        let missing = |r: Result<Rendered, RenderError>, want: &str| matches!(r, Err(RenderError::MissingModule { module, provider, .. }) if module == want && provider == "am-rt");
        let mut m = model();
        let mut s = state();
        s.lookup_modules = None;
        assert!(missing(render(&m, "e-01", &s), "http_json"), "no report yet");
        s.lookup_modules = Some(vec![]);
        assert!(missing(render(&m, "e-01", &s), "http_json"), "an empty report");
        s.lookup_modules = Some(vec!["http_json".into()]);
        let r = render(&m, "e-01", &s).unwrap();
        assert!(r.config.lookup_providers.contains_key("am-rt"));
        assert!(!r.config.lookup_providers.contains_key("async-only"));
        m.lookup_providers.get_mut("am-rt").unwrap().module = "fixture".into();
        assert!(
            missing(render(&m, "e-01", &s), "fixture"),
            "a module the edge didn't list"
        );
        s.lookup_modules = Some(vec!["fixture".into(), "http_json".into(), "dns".into()]);
        assert!(render(&m, "e-01", &s).is_ok());
    }

    /// An edge of an earlier release refuses a config with a purpose it doesn't know. An ignore bundle changes
    /// nothing of a config, even if something names it that a save would refuse.
    #[test]
    fn no_edge_hears_of_an_ignore_bundle() {
        let id = system::DEFAULT_IGNORE_BUNDLE;
        let (mut m, mut s) = (model(), state());
        let before = render(&m, "e-01", &s).unwrap();
        let ignores = BundleDef {
            id: id.into(),
            name: id.into(),
            purpose: BundlePurpose::Ignore,
            ..Default::default()
        };
        m.bundles.insert(id.into(), ignores);
        m.bundles.get_mut("block-common").unwrap().ignore = Some(IgnoreChoice {
            bundle: Some(id.into()),
        });
        s.bundle_heads.insert(id.into(), "ab".repeat(32));
        let now = render(&m, "e-01", &s).unwrap();
        assert_eq!(now.config_bytes, before.config_bytes);
        assert_eq!(now.manifest, before.manifest);
        let p = m.profiles.get_mut("adults").unwrap();
        p.trial_bundles = vec![id.into()];
        p.edge.block.push(id.into());
        let now = render(&m, "e-01", &s).unwrap();
        assert!(!now.manifest.bundles.contains_key(id));
        assert!(!now.missing_heads.iter().any(|b| b == id));
    }

    /// #11: a `dns` provider whose servers name a shared upstream group goes to the edge with the
    /// group's members in its config (the edge never resolves a reference), and an edit to the
    /// group changes the config the edge gets.
    #[test]
    fn a_dns_providers_group_goes_to_the_edge_as_its_members() {
        let mut m = model();
        let group = m.profiles["adults"].edge.upstream_group.clone();
        let members = m.upstream_groups[&group].upstreams.clone();
        let p = m.lookup_providers.get_mut("am-rt").unwrap();
        p.module = "dns".into();
        p.config = serde_json::json!({"servers": {"group": group}});
        let mut s = state();
        s.lookup_modules = Some(vec!["dns".into(), "http_json".into()]);
        let r = render(&m, "e-01", &s).unwrap();
        let cfg = &r.config.lookup_providers["am-rt"].config;
        assert_eq!(cfg["group"], serde_json::json!(group), "{cfg}");
        let ids: Vec<&str> = cfg["servers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["upstream"].as_str().unwrap())
            .collect();
        assert_eq!(ids, members.iter().map(String::as_str).collect::<Vec<_>>());
        let first = &m.upstreams[&members[0]];
        assert_eq!(cfg["servers"][0]["ip"], serde_json::json!(first.ip));
        let before = r.config_id.clone();
        let id = members[0].clone();
        m.upstreams.get_mut(&id).unwrap().ip = "192.0.2.99".parse().unwrap();
        let r = render(&m, "e-01", &s).unwrap();
        assert_eq!(
            r.config.lookup_providers["am-rt"].config["servers"][0]["ip"],
            "192.0.2.99"
        );
        assert_ne!(r.config_id, before, "a group edit is a new config for the edge");
    }

    /// #11, decision record 0220: an upstream's and a sync lookup provider's trust stores go to
    /// the edge as their certificates (it restarts without core); a rotation of the store is a
    /// new config.
    #[test]
    fn trust_stores_go_to_the_edge_as_their_certificates() {
        use crate::config::model::{TrustStoreDef, UpstreamDef};
        let mut m = model();
        let store = |pem: &str| TrustStoreDef {
            id: "lan-ca".into(),
            name: "LAN CA".into(),
            pem: pem.into(),
            mozilla_roots: false,
            certificates: vec![],
        };
        m.trust_stores.insert("lan-ca".into(), store("PEM-1"));
        let group = m.profiles["adults"].edge.upstream_group.clone();
        let member = m.upstream_groups[&group].upstreams[0].clone();
        let u: &mut UpstreamDef = m.upstreams.get_mut(&member).unwrap();
        u.trust_store = Some("lan-ca".into());
        m.lookup_providers.get_mut("am-rt").unwrap().trust_store = Some("lan-ca".into());
        let s = state();
        let r = render(&m, "e-01", &s).unwrap();
        assert_eq!(r.config.upstreams[&member].trust_store.as_deref(), Some("PEM-1"));
        assert_eq!(
            r.config.lookup_providers["am-rt"].trust_store.as_deref(),
            Some("PEM-1")
        );
        let before = r.config_id.clone();
        m.trust_stores.insert("lan-ca".into(), store("PEM-2"));
        let r = render(&m, "e-01", &s).unwrap();
        assert_eq!(r.config.upstreams[&member].trust_store.as_deref(), Some("PEM-2"));
        assert_eq!(
            r.config.lookup_providers["am-rt"].trust_store.as_deref(),
            Some("PEM-2")
        );
        assert_ne!(r.config_id, before, "a rotation is a new config");
        assert!(!r.config.upstreams[&member].mozilla_roots);
        // #73: the flag goes beside the PEM, never the Mozilla bundle; turning it on is a new
        // config; a store that adds Mozilla's roots and holds no certificate is the public roots.
        let before = r.config_id.clone();
        m.trust_stores.get_mut("lan-ca").unwrap().mozilla_roots = true;
        let r = render(&m, "e-01", &s).unwrap();
        let up = &r.config.upstreams[&member];
        assert_eq!(
            (up.trust_store.as_deref(), up.mozilla_roots),
            (Some("PEM-2"), true)
        );
        assert!(r.config.lookup_providers["am-rt"].mozilla_roots);
        assert_ne!(r.config_id, before);
        m.trust_stores.get_mut("lan-ca").unwrap().pem = String::new();
        let r = render(&m, "e-01", &s).unwrap();
        let up = &r.config.upstreams[&member];
        assert_eq!((up.trust_store.as_deref(), up.mozilla_roots), (None, false));
        // A provider without a store sends none: the edge keeps the public roots.
        m.lookup_providers.get_mut("am-rt").unwrap().trust_store = None;
        let r = render(&m, "e-01", &s).unwrap();
        assert_eq!(r.config.lookup_providers["am-rt"].trust_store, None);
    }

    #[test]
    fn only_a_report_naming_the_module_supports_it() {
        let listed = ["dns".to_string(), "http_json".to_string()];
        assert!(supports_lookup(Some(&listed), "dns"));
        assert!(!supports_lookup(Some(&listed), "fixture"));
        assert!(!supports_lookup(Some(&[]), "dns"));
        for module in ["dns", "http_json", "fixture"] {
            assert!(!supports_lookup(None, module), "{module}");
        }
    }

    #[test]
    fn deterministic() {
        let (m, s) = (model(), state());
        let a = render(&m, "e-01", &s).unwrap();
        let b = render(&m.clone(), "e-01", &s.clone()).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.config_id, picket_api::ids::object_id(&a.config_bytes));
        // The bytes parse back to the same config; the manifest names it.
        let back: EdgeConfig = serde_json::from_slice(&a.config_bytes).unwrap();
        assert_eq!(back, a.config);
        assert_eq!(a.manifest.config, a.config_id);
        let (mb, mid) = manifest_bytes(&a.manifest).unwrap();
        assert_eq!(mid, picket_api::ids::object_id(&mb));
        assert_eq!(serde_json::from_slice::<Manifest>(&mb).unwrap(), a.manifest);
        // A change in a core-only field changes nothing.
        let mut m2 = m.clone();
        m2.profiles
            .get_mut("adults")
            .unwrap()
            .traffic_alerts
            .feed_categories = vec![];
        assert_eq!(render(&m2, "e-01", &s).unwrap().config_id, a.config_id);
        // Clearing a ready trial bundle updates `cfg.trials` so the edge stops collecting matches.
        let mut m_no_trial = m.clone();
        m_no_trial
            .profiles
            .get_mut("adults")
            .unwrap()
            .trial_bundles
            .clear();
        assert_ne!(render(&m_no_trial, "e-01", &s).unwrap().config_id, a.config_id);
        // A change in an edge field does.
        let mut m3 = m.clone();
        m3.profiles.get_mut("kids").unwrap().edge.ttl.max = 600;
        assert_ne!(render(&m3, "e-01", &s).unwrap().config_id, a.config_id);
        // A new secret revision, a new bundle head or a request leaves the config alone: they
        // travel apart from it (#154).
        let mut s2 = s.clone();
        s2.secrets.insert("am_rt".into(), value("rotated", "r-am-2"));
        s2.bundle_heads.insert("adult".into(), "77".repeat(32));
        s2.requests.flush_dns = Some("e2a6b0c94f1d7358".into());
        let c = render(&m, "e-01", &s2).unwrap();
        assert_eq!(c.config_id, a.config_id);
        assert_eq!(c.secrets["am_rt"], "r-am-2");
        assert_ne!(c.manifest, a.manifest);
    }

    #[test]
    fn renders_core_ui_metadata_from_running_listener_and_web_settings() {
        let mut m = model();
        let mut s = state();

        // No running listener bound yet -> None
        assert_eq!(render(&m, "e-01", &s).unwrap().config.core_ui, None);

        // Wildcard bind on 8443 TLS -> https, no explicit host (edge falls back to core_url host)
        s.web_listener = Some(CoreWebListener {
            admin: "[::]:8443".parse().unwrap(),
            tls: true,
            managed: true,
        });
        let r = render(&m, "e-01", &s).unwrap();
        assert_eq!(
            r.config.core_ui,
            Some(CoreUi {
                scheme: CoreUiScheme::Https,
                host: None,
                port: 8443,
            })
        );

        // Saved restart-only web.port / web.tls changes must NOT alter core_ui until restart
        m.settings.web.port = 9443;
        m.settings.web.tls = crate::settings::WebTls::Off;
        assert_eq!(render(&m, "e-01", &s).unwrap().config.core_ui, r.config.core_ui);

        // Loopback bind -> no link (core is unreachable from edge / LAN)
        s.web_listener = Some(CoreWebListener {
            admin: "127.0.0.1:8443".parse().unwrap(),
            tls: true,
            managed: true,
        });
        assert_eq!(render(&m, "e-01", &s).unwrap().config.core_ui, None);

        // Specific non-loopback bind (with a certificate from files) prefers bound IP over
        // web.addresses, and web.names over both
        s.web_listener = Some(CoreWebListener {
            admin: "192.0.2.5:8443".parse().unwrap(),
            tls: true,
            managed: false,
        });
        m.settings.web.addresses = vec!["192.0.2.20".into()];
        assert_eq!(
            render(&m, "e-01", &s)
                .unwrap()
                .config
                .core_ui
                .unwrap()
                .host
                .as_deref(),
            Some("192.0.2.5")
        );

        // Wildcard bind skips loopback/unspecified web.addresses entries, uses the first
        // routable address when web.names is empty, and prefers web.names when set
        s.web_listener = Some(CoreWebListener {
            admin: "0.0.0.0:8080".parse().unwrap(),
            tls: false,
            managed: false,
        });
        m.settings.web.addresses = vec!["127.0.0.1".into(), "::1".into()];
        assert_eq!(render(&m, "e-01", &s).unwrap().config.core_ui.unwrap().host, None);
        m.settings.web.addresses = vec!["127.0.0.1".into(), "0.0.0.0".into(), "192.0.2.20".into()];
        assert_eq!(
            render(&m, "e-01", &s)
                .unwrap()
                .config
                .core_ui
                .unwrap()
                .host
                .as_deref(),
            Some("192.0.2.20")
        );
        m.settings.web.names = vec!["picket.home.arpa.".into()];
        let r_named = render(&m, "e-01", &s).unwrap();
        assert_eq!(
            r_named.config.core_ui,
            Some(CoreUi {
                scheme: CoreUiScheme::Http,
                host: Some("picket.home.arpa".into()),
                port: 8080,
            })
        );
        assert_ne!(r_named.config_id, r.config_id);

        // With the LAN CA's certificate, core's default name once the edge answers it.
        m.settings.web.names.clear();
        m.settings.web.addresses.clear();
        s.core_ips = vec!["192.168.10.5".parse().unwrap()];
        for (managed, host) in [(true, Some("picket.home.arpa")), (false, None)] {
            s.web_listener = Some(CoreWebListener {
                admin: "[::]:8443".parse().unwrap(),
                tls: true,
                managed,
            });
            let ui = render(&m, "e-01", &s).unwrap().config.core_ui.unwrap();
            assert_eq!(ui.host.as_deref(), host);
        }
    }

    /// #66: a routed group takes its proxy to the edge with credential references only (the
    /// values go in the sealed envelope), an HTTPS proxy's trust store as its certificates; a
    /// proxy nothing on the edge uses stays on core, and its credentials aren't read.
    #[test]
    fn edges_get_the_proxies_their_groups_route_through_with_credential_references() {
        use crate::config::model::{ProxyAuth, ProxyDef, ProxyProtocol};
        let mut m = model();
        let proxy = |id: &str, protocol, authentication| ProxyDef {
            id: id.into(),
            name: id.into(),
            protocol,
            tls_server_name: None,
            address: "192.0.2.10:3128".parse().unwrap(),
            authentication,
            trust_store: None,
            reachable_from: Default::default(),
        };
        m.proxies.insert(
            "grp".into(),
            proxy(
                "grp",
                ProxyProtocol::Socks5,
                Some(ProxyAuth::PlainUsername {
                    username: "edge".into(),
                    password_secret: "proxy_pw".into(),
                }),
            ),
        );
        m.proxies.insert(
            "zone".into(),
            proxy(
                "zone",
                ProxyProtocol::Https,
                Some(ProxyAuth::SecretUsername {
                    username_secret: "zone_user".into(),
                    password_secret: "zone_pw".into(),
                }),
            ),
        );
        m.proxies.insert(
            "unused".into(),
            proxy(
                "unused",
                ProxyProtocol::Http,
                Some(ProxyAuth::PlainUsername {
                    username: "core".into(),
                    password_secret: "core_pw".into(),
                }),
            ),
        );
        let group = m.profiles["adults"].edge.upstream_group.clone();
        m.upstream_groups.get_mut(&group).unwrap().proxy = Some("grp".into());
        let zone_group = m.forward_zones["localdomain"].group.clone();
        assert_ne!(zone_group, group);
        // A group no edge runs keeps its route on core.
        m.upstream_groups.get_mut("quad9").unwrap().proxy = Some("unused".into());
        let mut s = state();
        for (n, v) in [("proxy_pw", "pw-1"), ("zone_user", "user-1"), ("zone_pw", "pw-2")] {
            s.secrets.insert(n.into(), value(v, &format!("r-{n}")));
        }
        let r = render(&m, "e-01", &s).unwrap();
        let c = &r.config;
        assert_eq!(c.upstream_groups[&group].proxy.as_deref(), Some("grp"));
        assert_eq!(c.proxies.keys().collect::<Vec<_>>(), ["grp"]);
        assert_eq!(c.proxies["grp"].username.as_deref(), Some("edge"));
        assert_eq!(c.proxies["grp"].username_secret, None);
        assert_eq!(c.proxies["grp"].password.as_deref(), Some("${secret:proxy_pw}"));
        assert!(r.secrets.contains_key("proxy_pw"));
        let bytes = String::from_utf8(r.config_bytes.clone()).unwrap();
        assert!(!bytes.contains("pw-1"), "the value travels in the envelope only");
        assert!(!c.upstream_groups.contains_key("quad9"));
        assert!(
            !proxy_secrets(&m, &edge_proxies(&m)).contains(&"core_pw".to_owned()),
            "a proxy no edge uses is never read for an edge"
        );
        // A forward zone's group routes too, with its username as a reference.
        m.upstream_groups.get_mut(&zone_group).unwrap().proxy = Some("zone".into());
        let r = render(&m, "e-01", &s).unwrap();
        assert_eq!(r.config.proxies.keys().collect::<Vec<_>>(), ["grp", "zone"]);
        assert_eq!(r.config.proxies["zone"].username, None);
        assert_eq!(
            r.config.proxies["zone"].username_secret.as_deref(),
            Some("${secret:zone_user}")
        );
        assert!(r.secrets.contains_key("zone_user") && r.secrets.contains_key("zone_pw"));
        // Direct again: no proxy, no credential.
        for g in [&group, &zone_group] {
            m.upstream_groups.get_mut(g).unwrap().proxy = None;
        }
        let r = render(&m, "e-01", &s).unwrap();
        assert!(r.config.proxies.is_empty());
        assert!(!r.secrets.contains_key("proxy_pw"));
    }

    /// #66: a `dns` provider's servers carry their group's route, and the edge gets that proxy
    /// (its credentials in the envelope), though no profile forwards through the group.
    #[test]
    fn a_dns_providers_group_route_goes_to_the_edge() {
        use crate::config::model::{ProxyAuth, ProxyDef, ProxyProtocol};
        let mut m = model();
        m.proxies.insert(
            "relay".into(),
            ProxyDef {
                id: "relay".into(),
                name: "relay".into(),
                protocol: ProxyProtocol::Http,
                tls_server_name: None,
                address: "192.0.2.10:3128".parse().unwrap(),
                authentication: Some(ProxyAuth::PlainUsername {
                    username: "edge".into(),
                    password_secret: "relay_pw".into(),
                }),
                trust_store: None,
                reachable_from: Default::default(),
            },
        );
        m.upstream_groups.get_mut("quad9").unwrap().proxy = Some("relay".into());
        let dns = m.lookup_providers.get_mut("am-rt").unwrap();
        dns.module = picket_lookup_dns::ID.into();
        dns.config = serde_json::json!({"servers": {"group": "quad9"}});
        let mut s = state();
        s.secrets.insert("relay_pw".into(), value("pw", "r-1"));
        let r = render(&m, "e-01", &s).unwrap();
        let servers = &r.config.lookup_providers["am-rt"].config["servers"];
        assert!(
            servers.as_array().unwrap().iter().all(|v| v["proxy"] == "relay"),
            "{servers}"
        );
        assert!(r.config.proxies.contains_key("relay"));
        assert!(r.secrets.contains_key("relay_pw"));
        assert!(edge_proxies(&m).contains("relay"));
    }

    /// #66: an HTTP provider's own proxy goes to the edge with its credentials in the envelope,
    /// and it takes no DNS group (the proxy resolves its names); a direct one with its own DNS
    /// group gets that group, and one that inherits gets none (the edge's default).
    #[test]
    fn a_providers_own_routes_go_to_the_edge() {
        use crate::config::model::{ProxyAuth, ProxyDef, ProxyProtocol};
        let mut m = model();
        m.proxies.insert(
            "api".into(),
            ProxyDef {
                id: "api".into(),
                name: "api".into(),
                protocol: ProxyProtocol::Socks5,
                tls_server_name: None,
                address: "192.0.2.10:1080".parse().unwrap(),
                authentication: Some(ProxyAuth::PlainUsername {
                    username: "edge".into(),
                    password_secret: "api_pw".into(),
                }),
                trust_store: None,
                reachable_from: Default::default(),
            },
        );
        let lp = m.lookup_providers.get_mut("am-rt").unwrap();
        lp.proxy = Some("api".into());
        lp.dns_group = Some("quad9".into());
        let mut s = state();
        s.secrets.insert("api_pw".into(), value("pw", "r-1"));
        let r = render(&m, "e-01", &s).unwrap();
        let c = &r.config.lookup_providers["am-rt"];
        assert_eq!((c.proxy.as_deref(), c.dns_group.as_deref()), (Some("api"), None));
        assert!(r.config.proxies.contains_key("api") && r.secrets.contains_key("api_pw"));
        assert!(
            !r.config.upstream_groups.contains_key("quad9"),
            "unused: the proxy resolves"
        );
        // Direct: its own DNS group, and that group goes with it.
        m.lookup_providers.get_mut("am-rt").unwrap().proxy = None;
        let r = render(&m, "e-01", &s).unwrap();
        assert_eq!(
            r.config.lookup_providers["am-rt"].dns_group.as_deref(),
            Some("quad9")
        );
        assert!(r.config.upstream_groups.contains_key("quad9"));
        assert!(r.config.proxies.is_empty());
        // Inherited: none, the edge's default.
        m.lookup_providers.get_mut("am-rt").unwrap().dns_group = None;
        let r = render(&m, "e-01", &s).unwrap();
        assert_eq!(r.config.lookup_providers["am-rt"].dns_group, None);
    }

    #[test]
    fn a_credential_in_a_provider_config_never_leaves_core() {
        // README §2 Secrets: saves refuse literal credentials; should one be there anyway, it is
        // masked in the config itself, so what is served, stored and previewed is the same.
        let mut m = model();
        m.lookup_providers.get_mut("am-rt").unwrap().config = serde_json::json!({
            "url": "https://api.example/{domain}?apikey=literal-in-url",
            "headers": {"Authorization": "Bearer literal-bearer", "X-Ref": "${secret:am_rt}"}
        });
        let r = render(&m, "e-01", &state()).unwrap();
        let bytes = String::from_utf8(r.config_bytes.clone()).unwrap();
        assert!(!bytes.contains("literal-bearer"), "{bytes}");
        assert!(!bytes.contains("literal-in-url"), "{bytes}");
        assert!(bytes.contains("${secret:am_rt}"));
    }

    #[test]
    fn core_addresses_prefer_the_edges_networks_unless_declared() {
        let ips = |a: &[&str]| {
            a.iter()
                .map(|a| a.parse().unwrap())
                .collect::<Vec<std::net::IpAddr>>()
        };
        let mut st = state();
        st.core_ips = ips(&["172.17.0.1", "192.168.10.5"]);
        let mut web = crate::settings::WebSettings::default();
        assert_eq!(core_addresses(&web, &st), st.core_ips, "no assignment yet");
        let on = |subnet: &str| {
            let network = picket_api::unifi::NetworkAssignment {
                subnets: vec![subnet.into()],
                ..Default::default()
            };
            Some(std::sync::Arc::new(crate::unifi::Issued {
                assignment: picket_api::unifi::Assignment {
                    networks: vec![network],
                    ..Default::default()
                },
                bytes: Vec::new(),
                lease: Default::default(),
                read_id: String::new(),
                observed_at: jiff::Timestamp::UNIX_EPOCH,
            }))
        };
        st.unifi_issued = on("192.168.10.1/24");
        assert_eq!(core_addresses(&web, &st), ips(&["192.168.10.5"]));
        // A site reached over a VPN: none is on its networks.
        st.unifi_issued = on("10.9.0.1/24");
        assert_eq!(core_addresses(&web, &st), st.core_ips);
        st.unifi_issued = on("192.168.10.1/24");
        web.addresses = vec!["172.17.0.1".into(), "192.168.10.5".into()];
        assert_eq!(core_addresses(&web, &st), st.core_ips, "declared");
    }

    #[test]
    fn contents() {
        let r = render(&model(), "e-01", &state()).unwrap();
        let c = &r.config;
        assert_eq!(c.edge.id, "e-01");
        // The LAN CA's current root, for the edge's managed certificates (core.md §11).
        assert_eq!(c.lanca_root, state().lanca_root);
        assert_eq!(c.chrome_major, 163);
        let listeners = |m: &Model| -> Vec<(String, String, Option<String>)> {
            let c = render(m, "e-01", &state()).unwrap().config;
            c.listeners
                .iter()
                .map(|l| (l.id.clone(), l.bind.clone(), l.name.clone()))
                .collect()
        };
        let l = |id: &str, bind: &str, name: Option<&str>| (id.into(), bind.into(), name.map(Into::into));
        assert_eq!(
            listeners(&model()),
            [
                l("dns", "[::]:5335", None),
                l("dot", "[::]:853", Some("dns.home.arpa")),
                l("doh", "[::]:9853", Some("dns.home.arpa")),
            ]
        );
        let mut m = model();
        m.settings.edge_dns = crate::settings::EdgeDnsSettings {
            name: "Resolver.home.arpa.".into(),
            port: 5400,
            dot_port: 8853,
            doh_port: 8443,
        };
        assert_eq!(
            listeners(&m),
            [
                l("dns", "[::]:5400", None),
                l("dot", "[::]:8853", Some("resolver.home.arpa")),
                l("doh", "[::]:8443", Some("resolver.home.arpa")),
            ]
        );
        m.settings.edge_dns.name.clear();
        assert_eq!(listeners(&m), [l("dns", "[::]:5400", None)]);
        // Core's names only with an address to give for them.
        assert_eq!(c.core, CoreNames::default());
        let mut st = state();
        st.core_ips = vec!["192.168.10.5".parse().unwrap()];
        let core = render(&model(), "e-01", &st).unwrap().config.core;
        assert_eq!(
            (core.names, core.addresses),
            (vec!["picket.home.arpa".into()], st.core_ips)
        );
        // Bundles: allow, block, scope, and ready trial bundles; never warn or unreferenced ones.
        let b: Vec<&str> = r.manifest.bundles.keys().map(String::as_str).collect();
        assert_eq!(
            b,
            vec!["adult", "allow-common", "block-common", "lookup-exclude", "trial"]
        );
        assert_eq!(
            c.trials.get("adults").map(Vec::as_slice),
            Some(&["trial".to_string()][..])
        );
        // An unbuilt trial bundle is omitted without being marked missing.
        let mut s_unbuilt = state();
        s_unbuilt.bundle_heads.remove("trial");
        let r_unbuilt = render(&model(), "e-01", &s_unbuilt).unwrap();
        assert!(!r_unbuilt.manifest.bundles.contains_key("trial"));
        assert!(!r_unbuilt.config.trials.contains_key("adults"));
        assert!(r_unbuilt.missing_heads.is_empty());
        // Groups and upstreams referenced only.
        assert_eq!(
            c.upstream_groups.keys().collect::<Vec<_>>(),
            vec!["cloudflare", "local"]
        );
        assert!(c.upstreams.contains_key("dnsmasq") && c.upstreams.contains_key("cloudflare--doh-v4a"));
        assert!(!c.upstreams.contains_key("unused-up"));
        assert_eq!(c.forward_zones.keys().collect::<Vec<_>>(), vec!["localdomain"]);
        // Sync providers only, with their cache generation; the envelope holds their secrets
        // only, at the revision their source has.
        assert_eq!(c.lookup_providers.keys().collect::<Vec<_>>(), vec!["am-rt"]);
        assert_eq!(c.lookup_providers["am-rt"].cache_generation, "3f9a0c17d2e84b65");
        assert_eq!(
            r.secrets,
            BTreeMap::from([("am_rt".to_string(), "r-am".to_string())])
        );
        assert_eq!(r.manifest.verdict_sets.keys().collect::<Vec<_>>(), vec!["am-rt"]);
        // #72: no profile for core's own DNSSEC queries; they don't go through an edge.
        assert!(!c.profiles.contains_key("dnssec-validator"));
        // UniFi edges default to a 16 MiB overlay budget.
        assert_eq!(c.memory.overlay_budget_mib, 16);
        assert_eq!(c.logging.retention_h, 72);
        let rel = r.manifest.release.as_ref().unwrap();
        assert_eq!((rel.version.as_str(), rel.auto_update), ("1.4.0", true));
        assert_eq!(rel.install_now, None);
        assert_eq!(r.manifest.requests, picket_api::edge_config::Requests::default());
        // Secret values reach neither the config nor the manifest.
        let (mb, _) = manifest_bytes(&r.manifest).unwrap();
        for bytes in [&r.config_bytes, &mb] {
            let text = String::from_utf8(bytes.clone()).unwrap();
            assert!(!text.contains("token-value") && !text.contains("must-not-leak"));
        }
        assert!(
            String::from_utf8(r.config_bytes.clone())
                .unwrap()
                .contains("am_rt")
        );
        assert!(r.missing_heads.is_empty() && r.missing_secrets.is_empty());
        // The other edge: no release (no arch).
        let mut s2 = state();
        s2.running = EdgeRunning::default();
        let r2 = render(&model(), "e-02", &s2).unwrap();
        assert_eq!(
            r2.config.listeners, r.config.listeners,
            "every edge listens alike"
        );
        assert!(r2.manifest.release.is_none());
        assert!(render(&model(), "nope", &s2).is_err());
    }

    /// A held config names the LAN CA's new root and core's new address, or its edge would go on with
    /// certificates that devices no longer trust and an address that core has left; not under another name,
    /// which its certificates would be for.
    #[test]
    fn a_held_config_follows_the_lan_ca_and_core() {
        let (mut m, mut s) = (model(), state());
        let root = |c: &str| Some(format!("SHA256:{}", c.repeat(32)));
        s.lanca_root = root("ab");
        s.core_ips = vec!["192.0.2.5".parse().unwrap()];
        let old = render(&m, "e-01", &s).unwrap();
        assert_eq!(old.config.core.addresses, s.core_ips);
        s.lanca_root = root("cd");
        s.core_ips = vec!["192.0.2.6".parse().unwrap()];
        let held = |m: &Model| keep(m, "e-01", old.config.clone(), Targets::default(), &s).unwrap();
        let mut expected = old.config.clone();
        expected.lanca_root.clone_from(&s.lanca_root);
        expected.core.addresses.clone_from(&s.core_ips);
        expected.core_ui = render(&m, "e-01", &s).unwrap().config.core_ui;
        assert_eq!(held(&m).config, expected);

        m.settings.edge_dns.name = "dns.other.example".into();
        m.settings.web.names = vec!["picket.other.example".into()];
        assert_eq!(held(&m).config, old.config);
    }

    /// #2518: "Clear cache" reaches an edge whose config is held.
    #[test]
    fn a_held_config_takes_a_cleared_lookup_cache() {
        let (mut m, mut s) = (model(), state());
        s.verdict_set_heads.insert("am-rt".into(), "aa".repeat(32));
        let old = render(&m, "e-01", &s).unwrap();
        let sets = old.manifest.verdict_sets.clone();
        assert!(sets.contains_key("am-rt"));
        let held = |m: &Model, config: &EdgeConfig| {
            let targets = Targets {
                verdict_sets: sets.clone(),
                ..Targets::default()
            };
            keep(m, "e-01", config.clone(), targets, &s).unwrap()
        };
        let same = held(&m, &old.config);
        assert_eq!(same.config_id, old.config_id, "nothing cleared");
        assert_eq!(same.manifest.verdict_sets, sets);

        m.lookup_providers.get_mut("am-rt").unwrap().cache_generation = "1111111111111111".into();
        let cleared = held(&m, &old.config);
        let mut expected = old.config.clone();
        expected
            .lookup_providers
            .get_mut("am-rt")
            .unwrap()
            .cache_generation = "1111111111111111".into();
        assert_eq!(cleared.config, expected);
        assert!(!cleared.manifest.verdict_sets.contains_key("am-rt"));

        // Edited as well: neither the cleared verdicts count, nor the old definition's afterwards.
        m.lookup_providers
            .get_mut("am-rt")
            .unwrap()
            .settings
            .before_answer_timeout_ms += 1;
        let edited = held(&m, &old.config);
        let generation = |r: &Rendered| r.config.lookup_providers["am-rt"].cache_generation.clone();
        assert!(picket_api::ids::is_id64(&generation(&edited)));
        assert!(![generation(&old), generation(&cleared)].contains(&generation(&edited)));
        assert_eq!(
            held(&m, &edited.config).config_id,
            edited.config_id,
            "it stays so"
        );
    }

    /// A held config gives up what no longer applies to a network, and gains nothing.
    #[test]
    fn held_networks_lose_withdrawn_permissions() {
        use picket_api::edge_config::FwMode;
        use picket_api::unifi_nat::AppliedNetwork;
        let (m, mut s) = (model(), state());
        s.unifi_controller = Some(picket_api::unifi::ControllerConfig {
            generation: "g1".into(),
            ..Default::default()
        });
        let lan = AppliedNetwork {
            network: "lan".into(),
            redirect: true,
            destination: FwMode::Enforce,
            add_entries: true,
            granularity: picket_api::edge_config::FwGranularity::PerDevice,
            on_full: picket_api::edge_config::OnFull::ReplyAnyway,
            confirm_before_answer: false,
        };
        s.unifi_networks = vec![lan.clone()];
        let old = render(&m, "e-01", &s).unwrap();
        assert_eq!(old.config.unifi.networks, s.unifi_networks);
        let held = |s: &EdgeState| keep(&m, "e-01", old.config.clone(), Targets::default(), s).unwrap();
        assert_eq!(held(&s).manifest.config, old.config_id, "nothing changed");
        // Its destination access changed, and another network got a profile.
        s.unifi_networks[0].destination = FwMode::Monitor;
        s.unifi_networks.push(AppliedNetwork {
            network: "iot".into(),
            ..lan.clone()
        });
        s.dns_cleanup_pending = true;
        let h = held(&s);
        let kept = AppliedNetwork {
            destination: FwMode::Off,
            ..lan.clone()
        };
        assert_eq!(h.config.unifi.networks, [kept]);
        assert!(h.config.dns_cleanup_pending);
        assert_ne!(old.config_id, h.manifest.config);
        // Its sensor got a token, which needs nothing of the held-back config, then lost it.
        s.sensor_token = Some("ab".repeat(32));
        let with = held(&s).config;
        assert_eq!(with.sensor, sensor_config(&s));
        assert!(with.sensor.is_some());
        s.sensor_token = None;
        let without = keep(&m, "e-01", with.clone(), Targets::default(), &s).unwrap();
        assert_eq!(without.config.sensor, None);
        // The reader of names on the gateway follows its switch.
        s.name_reader = true;
        let on = keep(&m, "e-01", old.config.clone(), Targets::default(), &s).unwrap();
        assert!(on.config.name_reader);
        s.name_reader = false;
        let off = keep(&m, "e-01", on.config, Targets::default(), &s).unwrap();
        assert!(!off.config.name_reader);
        // Another controller with the same ids, or its profile taken away.
        let none = AppliedNetwork {
            network: "lan".into(),
            ..Default::default()
        };
        s.unifi_networks = vec![lan];
        s.unifi_controller.as_mut().unwrap().generation = "g2".into();
        assert_eq!(held(&s).config.unifi.networks, std::slice::from_ref(&none));
        s.unifi_controller.as_mut().unwrap().generation = "g1".into();
        s.unifi_networks.clear();
        assert_eq!(held(&s).config.unifi.networks, [none]);
    }

    /// While a config is held, what its network and the one in force both allow stays, a tightening
    /// applies at once, and a relaxation waits, also in the holds after it.
    #[test]
    fn a_held_network_only_gets_tighter() {
        use picket_api::edge_config::{FwGranularity::*, FwMode, OnFull::*};
        use picket_api::unifi_nat::AppliedNetwork;
        let (m, mut s) = (model(), state());
        let strict = AppliedNetwork {
            network: "lan".into(),
            redirect: true,
            destination: FwMode::Enforce,
            add_entries: false,
            granularity: PerDevice,
            on_full: Servfail,
            confirm_before_answer: false,
        };
        let confirming = AppliedNetwork {
            add_entries: true,
            confirm_before_answer: true,
            ..strict.clone()
        };
        let open = AppliedNetwork {
            add_entries: true,
            granularity: Global,
            on_full: ReplyAnyway,
            ..strict.clone()
        };
        let tighter = AppliedNetwork {
            granularity: PerDevice,
            on_full: Servfail,
            ..open.clone()
        };
        // Its DNS profile is gone; its destination access is a policy of its own.
        let without_profile = AppliedNetwork {
            redirect: false,
            ..strict.clone()
        };
        for (held, now, want) in [
            (&strict, &strict, &strict),
            (&strict, &without_profile, &without_profile),
            (&without_profile, &strict, &without_profile),
            (&open, &open, &open),
            (&confirming, &confirming, &confirming),
            (&strict, &open, &strict),
            (&open, &strict, &strict),
            (&confirming, &open, &confirming),
            (&open, &confirming, &confirming),
            (&open, &tighter, &tighter),
            (&tighter, &open, &tighter),
            // Without entries there is nothing to confirm.
            (&strict, &confirming, &strict),
            (&confirming, &strict, &strict),
        ] {
            s.unifi_networks = vec![held.clone()];
            let old = render(&m, "e-01", &s).unwrap();
            s.unifi_networks = vec![now.clone()];
            let first = keep(&m, "e-01", old.config.clone(), Targets::default(), &s).unwrap();
            assert_eq!(
                first.config.unifi.networks,
                std::slice::from_ref(want),
                "{held:?}, {now:?}"
            );
            assert_eq!(first.config_id == old.config_id, held == want);
            // What a hold took away, a later one doesn't give back (but a redirect: `served`).
            s.unifi_networks = vec![held.clone()];
            let second = keep(&m, "e-01", first.config, Targets::default(), &s).unwrap();
            assert_eq!(second.config.unifi.networks, std::slice::from_ref(want));
            s.unifi_networks = vec![now.clone()];
            let after = render(&m, "e-01", &s).unwrap();
            assert_eq!(
                after.config.unifi.networks,
                std::slice::from_ref(now),
                "the hold's end"
            );
        }
    }

    /// A controller key rotated while a config is held goes out with the held config even after
    /// non-identity settings (`refresh_s`) change; replacing the controller replaces or removes it
    /// in the held config rather than keeping the old console.
    #[test]
    fn a_held_config_takes_the_rotated_controller_key() {
        use picket_api::unifi::ControllerConfig;

        let (m, mut s) = (model(), state());
        let value = |revision: &str| Read::Value {
            value: "controller-key".into(),
            revision: revision.into(),
        };
        let controller = picket_api::unifi::ControllerConfig {
            generation: "g1".into(),
            url: "https://192.0.2.1".into(),
            api_key: format!("{}unifi}}", picket_lookup::secrets::SECRET_PREFIX),
            refresh_s: 300,
            ..Default::default()
        };
        s.unifi_controller = Some(controller.clone());
        s.secrets.insert("unifi".into(), value("r1"));
        let old = render(&m, "e-01", &s).unwrap();
        let held = |s: &EdgeState| {
            let held = keep(&m, "e-01", old.config.clone(), Targets::default(), s).unwrap();
            let c = held.config.unifi.controller.unwrap();
            (c.url, c.generation, c.api_key_revision, held.secrets)
        };
        // Changing refresh_s before rotating the key must not block key rotation while held.
        let rotated = picket_api::unifi::ControllerConfig {
            generation: "g2".into(),
            refresh_s: 120,
            ..controller.clone()
        };
        s.secrets.insert("unifi".into(), value("r2"));
        s.unifi_controller = Some(rotated.clone());
        let (url, generation, rev, secrets) = held(&s);
        assert_eq!(
            (url.as_str(), generation.as_str(), rev.as_str()),
            ("https://192.0.2.1", "g2", "r2")
        );
        assert_eq!(secrets["unifi"], "r2");

        // Replacing the controller replaces the held config's controller when its secret is readable.
        s.unifi_controller = Some(picket_api::unifi::ControllerConfig {
            url: "https://192.0.2.2".into(),
            ..rotated
        });
        let (url, generation, rev, secrets) = held(&s);
        assert_eq!(
            (url.as_str(), generation.as_str(), rev.as_str()),
            ("https://192.0.2.2", "g2", "r2")
        );
        assert_eq!(secrets["unifi"], "r2");

        // One reached with another key, or trusted another way, takes over whole: the held one's key
        // never goes to its address, nor does the held one's trust vouch for it.
        s.secrets.insert("unifi2".into(), value("r9"));
        for change in [
            &(|c: &mut ControllerConfig| {
                c.api_key = format!("{}unifi2}}", picket_lookup::secrets::SECRET_PREFIX);
            }) as &dyn Fn(&mut ControllerConfig),
            &|c| c.trust_store = Some("own".into()),
            &|c| c.mozilla_roots = !c.mozilla_roots,
            &|c| c.pin_sha256 = Some("ab".repeat(32)),
        ] {
            let mut now = ControllerConfig {
                url: "https://192.0.2.3".into(),
                ..controller.clone()
            };
            change(&mut now);
            s.unifi_controller = Some(now.clone());
            let out = keep(&m, "e-01", old.config.clone(), Targets::default(), &s).unwrap();
            let mut sent = out.config.unifi.controller.unwrap();
            let revision = if now.api_key == controller.api_key {
                "r2"
            } else {
                "r9"
            };
            assert_eq!(sent.api_key_revision, revision);
            sent.api_key_revision.clear();
            assert_eq!(sent, now);
        }

        // Replacing the controller when its secret is unavailable removes the old controller
        // instead of keeping the replaced console or sending the old key to the new one.
        s.secrets
            .insert("unifi".into(), Read::Unavailable("vault down".into()));
        let dropped = keep(&m, "e-01", old.config.clone(), Targets::default(), &s).unwrap();
        assert!(dropped.config.unifi.controller.is_none());
        assert!(!dropped.secrets.contains_key("unifi"));

        // Same controller and generation with an unavailable secret preserves the last usable
        // revision in both `keep` and `render`.
        s.unifi_controller = Some(controller.clone());
        let preserved_keep = keep(&m, "e-01", old.config.clone(), Targets::default(), &s).unwrap();
        assert_eq!(
            preserved_keep
                .config
                .unifi
                .controller
                .as_ref()
                .unwrap()
                .api_key_revision,
            "r1"
        );
        s.previous_unifi_controller = old.config.unifi.controller.clone();
        let preserved_render = render(&m, "e-01", &s).unwrap();
        assert_eq!(
            preserved_render
                .config
                .unifi
                .controller
                .as_ref()
                .unwrap()
                .api_key_revision,
            "r1"
        );
        // A different generation never inherits the previous controller's key revision.
        s.unifi_controller = Some(picket_api::unifi::ControllerConfig {
            generation: "g2".into(),
            url: "https://192.0.2.2".into(),
            ..controller
        });
        let replaced_render = render(&m, "e-01", &s).unwrap();
        assert_eq!(
            replaced_render
                .config
                .unifi
                .controller
                .as_ref()
                .unwrap()
                .api_key_revision,
            ""
        );
    }

    /// #186 (decision record 0042): the checks of a profile whose `query_log` keeps no record of some
    /// queries are derived from what it enables, existing providers only; none for `query_log: all`;
    /// a profile without any is left out (an unchanged config keeps its id).
    #[test]
    fn checks_are_derived_from_what_each_profile_enables() {
        use picket_api::edge_config::{ProfileChecks, QueryLog};
        let s = state();
        let base = render(&model(), "e-01", &s).unwrap();
        assert!(base.config.checks.is_empty(), "every profile logs fully");
        assert!(
            !String::from_utf8(base.config_bytes.clone())
                .unwrap()
                .contains("\"checks\"")
        );
        let mut m = model();
        m.profiles.get_mut("adults").unwrap().edge.query_log = QueryLog::BlockedAndProblems;
        let kids = m.profiles.get_mut("kids").unwrap();
        kids.edge.query_log = QueryLog::BlockedAndProblems;
        kids.traffic_alerts.lookup_providers = Some(vec![]);
        let c = render(&m, "e-01", &s).unwrap().config.checks;
        let types = |v: &[&str]| v.iter().map(|t| (*t).to_string()).collect::<Vec<_>>();
        assert_eq!(
            c.get("adults"),
            Some(&ProfileChecks {
                allowed_late: types(&["A", "AAAA", "CNAME", "HTTPS"]),
                answers: true,
            }),
            "an async attachment's types, attached security providers alerting"
        );
        assert!(!c.contains_key("kids"), "no attachment, alerting on none");
        // Alerting on a provider that is gone counts for nothing; on one that exists, answers.
        m.profiles
            .get_mut("kids")
            .unwrap()
            .traffic_alerts
            .lookup_providers = Some(vec!["gone".into()]);
        assert!(!render(&m, "e-01", &s).unwrap().config.checks.contains_key("kids"));
        m.profiles
            .get_mut("kids")
            .unwrap()
            .traffic_alerts
            .lookup_providers = Some(vec!["am-rt".into()]);
        assert_eq!(
            render(&m, "e-01", &s).unwrap().config.checks.get("kids"),
            Some(&ProfileChecks {
                allowed_late: vec![],
                answers: true,
            })
        );
        // Unset, the alerting set is every security provider, but only those the profile
        // attaches send its answers: none attached, none sent.
        m.profiles
            .get_mut("kids")
            .unwrap()
            .traffic_alerts
            .lookup_providers = None;
        assert!(!render(&m, "e-01", &s).unwrap().config.checks.contains_key("kids"));
        // The types follow the providers' scopes; a sync attachment without re-checks takes none.
        let ao = m.lookup_providers.get_mut("async-only").unwrap();
        ao.settings.scope.qtypes = types(&["aaaa", "TXT"]);
        let am = m.lookup_providers.get_mut("am-rt").unwrap();
        am.settings.recheck.enabled = false;
        assert_eq!(
            render(&m, "e-01", &s).unwrap().config.checks["adults"].allowed_late,
            types(&["AAAA", "TXT"])
        );
    }

    #[test]
    fn release_and_requests() {
        let m = model();
        let mut s = state();
        // An edge on a newer release (core was rolled back) is offered core's release with
        // nothing that asks it to downgrade (#184) …
        s.running.version = Some("1.5.0".into());
        let r = render(&m, "e-01", &s).unwrap();
        let rel = r.manifest.release.as_ref().unwrap();
        assert_eq!(
            (rel.version.as_str(), &r.manifest.requests.install_now),
            ("1.4.0", &None)
        );
        let from = |s: &EdgeState| {
            render(&m, "e-01", s)
                .unwrap()
                .manifest
                .requests
                .install_now
                .unwrap()
                .downgrade_from
        };
        // … nor does an ordinary update request made before it ran the newer release.
        // install_now only while it names the offered release.
        s.requests.install_now = Some(InstallRequest {
            id: "0123456789abcdef".into(),
            version: "1.4.0".into(),
            blake3: "ab".repeat(32),
            downgrade_from: None,
        });
        assert_eq!(from(&s), None);
        // An operator's downgrade request says which release to leave, while the edge still
        // runs that one: not once it runs the offered release, nor any other.
        s.requests.install_now.as_mut().unwrap().downgrade_from = Some("1.5.0".into());
        assert_eq!(from(&s).as_deref(), Some("1.5.0"));
        s.running.version = Some("1.4.0".into());
        assert_eq!(from(&s), None, "done: same release");
        s.running.version = Some("1.6.0".into());
        assert_eq!(from(&s), None, "asked for against another release");
        s.running.version = Some("1.5.0".into());
        s.requests.install_now.as_mut().unwrap().downgrade_from = None;
        let r = render(&m, "e-01", &s).unwrap();
        assert_eq!(
            r.manifest.requests.install_now.as_ref().unwrap().id,
            "0123456789abcdef"
        );
        assert!(r.retire.is_empty());
        // A request for a release core no longer offers (core was updated since) isn't sent
        // and is retired rather than left pending (#154).
        s.requests.install_now.as_mut().unwrap().version = "1.3.9".into();
        let r = render(&m, "e-01", &s).unwrap();
        assert!(r.manifest.requests.install_now.is_none());
        assert_eq!(
            r.retire,
            vec![Retire {
                kind: "install_now",
                provider: String::new(),
                request_id: "0123456789abcdef".into(),
                reason: retired::RELEASE_NOT_OFFERED,
            }]
        );
        // Core offers no release any more: retired too. Not while only the edge's architecture
        // is unknown (no hello since core started): the offer comes back with it.
        s.requests.install_now.as_mut().unwrap().version = "1.4.0".into();
        let offered = s.release.take();
        let r = render(&m, "e-01", &s).unwrap();
        assert_eq!(r.retire.len(), 1, "{:?}", r.retire);
        s.release = offered;
        let arch = s.running.arch.take();
        let r = render(&m, "e-01", &s).unwrap();
        assert!(
            r.manifest.release.is_none() && r.retire.is_empty(),
            "{:?}",
            r.retire
        );
        s.running.arch = Some("unoffered".into());
        assert_eq!(render(&m, "e-01", &s).unwrap().retire.len(), 1);
        s.running.arch = arch;
        s.requests.install_now = None;
        // Flushes and the revoke list.
        s.requests.flush_dns = Some("e2a6b0c94f1d7358".into());
        s.requests
            .flush_lookups
            .insert("am-rt".into(), "07b3d9e15a4c62f8".into());
        s.requests
            .flush_lookups
            .insert("async-only".into(), "1111111111111111".into());
        s.requests.revoked_allows = Some(RevokedAllows {
            id: "9c41e7a02b5d83f6".into(),
            allows: vec!["a-19".into()],
        });
        let r = render(&m, "e-01", &s).unwrap();
        let q = &r.manifest.requests;
        assert_eq!(q.flush_dns.as_deref(), Some("e2a6b0c94f1d7358"));
        // A flush of a provider this edge doesn't run (async-only: no cache here) isn't sent;
        // it is retired, so it never shows as pending forever (#154).
        assert_eq!(q.flush_lookups.keys().collect::<Vec<_>>(), vec!["am-rt"]);
        assert_eq!(
            r.retire,
            vec![Retire {
                kind: "flush_lookups",
                provider: "async-only".into(),
                request_id: "1111111111111111".into(),
                reason: retired::PROVIDER_NOT_ON_EDGE,
            }]
        );
        assert_eq!(q.revoked_allows.as_ref().unwrap().allows, vec!["a-19"]);
        // Requests change the manifest, never the config.
        assert_eq!(r.config_id, render(&m, "e-01", &state()).unwrap().config_id);
        // No release offered at all.
        s.release = None;
        assert!(render(&m, "e-01", &s).unwrap().manifest.release.is_none());
    }

    #[test]
    fn spool_retention_rounds_up_and_missing_verdict_sets_are_reported() {
        let mut m = model();
        // The edge keeps spooled records at least as long as core accepts them.
        m.settings.retention.short_term = picket_api::DurationStr::minutes(90);
        let mut s = state();
        s.verdict_set_heads.clear();
        let r = render(&m, "e-01", &s).unwrap();
        assert_eq!(r.config.logging.retention_h, 2);
        assert_eq!(r.missing_verdict_sets, vec!["am-rt"]);
        assert!(r.manifest.verdict_sets.is_empty());
    }

    #[test]
    fn missing_heads_and_secrets_reported() {
        let mut s = state();
        s.bundle_heads.remove("adult");
        s.secrets.clear();
        let r = render(&model(), "e-01", &s).unwrap();
        assert_eq!(r.missing_heads, vec!["adult"]);
        assert_eq!(r.missing_secrets, vec!["am_rt"]);
        assert!(r.secrets.is_empty());
        assert!(!r.manifest.bundles.contains_key("adult"));
        // A source that can't answer is told apart from a missing value.
        s.secrets.insert("am_rt".into(), Read::Unavailable("down".into()));
        let r = render(&model(), "e-01", &s).unwrap();
        assert!(r.missing_secrets.is_empty() && r.secrets.is_empty());
        assert_eq!(r.unavailable_secrets, vec!["am_rt"]);
    }

    /// #172: an object the edge would refuse whole is never rendered for publishing; the longest
    /// query-log retention core takes (366 days) is one the edge runs.
    #[test]
    fn objects_past_the_edge_bounds_are_refused_and_retention_fits() {
        let mut m = model();
        m.settings.retention.short_term = picket_api::DurationStr::secs(366 * 86_400);
        let r = render(&m, "e-01", &state()).unwrap();
        assert!(picket_api::edge_limits::LOG_RETENTION_H.contains(&r.config.logging.retention_h));
        let mut s = state();
        s.requests.revoked_allows = Some(RevokedAllows {
            id: "r-1".into(),
            allows: (0..picket_api::edge_limits::CONFIG_VALUES)
                .map(|i| format!("a-{i}"))
                .collect(),
        });
        assert!(matches!(
            render(&m, "e-01", &s),
            Err(RenderError::TooLarge { edge, .. }) if edge == "e-01"
        ));
    }

    #[test]
    fn held_config_withdraws_ended_trials_and_trial_only_targets() {
        let mut m = model();
        let s = state();
        // Start from a rendered config carrying an active trial (`trial-extra`) alongside mandatory
        // bundles (`adult`, `allow-all`, `ads`).
        let mut extra = m.bundles["adult"].clone();
        extra.id = "trial-extra".into();
        m.bundles.insert("trial-extra".into(), extra);
        // Add a bundle referenced ONLY by a profile's BeforeAnswer lookup attachment scope.
        let mut scope_b = m.bundles["adult"].clone();
        scope_b.id = "attach-scope".into();
        scope_b.purpose = crate::config::model::BundlePurpose::LookupScope;
        m.bundles.insert("attach-scope".into(), scope_b);
        m.profiles
            .get_mut("adults")
            .unwrap()
            .edge
            .lookup_providers
            .iter_mut()
            .find(|a| a.timing == LookupTiming::BeforeAnswer)
            .unwrap()
            .exclude_bundles
            .push("attach-scope".into());
        m.profiles
            .get_mut("kids")
            .unwrap()
            .trial_bundles
            .push("trial-extra".into());
        let mut s_with_trial = s.clone();
        s_with_trial
            .bundle_heads
            .insert("trial-extra".into(), "99".repeat(32));
        s_with_trial
            .bundle_heads
            .insert("attach-scope".into(), "88".repeat(32));
        let initial = render(&m, "e-01", &s_with_trial).unwrap();
        assert_eq!(
            initial.config.trials.get("kids"),
            Some(&vec!["trial-extra".to_string()])
        );
        assert!(initial.manifest.bundles.contains_key("trial-extra"));
        assert!(initial.manifest.bundles.contains_key("attach-scope"));
        assert!(initial.manifest.bundles.contains_key("adult"));

        // Stop the trial on the model, then keep the previous config under a hold.
        m.profiles.get_mut("kids").unwrap().trial_bundles.clear();
        let targets = Targets {
            bundles: initial.manifest.bundles.clone(),
            verdict_sets: initial.manifest.verdict_sets.clone(),
            missing_heads: Vec::new(),
            missing_verdict_sets: Vec::new(),
        };
        let kept = keep(&m, "e-01", initial.config, targets, &s_with_trial).unwrap();
        assert!(
            !kept.config.trials.contains_key("kids"),
            "ended trial assignment must be withdrawn from held config: {:?}",
            kept.config.trials
        );
        assert_eq!(
            kept.config.trials.get("adults"),
            Some(&vec!["trial".to_string()]),
            "still-active trial on another profile must remain"
        );
        assert!(
            !kept.manifest.bundles.contains_key("trial-extra"),
            "trial-only bundle target must be dropped when its trial ends"
        );
        assert!(
            kept.manifest.bundles.contains_key("attach-scope"),
            "profile sync-lookup attachment scope bundles must stay intact on a held config"
        );
        assert!(
            kept.manifest.bundles.contains_key("adult"),
            "mandatory policy bundles must stay intact on a held config"
        );
    }
}

/// Per-thread render counts for synchronous store tests, independent of other test workers.
#[cfg(feature = "testkit")]
pub mod testkit {
    use std::cell::Cell;
    thread_local! { static RENDERS: Cell<usize> = const { Cell::new(0) }; }

    pub(super) fn count_render() {
        RENDERS.with(|n| n.set(n.get() + 1));
    }

    pub fn take_render_count() -> usize {
        RENDERS.with(|n| n.replace(0))
    }
}
