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
//! What goes in the config: the edge's settings and assigned listeners, `default_profile`, every
//! client and profile, and only what those profiles reference: their upstream groups (and the
//! groups of the forward zones they list) with those groups' upstreams, the forward zones they
//! list, and the lookup providers they attach `before_answer` with their `cache_generation` and their
//! `${secret:name}` references (never values). The manifest names the config, the heads of the
//! profiles' allow and block bundles (never trial bundles, which stay on core) and of the scope
//! bundles their `before_answer` attachments and those providers name, those providers' verdict sets,
//! the release offer and the requests.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

use picket_api::EdgeConfig;
use picket_api::edge_config::{
    EdgeInfo, InstallNow, Listener, LookupProviderConfig, LookupTiming, Manifest, MemoryConfig, ReleaseOffer,
    RevokedAllows, Upstream, UpstreamGroup,
};
use serde::{Deserialize, Serialize};

use crate::config::model::{EdgeDef, Model};
use crate::config::sources::Read;

/// The release core offers (core.md §5): its own version, one tarball per architecture.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseInput {
    pub version: String,
    /// Architecture (`aarch64`, `x86_64`) → BLAKE3 of the tarball.
    pub tarballs: BTreeMap<String, String>,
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
}

/// Whether an edge may run a synchronous lookup provider of `module`: only once the edge has
/// reported its modules (`Hello::lookup_modules`, bound to its registered key) and named this
/// one. `None` (no report yet) authorizes no module, the built-in ones included.
pub fn supports_lookup(reported: Option<&[String]>, module: &str) -> bool {
    reported.is_some_and(|ids| ids.iter().any(|id| id == module))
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
    pub running: EdgeRunning,
    pub requests: Requests,
    /// What each secret's source says now, by name (values decrypted by the caller). Render
    /// reads only the revisions; the publisher seals the values.
    pub secrets: BTreeMap<String, Read>,
    /// The LAN CA's current root: edges replace managed certificates another root issued
    /// (`EdgeConfig.lanca_root`; core.md §11, edge.md §5).
    pub lanca_root: Option<String>,
    /// The features the edge reported in its current key's hello (`Hello::features`); `None`
    /// until it has reported. A config that routes through a proxy renders only for an edge that
    /// lists `proxy_routes` (#66): an older one would connect directly.
    pub features: Option<Vec<String>>,
}

/// Whether an edge that reported `features` runs `feature`.
pub fn supports_feature(features: Option<&[String]>, feature: &str) -> bool {
    features.is_some_and(|f| f.iter().any(|x| x == feature))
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
            features: Some(vec![picket_api::session::feature::PROXY_ROUTES.to_owned()]),
            lookup_modules: Some(
                model
                    .lookup_providers
                    .values()
                    .map(|p| p.module.clone())
                    .collect(),
            ),
            bundle_heads: edge_bundles(model)
                .into_iter()
                .map(|b| (b, head.clone()))
                .collect(),
            verdict_set_heads: sync.iter().map(|p| ((*p).to_owned(), head.clone())).collect(),
            secrets: model
                .lookup_providers
                .values()
                .flat_map(|p| p.secret_refs())
                .chain(
                    model
                        .proxies
                        .values()
                        .filter_map(|p| p.authentication.as_ref())
                        .flat_map(|a| a.secret_fields().map(|(_, n)| n.clone()).collect::<Vec<_>>()),
                )
                .map(|n| {
                    let v = Read::Value {
                        value: String::new(),
                        revision: String::new(),
                    };
                    (n, v)
                })
                .collect(),
            lanca_root: Some(head),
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
    /// The config routes through a proxy, or names a provider's DNS group, and the edge
    /// doesn't report the feature (#66): an older edge would ignore the route and connect
    /// directly, or resolve through its default group, so core holds it back.
    #[error("edge {edge:?} doesn't report {feature:?}, which {needs} needs")]
    MissingFeature {
        edge: String,
        feature: &'static str,
        /// What needs it ([`route_need`]): a proxy, or a provider's DNS group.
        needs: String,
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

/// The upstream groups every edge's config object carries: each profile's, those of the
/// forward zones the profiles list, and those the sync lookup providers resolve their names
/// through (`dns_group`, #66). Every edge renders every profile, so the set is the same for each
/// edge.
pub fn edge_groups(model: &Model) -> BTreeSet<String> {
    let mut groups = forwarding_groups(model);
    for pid in sync_providers(model) {
        // Only a direct HTTP provider's: a proxied one has the proxy resolve its names, and a
        // `dns` provider asks its servers' group, so a `dns_group` either kept is unused and
        // isn't sent (nor its route's proxy and credentials).
        if let Some(g) = model
            .lookup_providers
            .get(&pid)
            .and_then(crate::config::shared::provider_dns_group)
            && model.upstream_groups.contains_key(g)
        {
            groups.insert(g.to_owned());
        }
    }
    groups
}

/// The proxies every edge routes through (#66): its groups' routes, its sync lookup providers'
/// own proxies, and the routes of the groups a `dns` provider's servers come from. Every edge
/// renders every profile, so the set is the same for each edge.
pub fn edge_proxies(model: &Model) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = edge_groups(model)
        .iter()
        .filter_map(|g| model.upstream_groups.get(g)?.proxy.clone())
        .collect();
    for pid in sync_providers(model) {
        let Some(p) = model.lookup_providers.get(&pid) else {
            continue;
        };
        out.extend(crate::config::shared::provider_route(model, p).map(str::to_owned));
    }
    out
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

/// The group a provider's host names resolve through on an edge, when chosen (#66): a direct
/// HTTP provider's own `dns_group`. `None` is the edge's default, the default profile's group,
/// as every release resolves them; only an explicit choice needs an edge that runs routes
/// ([`route_need`]).
pub fn edge_dns_group(provider: &crate::config::model::LookupProviderDef) -> Option<String> {
    crate::config::shared::provider_dns_group(provider).map(str::to_owned)
}

/// What in `cfg` an edge needs `proxy_routes` for (#66), said for a message: a proxy, or a
/// provider's explicit DNS group. A release without the feature would ignore either and connect
/// directly, or resolve through its default group. `None`: every release runs `cfg` as meant.
pub fn route_need(cfg: &EdgeConfig) -> Option<String> {
    // The route references themselves, not only the proxies sent with them: one naming a proxy
    // the config lacks (an unreadable stored route, say) must fail closed on such an edge too.
    let referenced = cfg
        .proxies
        .keys()
        .map(String::as_str)
        .chain(cfg.upstream_groups.values().filter_map(|g| g.proxy.as_deref()))
        .chain(cfg.lookup_providers.values().filter_map(|p| p.proxy.as_deref()))
        .chain(cfg.lookup_providers.values().filter_map(|p| {
            p.config
                .get("servers")?
                .as_array()?
                .iter()
                .find_map(|s| s.get("proxy")?.as_str())
        }))
        .next();
    if let Some(proxy) = referenced {
        return Some(format!("proxy {proxy:?}"));
    }
    cfg.lookup_providers.iter().find_map(|(id, p)| {
        Some(format!(
            "lookup provider {id:?}'s DNS group {:?}",
            p.dns_group.as_ref()?
        ))
    })
}

/// [`route_need`] for the model, each need: what every edge would need `proxy_routes` for (the
/// proxies they route through, and the sync providers' explicit DNS groups).
pub fn model_route_needs(model: &Model) -> Vec<String> {
    let proxies = edge_proxies(model).into_iter().map(|p| format!("proxy {p:?}"));
    let groups = sync_providers(model).into_iter().filter_map(|id| {
        let g = edge_dns_group(model.lookup_providers.get(&id)?)?;
        Some(format!("lookup provider {id:?}'s DNS group {g:?}"))
    });
    proxies.chain(groups).collect()
}

/// A proxy as an edge reaches it (#66): its credentials as `${secret:name}` references (a
/// plain username as itself), resolved against the edge's sealed envelope; an HTTPS proxy's
/// trust store as its certificates.
fn edge_proxy(model: &Model, p: &crate::config::model::ProxyDef) -> picket_api::edge_config::Proxy {
    use crate::config::model::{ProxyAuth, ProxyProtocol};
    use picket_api::edge_config::ProxyProtocol as Wire;
    let reference = |name: &str| format!("{}{name}}}", picket_lookup::secrets::SECRET_PREFIX);
    let (username, username_secret, password) = match &p.authentication {
        None => (None, None, None),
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
    let trust = crate::config::trust::roots_of(model, p.trust_store.as_deref());
    picket_api::edge_config::Proxy {
        protocol: match p.protocol {
            ProxyProtocol::Socks5 => Wire::Socks5,
            ProxyProtocol::Http => Wire::Http,
            ProxyProtocol::Https => Wire::Https,
        },
        address: p.address,
        tls_server_name: p.tls_server_name.clone(),
        trust_store: trust.pem,
        mozilla_roots: trust.mozilla_roots,
        username,
        username_secret,
        password,
    }
}

/// The bundles every edge's config object names heads for (the profiles' allow and block
/// bundles and the scope bundles their `before_answer` attachments and those providers name; never trial
/// or warn bundles). Every edge renders every profile, so the set is the same for each edge; the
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
    bundles.retain(|b| {
        model
            .bundles
            .get(b)
            .is_some_and(|d| d.purpose != crate::config::model::BundlePurpose::Reference)
    });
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
            platform: edge.platform,
        },
        default_profile: settings.default_profile.clone(),
        lanca_root: state.lanca_root.clone(),
        ..EdgeConfig::default()
    };

    // Listeners assigned to this edge, by id.
    for l in model
        .listeners
        .values()
        .filter(|l| l.edges.iter().any(|e| e == edge_id))
    {
        let mut ips = l.ips.clone();
        if ips.is_empty()
            && let Ok(sa) = l.bind.parse::<SocketAddr>()
            && !picket_api::is_unspecified(sa.ip())
        {
            ips.push(sa.ip()); // filled from a specific bind (api.md §4)
        }
        cfg.listeners.push(Listener {
            id: l.id.clone(),
            proto: l.proto,
            bind: l.bind.clone(),
            interfaces: l.interfaces.clone(),
            tls: l.tls.clone(),
            api: l.api,
            ips,
            limits: l.limits.clone(),
        });
    }

    // Clients in list order.
    for c in &model.clients {
        cfg.clients.push(picket_api::edge_config::Client {
            name: c.name.clone(),
            macs: c.macs.clone(),
            source_ips: c.source_ips.clone(),
            profile: c.profile.clone(),
            tags: c.tags.clone(),
        });
    }

    // Profiles: the edge's fields only (trial bundles and alert settings stay on core).
    let groups = edge_groups(model);
    let mut zones: BTreeSet<String> = BTreeSet::new();
    let mut bundles: BTreeSet<String> = BTreeSet::new();
    let mut sync: BTreeSet<String> = BTreeSet::new();
    for (id, p) in &model.profiles {
        let mut ep = p.edge.clone();
        // The networks' ranges and MACs and the client entries' names (decision record 0220).
        ep.admitted_sources = crate::config::networks::admitted_sources(model, p);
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
            // Edges get only the proxies of what they run (#66).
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
            let trust = crate::config::trust::roots_of(model, lp.trust_store.as_deref());
            cfg.lookup_providers.insert(
                pid.clone(),
                LookupProviderConfig {
                    module: lp.module.clone(),
                    // A shared upstream group in the config goes as its members (#11): the edge
                    // never resolves a reference, and restarts without core. Validation refuses
                    // a group that can't be resolved, so the fallback only keeps an invalid
                    // stored config from stopping the render.
                    config: crate::config::shared::runtime_lookup_config(model, lp)
                        .unwrap_or_else(|_| lp.config.clone()),
                    cache_generation: lp.cache_generation.clone(),
                    // The provider's trust store as its certificates and flag (#73): an edge
                    // restarts without core, and a rotation is a new config.
                    trust_store: trust.pem,
                    mozilla_roots: trust.mozilla_roots,
                    proxy: crate::config::shared::provider_proxy(lp).map(str::to_owned),
                    dns_group: edge_dns_group(lp),
                    settings: lp.settings.clone(),
                },
            );
            // The route its calls go through (#66): an HTTP provider's own proxy, a `dns`
            // provider's servers' group's. The edge dials them through it.
            if let Some(p) =
                crate::config::shared::provider_route(model, lp).and_then(|p| model.proxies.get(p))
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
    // Bundle heads: allow, block and scope bundles only; warn bundles never reach an edge.
    let mut missing_heads = Vec::new();
    let mut heads = BTreeMap::new();
    for b in &bundles {
        let Some(def) = model.bundles.get(b) else { continue };
        if def.purpose == crate::config::model::BundlePurpose::Reference {
            continue;
        }
        match state.bundle_heads.get(b) {
            Some(h) => {
                heads.insert(b.clone(), h.clone());
            }
            None => missing_heads.push(b.clone()),
        }
    }

    let s = &edge.settings;
    cfg.cache = s.cache;
    // The firewall's networks as their address ranges (decision record 0220).
    cfg.firewall = picket_api::edge_config::FirewallConfig {
        interfaces: s.firewall.interfaces.clone(),
        always_reachable: crate::config::networks::expand_addresses(model, &s.firewall.always_reachable),
        exempt_sources: crate::config::networks::expand_addresses(model, &s.firewall.exempt_sources),
        ack_wait_ms: s.firewall.ack_wait_ms,
    };
    cfg.unifi = s.unifi.clone();
    cfg.logging = s.logging;
    // The edge's spool keeps records for the log retention window (storage.md §4), rounded up
    // to whole hours so it never drops a record core would still accept.
    cfg.logging.retention_h = u32::try_from(settings.retention.query_logs.as_secs().div_ceil(3600))
        .unwrap_or(72)
        .max(1);
    cfg.limits = s.limits;
    cfg.memory = MemoryConfig {
        bundle_budget_mib: s.bundle_budget_mib,
        overlay_budget_mib: s.overlay_budget(edge.platform),
    };
    // Saves refuse credentials written into a provider config instead of a `${secret:…}`
    // reference; should one be there anyway, it never leaves core in a config (README §2
    // Secrets), so what is served and what is stored are the same bytes.
    for p in cfg.lookup_providers.values_mut() {
        p.config = crate::config::credentials::mask(&p.config);
    }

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

/// Keeps `config` and `targets` (a config held while a bundle new to the edge doesn't fit its
/// budget; bundles.md §2 Budget) with this state's secrets, release offer and requests: a held
/// config holds neither a rotation nor a request back (#154).
pub fn keep(
    model: &Model,
    edge_id: &str,
    config: EdgeConfig,
    targets: Targets,
    state: &EdgeState,
) -> Result<Rendered, RenderError> {
    let edge = model
        .edges
        .get(edge_id)
        .ok_or_else(|| RenderError::UnknownEdge(edge_id.into()))?;
    finish(edge, config, targets, state)
}

/// The manifest for `cfg` and `targets`: the secrets `cfg` references, the release offer and
/// the requests that apply to `cfg`, with those that stopped applying retired.
fn finish(
    edge: &EdgeDef,
    cfg: EdgeConfig,
    targets: Targets,
    state: &EdgeState,
) -> Result<Rendered, RenderError> {
    // An edge that doesn't run routes would ignore them (#66): connect directly, or resolve
    // through its default group. A config it can't run as meant is held back, a held one too.
    if let Some(needs) = route_need(&cfg)
        && !supports_feature(
            state.features.as_deref(),
            picket_api::session::feature::PROXY_ROUTES,
        )
    {
        return Err(RenderError::MissingFeature {
            edge: edge.id.clone(),
            feature: picket_api::session::feature::PROXY_ROUTES,
            needs,
        });
    }
    let mut missing_secrets = Vec::new();
    let mut unavailable_secrets = Vec::new();
    let mut secrets = BTreeMap::new();
    // The proxies' credentials go in the same envelope as the providers' (#66).
    let names: BTreeSet<String> = cfg
        .lookup_providers
        .values()
        .flat_map(|p| crate::config::model::secret_refs_in(&p.config))
        .chain(
            cfg.proxies
                .values()
                .flat_map(|p| p.secret_refs().map(str::to_owned).collect::<Vec<_>>()),
        )
        .collect();
    for n in names {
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
    let (release, install_now) = release_offer(edge, state);
    // An install request for a release core no longer offers (core was updated since, or offers
    // none) can't be applied: retired. Not while only the edge's architecture is unknown (it
    // hasn't said hello since core started): the offer comes back with it.
    let not_offered = |req: &InstallRequest| match (state.release.as_ref(), &release) {
        (None, _) => true,
        (Some(rel), _) if rel.version != req.version => true,
        (Some(_), Some(offer)) => req.blake3 != offer.blake3,
        (Some(_), None) => false,
    };
    if let Some(req) = &state.requests.install_now
        && install_now.is_none()
        && not_offered(req)
    {
        retire.push(Retire {
            kind: super::requests::kind::INSTALL_NOW,
            provider: String::new(),
            request_id: req.id.clone(),
            reason: retired::RELEASE_NOT_OFFERED,
        });
    }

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
        },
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
    let Some(rel) = state.release.as_ref() else {
        return (None, None);
    };
    let Some(blake3) = state
        .running
        .arch
        .as_deref()
        .and_then(|arch| rel.tarballs.get(arch))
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
    use picket_api::edge_config::{FwInterface, FwMode, ListenerProto, LookupAttachment, Platform, Redirect};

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
        m.profiles.insert("adults".into(), adults);
        let mut kids = ProfileDef {
            id: "kids".into(),
            name: "Kids".into(),
            ..Default::default()
        };
        kids.edge.block = vec!["block-common".into(), "adult".into()];
        m.profiles.insert("kids".into(), kids);
        m.settings.default_profile = Some("kids".into());
        m.clients.push(ClientDef {
            name: "office-pc".into(),
            position: Some(0),
            macs: vec!["aa:bb:cc:dd:ee:01".into()],
            profile: Some("adults".into()),
            ..Default::default()
        });
        m.clients.push(ClientDef {
            name: "kids-net".into(),
            position: Some(1),
            source_ips: vec!["192.168.1.128/25".into()],
            profile: Some("kids".into()),
            ..Default::default()
        });
        let mut edge = EdgeDef {
            id: "e-01".into(),
            name: "ucg".into(),
            key: "SHA256:x".into(),
            platform: Platform::Unifi,
            ..Default::default()
        };
        edge.settings.firewall.interfaces = vec![FwInterface {
            name: "br0".into(),
            mode: FwMode::Enforce,
        }];
        edge.settings.unifi.redirect = Some(Redirect {
            interfaces: vec!["br0".into()],
            ipv6: true,
        });
        m.edges.insert("e-01".into(), edge);
        m.edges.insert(
            "e-02".into(),
            EdgeDef {
                id: "e-02".into(),
                name: "deb".into(),
                key: "SHA256:y".into(),
                platform: Platform::Debian,
                ..Default::default()
            },
        );
        m.listeners.insert(
            "lan-dns".into(),
            ListenerDef {
                id: "lan-dns".into(),
                name: "dns".into(),
                proto: ListenerProto::Dns,
                bind: "[::]:5335".into(),
                interfaces: vec!["br0".into()],
                edges: vec!["e-01".into()],
                ..Default::default()
            },
        );
        m.listeners.insert(
            "lan-doh".into(),
            ListenerDef {
                id: "lan-doh".into(),
                name: "doh".into(),
                proto: ListenerProto::Doh,
                bind: "192.168.1.1:9853".into(),
                tls: Some(picket_api::edge_config::ListenerTls {
                    managed: Some("dns.home.arpa".into()),
                    ..Default::default()
                }),
                api: true,
                edges: vec!["e-01".into()],
                ..Default::default()
            },
        );
        m.listeners.insert(
            "other".into(),
            ListenerDef {
                id: "other".into(),
                name: "o".into(),
                proto: ListenerProto::Dns,
                bind: "10.0.0.1:53".into(),
                edges: vec!["e-02".into()],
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
        let mut s = EdgeState {
            features: Some(vec![picket_api::session::feature::PROXY_ROUTES.to_owned()]),
            ..EdgeState::default()
        };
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
            tarballs: [("aarch64".to_string(), "ab".repeat(32))].into(),
        });
        s.running = EdgeRunning {
            version: Some("1.3.0".into()),
            arch: Some("aarch64".into()),
        };
        s.lanca_root = Some(format!("SHA256:{}", "ab".repeat(32)));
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
        // A change in a core-only field (trial bundles) changes nothing.
        let mut m2 = m.clone();
        m2.profiles.get_mut("adults").unwrap().trial_bundles.clear();
        m2.profiles
            .get_mut("adults")
            .unwrap()
            .traffic_alerts
            .feed_categories = vec![];
        assert_eq!(render(&m2, "e-01", &s).unwrap().config_id, a.config_id);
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

    /// #66: a routed group and a proxied lookup provider take their proxies to the edge with
    /// credential references only (the values go in the sealed envelope), an HTTPS proxy's trust
    /// store as its certificates; a proxy nothing on the edge uses stays on core; a provider
    /// with its own proxy takes no DNS group, and a direct one that inherits its DNS group gets
    /// the default profile's.
    #[test]
    fn edges_get_the_proxies_they_run_with_credential_references() {
        use crate::config::model::{ProxyAuth, ProxyDef, ProxyProtocol, ReachableFrom};
        let mut m = model();
        let proxy = |id: &str, protocol, authentication| ProxyDef {
            id: id.into(),
            name: id.into(),
            protocol,
            tls_server_name: None,
            address: "192.0.2.10:3128".parse().unwrap(),
            authentication,
            trust_store: None,
            reachable_from: ReachableFrom::default(),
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
            "api".into(),
            proxy(
                "api",
                ProxyProtocol::Https,
                Some(ProxyAuth::SecretUsername {
                    username_secret: "api_user".into(),
                    password_secret: "api_pw".into(),
                }),
            ),
        );
        m.proxies
            .insert("unused".into(), proxy("unused", ProxyProtocol::Http, None));
        let group = m.profiles["adults"].edge.upstream_group.clone();
        m.upstream_groups.get_mut(&group).unwrap().proxy = Some("grp".into());
        m.lookup_providers.get_mut("am-rt").unwrap().proxy = Some("api".into());
        let mut s = state();
        for (n, v) in [("proxy_pw", "pw-1"), ("api_user", "user-1"), ("api_pw", "pw-2")] {
            s.secrets.insert(n.into(), value(v, &format!("r-{n}")));
        }
        let r = render(&m, "e-01", &s).unwrap();
        let c = &r.config;
        assert_eq!(c.upstream_groups[&group].proxy.as_deref(), Some("grp"));
        assert_eq!(c.proxies.keys().collect::<Vec<_>>(), ["api", "grp"]);
        assert_eq!(c.proxies["grp"].username.as_deref(), Some("edge"));
        assert_eq!(c.proxies["grp"].username_secret, None);
        assert_eq!(c.proxies["grp"].password.as_deref(), Some("${secret:proxy_pw}"));
        assert_eq!(c.proxies["api"].username, None);
        assert_eq!(
            c.proxies["api"].username_secret.as_deref(),
            Some("${secret:api_user}")
        );
        let lp = &c.lookup_providers["am-rt"];
        assert_eq!(lp.proxy.as_deref(), Some("api"));
        assert_eq!(lp.dns_group, None, "its proxy resolves its names");
        // The values travel in the envelope, never in the config.
        for n in ["proxy_pw", "api_user", "api_pw"] {
            assert!(r.secrets.contains_key(n), "{n}");
        }
        let bytes = String::from_utf8(r.config_bytes.clone()).unwrap();
        for v in ["pw-1", "user-1", "pw-2"] {
            assert!(!bytes.contains(v), "{v}");
        }
        // With its own proxy, its own DNS group is unused: it stays on core.
        m.lookup_providers.get_mut("am-rt").unwrap().dns_group = Some("quad9".into());
        let r = render(&m, "e-01", &s).unwrap();
        assert_eq!(r.config.lookup_providers["am-rt"].dns_group, None);
        assert!(!r.config.upstream_groups.contains_key("quad9"));
        // Direct: its own DNS group goes to the edge, and so does that group.
        m.lookup_providers.get_mut("am-rt").unwrap().proxy = None;
        let r = render(&m, "e-01", &s).unwrap();
        assert_eq!(
            r.config.lookup_providers["am-rt"].dns_group.as_deref(),
            Some("quad9")
        );
        assert!(r.config.upstream_groups.contains_key("quad9"));
        // Without one, it inherits: the edge's default (the default profile's group), as every
        // release resolves its names.
        m.lookup_providers.get_mut("am-rt").unwrap().dns_group = None;
        let r = render(&m, "e-01", &s).unwrap();
        assert_eq!(r.config.lookup_providers["am-rt"].dns_group, None);
    }

    /// #66: what an edge needs `proxy_routes` for. A proxy, or a provider's explicit DNS group
    /// even of a direct group with no proxy anywhere: an older release would resolve through its
    /// default group. A provider that inherits, or a config with no route, renders for it. A held
    /// config is checked the same way.
    #[test]
    fn an_explicit_dns_group_needs_an_edge_that_runs_routes() {
        let mut m = model();
        let old = EdgeState {
            features: None,
            ..state()
        };
        assert!(m.proxies.is_empty());
        let legacy = render(&m, "e-01", &old).unwrap();
        assert_eq!(
            route_need(&legacy.config),
            None,
            "inherited and direct: every release"
        );
        m.lookup_providers.get_mut("am-rt").unwrap().dns_group = Some("quad9".into());
        assert_eq!(
            model_route_needs(&m),
            ["lookup provider \"am-rt\"'s DNS group \"quad9\""]
        );
        let err = render(&m, "e-01", &old).unwrap_err();
        assert!(
            matches!(&err, RenderError::MissingFeature { needs, .. } if needs.contains("quad9")),
            "{err}"
        );
        let routed = render(&m, "e-01", &state()).unwrap();
        assert_eq!(
            routed.config.lookup_providers["am-rt"].dns_group.as_deref(),
            Some("quad9")
        );
        // A held config the edge can't run is held back too.
        let err = keep(&m, "e-01", routed.config.clone(), Targets::default(), &old).unwrap_err();
        assert!(matches!(err, RenderError::MissingFeature { .. }), "{err}");
    }

    /// #66: a `dns` provider's route is its servers' group's. A `proxy` or `dns_group` it kept
    /// (from before validation refused them) routes nothing: neither the group nor the proxy, nor
    /// its credentials, goes to the edge.
    #[test]
    fn a_dns_providers_kept_http_routes_are_ignored() {
        use crate::config::model::{ProxyAuth, ProxyDef, ProxyProtocol, ReachableFrom};
        let mut m = model();
        m.proxies.insert(
            "stale".into(),
            ProxyDef {
                id: "stale".into(),
                name: "stale".into(),
                protocol: ProxyProtocol::Http,
                tls_server_name: None,
                address: "192.0.2.10:3128".parse().unwrap(),
                authentication: Some(ProxyAuth::PlainUsername {
                    username: "u".into(),
                    password_secret: "stale_pw".into(),
                }),
                trust_store: None,
                reachable_from: ReachableFrom::default(),
            },
        );
        m.upstream_groups.get_mut("quad9").unwrap().proxy = Some("stale".into());
        let dns = m.lookup_providers.get_mut("am-rt").unwrap();
        dns.module = picket_lookup::modules::dns::ID.into();
        dns.config = serde_json::json!({"servers": [{"ip": "192.0.2.53", "transport": "dot", "tls_host": "dns.example"}]});
        dns.proxy = Some("stale".into());
        dns.dns_group = Some("quad9".into());
        let mut s = state();
        s.secrets.insert("stale_pw".into(), value("unused", "r-stale"));
        let r = render(&m, "e-01", &s).unwrap();
        let lp = &r.config.lookup_providers["am-rt"];
        assert_eq!((lp.proxy.as_deref(), lp.dns_group.as_deref()), (None, None));
        assert!(
            r.config.proxies.is_empty(),
            "{:?}",
            r.config.proxies.keys().collect::<Vec<_>>()
        );
        assert!(!r.config.upstream_groups.contains_key("quad9"));
        assert!(
            !r.secrets.contains_key("stale_pw"),
            "an unused credential isn't sent"
        );
        assert!(edge_proxies(&m).is_empty() && model_route_needs(&m).is_empty());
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
    fn contents() {
        let r = render(&model(), "e-01", &state()).unwrap();
        let c = &r.config;
        assert_eq!(c.edge.id, "e-01");
        assert_eq!(c.default_profile.as_deref(), Some("kids"));
        // The LAN CA's current root, for the edge's managed certificates (core.md §11).
        assert_eq!(c.lanca_root, state().lanca_root);
        assert_eq!(
            c.listeners.iter().map(|l| l.id.as_str()).collect::<Vec<_>>(),
            vec!["lan-dns", "lan-doh"]
        );
        // ips filled from a specific bind only.
        assert_eq!(
            c.listeners[1].ips,
            vec!["192.168.1.1".parse::<std::net::IpAddr>().unwrap()]
        );
        assert!(c.listeners[0].ips.is_empty());
        assert_eq!(
            c.clients.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(),
            vec!["office-pc", "kids-net"]
        );
        // Bundles: allow, block, scope; never trial, warn or unreferenced ones.
        let b: Vec<&str> = r.manifest.bundles.keys().map(String::as_str).collect();
        assert_eq!(b, vec!["adult", "allow-common", "block-common", "lookup-exclude"]);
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
        // The other edge: its own listener; Debian overlay default 4 MiB; no release (no arch).
        let mut s2 = state();
        s2.running = EdgeRunning::default();
        let r2 = render(&model(), "e-02", &s2).unwrap();
        assert_eq!(r2.config.listeners.len(), 1);
        assert_eq!(r2.config.memory.overlay_budget_mib, 4);
        assert!(r2.manifest.release.is_none());
        assert!(render(&model(), "nope", &s2).is_err());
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
        let am_retries = m.lookup_providers["am-rt"].settings.retries;
        m.profiles.get_mut("adults").unwrap().edge.query_log = QueryLog::None;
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
                retries: am_retries,
            }),
            "an async attachment's types, attached security providers alerting, a sync one with \
             retries"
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
                answers: true,
                ..ProfileChecks::default()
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
        m.settings.retention.query_logs = picket_api::DurationStr::minutes(90);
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
        m.settings.retention.query_logs = picket_api::DurationStr::secs(366 * 86_400);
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
