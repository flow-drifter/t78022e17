//! Shared configuration references (#11, decision record 0220): consumers that name a shared
//! upstream group instead of carrying their own copy of DNS endpoints, and the self-contained
//! form each one runs with.
//!
//! The model keeps the references as the admin wrote them (`resolver: {"group": "quad9"}`, a
//! `dns` lookup provider's `servers: {"group": "filtering"}`, `crosscheck.group`). What runs is
//! resolved here, on core, from the whole model, by pure functions that validation, the edge
//! renderer, core's lookup clients and the published snapshot ([`Refs`]) share:
//!
//! - **Core's resolver** ([`core_resolver`]): the group's members, all DoT or DoH, become
//!   core's resolver for feed, SQS and lookup-provider hostnames. The group's strategy picks the
//!   order (`failover`: the group's order; `fastest`: the fastest member first); `optimistic`
//!   doesn't apply (core serves no clients). A group that is gone or holds a plain member
//!   resolves to no member at all, so the HTTP client refuses to build: core never falls back to
//!   the host's resolver behind the admin's back.
//! - **`dns` lookup verdict queries** ([`runtime_lookup_config`]): the group's members, in the
//!   group's order, each with its own protocol, TLS name, path and trust store, replace the
//!   reference in the provider's config. The module keeps its own query construction, ordered
//!   failover, 30 s skip and deadlines; the group's strategy and `optimistic` don't apply. Edges
//!   receive the expanded list (they never resolve references, and restart without core), with
//!   each server's upstream id and the group id kept for #14's route identity.
//! - **The cross-check** ([`crosscheck`]): the group's members, all DoT or DoH, asked in the
//!   group's order. Its independence is checked against the upstreams that forward queries
//!   ([`forwarding_upstreams`]), not against every upstream defined, so a checker kept in the
//!   shared registry doesn't conflict with itself.
//! - **The DNSSEC audit** ([`dnssec`], #72): `dnssec.group`'s members, all DoT or DoH, asked in
//!   the group's order for chain and fallback queries. No independence rule: those queries carry
//!   DO=1 and CD=1 and core validates against the root trust anchor, so who returns the data
//!   can't change a verdict. The cross-check and the audit share one client
//!   (`dnssec::group`).
//!
//! A group's route (#66, [`group_route`]) goes with it to every consumer core runs: core's
//! resolver dials its members through the proxy, and the cross-check's, the audit's and a `dns`
//! provider's servers carry the proxy id (`DnsServer::proxy`), which `CoreDns` and the edges
//! dial through. The route names the proxy's definition and its credentials' revisions, so an
//! edit or a rotation rebuilds the clients built for it.
//!
//! An upstream's trust store is resolved here too: consumers receive its certificates, not the
//! reference, so an edit of the store's certificates is an edit of the upstream for each of them.
//!
//! An edit to an upstream, a group or a trust store is therefore an edit to every consumer's
//! effective configuration: the published snapshot changes (core's HTTP clients rebuild, the cross-check
//! sees new members), the rendered edge configs change (edges re-activate), and core's lookup
//! clients see a new config (their per-provider state starts over, as for a direct edit).

use std::collections::{BTreeMap, BTreeSet};

use picket_api::edge_config::{GroupStrategy, UpstreamProtocol};
use picket_lookup::DnsServer;
use serde_json::{Value, json};

use super::model::{LookupProviderDef, Model, UpstreamDef};
use crate::settings::{EncryptedProtocol, Resolver, ResolverGroup, ResolverUpstream};
use picket_download::client::resolver::MemberOrder;

/// The most members a group may have to serve as core's resolver or the cross-check: each member
/// is tried in turn before a lookup fails, so this bounds the time one name can take (README §2
/// Bounded). The `dns` lookup module has the same bound for its servers.
pub const MAX_CORE_GROUP_MEMBERS: usize = picket_lookup_dns::config::MAX_SERVERS;

/// The DoH path when an upstream sets none.
const DEFAULT_DOH_PATH: &str = "/dns-query";

/// The upstreams of `group`, in its order (members that don't exist are left out; validation
/// names them). `None` when the group doesn't exist.
pub fn group_members<'a>(m: &'a Model, group: &str) -> Option<Vec<&'a UpstreamDef>> {
    let g = m.upstream_groups.get(group)?;
    Some(g.upstreams.iter().filter_map(|u| m.upstreams.get(u)).collect())
}

/// Every upstream of `group`, in its order; `None` when the group doesn't exist or names one that
/// doesn't: core's resolver and the cross-check run only a group that resolves in full (a partly
/// resolved one fails closed, as `runtime_lookup_config` does).
fn complete_members<'a>(m: &'a Model, group: &str) -> Option<Vec<&'a UpstreamDef>> {
    let g = m.upstream_groups.get(group)?;
    g.upstreams.iter().map(|u| m.upstreams.get(u)).collect()
}

/// An encrypted upstream as one of core's resolver's members, its trust store resolved to its
/// certificates and flag (`config::trust::roots_of`); `None` for a plain one.
pub fn resolver_upstream(m: &Model, u: &UpstreamDef) -> Option<ResolverUpstream> {
    let protocol = match u.protocol {
        UpstreamProtocol::Dot => EncryptedProtocol::Dot,
        UpstreamProtocol::Doh => EncryptedProtocol::Doh,
        UpstreamProtocol::Udp | UpstreamProtocol::Tcp => return None,
    };
    let trust = super::trust::roots_of(m, u.trust_store.as_deref());
    Some(ResolverUpstream {
        id: u.id.clone(),
        protocol,
        ip: u.ip,
        port: u.port,
        tls_host: u.tls_host.clone().unwrap_or_default(),
        path: match protocol {
            EncryptedProtocol::Doh => Some(u.path.clone().unwrap_or_else(|| DEFAULT_DOH_PATH.into())),
            EncryptedProtocol::Dot => None,
        },
        trust_store: trust.pem,
        mozilla_roots: trust.mozilla_roots,
    })
}

/// Core's resolver as it runs (module docs): `None` for the host's.
pub fn core_resolver(m: &Model) -> Option<ResolverGroup> {
    let Resolver::Group(r) = &m.settings.resolver else {
        return None;
    };
    Some(resolver_group(m, &r.group))
}

/// Upstream group `id` as core resolves names through it (core's resolver, or a lookup
/// provider's `dns_group`, #66): its members, all DoT or DoH, in its order, and its route. A
/// group that is gone, too large or holds a plain member has no member, so no client builds and
/// nothing falls back to the host's resolver.
pub fn resolver_group(m: &Model, id: &str) -> ResolverGroup {
    let (order, members) = match (m.upstream_groups.get(id), complete_members(m, id)) {
        (Some(g), Some(members)) => {
            let resolved: Option<Vec<ResolverUpstream>> =
                members.into_iter().map(|u| resolver_upstream(m, u)).collect();
            let order = match g.strategy {
                GroupStrategy::Fastest => MemberOrder::Fastest,
                GroupStrategy::Failover => MemberOrder::Failover,
            };
            (order, resolved.unwrap_or_default())
        }
        // Gone: no member, so no client builds (no silent fall back to the host's resolver).
        _ => (MemberOrder::Failover, vec![]),
    };
    let members = if members.len() > MAX_CORE_GROUP_MEMBERS {
        vec![]
    } else {
        members
    };
    ResolverGroup {
        route: group_route(m, id),
        id: id.to_owned(),
        order,
        members,
    }
}

/// A lookup provider's own proxy for its HTTP requests (#66): an HTTP module's only. A `dns`
/// provider's queries follow its servers' group's route.
pub fn provider_proxy(p: &LookupProviderDef) -> Option<&str> {
    (p.module != picket_lookup_dns::ID)
        .then_some(p.proxy.as_deref())
        .flatten()
}

/// The upstream group an HTTP provider's host names resolve through, when it chose one (#66):
/// its `dns_group` while it connects directly. A provider with its own proxy has the proxy
/// resolve them, and a `dns` provider asks its servers' group: neither uses a `dns_group`.
pub fn provider_dns_group(p: &LookupProviderDef) -> Option<&str> {
    if provider_proxy(p).is_some() || p.module == picket_lookup_dns::ID {
        return None;
    }
    p.dns_group.as_deref()
}

/// A proxy as core dials it (#66): its definition, and its trust store as certificates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyRef {
    pub def: super::model::ProxyDef,
    pub trust: super::trust::Roots,
    /// Which endpoint this is, as core reaches it: kept while publications carry the proxy with
    /// the same connection (address, protocol, TLS name, authentication, trust) and the same
    /// reach from core, new otherwise, including when the proxy is deleted and made again. What
    /// a connection found counts for its epoch alone (`routes`). Opaque: compared for equality.
    pub epoch: u64,
}

/// The next [`ProxyRef::epoch`] handed out (0: none, never current).
static NEXT_PROXY_EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

impl ProxyRef {
    /// Whether `self` is the endpoint `def` with `trust` as core reaches it: only the name and
    /// the edges that reach it may differ.
    pub fn same_endpoint_as(&self, def: &super::model::ProxyDef, trust: &super::trust::Roots) -> bool {
        let mut mine = self.def.clone();
        mine.name.clone_from(&def.name);
        mine.reachable_from.edges.clone_from(&def.reachable_from.edges);
        mine == *def && self.trust == *trust
    }
}

/// Group `group`'s route as core's clients take it (#66): the proxy, and what it is (its
/// definition, trust and the revisions of its credentials), so a client built for another
/// definition or credential is rebuilt. The dialer is attached where core's clients are built
/// (`ConfigStore::core_resolver`); without one every connection fails.
pub fn group_route(m: &Model, group: &str) -> Option<picket_download::client::resolver::GroupRoute> {
    let proxy = m.upstream_groups.get(group)?.proxy.clone()?;
    let definition = match m.proxies.get(&proxy) {
        None => "missing".to_owned(),
        Some(p) => {
            let trust = super::trust::roots_of(m, p.trust_store.as_deref());
            let revisions: BTreeMap<&str, Option<&str>> = p
                .authentication
                .iter()
                .flat_map(|a| a.secret_fields())
                .map(|(_, n)| (n.as_str(), m.secrets.get(n).map(|s| s.revision.as_str())))
                .collect();
            json!({
                "protocol": p.protocol,
                "address": p.address.to_string(),
                "tls_server_name": p.tls_server_name,
                "authentication": p.authentication,
                "trust": trust.pem,
                "mozilla_roots": trust.mozilla_roots,
                "credentials": revisions,
            })
            .to_string()
        }
    };
    Some(picket_download::client::resolver::GroupRoute {
        proxy,
        definition,
        dialer: None,
    })
}

/// An upstream as a server, reached through `proxy` when its group has a route (#66).
pub fn dns_server_via(m: &Model, u: &UpstreamDef, proxy: Option<&str>) -> DnsServer {
    let encrypted = u.protocol.is_encrypted();
    let trust = if encrypted {
        super::trust::roots_of(m, u.trust_store.as_deref())
    } else {
        super::trust::Roots::default()
    };
    DnsServer {
        transport: u.protocol,
        ip: u.ip,
        port: u.port,
        tls_host: if encrypted { u.tls_host.clone() } else { None },
        trust_store: trust.pem,
        mozilla_roots: trust.mozilla_roots,
        path: (u.protocol == UpstreamProtocol::Doh)
            .then(|| u.path.clone().unwrap_or_else(|| DEFAULT_DOH_PATH.into())),
        proxy: proxy.filter(|_| encrypted).map(str::to_owned),
    }
}

/// One member of a group core asks itself (the cross-check's, the DNSSEC audit's).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoreMember {
    /// The upstream's id.
    pub upstream: String,
    pub operator: String,
    pub server: DnsServer,
    pub identity: Identity,
}

impl CoreMember {
    /// The route its queries take: its group's proxy (#66), or `direct`.
    pub fn route(&self) -> &str {
        self.server.proxy.as_deref().unwrap_or("direct")
    }
}

/// A group core asks itself, as it runs (module docs: the cross-check, the DNSSEC audit).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoreGroup {
    pub id: String,
    /// In the group's order; empty when the group is gone, too large or holds a plain member
    /// (nothing is asked then).
    pub members: Vec<CoreMember>,
}

/// Group `id` as core asks it (module docs): every member DoT or DoH, at most
/// [`MAX_CORE_GROUP_MEMBERS`]; otherwise no member at all, so nothing is asked and nothing falls
/// back to another path.
pub fn core_group(m: &Model, id: &str) -> CoreGroup {
    let proxy = m.upstream_groups.get(id).and_then(|g| g.proxy.as_deref());
    let members: Option<Vec<CoreMember>> = complete_members(m, id).and_then(|ms| {
        ms.into_iter()
            .map(|u| {
                u.protocol.is_encrypted().then(|| CoreMember {
                    upstream: u.id.clone(),
                    operator: u.operator.clone().unwrap_or_default(),
                    server: dns_server_via(m, u, proxy),
                    identity: Identity::of(u),
                })
            })
            .collect()
    });
    let members = members
        .filter(|ms| ms.len() <= MAX_CORE_GROUP_MEMBERS)
        .unwrap_or_default();
    CoreGroup {
        id: id.to_string(),
        members,
    }
}

/// The cross-check's group (module docs): `None` when none is set.
pub fn crosscheck(m: &Model) -> Option<CoreGroup> {
    let id = m.settings.crosscheck.group.as_deref()?;
    Some(core_group(m, id))
}

/// The DNSSEC audit's group (`dnssec.group`, #72): chain and fallback queries go to its members.
pub fn dnssec(m: &Model) -> CoreGroup {
    core_group(m, &m.settings.dnssec.group)
}

/// The upstreams that forward queries, each with the groups it forwards for: the members of
/// every profile's group and of every group a profile's forward zones name (the answers the
/// cross-check judges come from these).
pub fn forwarding_upstreams(m: &Model) -> BTreeMap<String, BTreeSet<String>> {
    // The groups every edge's config carries for forwarding: the same set the renderer uses.
    // A lookup provider's `dns_group` resolves its names; it forwards no query.
    let groups = crate::edges::render::forwarding_groups(m);
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for g in &groups {
        if let Some(def) = m.upstream_groups.get(g) {
            for u in &def.upstreams {
                out.entry(u.clone()).or_default().insert(g.to_string());
            }
        }
    }
    out
}

/// The upstream group a `dns` lookup provider's config names in `servers`, if any.
pub fn lookup_group(p: &LookupProviderDef) -> Option<&str> {
    if p.module != picket_lookup_dns::ID {
        return None;
    }
    p.config.get("servers")?.get("group")?.as_str()
}

/// A lookup provider's config as it runs on core and on edges (module docs): a `dns`
/// provider's `servers: {"group": …}` replaced by the group's members. Other configs are
/// returned as they are. An error says why the reference can't be resolved (validation reports
/// it as a configuration error first).
pub fn runtime_lookup_config(m: &Model, p: &LookupProviderDef) -> Result<Value, String> {
    let Some(group) = lookup_group(p) else {
        return Ok(p.config.clone());
    };
    let members = group_members(m, group).ok_or_else(|| format!("upstream group {group:?} doesn't exist"))?;
    let def = m.upstream_groups.get(group);
    if members.is_empty() || def.is_some_and(|d| d.upstreams.len() != members.len()) {
        return Err(format!(
            "upstream group {group:?} has a member that doesn't exist, or none"
        ));
    }
    if members.len() > MAX_CORE_GROUP_MEMBERS {
        return Err(format!(
            "upstream group {group:?} has {} members; a dns lookup provider asks at most {MAX_CORE_GROUP_MEMBERS}",
            members.len()
        ));
    }
    let first = members[0].protocol;
    if members
        .iter()
        .any(|u| u.protocol.is_encrypted() != first.is_encrypted())
    {
        return Err(format!(
            "upstream group {group:?} mixes plain and encrypted upstreams"
        ));
    }
    let proxy = def.and_then(|d| d.proxy.as_deref());
    let servers: Vec<Value> = members
        .iter()
        .map(|u| {
            let s = dns_server_via(m, u, proxy);
            let mut v = json!({
                "upstream": u.id,
                "transport": u.protocol,
                "ip": s.ip,
                "port": s.port,
            });
            if let Some(h) = s.tls_host {
                v["tls_host"] = json!(h);
            }
            if let Some(p) = s.path {
                v["path"] = json!(p);
            }
            if let Some(t) = s.trust_store {
                v["trust_store"] = json!(t);
            }
            if s.mozilla_roots {
                v["mozilla_roots"] = json!(true);
            }
            // The group's route (#66): each side dials the member through it.
            if let Some(p) = s.proxy {
                v["proxy"] = json!(p);
            }
            v
        })
        .collect();
    let mut cfg = p.config.clone();
    if let Some(o) = cfg.as_object_mut() {
        o.insert("servers".into(), Value::Array(servers));
        // `transport` doesn't apply to a group (each member keeps its own protocol); the
        // provider's kind follows the members, so an encrypted group stays encrypted.
        o.insert("transport".into(), json!(first));
        o.insert("group".into(), json!(group));
    }
    Ok(cfg)
}

/// The addresses any upstream answers with when it blocks a name (each upstream's
/// `block_page_ips`, its preset's or its own): the cross-check treats an answer holding one like a
/// sinkhole answer, whoever gave it (core.md §8). Sorted, each once.
pub fn block_page_ips(m: &Model) -> Vec<std::net::IpAddr> {
    let set: std::collections::BTreeSet<std::net::IpAddr> = m
        .upstreams
        .values()
        .flat_map(|u| u.block_page_ips.iter().map(|ip| ip.to_canonical()))
        .collect();
    set.into_iter().collect()
}

/// What tells two upstreams apart for the cross-check's independence (core.md §8).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Identity {
    pub upstream: String,
    pub ip: std::net::IpAddr,
    pub operator: Option<String>,
    /// The registrable domain of its TLS name.
    pub domain: Option<String>,
}

impl Identity {
    pub fn of(u: &UpstreamDef) -> Self {
        Self {
            upstream: u.id.clone(),
            ip: crate::net::canonical_ip(u.ip),
            operator: u
                .operator
                .as_deref()
                .map(|o| o.trim().to_ascii_lowercase())
                .filter(|o| !o.is_empty()),
            domain: u.tls_host.as_deref().and_then(crate::psl::registrable_domain),
        }
    }

    /// The upstream that answered a record, as its edge logged it (`upstream.ip`, `tls_host`,
    /// `operator`): who answered as the edge's configuration held it, which may lag core's.
    pub fn logged(
        upstream: &str,
        ip: std::net::IpAddr,
        tls_host: Option<&str>,
        operator: Option<&str>,
    ) -> Self {
        Self {
            upstream: upstream.to_string(),
            ip: crate::net::canonical_ip(ip),
            operator: operator
                .map(|o| o.trim().to_ascii_lowercase())
                .filter(|o| !o.is_empty()),
            domain: tls_host.and_then(crate::psl::registrable_domain),
        }
    }

    /// The same upstream, or one run by the same operator, at the same IP or under the same
    /// registrable domain.
    pub fn shares(&self, other: &Identity) -> bool {
        self.upstream == other.upstream
            || self.ip == other.ip
            || (self.operator.is_some() && self.operator == other.operator)
            || (self.domain.is_some() && self.domain == other.domain)
    }
}

/// What the runtime reads of the shared references, published with each commit
/// ([`super::ConfigStore::refs`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Refs {
    pub core_resolver: Option<ResolverGroup>,
    pub crosscheck: Option<CoreGroup>,
    /// The DNSSEC audit's group (`dnssec.group`, #72). `None` until the references are read
    /// (`Refs::default()`): nothing is asked then.
    pub dnssec: Option<CoreGroup>,
    /// Every group's members, as the cross-check tells a record's group apart from its own
    /// members at query time (a record forwarded before an edit still names its old group).
    pub groups: BTreeMap<String, Vec<Identity>>,
    /// Every upstream as it is now, by id: a record's answering upstream is also judged as core
    /// holds it now (an edit since may have moved it to the checker's operator).
    pub upstreams: BTreeMap<String, Identity>,
    /// Every upstream's block page addresses ([`block_page_ips`]).
    pub block_page_ips: Vec<std::net::IpAddr>,
    /// Every proxy as core dials it (#66): what a routed connection reads when it opens.
    pub proxies: BTreeMap<String, ProxyRef>,
    /// The proxies that something core runs connects through now ([`proxies_in_use`]).
    pub proxies_in_use: BTreeSet<String>,
    /// Whether independent DNS checks are enabled and which group they name.
    pub crosscheck_enabled: bool,
    pub crosscheck_group: Option<String>,
    /// Current independence overlaps between `crosscheck_group` and forwarding upstreams when
    /// enabled; non-empty pauses independent checks until the overlap clears or checks are off.
    pub crosscheck_conflicts: Vec<super::validate::CrosscheckConflict>,
    /// Read from core.db. Until then (`Refs::default()`) core's resolver is a group with no
    /// member, which builds no client: nothing falls back to the host's resolver.
    pub loaded: bool,
}

impl Refs {
    /// Gives each proxy its epoch ([`ProxyRef::epoch`]) against `before`, the references
    /// published until now. Called on every publication, so a change that a later one undoes
    /// still ends the epoch. So does a time without a user ([`Refs::proxies_in_use`]).
    pub fn carry_epochs(&mut self, before: &Refs) {
        use std::sync::atomic::Ordering;
        for (id, p) in &mut self.proxies {
            let used_again = self.proxies_in_use.contains(id) && !before.proxies_in_use.contains(id);
            p.epoch = match before.proxies.get(id) {
                Some(b) if b.epoch != 0 && !used_again && b.same_endpoint_as(&p.def, &p.trust) => b.epoch,
                _ => NEXT_PROXY_EPOCH.fetch_add(1, Ordering::Relaxed),
            };
        }
    }

    /// True while independent DNS checks are enabled but paused by a provider overlap.
    pub fn crosscheck_paused(&self) -> bool {
        self.crosscheck_enabled && !self.crosscheck_conflicts.is_empty()
    }
}

/// The references of a model that holds at least the settings, upstreams, groups, profiles and
/// forward zones.
pub fn refs(m: &Model) -> Refs {
    let crosscheck_enabled = m.settings.crosscheck.enabled;
    let crosscheck_group = m.settings.crosscheck.group.clone();
    let crosscheck_conflicts = match (crosscheck_enabled, crosscheck_group.as_deref()) {
        (true, Some(g)) => super::validate::crosscheck_conflicts(m, g),
        _ => Vec::new(),
    };
    Refs {
        core_resolver: core_resolver(m),
        crosscheck: crosscheck(m),
        dnssec: Some(dnssec(m)),
        loaded: true,
        crosscheck_enabled,
        crosscheck_group,
        crosscheck_conflicts,
        upstreams: m
            .upstreams
            .values()
            .map(|u| (u.id.clone(), Identity::of(u)))
            .collect(),
        block_page_ips: block_page_ips(m),
        proxies: m
            .proxies
            .values()
            .map(|p| {
                let trust = super::trust::roots_of(m, p.trust_store.as_deref());
                (
                    p.id.clone(),
                    ProxyRef {
                        def: p.clone(),
                        trust,
                        // Given by `Refs::carry_epochs` when published.
                        epoch: 0,
                    },
                )
            })
            .collect(),
        // Read by `load_refs`.
        proxies_in_use: BTreeSet::new(),
        groups: m
            .upstream_groups
            .keys()
            .map(|id| {
                let members = group_members(m, id).unwrap_or_default();
                (id.clone(), members.into_iter().map(Identity::of).collect())
            })
            .collect(),
    }
}

/// Reads what [`refs`] needs (settings, upstreams, groups, profiles, forward zones, trust stores,
/// proxies and secrets' revisions only).
pub fn load_refs(c: &rusqlite::Connection) -> anyhow::Result<Refs> {
    use super::model::EntityKind;
    // A stored resolver that can't be read never becomes its open default: the references stay
    // unread (core's resolver builds no client) and are read again until the row is fixed.
    // One read transaction: all referenced entities as of the same commit.
    let tx = c.unchecked_transaction()?;
    let unreadable = crate::settings::unreadable_fail_closed(&tx)?;
    anyhow::ensure!(
        unreadable.is_empty(),
        "stored settings that can't be read: {}",
        unreadable.join(", ")
    );
    let mut m = super::store::load_selected(&tx, Some(EntityKind::Upstream), &Default::default())?;
    m.profiles = super::store::load_selected(&tx, Some(EntityKind::Profile), &Default::default())?.profiles;
    m.forward_zones =
        super::store::load_selected(&tx, Some(EntityKind::ForwardZone), &Default::default())?.forward_zones;
    m.trust_stores =
        super::store::load_selected(&tx, Some(EntityKind::TrustStore), &Default::default())?.trust_stores;
    m.proxies = super::store::load_selected(&tx, Some(EntityKind::Proxy), &Default::default())?.proxies;
    m.secrets = super::store::load_selected(&tx, Some(EntityKind::Secret), &Default::default())?.secrets;
    let proxies_in_use = proxies_in_use(&tx, &m.settings)?;
    drop(tx);
    Ok(Refs {
        proxies_in_use,
        ..refs(&m)
    })
}

/// The proxies of what core runs and hasn't switched off: enabled feed providers, the queues they listen to, the
/// lookup providers, and the groups these and core itself ask. Read from the columns, so that a provider
/// that can't be read doesn't stop core's resolver.
fn proxies_in_use(
    c: &rusqlite::Connection,
    settings: &crate::settings::Settings,
) -> rusqlite::Result<BTreeSet<String>> {
    let audit = &settings.dnssec;
    let asked: Vec<&str> = [
        settings.resolver.group(),
        settings
            .crosscheck
            .group
            .as_deref()
            .filter(|_| settings.crosscheck.enabled),
        audit.audit.enabled.then_some(audit.group.as_str()),
    ]
    .into_iter()
    .flatten()
    .collect();
    // Nothing runs the providers of a plugin that is switched off or removed, unless Picket has the module too.
    let mut st = c.prepare("SELECT module, kind FROM plugins WHERE off OR removed")?;
    let mut off: Vec<(String, String)> = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    off.retain(|(module, kind)| match kind.as_str() {
        "lookup" => crate::modules::lookup::builtin().get(module).is_none(),
        _ => !crate::modules::download::builtin().has_built_in(module),
    });
    let off: Vec<String> = off.into_iter().map(|(module, _)| module).collect();
    // As `provider_proxy`, `provider_dns_group` and `lookup_group` tell a lookup provider's route.
    let mut st = c.prepare(
        "WITH lookups AS (
             SELECT * FROM lookup_providers WHERE module NOT IN (SELECT value FROM json_each(?3))),
         asked(id) AS (
             SELECT value FROM json_each(?1)
             UNION SELECT dns_group_id FROM lookups WHERE module <> ?2 AND proxy_id IS NULL
             UNION SELECT json_extract(config_json, '$.servers.group') FROM lookups
                 WHERE module = ?2 AND json_valid(config_json))
         SELECT proxy_id FROM upstream_groups WHERE proxy_id IS NOT NULL AND id IN (SELECT id FROM asked)
         UNION SELECT proxy_id FROM lookups WHERE proxy_id IS NOT NULL AND module <> ?2
         UNION SELECT proxy_id FROM feed_providers WHERE proxy_id IS NOT NULL AND enabled
             AND module NOT IN (SELECT value FROM json_each(?3))
         UNION SELECT proxy_id FROM sqs_queues q WHERE proxy_id IS NOT NULL
             AND EXISTS (SELECT 1 FROM feed_providers f WHERE f.enabled AND json_valid(f.trigger_json)
                 AND json_extract(f.trigger_json, '$.kind') = 'sqs'
                 AND json_extract(f.trigger_json, '$.queue') = q.id)",
    )?;
    let ids = st.query_map(
        rusqlite::params![
            json!(asked).to_string(),
            picket_lookup_dns::ID,
            json!(off).to_string()
        ],
        |r| r.get(0),
    )?;
    ids.collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::model::{ProfileDef, UpstreamGroupDef};
    use crate::settings::GroupRef;

    fn up(id: &str, protocol: UpstreamProtocol, ip: &str) -> UpstreamDef {
        UpstreamDef {
            id: id.into(),
            name: id.into(),
            protocol,
            ip: ip.parse().unwrap(),
            port: match protocol {
                UpstreamProtocol::Dot => 853,
                UpstreamProtocol::Doh => 443,
                _ => 53,
            },
            tls_host: protocol.is_encrypted().then(|| format!("{id}.example")),
            operator: Some(format!("op-{id}")),
            ..Default::default()
        }
    }

    fn model() -> Model {
        let mut m = Model::default();
        for u in [
            up("a", UpstreamProtocol::Dot, "192.0.2.1"),
            up("b", UpstreamProtocol::Doh, "192.0.2.2"),
            up("p", UpstreamProtocol::Udp, "192.168.1.1"),
        ] {
            m.upstreams.insert(u.id.clone(), u);
        }
        let group = |id: &str, members: &[&str], strategy| UpstreamGroupDef {
            proxy: Default::default(),
            id: id.into(),
            name: id.into(),
            upstreams: members.iter().map(|s| s.to_string()).collect(),
            strategy,
            optimistic: true,
            ..Default::default()
        };
        m.upstream_groups
            .insert("enc".into(), group("enc", &["b", "a"], GroupStrategy::Failover));
        m.upstream_groups
            .insert("plain".into(), group("plain", &["p"], GroupStrategy::Fastest));
        m
    }

    #[test]
    fn core_resolver_takes_the_groups_members_in_order() {
        let mut m = model();
        assert_eq!(core_resolver(&m), None, "system by default");
        m.settings.resolver = Resolver::Group(GroupRef { group: "enc".into() });
        let r = core_resolver(&m).unwrap();
        assert_eq!(r.order, MemberOrder::Failover);
        let ips: Vec<String> = r.members.iter().map(|u| u.ip.to_string()).collect();
        assert_eq!(ips, ["192.0.2.2", "192.0.2.1"]);
        assert_eq!(r.members[0].path.as_deref(), Some("/dns-query"));
        assert_eq!(r.members[1].path, None);
        // A plain member or a missing group leaves no member: the client refuses to build.
        m.settings.resolver = Resolver::Group(GroupRef {
            group: "plain".into(),
        });
        assert!(core_resolver(&m).unwrap().members.is_empty());
        m.settings.resolver = Resolver::Group(GroupRef { group: "gone".into() });
        assert!(core_resolver(&m).unwrap().members.is_empty());
        // A group that names an upstream that doesn't exist resolves to nothing, not to the
        // members that do (core's resolver and the cross-check fail closed).
        m.upstream_groups
            .get_mut("enc")
            .unwrap()
            .upstreams
            .push("missing".into());
        m.settings.resolver = Resolver::Group(GroupRef { group: "enc".into() });
        assert!(core_resolver(&m).unwrap().members.is_empty());
        m.settings.crosscheck.group = Some("enc".into());
        assert!(crosscheck(&m).unwrap().members.is_empty());
    }

    #[test]
    fn dns_lookup_groups_expand_to_their_members() {
        let m = model();
        let p = LookupProviderDef {
            id: "q".into(),
            module: "dns".into(),
            config: json!({"transport": "udp", "servers": {"group": "enc"}, "qtype": "A"}),
            ..Default::default()
        };
        assert_eq!(lookup_group(&p), Some("enc"));
        let cfg = runtime_lookup_config(&m, &p).unwrap();
        assert_eq!(
            cfg["transport"], "doh",
            "the members' kind, not the inherited transport"
        );
        assert_eq!(cfg["group"], "enc");
        assert_eq!(cfg["servers"][0]["upstream"], "b");
        assert_eq!(cfg["servers"][0]["transport"], "doh");
        assert_eq!(cfg["servers"][0]["path"], "/dns-query");
        assert_eq!(cfg["servers"][1]["transport"], "dot");
        assert_eq!(cfg["servers"][1]["tls_host"], "a.example");
        let parsed: picket_lookup_dns::Config = serde_json::from_value(cfg).unwrap();
        assert_eq!(parsed.servers.len(), 2);
        // Inline servers and other modules are left as they are.
        let inline = LookupProviderDef {
            config: json!({"servers": [{"ip": "192.0.2.9", "tls_host": "x.example"}]}),
            ..p.clone()
        };
        assert_eq!(runtime_lookup_config(&m, &inline).unwrap(), inline.config);
        let gone = LookupProviderDef {
            config: json!({"servers": {"group": "gone"}}),
            ..p
        };
        assert!(runtime_lookup_config(&m, &gone).is_err());
    }

    #[test]
    fn forwarding_upstreams_are_the_profiles_groups_members() {
        let mut m = model();
        let mut prof = ProfileDef::default();
        prof.edge.upstream_group = "plain".into();
        m.profiles.insert("default".into(), prof);
        let f = forwarding_upstreams(&m);
        assert_eq!(f.keys().collect::<Vec<_>>(), ["p"]);
        m.settings.crosscheck.group = Some("enc".into());
        let c = crosscheck(&m).unwrap();
        assert_eq!(
            c.members.iter().map(|x| x.upstream.as_str()).collect::<Vec<_>>(),
            ["b", "a"]
        );
        assert_eq!(c.members[0].operator, "op-b");
    }
}
