//! What names what in the configuration (UI need A-6): every reference one object makes to
//! another, with the field that makes it and how it is used (`role`), worked out from the whole
//! model. It covers each reference the validator checks (`unknown_*`), the networks and client
//! entries a profile admits, the warn bundles a provider's file template gives new
//! feeds, and the secrets a provider's module config and trigger reference (#136); a test checks
//! that deleting any object makes `unknown_*` errors only where `used_by` says it is named.
//!
//! Roles: `default_profile`, `core_resolver`, `crosscheck`, `dnssec` (settings: the upstream
//! groups core's resolver, the cross-check and the DNSSEC audit ask, #11, #72), `allow_list` (settings: the
//! networks the web port admits); `always_reachable`, `firewall_exempt` (an edge's firewall
//! networks); `verdict_servers` (a `dns`
//! lookup provider's shared upstream group); `runs_on` (a listener's edges);
//! `profile` (a client's); `allow`, `block`, `trial`, `forward_zone`, `lookup`, `lookup_scope`,
//! `upstream_group`, `alert_lookup`, `admits` (a profile's); `member` (a group's upstreams, a
//! bundle's feeds); `provider` (a feed's); `safety_check` (a feed's or a provider template's
//! warn bundles); `credential` (a provider's secrets); `trust` (the trust store an upstream or a
//! provider checks certificates against).

use std::collections::{BTreeSet, VecDeque};

use schemars::JsonSchema;
use serde::Serialize;

use super::model::{EntityKind, Model};

/// One reference: `from` names `to` in `field`, used as `role`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Edge {
    pub from: (EntityKind, String),
    pub field: String,
    pub role: &'static str,
    pub to: (EntityKind, String),
}

/// The other end of a reference, as `GET references` lists it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct RefItem {
    /// The entity kind (`profile`, `bundle`, `settings`, …).
    pub kind: EntityKind,
    pub id: String,
    /// The object's display name where it has one.
    pub name: Option<String>,
    /// The field of the referring object.
    pub field: String,
    pub role: String,
    /// The referenced object exists (a `uses` entry can name a missing one: a configuration
    /// error).
    pub exists: bool,
}

/// `GET references?kind&id`.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct References {
    pub kind: EntityKind,
    pub id: String,
    /// What names this object.
    pub used_by: Vec<RefItem>,
    /// What this object names.
    pub uses: Vec<RefItem>,
    /// Always true: worked out from the whole configuration (module docs).
    pub complete: bool,
}

/// Every reference in `m` (module docs), sorted.
pub fn edges(m: &Model) -> Vec<Edge> {
    use EntityKind as K;
    let mut out = Vec::new();
    let mut push = |fk: K, fid: &str, field: &str, role: &'static str, tk: K, tid: &str| {
        out.push(Edge {
            from: (fk, fid.to_string()),
            field: field.to_string(),
            role,
            to: (tk, tid.to_string()),
        });
    };
    let s = &m.settings;
    if let Some(p) = &s.default_profile {
        push(
            K::Settings,
            "settings",
            "default_profile",
            "default_profile",
            K::Profile,
            p,
        );
    }
    if let Some(g) = s.resolver.group() {
        push(
            K::Settings,
            "settings",
            "resolver",
            "core_resolver",
            K::UpstreamGroup,
            g,
        );
    }
    if let Some(g) = &s.crosscheck.group {
        push(
            K::Settings,
            "settings",
            "crosscheck.group",
            "crosscheck",
            K::UpstreamGroup,
            g,
        );
    }
    push(
        K::Settings,
        "settings",
        "dnssec.group",
        "dnssec",
        K::UpstreamGroup,
        &s.dnssec.group,
    );
    for (field, list) in [
        ("web.allow_networks", &s.web.allow_networks),
        ("lists.allow_networks", &s.lists.allow_networks),
        ("metrics.allow_networks", &s.metrics.allow_networks),
    ] {
        for r in list {
            push(
                K::Settings,
                "settings",
                field,
                "allow_list",
                K::Network,
                &r.network,
            );
        }
    }
    for (id, e) in &m.edges {
        let fw = &e.settings.firewall;
        for r in &fw.always_reachable {
            push(
                K::Edge,
                id,
                "firewall.always_reachable",
                "always_reachable",
                K::Network,
                &r.network,
            );
        }
        for r in &fw.exempt_sources {
            push(
                K::Edge,
                id,
                "firewall.exempt_sources",
                "firewall_exempt",
                K::Network,
                &r.network,
            );
        }
    }
    for (id, l) in &m.listeners {
        for e in &l.edges {
            push(K::Listener, id, "edges", "runs_on", K::Edge, e);
        }
    }
    for c in &m.clients {
        if let Some(p) = &c.profile {
            push(K::Client, &c.name, "profile", "profile", K::Profile, p);
        }
    }
    for (id, p) in &m.profiles {
        let ep = &p.edge;
        for b in &ep.allow {
            push(K::Profile, id, "allow", "allow", K::Bundle, b);
        }
        for b in &ep.block {
            push(K::Profile, id, "block", "block", K::Bundle, b);
        }
        for b in &p.trial_bundles {
            push(K::Profile, id, "trial_bundles", "trial", K::Bundle, b);
        }
        for z in &ep.forward_zones {
            push(K::Profile, id, "forward_zones", "forward_zone", K::ForwardZone, z);
        }
        for a in &ep.lookup_providers {
            push(
                K::Profile,
                id,
                "lookup_providers",
                "lookup",
                K::LookupProvider,
                &a.provider,
            );
            for b in &a.include_bundles {
                push(
                    K::Profile,
                    id,
                    "lookup_providers.include_bundles",
                    "lookup_scope",
                    K::Bundle,
                    b,
                );
            }
            for b in &a.exclude_bundles {
                push(
                    K::Profile,
                    id,
                    "lookup_providers.exclude_bundles",
                    "lookup_scope",
                    K::Bundle,
                    b,
                );
            }
        }
        push(
            K::Profile,
            id,
            "upstream_group",
            "upstream_group",
            K::UpstreamGroup,
            &ep.upstream_group,
        );
        for lp in p.traffic_alerts.lookup_providers.iter().flatten() {
            push(
                K::Profile,
                id,
                "traffic_alerts.lookup_providers",
                "alert_lookup",
                K::LookupProvider,
                lp,
            );
        }
        for src in &p.admitted_sources {
            match src {
                super::model::SourceRef::Network(n) => {
                    push(K::Profile, id, "admitted_sources", "admits", K::Network, n);
                }
                super::model::SourceRef::Client(c) => {
                    push(K::Profile, id, "admitted_sources", "admits", K::Client, c);
                }
            }
        }
    }
    for (id, proxy) in &m.proxies {
        if let Some(auth) = &proxy.authentication {
            for (field, name) in auth.secret_fields() {
                push(K::Proxy, id, field, "credential", K::Secret, name);
            }
        }
        if let Some(t) = &proxy.trust_store {
            push(K::Proxy, id, "trust_store", "trust", K::TrustStore, t);
        }
    }
    for (id, q) in &m.sqs_queues {
        for name in q.secret_refs() {
            push(
                K::SqsQueue,
                id,
                "secret_access_key",
                "credential",
                K::Secret,
                &name,
            );
        }
        if let Some(proxy) = &q.proxy {
            push(K::SqsQueue, id, "proxy", "proxy", K::Proxy, proxy);
        }
    }
    for (id, u) in &m.upstreams {
        if let Some(t) = &u.trust_store {
            push(K::Upstream, id, "trust_store", "trust", K::TrustStore, t);
        }
    }
    for (id, g) in &m.upstream_groups {
        for u in &g.upstreams {
            push(K::UpstreamGroup, id, "upstreams", "member", K::Upstream, u);
        }
        if let Some(proxy) = &g.proxy {
            push(K::UpstreamGroup, id, "proxy", "proxy", K::Proxy, proxy);
        }
    }
    for (id, z) in &m.forward_zones {
        push(
            K::ForwardZone,
            id,
            "group",
            "upstream_group",
            K::UpstreamGroup,
            &z.group,
        );
    }
    for (id, p) in &m.feed_providers {
        if let Some(proxy) = &p.proxy {
            push(K::FeedProvider, id, "proxy", "proxy", K::Proxy, proxy);
        }
        if let Some(t) = &p.trust_store {
            push(K::FeedProvider, id, "trust_store", "trust", K::TrustStore, t);
        }
        if let Some(q) = p.sqs_queue() {
            push(K::FeedProvider, id, "trigger.queue", "queue", K::SqsQueue, q);
        }
        for (i, f) in p.files.iter().enumerate() {
            let safety_check_against = f
                .feed
                .as_ref()
                .and_then(|t| t.get("safety_check_against"))
                .and_then(|w| w.as_array());
            for w in safety_check_against
                .into_iter()
                .flatten()
                .filter_map(|w| w.as_str())
            {
                push(
                    K::FeedProvider,
                    id,
                    &format!("files[{i}].feed.safety_check_against"),
                    "safety_check",
                    K::Bundle,
                    w,
                );
            }
        }
        for name in p.secret_refs() {
            push(K::FeedProvider, id, "config", "credential", K::Secret, &name);
        }
    }
    for (id, f) in &m.feeds {
        if let Some(p) = &f.provider {
            push(K::Feed, id, "provider", "provider", K::FeedProvider, p);
        }
        for w in f.effective_safety_check_against() {
            push(K::Feed, id, "safety_check_against", "safety_check", K::Bundle, &w);
        }
    }
    for (id, b) in &m.bundles {
        for bf in &b.feeds {
            push(K::Bundle, id, "feeds", "member", K::Feed, &bf.feed);
        }
    }
    for (id, p) in &m.lookup_providers {
        for b in &p.settings.scope.include_bundles {
            push(
                K::LookupProvider,
                id,
                "scope.include_bundles",
                "lookup_scope",
                K::Bundle,
                b,
            );
        }
        for b in &p.settings.scope.exclude_bundles {
            push(
                K::LookupProvider,
                id,
                "scope.exclude_bundles",
                "lookup_scope",
                K::Bundle,
                b,
            );
        }
        for name in p.secret_refs() {
            push(K::LookupProvider, id, "config", "credential", K::Secret, &name);
        }
        if let Some(t) = &p.trust_store {
            push(K::LookupProvider, id, "trust_store", "trust", K::TrustStore, t);
        }
        // Its own routes (#66): an HTTP module's only.
        if let Some(proxy) = super::shared::provider_proxy(p) {
            push(K::LookupProvider, id, "proxy", "proxy", K::Proxy, proxy);
        }
        if let Some(g) = super::shared::provider_dns_group(p) {
            push(
                K::LookupProvider,
                id,
                "dns_group",
                "upstream_group",
                K::UpstreamGroup,
                g,
            );
        }
        if let Some(g) = super::shared::lookup_group(p) {
            push(
                K::LookupProvider,
                id,
                "config.servers.group",
                "verdict_servers",
                K::UpstreamGroup,
                g,
            );
        }
    }
    out.sort();
    out.dedup();
    out
}

/// An object's display name, if it has one and exists.
pub fn name_of(m: &Model, kind: EntityKind, id: &str) -> Option<String> {
    use EntityKind as K;
    match kind {
        K::Edge => m.edges.get(id).map(|e| e.name.clone()),
        K::Listener => m.listeners.get(id).map(|e| e.name.clone()),
        K::Client => m.clients.iter().find(|c| c.name == id).map(|c| c.name.clone()),
        K::Profile => m.profiles.get(id).map(|e| e.name.clone()),
        K::Upstream => m.upstreams.get(id).map(|e| e.name.clone()),
        K::Proxy => m.proxies.get(id).map(|p| p.name.clone()),
        K::SqsQueue => m.sqs_queues.get(id).map(|q| q.name.clone()),
        K::TrustStore => m.trust_stores.get(id).map(|t| t.name.clone()),
        K::Network => super::networks::get(m, id).map(|n| n.name.clone()),
        K::UpstreamGroup => m.upstream_groups.get(id).map(|e| e.name.clone()),
        K::ForwardZone => m.forward_zones.get(id).map(|e| e.zone.clone()),
        K::FeedProvider => m.feed_providers.get(id).map(|e| e.name.clone()),
        K::Feed => m.feeds.get(id).map(|e| e.name.clone()),
        K::Bundle => m.bundles.get(id).map(|e| e.name.clone()),
        K::LookupProvider => m.lookup_providers.get(id).map(|e| e.name.clone()),
        K::Secret | K::Settings => None,
    }
}

/// True when the object exists.
pub fn exists(m: &Model, kind: EntityKind, id: &str) -> bool {
    kind == EntityKind::Settings || m.entity_value(kind, id).is_some()
}

/// What names `kind`/`id` and what it names.
pub fn of(m: &Model, kind: EntityKind, id: &str) -> References {
    let all = edges(m);
    let item = |(k, i): &(EntityKind, String), e: &Edge| RefItem {
        kind: *k,
        id: i.clone(),
        name: name_of(m, *k, i),
        field: e.field.clone(),
        role: e.role.to_string(),
        exists: exists(m, *k, i),
    };
    let used_by = all
        .iter()
        .filter(|e| e.to.0 == kind && e.to.1 == id)
        .map(|e| item(&e.from, e))
        .collect();
    let uses = all
        .iter()
        .filter(|e| e.from.0 == kind && e.from.1 == id)
        .map(|e| item(&e.to, e))
        .collect();
    References {
        kind,
        id: id.to_string(),
        used_by,
        uses,
        complete: true,
    }
}

/// The objects of `kind` that reach any of `targets` through what they name, directly or
/// through what those name (a profile → its bundles → their feeds → their provider → its
/// secrets), and the targets of that kind themselves.
pub fn reaching(m: &Model, kind: EntityKind, targets: &BTreeSet<(EntityKind, String)>) -> BTreeSet<String> {
    let all = edges(m);
    let mut seen: BTreeSet<(EntityKind, String)> = targets.clone();
    let mut queue: VecDeque<(EntityKind, String)> = targets.iter().cloned().collect();
    while let Some(t) = queue.pop_front() {
        for e in all.iter().filter(|e| e.to == t) {
            if seen.insert(e.from.clone()) {
                queue.push_back(e.from.clone());
            }
        }
    }
    seen.into_iter()
        .filter(|(k, _)| *k == kind)
        .map(|(_, id)| id)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::model::UpstreamGroupDef;

    /// #66: a group's route is a reference, so the proxy's "Used by" lists the group.
    #[test]
    fn a_groups_route_references_its_proxy() {
        let mut m = Model::default();
        m.upstream_groups.insert(
            "g".into(),
            UpstreamGroupDef {
                id: "g".into(),
                proxy: Some("relay".into()),
                ..Default::default()
            },
        );
        let used_by: Vec<(EntityKind, String, String)> = of(&m, EntityKind::Proxy, "relay")
            .used_by
            .into_iter()
            .map(|r| (r.kind, r.id, r.field))
            .collect();
        assert_eq!(
            used_by,
            [(EntityKind::UpstreamGroup, "g".to_owned(), "proxy".to_owned())]
        );
        // A lookup provider's own routes too (#66 part 4).
        m.lookup_providers.insert(
            "lp".into(),
            crate::config::model::LookupProviderDef {
                id: "lp".into(),
                module: "http_json".into(),
                proxy: Some("relay".into()),
                dns_group: Some("g".into()),
                ..Default::default()
            },
        );
        let used_by: Vec<(EntityKind, String)> = of(&m, EntityKind::Proxy, "relay")
            .used_by
            .into_iter()
            .map(|r| (r.kind, r.id))
            .collect();
        assert!(
            used_by.contains(&(EntityKind::LookupProvider, "lp".to_owned())),
            "{used_by:?}"
        );
        // Its DNS group is held only while it connects directly: the proxy resolves its names.
        let holds = |m: &Model| {
            of(m, EntityKind::UpstreamGroup, "g")
                .used_by
                .iter()
                .any(|r| r.kind == EntityKind::LookupProvider && r.field == "dns_group")
        };
        assert!(!holds(&m));
        m.lookup_providers.get_mut("lp").unwrap().proxy = None;
        assert!(holds(&m));
    }
}
