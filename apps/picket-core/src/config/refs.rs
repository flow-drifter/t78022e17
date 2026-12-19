//! What names what in the configuration (UI need A-6): every reference one object makes to
//! another, with the field that makes it and how it is used (`role`), worked out from the whole
//! model. It covers each reference the validator checks (`unknown_*`), the warn bundles a
//! provider's file template gives new feeds, and the secrets a provider's module config and trigger reference (#136); a test checks
//! that deleting any object makes `unknown_*` errors only where `used_by` says it is named.
//!
//! Roles: `core_resolver`, `crosscheck`, `dnssec` (settings: the upstream
//! groups core's resolver, the cross-check and the DNSSEC audit ask, #11, #72); `verdict_servers` (a `dns`
//! lookup provider's shared upstream group);
//! `profile` (a client's); `allow`, `block`, `trial`, `forward_zone`, `lookup`, `lookup_scope`,
//! `upstream_group`, `alert_lookup` (a profile's); `member` (a group's upstreams, a
//! bundle's feeds); `provider` (a feed's); `safety_check` (a feed's or a provider template's
//! warn bundles); `credential` (a provider's secrets); `trust` (the trust store an upstream or a
//! provider checks certificates against).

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
        for (field, value) in [
            ("access_key_id", &q.access_key_id),
            ("secret_access_key", &q.secret_access_key),
        ] {
            for name in super::model::secret_refs_in(&serde_json::Value::String(value.clone())) {
                push(K::SqsQueue, id, field, "credential", K::Secret, &name);
            }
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
        K::Profile => m.profiles.get(id).map(|e| e.name.clone()),
        K::Upstream => m.upstreams.get(id).map(|e| e.name.clone()),
        K::Proxy => m.proxies.get(id).map(|p| p.name.clone()),
        K::SqsQueue => m.sqs_queues.get(id).map(|q| q.name.clone()),
        K::TrustStore => m.trust_stores.get(id).map(|t| t.name.clone()),
        K::UpstreamGroup => m.upstream_groups.get(id).map(|e| e.name.clone()),
        K::ForwardZone => m.forward_zones.get(id).map(|e| e.zone.clone()),
        K::FeedProvider => m.feed_providers.get(id).map(|e| e.name.clone()),
        K::Feed => m.feeds.get(id).map(|e| e.name.clone()),
        K::Bundle => m.bundles.get(id).map(|e| e.name.clone()),
        K::LookupProvider => m.lookup_providers.get(id).map(|e| e.name.clone()),
        K::Secret => m.secrets.get(id).and_then(|s| s.display_name.clone()),
        K::Settings => None,
    }
}

/// True when the object exists.
pub fn exists(m: &Model, kind: EntityKind, id: &str) -> bool {
    kind == EntityKind::Settings || m.entity_value(kind, id).is_some()
}

/// What names `kind`/`id` and what it names, from `m` alone.
pub fn of(m: &Model, kind: EntityKind, id: &str) -> References {
    of_with(m, &[], &[], kind, id)
}

/// What names `kind`/`id` and what it names, including UniFi controller credentials and trust
/// stores (`controllers`) and external secrets (`secrets`).
pub fn of_with(
    m: &Model,
    controllers: &[crate::unifi::Controller],
    secrets: &[super::sources::SecretEntry],
    kind: EntityKind,
    id: &str,
) -> References {
    let mut all = edges(m);
    for c in controllers {
        all.push(Edge {
            from: (EntityKind::Edge, c.edge.clone()),
            field: "unifi.api_key_secret".to_string(),
            role: "credential",
            to: (EntityKind::Secret, c.api_key_secret.clone()),
        });
        if let Some(t) = &c.trust_store {
            all.push(Edge {
                from: (EntityKind::Edge, c.edge.clone()),
                field: "unifi.trust_store".to_string(),
                role: "trust",
                to: (EntityKind::TrustStore, t.clone()),
            });
        }
    }
    all.sort();
    all.dedup();
    let secret_entry = |name: &str| secrets.iter().find(|e| e.name == name);
    let item = |(k, i): &(EntityKind, String), e: &Edge| {
        let name = if *k == EntityKind::Secret {
            name_of(m, *k, i).or_else(|| secret_entry(i).and_then(|s| s.display_name.clone()))
        } else {
            name_of(m, *k, i)
        };
        let item_exists = if *k == EntityKind::Secret {
            exists(m, *k, i) || secret_entry(i).is_some()
        } else {
            exists(m, *k, i)
        };
        RefItem {
            kind: *k,
            id: i.clone(),
            name,
            field: e.field.clone(),
            role: e.role.to_string(),
            exists: item_exists,
        }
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
