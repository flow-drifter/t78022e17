//! Configuration validation rules (core.md §2 and the sections it links), through the store a
//! UI save uses: each rule refuses the save that breaks it, in either save order where two
//! entities are involved; one bad reference rejects a save; system objects can't be deleted;
//! the journal never holds a secret.

use crate::common;

use picket_core::config::model::EntityKind;
use picket_core::config::validate::{Issue, Severity};
use picket_core::config::{Actor, Op, store};
use picket_core::error::CoreError;
use serde_json::{Value, json};

struct Cfg {
    _dir: tempfile::TempDir,
    conn: rusqlite::Connection,
}

impl Cfg {
    fn new() -> Self {
        let (dir, _, _, _) = common::init_dir();
        let conn =
            picket_core::db::open_connection(&picket_core::db::DbOptions::core(dir.path()), 1024).unwrap();
        Self { _dir: dir, conn }
    }

    fn apply(&mut self, kind: EntityKind, op: Op) -> Result<store::Outcome, CoreError> {
        store::with_tx(&mut self.conn, |tx| {
            store::apply(tx, jiff::Timestamp::now(), kind, op, &Actor::cli(), None)
        })
    }

    fn create(&mut self, kind: EntityKind, v: Value) -> Result<store::Outcome, CoreError> {
        self.apply(kind, Op::Create(v))
    }

    fn update(&mut self, kind: EntityKind, id: &str, v: Value) -> Result<store::Outcome, CoreError> {
        self.apply(kind, Op::Update(id.into(), v))
    }

    fn settings(&mut self, v: Value) -> Result<(), CoreError> {
        store::with_tx(&mut self.conn, |tx| {
            store::apply_settings(tx, jiff::Timestamp::now(), &v, &Actor::cli(), false).map(|_| ())
        })
    }

    fn model(&self) -> picket_core::config::Model {
        store::load_model(&self.conn).unwrap()
    }

    fn issues(&self) -> Vec<Issue> {
        picket_core::config::validate::validate(&self.model(), jiff::Timestamp::now())
    }

    fn ok(&mut self, kind: EntityKind, v: Value) {
        if let Err(e) = self.create(kind, v.clone()) {
            panic!("{kind:?} {v}: {e}");
        }
    }
}

/// The refusal carries an issue with this code.
#[track_caller]
fn refused<T: std::fmt::Debug>(r: Result<T, CoreError>, code: &str) {
    refused_saying(r, code, "");
}

/// As [`refused`], and the refusal's message has `text` in it.
fn refused_saying<T: std::fmt::Debug>(r: Result<T, CoreError>, code: &str, text: &str) {
    match r {
        Err(CoreError::Validation(issues)) => {
            assert!(
                issues.iter().any(|i| i.code == code && i.message.contains(text)),
                "expected {code} with {text:?}, got {issues:?}"
            )
        }
        other => panic!("expected a refusal with {code}, got {other:?}"),
    }
}

/// A provider's stored listing, as a check that listed `files` stores it.
fn stored_listing(c: &Cfg, provider: &str, files: &[&str]) {
    c.conn
        .execute(
            "INSERT INTO feed_provider_state(provider_id, listing_json) VALUES (?1, ?2)
             ON CONFLICT(provider_id) DO UPDATE SET listing_json = excluded.listing_json",
            rusqlite::params![provider, json!({"files": files, "whole": true}).to_string()],
        )
        .unwrap();
}

fn bundle(id: &str, action: &str, feed: &str) -> Value {
    json!({"id": id, "name": id, "purpose": action, "feeds": [{"feed": feed}]})
}

fn feed(id: &str) -> Value {
    json!({"id": id, "name": id})
}

fn provider(id: &str) -> Value {
    json!({"id": id, "name": id, "module": "http_json",
           "config": {"url": "https://x/{domain}", "verdict": {"path": "$.risk", "block_if": ">= 7"}}})
}

#[test]
fn profile_ids() {
    let mut c = Cfg::new();
    refused(
        c.create(EntityKind::Profile, json!({"id": "Kids", "name": "x"})),
        "bad_profile_id",
    );
    refused(
        c.create(EntityKind::Profile, json!({"id": "kids-all", "name": "x"})),
        "bad_profile_id",
    );
    refused(
        c.create(EntityKind::Profile, json!({"id": "a_b", "name": "x"})),
        "bad_profile_id",
    );
    c.ok(EntityKind::Profile, json!({"id": "kids", "name": "Kids"}));
    // Ids never change; renames keep them.
    assert!(matches!(
        c.update(
            EntityKind::Profile,
            "kids",
            json!({"id": "children", "name": "Kids"})
        ),
        Err(CoreError::Invalid(_))
    ));
    c.update(EntityKind::Profile, "kids", json!({"name": "Children"}))
        .unwrap();
}

/// #1413: a bundle's feed entry names its feed, and a field it doesn't know is refused, so a
/// misspelt `rule_types` can't silently take every rule type. `rule_types` and `tier` stay
/// optional.
#[test]
fn a_bundle_feed_names_its_feed_and_nothing_unknown() {
    let mut c = Cfg::new();
    c.ok(EntityKind::Feed, feed("f"));
    let with = |entry: Value| json!({"id": "b", "name": "b", "purpose": "block", "feeds": [entry]});
    for (entry, says) in [
        (json!({"id": "f", "tier": "auto"}), "unknown field `id`"),
        (json!({"tier": "hot"}), "missing field `feed`"),
        (
            json!({"feed": "f", "rule_type": ["domain"]}),
            "unknown field `rule_type`",
        ),
        (json!({"feed": "f", "teir": "cold"}), "unknown field `teir`"),
    ] {
        match c.create(EntityKind::Bundle, with(entry.clone())) {
            Err(CoreError::Invalid(m)) => assert!(m.contains(says), "{entry}: {m}"),
            other => panic!("{entry}: expected a refusal naming {says}, got {other:?}"),
        }
    }
    assert!(!c.model().bundles.contains_key("b"), "nothing refused is stored");
    c.ok(EntityKind::Bundle, with(json!({"feed": "f"})));
    let b = &c.model().bundles["b"];
    assert_eq!(
        b.feeds,
        [picket_core::config::model::BundleFeed {
            feed: "f".into(),
            rule_types: None,
            tier: None
        }],
        "every rule type, the default tier"
    );
}

/// A misspelt field of a bundle or a forward zone is refused, as it would take its default: a block
/// bundle for an allow one, or no fallback. What core gives of one is accepted back.
#[test]
fn a_bundle_and_a_zone_refuse_unknown_fields() {
    let mut c = Cfg::new();
    let zone = json!({"id": "z", "zone": "corp.example", "group": "cloudflare", "fallback": "default"});
    for (kind, id, good, wrong) in [
        (
            EntityKind::Bundle,
            "b",
            json!({"id": "b", "name": "b", "purpose": "allow", "hot_max_mib": null}),
            "kind",
        ),
        (EntityKind::ForwardZone, "z", zone, "fall_back"),
    ] {
        let mut bad = good.clone();
        bad[wrong] = json!("allow");
        let refused = |r: Result<store::Outcome, CoreError>| match r {
            Err(CoreError::Invalid(m)) => assert!(m.contains(&format!("unknown field `{wrong}`")), "{m}"),
            other => panic!("{wrong}: {other:?}"),
        };
        refused(c.create(kind, bad.clone()));
        c.ok(kind, good);
        let stored = |c: &Cfg| {
            let m = c.model();
            match kind {
                EntityKind::Bundle => serde_json::to_value(&m.bundles[id]).unwrap(),
                _ => serde_json::to_value(&m.forward_zones[id]).unwrap(),
            }
        };
        let before = stored(&c);
        refused(c.update(kind, id, bad));
        assert_eq!(stored(&c), before, "unchanged");
        c.update(kind, id, before.clone()).unwrap();
        assert_eq!(stored(&c), before);
    }
}

/// Every kind of entity refuses a field it doesn't know, so that a misspelt one can't take its default.
/// A secret has an endpoint of its own, in `requests_with_an_unknown_field_are_refused`.
#[test]
fn every_entity_refuses_an_unknown_field() {
    let mut c = Cfg::new();
    let refused = |what: &str, r: Result<(), CoreError>| match r {
        Err(CoreError::Invalid(m)) => assert!(m.contains("unknown"), "{what}: {m}"),
        other => panic!("{what}: {other:?}"),
    };
    use EntityKind::*;
    // First in the body, so that nothing missing is named before it.
    let body = json!({"a_misspelt_field": 1, "id": "x", "name": "x"});
    for kind in [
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
    ] {
        // A new kind belongs in the list above.
        match kind {
            Edge | Profile | Upstream | UpstreamGroup | Proxy | SqsQueue | TrustStore | ForwardZone
            | FeedProvider | Feed | Bundle | LookupProvider | Secret | Settings => {}
        }
        refused(kind.as_str(), c.create(kind, body.clone()).map(drop));
    }
    refused("settings", c.settings(json!({"a_misspelt_field": 1})));
}

#[test]
fn trial_bundles() {
    let mut c = Cfg::new();
    c.ok(EntityKind::Feed, feed("adult-feed"));
    c.ok(EntityKind::Bundle, bundle("adult", "block", "adult-feed"));
    // Not a block bundle; also in block.
    refused(
        c.create(
            EntityKind::Profile,
            json!({"id": "p", "name": "p", "trial_bundles": ["allow-common"]}),
        ),
        "trial_not_block",
    );
    refused(
        c.create(
            EntityKind::Profile,
            json!({"id": "p", "name": "p", "block": ["adult"], "trial_bundles": ["adult"]}),
        ),
        "trial_in_block",
    );
    // Another profile may still list it in block.
    c.ok(
        EntityKind::Profile,
        json!({"id": "strict", "name": "s", "block": ["adult"]}),
    );
    c.ok(
        EntityKind::Profile,
        json!({"id": "p", "name": "p", "trial_bundles": ["adult"]}),
    );

    // In the scope of the profile's sync attachment: refused.
    c.ok(EntityKind::LookupProvider, provider("lp"));
    refused(
        c.update(
            EntityKind::Profile,
            "p",
            json!({"name": "p", "trial_bundles": ["adult"],
            "lookup_providers": [{"provider": "lp", "timing": "before_answer", "exclude_bundles": ["adult"]}]}),
        ),
        "trial_in_sync_scope",
    );
    // An async attachment doesn't need it on the edge.
    c.update(
        EntityKind::Profile,
        "p",
        json!({"name": "p", "trial_bundles": ["adult"],
        "lookup_providers": [{"provider": "lp", "timing": "after_answer", "exclude_bundles": ["adult"]}]}),
    )
    .unwrap();
    // Order 1: the profile attaches lp sync and trials adult; then lp's scope names adult.
    c.update(
        EntityKind::Profile,
        "p",
        json!({"name": "p", "trial_bundles": ["adult"], "lookup_providers": [{"provider": "lp", "timing": "before_answer"}]}),
    )
    .unwrap();
    let mut lp = provider("lp");
    lp["scope"] =
        json!({"include_bundles": [], "exclude_bundles": ["lookup-exclude", "adult"], "qtypes": ["A"]});
    refused(
        c.update(EntityKind::LookupProvider, "lp", lp.clone()),
        "trial_in_sync_scope",
    );
    // Order 2: lp's scope names adult first; then the profile trials it.
    c.update(
        EntityKind::Profile,
        "p",
        json!({"name": "p", "lookup_providers": [{"provider": "lp", "timing": "before_answer"}]}),
    )
    .unwrap();
    c.update(EntityKind::LookupProvider, "lp", lp).unwrap();
    refused(
        c.update(
            EntityKind::Profile,
            "p",
            json!({"name": "p", "trial_bundles": ["adult"], "lookup_providers": [{"provider": "lp", "timing": "before_answer"}]}),
        ),
        "trial_in_sync_scope",
    );

    // At most MAX_TRIAL_BUNDLES (64), matching what trial analysis checks.
    let max = picket_core::logs::trial::MAX_TRIAL_BUNDLES;
    let mut trial_ids = Vec::with_capacity(max + 1);
    for i in 0..=max {
        let id = format!("trial-b-{i}");
        c.ok(EntityKind::Bundle, bundle(&id, "block", "adult-feed"));
        trial_ids.push(id);
    }
    c.ok(
        EntityKind::Profile,
        json!({"id": "many-trials", "name": "Many trials", "trial_bundles": &trial_ids[..max]}),
    );
    let err = c
        .update(
            EntityKind::Profile,
            "many-trials",
            json!({"name": "Many trials", "trial_bundles": &trial_ids}),
        )
        .unwrap_err();
    match err {
        CoreError::Validation(issues) => assert!(
            issues
                .iter()
                .any(|i| i.code == "too_many" && i.field.as_deref() == Some("trial_bundles")),
            "expected too_many on trial_bundles, got {issues:?}"
        ),
        other => panic!("expected Validation, got {other:?}"),
    }
}

#[test]
fn mixed_group_refused() {
    let mut c = Cfg::new();
    c.ok(
        EntityKind::Upstream,
        json!({"id": "dnsmasq", "name": "d", "protocol": "udp", "ip": "127.0.0.1", "port": 53, "operator": "lan"}),
    );
    c.ok(
        EntityKind::Upstream,
        json!({"id": "pub-dot", "name": "p", "protocol": "dot", "ip": "1.1.1.1", "port": 853, "tls_host": "one.one.one.one", "operator": "cloudflare"}),
    );
    refused(
        c.create(
            EntityKind::UpstreamGroup,
            json!({"id": "g", "name": "g", "upstreams": ["dnsmasq", "pub-dot"]}),
        ),
        "mixed_group",
    );
    c.ok(
        EntityKind::UpstreamGroup,
        json!({"id": "local", "name": "l", "upstreams": ["dnsmasq"], "optimistic": false}),
    );
    // Changing a member's protocol later mixes the group: refused (the other order).
    refused(
        c.update(
            EntityKind::Upstream,
            "pub-dot",
            json!({"name": "x", "protocol": "udp", "ip": "1.1.1.1", "port": 53, "operator": "cloudflare"}),
        ),
        "plain_public",
    );
    c.ok(EntityKind::Upstream, json!({"id": "lan-dot", "name": "l", "protocol": "dot", "ip": "192.168.1.2", "port": 853, "tls_host": "dns.lan.example", "operator": "me"}));
    c.update(
        EntityKind::UpstreamGroup,
        "local",
        json!({"name": "l", "upstreams": ["dnsmasq"]}),
    )
    .unwrap();
    refused(
        c.update(
            EntityKind::UpstreamGroup,
            "local",
            json!({"name": "l", "upstreams": ["dnsmasq", "lan-dot"]}),
        ),
        "mixed_group",
    );
    // DoT/DoH need an operator.
    refused(c.create(EntityKind::Upstream, json!({"id": "q9", "name": "q", "protocol": "dot", "ip": "9.9.9.9", "port": 853, "tls_host": "dns.quad9.net"})), "operator_missing");
}

/// An IPv6 link-local upstream can't carry the interface scope its socket needs (it would fail
/// every query with EINVAL): refused for every protocol, IPv4-mapped forms aside. Loopback,
/// private and ULA addresses on any port stay accepted, plain or encrypted.
#[test]
fn link_local_upstreams_are_refused() {
    let mut c = Cfg::new();
    let up = |id: &str, protocol: &str, ip: &str, port: u16| {
        let mut v =
            json!({"id": id, "name": id, "protocol": protocol, "ip": ip, "port": port, "operator": "lan"});
        if protocol == "dot" || protocol == "doh" {
            v["tls_host"] = json!("dns.lan.example");
        }
        v
    };
    for (i, (protocol, ip)) in [
        ("udp", "fe80::1"),
        ("tcp", "fe80::53"),
        ("dot", "fe80::1"),
        ("doh", "febf:ffff::1"),
        ("udp", "fe80::1:2:3:4"),
    ]
    .into_iter()
    .enumerate()
    {
        let r = c.create(EntityKind::Upstream, up(&format!("ll{i}"), protocol, ip, 53));
        refused(r, "link_local");
    }
    for (i, (protocol, ip, port)) in [
        ("udp", "127.0.0.1", 5353),
        ("tcp", "::1", 5353),
        ("udp", "192.168.1.2", 53),
        ("tcp", "10.0.0.53", 5300),
        ("udp", "fd00::53", 5353),
        ("dot", "fd00::53", 853),
        ("doh", "192.168.1.2", 8443),
        // fec0::/10 (deprecated site-local) isn't link-local.
        ("dot", "fec0::1", 853),
    ]
    .into_iter()
    .enumerate()
    {
        c.ok(EntityKind::Upstream, up(&format!("ok{i}"), protocol, ip, port));
    }
}

/// edge.md §6: a DoH path the edge sends as saved: absolute, RFC 3986 path characters, no dot
/// segment, query or fragment (`#x` used to be dropped on the way, a space made the config one
/// the edge couldn't apply).
#[test]
fn doh_paths_are_sent_as_saved() {
    let mut c = Cfg::new();
    let doh = |id: &str, path: &str| {
        json!({"id": id, "name": id, "protocol": "doh", "ip": "192.0.2.53", "port": 443,
               "tls_host": "dns.example", "path": path, "operator": "me"})
    };
    c.ok(EntityKind::Upstream, doh("ok", "/dns-query/v1:x@y"));
    for (i, bad) in [
        "/dns-query#x",
        "/dns query",
        "/a/../dns-query",
        "/a\\b",
        "dns-query",
    ]
    .iter()
    .enumerate()
    {
        refused(
            c.create(EntityKind::Upstream, doh(&format!("bad{i}"), bad)),
            "bad_path",
        );
    }
}

#[test]
fn the_edges_name_and_ports() {
    let mut c = Cfg::new();
    let dns = |v: Value| json!({"edge_dns": v});
    let refused = |r: Result<(), CoreError>, why: &str| {
        let e = format!("{:?}", r.unwrap_err());
        assert!(e.contains(why), "{why}: {e}");
    };
    for (patch, why) in [
        (json!({"name": "dns.example.com"}), "not under lanca.zones"),
        (json!({"name": "*.home.arpa"}), "not a DNS name"),
        // Every edge has a certificate for the name and its *.name: never a whole zone's.
        (json!({"name": "home.arpa"}), "a lanca zone itself"),
        (json!({"port": 0}), "can't be 0"),
        (json!({"dot_port": 5335}), "must differ"),
        (json!({"doh_port": 853}), "must differ"),
    ] {
        refused(c.settings(dns(patch)), why);
    }
    c.settings(dns(json!({"name": "resolver.home.arpa"}))).unwrap();
    refused(
        c.settings(json!({"web": {"names": ["core.example.com"]}})),
        "not a name under lanca.zones",
    );
    // Nor one of core's own names, whichever is set second.
    c.settings(json!({"web": {"names": ["core.home.arpa"]}})).unwrap();
    refused(
        c.settings(dns(json!({"name": "core.home.arpa"}))),
        "cover core's own name",
    );
    refused(
        c.settings(json!({"web": {"names": ["ui.resolver.home.arpa"]}})),
        "cover core's own name",
    );
    for dots in [".", "..", "dns.home.arpa.."] {
        refused(c.settings(dns(json!({"name": dots}))), "is not a DNS name");
    }
    // Without a name there is no DoT or DoH, so their ports don't count.
    c.settings(dns(json!({"name": "", "dot_port": 5335}))).unwrap();
    assert_eq!(
        store::load_model(&c.conn).unwrap().settings.edge_dns.tls_name(),
        None
    );
    refused(c.settings(dns(json!({"name": null}))), "must differ");
    c.settings(dns(json!({"name": null, "dot_port": null}))).unwrap();
    let name = store::load_model(&c.conn).unwrap().settings.edge_dns.name.clone();
    assert_eq!(name, "dns.home.arpa");
}

#[test]
fn safety_checks_settings_name_only_reference_bundles_and_protect_them() {
    let mut c = Cfg::new();
    // Default global category safety checks: security -> warn-common, privacy/mixed -> [].
    let m = store::load_model(&c.conn).unwrap();
    assert_eq!(m.settings.safety_checks.security, vec!["warn-common"]);
    assert!(m.settings.safety_checks.privacy.is_empty());
    assert!(m.settings.safety_checks.mixed.is_empty());

    // Selecting a non-reference bundle is refused.
    refused(
        c.settings(json!({"safety_checks": {"privacy": ["block-common"]}})),
        "safety_check_not_reference",
    );
    // Selecting an unknown bundle is refused.
    refused(
        c.settings(json!({"safety_checks": {"mixed": ["no-such-bundle"]}})),
        "unknown_bundle",
    );
    c.ok(EntityKind::Feed, feed("w2"));
    c.ok(EntityKind::Bundle, bundle("my-warn", "reference", "w2"));
    c.settings(json!({"safety_checks": {"privacy": ["my-warn"]}}))
        .unwrap();
    // A selected reference bundle cannot stop being a reference bundle or be deleted.
    refused(
        c.update(EntityKind::Bundle, "my-warn", bundle("my-warn", "block", "w2")),
        "safety_check_not_reference",
    );
    refused(
        c.apply(EntityKind::Bundle, Op::Delete("my-warn".into())),
        "unknown_bundle",
    );
    assert!(
        picket_core::config::refs::of(&c.model(), EntityKind::Bundle, "my-warn")
            .used_by
            .iter()
            .any(|r| r.kind == EntityKind::Settings && r.role == "safety_check"),
        "settings reference must be tracked"
    );
    // Clearing it from settings lets it be deleted.
    c.settings(json!({"safety_checks": {"privacy": []}})).unwrap();
    c.apply(EntityKind::Bundle, Op::Delete("my-warn".into())).unwrap();
}

#[test]
fn tiers_only_on_block_bundles() {
    let mut c = Cfg::new();
    c.ok(EntityKind::Feed, feed("f"));
    refused(
        c.create(
            EntityKind::Bundle,
            json!({"id": "a", "name": "a", "purpose": "allow", "feeds": [{"feed": "f", "tier": "cold"}]}),
        ),
        "tier_not_block",
    );
    refused(
        c.create(
            EntityKind::Bundle,
            json!({"id": "a", "name": "a", "purpose": "lookup_scope", "hot_max_mib": 8, "feeds": [{"feed": "f"}]}),
        ),
        "tier_not_block",
    );
    c.ok(EntityKind::Bundle, json!({"id": "b", "name": "b", "purpose": "block", "hot_max_mib": 8, "feeds": [{"feed": "f", "tier": "auto"}]}));
    refused(
        c.create(
            EntityKind::Bundle,
            json!({"id": "c", "name": "c", "purpose": "block", "feeds": [{"feed": "nope"}]}),
        ),
        "unknown_feed",
    );
    // System bundles keep their action.
    refused(
        c.update(
            EntityKind::Bundle,
            "block-common",
            bundle("block-common", "allow", "manual-block"),
        ),
        "system_action",
    );
}

/// An IDS bundle (#316) only serves its rules file: no profile, trial or lookup scope names it,
/// and the system one stays an IDS bundle.
#[test]
fn ids_bundles_never_block_or_allow() {
    let mut c = Cfg::new();
    for field in ["block", "allow"] {
        refused(
            c.create(
                EntityKind::Profile,
                json!({"id": "p", "name": "p", field: ["ids-common"]}),
            ),
            "wrong_action",
        );
    }
    refused(
        c.create(
            EntityKind::Profile,
            json!({"id": "p", "name": "p", "trial_bundles": ["ids-common"]}),
        ),
        "trial_not_block",
    );
    let mut lp = provider("lp");
    lp["scope"] = json!({"include_bundles": ["ids-common"], "exclude_bundles": []});
    refused(c.create(EntityKind::LookupProvider, lp), "scope_ids");
    c.ok(EntityKind::Feed, feed("f"));
    let mut fs = feed("fs");
    fs["format"] = json!("suricata");
    c.ok(EntityKind::Feed, fs);
    refused(
        c.update(EntityKind::Bundle, "ids-common", bundle("ids-common", "ids", "f")),
        "incompatible_format",
    );
    refused(
        c.update(
            EntityKind::Bundle,
            "ids-common",
            json!({"id": "ids-common", "name": "i", "purpose": "ids", "feeds": [{"feed": "fs", "tier": "cold"}]}),
        ),
        "tier_not_block",
    );
    refused(
        c.update(
            EntityKind::Bundle,
            "ids-common",
            bundle("ids-common", "block", "fs"),
        ),
        "system_action",
    );
    c.update(
        EntityKind::Bundle,
        "ids-common",
        bundle("ids-common", "ids", "fs"),
    )
    .unwrap();
}

#[test]
fn lookup_scopes() {
    let mut c = Cfg::new();
    c.ok(EntityKind::Feed, feed("f"));
    c.ok(EntityKind::Bundle, bundle("hot-block", "block", "f"));
    c.ok(
        EntityKind::Bundle,
        json!({"id": "cold", "name": "c", "purpose": "block", "feeds": [{"feed": "f", "tier": "cold"}]}),
    );
    let mut lp = provider("lp");
    lp["scope"] = json!({"include_bundles": ["warn-common"], "exclude_bundles": []});
    refused(c.create(EntityKind::LookupProvider, lp), "scope_warn");
    let mut lp = provider("lp");
    lp["scope"] = json!({"include_bundles": ["cold"], "exclude_bundles": []});
    refused(c.create(EntityKind::LookupProvider, lp), "scope_cold");
    // Order 2: the scope names a hot bundle, which then gets a cold part.
    let mut lp = provider("lp");
    lp["scope"] = json!({"include_bundles": ["hot-block"], "exclude_bundles": ["lookup-exclude"]});
    c.ok(EntityKind::LookupProvider, lp);
    refused(
        c.update(
            EntityKind::Bundle,
            "hot-block",
            json!({"name": "h", "purpose": "block", "feeds": [{"feed": "f", "tier": "cold"}]}),
        ),
        "scope_cold",
    );
    // auto only counts with hot_max_mib.
    c.update(
        EntityKind::Bundle,
        "hot-block",
        json!({"name": "h", "purpose": "block", "feeds": [{"feed": "f", "tier": "auto"}]}),
    )
    .unwrap();
    refused(
        c.update(EntityKind::Bundle, "hot-block", json!({"name": "h", "purpose": "block", "hot_max_mib": 4, "feeds": [{"feed": "f", "tier": "auto"}]})),
        "scope_cold",
    );
    // Attachment scopes alike.
    refused(
        c.create(EntityKind::Profile, json!({"id": "p", "name": "p", "lookup_providers": [{"provider": "lp", "timing": "after_answer", "include_bundles": ["cold"]}]})),
        "scope_cold",
    );
    // A profile can't list scope (or warn) bundles in allow/block.
    refused(
        c.create(
            EntityKind::Profile,
            json!({"id": "p", "name": "p", "block": ["lookup-exclude"]}),
        ),
        "wrong_action",
    );
    refused(
        c.create(
            EntityKind::Profile,
            json!({"id": "p", "name": "p", "allow": ["warn-common"]}),
        ),
        "wrong_action",
    );
}

/// #11: the cross-check names a shared upstream group. Each member is checked against the
/// upstreams that forward queries (the profiles' groups and their forward zones' groups), in
/// either order; an upstream that only sits in the registry, the checker's own included, never
/// conflicts.
#[test]
fn crosscheck_group_independence_in_either_order() {
    let mut c = Cfg::new();
    let up = |id: &str, op: &str, ip: &str, host: &str| json!({"id": id, "name": id, "protocol": "dot", "ip": ip, "port": 853, "tls_host": host, "operator": op});
    let group = |id: &str, members: &[&str]| json!({"id": id, "name": id, "upstreams": members, "strategy": "failover"});
    let check = |g: &str| json!({"crosscheck": {"enabled": true, "group": g}});
    refused(c.settings(check("nope")), "unknown_upstream_group");
    // The default profile forwards through the system `cloudflare-security` group (1.1.1.2 over DoT).
    c.ok(
        EntityKind::Upstream,
        up("cc-op", "Cloudflare", "9.9.9.10", "dns10.quad9.net"),
    );
    c.ok(EntityKind::UpstreamGroup, group("g-op", &["cc-op"]));
    refused(c.settings(check("g-op")), "crosscheck_operator");
    c.ok(
        EntityKind::Upstream,
        up("cc-ip", "quad9", "1.1.1.2", "dns10.quad9.net"),
    );
    c.ok(EntityKind::UpstreamGroup, group("g-ip", &["cc-ip"]));
    refused(c.settings(check("g-ip")), "crosscheck_ip");
    c.ok(
        EntityKind::Upstream,
        up("cc-dom", "quad9", "9.9.9.10", "x.cloudflare-dns.com"),
    );
    c.ok(EntityKind::UpstreamGroup, group("g-dom", &["cc-dom"]));
    refused(c.settings(check("g-dom")), "crosscheck_domain");
    refused(c.settings(check("cloudflare-security")), "crosscheck_forwards");
    // Cloudflare's 1.1.1.1 is the same operator as its malware-blocking resolvers, never an
    // independent check of them.
    refused(c.settings(check("cloudflare")), "crosscheck_operator");
    // Plain members and oversized groups can't answer the cross-check.
    c.ok(EntityKind::Upstream, json!({"id": "lan", "name": "lan", "protocol": "udp", "ip": "192.168.1.1", "port": 53, "operator": "lan"}));
    c.ok(EntityKind::UpstreamGroup, group("g-lan", &["lan"]));
    refused(c.settings(check("g-lan")), "group_not_encrypted");

    c.ok(
        EntityKind::Upstream,
        up("q9-10", "quad9", "9.9.9.10", "dns10.quad9.net"),
    );
    c.ok(EntityKind::UpstreamGroup, group("checker", &["q9-10"]));
    c.settings(check("checker")).unwrap();
    // Another Quad9 upstream in the registry is fine while nothing forwards through it…
    c.ok(
        EntityKind::Upstream,
        up("q9", "other", "9.9.9.9", "dns.quad9.net"),
    );
    c.ok(EntityKind::UpstreamGroup, group("fwd", &["q9"]));
    // …and forwarding edits save (with warnings) so provider swaps can proceed while independent
    // checks pause instead of blocking device DNS edits.
    let mut p = json!({"id": "kids", "name": "Kids", "upstream_group": "fwd"});
    c.ok(EntityKind::Profile, p.clone());
    assert!(
        c.issues()
            .iter()
            .any(|i| i.severity == Severity::Warning && i.code == "crosscheck_domain"),
        "expected crosscheck_domain warning after profile overlap"
    );
    p["upstream_group"] = json!("checker");
    c.update(EntityKind::Profile, "kids", p.clone()).unwrap();
    assert!(
        c.issues()
            .iter()
            .any(|i| i.severity == Severity::Warning && i.code == "crosscheck_forwards"),
        "expected crosscheck_forwards warning after profile overlap"
    );
    // A member added to the checker's group also saves with a warning (1.1.1.2 forwards for the
    // default profile, as a member of the `cloudflare-security` group's preset).
    c.update(
        EntityKind::UpstreamGroup,
        "checker",
        group("checker", &["q9-10", "cc-ip"]),
    )
    .unwrap();
    assert!(
        c.issues()
            .iter()
            .any(|i| i.severity == Severity::Warning && i.code == "crosscheck_ip"),
        "expected crosscheck_ip warning after group overlap"
    );
    // Restoring the group removes the IP overlap while keeping profile overlap warnings;
    // explicitly switching crosscheck to another conflicting group in settings is still refused.
    c.update(EntityKind::UpstreamGroup, "checker", group("checker", &["q9-10"]))
        .unwrap();
    refused(c.settings(check("g-op")), "crosscheck_operator");
    // Unrelated settings edits still succeed while crosscheck is paused on its saved group.
    c.settings(json!({"dnssec": {"max_per_minute": 150}})).unwrap();
    // A preset's member is its group's: no other group names it.
    refused(
        c.update(
            EntityKind::UpstreamGroup,
            "checker",
            group("checker", &["q9-10", "cloudflare--dot-v4a"]),
        ),
        "owned_member",
    );
    // A group the cross-check uses can't be deleted.
    refused(
        c.apply(EntityKind::UpstreamGroup, Op::Delete("checker".into())),
        "unknown_upstream_group",
    );
    // Enabling without a group is refused too.
    let mut c = Cfg::new();
    refused(
        c.settings(json!({"crosscheck": {"enabled": true}})),
        "bad_setting",
    );
}

#[test]
fn system_objects_and_journal() {
    let mut c = Cfg::new();
    for (kind, id) in [
        (EntityKind::Feed, "manual-block"),
        (EntityKind::Feed, "lookup-exclude"),
        (EntityKind::Bundle, "warn-common"),
        (EntityKind::UpstreamGroup, "cloudflare"),
        (EntityKind::UpstreamGroup, "cloudflare-security"),
    ] {
        assert!(
            matches!(c.apply(kind, Op::Delete(id.into())), Err(CoreError::Forbidden(_))),
            "{id}"
        );
    }
    // System objects can be edited.
    c.update(EntityKind::Feed, "manual-block", json!({"name": "My blocks"}))
        .unwrap();
    // Secrets never reach the journal; credential-looking config fields are masked.
    store::with_tx(&mut c.conn, |tx| {
        store::update_secret(
            tx,
            jiff::Timestamp::now(),
            None,
            "am_rt",
            store::SecretUpdate {
                value: Some("VERY-SECRET"),
                ..Default::default()
            },
            &Actor::cli(),
        )
    })
    .unwrap();
    let mut lp = provider("lp");
    lp["config"] = json!({"url": "https://x/{domain}", "headers": {"Authorization": "Bearer ${secret:am_rt}", "X-Token": "inline-token-123"},
                          "verdict": {"path": "$.risk", "block_if": ">= 7"}});
    // A credential written in clear is refused (README §2 Secrets).
    refused(
        c.create(EntityKind::LookupProvider, lp.clone()),
        "literal_credential",
    );
    lp["config"]["headers"]["X-Token"] = json!("${secret:am_rt}");
    c.ok(EntityKind::LookupProvider, lp);
    let journal: Vec<String> = {
        let mut st = c.conn.prepare("SELECT diff_json FROM config_changes").unwrap();
        st.query_map([], |r| r.get(0))
            .unwrap()
            .map(|r| r.unwrap())
            .collect()
    };
    let all = journal.join("\n");
    assert!(!all.contains("VERY-SECRET"));
    assert!(!all.contains("inline-token-123"));
    assert!(all.contains("${secret:am_rt}"));
    // A provider save keeps its cache generation unless it asks to clear the cached verdicts
    // (#189), a config change included; asking moves it on.
    let m = store::load_model(&c.conn).unwrap();
    let g1 = m.lookup_providers["lp"].cache_generation.clone();
    let mut lp = provider("lp");
    lp["config"] = json!({"url": "https://x/{domain}", "headers": {"Authorization": "Bearer ${secret:am_rt}", "X-Token": "${secret:am_rt}"},
                          "verdict": {"path": "$.risk", "block_if": ">= 7"}});
    lp["before_answer_timeout_ms"] = json!(200);
    c.update(EntityKind::LookupProvider, "lp", lp).unwrap();
    let g2 = store::load_model(&c.conn).unwrap().lookup_providers["lp"]
        .cache_generation
        .clone();
    assert_eq!(g1, g2);
    c.update(EntityKind::LookupProvider, "lp", provider("lp"))
        .unwrap();
    let g3 = store::load_model(&c.conn).unwrap().lookup_providers["lp"]
        .cache_generation
        .clone();
    assert_eq!(g2, g3, "a config change alone keeps the verdicts");
    store::with_tx(&mut c.conn, |tx| {
        store::apply(
            tx,
            jiff::Timestamp::now(),
            EntityKind::LookupProvider,
            Op::Update("lp".into(), provider("lp")),
            &Actor::cli(),
            Some(true),
        )
    })
    .unwrap();
    let g4 = store::load_model(&c.conn).unwrap().lookup_providers["lp"]
        .cache_generation
        .clone();
    assert_ne!(g3, g4);
}

#[test]
fn a_problem_left_by_an_older_release_doesnt_block_other_saves() {
    let mut c = Cfg::new();
    // Break the model behind the store's back (as an older release might have stored it).
    c.conn
        .execute(
            "UPDATE profiles SET body_json = json_set(body_json, '$.upstream', 'gone') WHERE id = 'default'",
            [],
        )
        .unwrap();
    // An unrelated save still goes through; one that adds a new problem doesn't.
    c.ok(EntityKind::Feed, feed("unrelated"));
    refused(
        c.create(
            EntityKind::Profile,
            json!({"id": "p2", "name": "p", "upstream_group": "nope"}),
        ),
        "unknown_group",
    );
}

/// `GET /edges/pending` and `POST /feeds/import` are operations of their own: an edge with the id
/// `pending` or a feed with the id `import` could never be read, replaced or deleted under its own
/// path, so it can't be saved, and neither can a provider whose one feed would take that id. Filters
/// take `all` and `each` for every edge.
#[test]
fn ids_the_api_uses_itself_are_refused() {
    let mut c = Cfg::new();
    let key = format!("SHA256:{}", "A".repeat(43));
    for id in ["pending", "all", "each"] {
        let edge = json!({"id": id, "name": "an edge", "key": key});
        refused(c.create(EntityKind::Edge, edge), "reserved_id");
    }
    refused(c.create(EntityKind::Feed, feed("import")), "reserved_id");
    let mut import = fp("import", "http", json!({"url": "https://lists.example/a.txt"}));
    refused(c.create(EntityKind::FeedProvider, import.clone()), "reserved_id");
    // Without a feed of that name, the provider itself is reachable.
    import["exclude"] = json!(["response"]);
    c.ok(EntityKind::FeedProvider, import);
    // A provider of an archive names its feeds after their files, and never one `import`, which
    // is what is left for a file without a letter an id can have.
    let mut c = Cfg::new();
    let mut import = fp(
        "import",
        "http",
        json!({"url": "https://lists.example/a.tar", "archive": "tar"}),
    );
    c.ok(EntityKind::FeedProvider, import.clone());
    stored_listing(&c, "import", &["a.txt", "名.txt"]);
    import["files"] = json!([{"match": "*.txt", "feed": {"format": "plain"}}]);
    let out = c
        .update(EntityKind::FeedProvider, "import", import.clone())
        .unwrap();
    assert_eq!(out.feeds_added, ["import-a", "import-2"]);
    // Those feeds don't let an edit to one fixed file add the feed `import`.
    import["config"] = json!({"url": "https://lists.example/a.txt", "archive": "auto"});
    import["files"] = json!([{"match": "response", "feed": {"format": "plain"}}]);
    refused(
        c.update(EntityKind::FeedProvider, "import", import),
        "reserved_id",
    );
    // Every literal segment the API routes beside an entity's `{id}` is reserved for it, and the
    // words of the edge filter.
    assert_eq!(
        picket_core::config::validate::RESERVED_IDS,
        [
            ("edge", "pending"),
            ("edge", "all"),
            ("edge", "each"),
            ("feed", "import"),
            ("feed", "picket--allow"),
            ("feed", "picket--block"),
            ("feed", "picket--lookup-exclude"),
        ]
    );
}

/// The console adds an object at `/<list>/new`, so none gets the id `new` any more. One that an
/// earlier release stored is still saved, and deleted.
#[test]
fn no_new_object_gets_the_id_new() {
    let mut c = Cfg::new();
    let proxy = |id: &str| json!({"id": id, "name": "P", "protocol": "socks5", "address": "192.0.2.1:1080"});
    for (kind, body) in [
        (
            EntityKind::Edge,
            json!({"id": "new", "name": "new", "key": format!("SHA256:{}", "A".repeat(43))}),
        ),
        (EntityKind::Profile, json!({"id": "new", "name": "New"})),
        (EntityKind::Feed, feed("new")),
        (EntityKind::Proxy, proxy("new")),
    ] {
        refused(c.create(kind, body), "reserved_id");
    }
    let secret = |c: &mut Cfg| {
        store::with_tx(&mut c.conn, |tx| {
            let update = store::SecretUpdate {
                value: Some("value"),
                ..Default::default()
            };
            store::update_secret(
                tx,
                jiff::Timestamp::UNIX_EPOCH,
                None,
                "new",
                update,
                &Actor::cli(),
            )
        })
    };
    refused(secret(&mut c), "reserved_id");

    c.ok(EntityKind::Proxy, proxy("old"));
    c.conn
        .execute_batch(
            "UPDATE proxies SET id = 'new', body_json = json_set(body_json, '$.id', 'new');
             INSERT INTO secrets(name, value_enc, revision, updated_at) VALUES ('new', x'00', 'r', '2026-12-01T00:00:00Z');",
        )
        .unwrap();
    assert_eq!(c.issues().iter().filter(|i| i.id == "new").count(), 0);
    c.update(EntityKind::Proxy, "new", proxy("new")).unwrap();
    secret(&mut c).unwrap();
    c.apply(EntityKind::Proxy, Op::Delete("new".into())).unwrap();
}

/// #172: core accepts exactly what an edge runs. A configuration at every bound the edge counts
/// or ranges in its journal warnings (`limit_warnings`) or checks its logging numbers against
/// (`logging_problem`), all from `picket_api::edge_limits`, has none of these errors, and the
/// edge cuts, lowers or refuses nothing of the object core renders from it. One item or step past
/// any of them is an error a save brings (so the save is refused) and something the edge would
/// cut or refuse. The whole object's bounds have a test of their own; the logs' retention is
/// rendered from core's settings (`edges::render` tests); the trust store's 256 certificates
/// can't be reached within the 64 KiB both sides allow.
#[test]
fn core_accepts_exactly_what_an_edge_runs() {
    use picket_api::edge_limits as lim;
    use picket_core::config::Model;
    use picket_core::config::validate::{new_errors, validate};
    use picket_edge::dns::runtime::limit_warnings;
    use picket_edge::logs::logging_problem;

    fn at_limits() -> Model {
        let mut m = Model::default();
        m.edges.insert(
            "e1".into(),
            serde_json::from_value(json!({"id": "e1", "name": "e1", "key": format!("SHA256:{}", "A".repeat(43)),
                "cache": {"size_mib": lim::CACHE_SIZE_MIB.end(), "stale_ttl_s": lim::CACHE_STALE_TTL_S.end(),
                    "stale_max_s": lim::TTL_MAX_S, "prefetch_min_hits": lim::CACHE_PREFETCH_MIN_HITS.end()},
                "limits": {"client_qps": lim::CLIENT_QPS.end(), "client_inflight": lim::CLIENT_INFLIGHT.end()},
                "logging": {"spool_after_s": lim::LOG_SPOOL_AFTER_S.end(), "spool_max_mib": lim::LOG_SPOOL_MIB.end(),
                    "batch_max": lim::LOG_BATCH_MAX.end()}}))
            .unwrap(),
        );
        for i in 0..lim::UPSTREAMS {
            let id = format!("u{i:02}");
            m.upstreams.insert(
                id.clone(),
                serde_json::from_value(json!({"id": id, "name": id, "protocol": "udp",
                    "ip": "192.0.2.53", "port": 53, "operator": "example"}))
                .unwrap(),
            );
        }
        let groups = lim::UPSTREAMS / lim::GROUP_UPSTREAMS;
        for g in 0..groups {
            let id = format!("g{g}");
            let members: Vec<String> = (0..lim::GROUP_UPSTREAMS)
                .map(|n| format!("u{:02}", g * lim::GROUP_UPSTREAMS + n))
                .collect();
            m.upstream_groups.insert(
                id.clone(),
                serde_json::from_value(json!({"id": id, "name": id, "upstreams": members})).unwrap(),
            );
        }
        let zones: Vec<String> = (0..lim::PROFILE_FORWARD_ZONES)
            .map(|i| format!("z{i:03}"))
            .collect();
        for (i, z) in zones.iter().enumerate() {
            m.forward_zones.insert(
                z.clone(),
                serde_json::from_value(json!({"id": z, "zone": format!("{z}.example"),
                    "group": format!("g{}", i % groups)}))
                .unwrap(),
            );
        }
        let sync: Vec<Value> = (0..lim::PROFILE_SYNC_ATTACHMENTS)
            .map(|i| json!({"provider": format!("lp{i:02}"), "timing": "before_answer"}))
            .collect();
        for i in 0..lim::PROFILE_SYNC_ATTACHMENTS {
            let id = format!("lp{i:02}");
            m.lookup_providers.insert(
                id.clone(),
                serde_json::from_value(json!({"id": id, "name": id, "module": "dns", "config": {},
                    "cache": {"max_mib": picket_lookup::client::MAX_RAM_MIB},
                    "limits": {"max_inflight": picket_lookup::client::MAX_INFLIGHT_CAP}}))
                .unwrap(),
            );
        }
        m.profiles.insert(
            "p".into(),
            serde_json::from_value(json!({"id": "p", "name": "p", "upstream_group": "g0",
                "forward_zones": zones, "lookup_providers": sync,
                "ttl": {"min": 0, "max": lim::TTL_MAX_S},
                "temporary_allows": {"self_service": true, "max_duration": format!("{}s", lim::BYPASS_MAX_DURATION_S)}}))
            .unwrap(),
        );
        m
    }

    let base = at_limits();
    let before = validate(&base, jiff::Timestamp::now());
    let render = |m: &Model| {
        picket_core::edges::render(m, "e1", &picket_core::edges::EdgeState::of_model(m))
            .unwrap()
            .config
    };
    let none: Vec<String> = Vec::new();
    assert_eq!(
        limit_warnings(&render(&base)),
        none,
        "the edge runs it all as written"
    );
    assert_eq!(logging_problem(&render(&base).logging), None);
    // What the edge would do past a bound: cut or lower it, or refuse the object.
    let edge_changes = |m: &Model| {
        let cfg = render(m);
        !limit_warnings(&cfg).is_empty() || logging_problem(&cfg.logging).is_some()
    };

    type Change = fn(&mut Model);
    let past: [(&str, Option<&str>, &str, Change); 15] = [
        ("profile", Some("ttl"), "range", |m| {
            m.profiles.get_mut("p").unwrap().edge.ttl.max += 1
        }),
        ("profile", Some("forward_zones"), "too_many", |m| {
            let mut z = m.forward_zones["z000"].clone();
            z.id = "z999".into();
            z.zone = "z999.example".into();
            m.forward_zones.insert("z999".into(), z);
            m.profiles
                .get_mut("p")
                .unwrap()
                .edge
                .forward_zones
                .push("z999".into());
        }),
        ("profile", Some("lookup_providers"), "too_many", |m| {
            let mut lp = m.lookup_providers["lp00"].clone();
            lp.id = "lp99".into();
            m.lookup_providers.insert("lp99".into(), lp);
            let mut a = m.profiles["p"].edge.lookup_providers[0].clone();
            a.provider = "lp99".into();
            m.profiles.get_mut("p").unwrap().edge.lookup_providers.push(a);
        }),
        ("profile", Some("temporary_allows"), "range", |m| {
            let p = m.profiles.get_mut("p").unwrap();
            p.edge.temporary_allows.max_duration =
                picket_api::DurationStr::secs(picket_api::edge_limits::BYPASS_MAX_DURATION_S + 60);
        }),
        ("upstream_group", Some("upstreams"), "too_many", |m| {
            m.upstream_groups
                .get_mut("g0")
                .unwrap()
                .upstreams
                .push("u20".into());
        }),
        ("upstream_group", Some("upstreams"), "too_many_upstreams", |m| {
            // One more upstream in use, through a second profile's group.
            let mut u = m.upstreams["u00"].clone();
            u.id = "u99".into();
            m.upstreams.insert("u99".into(), u);
            let mut g = m.upstream_groups["g0"].clone();
            g.id = "g9".into();
            g.upstreams = vec!["u99".into()];
            m.upstream_groups.insert("g9".into(), g);
            let mut p = m.profiles["p"].clone();
            p.id = "p2".into();
            p.edge.upstream_group = "g9".into();
            p.edge.forward_zones.clear();
            p.edge.lookup_providers.clear();
            m.profiles.insert("p2".into(), p);
        }),
        ("edge", Some("cache.size_mib"), "range", |m| {
            m.edges.get_mut("e1").unwrap().settings.cache.size_mib += 1;
        }),
        ("edge", Some("cache.stale_ttl_s"), "range", |m| {
            m.edges.get_mut("e1").unwrap().settings.cache.stale_ttl_s = 0;
        }),
        ("edge", Some("cache.stale_max_s"), "range", |m| {
            m.edges.get_mut("e1").unwrap().settings.cache.stale_max_s += 1;
        }),
        ("edge", Some("cache.prefetch_min_hits"), "range", |m| {
            m.edges.get_mut("e1").unwrap().settings.cache.prefetch_min_hits += 1;
        }),
        ("edge", Some("limits.client_qps"), "range", |m| {
            m.edges.get_mut("e1").unwrap().settings.limits.client_qps += 1;
        }),
        ("edge", Some("limits.client_inflight"), "range", |m| {
            m.edges.get_mut("e1").unwrap().settings.limits.client_inflight += 1;
        }),
        ("edge", Some("logging.spool_after_s"), "range", |m| {
            m.edges.get_mut("e1").unwrap().settings.logging.spool_after_s += 1;
        }),
        ("edge", Some("logging.spool_max_mib"), "range", |m| {
            m.edges.get_mut("e1").unwrap().settings.logging.spool_max_mib += 1;
        }),
        ("edge", Some("logging.batch_max"), "range", |m| {
            m.edges.get_mut("e1").unwrap().settings.logging.batch_max += 1;
        }),
    ];
    for (entity, field, code, change) in past {
        let mut m = at_limits();
        change(&mut m);
        let brought = new_errors(&before, &validate(&m, jiff::Timestamp::now()));
        assert!(
            brought
                .iter()
                .any(|i| i.entity == entity && i.field.as_deref() == field && i.code == code),
            "{entity} {field:?} {code}: {brought:?}"
        );
        assert!(
            edge_changes(&m),
            "{entity} {field:?}: the edge would cut or refuse it too"
        );
    }

    // What the lookup client itself lowers, on core and on edges.
    type LookupChange = fn(&mut picket_api::edge_config::LookupSettings);
    let past_lookup: [(&str, LookupChange); 2] = [
        ("cache.max_mib", |s| s.cache.max_mib += 1),
        ("limits", |s| s.limits.max_inflight += 1),
    ];
    for (field, change) in past_lookup {
        let mut m = at_limits();
        change(&mut m.lookup_providers.get_mut("lp00").unwrap().settings);
        let brought = new_errors(&before, &validate(&m, jiff::Timestamp::UNIX_EPOCH));
        assert!(
            brought
                .iter()
                .any(|i| i.field.as_deref() == Some(field) && i.code == "range"),
            "{field}: {brought:?}"
        );
    }

    // `unifi.networks` is bounded by `MAX_NETWORK_POLICIES` (the helper's interface cap):
    // at the bound it is accepted, one past is refused with `too_many`.
    let make_nets = |n: usize| -> Vec<picket_api::unifi_nat::NetworkPolicy> {
        (0..n)
            .map(|i| {
                serde_json::from_value(json!({"network": format!("n{i:02}"), "destination": "monitor"}))
                    .unwrap()
            })
            .collect()
    };
    let mut at_nets = at_limits();
    at_nets.edges.get_mut("e1").unwrap().settings.unifi.networks =
        make_nets(picket_api::unifi_nat::MAX_NETWORK_POLICIES);
    assert!(new_errors(&before, &validate(&at_nets, jiff::Timestamp::now())).is_empty());
    at_nets.edges.get_mut("e1").unwrap().settings.unifi.networks =
        make_nets(picket_api::unifi_nat::MAX_NETWORK_POLICIES + 1);
    let brought = new_errors(&before, &validate(&at_nets, jiff::Timestamp::now()));
    assert!(
        brought.iter().any(|i| i.entity == "edge"
            && i.field.as_deref() == Some("unifi.networks")
            && i.code == "too_many"),
        "expected unifi.networks too_many: {brought:?}"
    );
}

/// As many forward zones as a profile may name.
fn full_zones() -> Vec<picket_core::config::model::ForwardZoneDef> {
    (0..picket_api::edge_limits::PROFILE_FORWARD_ZONES)
        .map(|i| {
            serde_json::from_value(
                json!({"id": format!("z{i:03}"), "zone": format!("z{i:03}.example"),
                "group": "default"}),
            )
            .unwrap()
        })
        .collect()
}

/// `n` profiles, each naming every one of [`full_zones`].
fn full_profiles(n: usize) -> Vec<picket_core::config::model::ProfileDef> {
    let zones: Vec<String> = full_zones().into_iter().map(|z| z.id).collect();
    (0..n)
        .map(|i| {
            serde_json::from_value(json!({"id": format!("p{i:03}"), "name": format!("p{i}"),
                "dns_name": format!("p{i:03}"),
                "upstream_group": "default", "forward_zones": zones}))
            .unwrap()
        })
        .collect()
}

/// #172: an edge's whole config object stays within what an edge accepts: past the values an
/// object may hold (less room for what core adds when it publishes), the save is refused.
#[test]
fn an_edge_config_object_past_the_edge_bounds_is_refused() {
    use picket_core::config::validate::validate;
    let mut m = picket_core::config::Model::default();
    m.edges.insert(
        "e1".into(),
        serde_json::from_value(
            json!({"id": "e1", "name": "e1", "key": format!("SHA256:{}", "A".repeat(43))}),
        )
        .unwrap(),
    );
    // Each profile within its own bounds, together more values than an object may hold.
    let (zones, profiles) = (full_zones(), full_profiles(250));
    m.upstreams.insert(
        "u".into(),
        serde_json::from_value(json!({"id": "u", "name": "u", "protocol": "udp",
            "ip": "192.0.2.53", "port": 53, "operator": "example"}))
        .unwrap(),
    );
    m.upstream_groups.insert(
        "default".into(),
        serde_json::from_value(json!({"id": "default", "name": "d", "upstreams": ["u"]})).unwrap(),
    );
    m.forward_zones
        .extend(zones.into_iter().map(|z| (z.id.clone(), z)));
    m.profiles.extend(profiles.into_iter().map(|p| (p.id.clone(), p)));
    let issues = validate(&m, jiff::Timestamp::now());
    assert!(
        issues
            .iter()
            .any(|i| i.code == "config_too_large" && i.id == "e1"),
        "{:?}",
        issues.iter().map(|i| &i.code).collect::<Vec<_>>()
    );
    assert!(!issues.iter().any(|i| i.code == "too_many"));
    for n in 100..250 {
        m.profiles.remove(&format!("p{n:03}"));
    }
    assert!(
        !validate(&m, jiff::Timestamp::now())
            .iter()
            .any(|i| i.code == "config_too_large")
    );
}

fn a_certificate() -> String {
    let key = rcgen::KeyPair::generate().unwrap();
    rcgen::CertificateParams::new(vec!["ca.example".to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap()
        .pem()
}

#[test]
fn trust_stores_must_hold_certificates() {
    let mut c = Cfg::new();
    let garbage = "-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydGlmaWNhdGU=\n-----END CERTIFICATE-----\n";
    let store = |pem: &str| json!({"id": "ca", "name": "CA", "pem": pem});
    refused(
        c.create(EntityKind::TrustStore, store(garbage)),
        "bad_trust_store",
    );
    // #73: a store may hold no certificate only while it adds Mozilla's roots (the default).
    refused(
        c.create(
            EntityKind::TrustStore,
            json!({"id": "ca", "name": "CA", "pem": "", "mozilla_roots": false}),
        ),
        "bad_trust_store",
    );
    c.ok(
        EntityKind::TrustStore,
        json!({"id": "public", "name": "Public", "pem": ""}),
    );
    assert!(c.model().trust_stores["public"].mozilla_roots, "on by default");
    let up = |ts: &str| {
        json!({"id": "q9", "name": "q", "protocol": "dot", "ip": "9.9.9.9", "port": 853,
               "tls_host": "dns.quad9.net", "operator": "quad9", "trust_store": ts})
    };
    // An upstream names a store that exists; a plain one names none.
    refused(c.create(EntityKind::Upstream, up("ca")), "unknown_trust_store");
    c.ok(EntityKind::TrustStore, store(&a_certificate()));
    c.ok(EntityKind::Upstream, up("ca"));
    refused(
        c.create(
            EntityKind::Upstream,
            json!({"id": "lan9", "name": "lan", "protocol": "udp", "ip": "192.168.1.9", "port": 53,
                   "operator": "lan", "trust_store": "ca"}),
        ),
        "trust_store_plain",
    );
    // A store's certificates can't become garbage while it is named, and it can't be deleted.
    refused(
        c.update(EntityKind::TrustStore, "ca", store(garbage)),
        "bad_trust_store",
    );
    match c.apply(EntityKind::TrustStore, Op::Delete("ca".into())) {
        Err(CoreError::Conflict(m)) => {
            assert!(m.contains("trust store \"CA\" is used by upstream \"q\""), "{m}")
        }
        other => panic!("{other:?}"),
    }
    // Core's resolver names a shared group (#11): it exists and its members are DoT or DoH;
    // their trust stores are the upstreams' own.
    refused(
        c.settings(json!({"resolver": {"group": "nope"}})),
        "unknown_upstream_group",
    );
    c.ok(EntityKind::Upstream, json!({"id": "lan", "name": "lan", "protocol": "udp", "ip": "192.168.1.1", "port": 53, "operator": "lan"}));
    c.ok(
        EntityKind::UpstreamGroup,
        json!({"id": "plain", "name": "plain", "upstreams": ["lan"]}),
    );
    refused(
        c.settings(json!({"resolver": {"group": "plain"}})),
        "group_not_encrypted",
    );
    c.ok(
        EntityKind::UpstreamGroup,
        json!({"id": "q9", "name": "q9", "upstreams": ["q9"]}),
    );
    c.settings(json!({"resolver": {"group": "q9"}})).unwrap();
    // The inline endpoint form is gone.
    assert!(
        c.settings(json!({"resolver": {"protocol": "dot", "ip": "9.9.9.9", "tls_host": "dns.quad9.net"}}))
            .is_err()
    );
    // A plain member can't join it afterwards, and it can't be deleted while named.
    refused(
        c.update(
            EntityKind::UpstreamGroup,
            "q9",
            json!({"id": "q9", "name": "q9", "upstreams": ["lan"]}),
        ),
        "group_not_encrypted",
    );
    refused(
        c.apply(EntityKind::UpstreamGroup, Op::Delete("q9".into())),
        "unknown_upstream_group",
    );
}

/// #72: the DNSSEC audit names a shared group whose members are all DoT or DoH, the system
/// `cloudflare` group by default, with no independence rule; a group it names can't be deleted;
/// `dnssec.listener` and `dnssec.source_ips` are gone.
#[test]
fn the_dnssec_audit_names_an_encrypted_group() {
    let mut c = Cfg::new();
    assert_eq!(c.model().settings.dnssec.group, "cloudflare");
    refused(
        c.settings(json!({"dnssec": {"group": "nope"}})),
        "unknown_upstream_group",
    );
    c.ok(EntityKind::Upstream, json!({"id": "lan", "name": "lan", "protocol": "udp", "ip": "192.168.1.1", "port": 53, "operator": "lan"}));
    c.ok(
        EntityKind::UpstreamGroup,
        json!({"id": "plain", "name": "plain", "upstreams": ["lan"]}),
    );
    refused(
        c.settings(json!({"dnssec": {"group": "plain"}})),
        "group_not_encrypted",
    );
    c.ok(
        EntityKind::Upstream,
        json!({"id": "q9", "name": "q", "protocol": "dot", "ip": "9.9.9.9", "port": 853,
               "tls_host": "dns.quad9.net", "operator": "quad9"}),
    );
    c.ok(
        EntityKind::UpstreamGroup,
        json!({"id": "q9", "name": "q9", "upstreams": ["q9"]}),
    );
    // No independence rule: the group may forward devices' queries too.
    c.ok(
        EntityKind::Profile,
        json!({"id": "p", "name": "p", "upstream_group": "q9"}),
    );
    c.settings(json!({"dnssec": {"group": "q9"}})).unwrap();
    refused(
        c.update(
            EntityKind::UpstreamGroup,
            "q9",
            json!({"id": "q9", "name": "q9", "upstreams": ["lan"]}),
        ),
        "group_not_encrypted",
    );
    c.apply(EntityKind::Profile, Op::Delete("p".into())).unwrap();
    refused(
        c.apply(EntityKind::UpstreamGroup, Op::Delete("q9".into())),
        "unknown_upstream_group",
    );
    let refs = picket_core::config::refs::of(&c.model(), EntityKind::UpstreamGroup, "q9");
    assert!(
        refs.used_by
            .iter()
            .any(|r| r.role == "dnssec" && r.field == "dnssec.group"),
        "{:?}",
        refs.used_by
    );
    for retired in [
        json!({"dnssec": {"listener": "doh"}}),
        json!({"dnssec": {"source_ips": ["10.0.0.1/32"]}}),
    ] {
        assert!(c.settings(retired.clone()).is_err(), "{retired}");
    }
}

#[test]
fn every_upstream_names_its_operator() {
    // Presets fill `operator`; a custom endpoint must set a lowercase provider identity, and core
    // normalises casing and surrounding whitespace on write.
    let mut c = Cfg::new();
    let plain = |op: Option<&str>| {
        let mut v = json!({"id": "dnsmasq", "name": "d", "protocol": "udp", "ip": "127.0.0.1", "port": 53});
        if let Some(op) = op {
            v["operator"] = json!(op);
        }
        v
    };
    refused(c.create(EntityKind::Upstream, plain(None)), "operator_missing");
    refused(
        c.create(EntityKind::Upstream, plain(Some("   "))),
        "operator_missing",
    );
    refused(
        c.create(EntityKind::Upstream, plain(Some("my lan!"))),
        "bad_operator",
    );
    c.ok(EntityKind::Upstream, plain(Some("  My_LAN-1 ")));
    let m = c.model();
    assert_eq!(m.upstreams["dnsmasq"].operator.as_deref(), Some("my_lan-1"));
    assert_eq!(
        picket_core::config::net_live::stored_of_upstream(&m.upstreams["dnsmasq"])["operator"],
        json!("my_lan-1")
    );
    assert!(!picket_core::config::validate::is_operator("Cloudflare"));
    assert!(picket_core::config::validate::is_operator("cloudflare"));
    // TCP as UDP: a custom endpoint names it, whatever its protocol (#1413) …
    let mut tcp = plain(None);
    tcp["id"] = json!("dnsmasq-tcp");
    tcp["protocol"] = json!("tcp");
    refused(c.create(EntityKind::Upstream, tcp.clone()), "operator_missing");
    tcp["operator"] = json!("lan");
    c.ok(EntityKind::Upstream, tcp);
    // … while one built from a preset inherits its preset's.
    c.ok(
        EntityKind::Upstream,
        json!({"id": "q9", "name": "q", "preset": {"id": "quad9", "params": {"transport": "dot"}}}),
    );
    assert_eq!(c.model().upstreams["q9"].operator.as_deref(), Some("quad9"));
}

#[test]
fn forward_zones_conflict_only_within_a_profile() {
    let mut c = Cfg::new();
    c.ok(EntityKind::Upstream, json!({"id": "dnsmasq", "name": "d", "protocol": "udp", "ip": "127.0.0.1", "port": 53, "operator": "lan"}));
    c.ok(EntityKind::Upstream, json!({"id": "other", "name": "o", "protocol": "udp", "ip": "192.168.1.3", "port": 53, "operator": "lan"}));
    c.ok(
        EntityKind::UpstreamGroup,
        json!({"id": "local", "name": "l", "upstreams": ["dnsmasq"]}),
    );
    c.ok(
        EntityKind::UpstreamGroup,
        json!({"id": "local2", "name": "l2", "upstreams": ["other"]}),
    );
    // Two profiles may route one zone to different groups.
    c.ok(
        EntityKind::ForwardZone,
        json!({"id": "lan-a", "zone": "lan", "group": "local"}),
    );
    c.ok(
        EntityKind::ForwardZone,
        json!({"id": "lan-b", "zone": "lan", "group": "local2"}),
    );
    c.ok(
        EntityKind::Profile,
        json!({"id": "a", "name": "a", "forward_zones": ["lan-a"]}),
    );
    c.ok(
        EntityKind::Profile,
        json!({"id": "b", "name": "b", "forward_zones": ["lan-b"]}),
    );
    // One profile can't route it twice.
    refused(
        c.create(
            EntityKind::Profile,
            json!({"id": "c", "name": "c", "forward_zones": ["lan-a", "lan-b"]}),
        ),
        "duplicate_zone",
    );
}

#[test]
fn profile_warnings() {
    let mut c = Cfg::new();
    // Block answers open no firewall entries, so a custom_ip block page under enforcement needs a
    // local network or a UniFi exception.
    let out = c
        .create(
            EntityKind::Profile,
            json!({"id": "page", "name": "p", "block_response": {"type": "custom_ip", "ipv4": "192.168.1.9"}}),
        )
        .unwrap();
    assert!(
        out.warnings.iter().any(|w| w.code == "custom_ip_firewall"),
        "{:?}",
        out.warnings
    );
    // A block TTL over the edge's cap is accepted with a warning (the edge lowers it); one at the
    // cap gets none.
    let out = c
        .create(
            EntityKind::Profile,
            json!({"id": "longttl", "name": "l", "block_response": {"type": "nxdomain", "ttl": 3600}}),
        )
        .unwrap();
    assert!(
        out.warnings.iter().any(|w| w.code == "block_ttl_capped"),
        "{:?}",
        out.warnings
    );
    let out = c
        .create(
            EntityKind::Profile,
            json!({"id": "capttl", "name": "c", "block_response": {"type": "nxdomain", "ttl": picket_api::edge_config::MAX_BLOCK_TTL_S}}),
        )
        .unwrap();
    assert!(
        !out.warnings.iter().any(|w| w.code == "block_ttl_capped"),
        "{:?}",
        out.warnings
    );
    // Firewall admission & confirmation live on the network policy; confirming entries before
    // answering needs entries to confirm.
    refused(
        c.create(
            EntityKind::Edge,
            json!({
                "name": "confirm0",
                "key": picket_api::ids::fingerprint_spki(b"confirm0"),
                "unifi": {
                    "networks": [{
                        "network": "net-1",
                        "destination": "enforce",
                        "add_entries": false,
                        "confirm_before_answer": true
                    }]
                }
            }),
        ),
        "confirm_without_entries",
    );
    let out = c
        .create(
            EntityKind::Edge,
            json!({
                "name": "confirm1",
                "key": picket_api::ids::fingerprint_spki(b"confirm1"),
                "unifi": {
                    "networks": [{
                        "network": "net-1",
                        "destination": "enforce",
                        "add_entries": true,
                        "confirm_before_answer": true
                    }]
                }
            }),
        )
        .unwrap();
    assert!(out.warnings.is_empty(), "{:?}", out.warnings);
    // #50: self-service bypass needs allows that outlast a fresh block's cached answer
    // (hold max(65 s, TTL + 5 s), then 5 s for the reload).
    for (id, ttl, max, mode) in [
        ("short5m", 600, "5m", "self"),
        ("short1m", 10, "1m", "self"),
        ("short65s", 10, "65s", "self"),
        ("short14m", 890, "14m59s", "self"),
    ] {
        refused(
            c.create(
                EntityKind::Profile,
                json!({"id": id, "name": id, "block_response": {"type": "custom_ip", "ipv4": "192.168.1.9", "ttl": ttl},
                    "temporary_allows": {"self_service": mode == "self", "max_duration": max}}),
            ),
            "bypass_shorter_than_block_hold",
        );
    }
    for (id, ttl, max, mode) in [
        ("fits15m", 890, "15m", "self"),
        ("fits10m", 590, "10m", "self"),
        ("fits70s", 10, "70s", "self"),
        // Above the cap the edge serves 890 s: 15 min still fits.
        ("capped15m", 3600, "15m", "self"),
        ("offshort", 600, "1m", "off"),
    ] {
        c.create(
            EntityKind::Profile,
            json!({"id": id, "name": id, "block_response": {"type": "nxdomain", "ttl": ttl},
                "temporary_allows": {"self_service": mode == "self", "max_duration": max}}),
        )
        .unwrap_or_else(|e| panic!("{id}: {e:?}"));
    }
}

#[test]
fn bundle_rule_types() {
    let mut c = Cfg::new();
    c.ok(EntityKind::Feed, feed("f"));
    refused(
        c.create(
            EntityKind::Bundle,
            json!({"id": "b", "name": "b", "purpose": "block", "feeds": [{"feed": "f", "rule_types": ["dns", "dns"]}]}),
        ),
        "duplicate",
    );
    let out = c
        .create(
            EntityKind::Bundle,
            json!({"id": "s", "name": "s", "purpose": "lookup_scope", "feeds": [{"feed": "f", "rule_types": ["dns", "ip"]}]}),
        )
        .unwrap();
    assert!(
        out.warnings.iter().any(|w| w.code == "scope_dns_only"),
        "{:?}",
        out.warnings
    );
}

/// A feed provider body.
fn fp(id: &str, module: &str, cfg: Value) -> Value {
    json!({"id": id, "name": id, "module": module, "config": cfg})
}

#[test]
fn feed_provider_configs() {
    // security.md §4: downloads are HTTPS only; providers.md §3: each module's config.
    let mut c = Cfg::new();
    refused(
        c.create(
            EntityKind::FeedProvider,
            fp("h1", "http", json!({"url": "http://lists.example/l.txt"})),
        ),
        "bad_config",
    );
    refused(
        c.create(EntityKind::FeedProvider, fp("h2", "http", json!({}))),
        "bad_config",
    );
    refused(
        c.create(EntityKind::FeedProvider, fp("m1", "manual", json!({}))),
        "unknown_module",
    );
    refused(
        c.create(
            EntityKind::FeedProvider,
            fp("g1", "github", json!({"owner": "o"})),
        ),
        "bad_config",
    );
    refused(
        c.create(
            EntityKind::FeedProvider,
            fp("a1", "alphamountain_threat_1000", json!({"url": "ftp://x"})),
        ),
        "bad_config",
    );
    c.ok(
        EntityKind::FeedProvider,
        fp("h3", "http", json!({"url": "https://lists.example/l.txt"})),
    );
    c.ok(
        EntityKind::FeedProvider,
        fp("g2", "github", json!({"owner": "o", "repo": "r"})),
    );
    // providers.md §3: alphamountain_threat_1000 writes a plain file, so its feed's format must
    // be plain; its one file `community-threat-1000` is selected by default and becomes a feed
    // at once.
    let mut a2 = fp("a2", "alphamountain_threat_1000", json!({"min_risk_score": 7.0}));
    a2["files"] = json!([{"match": "community-threat-1000", "feed": {"format": "adblock"}}]);
    refused(
        c.create(EntityKind::FeedProvider, a2.clone()),
        "format_not_supported",
    );
    a2["files"] = json!([]);
    let out = c.create(EntityKind::FeedProvider, a2).unwrap();
    assert_eq!(
        out.feeds_added,
        vec!["a2"],
        "a provider of one fixed file: its id"
    );
    let m = store::load_model(&c.conn).unwrap();
    let f = &m.feeds["a2"];
    assert_eq!(f.format, picket_core::config::model::FeedFormat::Plain);
    assert_eq!(f.file.as_deref(), Some("community-threat-1000"));
    // No file name is empty or blank, whatever the module: a files entry `""` or `" "` is
    // refused as such (github paths and globs too).
    for (id, module, config) in [
        ("e1", "http", json!({"url": "https://lists.example/l.txt"})),
        ("e2", "github", json!({"owner": "o", "repo": "r"})),
        ("e3", "alphamountain_threat_1000", json!({})),
    ] {
        for blank in ["", " ", "\t "] {
            let mut p = fp(id, module, config.clone());
            p["files"] = json!([{"match": blank, "feed": {"format": "plain"}}]);
            refused(c.create(EntityKind::FeedProvider, p), "empty_file");
        }
    }
}

/// A `files` entry's feed settings are checked as a save of the feed checks them: with a new
/// provider, for a file added later and for a glob whose files are listed later. A stored entry
/// that isn't valid blocks no other edit, but adds no feed.
#[test]
fn a_files_entrys_feed_settings_are_checked_as_a_feeds() {
    let mut c = Cfg::new();
    let bad = [
        json!({"update_gates": {"max_change_ratio": 100.0}}),
        json!({"update_gates": {"max_parse_error_ratio": 1.5}}),
        json!({"update_gates": {"reject_drop_ratio": 0.0}}),
        json!({"update_gates": {"min_entries": 5, "max_entries": 4}}),
        json!({"update_gates": {"confirm_after": "8d"}}),
        json!({"modes": {"dns": {"mode": "replace", "expire_after": "1d"}}}),
        json!({"modes": {"dns": {"mode": "aggregate", "expire_after": "1m"}}}),
        json!({"format": "suricata", "format_options": {"domains_as": "exact"}}),
    ];
    let lists = |files: Value| {
        let mut p = fp("lists", "github", json!({"owner": "o", "repo": "r"}));
        p["files"] = files;
        p
    };
    c.ok(EntityKind::FeedProvider, lists(json!([])));
    stored_listing(&c, "lists", &["x.txt"]);
    for (i, settings) in bad.iter().enumerate() {
        let mut feed = settings.clone();
        if feed.get("format").is_none() {
            feed["format"] = json!("plain");
        }
        // The same settings are refused in a feed of its own.
        let mut own = feed.clone();
        own["id"] = json!(format!("own{i}"));
        own["name"] = json!("Own");
        assert!(c.create(EntityKind::Feed, own).is_err(), "{settings}");
        let mut new = fp(
            &format!("new{i}"),
            "http",
            json!({"url": "https://x.example/l.txt"}),
        );
        new["files"] = json!([{"match": "response", "feed": feed}]);
        refused(c.create(EntityKind::FeedProvider, new), "bad_feed");
        for file in ["x.txt", "*.csv"] {
            let p = lists(json!([{"match": file, "feed": settings}]));
            refused(c.update(EntityKind::FeedProvider, "lists", p), "bad_feed");
        }
    }
    // The name a feed gets from its file fits too.
    let long = format!("{}.txt", "x".repeat(200));
    stored_listing(&c, "lists", &["x.txt", &long]);
    let p = lists(json!([{"match": long, "feed": {"format": "plain"}}]));
    let out = c.update(EntityKind::FeedProvider, "lists", p).unwrap();
    assert_eq!(out.feeds_added.len(), 1);
    assert!(c.issues().iter().all(|i| i.severity != Severity::Error));
    let entry =
        |gates: Value| json!([{"match": "x.txt", "feed": {"format": "plain", "update_gates": gates}}]);
    let stored = entry(json!({"max_change_ratio": 2.0, "confirm_after": "8d"}));
    c.conn
        .execute(
            "UPDATE feed_providers SET files_json = ?1 WHERE id = 'lists'",
            [stored.to_string()],
        )
        .unwrap();
    // One of its two errors can be corrected without the other.
    for files in [stored, entry(json!({"confirm_after": "8d"}))] {
        let mut p = lists(files);
        p["name"] = json!("Renamed");
        let out = c.update(EntityKind::FeedProvider, "lists", p).unwrap();
        assert!(out.feeds_added.is_empty(), "{:?}", out.feeds_added);
    }
}

#[test]
fn feed_provider_rules() {
    // providers.md §2–§3, feeds.md §1, feed-scheduling.md §7.
    let mut c = Cfg::new();
    // An http provider is one URL: its one file is `response`; globs need a module that lists
    // files.
    let mut w = fp("web", "http", json!({"url": "https://lists.example/a/x.txt"}));
    w["files"] = json!([{"match": "x.txt", "feed": {"format": "plain"}}]);
    refused(c.create(EntityKind::FeedProvider, w.clone()), "bad_file");
    w["files"] = json!([{"match": "*.txt", "feed": {"format": "plain"}}]);
    refused(
        c.create(EntityKind::FeedProvider, w.clone()),
        "glob_needs_listing",
    );
    w["files"] = json!([{"match": "response", "feed": {"category": "nope"}}]);
    refused(c.create(EntityKind::FeedProvider, w.clone()), "bad_feed");
    w["files"] = json!([{"match": "response", "feed": {"format": "hosts"}}]);
    let out = c.create(EntityKind::FeedProvider, w).unwrap();
    // feeds.md §1: its feed takes the provider's id and, by default, its name.
    assert_eq!(out.feeds_added, vec!["web"]);
    let m = store::load_model(&c.conn).unwrap();
    assert_eq!(m.feeds["web"].name, "web");
    assert_eq!(
        m.feeds["web"].format,
        picket_core::config::model::FeedFormat::Hosts
    );
    // A provider of several files (`github`, from its stored listing): each selected file is a
    // feed, named after the file.
    c.ok(
        EntityKind::FeedProvider,
        fp("lists", "github", json!({"owner": "o", "repo": "r"})),
    );
    stored_listing(&c, "lists", &["x.txt", "y.txt", "z.txt"]);
    // A files entry may name its feeds (as presets do): the name applies whenever a listing
    // adds the feed.
    let mut h = fp("lists", "github", json!({"owner": "o", "repo": "r"}));
    h["files"] = json!([{"match": "x.txt", "feed": {"format": "plain"}}, {"match": "y.txt", "feed": {"format": "hosts", "name": "Why list"}}]);
    let out = c.update(EntityKind::FeedProvider, "lists", h.clone()).unwrap();
    assert_eq!(out.feeds_added, vec!["lists-x", "lists-y"]);
    let m = store::load_model(&c.conn).unwrap();
    assert_eq!(m.feeds["lists-x"].name, "x.txt");
    assert_eq!(m.feeds["lists-y"].name, "Why list");
    assert_eq!(
        m.feeds["lists-y"].format,
        picket_core::config::model::FeedFormat::Hosts
    );
    // A provider can't be deleted while a feed uses it.
    let r = c.apply(EntityKind::FeedProvider, Op::Delete("lists".into()));
    assert!(matches!(r, Err(CoreError::Conflict(_))), "{r:?}");
    // A feed's provider and file never change; POST feeds makes manual feeds only.
    let r = c.update(
        EntityKind::Feed,
        "lists-x",
        json!({"name": "X", "format": "plain", "provider": "other"}),
    );
    assert!(matches!(r, Err(CoreError::Invalid(_))), "{r:?}");
    let r = c.update(
        EntityKind::Feed,
        "lists-x",
        json!({"name": "X", "format": "plain", "file": "y.txt"}),
    );
    assert!(matches!(r, Err(CoreError::Invalid(_))), "{r:?}");
    let out = c
        .update(
            EntityKind::Feed,
            "lists-x",
            json!({"name": "X", "format": "plain"}),
        )
        .unwrap();
    assert_eq!(out.entity.unwrap()["provider"], "lists", "read-only fields stay");
    let r = c.create(
        EntityKind::Feed,
        json!({"id": "f", "name": "f", "provider": "lists", "file": "z.txt"}),
    );
    assert!(matches!(r, Err(CoreError::Invalid(_))), "{r:?}");
    // Two feeds of one provider can't name one file (as stored by an older save).
    c.conn
        .execute(
            "INSERT INTO feeds(id, name, category, enabled, provider_id, file, format, format_options_json, modes_json,
                rule_policy_json, update_gates_json) SELECT 'dup', name, category, enabled, provider_id, 'x2.txt', format,
                format_options_json, modes_json, rule_policy_json, update_gates_json FROM feeds WHERE id = 'lists-x'",
            [],
        )
        .unwrap();
    let mut m = store::load_model(&c.conn).unwrap();
    m.feeds.get_mut("dup").unwrap().file = Some("x.txt".into());
    let issues = picket_core::config::validate::validate(&m, jiff::Timestamp::now());
    let same_file = |i: &&picket_core::config::validate::Issue| i.code == "duplicate_file";
    let said = &issues.iter().find(same_file).expect("a refusal").message;
    let (one, other) = (&m.feeds["dup"].name, &m.feed_providers["lists"].name);
    assert!(
        said.contains(one) && said.contains(&format!("{other:?}")),
        "{said}"
    );
    c.conn.execute("DELETE FROM feeds WHERE id = 'dup'", []).unwrap();
    // A provider feed's file is never empty or blank (as stored by an older save, or
    // hand-written).
    for blank in ["", "  "] {
        let mut m = store::load_model(&c.conn).unwrap();
        m.feeds.get_mut("lists-x").unwrap().file = Some(blank.into());
        let issues = picket_core::config::validate::validate(&m, jiff::Timestamp::now());
        assert!(
            issues
                .iter()
                .any(|i| i.code == "empty_file" && i.field.as_deref() == Some("file")),
            "{blank:?}: {issues:?}"
        );
    }
    // Deleting a provider feed adds its file to the provider's exclude, so it doesn't come back.
    c.apply(EntityKind::Feed, Op::Delete("lists-y".into())).unwrap();
    let m = store::load_model(&c.conn).unwrap();
    assert_eq!(m.feed_providers["lists"].exclude, vec!["y.txt"]);
    assert!(!m.feeds.contains_key("lists-y"));
    // Pattern edits are prospective: existing feeds stay intact until removed explicitly.
    let mut h2 = serde_json::to_value(&m.feed_providers["lists"]).unwrap();
    h2["files"] = json!([{"match": "y.txt", "feed": {"format": "hosts"}}]);
    let out = c.update(EntityKind::FeedProvider, "lists", h2.clone()).unwrap();
    assert!(out.feeds_added.is_empty(), "y.txt is still excluded");
    let m2 = store::load_model(&c.conn).unwrap();
    assert!(
        m2.feeds.contains_key("lists-x"),
        "existing feed is preserved when patterns change"
    );
    // Overlapping providers save with a warning naming the other: http providers of one URL (as
    // matched: scheme and host lowercase); a URL is no folder, so another under it is none.
    let out = c
        .create(
            EntityKind::FeedProvider,
            fp("web2", "http", json!({"url": "HTTPS://Lists.Example/a/x.txt"})),
        )
        .unwrap();
    assert!(
        out.warnings
            .iter()
            .any(|w| w.code == "overlap" && w.message.contains("web")),
        "{:?}",
        out.warnings
    );
    let out = c
        .create(
            EntityKind::FeedProvider,
            fp("web3", "http", json!({"url": "https://lists.example/a/x.txt/y"})),
        )
        .unwrap();
    assert!(
        !out.warnings.iter().any(|w| w.code == "overlap"),
        "{:?}",
        out.warnings
    );
    c.ok(
        EntityKind::FeedProvider,
        fp("hz1", "github", json!({"owner": "HaGeZi", "repo": "x"})),
    );
    let out = c
        .create(
            EntityKind::FeedProvider,
            fp(
                "hz2",
                "github",
                json!({"owner": "hagezi", "repo": "x", "branch": "dev"}),
            ),
        )
        .unwrap();
    assert!(
        out.warnings
            .iter()
            .any(|w| w.code == "overlap" && w.message.contains("hz1")),
        "{:?}",
        out.warnings
    );
    // sqs (#322): a queue object's URL form, its secret key as a secret (its key id typed or a
    // secret), one object per queue URL; providers subscribe to a queue that exists, several to one.
    let queue = |id: &str, url: &str, key: &str| json!({"id": id, "name": id, "queue_url": url, "access_key_id": key, "secret_access_key": "${secret:aws_key}"});
    let lists = "https://sqs.eu-west-1.amazonaws.com/123456789012/lists";
    refused(
        c.create(
            EntityKind::SqsQueue,
            queue(
                "q1",
                "https://sqs.eu-west-1.amazonaws.com/123/x",
                "${secret:aws_id}",
            ),
        ),
        "bad_queue_url",
    );
    for key in ["AKID LITERAL", "Bearer ${secret:aws_id}"] {
        refused(
            c.create(EntityKind::SqsQueue, queue("q1", lists, key)),
            "bad_access_key_id",
        );
    }
    let mut literal_key = queue("q1", lists, "AKIAIOSFODNN7EXAMPLE");
    literal_key["secret_access_key"] = json!("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY");
    refused(c.create(EntityKind::SqsQueue, literal_key), "secret_required");
    // A typed access key id is taken.
    c.ok(
        EntityKind::SqsQueue,
        queue(
            "q0",
            "https://sqs.eu-west-1.amazonaws.com/123456789012/typed",
            "AKIAIOSFODNN7EXAMPLE",
        ),
    );
    let mut first = queue("q1", lists, "${secret:aws_id}");
    first["name"] = json!("Partner events");
    c.ok(EntityKind::SqsQueue, first);
    // Its ID is hidden from the admin, so the refusal names it.
    let second = c.create(EntityKind::SqsQueue, queue("q2", lists, "${secret:aws_id}"));
    let Err(CoreError::Validation(issues)) = second else {
        panic!("expected a refusal, got {second:?}")
    };
    let taken = issues
        .iter()
        .find(|i| i.code == "queue_url_taken" && i.id == "q2")
        .expect("the new queue's refusal");
    assert!(
        taken.message.contains("\"Partner events\"") && !taken.message.contains("q1"),
        "{}",
        taken.message
    );
    let sqs = |id: &str, queue: &str| {
        let mut p = fp(
            id,
            "http",
            json!({"url": format!("https://sqs-lists.example/{id}.txt")}),
        );
        p["trigger"] = json!({"kind": "sqs", "queue": queue});
        p
    };
    refused(
        c.create(EntityKind::FeedProvider, sqs("s0", "nope")),
        "unknown_queue",
    );
    // Core polls the queue: its proxy must be reachable from core.
    c.ok(
        EntityKind::Proxy,
        json!({"id": "edge-only", "name": "Edge only", "address": "192.0.2.9:1080",
               "reachable_from": {"core": false, "edges": "all"}}),
    );
    let mut routed = queue("q1", lists, "${secret:aws_id}");
    routed["proxy"] = json!("edge-only");
    refused(
        c.update(EntityKind::SqsQueue, "q1", routed),
        "proxy_unreachable_from",
    );
    c.ok(EntityKind::FeedProvider, sqs("s1", "q1"));
    c.ok(EntityKind::FeedProvider, sqs("s2", "q1"));
    // The cap: at most feeds.max_per_provider feeds; past it, none is created and the save says so.
    c.settings(json!({"feeds": {"max_per_provider": 2}})).unwrap();
    c.ok(
        EntityKind::FeedProvider,
        fp("many", "github", json!({"owner": "o", "repo": "many"})),
    );
    stored_listing(&c, "many", &["a.txt", "b.txt", "c.txt"]);
    let mut many = fp("many", "github", json!({"owner": "o", "repo": "many"}));
    many["files"] = json!([
        {"match": "a.txt", "feed": {"format": "plain"}},
        {"match": "b.txt", "feed": {"format": "plain"}},
        {"match": "c.txt", "feed": {"format": "plain"}}
    ]);
    let out = c.update(EntityKind::FeedProvider, "many", many).unwrap();
    assert_eq!(out.feeds_added.len(), 2);
    assert!(
        out.warnings.iter().any(|w| w.code == "feed_cap"),
        "{:?}",
        out.warnings
    );
    let skipped: String = c
        .conn
        .query_row(
            "SELECT skipped_json FROM feed_provider_state WHERE provider_id = 'many'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(skipped, "[\"c.txt\"]");
}

#[test]
fn feed_provider_triggers_take_min_interval() {
    // feed-scheduling.md: every trigger kind takes `min_interval` (default 2 min), a floor
    // between checks.
    let mut c = Cfg::new();
    let f = |trigger: Value| {
        let mut p = fp("c", "http", json!({"url": "https://x.example/l.txt"}));
        p["trigger"] = trigger;
        p
    };
    refused(
        c.create(
            EntityKind::FeedProvider,
            f(json!({"kind": "cron", "cron": "17 */6 * * *", "min_interval": "10s"})),
        ),
        "range",
    );
    refused(
        c.create(
            EntityKind::FeedProvider,
            f(json!({"kind": "cron", "cron": "nope"})),
        ),
        "bad_cron",
    );
    let out = c
        .create(
            EntityKind::FeedProvider,
            f(json!({"kind": "cron", "cron": "17 */6 * * *", "jitter": "5m", "min_interval": "5m"})),
        )
        .unwrap();
    assert_eq!(out.entity.unwrap()["trigger"]["min_interval"], "5m");
    let m = store::load_model(&c.conn).unwrap();
    assert_eq!(m.feed_providers["c"].trigger.min_interval().as_secs(), 300);
}

#[test]
fn misplaced_cron_names_are_refused() {
    // #198: a name outside its own field or a bare `L` in day-of-week is refused at save time,
    // never read as another schedule; names in their own fields are accepted.
    let mut c = Cfg::new();
    for (i, cron) in [
        "0 0 * * jan",
        "0 0 * mon *",
        "mon * * * *",
        "0 0 * * 1,L",
        "0 0 1 * L",
        "0 0 * * L",
    ]
    .iter()
    .enumerate()
    {
        let mut p = fp(
            &format!("c{i}"),
            "http",
            json!({"url": "https://x.example/l.txt"}),
        );
        p["trigger"] = json!({"kind": "cron", "cron": cron});
        // With the parser's reason, after the expression (picket_lookup::cron's module docs).
        match c.create(EntityKind::FeedProvider, p) {
            Err(CoreError::Validation(issues)) => {
                let i = issues.iter().find(|i| i.code == "bad_cron").expect("bad_cron");
                let (head, why) = i.message.split_once("is not a cron expression: ").unwrap();
                assert!(head.contains(cron), "{}", i.message);
                assert!(!why.trim().is_empty(), "{}", i.message);
            }
            other => panic!("{cron}: expected bad_cron, got {other:?}"),
        }
    }
    let mut p = fp("named", "http", json!({"url": "https://x.example/l.txt"}));
    p["trigger"] = json!({"kind": "cron", "cron": "0 6 * JAN-MAR MON-FRI"});
    c.create(EntityKind::FeedProvider, p).unwrap();
}

/// A schedule without a next time is refused, never run at some other interval. A rare one is
/// accepted whatever the year: from 2096 the next 29 February is eight years away, and the next
/// one on a Sunday later still.
#[test]
fn a_cron_schedule_that_never_occurs_is_refused() {
    let mut c = Cfg::new();
    let mut create = |id: String, now: &str, cron: &str| {
        let mut p = fp(&id, "http", json!({"url": "https://x.example/l.txt"}));
        p["trigger"] = json!({"kind": "cron", "cron": cron});
        store::with_tx(&mut c.conn, |tx| {
            let op = Op::Create(p);
            let now = now.parse().unwrap();
            store::apply(tx, now, EntityKind::FeedProvider, op, &Actor::cli(), None)
        })
    };
    let now = "2026-12-24T00:00:00Z";
    for (i, cron) in [
        "0 0 30 2 *",
        "* * 31 2 *",
        "0 0 31 4,6,9,11 *",
        "0 0 0 29 2 * 2027",
        "0 0 0 1 1 * 2026",
    ]
    .iter()
    .enumerate()
    {
        refused(create(format!("never{i}"), now, cron), "bad_cron");
    }
    let mut n = 0;
    for now in [
        "2026-12-24T00:00:00Z",
        "2028-02-29T00:00:00Z",
        "2096-03-01T00:00:00Z",
    ] {
        for cron in ["0 0 29 2 *", "0 0 29 2 +0", "0 0 31 12 *", "0 0 30 2 1"] {
            n += 1;
            if let Err(e) = create(format!("rare{n}"), now, cron) {
                panic!("{cron} from {now}: {e}");
            }
        }
    }
}

#[test]
fn credentials_only_as_secret_references() {
    // README §2 Secrets, security.md §4, providers.md §2–§5: a provider config carries a
    // credential only as ${secret:name}; one written in clear is refused, so it is never stored
    // unencrypted, returned by the CRUD routes or rendered into a config object.
    use base64::Engine as _;
    let basic = base64::engine::general_purpose::STANDARD.encode("dummy_user:dummy_pass");
    let mut c = Cfg::new();
    for (id, module, cfg) in [
        (
            "g1",
            "github",
            json!({"owner": "o", "repo": "r", "token": "ghp_abcdef"}),
        ),
        (
            "h1",
            "http",
            json!({"url": "https://lists.example/l.txt", "headers": {"Authorization": "Bearer abc"}}),
        ),
        (
            "h2",
            "http",
            json!({"url": "https://lists.example/l.txt?apikey=abc"}),
        ),
        (
            "h3",
            "http",
            json!({"url": "https://user:pw@lists.example/l.txt"}),
        ),
        (
            "h4",
            "http",
            json!({"url": "https://lists.example/l.txt", "headers": {"X-Feed": format!("Basic {basic}")}}),
        ),
    ] {
        refused(
            c.create(EntityKind::FeedProvider, fp(id, module, cfg)),
            "literal_credential",
        );
    }
    for (id, cfg) in [
        (
            "p1",
            json!({"url": "https://x/{domain}", "headers": {"Authorization": "Bearer abc"}}),
        ),
        ("p2", json!({"url": "https://x/{domain}?api_key=abc"})),
        (
            "p3",
            json!({"url": "https://x/{domain}", "headers": {"Cookie": "sid=1"}}),
        ),
    ] {
        let mut p = provider(id);
        p["config"] = cfg;
        refused(c.create(EntityKind::LookupProvider, p), "literal_credential");
    }
    c.ok(
        EntityKind::FeedProvider,
        fp(
            "g2",
            "github",
            json!({"owner": "o", "repo": "r", "token": "${secret:gh}"}),
        ),
    );
    c.ok(
        EntityKind::FeedProvider,
        fp(
            "h5",
            "http",
            json!({"url": "https://lists.example/l.txt", "headers": {"Authorization": "Bearer ${secret:k}", "Accept": "text/plain"}}),
        ),
    );
    let mut p = provider("p4");
    p["config"] = json!({"url": "https://x/{domain}?api_key=${secret:k}", "headers": {"Authorization": "Bearer ${secret:k}"},
                         "verdict": {"path": "$.risk", "block_if": ">= 7"}});
    c.ok(EntityKind::LookupProvider, p);
    // A plain header follows a redirect to another host, so it can't carry a secret.
    refused(
        c.create(
            EntityKind::FeedProvider,
            fp(
                "h6",
                "http",
                json!({"url": "https://lists.example/l.txt", "headers": {"User-Agent": "picket ${secret:k}"}}),
            ),
        ),
        "secret_in_plain_header",
    );
}

#[test]
fn feed_providers_reference_secrets_like_lookup_providers() {
    // A feed provider's ${secret:…} (github's token) and an SQS queue's keys can't be deleted from
    // under them, and a missing value is a warning, as for lookup providers.
    let mut c = Cfg::new();
    for n in ["gh", "unused", "aws_id"] {
        store::with_tx(&mut c.conn, |tx| {
            store::update_secret(
                tx,
                jiff::Timestamp::now(),
                None,
                n,
                store::SecretUpdate {
                    value: Some("v"),
                    ..Default::default()
                },
                &Actor::cli(),
            )
        })
        .unwrap();
    }
    let out = c
        .create(
            EntityKind::FeedProvider,
            fp(
                "g",
                "github",
                json!({"owner": "o", "repo": "r", "token": "${secret:gh}"}),
            ),
        )
        .unwrap();
    assert!(out.warnings.is_empty(), "{:?}", out.warnings);
    let r = store::with_tx(&mut c.conn, |tx| {
        store::delete_secret(tx, jiff::Timestamp::now(), "gh", &Actor::cli())
    });
    assert!(matches!(r, Err(CoreError::Conflict(_))), "{r:?}");
    store::with_tx(&mut c.conn, |tx| {
        store::delete_secret(tx, jiff::Timestamp::now(), "unused", &Actor::cli())
    })
    .unwrap();
    let out = c
        .create(
            EntityKind::FeedProvider,
            fp(
                "g2",
                "github",
                json!({"owner": "o2", "repo": "r", "token": "${secret:nope}"}),
            ),
        )
        .unwrap();
    assert!(
        out.warnings.iter().any(|w| w.code == "secret_missing"),
        "{:?}",
        out.warnings
    );
    let q = json!({"id": "q", "name": "Q", "queue_url": "https://sqs.us-east-1.amazonaws.com/123456789012/q",
        "access_key_id": "${secret:aws_id}", "secret_access_key": "${secret:aws_key}"});
    let out = c.create(EntityKind::SqsQueue, q).unwrap();
    assert!(
        out.warnings.iter().any(|w| w.code == "secret_missing"
            && w.message.contains("aws_key")
            && w.field.as_deref() == Some("secret_access_key")),
        "{:?}",
        out.warnings
    );
    assert!(
        !out.warnings
            .iter()
            .any(|w| w.field.as_deref() == Some("access_key_id")),
        "{:?}",
        out.warnings
    );
    // A missing secret behind access_key_id is reported on that field.
    let q2 = json!({"id": "q2", "name": "Q2", "queue_url": "https://sqs.us-east-1.amazonaws.com/123456789012/q2",
        "access_key_id": "${secret:aws_id2}", "secret_access_key": "${secret:aws_id}"});
    let out = c.create(EntityKind::SqsQueue, q2).unwrap();
    let missing: Vec<_> = out
        .warnings
        .iter()
        .filter(|w| w.code == "secret_missing")
        .map(|w| w.field.as_deref())
        .collect();
    assert_eq!(missing, [Some("access_key_id")], "{:?}", out.warnings);
    let r = store::with_tx(&mut c.conn, |tx| {
        store::delete_secret(tx, jiff::Timestamp::now(), "aws_id", &Actor::cli())
    });
    assert!(
        matches!(r, Err(CoreError::Conflict(_))),
        "an SQS queue's keys count too: {r:?}"
    );
}

#[test]
fn every_kind_has_a_cap() {
    // README §2 Bounded: every table has an admission bound, not only edges.
    let mut m = picket_core::config::Model::default();
    for i in 0..10_007 {
        let id = format!("u{i}");
        m.upstreams.insert(
            id.clone(),
            serde_json::from_value(json!({"id": id, "name": id, "protocol": "dot", "ip": "192.0.2.1",
                "port": 853, "tls_host": "dns.example", "operator": "example"}))
            .unwrap(),
        );
    }
    let issues = picket_core::config::validate::validate(&m, jiff::Timestamp::now());
    assert!(
        issues
            .iter()
            .any(|i| i.code == "too_many" && i.entity == "upstream"),
        "10,007 upstreams validate without a too_many error"
    );
    // A create past the cap is refused.
    let mut c = Cfg::new();
    let cap = picket_core::config::validate::max_entities(EntityKind::LookupProvider);
    for i in 0..cap {
        c.ok(EntityKind::LookupProvider, provider(&format!("p{i}")));
    }
    refused(
        c.create(EntityKind::LookupProvider, provider("one-more")),
        "too_many",
    );
}

#[test]
fn stored_literal_credentials_are_masked_and_never_saved_again() {
    // CC1 (c): a credential an older release stored in clear never leaves through the UI API,
    // and a save of its entity that keeps it, or changes it to another literal, is refused even
    // though the problem was already there (README §2 Secrets; security.md §4).
    let mut c = Cfg::new();
    let feed_cfg = json!({"url": "https://lists.example/l.txt", "headers": {"X-Key": "${secret:k}"}});
    c.ok(EntityKind::FeedProvider, fp("h", "http", feed_cfg.clone()));
    c.ok(
        EntityKind::FeedProvider,
        fp("other", "http", json!({"url": "https://other.example/l.txt"})),
    );
    c.ok(EntityKind::LookupProvider, provider("lp"));
    let leaked_feed =
        json!({"url": "https://lists.example/l.txt?apikey=LEAKED-1", "headers": {"X-Key": "LEAKED-2"}});
    let leaked_lp =
        json!({"url": "https://x/{domain}", "headers": {"Ocp-Apim-Subscription-Key": "LEAKED-3"}});
    c.conn
        .execute(
            "UPDATE feed_providers SET config_json = ?1 WHERE id = 'h'",
            [leaked_feed.to_string()],
        )
        .unwrap();
    c.conn
        .execute(
            "UPDATE lookup_providers SET config_json = ?1, intent_json = json_set(intent_json, '$.config', json(?1)) WHERE id = 'lp'",
            [leaked_lp.to_string()],
        )
        .unwrap();
    let m = store::load_model(&c.conn).unwrap();
    let mut seen = String::new();
    for kind in [EntityKind::FeedProvider, EntityKind::LookupProvider] {
        for (id, v) in store::list_values(&m, kind) {
            seen.push_str(&v.to_string());
            seen.push_str(&store::entity_for_ui(&m, kind, &id).unwrap().to_string());
        }
    }
    for leak in ["LEAKED-1", "LEAKED-2", "LEAKED-3"] {
        assert!(!seen.contains(leak), "{leak} returned: {seen}");
    }
    assert!(seen.contains("lists.example"), "{seen}");
    // A save that keeps the literal, changes it to another literal, or sends back the masked
    // copy the UI got is refused; an unrelated save passes.
    let ui_copy = store::entity_for_ui(&m, EntityKind::FeedProvider, "h").unwrap();
    let mut keep = fp("h", "http", leaked_feed.clone());
    keep["name"] = json!("renamed");
    refused(
        c.update(EntityKind::FeedProvider, "h", keep.clone()),
        "literal_credential",
    );
    keep["config"]["headers"]["X-Key"] = json!("CHANGED");
    refused(
        c.update(EntityKind::FeedProvider, "h", keep),
        "literal_credential",
    );
    refused(
        c.update(EntityKind::FeedProvider, "h", ui_copy),
        "literal_credential",
    );
    let mut lp = provider("lp");
    lp["config"] = json!({"url": "https://x/{domain}", "headers": {"Ocp-Apim-Subscription-Key": "OTHER"}});
    refused(
        c.update(EntityKind::LookupProvider, "lp", lp.clone()),
        "literal_credential",
    );
    c.update(
        EntityKind::FeedProvider,
        "other",
        json!({"name": "Other", "module": "http", "config": {"url": "https://other.example/l.txt"}}),
    )
    .unwrap();
    // Replacing the literal with a reference is accepted, and the outcome is masked too.
    lp["config"]["headers"]["Ocp-Apim-Subscription-Key"] = json!("${secret:k}");
    let out = c.update(EntityKind::LookupProvider, "lp", lp).unwrap();
    assert!(out.entity.unwrap().to_string().contains("${secret:k}"));
    let out = c
        .update(EntityKind::FeedProvider, "h", fp("h", "http", feed_cfg))
        .unwrap();
    assert!(!out.entity.unwrap().to_string().contains("LEAKED"));
    // A preset's parameters are part of the provider's config: no credential in clear there.
    let mut p = provider("lp2");
    p["preset"] = json!({"id": "x", "params": {"api_key": "LEAKED-4"}});
    refused(c.create(EntityKind::LookupProvider, p), "literal_credential");
}

/// An `http` feed provider's header that no request can carry is refused on save. One that an
/// earlier release stored still loads and is reported; the provider's other settings can be saved,
/// and so can the corrected header.
#[test]
fn a_stored_header_that_cannot_be_sent_loads_and_blocks_no_other_setting() {
    let mut c = Cfg::new();
    let config = |accept: &str| json!({"url": "https://lists.example/l.txt", "headers": {"Accept": accept}});
    let bad = config("text/plain\n");
    refused(
        c.create(EntityKind::FeedProvider, fp("h", "http", bad.clone())),
        "bad_config",
    );
    c.ok(EntityKind::FeedProvider, fp("h", "http", config("text/plain")));
    c.conn
        .execute(
            "UPDATE feed_providers SET config_json = ?1, intent_json = json_set(intent_json, '$.config', json(?1)) WHERE id = 'h'",
            [bad.to_string()],
        )
        .unwrap();
    let m = store::load_model(&c.conn).unwrap();
    assert_eq!(m.feed_providers["h"].config, bad);
    let issues = c.issues();
    let of_header = |i: &&picket_core::config::validate::Issue| i.message.contains("header accept");
    assert_eq!(
        issues.iter().find(of_header).map(|i| i.code.as_str()),
        Some("bad_config"),
        "{issues:?}"
    );
    let mut renamed = fp("h", "http", bad);
    renamed["name"] = json!("Renamed");
    c.update(EntityKind::FeedProvider, "h", renamed).unwrap();
    let m = store::load_model(&c.conn).unwrap();
    assert_eq!(m.feed_providers["h"].name, "Renamed");
    c.update(
        EntityKind::FeedProvider,
        "h",
        fp("h", "http", config("text/plain")),
    )
    .unwrap();
}

/// providers.md §1, §4 (core.md §7 config schema check): a lookup provider's config is checked
/// against its module's `Config` on save, with `${secret:…}` references taking placeholder values,
/// so a refusal never quotes a secret; an unknown module is refused.
#[test]
fn lookup_provider_configs_follow_their_module_schema() {
    let mut c = Cfg::new();
    let mut p = provider("lp");
    p["config"] = json!({"url": "https://x/{domain}"});
    refused(c.create(EntityKind::LookupProvider, p.clone()), "bad_config");
    p["config"] = json!({"url": "http://x/{domain}", "verdict": {"path": "$.risk", "block_if": ">= 7"}});
    refused(c.create(EntityKind::LookupProvider, p.clone()), "bad_config");
    p["config"] = json!({"url": "https://x/{domain}", "verdict": {"path": "/risk", "block_if": ">= 7"}});
    refused(c.create(EntityKind::LookupProvider, p.clone()), "bad_config");
    // A dns provider's config is checked too.
    let mut d = provider("dq");
    d["module"] = json!("dns");
    d["config"] = json!({"servers": {"group": "cloudflare"}, "rules": "nope"});
    refused(c.create(EntityKind::LookupProvider, d.clone()), "bad_config");
    // A misspelt rule condition (`answer_in` for `answers_in`) is refused, not dropped: the rule
    // would otherwise block every NOERROR answer.
    d["config"] = json!({"servers": {"group": "cloudflare"}, "rules": [{"id": "0".repeat(32),
                         "when": {"rcode": ["NOERROR"], "answer_in": ["0.0.0.0"]}, "verdict": "block"}]});
    refused(c.create(EntityKind::LookupProvider, d.clone()), "bad_config");
    // So is an unknown key in a self-test, for both modules.
    d["config"] = json!({"servers": {"group": "cloudflare"},
                         "self_test": {"name": "isitblocked.org", "expect": "block", "cron": "0 * * * *", "every": "1h"}});
    refused(c.create(EntityKind::LookupProvider, d.clone()), "bad_config");
    p["config"] = json!({"url": "https://x/{domain}", "verdict": {"path": "$.risk", "block_if": ">= 7"},
                         "self_test": {"name": "bad.example.org", "expect": "block", "cron": "0 * * * *", "every": "1h"}});
    refused(c.create(EntityKind::LookupProvider, p.clone()), "bad_config");
    // Its servers are a group, never a list of its own (#11).
    d["config"] = json!({"servers": [{"ip": "192.0.2.53", "tls_host": "dns.example"}]});
    refused(c.create(EntityKind::LookupProvider, d), "servers_group_only");
    let mut u = provider("um");
    u["module"] = json!("nope");
    refused(c.create(EntityKind::LookupProvider, u), "unknown_module");
    // Secret references are checked with placeholders in their place.
    p["config"] = json!({"url": "https://x/{domain}", "headers": {"Authorization": "Bearer ${secret:k}"},
                         "verdict": {"path": "$.risk", "block_if": ">= 7"}});
    c.ok(EntityKind::LookupProvider, p);
}

/// feeds.md §1: the feed of a provider of one fixed file (http, alphaMountain) takes the
/// provider's id, so a provider can't be created under another feed's id (`id_taken`), and a
/// files entry's feed name is a display name.
#[test]
fn single_file_provider_ids_and_template_names() {
    let mut c = Cfg::new();
    c.ok(
        EntityKind::Feed,
        json!({"id": "p", "name": "p", "format": "plain"}),
    );
    for (module, config) in [
        ("http", json!({"url": "https://lists.example/p.txt"})),
        ("alphamountain_threat_1000", json!({})),
    ] {
        refused(
            c.create(EntityKind::FeedProvider, fp("p", module, config)),
            "id_taken",
        );
    }
    // Excluded, there's no feed to add: no clash.
    let mut quiet = fp("p", "http", json!({"url": "https://lists.example/p.txt"}));
    quiet["exclude"] = json!(["response"]);
    c.ok(EntityKind::FeedProvider, quiet);
    let mut named = fp("n", "http", json!({"url": "https://lists.example/n.txt"}));
    named["files"] = json!([{"match": "response", "feed": {"format": "plain", "name": "x".repeat(200)}}]);
    refused(c.create(EntityKind::FeedProvider, named.clone()), "bad_feed");
    named["files"] = json!([{"match": "response", "feed": {"format": "plain", "name": "Readable"}}]);
    let out = c.create(EntityKind::FeedProvider, named).unwrap();
    assert_eq!(out.feeds_added, vec!["n"]);
    let m = store::load_model(&c.conn).unwrap();
    assert_eq!(m.feeds["n"].name, "Readable");
}

#[test]
fn auto_archives_allow_member_patterns_after_discovery_and_tar_allows_them_at_creation() {
    let mut c = Cfg::new();
    let mut provider = fp("auto-list", "http", json!({"url":"https://lists.example/auto"}));
    provider["files"] = json!([{"match":"response","feed":{"format":"plain"}}]);
    c.ok(EntityKind::FeedProvider, provider.clone());
    // Keep the existing response feed so the edit can add its newly matched members
    // without requiring deletion confirmation.
    stored_listing(&c, "auto-list", &["response", "a.txt", "folder/b.txt"]);
    provider["files"] = json!([{"match":"**","feed":{"format":"plain"}}]);
    let saved = c.update(EntityKind::FeedProvider, "auto-list", provider).unwrap();
    assert_eq!(saved.feeds_added.len(), 2);
    let mut explicit = fp(
        "tar-list",
        "http",
        json!({"url":"https://lists.example/other","archive":"tar"}),
    );
    explicit["files"] = json!([{"match":"**/*.txt","feed":{"format":"plain"}}]);
    let saved = c.create(EntityKind::FeedProvider, explicit).unwrap();
    assert!(saved.feeds_added.is_empty());
}

/// #247: a save checks only new, affected objects, and collecting warnings renders none.
#[test]
fn saves_render_only_the_new_models_affected_edges() {
    use picket_core::edges::render::testkit::take_render_count;
    let mut c = Cfg::new();
    for id in ["e1", "e2"] {
        take_render_count();
        c.ok(
            EntityKind::Edge,
            json!({"id": id, "name": id, "key": picket_api::ids::fingerprint_spki(id.as_bytes())}),
        );
        assert_eq!(take_render_count(), 1, "only the new edge, once");
    }
    c.ok(EntityKind::Feed, feed("test-feed"));
    assert_eq!(take_render_count(), 0, "a feed cannot change an edge object");
    c.update(
        EntityKind::Edge,
        "e1",
        json!({"name": "renamed", "key": picket_api::ids::fingerprint_spki(b"e1")}),
    )
    .unwrap();
    assert_eq!(take_render_count(), 1, "no before-model or warning renders");
    c.settings(json!({"retention": {"short_term": "48h"}})).unwrap();
    assert_eq!(
        take_render_count(),
        2,
        "shared edge settings check each new object once"
    );
    c.settings(json!({"retention": {"long_term": "30d"}})).unwrap();
    assert_eq!(take_render_count(), 0, "core-only settings do not render");
}

/// An existing object error must not block changes that introduce no new errors.
#[test]
fn an_existing_edge_object_error_allows_incremental_changes() {
    use picket_core::edges::render::testkit::take_render_count;
    const MANY: usize = 250;
    let mut c = Cfg::new();
    c.ok(
        EntityKind::Edge,
        json!({"id": "e1", "name": "e1", "key": picket_api::ids::fingerprint_spki(b"e1")}),
    );
    store::with_tx(&mut c.conn, |tx| {
        for z in full_zones() {
            store::write_zone(tx, &z)?;
        }
        for p in full_profiles(MANY) {
            store::write_profile(tx, &p)?;
        }
        Ok(())
    })
    .unwrap();
    let too_large = |c: &Cfg| {
        picket_core::config::validate::validate(&store::load_model(&c.conn).unwrap(), jiff::Timestamp::now())
            .iter()
            .any(|i| i.code == "config_too_large")
    };
    assert!(too_large(&c));
    take_render_count();
    c.apply(EntityKind::Profile, Op::Delete("p000".into())).unwrap();
    assert_eq!(
        take_render_count(),
        2,
        "a failing new object checks only its old counterpart for comparison with existing errors"
    );
    assert!(too_large(&c), "one change need not remove an existing error");
    // Once it fits again, the change that would grow it back past the limit is refused.
    let last = (1..MANY)
        .find(|n| {
            c.apply(EntityKind::Profile, Op::Delete(format!("p{n:03}")))
                .unwrap();
            !too_large(&c)
        })
        .expect("fewer profiles fit");
    let again = serde_json::to_value(&full_profiles(last + 1)[last].edge).unwrap();
    let mut body = json!({"id": "again", "name": "again"});
    body["upstream_group"] = again["upstream_group"].clone();
    body["forward_zones"] = again["forward_zones"].clone();
    refused(c.create(EntityKind::Profile, body), "config_too_large");
}

/// A profile that sets no budget leaves each provider its own time, however long, and nothing warns.
#[test]
fn a_profile_without_a_budget_limits_no_provider() {
    let mut c = Cfg::new();
    let mut lp = provider("lp1");
    lp["before_answer_timeout_ms"] = json!(10_000);
    c.ok(EntityKind::LookupProvider, lp.clone());
    let out = c
        .create(
            EntityKind::Profile,
            json!({"id": "p1", "name": "P1", "lookup_providers": [{"provider": "lp1", "timing": "before_answer"}]}),
        )
        .unwrap();
    assert!(out.warnings.is_empty(), "{:?}", out.warnings);
    lp["name"] = json!("Renamed");
    let out = c.update(EntityKind::LookupProvider, "lp1", lp).unwrap();
    assert!(
        !out.warnings.iter().any(|w| w.code == "timeout_exceeds_budget"),
        "{:?}",
        out.warnings
    );
    let stored = store::load_model(&c.conn).unwrap();
    let p1 = &stored.profiles["p1"];
    assert_eq!(p1.edge.before_answer_budget_ms, 10_000);
    assert!(
        p1.stored
            .as_ref()
            .unwrap()
            .get("before_answer_budget_ms")
            .is_none()
    );
}

/// Ids of bundles, feeds and lookup providers are random, so a message names each, and the profiles, by its name.
#[test]
fn messages_name_what_they_are_about() {
    let mut c = Cfg::new();
    for (id, name, format) in [
        ("f1", "Ads list", "plain"),
        ("f2", "Warnings", "misp-warninglist"),
    ] {
        c.ok(
            EntityKind::Feed,
            json!({"id": id, "name": name, "format": format}),
        );
    }
    let bundle = |purpose: &str, feed: &str| json!({"id": "b1", "name": "Ads", "purpose": purpose, "feeds": [{"feed": feed}]});
    let ids = r#"feed "Ads list" (plain) cannot join"#;
    refused_saying(
        c.create(EntityKind::Bundle, bundle("ids", "f1")),
        "incompatible_format",
        ids,
    );
    let misp = r#"feed "Warnings" (misp"#;
    refused_saying(
        c.create(EntityKind::Bundle, bundle("block", "f2")),
        "incompatible_format",
        misp,
    );
    c.ok(EntityKind::Bundle, bundle("block", "f1"));
    let ignores = json!({"id": "b2", "name": "Ignores", "purpose": "ignore", "feeds": [{"feed": "f1"}]});
    let shared = r#"feed "Ads list" is in the block bundle "Ads" too"#;
    refused_saying(c.create(EntityKind::Bundle, ignores), "ignore_shared", shared);

    let mut lp = provider("lp1");
    lp["name"] = json!("Reputation");
    lp["before_answer_timeout_ms"] = json!(500);
    lp["scope"] = json!({"include_bundles": [], "exclude_bundles": [], "qtypes": ["A"]});
    c.ok(EntityKind::LookupProvider, lp.clone());
    let profile = |id: &str, name: &str| {
        json!({"id": id, "name": name, "before_answer_budget_ms": 150, "trial_bundles": ["b1"],
            "lookup_providers": [{"provider": "lp1", "timing": "before_answer"}]})
    };
    let mut kids = profile("p1", "Kids");
    kids["block"] = json!(["b1"]);
    refused_saying(
        c.create(EntityKind::Profile, kids.clone()),
        "trial_in_block",
        r#""Ads" is also"#,
    );
    kids["block"] = json!([]);
    kids["lookup_providers"][0]["exclude_bundles"] = json!(["b1"]);
    let scope = r#"trial bundle "Ads" is in its sync attachment of "Reputation""#;
    refused_saying(c.create(EntityKind::Profile, kids), "trial_in_sync_scope", scope);
    c.ok(EntityKind::Profile, profile("p1", "Kids"));
    let mut adults = profile("p2", "Adults");
    adults["trial_bundles"] = json!([]);
    adults["lookup_providers"][0]["exclude_bundles"] = json!(["b1"]);
    let said = |out: &picket_core::config::change::Outcome, code: &str| -> Vec<String> {
        let of_code = out.warnings.iter().filter(|w| w.code == code);
        of_code.map(|w| w.message.clone()).collect()
    };
    let says = |messages: Vec<String>, text: &str| {
        assert!(messages.iter().any(|m| m.contains(text)), "{text}: {messages:?}");
    };
    let out = c.create(EntityKind::Profile, adults).unwrap();
    let both = r#"lookup provider "Reputation" is shared by profiles Kids, Adults"#;
    says(said(&out, "shared_scope_restrictions"), both);
    let budget = r#"lookup provider "Reputation" may take 500 ms before the answer (before_answer_timeout_ms), but profile "Adults""#;
    says(said(&out, "timeout_exceeds_budget"), budget);
    let out = c.update(EntityKind::LookupProvider, "lp1", lp.clone()).unwrap();
    says(said(&out, "shared_scope_restrictions"), both);
    says(
        said(&out, "timeout_exceeds_budget"),
        "Kids (150 ms), Adults (150 ms)",
    );
    lp["scope"]["qtypes"] = json!(["A", "AAAA"]);
    refused_saying(
        c.update(EntityKind::LookupProvider, "lp1", lp),
        "scope_widened_shared",
        both,
    );
}

/// Validation warnings for before-answer budget clamping and shared lookup provider scope edits.
#[test]
fn lookup_budget_and_shared_scope_warnings() {
    let mut c = Cfg::new();
    c.ok(EntityKind::Feed, feed("f1"));
    c.ok(EntityKind::Bundle, bundle("scope-a", "lookup_scope", "f1"));
    c.ok(EntityKind::Bundle, bundle("scope-b", "lookup_scope", "f1"));
    let mut lp = provider("lp1");
    lp["before_answer_timeout_ms"] = json!(500);
    lp["scope"] = json!({"include_bundles": ["scope-a"], "exclude_bundles": ["scope-b"], "qtypes": ["A"]});
    c.ok(EntityKind::LookupProvider, lp.clone());

    // Profile with budget 150 ms < provider 500 ms emits timeout_exceeds_budget warning.
    let p1 = c
        .create(
            EntityKind::Profile,
            json!({
                "id": "p1",
                "name": "P1",
                "before_answer_budget_ms": 150,
                "lookup_providers": [{"provider": "lp1", "timing": "before_answer", "exclude_bundles": ["scope-b"]}]
            }),
        )
        .unwrap();
    assert!(
        p1.warnings.iter().any(|w| w.code == "timeout_exceeds_budget"),
        "{:?}",
        p1.warnings
    );
    assert!(
        !p1.warnings.iter().any(|w| w.code == "shared_scope_restrictions"),
        "single profile is not shared: {:?}",
        p1.warnings
    );

    // Second profile sharing lp1 triggers shared_scope_restrictions when attachment restrictions exist.
    let p2 = c
        .create(
            EntityKind::Profile,
            json!({
                "id": "p2",
                "name": "P2",
                "before_answer_budget_ms": 600,
                "lookup_providers": [{"provider": "lp1", "timing": "after_answer", "include_bundles": ["scope-a"]}]
            }),
        )
        .unwrap();
    assert!(
        !p2.warnings.iter().any(|w| w.code == "timeout_exceeds_budget"),
        "after_answer does not clamp before_answer budget: {:?}",
        p2.warnings
    );
    assert!(
        p2.warnings.iter().any(|w| w.code == "shared_scope_restrictions"),
        "{:?}",
        p2.warnings
    );

    // Updating shared provider without widening scope does not emit scope_widened_shared,
    // while timeout_exceeds_budget and shared_scope_restrictions appear on the provider save.
    let mut same_scope = lp.clone();
    same_scope["name"] = json!("LP1 Renamed");
    let out = c.update(EntityKind::LookupProvider, "lp1", same_scope).unwrap();
    assert!(out.warnings.iter().any(|w| w.code == "timeout_exceeds_budget"));
    assert!(out.warnings.iter().any(|w| w.code == "shared_scope_restrictions"));
    assert!(!out.warnings.iter().any(|w| w.code == "scope_widened_shared"));

    // Widening scope on a shared provider (dropping exclude_bundles or adding a qtype) is refused
    // BEFORE persistence so additional names are never disclosed to other attached profiles.
    let mut widened = lp.clone();
    widened["before_answer_timeout_ms"] = json!(100);
    widened["scope"] =
        json!({"include_bundles": ["scope-a"], "exclude_bundles": [], "qtypes": ["A", "AAAA"]});
    refused(
        c.update(EntityKind::LookupProvider, "lp1", widened.clone()),
        "scope_widened_shared",
    );
    // Stored scope remains unchanged after refusal.
    let stored = store::load_model(&c.conn).unwrap();
    assert_eq!(
        stored.lookup_providers["lp1"].settings.scope.exclude_bundles,
        vec!["scope-b"]
    );
    assert_eq!(stored.lookup_providers["lp1"].settings.scope.qtypes, vec!["A"]);

    // Creating a separate provider for distinct scope and detaching p2 lets p1 widen lp1 cleanly.
    let mut lp2 = widened.clone();
    lp2["id"] = json!("lp2");
    lp2["name"] = json!("LP2");
    c.ok(EntityKind::LookupProvider, lp2);
    c.update(
        EntityKind::Profile,
        "p2",
        json!({
            "id": "p2",
            "name": "P2",
            "before_answer_budget_ms": 600,
            "lookup_providers": [{"provider": "lp2", "timing": "after_answer", "include_bundles": ["scope-a"]}]
        }),
    )
    .unwrap();
    let out = c.update(EntityKind::LookupProvider, "lp1", widened).unwrap();
    assert!(
        !out.warnings.iter().any(|w| w.code == "timeout_exceeds_budget"),
        "100ms <= 150ms should clear timeout_exceeds_budget: {:?}",
        out.warnings
    );

    // Secret references in self_test metadata are refused so resolved secrets can never leak.
    let mut secret_test = provider("lp-sec");
    secret_test["config"]["self_test"] =
        json!({"name": "${secret:tok}.example", "expect": "block", "cron": "0 * * * *"});
    refused(
        c.create(EntityKind::LookupProvider, secret_test),
        "secret_in_self_test",
    );
}

/// A feed that reads bare names with their subdomains lets names through its list never gave: a
/// save that puts it in an allow bundle or in what a lookup provider leaves out says so first,
/// whichever of the entities is edited last. Saving again what is there already asks nothing.
#[test]
fn a_feed_that_covers_subdomains_joins_what_lets_through_only_when_accepted() {
    use picket_core::config::SaveOpts;
    use picket_core::feeds::attach::{Accept, Place};

    struct Edits(Cfg);
    impl Edits {
        fn save(&mut self, kind: EntityKind, v: &Value, accept: Accept) -> Result<(), CoreError> {
            let id = v["id"].as_str().unwrap().to_string();
            let exists = self.0.model().entity_value(kind, &id).is_some();
            let op = match exists {
                true => Op::Update(id, v.clone()),
                false => Op::Create(v.clone()),
            };
            let opts = SaveOpts {
                accept_subdomains: accept,
                ..Default::default()
            };
            store::with_tx(&mut self.0.conn, |tx| {
                store::apply_with(tx, jiff::Timestamp::now(), kind, op, &Actor::cli(), opts).map(|_| ())
            })
        }

        /// Refused for `places` of feed `wide`, then accepted, then nothing to ask.
        #[track_caller]
        fn asks(&mut self, kind: EntityKind, v: &Value, places: &[Place]) {
            let was = self.0.model();
            let accept = match self.save(kind, v, Accept::None) {
                Err(CoreError::SubdomainsReview(r)) => {
                    assert_eq!((r.total, r.feeds[0].feed.as_str()), (1, "wide"), "{r:?}");
                    assert_eq!(r.feeds[0].places, places);
                    Accept::parse(Some(&r.accept)).unwrap()
                }
                other => panic!("{v}: {other:?}"),
            };
            assert_eq!(self.0.model().bundles, was.bundles, "nothing is stored");
            self.save(kind, v, accept).unwrap();
            self.save(kind, v, Accept::None).unwrap();
        }
    }
    let list = |id: &str, domains_as: &str| json!({"id": id, "name": id, "format": "plain", "format_options": {"domains_as": domains_as}});
    let holds = |id: &str, purpose: &str, feeds: &[&str]| {
        let feeds: Vec<Value> = feeds.iter().map(|f| json!({"feed": f})).collect();
        json!({"id": id, "name": id, "purpose": purpose, "feeds": feeds})
    };
    let excluding = |id: &str, bundles: &[&str]| {
        let mut p = provider(id);
        p["scope"] = json!({"include_bundles": [], "exclude_bundles": bundles});
        p
    };
    let attached = |bundles: &[&str]| {
        json!({"id": "kids", "name": "Kids",
               "lookup_providers": [{"provider": "lp", "timing": "after_answer", "exclude_bundles": bundles}]})
    };
    let excluded = |bundle: &str, provider: &str, profile: Option<&str>| Place::LookupExclusion {
        bundle: bundle.into(),
        provider: provider.into(),
        profile: profile.map(str::to_string),
    };
    let allow = |bundle: &str| Place::Allow {
        bundle: bundle.into(),
    };
    let mut c = Edits(Cfg::new());
    c.save(EntityKind::Feed, &list("wide", "subdomains"), Accept::None)
        .unwrap();
    c.save(EntityKind::Feed, &list("narrow", "exact"), Accept::None)
        .unwrap();

    // An allow bundle, and one that becomes one. Exact names, and blocks, ask nothing.
    c.save(
        EntityKind::Bundle,
        &holds("passes", "allow", &["narrow"]),
        Accept::None,
    )
    .unwrap();
    c.asks(
        EntityKind::Bundle,
        &holds("passes", "allow", &["narrow", "wide"]),
        &[allow("passes")],
    );
    c.save(
        EntityKind::Bundle,
        &holds("stops", "block", &["wide"]),
        Accept::None,
    )
    .unwrap();
    let mut addresses = holds("addresses", "allow", &["wide"]);
    addresses["feeds"][0]["rule_types"] = json!(["ip"]);
    c.save(EntityKind::Bundle, &addresses, Accept::None).unwrap();

    // The feed is in the bundle, then a provider or a profile leaves the bundle out.
    c.asks(
        EntityKind::LookupProvider,
        &excluding("lp", &["stops"]),
        &[excluded("stops", "lp", None)],
    );
    c.save(
        EntityKind::Bundle,
        &holds("scope", "lookup_scope", &["wide"]),
        Accept::None,
    )
    .unwrap();
    c.asks(
        EntityKind::Profile,
        &attached(&["scope"]),
        &[excluded("scope", "lp", Some("kids"))],
    );
    // Another place is another question.
    c.asks(
        EntityKind::LookupProvider,
        &excluding("other", &["stops"]),
        &[excluded("stops", "other", None)],
    );

    // The other way round: left out already, then the feed joins.
    c.save(
        EntityKind::Bundle,
        &holds("later", "lookup_scope", &["narrow"]),
        Accept::None,
    )
    .unwrap();
    c.save(
        EntityKind::LookupProvider,
        &excluding("lp", &["stops", "later"]),
        Accept::None,
    )
    .unwrap();
    c.save(EntityKind::Profile, &attached(&["scope", "later"]), Accept::None)
        .unwrap();
    c.asks(
        EntityKind::Bundle,
        &holds("later", "lookup_scope", &["narrow", "wide"]),
        &[
            excluded("later", "lp", None),
            excluded("later", "lp", Some("kids")),
        ],
    );

    // A feed that has read nothing yet has no changes to hold: its own edit asks.
    c.save(EntityKind::Feed, &list("wide", "exact"), Accept::None)
        .unwrap();
    let review = match c.save(EntityKind::Feed, &list("wide", "subdomains"), Accept::None) {
        Err(CoreError::SubdomainsReview(r)) => r,
        other => panic!("{other:?}"),
    };
    assert_eq!(review.feeds[0].places.len(), 6, "every place the feed is in");
    let accept = Accept::parse(Some(&review.accept)).unwrap();
    c.save(EntityKind::Feed, &list("wide", "subdomains"), accept)
        .unwrap();
}

/// A lookup provider or a proxy that moves to another address with a secret is saved, and the answer
/// says that the secret goes along.
#[test]
fn a_secret_that_moves_along_is_a_warning() {
    // The secrets that the save's warnings name.
    fn moved(out: Result<store::Outcome, CoreError>, field: &str) -> Vec<String> {
        let warnings = out.unwrap().warnings.into_iter();
        let moved = warnings.filter(|w| w.code == "secret_moved_along").inspect(|w| {
            assert_eq!((w.severity, w.field.as_deref()), (Severity::Warning, Some(field)));
        });
        moved
            .map(|w| w.message.split('"').nth(1).unwrap().to_owned())
            .collect()
    }
    let mut c = Cfg::new();

    let lookup = |url: &str, secret: &str| {
        json!({"id": "lp", "name": "LP", "module": "http_json", "config": {"url": url,
            "headers": {"X-Key": format!("${{secret:{secret}}}")}, "verdict": {"path": "$.risk", "block_if": ">= 7"}}})
    };
    let kind = EntityKind::LookupProvider;
    let first = c.create(kind, lookup("https://a.example/{domain}", "k1"));
    assert!(moved(first, "config.url").is_empty());
    for (url, secret, along) in [
        ("https://A.example:443/v2/{domain}?x=1", "k1", vec![]), // the same address
        ("https://a.example:8443/{domain}", "k1", vec!["k1"]),
        ("https://b.example/{domain}", "k1", vec!["k1"]),
        ("https://c.example/{domain}", "k2", vec![]),
        ("https://${secret:t1}.c.example/{domain}", "k3", vec![]),
        ("https://${secret:t1}.d.example/{domain}", "k3", vec!["k3", "t1"]),
        ("https://${secret:t2}.d.example/{domain}", "k3", vec!["k3"]),
        ("https://t2.d.example/{domain}", "k3", vec!["k3"]),
    ] {
        assert_eq!(
            moved(c.update(kind, "lp", lookup(url, secret)), "config.url"),
            along,
            "{url}"
        );
    }

    let proxy = |protocol: &str, address: &str, tls_name: Option<&str>, secrets: Option<(&str, &str)>| {
        let mut p = json!({"id": "px", "name": "PX", "protocol": protocol, "address": address});
        if let Some(name) = tls_name {
            p["tls_server_name"] = json!(name);
        }
        if let Some((user, password)) = secrets {
            p["authentication"] = json!({"username_secret": format!("${{secret:{user}}}"),
                "password_secret": format!("${{secret:{password}}}")});
        }
        p
    };
    let kind = EntityKind::Proxy;
    let both = Some(("u1", "p1"));
    c.ok(kind, proxy("https", "192.0.2.1:3128", None, both));
    for (body, along) in [
        (proxy("https", "192.0.2.1:3128", None, Some(("u1", "p2"))), vec![]),
        (proxy("https", "192.0.2.2:3128", None, both), vec!["u1"]),
        (
            proxy("https", "192.0.2.2:3128", Some("px.example"), both),
            vec!["u1", "p1"],
        ),
        (proxy("http", "192.0.2.2:3128", None, both), vec!["u1", "p1"]),
        (proxy("http", "192.0.2.3:3128", None, Some(("u2", "p2"))), vec![]),
        (proxy("http", "192.0.2.4:3128", None, None), vec![]),
    ] {
        assert_eq!(
            moved(c.update(kind, "px", body.clone()), "address"),
            along,
            "{body}"
        );
    }
}

/// New records have IDs that say nothing, so what Core says of them has their names.
#[test]
fn overlaps_and_refused_deletions_name_records() {
    let mut c = Cfg::new();
    let up = json!({"id": "u-1", "name": "Spare", "protocol": "dot", "ip": "9.9.9.10", "port": 853, "tls_host": "dns10.quad9.net", "operator": "Cloudflare"});
    c.ok(EntityKind::Upstream, up);
    let group = json!({"id": "g-1", "name": "Second opinion", "upstreams": ["u-1"], "strategy": "failover"});
    c.ok(EntityKind::UpstreamGroup, group);
    let model = c.model();
    let conflicts = picket_core::config::validate::crosscheck_conflicts(&model, "g-1");
    assert!(!conflicts.is_empty());
    for conflict in conflicts {
        let forwards = &model.upstreams[&conflict.forwarding_upstream].name;
        let via = &model.upstream_groups[&conflict.forwarding_groups[0]].name;
        let want = format!(
            "cross-check upstream \"Spare\" is run by \"cloudflare\", who also runs forwarding upstream {forwards:?} (group {via}); pick one run by another operator"
        );
        assert_eq!(conflict.message, want);
    }

    let relay = json!({"id": "p-1", "name": "Egress", "protocol": "http", "address": "192.0.2.1:3128"});
    c.ok(EntityKind::Proxy, relay);
    let queue = json!({"id": "q-1", "name": "List news", "queue_url": "https://sqs.us-east-1.amazonaws.com/123456789012/lists",
        "access_key_id": "${secret:aws}", "secret_access_key": "${secret:aws}", "proxy": "p-1"});
    c.ok(EntityKind::SqsQueue, queue);
    let lists = json!({"id": "f-1", "name": "Lists", "module": "http", "config": {"url": "https://lists.example/a.txt"}, "proxy": "p-1",
        "trigger": {"kind": "sqs", "queue": "q-1"}});
    c.ok(EntityKind::FeedProvider, lists);
    for (kind, id, want) in [
        (
            EntityKind::Proxy,
            "p-1",
            r#"proxy "Egress" is used by feed providers Lists; SQS queues List news"#,
        ),
        (
            EntityKind::SqsQueue,
            "q-1",
            r#"SQS queue "List news" is used by feed providers Lists"#,
        ),
    ] {
        let refused = c.apply(kind, Op::Delete(id.into()));
        assert!(
            matches!(&refused, Err(CoreError::Conflict(why)) if why == want),
            "{refused:?}"
        );
    }
}

/// What is deleted is gone from the database too: a start would bring it back otherwise.
#[test]
fn a_deleted_object_stays_deleted() {
    let mut c = Cfg::new();
    let up = json!({"id": "up", "name": "up", "protocol": "udp", "ip": "127.0.0.1", "port": 53, "operator": "local"});
    let relay = json!({"id": "relay", "name": "relay", "protocol": "socks5", "address": "127.0.0.1:1080"});
    let objects = [
        (EntityKind::Upstream, "up", up),
        (
            EntityKind::UpstreamGroup,
            "inside",
            json!({"id": "inside", "name": "inside", "upstreams": ["up"]}),
        ),
        (
            EntityKind::ForwardZone,
            "home",
            json!({"id": "home", "zone": "home.example", "group": "inside"}),
        ),
        (
            EntityKind::Profile,
            "kids",
            json!({"id": "kids", "name": "Kids", "forward_zones": []}),
        ),
        (EntityKind::Proxy, "relay", relay),
        (EntityKind::Bundle, "b", json!({"id": "b", "name": "b"})),
    ];
    let has = |c: &Cfg| {
        let m = c.model();
        [
            m.upstreams.contains_key("up"),
            m.upstream_groups.contains_key("inside"),
            m.forward_zones.contains_key("home"),
            m.profiles.contains_key("kids"),
            m.proxies.contains_key("relay"),
            m.bundles.contains_key("b"),
        ]
    };
    for (kind, _, v) in &objects {
        c.ok(*kind, v.clone());
    }
    assert_eq!(has(&c), [true; 6]);
    for (n, (kind, id, _)) in objects.iter().enumerate().rev() {
        c.apply(*kind, Op::Delete((*id).into())).unwrap();
        assert_eq!(has(&c), std::array::from_fn(|i| i < n), "{kind:?}");
    }
}
