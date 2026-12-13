//! Configuration validation rules (core.md §2 and the sections it links), through the store a
//! UI save uses: each rule refuses the save that breaks it, in either save order where two
//! entities are involved; one bad reference rejects a save; system objects can't be deleted;
//! the journal never holds a secret.

use crate::common;

use picket_core::config::model::EntityKind;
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

    fn ok(&mut self, kind: EntityKind, v: Value) {
        if let Err(e) = self.create(kind, v.clone()) {
            panic!("{kind:?} {v}: {e}");
        }
    }
}

/// The refusal carries an issue with this code.
#[track_caller]
fn refused<T: std::fmt::Debug>(r: Result<T, CoreError>, code: &str) {
    match r {
        Err(CoreError::Validation(issues)) => {
            assert!(
                issues.iter().any(|i| i.code == code),
                "expected {code}, got {issues:?}"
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
fn managed_names_under_lanca_zones() {
    let mut c = Cfg::new();
    let fp = picket_api::ids::fingerprint_spki(b"e");
    c.ok(EntityKind::Edge, json!({"id": "e1", "name": "e1", "key": fp}));
    refused(
        c.create(
            EntityKind::Listener,
            json!({"id": "doh", "name": "doh", "proto": "doh", "bind": "192.168.1.1:9853",
            "tls": {"managed": "dns.example.com"}, "edges": ["e1"]}),
        ),
        "outside_lanca_zones",
    );
    c.ok(
        EntityKind::Listener,
        json!({"id": "doh", "name": "doh", "proto": "doh", "bind": "192.168.1.1:9853",
        "tls": {"managed": "dns.home.arpa"}, "api": true, "edges": ["e1"]}),
    );
    refused(
        c.settings(json!({"web": {"names": ["core.example.com"]}})),
        "bad_setting",
    );
    c.settings(json!({"web": {"names": ["core.home.arpa"]}})).unwrap();
    // Listener shape rules.
    refused(
        c.create(
            EntityKind::Listener,
            json!({"id": "x", "name": "x", "proto": "dns", "bind": "nope"}),
        ),
        "bad_bind",
    );
    refused(
        c.create(
            EntityKind::Listener,
            json!({"id": "y", "name": "y", "proto": "dot", "bind": "[::]:853"}),
        ),
        "tls_missing",
    );
    refused(
        c.create(
            EntityKind::Listener,
            json!({"id": "z", "name": "z", "proto": "dns", "bind": "[::]:5335", "api": true}),
        ),
        "api_not_doh",
    );
    refused(
        c.create(
            EntityKind::Listener,
            json!({"id": "w", "name": "w", "proto": "dns", "bind": "192.168.1.1:9853", "edges": ["e1"]}),
        ),
        "bind_conflict",
    );
    refused(
        c.create(
            EntityKind::Listener,
            json!({"id": "v", "name": "v", "proto": "dns", "bind": "[::]:53", "edges": ["nope"]}),
        ),
        "unknown_edge",
    );
}

/// Two listeners clash on one edge when they bind the same socket address, however each is
/// spelled; the spelling itself is kept, as an edge's `allowed_binds` is matched as text.
#[test]
fn a_bind_clashes_with_another_spelling_of_its_address() {
    let mut c = Cfg::new();
    for e in ["e1", "e2"] {
        let key = picket_api::ids::fingerprint_spki(e.as_bytes());
        c.ok(EntityKind::Edge, json!({"id": e, "name": e, "key": key}));
    }
    let listener = |id: &str, bind: &str, edge: &str| json!({"id": id, "name": id, "proto": "dns", "bind": bind, "interfaces": ["br0"], "edges": [edge]});
    for (id, saved, other) in [
        ("any", "[::]:53", "[0:0:0:0:0:0:0:0]:53"),
        ("any4", "0.0.0.0:54", "[::ffff:0.0.0.0]:54"),
        ("ula", "[fd00::1]:55", "[fd00:0::1]:55"),
        ("lan", "[::ffff:192.168.1.1]:56", "192.168.1.1:56"),
    ] {
        c.ok(EntityKind::Listener, listener(id, saved, "e1"));
        let e = c
            .create(EntityKind::Listener, listener("z", other, "e1"))
            .unwrap_err();
        let text = format!("{e:?}");
        assert!(text.contains("bind_conflict"), "{other}: {text}");
        assert!(
            text.contains(&format!("already binds {saved} (the same address as {other})")),
            "{other}: {text}"
        );
        // Saving a listener again, in either spelling, is no clash with itself.
        for bind in [other, saved] {
            let o = c
                .update(EntityKind::Listener, id, listener(id, bind, "e1"))
                .unwrap();
            assert_eq!(o.entity.unwrap()["bind"], bind);
        }
        // Nor is the same address on another edge, or another port.
        c.ok(EntityKind::Listener, listener(&format!("{id}-e2"), other, "e2"));
        c.ok(
            EntityKind::Listener,
            listener(&format!("{id}-port"), &format!("{saved}53"), "e1"),
        );
    }
    // One link-local address on two links is two addresses.
    c.ok(EntityKind::Listener, listener("link2", "[fe80::1%2]:57", "e1"));
    c.ok(EntityKind::Listener, listener("link3", "[fe80::1%3]:57", "e1"));
    refused(
        c.create(EntityKind::Listener, listener("z", "[fe80:0::1%3]:57", "e1")),
        "bind_conflict",
    );
}

/// A wildcard clashes with every address it covers on one edge and port, whichever is saved
/// first: the edge can't open both.
#[test]
fn a_wildcard_bind_clashes_with_the_addresses_it_covers() {
    let mut c = Cfg::new();
    for e in ["e1", "e2"] {
        let key = picket_api::ids::fingerprint_spki(e.as_bytes());
        c.ok(EntityKind::Edge, json!({"id": e, "name": e, "key": key}));
    }
    let listener = |id: &str, bind: &str, edge: &str| json!({"id": id, "name": id, "proto": "dns", "bind": bind, "interfaces": ["br0"], "edges": [edge]});
    for (n, (a, b, clash)) in common::BIND_PAIRS.into_iter().enumerate() {
        // The issue is on the listener whose id sorts last: the saved one's sorts first, then last.
        for (order, (first, second)) in [(a, b), (b, a)].into_iter().enumerate() {
            for (i, (saved, new)) in [("m", "z"), ("m", "a")].into_iter().enumerate() {
                let port = 1000 + n * 10 + order * 2 + i;
                let id = |id: &str| format!("{id}{port}");
                let (first, second) = (format!("{first}:{port}"), format!("{second}:{port}"));
                c.ok(EntityKind::Listener, listener(&id(saved), &first, "e1"));
                // On another edge it is no clash; nor are the other rounds' ports on this one.
                c.ok(EntityKind::Listener, listener(&id("e2"), &second, "e2"));
                let r = c.create(EntityKind::Listener, listener(&id(new), &second, "e1"));
                if !clash {
                    assert!(r.is_ok(), "{second} beside {first}: {r:?}");
                    continue;
                }
                let text = format!("{:?}", r.unwrap_err());
                let (other, bound, bind) = if new == "z" {
                    (id(saved), &first, &second)
                } else {
                    (id(new), &second, &first)
                };
                assert!(text.contains("bind_conflict"), "{second} beside {first}: {text}");
                assert!(
                    text.contains(&format!("already binds {bound} (which overlaps {bind}) on edge"))
                        && text.contains(&other),
                    "{second} beside {first}: {text}"
                );
                // Nor may the listener on another edge be moved there.
                refused(
                    c.update(
                        EntityKind::Listener,
                        &id("e2"),
                        listener(&id("e2"), &second, "e1"),
                    ),
                    "bind_conflict",
                );
            }
        }
    }
}

#[test]
fn safety_check_against_names_only_warn_bundles_in_either_order() {
    let mut c = Cfg::new();
    refused(
        c.create(
            EntityKind::Feed,
            json!({"id": "f", "name": "f", "safety_check_against": ["block-common"]}),
        ),
        "safety_check_against_not_warn",
    );
    // The default for a security feed is warn-common.
    c.ok(
        EntityKind::Feed,
        json!({"id": "tif", "name": "t", "category": "security"}),
    );
    c.ok(EntityKind::Feed, feed("w2"));
    c.ok(EntityKind::Bundle, bundle("my-warn", "reference", "w2"));
    c.ok(
        EntityKind::Feed,
        json!({"id": "f", "name": "f", "safety_check_against": ["my-warn"]}),
    );
    // The bundle stops being a warn bundle: refused.
    refused(
        c.update(EntityKind::Bundle, "my-warn", bundle("my-warn", "block", "w2")),
        "safety_check_against_not_warn",
    );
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
    refused(
        c.update(
            EntityKind::Bundle,
            "ids-common",
            json!({"id": "ids-common", "name": "i", "purpose": "ids", "feeds": [{"feed": "f", "tier": "cold"}]}),
        ),
        "tier_not_block",
    );
    refused(
        c.update(
            EntityKind::Bundle,
            "ids-common",
            bundle("ids-common", "block", "f"),
        ),
        "system_action",
    );
    c.update(EntityKind::Bundle, "ids-common", bundle("ids-common", "ids", "f"))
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

#[test]
fn unifi_redirect_rules() {
    let mut c = Cfg::new();
    let fp = picket_api::ids::fingerprint_spki(b"e");
    c.ok(EntityKind::Edge, json!({"id": "e1", "name": "e1", "key": fp}));
    refused(
        c.update(
            EntityKind::Edge,
            "e1",
            json!({"name": "e1", "key": fp, "unifi": {"redirect": {"interfaces": ["br0"]}}}),
        ),
        "redirect_needs_firewall",
    );
    let fw = json!({"interfaces": [{"name": "br0", "mode": "monitor"}]});
    refused(
        c.update(
            EntityKind::Edge,
            "e1",
            json!({"name": "e1", "key": fp, "firewall": fw, "unifi": {"redirect": {"interfaces": ["br0"]}}}),
        ),
        "redirect_listener",
    );
    c.ok(EntityKind::Listener, json!({"id": "lan-dns", "name": "dns", "proto": "dns", "bind": "[::]:5335", "interfaces": ["br0", "br2"], "edges": ["e1"]}));
    c.update(EntityKind::Edge, "e1", json!({"name": "e1", "key": fp, "firewall": fw, "unifi": {"redirect": {"interfaces": ["br0", "br2"]}}})).unwrap();
    // The listener drops an interface the redirect needs: refused (the other order).
    refused(
        c.update(EntityKind::Listener, "lan-dns", json!({"name": "dns", "proto": "dns", "bind": "[::]:5335", "interfaces": ["br0"], "edges": ["e1"]})),
        "redirect_listener",
    );
    // Debian edges have no UniFi options.
    let fp2 = picket_api::ids::fingerprint_spki(b"e2");
    refused(
        c.create(EntityKind::Edge, json!({"id": "e2", "name": "e2", "key": fp2, "platform": "debian", "firewall": fw, "unifi": {"redirect": {"interfaces": ["br0"]}}})),
        "redirect_not_unifi",
    );
}

/// #729: the gateway's destination access is UniFi's, its protected destinations and
/// management endpoints addresses the helper can use.
#[test]
fn unifi_gateway_destination_rules() {
    let mut c = Cfg::new();
    let fp = picket_api::ids::fingerprint_spki(b"g");
    c.ok(EntityKind::Edge, json!({"id": "g1", "name": "g1", "key": fp}));
    let edge = |gateway: Value| json!({"name": "g1", "key": fp, "unifi": {"gateway": gateway}});
    c.update(
        EntityKind::Edge,
        "g1",
        edge(json!({"mode": "enforce", "protect": [{"net": "203.0.113.0/24", "proto": "tcp", "port": 443, "why": "updates"}], "management": ["192.0.2.50:22"]})),
    )
    .unwrap();
    refused(
        c.update(
            EntityKind::Edge,
            "g1",
            edge(json!({"mode": "monitor", "protect": [{"net": "updates.example"}]})),
        ),
        "bad_protected",
    );
    refused(
        c.update(
            EntityKind::Edge,
            "g1",
            edge(json!({"mode": "enforce", "protect": [{"net": "192.0.2.1", "proto": "icmp"}]})),
        ),
        "bad_protected",
    );
    refused(
        c.update(
            EntityKind::Edge,
            "g1",
            edge(json!({"mode": "enforce", "management": ["console.example:443"]})),
        ),
        "bad_management",
    );
    let fp2 = picket_api::ids::fingerprint_spki(b"g2");
    refused(
        c.create(EntityKind::Edge, json!({"id": "g2", "name": "g2", "key": fp2, "platform": "debian", "unifi": {"gateway": {"mode": "monitor"}}})),
        "gateway_not_unifi",
    );
    // Off on any platform.
    c.ok(EntityKind::Edge, json!({"id": "g3", "name": "g3", "key": picket_api::ids::fingerprint_spki(b"g3"), "platform": "debian", "unifi": {"gateway": {"mode": "off"}}}));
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
    // The default profile forwards through the system `cloudflare` group (1.1.1.1 over DoT).
    c.ok(
        EntityKind::Upstream,
        up("cc-op", "Cloudflare", "9.9.9.10", "dns10.quad9.net"),
    );
    c.ok(EntityKind::UpstreamGroup, group("g-op", &["cc-op"]));
    refused(c.settings(check("g-op")), "crosscheck_operator");
    c.ok(
        EntityKind::Upstream,
        up("cc-ip", "quad9", "1.1.1.1", "dns10.quad9.net"),
    );
    c.ok(EntityKind::UpstreamGroup, group("g-ip", &["cc-ip"]));
    refused(c.settings(check("g-ip")), "crosscheck_ip");
    c.ok(
        EntityKind::Upstream,
        up("cc-dom", "quad9", "9.9.9.10", "x.cloudflare-dns.com"),
    );
    c.ok(EntityKind::UpstreamGroup, group("g-dom", &["cc-dom"]));
    refused(c.settings(check("g-dom")), "crosscheck_domain");
    refused(c.settings(check("cloudflare")), "crosscheck_forwards");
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
    // …and refused once a profile forwards through it, whichever is saved last.
    let mut p = json!({"id": "kids", "name": "Kids", "upstream_group": "fwd"});
    refused(c.create(EntityKind::Profile, p.clone()), "crosscheck_domain");
    p["upstream_group"] = json!("checker");
    refused(c.create(EntityKind::Profile, p.clone()), "crosscheck_forwards");
    // A member added to the checker's group is checked too (1.1.1.1 forwards for the default
    // profile, as a member of the `cloudflare` group's preset).
    refused(
        c.update(
            EntityKind::UpstreamGroup,
            "checker",
            group("checker", &["q9-10", "cc-ip"]),
        ),
        "crosscheck_ip",
    );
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
fn references_clients_and_settings() {
    let mut c = Cfg::new();
    // One bad reference rejects the save.
    refused(
        c.create(
            EntityKind::Client,
            json!({"name": "pc", "macs": ["aa:bb:cc:dd:ee:01"], "profile": "nope"}),
        ),
        "unknown_profile",
    );
    refused(c.create(EntityKind::Client, json!({"name": "pc"})), "no_devices");
    refused(
        c.create(EntityKind::Client, json!({"name": "pc", "macs": ["zz"]})),
        "bad_mac",
    );
    c.ok(
        EntityKind::Client,
        json!({"name": "pc", "macs": ["AA-BB-CC-DD-EE-01"], "profile": "default", "tags": ["office"]}),
    );
    refused(
        c.create(
            EntityKind::Client,
            json!({"name": "pc2", "macs": ["aa:bb:cc:dd:ee:01"]}),
        ),
        "duplicate_mac",
    );
    // admitted_sources names networks and client entries; a name of nothing is refused.
    c.ok(
        EntityKind::Network,
        json!({"id": "office", "name": "Office", "entries": ["192.168.1.0/24", "AA-BB-CC-DD-EE-02"]}),
    );
    c.ok(
        EntityKind::Profile,
        json!({"id": "adults", "name": "A", "admitted_sources": [{"client": "pc"}, {"network": "office"}, {"network": "private"}]}),
    );
    refused(
        c.create(
            EntityKind::Profile,
            json!({"id": "x", "name": "x", "admitted_sources": [{"client": "nobody"}]}),
        ),
        "unknown_client",
    );
    refused(
        c.create(
            EntityKind::Profile,
            json!({"id": "x", "name": "x", "admitted_sources": [{"network": "nowhere"}]}),
        ),
        "unknown_network",
    );
    refused(
        c.create(
            EntityKind::Profile,
            json!({"id": "x", "name": "x", "admitted_sources": [{"network": "office"}, {"network": "office"}]}),
        ),
        "duplicate",
    );
    // Deleting a referenced client or profile is refused.
    refused(
        c.apply(EntityKind::Client, Op::Delete("pc".into())),
        "unknown_client",
    );
    refused(
        c.apply(EntityKind::Profile, Op::Delete("default".into())),
        "unknown_profile",
    );
    refused(c.settings(json!({"default_profile": "nope"})), "unknown_profile");
}

#[test]
fn system_objects_and_journal() {
    let mut c = Cfg::new();
    for (kind, id) in [
        (EntityKind::Feed, "canaries"),
        (EntityKind::Feed, "lookup-exclude"),
        (EntityKind::Bundle, "warn-common"),
        (EntityKind::UpstreamGroup, "cloudflare"),
    ] {
        assert!(
            matches!(c.apply(kind, Op::Delete(id.into())), Err(CoreError::Forbidden(_))),
            "{id}"
        );
    }
    // System objects can be edited.
    c.update(EntityKind::Feed, "canaries", json!({"name": "Canaries (edited)"}))
        .unwrap();
    // Secrets never reach the journal; credential-looking config fields are masked.
    store::with_tx(&mut c.conn, |tx| {
        store::set_secret(
            tx,
            jiff::Timestamp::now(),
            None,
            "am_rt",
            "VERY-SECRET",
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

#[test]
fn client_names_cant_look_like_sources() {
    // admitted_sources mixes ranges, MACs and client names, so a client name must be neither.
    let mut c = Cfg::new();
    for name in [
        "192.168.1.5",
        "10.0.0.0/8",
        "fd00::1",
        "aa:bb:cc:dd:ee:ff",
        "AA-BB-CC-DD-EE-FF",
        " pc",
        "pc ",
    ] {
        refused(
            c.create(
                EntityKind::Client,
                json!({"name": name, "macs": ["aa:bb:cc:dd:ee:01"]}),
            ),
            "bad_client_name",
        );
    }
    c.ok(
        EntityKind::Client,
        json!({"name": "office pc", "macs": ["aa:bb:cc:dd:ee:01"]}),
    );
}

/// `GET /edges/pending` and `PUT /clients/order` are operations of their own: an edge with the
/// id `pending`, or a client named `order`, could never be read, replaced or deleted under its
/// own path, so neither can be saved. Only that exact spelling is taken.
#[test]
fn ids_the_api_uses_for_its_own_paths_are_refused() {
    let mut c = Cfg::new();
    let key = format!("SHA256:{}", "A".repeat(43));
    refused(
        c.create(
            EntityKind::Edge,
            json!({"id": "pending", "name": "an edge", "key": key, "platform": "debian"}),
        ),
        "reserved_id",
    );
    refused(
        c.create(
            EntityKind::Client,
            json!({"name": "order", "macs": ["aa:bb:cc:dd:ee:01"]}),
        ),
        "reserved_id",
    );
    c.ok(
        EntityKind::Client,
        json!({"name": "Order", "macs": ["aa:bb:cc:dd:ee:01"]}),
    );
    c.ok(
        EntityKind::Client,
        json!({"name": "pending", "macs": ["aa:bb:cc:dd:ee:02"]}),
    );
    // Every literal segment the API routes beside an entity's `{id}` is reserved for it.
    for (entity, id) in picket_core::config::validate::RESERVED_IDS {
        assert!(
            [("edge", "pending"), ("client", "order")].contains(&(*entity, *id)),
            "{entity} {id}"
        );
    }
}

#[test]
fn listener_limits_are_bounded() {
    let mut c = Cfg::new();
    for limits in [
        json!({"udp_payload": 8192}),
        json!({"idle_timeout_ms": 500}),
        json!({"idle_timeout_ms": 7_200_000}),
        // What an edge runs (#172).
        json!({"idle_timeout_ms": 600_001}),
        json!({"max_connections": 65_536}),
        json!({"max_connections": 0}),
    ] {
        refused(
            c.create(
                EntityKind::Listener,
                json!({"id": "l", "name": "l", "proto": "dns", "bind": "[::]:5335", "limits": limits}),
            ),
            "range",
        );
    }
    c.ok(
        EntityKind::Listener,
        json!({"id": "l", "name": "l", "proto": "dns", "bind": "[::]:5335", "limits": {"udp_payload": 4096, "idle_timeout_ms": 600_000, "max_connections": 65_535}}),
    );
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
        // Networks of 256 entries each, as many as the longest list an edge takes needs.
        let per = picket_core::config::networks::MAX_ENTRIES;
        assert_eq!(lim::PROFILE_SOURCES, lim::FIREWALL_NETS);
        let nets: Vec<Value> = (0..lim::PROFILE_SOURCES / per)
            .map(|n| {
                let id = format!("n{n:02}");
                let entries: Vec<String> = (n * per..(n + 1) * per)
                    .map(|i| format!("10.1.{}.{}/32", i / 256, i % 256))
                    .collect();
                m.networks.insert(
                    id.clone(),
                    serde_json::from_value(json!({"id": id, "name": id, "entries": entries})).unwrap(),
                );
                json!({"network": id})
            })
            .collect();
        let fw: Vec<Value> = (0..lim::FIREWALL_INTERFACES)
            .map(|i| json!({"name": format!("eth{i}"), "mode": "enforce"}))
            .collect();
        m.edges.insert(
            "e1".into(),
            serde_json::from_value(json!({"id": "e1", "name": "e1", "platform": "debian",
                "key": format!("SHA256:{}", "A".repeat(43)),
                "cache": {"size_mib": lim::CACHE_SIZE_MIB.end(), "stale_ttl_s": lim::CACHE_STALE_TTL_S.end(),
                    "stale_max_s": lim::TTL_MAX_S, "prefetch_min_hits": lim::CACHE_PREFETCH_MIN_HITS.end()},
                "limits": {"client_qps": lim::CLIENT_QPS.end(), "client_inflight": lim::CLIENT_INFLIGHT.end()},
                "logging": {"spool_after_s": lim::LOG_SPOOL_AFTER_S.end(), "spool_max_mib": lim::LOG_SPOOL_MIB.end(),
                    "batch_max": lim::LOG_BATCH_MAX.end()},
                "firewall": {"interfaces": fw, "always_reachable": nets, "exempt_sources": nets}}))
            .unwrap(),
        );
        for i in 0..lim::LISTENERS {
            let id = format!("l{i:02}");
            let (ips, ifs) = if i == 0 {
                (lim::LISTENER_IPS, lim::LISTENER_INTERFACES)
            } else {
                (1, 1)
            };
            m.listeners.insert(
                id.clone(),
                serde_json::from_value(json!({"id": id, "name": id, "proto": "dns",
                    "bind": format!("192.0.2.1:{}", 5000 + i),
                    "ips": (0..ips).map(|n| format!("192.0.2.{}", n + 1)).collect::<Vec<_>>(),
                    "interfaces": (0..ifs).map(|n| format!("br{n}")).collect::<Vec<_>>(),
                    "limits": {"max_connections": lim::LISTENER_MAX_CONNECTIONS.end(),
                        "idle_timeout_ms": lim::LISTENER_IDLE_TIMEOUT_MS.end(),
                        "udp_payload": lim::LISTENER_UDP_PAYLOAD.end()},
                    "edges": ["e1"]}))
                .unwrap(),
            );
        }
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
                serde_json::from_value(json!({"id": id, "name": id, "module": "dns", "config": {}})).unwrap(),
            );
        }
        m.profiles.insert(
            "p".into(),
            serde_json::from_value(json!({"id": "p", "name": "p", "upstream_group": "g0",
                "admitted_sources": nets, "forward_zones": zones, "lookup_providers": sync,
                "ttl": {"min": 0, "max": lim::TTL_MAX_S},
                "temporary_allows": {"self_service": true, "max_duration": format!("{}s", lim::BYPASS_MAX_DURATION_S)}}))
            .unwrap(),
        );
        m.clients.push(
            serde_json::from_value(json!({"name": "c",
                "macs": (0..lim::CLIENT_SOURCES).map(|i| format!("02:00:00:00:{:02x}:{:02x}", i / 256, i % 256)).collect::<Vec<_>>(),
                "source_ips": (0..lim::CLIENT_SOURCES).map(|i| format!("10.0.{}.{}/32", i / 256, i % 256)).collect::<Vec<_>>(),
                "tags": (0..lim::CLIENT_TAGS).map(|i| format!("t{i}")).collect::<Vec<_>>()}))
            .unwrap(),
        );
        m
    }
    /// One more network, of one address, to name past a bound.
    fn one_more(m: &mut Model) -> String {
        m.networks.insert(
            "n99".into(),
            serde_json::from_value(json!({"id": "n99", "name": "n99", "entries": ["10.3.0.2/32"]})).unwrap(),
        );
        "n99".into()
    }
    /// One more client of its own, the `n`th.
    fn client(n: usize) -> picket_core::config::model::ClientDef {
        serde_json::from_value(json!({"name": format!("c{n}"),
            "source_ips": [format!("10.2.{}.{}/32", n / 256, n % 256)]}))
        .unwrap()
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
    let past: [(&str, Option<&str>, &str, Change); 28] = [
        ("edge", None, "too_many_listeners", |m| {
            let mut l = m.listeners["l01"].clone();
            l.id = "l99".into();
            l.bind = "192.0.2.1:6000".into();
            m.listeners.insert("l99".into(), l);
        }),
        ("listener", Some("ips"), "too_many", |m| {
            m.listeners
                .get_mut("l00")
                .unwrap()
                .ips
                .push("192.0.2.250".parse().unwrap());
        }),
        ("listener", Some("interfaces"), "too_many", |m| {
            m.listeners.get_mut("l00").unwrap().interfaces.push("wg0".into());
        }),
        ("listener", Some("limits.idle_timeout_ms"), "range", |m| {
            m.listeners.get_mut("l00").unwrap().limits.idle_timeout_ms += 1;
        }),
        ("listener", Some("limits.max_connections"), "range", |m| {
            m.listeners.get_mut("l00").unwrap().limits.max_connections += 1;
        }),
        ("listener", Some("limits.udp_payload"), "range", |m| {
            m.listeners.get_mut("l00").unwrap().limits.udp_payload += 1;
        }),
        ("client", Some("tags"), "too_many", |m| {
            m.clients[0].tags.push("one-more".into())
        }),
        ("client", Some("macs"), "too_many", |m| {
            m.clients[0].macs.push("02:00:00:ff:ff:ff".into())
        }),
        ("client", Some("source_ips"), "too_many", |m| {
            m.clients[0].source_ips.push("10.3.0.1/32".into());
        }),
        ("profile", Some("admitted_sources"), "too_many", |m| {
            let n = one_more(m);
            let p = m.profiles.get_mut("p").unwrap();
            p.admitted_sources
                .push(picket_core::config::model::SourceRef::Network(n));
        }),
        ("edge", Some("firewall.always_reachable"), "too_many", |m| {
            let n = one_more(m);
            let fw = &mut m.edges.get_mut("e1").unwrap().settings.firewall;
            fw.always_reachable
                .push(picket_core::config::model::NetworkRef::new(n));
        }),
        ("edge", Some("firewall.exempt_sources"), "too_many", |m| {
            let n = one_more(m);
            let fw = &mut m.edges.get_mut("e1").unwrap().settings.firewall;
            fw.exempt_sources
                .push(picket_core::config::model::NetworkRef::new(n));
        }),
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
        ("edge", Some("firewall.interfaces"), "too_many", |m| {
            let fw = &mut m.edges.get_mut("e1").unwrap().settings.firewall;
            let mut i = fw.interfaces[0].clone();
            i.name = "wg9".into();
            fw.interfaces.push(i);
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

    // Bounds that need more than a step from `at_limits`: each is checked at the bound, then one
    // past it.
    type OfSize = Box<dyn Fn(usize) -> Model>;
    let at_and_past: [(&str, Option<&str>, OfSize, usize); 2] = [
        // Every edge gets every client.
        (
            "client",
            None,
            Box::new(|n| {
                let mut m = at_limits();
                m.clients.extend((1..n).map(client));
                m
            }),
            lim::CLIENTS,
        ),
        // The UniFi redirect's networks, on a unifi edge whose dns listener covers them.
        (
            "edge",
            Some("unifi.redirect.interfaces"),
            Box::new(|n| {
                let mut m = at_limits();
                let e = m.edges.get_mut("e1").unwrap();
                e.platform = serde_json::from_value(json!("unifi")).unwrap();
                e.settings.unifi = serde_json::from_value(json!({"redirect": {
                    "interfaces": (0..n).map(|i| format!("br{i}")).collect::<Vec<_>>()}}))
                .unwrap();
                m
            }),
            lim::FIREWALL_INTERFACES,
        ),
    ];
    for (entity, field, model, max) in at_and_past {
        let m = model(max);
        let brought = new_errors(&before, &validate(&m, jiff::Timestamp::now()));
        assert!(brought.is_empty(), "{entity} {field:?} at {max}: {brought:?}");
        assert_eq!(limit_warnings(&render(&m)), none, "{entity} {field:?} at {max}");
        let m = model(max + 1);
        let brought = new_errors(&before, &validate(&m, jiff::Timestamp::now()));
        assert!(
            brought
                .iter()
                .any(|i| i.entity == entity && i.field.as_deref() == field && i.code == "too_many"),
            "{entity} {field:?} past {max}: {brought:?}"
        );
        assert!(
            edge_changes(&m),
            "{entity} {field:?} past {max}: the edge would cut it too"
        );
    }
}

/// #172: an edge's whole config object stays within what an edge accepts: past the values an
/// object may hold (less room for what core adds when it publishes), the save is refused.
#[test]
fn an_edge_config_object_past_the_edge_bounds_is_refused() {
    use picket_api::edge_limits as lim;
    use picket_core::config::validate::validate;
    let mut m = picket_core::config::Model::default();
    m.edges.insert(
        "e1".into(),
        serde_json::from_value(json!({"id": "e1", "name": "e1", "platform": "debian",
            "key": format!("SHA256:{}", "A".repeat(43))}))
        .unwrap(),
    );
    // 16 clients of 4,096 ranges: each within its own bounds, together more values than an
    // object may hold.
    for c in 0..16u32 {
        let ranges: Vec<String> = (0..lim::CLIENT_SOURCES as u32)
            .map(|i| format!("10.{c}.{}.{}/32", i / 256, i % 256))
            .collect();
        m.clients
            .push(serde_json::from_value(json!({"name": format!("c{c}"), "source_ips": ranges})).unwrap());
    }
    let issues = validate(&m, jiff::Timestamp::now());
    assert!(
        issues
            .iter()
            .any(|i| i.code == "config_too_large" && i.id == "e1"),
        "{:?}",
        issues.iter().map(|i| &i.code).collect::<Vec<_>>()
    );
    assert!(
        !issues
            .iter()
            .any(|i| i.entity == "client" && i.code == "too_many")
    );
    m.clients.truncate(8);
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
        Err(CoreError::Conflict(m)) => assert!(m.contains("upstream \"q9\""), "{m}"),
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
    // edge.md §6: presets fill `operator`; a custom endpoint must set it, plain ones included.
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
        c.create(EntityKind::Upstream, plain(Some("my lan!"))),
        "bad_operator",
    );
    c.ok(EntityKind::Upstream, plain(Some("lan")));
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
    let out = c
        .create(
            EntityKind::Profile,
            json!({"id": "nobody", "name": "n", "admitted_sources": []}),
        )
        .unwrap();
    assert!(
        out.warnings.iter().any(|w| w.code == "no_sources"),
        "{:?}",
        out.warnings
    );
    // core.md §12: custom_ip under firewall entries reaches the block page only via always_reachable.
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
    // #133: confirming entries before answering needs entries to confirm; a grace below
    // ttl.max makes re-queries wait for the helper again, which is worth a warning.
    refused(
        c.create(
            EntityKind::Profile,
            json!({"id": "confirm0", "name": "c", "firewall": {"add_entries": false, "confirm_before_answer": true}}),
        ),
        "confirm_without_entries",
    );
    let grace = |c: &mut Cfg, id: &str, grace_s: u32| {
        let out = c
            .create(
                EntityKind::Profile,
                json!({"id": id, "name": id, "ttl": {"min": 0, "max": 300},
                       "firewall": {"confirm_before_answer": true, "grace_s": grace_s}}),
            )
            .unwrap();
        out.warnings
            .iter()
            .find(|w| w.code == "confirm_short_grace")
            .map(|w| w.field.clone())
    };
    assert_eq!(
        grace(&mut c, "confirm1", 299),
        Some(Some("firewall.grace_s".to_string()))
    );
    assert_eq!(grace(&mut c, "confirm2", 300), None);
    // Without the setting neither applies, whatever the grace.
    let out = c
        .create(
            EntityKind::Profile,
            json!({"id": "confirm3", "name": "c", "firewall": {"add_entries": false, "grace_s": 0}}),
        )
        .unwrap();
    assert!(
        !out.warnings.iter().any(|w| w.code == "confirm_short_grace"),
        "{:?}",
        out.warnings
    );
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
    w["files"] = json!([{"match": "response"}]);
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
    assert!(issues.iter().any(|i| i.code == "duplicate_file"), "{issues:?}");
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
    // An edit that stops selecting feeds asks first (409), then deletes them.
    let mut h2 = serde_json::to_value(&m.feed_providers["lists"]).unwrap();
    h2["files"] = json!([{"match": "y.txt", "feed": {"format": "hosts"}}]);
    let r = c.update(EntityKind::FeedProvider, "lists", h2.clone());
    assert!(
        matches!(r, Err(CoreError::Conflict(ref m)) if m.contains("lists-x")),
        "{r:?}"
    );
    let out = store::with_tx(&mut c.conn, |tx| {
        store::apply_with(
            tx,
            jiff::Timestamp::now(),
            EntityKind::FeedProvider,
            Op::Update("lists".into(), h2.clone()),
            &Actor::cli(),
            store::SaveOpts {
                delete_unselected: true,
                ..Default::default()
            },
        )
    })
    .unwrap();
    assert_eq!(out.feeds_deleted, vec!["lists-x"]);
    assert!(out.feeds_added.is_empty(), "y.txt is still excluded");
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
    c.ok(EntityKind::SqsQueue, queue("q1", lists, "${secret:aws_id}"));
    refused(
        c.create(EntityKind::SqsQueue, queue("q2", lists, "${secret:aws_id}")),
        "queue_url_taken",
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

#[test]
fn credentials_only_as_secret_references() {
    // README §2 Secrets, security.md §4, providers.md §2–§5: a provider config carries a
    // credential only as ${secret:name}; one written in clear is refused, so it is never stored
    // unencrypted, returned by the CRUD routes or rendered into a config object.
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
            json!({"url": "https://lists.example/l.txt", "headers": {"X-Feed": "Basic dXNlcjpwYXNz"}}),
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
            store::set_secret(tx, jiff::Timestamp::now(), None, n, "v", &Actor::cli())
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
    // README §2 Bounded: every table has an admission bound, not only edges and clients.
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
fn managed_listener_names_cannot_cover_core() {
    // A managed listener's certificate has the name and *.name (edge.md §5). An edge is
    // untrusted (README §2), so the name can't be a zone (its wildcard covers the whole zone)
    // or reach core's web.names, in either save order.
    let mut c = Cfg::new();
    let fp = picket_api::ids::fingerprint_spki(b"e");
    c.ok(EntityKind::Edge, json!({"id": "e1", "name": "e1", "key": fp}));
    let doh = |id: &str, name: &str, port: u16| {
        json!({"id": id, "name": id, "proto": "doh", "bind": format!("192.168.1.1:{port}"),
               "tls": {"managed": name}, "edges": ["e1"]})
    };
    refused(
        c.create(EntityKind::Listener, doh("zone", "home.arpa", 9001)),
        "managed_name_conflict",
    );
    c.settings(json!({"web": {"names": ["core.home.arpa"]}})).unwrap();
    refused(
        c.create(EntityKind::Listener, doh("same", "core.home.arpa", 9002)),
        "managed_name_conflict",
    );
    c.ok(EntityKind::Listener, doh("ok", "dns.home.arpa", 9003));
    // web.names under the listener's wildcard: refused second, too.
    refused(
        c.settings(json!({"web": {"names": ["core.home.arpa", "ui.dns.home.arpa"]}})),
        "managed_name_conflict",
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
fn declared_core_addresses_and_managed_listeners_conflict_in_either_order() {
    let mut c = Cfg::new();
    let listener = |id: &str, bind: &str, ips: Value| {
        json!({
            "id": id, "name": id, "proto": "doh", "bind": bind,
            "tls": {"managed": "dns.home.arpa"}, "ips": ips
        })
    };
    c.settings(json!({"web": {"addresses": ["::ffff:192.168.5.10"]}}))
        .unwrap();
    refused(
        c.create(
            EntityKind::Listener,
            listener("explicit", "192.168.5.11:443", json!(["192.168.5.10"])),
        ),
        "managed_ip_conflict",
    );
    refused(
        c.create(
            EntityKind::Listener,
            listener("bind", "192.168.5.10:443", json!([])),
        ),
        "managed_ip_conflict",
    );
    // The bind only counts while `ips` is empty: the certificate covers `ips` otherwise.
    // Addresses outside the LAN ranges never enter an edge certificate, so they don't conflict.
    c.settings(json!({"web": {"addresses": ["::ffff:192.168.5.10", "203.0.113.5"]}}))
        .unwrap();
    c.ok(
        EntityKind::Listener,
        listener("public", "192.168.5.13:443", json!(["203.0.113.5"])),
    );
    c.ok(
        EntityKind::Listener,
        listener("listed", "192.168.5.10:443", json!(["192.168.5.12"])),
    );
    c.ok(
        EntityKind::Listener,
        listener("ok", "192.168.5.11:443", json!([])),
    );
    refused(
        c.settings(json!({"web": {"addresses": ["::ffff:192.168.5.11"]}})),
        "managed_ip_conflict",
    );
}

#[test]
fn auto_archives_allow_member_patterns_after_discovery_and_tar_allows_them_at_creation() {
    let mut c = Cfg::new();
    let mut provider = fp("auto-list", "http", json!({"url":"https://lists.example/auto"}));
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
            json!({"id": id, "name": id, "platform": "debian",
            "key": picket_api::ids::fingerprint_spki(id.as_bytes())}),
        );
        assert_eq!(take_render_count(), 1, "only the new edge, once");
    }
    c.ok(EntityKind::Feed, feed("test-feed"));
    assert_eq!(take_render_count(), 0, "a feed cannot change an edge object");
    c.update(
        EntityKind::Edge,
        "e1",
        json!({"name": "renamed", "platform": "debian",
        "key": picket_api::ids::fingerprint_spki(b"e1")}),
    )
    .unwrap();
    assert_eq!(take_render_count(), 1, "no before-model or warning renders");
    c.ok(
        EntityKind::Listener,
        json!({"id": "lan", "name": "LAN", "bind": "127.0.0.1:5353", "edges": ["e1"]}),
    );
    assert_eq!(take_render_count(), 1);
    c.update(
        EntityKind::Listener,
        "lan",
        json!({"name": "LAN", "bind": "127.0.0.1:5353", "edges": ["e2"]}),
    )
    .unwrap();
    assert_eq!(
        take_render_count(),
        2,
        "both the old and new listener owner change"
    );
    c.settings(json!({"retention": {"query_logs": "48h"}})).unwrap();
    assert_eq!(
        take_render_count(),
        2,
        "shared edge settings check each new object once"
    );
    c.settings(json!({"retention": {"temp_allows": "48h"}})).unwrap();
    assert_eq!(take_render_count(), 0, "core-only settings do not render");
}

/// An existing object error must not block changes that introduce no new errors.
#[test]
fn an_existing_edge_object_error_allows_incremental_changes() {
    use picket_core::edges::render::testkit::take_render_count;
    let mut c = Cfg::new();
    c.ok(
        EntityKind::Edge,
        json!({"id": "e1", "name": "e1", "platform": "debian",
        "key": picket_api::ids::fingerprint_spki(b"e1")}),
    );
    let profile = store::load_model(&c.conn)
        .unwrap()
        .settings
        .default_profile
        .clone();
    store::with_tx(&mut c.conn, |tx| {
        for n in 0..18 {
            let sources: Vec<String> = (0..picket_api::edge_limits::CLIENT_SOURCES)
                .map(|i| format!("10.{n}.{}.{}/32", i / 256, i % 256))
                .collect();
            let client = serde_json::from_value(json!({"name": format!("c{n}"),
                "source_ips": sources, "profile": profile}))
            .unwrap();
            store::write_client(tx, &client)?;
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
    c.apply(EntityKind::Client, Op::Delete("c0".into())).unwrap();
    assert_eq!(
        take_render_count(),
        2,
        "a failing new object checks only its old counterpart for comparison with existing errors"
    );
    assert!(too_large(&c), "one change need not remove an existing error");
    for n in 1..10 {
        c.apply(EntityKind::Client, Op::Delete(format!("c{n}"))).unwrap();
    }
    assert!(!too_large(&c));
    // Growing back past the limit still introduces a new error and is refused.
    // Use several additional clients: the precise transition depends on the system profiles.
    let mut refused_new_error = false;
    for n in 0..8 {
        let sources: Vec<String> = (0..picket_api::edge_limits::CLIENT_SOURCES)
            .map(|i| format!("192.{n}.{}.{}/32", i / 256, i % 256))
            .collect();
        let out = c.create(
            EntityKind::Client,
            json!({"name": format!("new{n}"),
            "source_ips": sources, "profile": profile}),
        );
        match out {
            Ok(_) => {}
            Err(CoreError::Validation(issues)) => {
                assert!(issues.iter().any(|i| i.code == "config_too_large"));
                refused_new_error = true;
                break;
            }
            Err(e) => panic!("unexpected refusal: {e}"),
        }
    }
    assert!(refused_new_error);
}
