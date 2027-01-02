//! Each kind's change, without core: its typed handling on an in-memory model, and what its
//! storage sets off in an in-memory core.db.

use rusqlite::Connection;
use serde_json::{Value, json};

use super::*;
use crate::config::model::{BundleDef, BundleFeed, FeedDef, FeedProviderDef};

fn cx(path_id: Option<&str>) -> Decode {
    Decode {
        now: jiff::Timestamp::now(),
        path_id: path_id.map(Into::into),
        opts: SaveOpts::default(),
        picket_off_given: false,
        kept_entries: Vec::new(),
        notes: Vec::new(),
    }
}

fn saved<H: Handler>(m: &mut Model, body: Value, path_id: Option<&str>) -> CoreResult<String> {
    save::<H>(m, body, &mut cx(path_id))
}

/// An in-memory core.db with the system objects, as `init` leaves it (their blobs in `.0`).
fn db() -> (tempfile::TempDir, Connection) {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Connection::open_in_memory().unwrap();
    crate::db::schema::create(&mut c, &crate::db::schema::CORE).unwrap();
    let tx = c.transaction().unwrap();
    system::ensure(&tx, jiff::Timestamp::now(), dir.path()).unwrap();
    tx.commit().unwrap();
    (dir, c)
}

fn run(c: &mut Connection, kind: EntityKind, op: Op, opts: SaveOpts) -> CoreResult<Outcome> {
    let tx = c.transaction().unwrap();
    let out = apply_with(&tx, jiff::Timestamp::now(), kind, op, &Actor::cli(), opts)?;
    tx.commit().unwrap();
    Ok(out)
}

fn ok(c: &mut Connection, kind: EntityKind, op: Op) -> Outcome {
    run(c, kind, op, SaveOpts::default()).unwrap_or_else(|e| panic!("{kind:?}: {e}"))
}

#[test]
fn a_new_edge_gets_an_id_and_keeps_its_creation_time() {
    let mut m = Model::default();
    let key = "a".repeat(64);
    let id = saved::<edge::Edge>(&mut m, json!({"name": "e", "key": key}), None).unwrap();
    assert!(id.starts_with("gw-"), "{id}");
    let created = m.edges[&id].created_at.clone();
    assert!(created.is_some());
    saved::<edge::Edge>(&mut m, json!({"name": "renamed", "key": key}), Some(&id)).unwrap();
    assert_eq!(m.edges[&id].created_at, created);
    assert_eq!(m.edges[&id].name, "renamed");
}

#[test]
fn an_id_never_changes_and_a_new_one_is_required_and_new() {
    let mut m = Model::default();
    saved::<profile::Profile>(&mut m, json!({"id": "p", "name": "p"}), None).unwrap();
    let e = saved::<profile::Profile>(&mut m, json!({"id": "q", "name": "p"}), Some("p")).unwrap_err();
    assert!(
        matches!(e, CoreError::Invalid(ref s) if s.contains("never changes")),
        "{e}"
    );
    let e = saved::<profile::Profile>(&mut m, json!({"id": "p", "name": "p"}), None).unwrap_err();
    assert!(matches!(e, CoreError::Conflict(_)), "{e}");
    let e = saved::<profile::Profile>(&mut m, json!({"name": "p"}), None).unwrap_err();
    assert!(
        matches!(e, CoreError::Invalid(ref s) if s.contains("needs an id")),
        "{e}"
    );
    let e = saved::<profile::Profile>(&mut m, json!([]), None).unwrap_err();
    assert!(
        matches!(e, CoreError::Invalid(ref s) if s.contains("JSON object")),
        "{e}"
    );
}

#[test]
fn a_feed_s_provider_is_its_files_and_never_changes() {
    let mut m = Model::default();
    let e = saved::<feed::Feed>(
        &mut m,
        json!({"id": "f", "name": "f", "provider": "p", "file": "x"}),
        None,
    )
    .unwrap_err();
    assert!(
        matches!(e, CoreError::Invalid(ref s) if s.contains("POST feeds creates manual feeds")),
        "{e}"
    );
    m.feeds.insert(
        "f".into(),
        FeedDef {
            id: "f".into(),
            name: "f".into(),
            provider: Some("p".into()),
            file: Some("x".into()),
            ..FeedDef::default()
        },
    );
    let e = saved::<feed::Feed>(&mut m, json!({"name": "f", "provider": "other"}), Some("f")).unwrap_err();
    assert!(
        matches!(e, CoreError::Invalid(ref s) if s.contains("never change")),
        "{e}"
    );
    // Left out, the provider and file are the stored ones.
    saved::<feed::Feed>(&mut m, json!({"name": "renamed"}), Some("f")).unwrap();
    assert_eq!(m.feeds["f"].provider.as_deref(), Some("p"));
    assert_eq!(m.feeds["f"].file.as_deref(), Some("x"));
}

#[test]
fn deleting_a_provider_feed_excludes_its_file_and_leaves_its_bundles() {
    let mut m = Model::default();
    m.feed_providers.insert(
        "p".into(),
        FeedProviderDef {
            id: "p".into(),
            ..FeedProviderDef::default()
        },
    );
    m.feeds.insert(
        "f".into(),
        FeedDef {
            id: "f".into(),
            provider: Some("p".into()),
            file: Some("lists/a*.txt".into()),
            ..FeedDef::default()
        },
    );
    for (id, feeds) in [("b1", vec!["f"]), ("b2", vec![]), ("b3", vec!["f"])] {
        m.bundles.insert(
            id.into(),
            BundleDef {
                id: id.into(),
                feeds: feeds
                    .into_iter()
                    .map(|f| BundleFeed {
                        feed: f.into(),
                        ..BundleFeed::default()
                    })
                    .collect(),
                ..BundleDef::default()
            },
        );
    }
    let mut cascade = Cascade::default();
    feed::Feed::remove(&mut m, "f", &mut cascade);
    assert!(!m.feeds.contains_key("f"));
    assert!(m.bundles.values().all(|b| b.feeds.is_empty()));
    assert_eq!(
        cascade.rewritten,
        [
            (EntityKind::Bundle, "b1".into()),
            (EntityKind::Bundle, "b3".into()),
            (EntityKind::FeedProvider, "p".into())
        ]
    );
    // As a literal, which excludes no sibling.
    assert_eq!(
        m.feed_providers["p"].exclude,
        [crate::modules::download::glob::escape("lists/a*.txt")]
    );
}

#[test]
fn delete_refusals_take_precedence_in_order() {
    let mut m = Model::default();
    // A system object, then a missing one.
    let e = check_delete::<bundle::Bundle>(&m, "allow-common").unwrap_err();
    assert!(matches!(e, CoreError::Forbidden(_)), "{e}");
    let e = check_delete::<proxy::Proxy>(&m, "relay").unwrap_err();
    assert!(matches!(e, CoreError::NotFound(_)), "{e}");
    // In use.
    saved::<proxy::Proxy>(
        &mut m,
        json!({"id": "relay", "name": "relay", "address": "192.0.2.1:1080"}),
        None,
    )
    .unwrap();
    m.feed_providers.insert(
        "p".into(),
        FeedProviderDef {
            id: "p".into(),
            name: "Lists".into(),
            proxy: Some("relay".into()),
            ..FeedProviderDef::default()
        },
    );
    let e = check_delete::<proxy::Proxy>(&m, "relay").unwrap_err();
    assert!(
        matches!(e, CoreError::Conflict(ref s) if s.contains("feed providers Lists")),
        "{e}"
    );
    // #66: a group's route is named too.
    m.upstream_groups.insert(
        "g".into(),
        crate::config::model::UpstreamGroupDef {
            id: "g".into(),
            name: "Fast".into(),
            proxy: Some("relay".into()),
            ..Default::default()
        },
    );
    m.lookup_providers.insert(
        "lp".into(),
        crate::config::model::LookupProviderDef {
            id: "lp".into(),
            name: "Scores".into(),
            module: "http_json".into(),
            proxy: Some("relay".into()),
            ..Default::default()
        },
    );
    let e = check_delete::<proxy::Proxy>(&m, "relay").unwrap_err();
    assert!(
        matches!(e, CoreError::Conflict(ref s) if s.contains("feed providers Lists") && s.contains("upstream groups Fast") && s.contains("lookup providers Scores")),
        "{e}"
    );
    m.upstream_groups.remove("g");
    m.lookup_providers.remove("lp");
    // A system feed provider is refused as one before its feeds are counted.
    m.feed_providers.get_mut("p").unwrap().system = true;
    m.feeds.insert(
        "f".into(),
        FeedDef {
            id: "f".into(),
            name: "Ads list".into(),
            provider: Some("p".into()),
            ..FeedDef::default()
        },
    );
    let e = check_delete::<feed_provider::FeedProvider>(&m, "p").unwrap_err();
    assert!(matches!(e, CoreError::Forbidden(_)), "{e}");
    m.feed_providers.get_mut("p").unwrap().system = false;
    let e = check_delete::<feed_provider::FeedProvider>(&m, "p").unwrap_err();
    assert!(
        matches!(e, CoreError::Conflict(ref s) if s.contains("still has feeds (Ads list)")),
        "{e}"
    );
}

/// Edges compare a query's type with `scope.qtypes` as text, so it is stored as they write it, and
/// a type that has no name or number is refused.
#[test]
fn a_lookup_scopes_query_types_are_stored_as_edges_write_them() {
    let (_dir, mut c) = db();
    let body = |qtypes: &[&str]| {
        json!({"id": "lp", "name": "lp", "module": "http_json", "scope": {"qtypes": qtypes},
            "config": {"url": "https://x/{domain}", "verdict": {"path": "$.risk", "block_if": ">= 7"}}})
    };
    ok(
        &mut c,
        EntityKind::LookupProvider,
        Op::Create(body(&["TYPE65", "aaaa", "TYPE1234", "WALLET", "NSAP-PTR"])),
    );
    let p = &crate::config::store::load_model(&c).unwrap().lookup_providers["lp"];
    let want = ["HTTPS", "AAAA", "TYPE1234", "WALLET", "NSAP-PTR"];
    assert_eq!(p.settings.scope.qtypes, want);
    assert_eq!(p.stored.as_ref().unwrap()["scope"]["qtypes"], json!(want));
    for unknown in ["HTTTPS", "TYPE65536", ""] {
        let e = run(
            &mut c,
            EntityKind::LookupProvider,
            Op::Update("lp".into(), body(&[unknown])),
            SaveOpts::default(),
        )
        .unwrap_err();
        assert!(format!("{e:?}").contains("bad_qtype"), "{unknown}: {e:?}");
    }
}

#[test]
fn only_a_save_that_asks_clears_cached_verdicts() {
    let (_dir, mut c) = db();
    let body = json!({"id": "lp", "name": "lp", "module": "http_json",
        "config": {"url": "https://x/{domain}", "verdict": {"path": "$.risk", "block_if": ">= 7"}}});
    let created = ok(&mut c, EntityKind::LookupProvider, Op::Create(body.clone()));
    assert_eq!(created.set_off, []);
    let cache_generation = |c: &Connection| {
        crate::lookups::store::current_generation(c, "lp")
            .unwrap()
            .unwrap()
    };
    let original_generation = cache_generation(&c);
    c.execute(
        "INSERT INTO lookup_verdicts(provider_id, name, verdict, obtained_at, generation, source)
         VALUES ('lp', 'example.test', 'block', '2020-01-01T00:00:00Z', ?1, 'core')",
        [&original_generation],
    )
    .unwrap();
    c.execute(
        "INSERT INTO lookup_blocks(provider_id, name, obtained_at, generation, source)
         VALUES ('lp', 'example.test', '2020-01-01T00:00:00Z', ?1, 'core')",
        [&original_generation],
    )
    .unwrap();
    let row_counts = |c: &Connection| -> (i64, i64) {
        c.query_row(
            "SELECT (SELECT count(*) FROM lookup_verdicts WHERE provider_id = 'lp'),
                    (SELECT count(*) FROM lookup_blocks WHERE provider_id = 'lp')",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
    };
    for clear_cached_verdicts in [None, Some(false)] {
        let kept = run(
            &mut c,
            EntityKind::LookupProvider,
            Op::Update("lp".into(), body.clone()),
            SaveOpts {
                clear_cached_verdicts,
                ..SaveOpts::default()
            },
        )
        .unwrap();
        assert_eq!(kept.set_off, []);
        assert_eq!(row_counts(&c), (1, 1));
        assert_eq!(cache_generation(&c), original_generation);
    }
    let cleared = run(
        &mut c,
        EntityKind::LookupProvider,
        Op::Update("lp".into(), body),
        SaveOpts {
            clear_cached_verdicts: Some(true),
            ..SaveOpts::default()
        },
    )
    .unwrap();
    assert_eq!(cleared.set_off, [SetOff::VerdictsCleared("lp".into())]);
    assert_eq!(row_counts(&c), (0, 0));
    assert_ne!(cache_generation(&c), original_generation);
}

fn assert_created_feed_effects(c: &Connection, out: &Outcome, feed: &str) {
    assert!(out.set_off.contains(&SetOff::FeedSource(feed.into())));
    assert!(out.set_off.contains(&SetOff::FeedEpoch(feed.into())));
    let (generation, epoch): (i64, String) = c
        .query_row(
            "SELECT source_gen, epoch_at FROM feed_state WHERE feed_id = ?1",
            [feed],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert!(generation > 0 && !epoch.is_empty());
}

#[test]
fn freeing_capacity_reports_the_feed_created_for_a_waiting_provider() {
    let (_dir, mut c) = db();
    let tx = c.transaction().unwrap();
    let count: usize = tx
        .query_row("SELECT count(*) FROM feeds", [], |row| row.get(0))
        .unwrap();
    for i in count..validate::max_entities(EntityKind::Feed) {
        let id = format!("filler-{i}");
        crate::config::store::write_feed(
            &tx,
            &FeedDef {
                name: id.clone(),
                id,
                enabled: false,
                ..Default::default()
            },
        )
        .unwrap();
    }
    tx.commit().unwrap();
    let provider = json!({"id": "waiting", "name": "Waiting", "module": "http", "enabled": false,
        "config": {"url": "https://lists.example/a.txt"}, "files": [{"match": "response", "feed": {"format": "plain"}}]});
    let created = ok(&mut c, EntityKind::FeedProvider, Op::Create(provider));
    assert!(created.feeds_added.is_empty());
    let deleted = ok(&mut c, EntityKind::Feed, Op::Delete(format!("filler-{count}")));
    let feed: String = c
        .query_row("SELECT id FROM feeds WHERE provider_id = 'waiting'", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_created_feed_effects(&c, &deleted, &feed);
}

/// #354: an mTLS tunnel's client certificate pasted indented (which validation accepts) is
/// stored as plain PEM, which the tunnel's PEM reader takes in full. Read as pasted, a fully
/// indented block holds no certificate, and an indented END line is an error.
#[test]
fn an_mtls_tunnel_s_client_certificate_is_stored_normalized() {
    use rustls_pki_types::{CertificateDer, pem::PemObject as _};
    let key = rcgen::KeyPair::generate().unwrap();
    let pem = rcgen::CertificateParams::new(vec!["picket.client".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap()
        .pem();
    let der = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
    let read = |pem: &str| CertificateDer::pem_slice_iter(pem.as_bytes()).collect::<Result<Vec<_>, _>>();
    let indented: String = pem.lines().map(|l| format!("    {l}\n")).collect();
    let end_indented = pem.replace("-----END", "  -----END");
    assert!(read(&indented).unwrap().is_empty());
    assert!(read(&end_indented).is_err());
    for pasted in [indented, end_indented] {
        let mut m = Model::default();
        let body = json!({"id": "relay", "name": "relay", "protocol": "mtls_tunnel", "address": "192.0.2.10:443",
            "tls_server_name": "relay.example",
            "authentication": {"client_certificate": pasted, "client_key_secret": "${secret:relay_key}"}});
        saved::<proxy::Proxy>(&mut m, body, None).unwrap();
        let Some(crate::config::model::ProxyAuth::ClientCertificate {
            client_certificate, ..
        }) = &m.proxies["relay"].authentication
        else {
            panic!("{:?}", m.proxies["relay"].authentication)
        };
        assert_eq!(read(client_certificate).unwrap(), std::slice::from_ref(&der));
    }
}

#[test]
fn a_proxy_s_new_route_reaches_the_providers_that_use_it() {
    let (_dir, mut c) = db();
    let proxy = |address: &str| json!({"id": "relay", "name": "relay", "address": address});
    ok(&mut c, EntityKind::Proxy, Op::Create(proxy("192.0.2.1:1080")));
    let provider = json!({"id": "lists", "name": "Lists", "module": "http", "enabled": false, "proxy": "relay",
        "config": {"url": "https://lists.example/a.txt"}, "files": [{"match": "response", "feed": {"format": "plain"}}]});
    let created = ok(&mut c, EntityKind::FeedProvider, Op::Create(provider));
    assert!(
        created.set_off.contains(&SetOff::ProviderSource("lists".into())),
        "{:?}",
        created.set_off
    );
    for feed in &created.feeds_added {
        assert_created_feed_effects(&c, &created, feed);
    }
    let feeds = created.feeds_added;
    assert!(!feeds.is_empty());
    let source_generation =
        |c: &Connection, feed: &str| crate::feeds::store::source_gen(c, feed).unwrap().unwrap();
    let generations: Vec<_> = feeds.iter().map(|f| (f, source_generation(&c, f))).collect();

    // A rename changes no route.
    let renamed = ok(
        &mut c,
        EntityKind::Proxy,
        Op::Update(
            "relay".into(),
            json!({"name": "renamed", "address": "192.0.2.1:1080"}),
        ),
    );
    assert_eq!(renamed.set_off, []);
    for (feed, generation) in &generations {
        assert_eq!(source_generation(&c, feed), *generation, "{feed}");
    }
    let moved = ok(
        &mut c,
        EntityKind::Proxy,
        Op::Update("relay".into(), proxy("192.0.2.2:1080")),
    );
    let mut expected = vec![
        SetOff::ProviderSource("lists".into()),
        SetOff::ProviderRoute("lists".into()),
        SetOff::ProviderListing("lists".into()),
    ];
    expected.extend(feeds.iter().map(|f| SetOff::FeedSource(f.clone())));
    assert_eq!(moved.set_off, expected);
    for (feed, generation) in generations {
        assert!(source_generation(&c, feed) > generation, "{feed}");
    }
    let route: i64 = c
        .query_row(
            "SELECT proxy_gen FROM feed_provider_state WHERE provider_id = 'lists'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(route, 1);

    // Still used: the delete is refused and changes nothing.
    let e = run(
        &mut c,
        EntityKind::Proxy,
        Op::Delete("relay".into()),
        SaveOpts::default(),
    )
    .unwrap_err();
    assert!(matches!(e, CoreError::Conflict(_)), "{e}");
}

/// New certificates in a trust store give a new route to the providers whose proxy uses that store, and to no
/// others.
#[test]
fn a_proxy_s_trust_store_reaches_the_providers_that_use_the_proxy() {
    let (_dir, mut c) = db();
    let pem = |name: &str| {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec![name.to_owned()]).unwrap();
        cert.self_signed(&key).unwrap().pem()
    };
    for id in ["used", "other"] {
        let store = json!({"id": id, "name": id, "pem": pem("a.example")});
        ok(&mut c, EntityKind::TrustStore, Op::Create(store));
    }
    for (id, store) in [("relay", json!("used")), ("direct", Value::Null)] {
        let proxy = json!({"id": id, "name": id, "protocol": "https", "address": "192.0.2.1:3128", "trust_store": store});
        ok(&mut c, EntityKind::Proxy, Op::Create(proxy));
        let lists = json!({"id": format!("by-{id}"), "name": id, "module": "http", "enabled": false, "proxy": id,
            "config": {"url": format!("https://{id}.example/a.txt")}});
        ok(&mut c, EntityKind::FeedProvider, Op::Create(lists));
    }
    for (id, asked) in [("used", vec!["by-relay"]), ("other", vec![])] {
        let store = json!({"name": id, "pem": pem("b.example")});
        let saved = ok(&mut c, EntityKind::TrustStore, Op::Update(id.into(), store));
        let routes: Vec<&str> = saved
            .set_off
            .iter()
            .filter_map(|s| match s {
                SetOff::ProviderRoute(p) => Some(p.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(routes, asked, "{id}");
    }
}

/// Core uses a proxy while something it runs, and that isn't switched off, connects through it.
#[test]
fn a_proxy_is_in_use_while_an_enabled_user_needs_it() {
    let (_dir, mut c) = db();
    let proxy = |id: &str| json!({"id": id, "name": id, "address": "192.0.2.1:1080"});
    let group =
        |id: &str| json!({"id": id, "name": id, "upstreams": ["up"], "strategy": "failover", "proxy": id});
    let upstream = json!({"id": "up", "name": "up", "protocol": "dot", "ip": "192.0.2.53", "tls_host": "dns.example", "operator": "test"});
    ok(&mut c, EntityKind::Upstream, Op::Create(upstream));
    c.execute(
        "INSERT INTO secrets(name, value_enc, revision, updated_at) VALUES ('sqs', x'00', 'r', '2026-01-01T00:00:00Z')",
        [],
    )
    .unwrap();
    for id in ["feed", "queue", "http", "names", "dns", "own"] {
        ok(&mut c, EntityKind::Proxy, Op::Create(proxy(id)));
    }
    for id in ["names", "dns", "own"] {
        ok(&mut c, EntityKind::UpstreamGroup, Op::Create(group(id)));
    }
    let used = |c: &Connection| -> Vec<String> {
        let refs = crate::config::shared::load_refs(c).unwrap();
        refs.proxies_in_use.into_iter().collect()
    };
    assert!(used(&c).is_empty(), "{:?}", used(&c));

    let queue = json!({"id": "q", "name": "q", "queue_url": "https://sqs.us-east-1.amazonaws.com/123456789012/q",
        "access_key_id": "${secret:sqs}", "secret_access_key": "${secret:sqs}", "proxy": "queue"});
    ok(&mut c, EntityKind::SqsQueue, Op::Create(queue));
    let feed = |enabled: bool| {
        json!({"id": "lists", "name": "Lists", "module": "http", "enabled": enabled, "proxy": "feed",
            "trigger": {"kind": "sqs", "queue": "q"}, "config": {"url": "https://lists.example/a.txt"},
            "files": [{"match": "response", "feed": {"format": "plain"}}]})
    };
    ok(&mut c, EntityKind::FeedProvider, Op::Create(feed(true)));
    assert_eq!(used(&c), ["feed", "queue"]);
    // Nothing runs its module, a plugin that is switched off. Its queue is still polled.
    for sql in [
        "UPDATE feed_providers SET module = 'a_plugin'",
        "INSERT INTO plugins(module, identity, description_json, version, protocol, file_name, size, uploaded_at,
             core_release, off) VALUES ('a_plugin', 'x', '{}', '1', 1, 'x', 1, 'x', 'x', 1)",
    ] {
        c.execute(sql, []).unwrap();
    }
    assert_eq!(used(&c), ["queue"]);
    c.execute("UPDATE plugins SET off = 0, removed = 1", []).unwrap();
    assert_eq!(used(&c), ["queue"]);
    c.execute("UPDATE feed_providers SET module = 'http'", [])
        .unwrap();
    ok(
        &mut c,
        EntityKind::FeedProvider,
        Op::Update("lists".into(), feed(false)),
    );
    assert!(used(&c).is_empty(), "switched off");

    let http = |route: Value| {
        let mut p = json!({"id": "api", "name": "api", "module": "http_json", "config": {
            "url": "https://api.example/{domain}", "verdict": {"path": "$.risk", "block_if": ">= 7"}}});
        p.as_object_mut()
            .unwrap()
            .extend(route.as_object().unwrap().clone());
        p
    };
    ok(
        &mut c,
        EntityKind::LookupProvider,
        Op::Create(http(json!({"proxy": "http"}))),
    );
    assert_eq!(used(&c), ["http"]);
    let by_group = http(json!({"proxy": null, "dns_group": "names"}));
    ok(
        &mut c,
        EntityKind::LookupProvider,
        Op::Update("api".into(), by_group),
    );
    assert_eq!(used(&c), ["names"]);
    ok(&mut c, EntityKind::LookupProvider, Op::Delete("api".into()));
    let dns =
        json!({"id": "filter", "name": "Filter", "module": "dns", "config": {"servers": {"group": "dns"}}});
    ok(&mut c, EntityKind::LookupProvider, Op::Create(dns));
    assert_eq!(used(&c), ["dns"]);

    for (settings, want) in [
        (json!({"resolver": {"group": "own"}}), vec!["dns", "own"]),
        (
            json!({"crosscheck.enabled": true, "crosscheck.group": "own"}),
            vec!["dns", "own"],
        ),
        (
            json!({"crosscheck.enabled": false, "crosscheck.group": "own"}),
            vec!["dns"],
        ),
        (json!({"dnssec.group": "own"}), vec!["dns", "own"]),
        (
            json!({"dnssec.group": "own", "dnssec.audit.enabled": false}),
            vec!["dns"],
        ),
    ] {
        for (key, value) in settings.as_object().unwrap() {
            c.execute(
                "INSERT INTO settings(key, value_json) VALUES (?1, ?2)",
                [key, &value.to_string()],
            )
            .unwrap();
        }
        assert_eq!(used(&c), want, "{settings}");
        c.execute("DELETE FROM settings", []).unwrap();
    }
}

/// The newest journal row of one entity.
fn last_diff(c: &Connection, kind: EntityKind, id: &str) -> Value {
    let raw: String = c
        .query_row(
            "SELECT diff_json FROM config_changes WHERE entity = ?1 AND entity_id = ?2 ORDER BY id DESC LIMIT 1",
            [kind.as_str(), id],
            |r| r.get(0),
        )
        .unwrap();
    serde_json::from_str(&raw).unwrap()
}

/// Setting a field to the default it already runs with changes nothing that runs, but it no longer
/// follows a release's default: the journal says so, and says when it follows again.
#[test]
fn pinning_a_default_is_journaled_as_a_change_of_the_intent() {
    use crate::config::model::{LookupProviderDef, Trigger, UpstreamGroupDef};

    let (_dir, mut c) = db();
    let trigger = serde_json::to_value(Trigger::default()).unwrap();
    let category = serde_json::to_value(LookupProviderDef::default().category).unwrap();
    let optimistic = json!(UpstreamGroupDef::default().optimistic);
    for (kind, body, field, default) in [
        (
            EntityKind::Feed,
            json!({"id": "f", "name": "f", "format": "plain"}),
            "update_gates",
            json!({"max_change_ratio": 0.5}),
        ),
        (
            EntityKind::FeedProvider,
            json!({"id": "p", "name": "p", "module": "http", "enabled": false,
                "config": {"url": "https://lists.example/a.txt"}, "exclude": ["response"]}),
            "trigger",
            trigger,
        ),
        (
            EntityKind::LookupProvider,
            json!({"id": "l", "name": "l", "module": "http_json",
                "config": {"url": "https://x/{domain}", "verdict": {"path": "$.risk", "block_if": ">= 7"}}}),
            "category",
            category,
        ),
        (
            EntityKind::Upstream,
            json!({"id": "u", "name": "u", "ip": "192.0.2.53", "port": 853,
                "tls_host": "dns.example", "operator": "example"}),
            "protocol",
            json!("dot"),
        ),
        (
            EntityKind::UpstreamGroup,
            json!({"id": "g", "name": "g", "upstreams": ["u"]}),
            "optimistic",
            optimistic,
        ),
    ] {
        let id = body["id"].as_str().unwrap().to_string();
        ok(&mut c, kind, Op::Create(body.clone()));
        // A new feed also stores its starting options: saved again, it holds the body's alone.
        ok(&mut c, kind, Op::Update(id.clone(), body.clone()));
        let mut pinned = body.clone();
        pinned[field] = default.clone();
        ok(&mut c, kind, Op::Update(id.clone(), pinned));
        let pin = last_diff(&c, kind, &id)["changes"].clone();
        assert_eq!(
            pin.as_object().unwrap().keys().collect::<Vec<_>>(),
            ["intent"],
            "{kind:?}: {pin}"
        );
        assert_eq!(pin["intent"]["before"].get(field), None, "{kind:?}: {pin}");
        assert_eq!(pin["intent"]["after"][field], default, "{kind:?}: {pin}");
        ok(&mut c, kind, Op::Update(id.clone(), body));
        let reset = last_diff(&c, kind, &id)["changes"].clone();
        assert_eq!(reset["intent"]["before"][field], default, "{kind:?}: {reset}");
        assert_eq!(reset["intent"]["after"].get(field), None, "{kind:?}: {reset}");
    }

    // A provider's intent that can't be read is kept as its text, which may hold a credential.
    for (kind, table, id) in [
        (EntityKind::FeedProvider, "feed_providers", "p"),
        (EntityKind::LookupProvider, "lookup_providers", "l"),
    ] {
        c.execute(
            &format!("UPDATE {table} SET intent_json = ?1 WHERE id = ?2"),
            [r#"{"config": {"token": "in-clear""#, id],
        )
        .unwrap();
        ok(&mut c, kind, Op::Delete(id.into()));
        let deleted = last_diff(&c, kind, id);
        assert_eq!(deleted["before"]["intent"], "<redacted>", "{kind:?}: {deleted}");
    }
}

#[test]
fn deleting_a_feed_rewrites_and_journals_what_it_leaves() {
    let (_dir, mut c) = db();
    let provider = json!({"id": "lists", "name": "Lists", "module": "http", "enabled": false,
        "config": {"url": "https://lists.example/a.txt"}, "files": [{"match": "response", "feed": {"format": "plain"}}]});
    let feed = ok(&mut c, EntityKind::FeedProvider, Op::Create(provider)).feeds_added[0].clone();
    ok(
        &mut c,
        EntityKind::Bundle,
        Op::Create(json!({"id": "b", "name": "b", "purpose": "block", "feeds": [{"feed": feed}]})),
    );
    let out = ok(&mut c, EntityKind::Feed, Op::Delete(feed.clone()));
    assert_eq!(out.entity, None);
    let m = crate::config::store::load_model(&c).unwrap();
    assert!(!m.feeds.contains_key(&feed));
    assert!(m.bundles["b"].feeds.is_empty());
    assert!(!m.feed_providers["lists"].exclude.is_empty());
    let journaled: Vec<(String, String)> = c
        .prepare("SELECT entity, entity_id FROM config_changes ORDER BY id DESC LIMIT 3")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(
        journaled,
        [
            ("feed".into(), feed),
            ("feed_provider".into(), "lists".into()),
            ("bundle".into(), "b".into())
        ]
    );
}

#[test]
fn secrets_and_settings_have_their_own_endpoints() {
    let (_dir, mut c) = db();
    for kind in [EntityKind::Secret, EntityKind::Settings] {
        let e = run(&mut c, kind, Op::Create(json!({})), SaveOpts::default()).unwrap_err();
        assert!(
            matches!(e, CoreError::Invalid(ref s) if s.contains("endpoints")),
            "{e}"
        );
    }
}

/// #71 review: a profile's or an edge's intent as core keeps it. A partial leaf is stored whole
/// (a read and the resolved view agree); an empty object sets nothing and keeps inheriting through
/// a rename; a start writes only the rows whose definition or intent changed; a row with no
/// recorded intent adopts what its stored JSON holds; an edge's log retention is core's.
#[test]
fn profiles_and_edges_keep_their_intent_as_core_reads_it() {
    let (_dir, mut c) = db();
    let key = format!("SHA256:{}", "A".repeat(43));
    ok(
        &mut c,
        EntityKind::Profile,
        Op::Create(json!({"id": "kids", "name": "Kids", "ttl": {"max": 60}, "temporary_allows": {}})),
    );
    let m = crate::config::store::load_model(&c).unwrap();
    let kids = &m.profiles["kids"];
    assert_eq!(
        kids.stored,
        Some(json!({"ttl": {"min": 0, "max": 60}})),
        "a leaf is stored whole"
    );
    let view = crate::config::profile_live::view(
        &crate::config::profile_live::managed_of(kids),
        &crate::config::profile_live::stored_of(kids),
    );
    assert_eq!(
        view.effective,
        serde_json::to_value(kids).unwrap(),
        "the read and the view agree"
    );
    assert_eq!(
        view.provenance["temporary_allows.self_service"].source,
        crate::config::layers::Source::Default
    );
    // A rename that sends `temporary_allows: {}` again leaves it inherited.
    ok(
        &mut c,
        EntityKind::Profile,
        Op::Update(
            "kids".into(),
            json!({"name": "Kids two", "temporary_allows": {}, "ttl": {"min": 0, "max": 60}}),
        ),
    );
    let m = crate::config::store::load_model(&c).unwrap();
    assert!(
        m.profiles["kids"]
            .stored
            .as_ref()
            .unwrap()
            .get("temporary_allows")
            .is_none()
    );

    let created = ok(
        &mut c,
        EntityKind::Edge,
        Op::Create(json!({"name": "e1", "key": key, "logging": {"retention_h": 5}})),
    );
    let e1 = created.id.clone();
    // Core's retention, whatever the body said: 48 h here.
    let tx = c.transaction().unwrap();
    crate::config::store::apply_settings(
        &tx,
        jiff::Timestamp::now(),
        &json!({"retention": {"short_term": "2d"}}),
        &Actor::cli(),
        false,
    )
    .unwrap();
    tx.commit().unwrap();
    let m = crate::config::store::load_model(&c).unwrap();
    assert_eq!(m.edges[&e1].settings.logging.retention_h, 48);
    let view = crate::config::edge_live::view(
        &crate::config::edge_live::managed_of(&m.edges[&e1]),
        &crate::config::edge_live::stored_of(&m.edges[&e1]),
    );
    assert_eq!(view.effective["logging"]["retention_h"], 48);
    assert_eq!(view.effective["overlay_budget_mib"], 16);

    // A start writes the profile and edge rows that differ only: once to bring this edge's
    // retention in line, then nothing. Counted by temporary triggers on the two tables.
    c.execute_batch(
        "CREATE TEMP TABLE row_writes(t TEXT);
         CREATE TEMP TRIGGER pw AFTER UPDATE ON profiles BEGIN INSERT INTO row_writes VALUES ('profile'); END;
         CREATE TEMP TRIGGER ew AFTER UPDATE ON edges BEGIN INSERT INTO row_writes VALUES ('edge'); END;",
    )
    .unwrap();
    let refresh = |c: &mut Connection| {
        c.execute("DELETE FROM row_writes", []).unwrap();
        let tx = c.transaction().unwrap();
        crate::config::store::refresh_effective(&tx, jiff::Timestamp::now(), &Default::default()).unwrap();
        tx.commit().unwrap();
        c.query_row("SELECT count(*) FROM row_writes", [], |r| r.get::<_, i64>(0))
            .unwrap()
    };
    refresh(&mut c);
    assert_eq!(refresh(&mut c), 0, "a start with nothing new writes no row");

    // A row without an intent is readable: its definition's fields count as set, and a start
    // records that intent once.
    c.execute("UPDATE edges SET intent_json = NULL", []).unwrap();
    c.execute("UPDATE profiles SET intent_json = NULL WHERE id = 'kids'", [])
        .unwrap();
    let m = crate::config::store::load_model(&c).unwrap();
    let kids = &m.profiles["kids"];
    assert!(crate::config::profile_live::resolve_definition(kids).is_ok());
    assert!(crate::config::edge_live::resolve_definition(&m.edges[&e1]).is_ok());
    assert_eq!(
        crate::config::profile_live::stored_of(kids)["query_log"],
        json!("all")
    );
    assert!(refresh(&mut c) > 0, "the intents are recorded");
    assert_eq!(refresh(&mut c), 0);
    let m = crate::config::store::load_model(&c).unwrap();
    assert_eq!(
        m.profiles["kids"].stored.as_ref().unwrap()["query_log"],
        json!("all")
    );
    assert!(m.edges[&e1].stored.as_ref().is_some_and(Value::is_object));
}

/// #71 review: an `intent_json` that isn't an object (JSON `null`, an array, a scalar, text that
/// doesn't parse) is unreadable, for profiles and edges alike: the entity keeps its last
/// definition, a start rewrites neither row, and a save of a whole intent repairs it.
#[test]
fn a_profile_or_edge_intent_that_isn_t_an_object_keeps_the_last_definition() {
    let (_dir, mut c) = db();
    let key = format!("SHA256:{}A", "B".repeat(42));
    ok(
        &mut c,
        EntityKind::Profile,
        Op::Create(json!({"id": "kids", "name": "Kids", "query_log": "blocked_and_problems"})),
    );
    let e1 = ok(
        &mut c,
        EntityKind::Edge,
        Op::Create(json!({"name": "e1", "key": key, "cache": {"size_mib": 32}})),
    )
    .id;
    let rows = |c: &Connection| -> (String, String, String, String) {
        c.query_row(
            "SELECT p.body_json, p.intent_json, e.settings_json, e.intent_json FROM profiles p, edges e WHERE p.id = 'kids'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap()
    };
    for raw in ["[]", "null", "3", "\"x\"", "{broken"] {
        c.execute("UPDATE profiles SET intent_json = ?1 WHERE id = 'kids'", [raw])
            .unwrap();
        c.execute("UPDATE edges SET intent_json = ?1", [raw]).unwrap();
        let m = crate::config::store::load_model(&c).unwrap();
        let kids = &m.profiles["kids"];
        assert_eq!(kids.stored, Some(Value::String(raw.into())), "{raw}");
        assert_eq!(
            kids.edge.query_log,
            picket_api::edge_config::QueryLog::BlockedAndProblems,
            "{raw}: last definition"
        );
        let edge = &m.edges[&e1];
        assert_eq!(edge.stored, Some(Value::String(raw.into())), "{raw}");
        assert_eq!(edge.settings.cache.size_mib, 32, "{raw}: last definition");
        assert!(crate::config::profile_live::resolve_definition(kids).is_err());
        assert!(crate::config::edge_live::resolve_definition(edge).is_err());
        // A start leaves both rows as they are.
        let before = rows(&c);
        let tx = c.transaction().unwrap();
        crate::config::store::refresh_effective(&tx, jiff::Timestamp::now(), &Default::default()).unwrap();
        tx.commit().unwrap();
        assert_eq!(rows(&c), before, "{raw}");
    }
    // A save of a whole intent repairs each.
    ok(
        &mut c,
        EntityKind::Profile,
        Op::Update(
            "kids".into(),
            json!({"id": "kids", "name": "Kids", "query_log": "blocked_and_problems"}),
        ),
    );
    ok(
        &mut c,
        EntityKind::Edge,
        Op::Update(
            e1.clone(),
            json!({"name": "e1", "key": key, "cache": {"size_mib": 32}}),
        ),
    );
    let m = crate::config::store::load_model(&c).unwrap();
    assert_eq!(
        m.profiles["kids"].stored,
        Some(json!({"query_log": "blocked_and_problems"}))
    );
    assert_eq!(m.edges[&e1].stored, Some(json!({"cache": {"size_mib": 32}})));
}

/// A profile's upstream group follows the release's default until it is set, and again once an update leaves
/// it out. The DNSSEC check's group is its own.
#[test]
fn a_profile_inherits_its_upstream_group_until_it_is_set() {
    let (_d, mut c) = db();
    let save = |c: &mut Connection, op| {
        ok(c, EntityKind::Profile, op);
        let m = crate::config::store::load_model(c).unwrap();
        let p = &m.profiles["kids"];
        (p.edge.upstream_group.clone(), p.stored.clone().unwrap())
    };
    let left_out = json!({"id": "kids", "name": "Kids"});
    let (group, stored) = save(&mut c, Op::Create(left_out.clone()));
    assert_eq!((group.as_str(), stored), ("cloudflare-security", json!({})));
    let set = json!({"id": "kids", "name": "Kids", "upstream_group": "cloudflare"});
    let (group, stored) = save(&mut c, Op::Update("kids".into(), set));
    assert_eq!(group, "cloudflare");
    assert_eq!(stored, json!({"upstream_group": "cloudflare"}));
    let (group, stored) = save(&mut c, Op::Update("kids".into(), left_out));
    assert_eq!((group.as_str(), stored), ("cloudflare-security", json!({})));
    let m = crate::config::store::load_model(&c).unwrap();
    assert_eq!(m.settings.dnssec.group, "cloudflare");
}

#[test]
fn profile_dns_name_defaults_updates_and_rejects_bad_or_duplicate() {
    let (_d, mut c) = db();
    // Creating without dns_name defaults it to id.
    let out = ok(
        &mut c,
        EntityKind::Profile,
        Op::Create(json!({"id": "kids", "name": "Kids"})),
    );
    assert_eq!(out.entity.as_ref().unwrap()["dns_name"], "kids");
    // Creating with an explicit dns_name keeps it separate from id.
    let out = ok(
        &mut c,
        EntityKind::Profile,
        Op::Create(json!({"id": "teens", "name": "Teens", "dns_name": "youth"})),
    );
    assert_eq!(out.entity.as_ref().unwrap()["id"], "teens");
    assert_eq!(out.entity.as_ref().unwrap()["dns_name"], "youth");
    // Updating without dns_name preserves the stored dns_name.
    let out = ok(
        &mut c,
        EntityKind::Profile,
        Op::Update("teens".into(), json!({"id": "teens", "name": "Teenagers"})),
    );
    assert_eq!(out.entity.as_ref().unwrap()["dns_name"], "youth");
    // Updating dns_name changes it while keeping id and persists across reload.
    let out = ok(
        &mut c,
        EntityKind::Profile,
        Op::Update(
            "kids".into(),
            json!({"id": "kids", "name": "Kids", "dns_name": "children"}),
        ),
    );
    assert_eq!(out.entity.as_ref().unwrap()["dns_name"], "children");
    let m = crate::config::store::load_model(&c).unwrap();
    assert_eq!(m.profiles["kids"].edge.dns_name, "children");
    assert_eq!(m.profiles["teens"].edge.dns_name, "youth");
    // Invalid or duplicate dns_name is refused.
    let bad = run(
        &mut c,
        EntityKind::Profile,
        Op::Update(
            "kids".into(),
            json!({"id": "kids", "name": "Kids", "dns_name": "Bad_Label"}),
        ),
        SaveOpts::default(),
    )
    .unwrap_err();
    assert!(
        matches!(bad, CoreError::Validation(ref issues) if issues.iter().any(|i| i.code == "bad_dns_name")),
        "{bad}"
    );
    let dup = run(
        &mut c,
        EntityKind::Profile,
        Op::Update(
            "kids".into(),
            json!({"id": "kids", "name": "Kids", "dns_name": "youth"}),
        ),
        SaveOpts::default(),
    )
    .unwrap_err();
    assert!(
        matches!(dup, CoreError::Validation(ref issues) if issues.iter().any(|i| i.code == "duplicate_dns_name")),
        "{dup}"
    );
}

#[test]
fn profile_edit_and_delete_clean_up_generated_trial_bundles_atomically() {
    let (_dir, mut c) = db();
    let set_trial = SaveOpts {
        set_trial_profile: true,
        ..SaveOpts::default()
    };
    ok(
        &mut c,
        EntityKind::Feed,
        Op::Create(json!({"id": "f1", "name": "F1", "format": "plain"})),
    );
    ok(
        &mut c,
        EntityKind::Bundle,
        Op::Create(json!({"id": "ord", "name": "Ordinary", "purpose": "block", "feeds": [{"feed": "f1"}]})),
    );
    // Two profiles: `kids` owns `tb-unused`, `tb-shared`, `tb-kept`; `other` owns `tb-other`.
    for (bid, owner) in [
        ("tb-unused", "kids"),
        ("tb-shared", "kids"),
        ("tb-kept", "kids"),
        ("tb-other", "other"),
    ] {
        run(
            &mut c,
            EntityKind::Bundle,
            Op::Create(json!({
                "id": bid,
                "name": bid,
                "purpose": "block",
                "feeds": [{"feed": "f1"}],
                "trial_profile": owner,
            })),
            set_trial,
        )
        .unwrap();
    }
    ok(
        &mut c,
        EntityKind::Profile,
        Op::Create(json!({
            "id": "other",
            "name": "Other",
            "block": ["tb-shared"],
            "trial_bundles": ["tb-other"],
        })),
    );
    ok(
        &mut c,
        EntityKind::Profile,
        Op::Create(json!({
            "id": "kids",
            "name": "Kids",
            "trial_bundles": ["tb-unused", "tb-shared", "tb-kept", "ord", "tb-other"],
        })),
    );

    // Failed profile update (unknown block bundle) leaves every generated trial bundle intact.
    let err = run(
        &mut c,
        EntityKind::Profile,
        Op::Update(
            "kids".into(),
            json!({"id": "kids", "name": "Kids", "block": ["missing"], "trial_bundles": []}),
        ),
        SaveOpts::default(),
    )
    .unwrap_err();
    assert!(matches!(err, CoreError::Validation(_)), "{err}");
    let m = crate::config::store::load_model(&c).unwrap();
    assert_eq!(m.bundles["tb-unused"].trial_profile.as_deref(), Some("kids"));
    assert_eq!(m.bundles["tb-shared"].trial_profile.as_deref(), Some("kids"));

    // Direct profile update drops `tb-unused` (retires), drops `tb-shared` (used by `other`: clears
    // marker), moves `tb-kept` into `block` (clears marker), drops `ord` and `tb-other` (untouched).
    ok(
        &mut c,
        EntityKind::Profile,
        Op::Update(
            "kids".into(),
            json!({"id": "kids", "name": "Kids", "block": ["tb-kept"], "trial_bundles": []}),
        ),
    );
    let m = crate::config::store::load_model(&c).unwrap();
    assert!(!m.bundles.contains_key("tb-unused"));
    assert_eq!(m.bundles["tb-shared"].trial_profile, None);
    assert_eq!(m.bundles["tb-kept"].trial_profile, None);
    assert_eq!(m.bundles["ord"].trial_profile, None);
    assert_eq!(m.bundles["tb-other"].trial_profile.as_deref(), Some("other"));

    // Verify deletion and ownership clearing were journaled alongside the profile update.
    let diff_of = |c: &Connection, bid: &str| -> Value {
        let raw: String = c
            .query_row(
                "SELECT diff_json FROM config_changes WHERE entity = 'bundle' AND entity_id = ?1 ORDER BY id DESC LIMIT 1",
                [bid],
                |r| r.get(0),
            )
            .unwrap();
        serde_json::from_str(&raw).unwrap()
    };
    assert_eq!(diff_of(&c, "tb-unused")["op"], "delete");
    assert_eq!(diff_of(&c, "tb-unused")["before"]["trial_profile"], "kids");
    assert_eq!(diff_of(&c, "tb-shared")["op"], "update");
    assert_eq!(
        diff_of(&c, "tb-shared")["changes"],
        json!({"trial_profile": {"before": "kids", "after": null}})
    );
    assert_eq!(diff_of(&c, "tb-kept")["op"], "update");
    assert_eq!(
        diff_of(&c, "tb-kept")["changes"],
        json!({"trial_profile": {"before": "kids", "after": null}})
    );

    // Deleting `other` retires `tb-other` (unused) and leaves ordinary `tb-shared` intact.
    ok(&mut c, EntityKind::Profile, Op::Delete("other".into()));
    let m = crate::config::store::load_model(&c).unwrap();
    assert!(!m.bundles.contains_key("tb-other"));
    assert!(m.bundles.contains_key("tb-shared"));
    assert_eq!(diff_of(&c, "tb-other")["op"], "delete");
    assert_eq!(diff_of(&c, "tb-other")["before"]["trial_profile"], "other");
}

#[test]
fn bundle_delete_recreate_and_trial_cleanup_clear_guardrail_rows() {
    let (_dir, mut c) = db();
    let set_trial = SaveOpts {
        set_trial_profile: true,
        ..SaveOpts::default()
    };
    ok(
        &mut c,
        EntityKind::Feed,
        Op::Create(json!({"id": "f1", "name": "F1", "format": "plain"})),
    );
    for bid in ["b1", "keep"] {
        ok(
            &mut c,
            EntityKind::Bundle,
            Op::Create(json!({"id": bid, "name": bid, "purpose": "block", "feeds": [{"feed": "f1"}]})),
        );
    }
    for (bid, owner) in [
        ("tb-unused", "kids"),
        ("tb-shared", "kids"),
        ("tb-other", "other"),
    ] {
        run(
            &mut c,
            EntityKind::Bundle,
            Op::Create(json!({
                "id": bid,
                "name": bid,
                "purpose": "block",
                "feeds": [{"feed": "f1"}],
                "trial_profile": owner,
            })),
            set_trial,
        )
        .unwrap();
    }
    ok(
        &mut c,
        EntityKind::Profile,
        Op::Create(json!({
            "id": "other",
            "name": "Other",
            "block": ["tb-shared"],
            "trial_bundles": ["tb-other"],
        })),
    );
    ok(
        &mut c,
        EntityKind::Profile,
        Op::Create(json!({
            "id": "kids",
            "name": "Kids",
            "trial_bundles": ["tb-unused", "tb-shared"],
        })),
    );

    let seed_rows = |c: &Connection, bid: &str| {
        c.execute(
            "INSERT INTO bundle_psl_hits(bundle_id, feed_id, rule_hash, suffix, icann, identity_json, alerted)
             VALUES (?1, 'f1', 'h1', 'co.uk', 1, '{}', 1),
                    (?1, 'f1', 'h2', 'duckdns.org', 0, '{}', 1)",
            [bid],
        )
        .unwrap();
        c.execute(
            "INSERT INTO bundle_cancellers(bundle_id, feed_id, rule_hash, identity_json, cancelled, proven, exhaustive, sample_json, own_name, unsupported, alerted)
             VALUES (?1, 'f1', 'c1', '{}', 1, 1, 1, '[]', 1, 0, 1)",
            [bid],
        )
        .unwrap();
    };
    let row_counts = |c: &Connection, bid: &str| -> (i64, i64) {
        (
            c.query_row(
                "SELECT count(*) FROM bundle_psl_hits WHERE bundle_id = ?1",
                [bid],
                |r| r.get(0),
            )
            .unwrap(),
            c.query_row(
                "SELECT count(*) FROM bundle_cancellers WHERE bundle_id = ?1",
                [bid],
                |r| r.get(0),
            )
            .unwrap(),
        )
    };

    for bid in ["b1", "keep", "tb-unused", "tb-shared", "tb-other", "ghost"] {
        seed_rows(&c, bid);
    }

    // Updating an existing bundle keeps its guardrail rows.
    ok(
        &mut c,
        EntityKind::Bundle,
        Op::Update(
            "b1".into(),
            json!({"id": "b1", "name": "b1 renamed", "purpose": "block", "feeds": [{"feed": "f1"}]}),
        ),
    );
    assert_eq!(row_counts(&c, "b1"), (2, 1));

    // Deleting a bundle clears both tables for it without affecting other bundles.
    ok(&mut c, EntityKind::Bundle, Op::Delete("b1".into()));
    assert_eq!(row_counts(&c, "b1"), (0, 0));
    assert_eq!(row_counts(&c, "keep"), (2, 1));

    // Creating a bundle with leftover rows under its id starts clean.
    ok(
        &mut c,
        EntityKind::Bundle,
        Op::Create(json!({"id": "ghost", "name": "Ghost", "purpose": "block", "feeds": [{"feed": "f1"}]})),
    );
    assert_eq!(row_counts(&c, "ghost"), (0, 0));
    assert_eq!(row_counts(&c, "keep"), (2, 1));

    // A failed profile update leaves generated trial bundles and their guardrail rows intact.
    let err = run(
        &mut c,
        EntityKind::Profile,
        Op::Update(
            "kids".into(),
            json!({"id": "kids", "name": "Kids", "block": ["missing"], "trial_bundles": []}),
        ),
        SaveOpts::default(),
    )
    .unwrap_err();
    assert!(matches!(err, CoreError::Validation(_)), "{err}");
    assert_eq!(row_counts(&c, "tb-unused"), (2, 1));
    assert_eq!(row_counts(&c, "tb-shared"), (2, 1));

    // Dropping generated trial bundles on profile update clears rows for retired ones only.
    ok(
        &mut c,
        EntityKind::Profile,
        Op::Update(
            "kids".into(),
            json!({"id": "kids", "name": "Kids", "trial_bundles": []}),
        ),
    );
    assert_eq!(row_counts(&c, "tb-unused"), (0, 0));
    assert_eq!(row_counts(&c, "tb-shared"), (2, 1));
    assert_eq!(row_counts(&c, "tb-other"), (2, 1));

    // Deleting the owning profile clears rows for its unused trial bundle and keeps shared ones.
    ok(&mut c, EntityKind::Profile, Op::Delete("other".into()));
    assert_eq!(row_counts(&c, "tb-other"), (0, 0));
    assert_eq!(row_counts(&c, "tb-shared"), (2, 1));
    assert_eq!(row_counts(&c, "keep"), (2, 1));
}

/// A check of the old source that the end of core cut off doesn't hold the new source's first check back
/// after a restart.
#[test]
fn a_new_source_forgets_when_the_old_ones_check_began() {
    let (_dir, mut c) = db();
    let provider = |url: &str| json!({"id": "p", "name": "p", "module": "http", "config": {"url": url}});
    let kind = EntityKind::FeedProvider;
    ok(&mut c, kind, Op::Create(provider("https://lists.example/a")));
    c.execute(
        "UPDATE feed_provider_state SET check_started_at = '2026-01-01T00:00:00Z' WHERE provider_id = 'p'",
        [],
    )
    .unwrap();
    let cut_off = |c: &Connection| {
        crate::feeds::store::load_provider_state(c, "p")
            .unwrap()
            .cut_off()
    };
    assert!(cut_off(&c).is_some());
    ok(
        &mut c,
        kind,
        Op::Update("p".into(), provider("https://lists.example/b")),
    );
    assert_eq!(cut_off(&c), None);
}
