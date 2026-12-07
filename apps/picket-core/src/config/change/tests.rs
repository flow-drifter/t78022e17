//! Each kind's change, without core: its typed handling on an in-memory model, and what its
//! storage sets off in an in-memory core.db.

use rusqlite::Connection;
use serde_json::{Value, json};

use super::*;
use crate::config::model::{BundleDef, BundleFeed, FeedDef, FeedProviderDef};

fn cx(path_id: Option<&str>) -> Decode {
    Decode {
        path_id: path_id.map(Into::into),
        opts: SaveOpts::default(),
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
    system::ensure(&tx, dir.path()).unwrap();
    tx.commit().unwrap();
    (dir, c)
}

fn run(c: &mut Connection, kind: EntityKind, op: Op, opts: SaveOpts) -> CoreResult<Outcome> {
    let tx = c.transaction().unwrap();
    let out = apply_with(&tx, kind, op, &Actor::cli(), opts)?;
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
    assert!(id.starts_with("e-"), "{id}");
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
fn clients_keep_their_place_and_new_ones_go_last() {
    let mut m = Model::default();
    for n in ["a", "b"] {
        saved::<client::Client>(&mut m, json!({"name": n, "macs": ["AA-BB-CC-DD-EE-FF"]}), None).unwrap();
    }
    assert_eq!(m.clients[1].position, Some(1));
    assert_eq!(m.clients[0].macs, ["aa:bb:cc:dd:ee:ff"]);
    saved::<client::Client>(&mut m, json!({"name": "a"}), Some("a")).unwrap();
    let names: Vec<_> = m.clients.iter().map(|c| (c.name.as_str(), c.position)).collect();
    assert_eq!(names, [("a", Some(0)), ("b", Some(1))]);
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
    // A built-in network: forbidden, whether or not the model holds it.
    let e = check_delete::<network::Network>(&m, "private").unwrap_err();
    assert!(matches!(e, CoreError::Forbidden(_)), "{e}");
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
            proxy: Some("relay".into()),
            ..FeedProviderDef::default()
        },
    );
    let e = check_delete::<proxy::Proxy>(&m, "relay").unwrap_err();
    assert!(
        matches!(e, CoreError::Conflict(ref s) if s.contains("feed providers p")),
        "{e}"
    );
    // A system feed provider is refused as one before its feeds are counted.
    m.feed_providers.get_mut("p").unwrap().system = true;
    m.feeds.insert(
        "f".into(),
        FeedDef {
            id: "f".into(),
            provider: Some("p".into()),
            ..FeedDef::default()
        },
    );
    let e = check_delete::<feed_provider::FeedProvider>(&m, "p").unwrap_err();
    assert!(matches!(e, CoreError::Forbidden(_)), "{e}");
    m.feed_providers.get_mut("p").unwrap().system = false;
    let e = check_delete::<feed_provider::FeedProvider>(&m, "p").unwrap_err();
    assert!(
        matches!(e, CoreError::Conflict(ref s) if s.contains("still has feeds (f)")),
        "{e}"
    );
}

#[test]
fn only_a_save_that_asks_clears_cached_verdicts() {
    let (_dir, mut c) = db();
    let body = json!({"id": "lp", "name": "lp", "module": "http_json",
        "config": {"url": "https://x/{domain}", "verdict": {"pointer": "/risk", "block_if": ">= 7"}}});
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

#[test]
fn build_delta_matches_full_scan_and_avoids_unrelated_spec_work() {
    use crate::config::model::{BundleDef, BundleFeed, BundlePurpose, Category, FeedDef, Tier};
    use crate::edges::effects::builds_with_definitions;

    let (_dir, mut c) = db();
    // Seed a 256-feed x 256-bundle model directly (matching the verified cost benchmark shape).
    {
        let tx = c.transaction().unwrap();
        for i in 0..256 {
            let feed = FeedDef {
                id: format!("f{i:03}"),
                name: format!("Feed {i}"),
                provider: None,
                file: None,
                category: Category::Privacy,
                ..Default::default()
            };
            crate::config::store::write_feed(&tx, &feed).unwrap();
        }
        let all_feeds: Vec<BundleFeed> = (0..256)
            .map(|i| BundleFeed {
                feed: format!("f{i:03}"),
                rule_types: None,
                tier: None,
            })
            .collect();
        for i in 0..256 {
            let bundle = BundleDef {
                id: format!("b{i:03}"),
                name: format!("Bundle {i}"),
                purpose: BundlePurpose::Block,
                feeds: all_feeds.clone(),
                ..Default::default()
            };
            crate::config::store::write_bundle(&tx, &bundle).unwrap();
        }
        tx.commit().unwrap();
    }

    let check_apply = |c: &mut Connection, kind: EntityKind, op: Op, preview: bool| {
        let before = crate::config::store::load_model(c).unwrap();
        let t0 = std::time::Instant::now();
        let tx = c.transaction().unwrap();
        let out = if preview {
            super::apply_preview(
                &tx,
                kind,
                op,
                &Actor::ui(None),
                SaveOpts::default(),
                &Default::default(),
            )
            .unwrap()
        } else {
            super::apply_selected(
                &tx,
                kind,
                op,
                &Actor::ui(None),
                SaveOpts::default(),
                &Default::default(),
            )
            .unwrap()
        };
        let elapsed = t0.elapsed();
        let after = crate::config::store::load_model(&tx).unwrap();
        if preview {
            // Previews must not write bundle_builds rows before rollback.
            assert!(out.build_revisions.is_empty());
            tx.rollback().unwrap();
        } else {
            tx.commit().unwrap();
        }
        let expected = builds_with_definitions(&before, &after);
        let delta = out.build_delta.as_ref().expect("build_delta populated");
        assert_eq!(delta.builds, expected.0, "builds diverged for {kind:?}");
        assert_eq!(
            delta.build_definitions, expected.1,
            "build_definitions diverged for {kind:?}"
        );
        (out, elapsed)
    };

    // 1. Unrelated save (Client): zero builds, zero bundle_builds rows stamped.
    let (client_out, t_client) = check_apply(
        &mut c,
        EntityKind::Client,
        Op::Create(json!({"name": "laptop", "source_ips": ["192.0.2.10"]})),
        false,
    );
    assert!(client_out.build_delta.as_ref().unwrap().builds.is_empty());
    assert!(client_out.build_revisions.is_empty());
    let rows_after_client: i64 = c
        .query_row("SELECT COUNT(*) FROM bundle_builds", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rows_after_client, 0);

    // 2. Bundle name-only edit: zero builds, zero bundle_builds rows stamped.
    let b0 = crate::config::store::load_model(&c).unwrap().bundles["b000"].clone();
    let mut b0_renamed = b0.clone();
    b0_renamed.name = "Bundle 0 renamed".into();
    let (rename_out, t_rename) = check_apply(
        &mut c,
        EntityKind::Bundle,
        Op::Update("b000".into(), serde_json::to_value(&b0_renamed).unwrap()),
        false,
    );
    assert!(rename_out.build_delta.as_ref().unwrap().builds.is_empty());
    assert!(rename_out.build_revisions.is_empty());

    // 3. Preview of single-bundle spec edit: computes exact delta without stamping bundle_builds.
    let mut b0_cold = b0_renamed.clone();
    b0_cold.feeds[0].tier = Some(Tier::Cold);
    let (preview_out, t_preview) = check_apply(
        &mut c,
        EntityKind::Bundle,
        Op::Update("b000".into(), serde_json::to_value(&b0_cold).unwrap()),
        true,
    );
    assert_eq!(preview_out.build_delta.as_ref().unwrap().builds, vec!["b000"]);
    let rows_after_preview: i64 = c
        .query_row("SELECT COUNT(*) FROM bundle_builds", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rows_after_preview, 0);

    // 4. Real single-bundle spec edit: stamps ONLY `b000` with incarnation-based revision.
    let (spec_out, t_spec) = check_apply(
        &mut c,
        EntityKind::Bundle,
        Op::Update("b000".into(), serde_json::to_value(&b0_cold).unwrap()),
        false,
    );
    assert_eq!(spec_out.build_delta.as_ref().unwrap().builds, vec!["b000"]);
    assert_eq!(spec_out.build_revisions.len(), 1);
    assert!(spec_out.build_revisions.contains_key("b000"));

    // 5. Feed metadata edit (category Privacy -> Security changes effective_safety_check_against):
    //    delta identifies all 256 referencing bundles and matches full scan exactly.
    let f0 = crate::config::store::load_model(&c).unwrap().feeds["f000"].clone();
    let mut f0_sec = f0.clone();
    f0_sec.category = Category::Security;
    let (feed_meta_out, t_feed_meta) = check_apply(
        &mut c,
        EntityKind::Feed,
        Op::Update("f000".into(), serde_json::to_value(&f0_sec).unwrap()),
        false,
    );
    assert_eq!(feed_meta_out.build_delta.as_ref().unwrap().builds.len(), 256);
    assert_eq!(feed_meta_out.build_revisions.len(), 256);

    // 6. Feed name-only edit (no metadata change): zero builds!
    let mut f0_renamed = f0_sec.clone();
    f0_renamed.name = "Feed 0 renamed".into();
    let (feed_name_out, t_feed_name) = check_apply(
        &mut c,
        EntityKind::Feed,
        Op::Update("f000".into(), serde_json::to_value(&f0_renamed).unwrap()),
        false,
    );
    assert!(feed_name_out.build_delta.as_ref().unwrap().builds.is_empty());
    assert!(feed_name_out.build_revisions.is_empty());

    // 7. Feed delete cascade: rewrites bundles and matches full scan exactly.
    let (feed_del_out, t_feed_del) = check_apply(&mut c, EntityKind::Feed, Op::Delete("f001".into()), false);
    assert_eq!(feed_del_out.build_delta.as_ref().unwrap().builds.len(), 256);
    assert_eq!(feed_del_out.build_revisions.len(), 256);

    eprintln!(
        "256x256 timings: client={t_client:?} bundle_rename={t_rename:?} preview_1bundle={t_preview:?} save_1bundle={t_spec:?} feed_rename={t_feed_name:?} feed_meta_256={t_feed_meta:?} feed_del_256={t_feed_del:?}"
    );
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
        Op::Create(json!({"id": "kids", "name": "Kids", "ttl": {"max": 60}, "firewall": {}})),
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
        view.provenance["firewall.grace_s"].source,
        crate::config::layers::Source::Default
    );
    // A rename that sends `firewall: {}` again leaves the firewall inherited.
    ok(
        &mut c,
        EntityKind::Profile,
        Op::Update(
            "kids".into(),
            json!({"name": "Kids two", "firewall": {}, "ttl": {"min": 0, "max": 60}}),
        ),
    );
    let m = crate::config::store::load_model(&c).unwrap();
    assert!(
        m.profiles["kids"]
            .stored
            .as_ref()
            .unwrap()
            .get("firewall")
            .is_none()
    );

    let created = ok(
        &mut c,
        EntityKind::Edge,
        Op::Create(json!({"name": "e1", "key": key, "platform": "debian", "logging": {"retention_h": 5}})),
    );
    let e1 = created.id.clone();
    // Core's retention, whatever the body said: 48 h here.
    let tx = c.transaction().unwrap();
    crate::config::store::apply_settings(
        &tx,
        &json!({"retention": {"query_logs": "2d"}}),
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
    assert_eq!(view.effective["overlay_budget_mib"], 4);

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
        crate::config::store::refresh_effective(&tx, &Default::default()).unwrap();
        tx.commit().unwrap();
        c.query_row("SELECT count(*) FROM row_writes", [], |r| r.get::<_, i64>(0))
            .unwrap()
    };
    refresh(&mut c);
    assert_eq!(refresh(&mut c), 0, "a start with nothing new writes no row");

    // A row with no recorded intent adopts what its JSON holds, an explicit false included.
    c.execute(
        "UPDATE edges SET intent_json = NULL,
            settings_json = json_set(settings_json, '$.logging.query_waterfall', json('false'))",
        [],
    )
    .unwrap();
    c.execute("UPDATE profiles SET intent_json = NULL WHERE id = 'kids'", [])
        .unwrap();
    let m = crate::config::store::load_model(&c).unwrap();
    let stored = m.edges[&e1].stored.clone().unwrap();
    assert_eq!(stored["logging"]["query_waterfall"], json!(false), "{stored}");
    assert!(crate::config::layers::at(&stored, "logging.retention_h").is_none());
    assert_eq!(
        m.profiles["kids"].stored.as_ref().unwrap()["query_log"],
        json!("all")
    );
    assert!(refresh(&mut c) > 0, "the adopted intents are recorded");
    assert_eq!(refresh(&mut c), 0);
}

/// #71 review: an `intent_json` that isn't an object (JSON `null`, an array, a scalar, text that
/// doesn't parse) is unreadable, for profiles and edges alike: the entity keeps its last
/// definition, a start rewrites neither row, and a save of a whole intent repairs it. SQL NULL is
/// a row with no recorded intent, adopted from what it holds.
#[test]
fn a_profile_or_edge_intent_that_isn_t_an_object_keeps_the_last_definition() {
    let (_dir, mut c) = db();
    let key = format!("SHA256:{}A", "B".repeat(42));
    ok(
        &mut c,
        EntityKind::Profile,
        Op::Create(json!({"id": "kids", "name": "Kids", "query_log": "none"})),
    );
    let e1 = ok(
        &mut c,
        EntityKind::Edge,
        Op::Create(json!({"name": "e1", "key": key, "platform": "debian", "cache": {"size_mib": 32}})),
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
            picket_api::edge_config::QueryLog::None,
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
        crate::config::store::refresh_effective(&tx, &Default::default()).unwrap();
        tx.commit().unwrap();
        assert_eq!(rows(&c), before, "{raw}");
    }
    // A save of a whole intent repairs each.
    ok(
        &mut c,
        EntityKind::Profile,
        Op::Update(
            "kids".into(),
            json!({"id": "kids", "name": "Kids", "query_log": "none"}),
        ),
    );
    ok(
        &mut c,
        EntityKind::Edge,
        Op::Update(
            e1.clone(),
            json!({"name": "e1", "key": key, "platform": "debian", "cache": {"size_mib": 32}}),
        ),
    );
    let m = crate::config::store::load_model(&c).unwrap();
    assert_eq!(m.profiles["kids"].stored, Some(json!({"query_log": "none"})));
    assert_eq!(m.edges[&e1].stored, Some(json!({"cache": {"size_mib": 32}})));
    // SQL NULL: adopted from what the rows hold.
    c.execute("UPDATE profiles SET intent_json = NULL WHERE id = 'kids'", [])
        .unwrap();
    let m = crate::config::store::load_model(&c).unwrap();
    assert_eq!(
        m.profiles["kids"].stored.as_ref().unwrap()["query_log"],
        json!("none")
    );
}
