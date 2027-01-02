//! Verdict sets (core.md §7; bundles.md §4–§5; storage.md §4): publication read back by the
//! edge's reader, change numbers, retention and stale heads.

use super::*;

/// Loads a published verdict-set head with picket-bundle's reader from core's blob store.
fn load_set(c: &Core, head: &str) -> (picket_bundle::verdict::VerdictSet, picket_bundle::page::MemPages) {
    let read = |id: &str| std::fs::read(picket_core::blobs::path(c.dir.path(), id).unwrap()).unwrap();
    let head_bytes = read(head);
    let h = picket_bundle::verdict::VerdictHead::from_bytes(&head_bytes).unwrap();
    let pages = picket_bundle::page::MemPages {
        files: [(h.base.clone(), read(&h.base))].into_iter().collect(),
    };
    let deltas = |id: &str| Some(read(id));
    let set = picket_bundle::verdict::load_verdict_set(&head_bytes, &deltas, &pages).unwrap();
    (set, pages)
}

/// What core's live rows say each name's record is.
async fn expected(c: &Core, provider: &str) -> BTreeMap<String, Option<(String, i64)>> {
    let p = provider.to_string();
    c.state
        .db
        .read(move |db| {
            let mut st =
                db.prepare("SELECT name, verdict, obtained_at FROM lookup_verdicts WHERE provider_id = ?1")?;
            let v = st
                .query_map([&p], |r| {
                    let at: String = r.get(2)?;
                    let us = picket_api::time::parse(&at).unwrap().as_microsecond();
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<String>>(1)?.map(|v| (v, us)),
                    ))
                })?
                .collect::<rusqlite::Result<BTreeMap<_, _>>>()?;
            Ok::<_, anyhow::Error>(v)
        })
        .await
        .unwrap()
}

fn kind_text(k: VerdictKind) -> &'static str {
    match k {
        VerdictKind::Block => "block",
        VerdictKind::Clean => "clean",
        VerdictKind::Unknown => "unknown",
    }
}

fn assert_same(
    set: &picket_bundle::verdict::VerdictSet,
    pages: &picket_bundle::page::MemPages,
    want: &BTreeMap<String, Option<(String, i64)>>,
) {
    for (name, w) in want {
        let got: Option<VerdictRecord> = set.lookup(name, pages).unwrap();
        let got = got.map(|r| (kind_text(r.verdict).to_string(), r.obtained_at.as_microsecond()));
        assert_eq!(&got, w, "{name}");
    }
    assert_eq!(set.lookup("never.example", pages).unwrap(), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verdict_publication_advances_past_unrepresentable_stored_names() {
    use picket_core::lookups::{store, verdict_sets};

    let s = Setup::new(
        http_json(json!({"cache": {"clean_ttl_s": 86400}})),
        json!({"id":"kids", "name":"Kids","lookup_providers":[{"provider":"q9","timing":"before_answer"}]}),
        by_name(),
    )
    .await;
    wait_for("first base", 20, || async {
        q::<i64>(&s.c, "SELECT count(*) FROM verdict_set_state").await == 1
    })
    .await;
    // Drain any duplicate base job queued during setup before driving publish_delta directly.
    common::settled(&s.c).await;

    // A root Block belongs in the log even though its name cannot enter the verdict cache.
    s.post(vec![s.late("q9", "", "block", &now_ts())]).await;
    assert_eq!(
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM lookup_blocks WHERE provider_id = 'q9' AND name = ''"
        )
        .await,
        1
    );
    assert_eq!(
        q::<i64>(&s.c, "SELECT count(*) FROM lookup_verdicts WHERE name = ''").await,
        0
    );
    stop_workers(&s.c).await;
    let generation = s.generation("q9");
    let newest = s.c.state.db.write(move |db| {
        let tx = db.transaction()?;
        let mut last = 0;
        for name in ["listed.example".to_owned(), String::new(), "x".repeat(picket_bundle::verdict::MAX_NAME+1)] {
            last = store::next_seq(&tx, "q9")?;
            tx.execute("INSERT INTO lookup_verdicts(provider_id,name,verdict,obtained_at,generation,source,changed_seq)
                        VALUES ('q9',?1,'block',?2,?3,'core',?4)",
                       rusqlite::params![name, now_ts(), generation, last])?;
        }
        tx.commit()?;
        Ok::<_, anyhow::Error>(last)
    }).await.unwrap();
    verdict_sets::publish_delta(&s.c.state, "q9").await.unwrap();
    let verify = |id: &str| {
        let (set, pages) = load_set(&s.c, id);
        assert!(set.lookup("listed.example", &pages).unwrap().is_some());
        assert!(set.lookup("", &pages).unwrap().is_none());
        assert!(
            set.lookup(&"x".repeat(picket_bundle::verdict::MAX_NAME + 1), &pages)
                .unwrap()
                .is_none()
        );
        set.seq()
    };
    assert_eq!(
        verify(&q::<String>(&s.c, "SELECT head_id FROM verdict_set_state").await),
        1
    );
    assert_eq!(
        q::<i64>(&s.c, "SELECT published_seq FROM verdict_set_state").await,
        newest
    );
    let set_reason = |reason: &'static str| {
        s.c.state.db.write(move |db| {
            let tx = db.transaction()?;
            let seq = store::next_seq(&tx, "q9")?;
            assert_eq!(
                tx.execute(
                    "UPDATE lookup_verdicts SET reason = ?1, changed_seq = ?2
                    WHERE provider_id = 'q9' AND name = 'listed.example'",
                    rusqlite::params![reason, seq]
                )?,
                1
            );
            tx.commit()?;
            Ok::<_, anyhow::Error>(seq)
        })
    };
    // An overlay-only update must still publish a readable head after the loss of either file.
    for (column, corrupt) in [("base_id", false), ("index_id", false), ("index_id", true)] {
        set_reason("in the overlay").await.unwrap();
        verdict_sets::publish_delta(&s.c.state, "q9").await.unwrap();
        assert!(verify(&q::<String>(&s.c, "SELECT head_id FROM verdict_set_state").await) > 0);
        let blob: String = q(
            &s.c,
            &format!("SELECT {column} FROM verdict_set_state WHERE provider_id = 'q9'"),
        )
        .await;
        let path = picket_core::blobs::path(s.c.dir.path(), &blob).unwrap();
        if corrupt {
            let mut bytes = tokio::fs::read(&path).await.unwrap();
            bytes[0] ^= 1;
            tokio::fs::write(path, bytes).await.unwrap();
        } else {
            tokio::fs::remove_file(path).await.unwrap();
        }
        let updated = set_reason("updated").await.unwrap();
        verdict_sets::publish_delta(&s.c.state, "q9").await.unwrap();
        assert_eq!(
            q::<i64>(&s.c, "SELECT published_seq FROM verdict_set_state").await,
            updated
        );
        assert_eq!(
            verify(&q::<String>(&s.c, "SELECT head_id FROM verdict_set_state").await),
            0
        );
    }

    // A damaged current-format reference must never silently drop preceding deltas.
    set_reason("new delta").await.unwrap();
    verdict_sets::publish_delta(&s.c.state, "q9").await.unwrap();
    assert!(verify(&q::<String>(&s.c, "SELECT head_id FROM verdict_set_state").await) > 0);
    s.c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE verdict_set_state SET deltas_json = '[]' WHERE provider_id = 'q9'",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let updated = set_reason("recover chain").await.unwrap();
    verdict_sets::publish_delta(&s.c.state, "q9").await.unwrap();
    assert_eq!(
        q::<i64>(&s.c, "SELECT published_seq FROM verdict_set_state").await,
        updated
    );
    assert_eq!(
        verify(&q::<String>(&s.c, "SELECT head_id FROM verdict_set_state").await),
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verdict_delta_at_the_wire_reader_limit_replays_and_one_byte_over_rebuilds() {
    use picket_core::lookups::verdict_sets;

    let s = Setup::new(
        http_json(json!({})),
        json!({"id":"kids", "name":"Kids","lookup_providers":[{"provider":"q9","timing":"before_answer"}]}),
        by_name(),
    )
    .await;
    let state = &s.c.state;
    let mut edge = state.config.model().await.unwrap().edges[&s.edge.id].clone();
    edge.settings.overlay_budget_mib = 128;
    state
        .config
        .apply(
            EntityKind::Edge,
            Op::Update(s.edge.id.clone(), serde_json::to_value(edge).unwrap()),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
    common::settled(&s.c).await;
    wait_for("first verdict base and larger overlay budget", 20, || async {
        q::<i64>(&s.c, "SELECT count(*) FROM verdict_set_state").await == 1
            && state.lookups.model().edges[&s.edge.id]
                .settings
                .overlay_budget_mib
                == 128
    })
    .await;

    const ROWS: usize = 50_000;
    let generation = s.generation("q9");
    let second = Timestamp::now().as_second() - 2;
    let at = Timestamp::from_second(second).unwrap();
    let reason = "r".repeat(510);
    let record = VerdictRecord {
        verdict: VerdictKind::Block,
        obtained_at: at,
        score: None,
        reason: Some(reason.clone()),
    };
    // Measure a real binary header and a row with a two-byte tail length. All rows
    // keep that varint width as their padding changes.
    let raw_len =
        |data: &[u8]| std::io::copy(&mut flate2::read::GzDecoder::new(data), &mut std::io::sink()).unwrap();
    let sample_len = |changes: &[picket_bundle::verdict::VerdictChange]| {
        let (blob, _) = picket_bundle::verdict::write_delta(
            "q9",
            &generation,
            &"0".repeat(64),
            1,
            picket_bundle::SetChecksum::ZERO,
            changes,
            &now_ts(),
        )
        .unwrap();
        raw_len(&blob.bytes)
    };
    let header = sample_len(&[]);
    let sample_padding = 128;
    let row = sample_len(&[picket_bundle::verdict::VerdictChange {
        name: format!("00000{}", "x".repeat(sample_padding)),
        old: None,
        new: Some(record),
    }]) - header;
    let mut shared = 0u64;
    let mut previous = String::new();
    for i in 0..ROWS {
        let digits = format!("{i:05}");
        shared += digits
            .bytes()
            .zip(previous.bytes())
            .take_while(|(a, b)| a == b)
            .count() as u64;
        previous = digits;
    }
    let limit = picket_bundle::delta::MAX_DELTA_BYTES;
    let padding = usize::try_from(limit - (header + row * ROWS as u64 - shared)).unwrap();
    let tail = "x".repeat(sample_padding + padding / ROWS);
    let name = move |i: usize| {
        let extra = if i < padding % ROWS { "x" } else { "" };
        format!("{i:05}{tail}{extra}")
    };
    let last = name(ROWS - 1);
    state.db.write(move |db| {
        let tx = db.transaction()?;
        let at = ts_at(at);
        {
            let mut insert = tx.prepare("INSERT INTO lookup_verdicts(provider_id,name,verdict,reason,obtained_at,generation,source,changed_seq)
                VALUES ('q9',?1,'block',?2,?3,?4,'core',?5)")?;
            for i in 0..ROWS {
                insert.execute(rusqlite::params![name(i), reason, at, generation, i + 1])?;
            }
        }
        tx.commit()?;
        Ok::<_, anyhow::Error>(())
    }).await.unwrap();

    verdict_sets::publish_delta(state, "q9").await.unwrap();
    let head_id = q::<String>(&s.c, "SELECT head_id FROM verdict_set_state").await;
    let read = |id: &str| std::fs::read(picket_core::blobs::path(s.c.dir.path(), id).unwrap()).unwrap();
    let head = picket_bundle::verdict::VerdictHead::from_bytes(&read(&head_id)).unwrap();
    assert_eq!(head.deltas.len(), 1, "exactly 64 MiB still publishes a delta");
    assert_eq!(head.deltas[0].raw, limit);
    assert_eq!(raw_len(&read(&head.deltas[0].blake3)), limit);
    {
        let (set, pages) = load_set(&s.c, &head_id);
        assert_eq!(set.lookup(&last, &pages).unwrap().unwrap().obtained_at, at);
    }

    // Every row changes, with an equally wide timestamp. Only the last reason grows,
    // so this batch would serialize to exactly MAX_DELTA_BYTES + 1.
    let later = Timestamp::from_second(second + 1).unwrap();
    let last_name = last.clone();
    state
        .db
        .write(move |db| {
            db.execute(
                "UPDATE lookup_verdicts SET changed_seq = changed_seq + ?1, obtained_at = ?2,
                    reason = CASE WHEN name = ?3 THEN reason || 'x' ELSE reason END WHERE provider_id = 'q9'",
                rusqlite::params![ROWS, ts_at(later), last_name],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    verdict_sets::publish_delta(state, "q9").await.unwrap();
    let head_id = q::<String>(&s.c, "SELECT head_id FROM verdict_set_state").await;
    let (set, pages) = load_set(&s.c, &head_id);
    assert_eq!(set.seq(), 0, "one byte over the limit publishes a fresh base");
    let updated = set.lookup(&last, &pages).unwrap().unwrap();
    assert_eq!(updated.obtained_at, later);
    assert!(updated.reason.unwrap().ends_with('x'));
    assert_eq!(
        q::<i64>(&s.c, "SELECT published_seq FROM verdict_set_state").await,
        (2 * ROWS) as i64
    );
}

/// Verdict sets (core.md §7; bundles.md §4–§5): core writes a base and deltas that picket-bundle's
/// reader (the edge's) reads back with identical lookups; the edge's config object names the
/// head; the head and blobs are served on the edge port; a Block publishes a delta at once; a
/// tombstone deletes the name; a flush starts a new generation with a new base and the old head
/// is no longer named.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verdict_sets_round_trip_through_the_edge_reader() {
    let s = Setup::new(
        http_json(json!({"cache": {"clean_ttl_s": 86400}})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]}),
        by_name(),
    )
    .await;
    // The first base (empty) comes on its own: the provider is attached `before_answer`.
    wait_for("the first base", 20, || async {
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM verdict_set_state WHERE provider_id = 'q9'",
        )
        .await
            == 1
    })
    .await;
    common::settled(&s.c).await;
    let first: String = q(&s.c, "SELECT head_id FROM verdict_set_state").await;
    // Verdicts from the log: Blocks and Cleans.
    let long_name = "a".repeat(picket_bundle::verdict::MAX_NAME);
    let reason = "r".repeat(picket_bundle::verdict::MAX_REASON);
    let _collision = picket_bundle::hash::testkit::force(
        picket_bundle::hash::verdict_hash_seed("q9", &s.generation("q9")),
        &[
            b"bad0.example.org",
            b"bad100.example.org",
            b"never.example",
            long_name.as_bytes(),
        ],
        picket_bundle::KeyHash(7),
    );
    // Ingest caps reasons at 256 bytes. Seed the publisher's input directly to exercise
    // the verdict wire limit (512 bytes) in both delta replay and base compaction.
    let (name, wire_reason, generation) = (long_name.clone(), reason.clone(), s.generation("q9"));
    s.c.state.db.write(move |db| {
        let tx = db.transaction()?;
        let seq = picket_core::lookups::store::next_seq(&tx, "q9")?;
        tx.execute("INSERT INTO lookup_verdicts(provider_id,name,verdict,reason,obtained_at,generation,source,changed_seq)
                    VALUES ('q9', ?1, 'block', ?2, ?3, ?4, 'core', ?5)",
            rusqlite::params![name, wire_reason, now_ts(), generation, seq])?;
        tx.commit()?;
        Ok::<_, anyhow::Error>(())
    }).await.unwrap();
    let mut lines = Vec::new();
    for i in 0..40 {
        let v = if i % 4 == 0 { "block" } else { "clean" };
        let name = format!("{}{i}.example.org", if v == "block" { "bad" } else { "ok" });
        lines.push(s.late("q9", &name, v, &now_ts()));
    }
    s.post(lines).await;
    // A Block publishes a delta at once.
    wait_for("a delta", 20, || async {
        q::<i64>(&s.c, "SELECT seq FROM verdict_set_state").await >= 1
            && q::<i64>(&s.c, "SELECT published_seq FROM verdict_set_state").await
                >= q::<i64>(&s.c, "SELECT max(changed_seq) FROM lookup_verdicts").await
    })
    .await;
    let head: String = q(&s.c, "SELECT head_id FROM verdict_set_state").await;
    assert_ne!(head, first);
    let (set, pages) = load_set(&s.c, &head);
    assert_same(&set, &pages, &expected(&s.c, "q9").await);
    assert_eq!(
        set.lookup(&long_name, &pages).unwrap().unwrap().reason.as_deref(),
        Some(reason.as_str())
    );
    // A later Clean with TTL 0 leaves a tombstone: the delta deletes the name.
    let mut p = s.c.state.config.model().await.unwrap().lookup_providers["q9"].clone();
    p.settings.cache.unknown_ttl_s = 0;
    s.c.state
        .config
        .apply(
            EntityKind::LookupProvider,
            Op::Update("q9".into(), serde_json::to_value(&p).unwrap()),
            Actor::cli(),
            Some(false),
        )
        .await
        .unwrap();
    wait_for("the TTL edit", 10, || async {
        s.c.state.lookups.model().lookup_providers["q9"]
            .settings
            .cache
            .unknown_ttl_s
            == 0
    })
    .await;
    s.post(vec![s.late("q9", "bad0.example.org", "unknown", &now_ts())])
        .await;
    s.post(vec![s.late("q9", "bad100.example.org", "block", &now_ts())])
        .await;
    wait_for("the second delta", 20, || async {
        q::<i64>(&s.c, "SELECT seq FROM verdict_set_state").await >= 2
            && q::<i64>(&s.c, "SELECT published_seq FROM verdict_set_state").await
                >= q::<i64>(&s.c, "SELECT max(changed_seq) FROM lookup_verdicts").await
    })
    .await;
    let head2: String = q(&s.c, "SELECT head_id FROM verdict_set_state").await;
    let (set2, pages2) = load_set(&s.c, &head2);
    let want = expected(&s.c, "q9").await;
    assert_eq!(want["bad0.example.org"], None, "a tombstone");
    assert_same(&set2, &pages2, &want);
    // The edge's config names the head; the head and its blobs are served to edges.
    wait_for("the config naming the head", 10, || async {
        let (_, _, cfg) = s.edge.config(None).await;
        cfg["verdict_sets"]["q9"] == json!(head2)
    })
    .await;
    let r = s
        .edge
        .get(&format!("/objects/verdict-sets/q9/heads/{head2}.json"))
        .await;
    assert_eq!(r.status(), 200);
    let h = picket_bundle::verdict::VerdictHead::from_bytes(&r.bytes().await.unwrap()).unwrap();
    assert!(h.seq > set.seq(), "the second batch must extend the delta chain");
    for d in &h.deltas {
        assert_eq!(
            s.edge.get(&format!("/objects/blobs/{}", d.blake3)).await.status(),
            200
        );
    }
    // Compact the delta chain into pages and recheck the extreme and colliding names.
    picket_core::lookups::verdict_sets::rebuild_base(&s.c.state, "q9")
        .await
        .unwrap();
    let compacted: String = q(&s.c, "SELECT head_id FROM verdict_set_state").await;
    let (base, pages) = load_set(&s.c, &compacted);
    assert_eq!(base.seq(), 0);
    assert_same(&base, &pages, &want);
    assert_eq!(
        base.lookup(&long_name, &pages)
            .unwrap()
            .unwrap()
            .reason
            .as_deref(),
        Some(reason.as_str())
    );
    // A flush: a new generation, a new base, the old head no longer named.
    let r = common::bundles::ui(&s.c, Method::POST, "/lookup-providers/q9/flush")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let body: Value = r.json().await.unwrap();
    let g = body["cache_generation"].as_str().unwrap().to_string();
    assert_eq!(
        q::<i64>(&s.c, "SELECT count(*) FROM lookup_verdicts").await,
        0,
        "verdicts and tombstones go"
    );
    wait_for(
        "the edge to serve the flushed generation's current head",
        20,
        || async {
            let (_, _, cfg) = s.edge.config(None).await;
            if cfg["lookup_providers"]["q9"]["cache_generation"] != g {
                return false;
            }
            let current: String = q(
                &s.c,
                "SELECT head_id FROM verdict_set_state WHERE provider_id = 'q9'",
            )
            .await;
            if cfg["verdict_sets"]["q9"] != current {
                return false;
            }
            let (set, pages) = load_set(&s.c, &current);
            assert_eq!(*set.generation, *g);
            assert_eq!(set.seq(), 0);
            assert_eq!(set.lookup("bad4.example.org", &pages).unwrap(), None);
            true
        },
    )
    .await;

    // The background publisher may produce intermediate heads. Every observed old head
    // must be retained and superseded, and only the provider's current head can be live.
    let (current, mut versions) =
        s.c.state
            .db
            .read(|db| {
                let tx = db.unchecked_transaction()?;
                let current: String = tx.query_row(
                    "SELECT head_id FROM verdict_set_state WHERE provider_id = 'q9'",
                    [],
                    |row| row.get(0),
                )?;
                let mut statement = tx.prepare(
                    "SELECT head_id, superseded_at IS NOT NULL FROM verdict_sets WHERE provider_id = 'q9'",
                )?;
                let rows =
                    statement.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, bool>(1)?)))?;
                Ok::<_, anyhow::Error>((current, rows.collect::<rusqlite::Result<BTreeMap<_, _>>>()?))
            })
            .await
            .unwrap();
    assert_eq!(
        versions.remove(&current),
        Some(false),
        "the current head must be live"
    );
    for old in [first, head, head2, compacted] {
        assert!(
            versions.contains_key(&old),
            "missing previously published head {old}"
        );
    }
    for (old, superseded) in versions {
        assert!(superseded, "previously published head {old} must be superseded");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verdict_set_publication_uses_the_core_clock() {
    use picket_core::clock::ManualTime;
    use picket_core::lookups::verdict_sets::rebuild_base;

    let time = ManualTime::starting_at("2001-04-05T06:07:08Z".parse().unwrap());
    let s = Setup::with_time(
        vec![http_json(json!({}))],
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]}),
        by_name(),
        Some(&time),
        true,
    )
    .await;
    // Each base is checked by the head the call returns: the planner may build bases of its own
    // meanwhile, so the provider's current head need not be the test's.
    let base = || async {
        match rebuild_base(&s.c.state, "q9").await.unwrap() {
            picket_core::lookups::verdict_sets::Published::Head(id) => id,
            other => panic!("no new head: {other:?}"),
        }
    };
    // The head's `issued_at`, its `verdict_sets` row's `published_at` and its blob's `created_at`.
    let c = &s.c;
    let stamps = |head: String| async move {
        let bytes = std::fs::read(picket_core::blobs::path(c.dir.path(), &head).unwrap()).unwrap();
        let issued = picket_bundle::verdict::VerdictHead::from_bytes(&bytes)
            .unwrap()
            .issued_at;
        let (published, created) = c
            .state
            .db
            .read(move |db| {
                Ok::<_, anyhow::Error>(db.query_row(
                    "SELECT v.published_at, b.created_at FROM verdict_sets v JOIN blobs b ON b.blake3 = v.head_id
                     WHERE v.provider_id = 'q9' AND v.head_id = ?1",
                    [head],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
                )?)
            })
            .await
            .unwrap();
        [issued, published, created]
    };
    let first = base().await;
    let at = ts_at(time.now());
    assert_eq!(stamps(first.clone()).await, [at.clone(), at.clone(), at]);
    time.step_wall(jiff::SignedDuration::from_mins(5));
    let next = base().await;
    assert_ne!(first, next);
    let at = ts_at(time.now());
    assert_eq!(stamps(next).await, [at.clone(), at.clone(), at]);
}

/// A base built while the clock ran ahead is built again once it is corrected, not a month after the date
/// it got.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_base_dated_ahead_is_built_again() {
    use picket_core::lookups::verdict_sets::{plan, rebuild_base};
    let time = picket_core::clock::ManualTime::starting_at("2001-04-05T06:07:08Z".parse().unwrap());
    let s = Setup::with_time(
        vec![http_json(json!({}))],
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]}),
        by_name(),
        Some(&time),
        true,
    )
    .await;
    // No build from the start is left to date it.
    rebuild_base(&s.c.state, "q9").await.unwrap();
    common::settled(&s.c).await;
    time.step_wall(jiff::SignedDuration::from_hours(24 * 365));
    rebuild_base(&s.c.state, "q9").await.unwrap();
    let base_at = || q::<String>(&s.c, "SELECT base_at FROM verdict_set_state");
    assert!(base_at().await.starts_with("2002-"));
    time.step_wall(jiff::SignedDuration::from_hours(-24 * 365));
    steady(&s.c, &time);
    plan(&s.c.state).await.unwrap();
    wait_for("a base dated now", 20, || async {
        base_at().await.starts_with("2001-")
    })
    .await;
}

/// A base whose version can't be committed leaves no file without a row: retention collects it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_base_that_is_not_published_leaves_no_file_without_a_row() {
    use picket_core::lookups::verdict_sets::rebuild_base;
    let time = picket_core::clock::ManualTime::starting_at("2001-04-05T06:07:08Z".parse().unwrap());
    let s = Setup::with_time(
        vec![http_json(json!({}))],
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]}),
        by_name(),
        Some(&time),
        true,
    )
    .await;
    rebuild_base(&s.c.state, "q9").await.unwrap();
    common::settled(&s.c).await;
    // The next head has another time, so it is another blob.
    time.step_wall(jiff::SignedDuration::from_mins(5));
    let db = &s.c.state.db;
    let blobs = "SELECT count(*) FROM blobs WHERE kind = 'verdict_set'";
    let before: i64 = q(&s.c, blobs).await;
    let fails = "CREATE TRIGGER fails BEFORE INSERT ON verdict_sets BEGIN SELECT RAISE(ABORT, 'x'); END";
    db.write(move |db| Ok::<_, anyhow::Error>(db.execute_batch(fails)?))
        .await
        .unwrap();
    let base = rebuild_base(&s.c.state, "q9").await;
    assert!(base.is_err(), "{base:?}");
    assert!(q::<i64>(&s.c, blobs).await > before, "the new blobs have rows");
    let dir = s.c.dir.path().join("blobs");
    db.read(move |db| {
        for fan in std::fs::read_dir(dir)? {
            for f in std::fs::read_dir(fan?.path())? {
                let name = f?.file_name().to_string_lossy().into_owned();
                let id = name.strip_suffix(".gz").unwrap_or(&name);
                assert!(picket_core::blobs::info(db, id)?.is_some(), "{name} has no row");
            }
        }
        Ok::<_, anyhow::Error>(())
    })
    .await
    .unwrap();
}

/// Verdict-set retention (storage.md §4): versions out of use past the window go with their
/// blobs; the current head, pinned heads and their blobs stay; tombstones and expired verdicts go
/// after the log window, live ones stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_collects_old_versions_and_tombstones() {
    use picket_core::retention::RetentionHook as _;
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]}),
        by_name(),
    )
    .await;
    wait_for("the first base", 20, || async {
        q::<i64>(&s.c, "SELECT count(*) FROM verdict_set_state").await == 1
    })
    .await;
    common::settled(&s.c).await;
    s.post(vec![s.late("q9", "bad.a.example", "block", &now_ts())])
        .await;
    wait_for("a delta", 20, || async {
        q::<i64>(&s.c, "SELECT seq FROM verdict_set_state").await == 1
    })
    .await;
    let current: String = q(&s.c, "SELECT head_id FROM verdict_set_state").await;
    let edge_id = s.edge.id.clone();
    wait_for("the served config naming the current head", 10, || async {
        s.c.state
            .edges
            .publisher
            .current(&edge_id)
            .is_some_and(|p| p.manifest.verdict_sets.get("q9") == Some(&current))
    })
    .await;
    // Age every version and blob past the window.
    let old = ts_at(Timestamp::now() - jiff::SignedDuration::from_hours(24 * 10));
    let o2 = old.clone();
    s.c.state
        .db
        .write(move |db| {
            db.execute("UPDATE verdict_sets SET published_at = ?1, superseded_at = ?1, last_used_at = NULL", [&o2])?;
            db.execute("UPDATE blobs SET created_at = ?1 WHERE kind = 'verdict_set'", [&o2])?;
            // A tombstone and an expired Clean from 10 days ago, and a live Block.
            db.execute(
                "INSERT INTO lookup_verdicts(provider_id, name, verdict, obtained_at, generation, source)
                 SELECT 'q9', 'tomb.example', NULL, ?1, cache_generation, 'core' FROM lookup_providers WHERE id = 'q9'",
                [&o2],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let blobs_before: i64 = q(&s.c, "SELECT count(*) FROM blobs WHERE kind = 'verdict_set'").await;
    let hook = picket_core::lookups::verdict_sets::SetRetention::of(&s.c.state);
    while hook
        .step(&picket_core::retention::RetentionCx::of(&s.c.state))
        .await
        .unwrap()
        == picket_core::scheduler::Step::More
    {}
    let left: Vec<String> =
        s.c.state
            .db
            .read(|db| {
                let mut st = db.prepare("SELECT head_id FROM verdict_sets")?;
                let v = st
                    .query_map([], |r| r.get(0))?
                    .collect::<rusqlite::Result<Vec<String>>>()?;
                Ok::<_, anyhow::Error>(v)
            })
            .await
            .unwrap();
    assert_eq!(left, vec![current.clone()], "only the current head stays");
    let blobs_after: i64 = q(&s.c, "SELECT count(*) FROM blobs WHERE kind = 'verdict_set'").await;
    assert!(blobs_after < blobs_before, "{blobs_before} → {blobs_after}");
    // The current head's blobs are all still there.
    let (set, pages) = load_set(&s.c, &current);
    assert_eq!(
        set.lookup("bad.a.example", &pages).unwrap().unwrap().verdict,
        VerdictKind::Block
    );
    // Verdict retention: the tombstone goes, the live Block stays.
    let vr = picket_core::lookups::VerdictRetention::of(&s.c.state);
    while vr
        .step(&picket_core::retention::RetentionCx::of(&s.c.state))
        .await
        .unwrap()
        == picket_core::scheduler::Step::More
    {}
    assert_eq!(
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM lookup_verdicts WHERE name = 'tomb.example'"
        )
        .await,
        0
    );
    assert_eq!(
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM lookup_verdicts WHERE name = 'bad.a.example'"
        )
        .await,
        1
    );
}

/// L1 — core.md §7 Verdict sets; storage.md §4: a verdict set's change numbers never go back.
/// Retention sweeping the rows with the newest numbers (an expired verdict from a spool replay,
/// kept as a tombstone) leaves the next write a number past everything published, so a new
/// Block still reaches the set.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verdict_set_change_numbers_survive_retention() {
    use picket_core::retention::RetentionHook as _;
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]}),
        by_name(),
    )
    .await;
    wait_for("the first base", 20, || async {
        q::<i64>(&s.c, "SELECT count(*) FROM verdict_set_state").await == 1
    })
    .await;
    common::settled(&s.c).await;
    s.post(vec![s.late("q9", "bad.a.example", "block", &now_ts())])
        .await;
    wait_for("a delta", 20, || async {
        q::<i64>(&s.c, "SELECT seq FROM verdict_set_state").await == 1
    })
    .await;
    // A spooled Clean from 4 days ago: already expired, a tombstone with the newest number.
    let old = ts_at(Timestamp::now() - jiff::SignedDuration::from_hours(24 * 4));
    s.post(vec![s.late("q9", "ok.old.example", "clean", &old)]).await;
    picket_core::lookups::verdict_sets::publish_delta(&s.c.state, "q9")
        .await
        .unwrap();
    let published: i64 = q(&s.c, "SELECT published_seq FROM verdict_set_state").await;
    let vr = picket_core::lookups::VerdictRetention::of(&s.c.state);
    while vr
        .step(&picket_core::retention::RetentionCx::of(&s.c.state))
        .await
        .unwrap()
        == picket_core::scheduler::Step::More
    {}
    assert_eq!(
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM lookup_verdicts WHERE name = 'ok.old.example'"
        )
        .await,
        0,
        "the tombstone is swept"
    );
    s.post(vec![s.late("q9", "bad.b.example", "block", &now_ts())])
        .await;
    let seq_b: i64 = q(
        &s.c,
        "SELECT changed_seq FROM lookup_verdicts WHERE name = 'bad.b.example'",
    )
    .await;
    assert!(
        seq_b > published,
        "a new row's number ({seq_b}) passes the published one ({published})"
    );
    picket_core::lookups::verdict_sets::publish_delta(&s.c.state, "q9")
        .await
        .unwrap();
    wait_for("the new Block in the set", 20, || async {
        let head: String = q(&s.c, "SELECT head_id FROM verdict_set_state").await;
        let (set, pages) = load_set(&s.c, &head);
        set.lookup("bad.b.example", &pages).unwrap().is_some()
    })
    .await;
}

/// U8 — storage.md §4; providers.md §4 Cache generation: retention reads each provider's
/// generation in its own transaction, so rows a flush let in just before it (the runtime not yet
/// reloaded) stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_keeps_the_rows_of_a_generation_it_has_not_reloaded() {
    use picket_core::retention::RetentionHook as _;
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids"}),
        by_name(),
    )
    .await;
    let old = s.generation("q9");
    // A flush committed (as its own transaction would), and a verdict of the new generation was
    // stored, before the runtime's snapshot saw it.
    s.c.state
        .db
        .write(move |db| {
            db.execute(
                "UPDATE lookup_providers SET cache_generation = '00000000000000f2' WHERE id = 'q9'",
                [],
            )?;
            db.execute(
                "INSERT INTO lookup_verdicts(provider_id, name, verdict, obtained_at, generation, source, changed_seq)
                 VALUES ('q9', 'fresh.example', 'clean', ?1, '00000000000000f2', 'core', 1)",
                [now_ts()],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    assert_eq!(s.generation("q9"), old, "the snapshot is the old generation");
    picket_core::lookups::VerdictRetention::of(&s.c.state)
        .step(&picket_core::retention::RetentionCx::of(&s.c.state))
        .await
        .unwrap();
    assert_eq!(
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM lookup_verdicts WHERE name = 'fresh.example'"
        )
        .await,
        1
    );
}

/// A retained verdict head built under an earlier bundle `FORMAT` (or wrong hash seed) triggers a
/// base rebuild on the next `verdict_sets::plan` pass even when the provider has no new verdicts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_verdict_head_rebuilds_base_on_next_plan() {
    let s = Setup::new(
        http_json(json!({"cache": {"clean_ttl_s": 86400}})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]}),
        by_name(),
    )
    .await;
    wait_for("the initial base", 20, || async {
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM verdict_set_state WHERE provider_id = 'q9'",
        )
        .await
            == 1
    })
    .await;
    let first: String = q(
        &s.c,
        "SELECT head_id FROM verdict_set_state WHERE provider_id = 'q9'",
    )
    .await;
    let first_path = picket_core::blobs::path(&s.c.state.data_dir, &first).unwrap();
    let mut head_json: Value = serde_json::from_slice(&std::fs::read(&first_path).unwrap()).unwrap();
    head_json["format"] = json!(picket_bundle::FORMAT - 1);
    let stale_bytes = serde_json::to_vec(&head_json).unwrap();
    let stale_id = picket_core::blobs::write_file(&s.c.state.data_dir, &stale_bytes).unwrap();
    assert_ne!(stale_id, first);
    let stale_for_db = stale_id.clone();
    s.c.state
        .db
        .write(move |db| {
            db.execute(
                "UPDATE verdict_set_state SET head_id = ?1 WHERE provider_id = 'q9'",
                rusqlite::params![stale_for_db],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    // No new verdict rows were added; plan() must still spot the stale format and rebuild.
    picket_core::lookups::verdict_sets::plan(&s.c.state)
        .await
        .unwrap();
    wait_for("stale verdict head rebuilt", 20, || async {
        q::<String>(
            &s.c,
            "SELECT head_id FROM verdict_set_state WHERE provider_id = 'q9'",
        )
        .await
            != stale_id
    })
    .await;
    let rebuilt: String = q(
        &s.c,
        "SELECT head_id FROM verdict_set_state WHERE provider_id = 'q9'",
    )
    .await;
    let rebuilt_path = picket_core::blobs::path(&s.c.state.data_dir, &rebuilt).unwrap();
    let head = picket_bundle::verdict::VerdictHead::from_bytes(&std::fs::read(&rebuilt_path).unwrap())
        .expect("rebuilt head matches current FORMAT");
    assert_eq!(head.format, picket_bundle::FORMAT);
    assert_eq!(
        head.hash_seed,
        picket_bundle::hash::verdict_hash_seed("q9", &s.generation("q9"))
    );
}

/// Core on `time` with q8 and q9 attached `before_answer`, their first bases and one delta of q9
/// published: the next change to q9 waits for `lookups.verdict_delta_s`, unless it is urgent.
async fn after_a_delta(time: &picket_core::clock::ManualTime, q9: Value) -> Setup {
    let s = Setup::with_time(
        vec![named_provider("q9", q9), named_provider("q8", json!({}))],
        json!({"id": "kids", "name": "Kids", "lookup_providers": [
            {"provider": "q9", "timing": "before_answer"}, {"provider": "q8", "timing": "before_answer"}]}),
        by_name(),
        Some(time),
        true,
    )
    .await;
    wait_for("the first bases", 20, || async {
        q::<i64>(&s.c, "SELECT count(*) FROM verdict_set_state").await == 2
    })
    .await;
    // A second base queued meanwhile would take the Clean in, and there would be no delta.
    common::settled(&s.c).await;
    s.post(vec![s.late("q9", "ok.example.org", "clean", &ts_at(time.now()))])
        .await;
    picket_core::lookups::verdict_sets::plan(&s.c.state)
        .await
        .unwrap();
    published(&s, "the first delta").await;
    common::settled(&s.c).await;
    s
}

const UNPUBLISHED: &str = "SELECT (SELECT max(changed_seq) FROM lookup_verdicts WHERE provider_id = 'q9')
    - (SELECT published_seq FROM verdict_set_state WHERE provider_id = 'q9')";

async fn published(s: &Setup, what: &str) {
    wait_for(what, 20, || async { q::<i64>(&s.c, UNPUBLISHED).await == 0 }).await;
}

/// Plans and waits until whatever that submitted has run: q9's change is still unpublished.
async fn still_waits(s: &Setup, why: &str) {
    picket_core::lookups::verdict_sets::plan(&s.c.state)
        .await
        .unwrap();
    common::wait::idle(&s.c).await;
    assert_eq!(q::<i64>(&s.c, UNPUBLISHED).await, 1, "{why}");
}

/// A Block whose delta has to wait for another set's compaction is still urgent: it goes 30 s
/// later, not after `lookups.verdict_delta_s`. Once it is out, the next Clean waits again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deferred_block_is_sent_after_30_seconds() {
    let time = picket_core::clock::ManualTime::new();
    let s = after_a_delta(&time, json!({})).await;
    let q8_head = "SELECT head_id FROM verdict_set_state WHERE provider_id = 'q8'";
    let before: String = q(&s.c, q8_head).await;
    // q8's overlay fills the edge's budget. Nothing changes q8, so core doesn't write its row.
    s.c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE verdict_set_state SET overlay_bytes = 1 << 30 WHERE provider_id = 'q8'",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    // The base's `issued_at` differs, so its rebuild has a new head.
    time.advance(Duration::from_secs(1));
    s.post(vec![s.late("q9", "bad.example.org", "block", &ts_at(time.now()))])
        .await;
    wait_for("q8's compaction", 20, || async {
        q::<String>(&s.c, q8_head).await != before
    })
    .await;
    common::wait::idle(&s.c).await;
    still_waits(&s, "deferred for the compaction").await;
    time.advance(Duration::from_secs(29));
    still_waits(&s, "29 s later").await;
    time.advance(Duration::from_secs(1));
    picket_core::lookups::verdict_sets::plan(&s.c.state)
        .await
        .unwrap();
    published(&s, "the deferred Block").await;
    s.post(vec![s.late("q9", "ok2.example.org", "clean", &ts_at(time.now()))])
        .await;
    still_waits(&s, "a Clean isn't urgent").await;
}

/// A Block whose delta failed is still urgent, and isn't tried again before 30 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_block_is_retried_after_30_seconds() {
    let time = picket_core::clock::ManualTime::new();
    let s = after_a_delta(&time, json!({})).await;
    let sql = |sql: &'static str| {
        s.c.state.db.write(move |db| {
            db.execute_batch(sql)?;
            Ok::<_, anyhow::Error>(())
        })
    };
    let failed = || s.c.state.scheduler.heavy.stats().failed;
    assert_eq!(failed(), 0);
    sql(
        "CREATE TRIGGER fail_delta BEFORE UPDATE ON verdict_set_state BEGIN SELECT RAISE(ABORT, 'full'); END",
    )
    .await
    .unwrap();
    s.post(vec![s.late("q9", "bad.example.org", "block", &ts_at(time.now()))])
        .await;
    wait_for("the delta to fail", 20, || async { failed() == 1 }).await;
    still_waits(&s, "failed").await;
    assert_eq!(failed(), 1, "not tried again at once");
    time.advance(Duration::from_secs(30));
    still_waits(&s, "failed again").await;
    assert_eq!(failed(), 2, "one retry");
    sql("DROP TRIGGER fail_delta").await.unwrap();
    time.advance(Duration::from_secs(30));
    picket_core::lookups::verdict_sets::plan(&s.c.state)
        .await
        .unwrap();
    published(&s, "the Block").await;
}

/// A base that failed isn't built again before 30 s. Meanwhile verdicts go out as deltas when only the
/// base's age asks for a new one, and wait when the set can take none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_base_waits_and_an_old_one_still_takes_deltas() {
    use picket_core::lookups::verdict_sets::{plan, request_base};
    let time = picket_core::clock::ManualTime::new();
    let s = after_a_delta(&time, json!({})).await;
    let sql = |sql: &'static str| {
        s.c.state.db.write(move |db| {
            db.execute_batch(sql)?;
            Ok::<_, anyhow::Error>(())
        })
    };
    let failed = || s.c.state.scheduler.heavy.stats().failed;
    let planned = async || {
        plan(&s.c.state).await.unwrap();
        common::wait::idle(&s.c).await;
    };
    let base_at = "SELECT base_at FROM verdict_set_state WHERE provider_id = 'q9'";
    sql(
        "UPDATE verdict_set_state SET base_at = '2001-01-01T00:00:00.000000Z' WHERE provider_id = 'q9';
         CREATE TRIGGER fail_base BEFORE UPDATE ON verdict_set_state WHEN NEW.seq = 0
         BEGIN SELECT RAISE(ABORT, 'full'); END",
    )
    .await
    .unwrap();
    planned().await;
    assert_eq!(failed(), 1);
    s.post(vec![s.late("q9", "bad.example.org", "block", &ts_at(time.now()))])
        .await;
    planned().await;
    published(&s, "the Block as a delta").await;
    request_base(&s.c.state, "q9");
    planned().await;
    assert_eq!(failed(), 1, "not tried again at once");
    time.advance(Duration::from_secs(30));
    planned().await;
    assert_eq!(failed(), 2, "one retry");

    // A set that can't take deltas has to wait for its base.
    sql("UPDATE verdict_set_state SET deltas_json = '[' WHERE provider_id = 'q9'")
        .await
        .unwrap();
    s.post(vec![s.late(
        "q9",
        "bad2.example.org",
        "block",
        &ts_at(time.now()),
    )])
    .await;
    still_waits(&s, "no base yet").await;
    assert_eq!(failed(), 2);
    sql("DROP TRIGGER fail_base").await.unwrap();
    time.advance(Duration::from_secs(30));
    planned().await;
    published(&s, "the new base").await;
    assert_ne!(q::<String>(&s.c, base_at).await, "2001-01-01T00:00:00.000000Z");

    // The success ended the wait.
    let before: String = q(&s.c, base_at).await;
    time.advance(Duration::from_secs(1));
    request_base(&s.c.state, "q9");
    common::wait::idle(&s.c).await;
    assert_ne!(q::<String>(&s.c, base_at).await, before);
}

/// A Block that doesn't last (its TTL is 0) leaves no record, but still removes an older Clean from
/// the edges at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_expired_block_removes_a_clean_at_once() {
    let time = picket_core::clock::ManualTime::new();
    let s = after_a_delta(&time, json!({"cache": {"block_ttl_s": 0}})).await;
    time.advance(Duration::from_secs(1));
    s.post(vec![s.late("q9", "ok.example.org", "block", &ts_at(time.now()))])
        .await;
    published(&s, "the Clean's removal").await;
    let head: String = q(
        &s.c,
        "SELECT head_id FROM verdict_set_state WHERE provider_id = 'q9'",
    )
    .await;
    let (set, pages) = load_set(&s.c, &head);
    assert_eq!(set.lookup("ok.example.org", &pages).unwrap(), None);
}

/// The head of provider q9's set in `state`.
async fn head_of_q9(state: &picket_core::state::SharedState) -> picket_bundle::verdict::VerdictHead {
    let id: String = state
        .db
        .read(|db| {
            let sql = "SELECT head_id FROM verdict_set_state WHERE provider_id = 'q9'";
            Ok::<_, anyhow::Error>(db.query_row(sql, [], |r| r.get(0))?)
        })
        .await
        .unwrap();
    let path = picket_core::blobs::path(&state.data_dir, &id).unwrap();
    picket_bundle::verdict::VerdictHead::from_bytes(&std::fs::read(path).unwrap()).unwrap()
}

/// Removes the file of the newest delta of q9's set, whose head core has checked, and gives its id.
async fn lose_a_delta(s: &Setup) -> String {
    picket_core::lookups::verdict_sets::plan(&s.c.state)
        .await
        .unwrap();
    let lost = head_of_q9(&s.c.state).await.deltas.pop().unwrap().blake3;
    std::fs::remove_file(picket_core::blobs::path(&s.c.state.data_dir, &lost).unwrap()).unwrap();
    lost
}

/// Waits until the head of q9's set names no delta `lost`.
async fn without_file(state: &picket_core::state::SharedState, lost: &str) {
    wait_for("a head without the lost file", 20, || async {
        head_of_q9(state).await.deltas.iter().all(|d| d.blake3 != lost)
    })
    .await;
}

/// A set whose stored delta was lost gets a new base with its next verdict.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_set_with_a_lost_file_is_written_again_with_the_next_verdict() {
    let time = picket_core::clock::ManualTime::new();
    let s = after_a_delta(&time, json!({"cache": {"clean_ttl_s": 86400}})).await;
    let lost = lose_a_delta(&s).await;
    // A Block goes out at once.
    s.post(vec![s.late("q9", "bad.example.org", "block", &ts_at(time.now()))])
        .await;
    picket_core::lookups::verdict_sets::plan(&s.c.state)
        .await
        .unwrap();
    published(&s, "the Block").await;
    without_file(&s.c.state, &lost).await;
    common::settled(&s.c).await;
    let id: String = q(
        &s.c,
        "SELECT head_id FROM verdict_set_state WHERE provider_id = 'q9'",
    )
    .await;
    let (set, pages) = load_set(&s.c, &id);
    assert_same(&set, &pages, &expected(&s.c, "q9").await);
    // The version before still names the file, so a backup needs it, and says what to do.
    let r = common::feeds::ui(&s.c, Method::GET, "/instance/backup")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 500);
    let said = r.text().await.unwrap();
    assert!(said.contains("verdict set of the lookup provider q9"), "{said}");
}

/// A set without new verdicts is written again too, at the next start.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_writes_a_set_with_a_lost_file_again() {
    let time = picket_core::clock::ManualTime::new();
    let s = after_a_delta(&time, json!({"cache": {"clean_ttl_s": 86400}})).await;
    let lost = lose_a_delta(&s).await;
    s.c.stop.cancel();
    let copy = tempfile::tempdir().unwrap();
    common::snapshot_dir(s.c.dir.path(), copy.path());
    let stop = tokio_util::sync::CancellationToken::new();
    let opts = picket_core::run::StartOptions {
        release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
        any_port: true,
        clock_synced: Some(true),
        disk_watch: false,
        time: Some(time.clone()),
        ..Default::default()
    };
    let (state, _) = picket_core::run::start_with(copy.path(), stop.clone(), opts)
        .await
        .unwrap();
    without_file(&state, &lost).await;
    stop.cancel();
}
