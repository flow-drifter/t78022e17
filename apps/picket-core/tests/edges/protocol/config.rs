//! What an edge downloads (api.md §2): config objects with their ETags, ranges and access rules,
//! blobs, requests riding in the config, and convergence tracked from have reports.

use super::*;

#[tokio::test(flavor = "multi_thread")]
async fn config_objects_etags_ranges_and_access_rules() {
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let b = FakeEdge::registered(&c, "edge-b").await;
    // Start-up's builds publish first, so the manifest stays the same for the checks below.
    common::settled(&c).await;

    // 200: the edge's own config, ETag = BLAKE3 of the bytes, no-store (api.md §2).
    let r = a.get(&a.config_path()).await;
    assert_eq!(r.status(), 200);
    let h = r.headers().clone();
    let body = r.bytes().await.unwrap();
    let id = picket_api::ids::object_id(&body);
    assert_eq!(h["etag"], format!("\"{id}\"").as_str());
    assert_eq!(h["cache-control"], "no-store");
    assert_eq!(h["accept-ranges"], "bytes");
    assert!(h.contains_key("last-modified"));
    assert_eq!(h["content-length"], body.len().to_string().as_str());
    // The manifest names the config by id (decision record 0131), served by the same rules.
    let manifest: Value = serde_json::from_slice(&body).unwrap();
    let cid = manifest["config"].as_str().unwrap().to_string();
    let r = a.get(&format!("/objects/configs/{}/{cid}.json", a.fp_path)).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["etag"], format!("\"{cid}\"").as_str());
    assert_eq!(r.headers()["cache-control"], "no-store");
    let config_bytes = r.bytes().await.unwrap();
    assert_eq!(picket_api::ids::object_id(&config_bytes), cid);
    let cfg: Value = serde_json::from_slice(&config_bytes).unwrap();
    assert_eq!(cfg["edge"]["id"], a.id.as_str());
    assert_eq!(cfg["edge"]["name"], "edge-a");
    // Only the edge's own: not under another edge's path, nor another edge's config under its own.
    assert_eq!(
        b.get(&format!("/objects/configs/{}/{cid}.json", a.fp_path))
            .await
            .status(),
        403
    );
    assert_eq!(
        b.get(&format!("/objects/configs/{}/{cid}.json", b.fp_path))
            .await
            .status(),
        404
    );
    // A name that isn't an id is no object (the client already folds `..` away).
    assert_eq!(
        a.get(&format!("/objects/configs/{}/x.json", a.fp_path))
            .await
            .status(),
        404
    );
    assert_eq!(
        a.get(&format!("/objects/configs/{}/{cid}.json.bak", a.fp_path))
            .await
            .status(),
        404
    );

    // 304 on a matching If-None-Match: the status alone.
    let (st, etag, _) = a.config(Some(&id)).await;
    assert_eq!(st, 304);
    assert_eq!(etag.as_deref(), Some(id.as_str()));
    let r = a
        .http
        .get(a.url(&a.config_path()))
        .header("If-None-Match", format!("\"{id}\""))
        .send()
        .await
        .unwrap();
    assert!(r.headers().get("content-type").is_none());

    // 403: another edge's config, existing or not.
    assert_eq!(a.get(&b.config_path()).await.status(), 403);
    assert_eq!(a.get("/objects/configs/AAAA.json").await.status(), 403);
    // 405: not GET or HEAD, with no body and no Content-Type.
    let r = a.http.post(a.url(&a.config_path())).send().await.unwrap();
    assert_eq!(r.status(), 405);
    assert!(r.headers().get("content-type").is_none());
    assert!(r.bytes().await.unwrap().is_empty());
    // 412: If-Match fails.
    let r = a
        .http
        .get(a.url(&a.config_path()))
        .header("If-Match", "\"0000\"")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 412);
    // Ranges: 206 with Content-Range; 416 for a bad one.
    let r = a
        .http
        .get(a.url(&a.config_path()))
        .header("Range", "bytes=0-9")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 206);
    assert_eq!(
        r.headers()["content-range"],
        format!("bytes 0-9/{}", body.len()).as_str()
    );
    assert_eq!(r.bytes().await.unwrap(), body.slice(0..10));
    let r = a
        .http
        .get(a.url(&a.config_path()))
        .header("Range", "bytes=999999-")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 416);
    // HEAD: headers only.
    let r = a.http.head(a.url(&a.config_path())).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["etag"], format!("\"{id}\"").as_str());

    // Blobs: bundle and verdict-set kinds only; a raw download is 404 (api.md §2 Sources).
    let dd = c.state.data_dir.clone();
    let (raw, bundle_blob, head) = c
        .state
        .db
        .write(move |conn| {
            let tx = conn.transaction()?;
            let raw = picket_core::blobs::put(&tx, jiff::Timestamp::now(), &dd, picket_core::blobs::kind::DOWNLOAD, b"||ads.example^\n")?;
            let bb = picket_core::blobs::put(&tx, jiff::Timestamp::now(), &dd, picket_core::blobs::kind::BUNDLE, b"bundle file bytes")?;
            let head = picket_core::blobs::put(&tx, jiff::Timestamp::now(), &dd, picket_core::blobs::kind::BUNDLE, br#"{"head":1}"#)?;
            tx.execute(
                "INSERT INTO bundle_versions(bundle_id, head_id, heads_json, feed_runs_json, definition_hash, published_at)
                 VALUES ('block-common', ?1, '{}', '{}', 'x', '2026-01-01T00:00:00.000000Z')",
                [&head],
            )?;
            tx.commit()?;
            Ok::<_, anyhow::Error>((raw, bb, head))
        })
        .await
        .unwrap();
    assert_eq!(a.get(&format!("/objects/blobs/{raw}")).await.status(), 404);
    let r = a.get(&format!("/objects/blobs/{bundle_blob}")).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["cache-control"], "max-age=31536000, immutable");
    assert_eq!(r.headers()["etag"], format!("\"{bundle_blob}\"").as_str());
    assert_eq!(r.bytes().await.unwrap().as_ref(), b"bundle file bytes");
    let r = a
        .http
        .get(a.url(&format!("/objects/blobs/{bundle_blob}")))
        .header("Range", "bytes=-5")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 206);
    assert_eq!(r.bytes().await.unwrap().as_ref(), b"bytes");
    let r = a
        .get(&format!("/objects/bundles/block-common/heads/{head}.json"))
        .await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.bytes().await.unwrap().as_ref(), br#"{"head":1}"#);
    assert_eq!(
        a.get(&format!("/objects/bundles/other/heads/{head}.json"))
            .await
            .status(),
        404
    );
    assert_eq!(a.get("/objects/nothing/here").await.status(), 404);
    assert_eq!(
        a.get("/objects/releases/0.1.0/picket-edge-0.1.0-x86_64.tar.gz")
            .await
            .status(),
        404
    );

    // Serving the manifest pinned the config it names for that edge (storage.md §4).
    let pinned: Option<String> = q1(
        &c,
        "SELECT id FROM edge_pins WHERE edge_id = ?1 AND kind = 'config'",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(pinned.as_deref(), Some(cid.as_str()));
}

/// An edge takes a 404 on `blobs/` as a blob lost for good (#153 §5.3), so core answers 404
/// only when a blob's row or its file is gone. Any other failure to reach the file (here
/// ENOTDIR; EMFILE, EIO, EACCES and ESTALE alike) is core's own and answers 500, which the edge
/// retries.
#[tokio::test(flavor = "multi_thread")]
async fn only_a_missing_blob_answers_404() {
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let dd = c.state.data_dir.clone();
    // Two bundle blobs under different two-character directories.
    let (gone, broken) = c
        .state
        .db
        .write(move |conn| {
            let tx = conn.transaction()?;
            let kind = picket_core::blobs::kind::BUNDLE;
            let gone = picket_core::blobs::put(
                &tx,
                jiff::Timestamp::now(),
                &dd,
                kind,
                b"a blob whose file is deleted",
            )?;
            let mut i = 0u32;
            let broken = loop {
                let b = picket_core::blobs::put(
                    &tx,
                    jiff::Timestamp::now(),
                    &dd,
                    kind,
                    format!("a blob core can't reach {i}").as_bytes(),
                )?;
                if b[..2] != gone[..2] {
                    break b;
                }
                i += 1;
            };
            tx.commit()?;
            Ok::<_, anyhow::Error>((gone, broken))
        })
        .await
        .unwrap();
    for b in [&gone, &broken] {
        assert_eq!(a.get(&format!("/objects/blobs/{b}")).await.status(), 200);
    }
    std::fs::remove_file(picket_core::blobs::path(&c.state.data_dir, &gone).unwrap()).unwrap();
    assert_eq!(a.get(&format!("/objects/blobs/{gone}")).await.status(), 404);
    // Its directory replaced by a file: the path can't be reached, though nothing says the blob
    // is gone.
    let path = picket_core::blobs::path(&c.state.data_dir, &broken).unwrap();
    let dir = path.parent().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
    std::fs::write(dir, b"not a directory").unwrap();
    let r = a.get(&format!("/objects/blobs/{broken}")).await;
    assert_eq!(r.status(), 500);
    let r = a
        .http
        .head(a.url(&format!("/objects/blobs/{broken}")))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 500);
    // An id core has no row for is a miss.
    let unknown = picket_api::ids::object_id(b"never stored");
    assert_eq!(a.get(&format!("/objects/blobs/{unknown}")).await.status(), 404);
}

#[tokio::test(flavor = "multi_thread")]
async fn requests_ride_in_the_config_and_stay_pending_until_applied() {
    let c = common::start_core(plain()).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (mut ws, _) = a.session(hello("b1")).await;
    let (_, etag0, _) = a.config(None).await;
    let etag0 = etag0.unwrap();

    // A flush: a new id in the config object; pending until `applied` carries it.
    let id = picket_core::edges::requests::flush(&c.state, &a.id, None)
        .await
        .unwrap();
    // A `changed` can name another publication (a start-up build's): the flush's is the one whose
    // config holds the id.
    let mut last = etag0.clone();
    loop {
        last = recv_changed(&mut ws, &last).await.expect("changed");
        let (st, etag, cfg) = a.config(Some(&etag0)).await;
        if st == 200 && etag.as_deref() == Some(last.as_str()) && cfg["requests"]["flush_dns"] == id.as_str()
        {
            break;
        }
    }
    let pending = |v: &picket_core::edges::status::EdgeStatusView, kind: &str| {
        v.requests.iter().find(|r| r.kind == kind).map(|r| r.pending)
    };
    let v = picket_core::edges::status::view(&c.state, &a.id).await.unwrap();
    assert_eq!(pending(&v, "flush_dns"), Some(true));
    // Two more while "offline" collapse into one id.
    let _ = picket_core::edges::requests::flush(&c.state, &a.id, None)
        .await
        .unwrap();
    let id3 = picket_core::edges::requests::flush(&c.state, &a.id, None)
        .await
        .unwrap();
    let mut hb = heartbeat("b1", Timestamp::now(), 1000, 0);
    hb["applied"] = json!({"flush_dns": id3});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    assert!(
        eventually(|| async {
            let v = picket_core::edges::status::view(&c.state, &a.id).await.unwrap();
            pending(&v, "flush_dns") == Some(false)
        })
        .await
    );

    // A revoke: listed until the edge acknowledges a list id that covered it.
    let t = ts(Timestamp::now());
    a.post_logs(&[json!({"t": "allow", "ts": t, "boot": "b1", "seq": 1, "action": "created", "allow_id": "a-19",
                         "source_addr": "192.168.1.140", "kind": "ip", "target": "100.100.100.100", "via": "extension"})])
        .await;
    let rid = picket_core::edges::requests::revoke_allow(&c.state, &a.id, "a-19")
        .await
        .unwrap();
    assert!(
        eventually(|| async {
            let (_, _, cfg) = a.config(None).await;
            cfg["requests"]["revoked_allows"]["id"] == rid.as_str()
                && cfg["requests"]["revoked_allows"]["allows"] == json!(["a-19"])
        })
        .await
    );
    // An older list id acknowledges nothing (ids compare for equality only).
    let mut hb = heartbeat("b1", Timestamp::now(), 2000, 0);
    hb["applied"] = json!({"revoked_allows": "0000000000000000"});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    // Stored (the live copy follows the commit) and nothing acknowledged.
    assert!(
        eventually(|| async {
            c.state
                .edges
                .hub
                .live(&a.id)
                .heartbeat
                .is_some_and(|h| h.up_ms == 2000)
        })
        .await
    );
    let acked: Option<Option<String>> = q1(
        &c,
        "SELECT revoke_acked_at FROM temp_allows WHERE edge_id = ?1 AND allow_id = 'a-19'",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(acked, Some(None));
    let (_, _, cfg) = a.config(None).await;
    assert_eq!(cfg["requests"]["revoked_allows"]["allows"], json!(["a-19"]));
    // The current id: acknowledged, the list empties and is no longer rendered.
    let mut hb = heartbeat("b1", Timestamp::now(), 3000, 0);
    hb["applied"] = json!({"revoked_allows": rid});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    assert!(
        eventually(|| async {
            let (_, _, cfg) = a.config(None).await;
            cfg["requests"]["revoked_allows"].is_null()
        })
        .await
    );
    // An allow the edge's log shows ended leaves the list too.
    let rid2 = picket_core::edges::requests::revoke_allow(&c.state, &a.id, "a-20")
        .await
        .unwrap();
    assert!(
        eventually(|| async { a.config(None).await.2["requests"]["revoked_allows"]["id"] == rid2.as_str() })
            .await
    );
    a.post_logs(&[json!({"t": "allow", "ts": ts(Timestamp::now()), "boot": "b1", "seq": 2, "action": "expired",
                         "allow_id": "a-20", "source_addr": "192.168.1.140", "kind": "dns", "target": "x.example", "via": "expiry"})])
        .await;
    assert!(eventually(|| async { a.config(None).await.2["requests"]["revoked_allows"].is_null() }).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn pins_end_on_a_have_report_and_convergence_is_tracked() {
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (mut ws, _) = a.session(hello("b1")).await;
    // Start-up's builds publish first: the edge fetches (and pins) only A and B.
    common::settled(&c).await;
    let (_, Some(id_a), cfg_a) = a.config(None).await else {
        panic!()
    };
    add_client(&c, "pc").await;
    // A `changed` can name an earlier publication (start-up's, sent before A was fetched), and a
    // new manifest can still name A (a bundle build changes only the manifest): B is the first
    // config that holds the client, `id_b` the manifest that named it.
    let mut last = id_a.clone();
    let (id_b, cfg_b) = loop {
        last = recv_changed(&mut ws, &last).await.expect("changed");
        let (st, etag, cfg) = a.config(Some(&id_a)).await;
        if st == 200
            && cfg["clients"]
                .as_array()
                .unwrap()
                .iter()
                .any(|x| x["name"] == "pc")
        {
            break (etag.unwrap(), cfg);
        }
    };
    // Pins name configs by their own id; `fetched` names the manifest (decision record 0131).
    let (config_a, config_b) = (
        cfg_a["config_id"].as_str().unwrap().to_string(),
        cfg_b["config_id"].as_str().unwrap().to_string(),
    );
    let pins = |c: &common::Core, edge: String| {
        let db = c.state.db.clone();
        async move {
            db.read(move |conn| {
                let mut st = conn
                    .prepare("SELECT id FROM edge_pins WHERE edge_id = ?1 AND kind = 'config' ORDER BY id")?;
                Ok::<_, anyhow::Error>(
                    st.query_map([edge], |r| r.get::<_, String>(0))?
                        .collect::<Result<Vec<_>, _>>()?,
                )
            })
            .await
            .unwrap()
        }
    };
    let mut both = vec![config_a.clone(), config_b.clone()];
    both.sort();
    assert_eq!(pins(&c, a.id.clone()).await, both);
    // The edge fetched B and runs it: A's pin ends, B's stays; B shows active.
    let mut events = c.state.events.subscribe();
    let mut hb = heartbeat("b1", Timestamp::now(), 1000, 0);
    hb["have"] = json!({"config": [config_b], "fetched": id_b});
    hb["versions"] = json!({"config": picket_api::ids::short_id(&config_b), "bundles": {}});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    // A stored heartbeat's `edge_status` event comes after its gauges are stored (the convergence
    // lag included): what follows reads what it handled.
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match events.recv().await {
                Ok(e)
                    if e.kind == "edge_status"
                        && e.data["edge"] == a.id.as_str()
                        && e.data["event"] == "heartbeat" =>
                {
                    break;
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(e) => panic!("events closed: {e}"),
            }
        }
    })
    .await
    .expect("the heartbeat was handled");
    assert_eq!(pins(&c, a.id.clone()).await, vec![config_b.clone()]);
    let active: Option<String> = q1(
        &c,
        "SELECT active_at FROM edge_named WHERE edge_id = ?1 AND kind = 'config'",
        vec![a.id.clone()],
    )
    .await;
    assert!(active.is_some());
    assert!(
        c.state.metrics.counters.gauges().iter().any(
            |((n, l), _)| n == "convergence_lag_s" && l.get("kind").map(String::as_str) == Some("config")
        )
    );
}
