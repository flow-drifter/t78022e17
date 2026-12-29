//! Edge sessions (api.md §2): the session flow, one session per edge, key changes and deletions
//! ending sessions, connection shares, capped message rates, and the heartbeat interval.

use super::*;

#[tokio::test(flavor = "multi_thread")]
async fn session_flow_changed_after_an_edit_and_one_session_per_edge() {
    let c = common::start_core(plain()).await;
    // The system bundles' first builds publish config objects of their own: on a loaded machine
    // they land late, so the `changed` counted below would be theirs.
    common::settled(&c).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (mut ws, welcome) = a.session(hello("b1")).await;
    assert_eq!(welcome["edge_id"], a.id.as_str());
    assert_eq!(welcome["edge_name"], "edge-a");
    assert_eq!(welcome["core_version"], picket_api::VERSION);
    assert!(welcome["server_time"].as_str().is_some());
    let version: Option<String> = q1(
        &c,
        "SELECT edge_version FROM edge_boots WHERE edge_id = ?1 AND boot = 'b1'",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(version.as_deref(), Some(picket_api::VERSION));

    let (st, etag1, _) = a.config(None).await;
    assert_eq!(st, 200);
    let etag1 = etag1.unwrap();

    // A heartbeat lands in edge_status and the live state.
    send(
        &mut ws,
        json!({"type": "heartbeat", "data": heartbeat("b1", Timestamp::now(), 1000, 3)}),
    )
    .await;
    assert!(
        eventually(|| async {
            q1::<Option<String>>(
                &c,
                "SELECT heartbeat_json FROM edge_status WHERE edge_id = ?1",
                vec![a.id.clone()],
            )
            .await
            .flatten()
            .is_some()
        })
        .await
    );
    let view = picket_core::edges::status::view(&c.state, &a.id).await.unwrap();
    assert!(view.online);
    assert!(view.session.is_some());
    assert_eq!(view.hello.as_ref().unwrap().arch, "x86_64");

    // A config edit → `changed` with the new ETag; the edge fetches it with If-None-Match. Each
    // `changed` names the object current when it was sent; the edit's is the one whose object
    // holds the profile (any other publication is skipped, as the edge would refetch).
    add_profile(&c, "office").await;
    let mut last = etag1.clone();
    let etag2 = loop {
        let etag2 = recv_changed(&mut ws, &last).await.expect("changed");
        let (st, etag, body) = a.config(Some(&etag1)).await;
        assert_eq!(st, 200);
        if body["profiles"]["office"].is_object() && etag.as_deref() == Some(etag2.as_str()) {
            break etag2;
        }
        last = etag2;
    };
    assert_eq!(a.config(Some(&etag2)).await.0, 304);

    // A newer session replaces the older, which is closed; the newer gets `changed`.
    let (mut ws2, _) = a.session(hello("b1")).await;
    assert!(closed(&mut ws).await, "the older session closes");
    add_profile(&c, "tablet").await;
    recv_changed(&mut ws2, &etag2)
        .await
        .expect("changed on the newer session");

    // A deleted edge loses its session.
    c.state
        .config
        .apply(EntityKind::Edge, Op::Delete(a.id.clone()), Actor::cli(), None)
        .await
        .unwrap();
    assert!(closed(&mut ws2).await, "a deleted edge's session closes");
}

/// The hello sent on `ws` gets no `welcome`: core closes the session for its key (1008).
async fn no_welcome_for_the_key(ws: &mut common::edge::Ws) {
    let e = recv_type(ws, "welcome")
        .await
        .expect_err("no welcome for this key");
    assert_eq!(e.close_code(), Some(1008), "closed for the key: {e:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_can_fetch_policy_before_its_first_hello() {
    let (c, _dir, _) = super::super::release::core_with_releases(&[picket_api::VERSION]).await;
    let old = FakeEdge::registered(&c, "edge-a").await;
    let mut h = hello("below-floor");
    h["edge_version"] = json!("0.0.0");
    let (_ws, _) = old.session(h).await;
    let publisher = &c.state.edges.publisher;
    common::settled(&c).await;
    assert_eq!(old.manifest(None).await.2["config"], Value::Null);

    let new = FakeEdge::new(&c, "edge-a");
    replace_key(&c, &old.id, &new.fingerprint).await;
    // The previous withdrawal may still be cached while the key change is queued.
    let (first, other) = tokio::join!(new.manifest(None), new.manifest(None));
    assert_eq!(first, other);
    let (status, _, policy) = first;
    assert_eq!(status, 200);
    assert!(policy["config"].is_string(), "{policy}");
    assert!(policy["release"].is_null());
    publisher.render(&c.state, None).await.unwrap();
    assert_eq!(new.manifest(None).await.2["config"], policy["config"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_needs_its_own_hello_for_an_install() {
    use picket_core::edges::requests::install_now;

    let (c, _dir, _) = super::super::release::core_with_releases(&[picket_api::VERSION]).await;
    let old = FakeEdge::registered(&c, "edge-a").await;
    let (_ws, _) = old.session(hello("original")).await;
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let original = old.manifest(None).await.2;
    assert!(original["release"].is_object());
    let path = format!("/edges/{}/config", old.id);
    assert_eq!(common::bundles::get(&c, &path).await.1["manifest"], original);

    let new = FakeEdge::new(&c, "edge-a");
    replace_key(&c, &old.id, &new.fingerprint).await;
    // The preview may be empty or already refreshed, but the old offer is gone.
    let (code, preview) = common::bundles::get(&c, &path).await;
    assert_eq!(code, reqwest::StatusCode::OK);
    assert!(preview["manifest"]["release"].is_null(), "{preview}");
    let err = install_now(&c.state, &old.id, false).await.unwrap_err();
    assert!(err.to_string().contains("architecture is unknown"), "{err}");
    let status = picket_core::edges::status::view(&c.state, &old.id).await.unwrap();
    assert!(status.hello.is_none() && status.release.is_none());
    assert!(status.release_state.running.is_none() && status.release_state.offered.is_none());
    assert!(new.manifest(None).await.2["release"].is_null());

    let mut h = hello("replacement");
    h["edge_version"] = json!("999.0.0");
    let (_new_ws, _) = new.session(h).await;
    assert!(matches!(
        install_now(&c.state, &old.id, false).await,
        Err(picket_core::error::CoreError::ConflictCode("would_downgrade", _))
    ));
    let id = install_now(&c.state, &old.id, true).await.unwrap();
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let request = &new.manifest(None).await.2["requests"]["install_now"];
    assert_eq!(request["id"], id);
    assert_eq!(request["downgrade_from"], "999.0.0");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn key_replacement_with_sync_provider_separates_retained_policy_in_preview() {
    use picket_core::edges::{publish::HeldReason, status};

    let (c, _dir, _) = super::super::release::core_with_releases(&[picket_api::VERSION]).await;
    c.state
        .config
        .apply(
            EntityKind::LookupProvider,
            Op::Create(json!({
                "id": "sync-lp",
                "name": "Sync lookup",
                "module": "http_json",
                "config": {
                    "url": "https://lookup.example/{domain}",
                    "verdict": {"path": "$.risk", "block_if": ">= 7"}
                },
                "recheck": {"enabled": false}
            })),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
    c.state
        .config
        .apply(
            EntityKind::Profile,
            Op::Create(json!({
                "id": "kids",
                "name": "Kids",
                "lookup_providers": [{"provider": "sync-lp", "timing": "before_answer"}]
            })),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();

    let old = FakeEdge::registered(&c, "edge-sync").await;
    let (_ws_old, _) = old.session(hello("original")).await;
    common::settled(&c).await;
    let publisher = &c.state.edges.publisher;
    publisher.render(&c.state, None).await.unwrap();

    let preview_path = format!("/edges/{}/config", old.id);
    let preview = || {
        let c = &c;
        let path = preview_path.clone();
        async move {
            let (code, body) = common::bundles::get(c, &path).await;
            assert_eq!(code, reqwest::StatusCode::OK);
            body
        }
    };
    let pin_count = || {
        let db = c.state.db.clone();
        let id = old.id.clone();
        async move {
            db.read(move |conn| {
                let pins: i64 =
                    conn.query_row("SELECT count(*) FROM edge_pins WHERE edge_id = ?1", [&id], |r| {
                        r.get(0)
                    })?;
                let max_seq: Option<i64> = conn.query_row(
                    "SELECT max(served_seq) FROM edge_pins WHERE edge_id = ?1",
                    [&id],
                    |r| r.get(0),
                )?;
                Ok::<_, anyhow::Error>((pins, max_seq))
            })
            .await
            .unwrap()
        }
    };

    let (code, old_etag, old_manifest) = old.manifest(None).await;
    assert_eq!(code, 200);
    let old_preview = preview().await;
    assert_eq!(old_preview["id"], old_manifest["config"]);
    assert_eq!(old_preview["manifest_id"].as_str(), old_etag.as_deref());
    assert_eq!(old_preview["manifest"], old_manifest);
    assert_eq!(old_preview["manifest"]["release"]["version"], picket_api::VERSION);
    assert!(old_preview["retained"].is_null(), "{old_preview}");
    assert!(old_preview["held"].is_null(), "{old_preview}");
    let retained_expected = json!({
        "id": old_preview["id"],
        "published_at": old_preview["published_at"],
        "config": old_preview["config"],
    });

    // Replace A's key with B's and render before B reports its modules: the missing module holds
    // the policy, B receives an update-only response with no release offer, and the preview keeps
    // A's retained config separate from B's response manifest and ETag.
    let new = FakeEdge::new(&c, "edge-sync");
    replace_key(&c, &old.id, &new.fingerprint).await;
    publisher.render(&c.state, None).await.unwrap();

    let pins_before = pin_count().await;
    let held_preview = preview().await;
    assert_eq!(
        pin_count().await,
        pins_before,
        "preview during missing-module hold must not pin"
    );
    assert!(held_preview["id"].is_null(), "{held_preview}");
    assert!(held_preview["published_at"].is_null(), "{held_preview}");
    assert!(held_preview["config"].is_null(), "{held_preview}");
    assert!(held_preview["manifest"]["config"].is_null(), "{held_preview}");
    assert!(held_preview["manifest"]["release"].is_null(), "{held_preview}");
    assert!(
        held_preview["manifest"]["requests"]["install_now"].is_null(),
        "{held_preview}"
    );
    assert_eq!(held_preview["retained"], retained_expected);
    assert_eq!(held_preview["held"]["reason"], "missing_module");
    let provider = "UPDATE lookup_providers SET name = 'Name of ' || id";
    c.state
        .db
        .write(move |conn| Ok::<_, anyhow::Error>(conn.execute(provider, [])?))
        .await
        .unwrap();
    let why = |held: &Value| held["message"].as_str().unwrap().to_owned();
    let said = why(&preview().await["held"]);
    assert!(said.contains("synchronous provider Name of "), "{said}");
    let view = status::view(&c.state, &old.id).await.unwrap();
    assert_eq!(why(&serde_json::to_value(&view).unwrap()["config_held"]), said);
    assert_eq!(
        publisher.current(&old.id).unwrap().config_id,
        retained_expected["id"],
        "retained policy remains available for recovery"
    );

    let held_status = status::view(&c.state, &old.id).await.unwrap();
    assert_eq!(held_status.config_held.unwrap().reason, HeldReason::MissingModule);
    assert!(held_status.release.is_none() && held_status.release_state.offered.is_none());

    let (code, b_etag, b_manifest) = new.manifest(None).await;
    assert_eq!(code, 200);
    assert_eq!(held_preview["manifest_id"].as_str(), b_etag.as_deref());
    assert_eq!(held_preview["manifest"], b_manifest);

    // Once B sends a hello without the required module, B gets its own release offer in an
    // update-only response while the retained policy remains separate and held.
    let mut without_mod = hello("b-no-mod");
    without_mod["lookup_modules"] = json!([]);
    let (ws_without, _) = new.session(without_mod).await;
    publisher.render(&c.state, None).await.unwrap();
    let offer_preview = preview().await;
    let (code, offer_etag, offer_manifest) = new.manifest(b_etag.as_deref()).await;
    assert_eq!(code, 200);
    assert!(offer_preview["id"].is_null(), "{offer_preview}");
    assert!(offer_preview["manifest"]["config"].is_null(), "{offer_preview}");
    assert_eq!(
        offer_preview["manifest"]["release"]["version"],
        picket_api::VERSION
    );
    assert_eq!(offer_preview["retained"], retained_expected);
    assert_eq!(offer_preview["held"]["reason"], "missing_module");
    assert_eq!(offer_preview["manifest_id"].as_str(), offer_etag.as_deref());
    assert_eq!(offer_preview["manifest"], offer_manifest);
    let offer_status = status::view(&c.state, &old.id).await.unwrap();
    assert_eq!(
        offer_status.config_held.unwrap().reason,
        HeldReason::MissingModule
    );
    assert_eq!(
        offer_status.release.as_ref().unwrap()["version"],
        picket_api::VERSION
    );
    drop(ws_without);

    // Once B reports support for the lookup module, the retained policy recovers into the active
    // response and `retained` / `held` clear.
    let (_ws_with, _) = new.session(hello("b-supported")).await;
    publisher.render(&c.state, None).await.unwrap();
    let recovered_preview = preview().await;
    let (code, recovered_etag, recovered_manifest) = new.manifest(offer_etag.as_deref()).await;
    assert_eq!(code, 200);
    assert_eq!(recovered_preview["id"], retained_expected["id"]);
    assert_eq!(
        recovered_preview["published_at"],
        retained_expected["published_at"]
    );
    assert_eq!(recovered_preview["config"], retained_expected["config"]);
    assert!(recovered_preview["retained"].is_null(), "{recovered_preview}");
    assert!(recovered_preview["held"].is_null(), "{recovered_preview}");
    assert_eq!(
        recovered_preview["manifest_id"].as_str(),
        recovered_etag.as_deref()
    );
    assert_eq!(recovered_preview["manifest"], recovered_manifest);
    assert_eq!(
        recovered_preview["manifest"]["release"]["version"],
        picket_api::VERSION
    );
    let recovered_status = status::view(&c.state, &old.id).await.unwrap();
    assert!(recovered_status.config_held.is_none());
    assert_eq!(
        recovered_status.release.as_ref().unwrap()["version"],
        picket_api::VERSION
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn on_demand_refresh_bounds_retries_after_failure_and_recovers_in_background() {
    use picket_core::edges::{publish::RETRY_AFTER, status};

    let time = picket_core::clock::ManualTime::new();
    let c = common::start_core_at(plain(), &time).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let b = FakeEdge::registered(&c, "edge-b").await;
    let bystander = FakeEdge::registered(&c, "edge-c").await;
    common::settled(&c).await;

    let inject_bad_request = |edge_id: &str| {
        let db = c.state.db.clone();
        let edge = edge_id.to_owned();
        async move {
            db.write(move |conn| {
                conn.execute(
                    "INSERT INTO edge_requests(edge_id, kind, request_id, requested_at)
                     VALUES (?1, 'flush_dns', CAST(x'ff' AS TEXT), ?2)",
                    [edge, picket_core::clock::host_now_ts()],
                )?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        }
    };
    let clear_bad_request = |edge_id: &str| {
        let db = c.state.db.clone();
        let edge = edge_id.to_owned();
        async move {
            db.write(move |conn| {
                conn.execute("DELETE FROM edge_requests WHERE edge_id = ?1", [edge])?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        }
    };

    // Inject a persistent per-edge render failure on `a`, commit a config change for all edges,
    // and replace both `a`'s and `b`'s keys.
    inject_bad_request(&a.id).await;
    add_profile(&c, "while-a-fails").await;
    let a2 = FakeEdge::new(&c, "edge-a");
    let b2 = FakeEdge::new(&c, "edge-b");
    replace_key(&c, &a.id, &a2.fingerprint).await;
    replace_key(&c, &b.id, &b2.fingerprint).await;

    // Concurrent fetches on failing `a2` never expose `a`'s previous-key decision and do not
    // prevent prompt publication on valid replacement `b2`.
    let (a2_results, b2_res) = tokio::join!(
        futures_util::future::join_all((0..8).map(|_| a2.manifest(None))),
        b2.manifest(None),
    );
    for (code, _, _) in &a2_results {
        assert_eq!(*code, 500, "failing replacement must not serve stale decision");
    }
    assert_eq!(b2_res.0, 200, "healthy replacement's first fetch stays prompt");
    assert!(b2_res.2["config"].is_string(), "{}", b2_res.2);
    assert_eq!(
        a.http.get(a.url(&a.config_path())).send().await.unwrap().status(),
        reqwest::StatusCode::FORBIDDEN,
        "replaced key remains rejected"
    );
    let (code, preview) = common::bundles::get(&c, &format!("/edges/{}/config", a.id)).await;
    assert_eq!(code, reqwest::StatusCode::OK);
    assert!(
        preview["manifest"].is_null() && preview["id"].is_null(),
        "previous-key decision stays hidden from preview: {preview}"
    );

    // Wait for the background publisher to complete its debounced pass and publish the profile
    // change to `bystander` while `a2` is still failing.
    assert!(
        eventually(|| async {
            c.state
                .edges
                .publisher
                .current(&bystander.id)
                .is_some_and(|p| p.config.profiles.contains_key("while-a-fails"))
        })
        .await,
        "healthy edge publishes through background loop while `a` fails"
    );
    // Clear the underlying failure while manual time has not moved: an immediate fetch stays in
    // backoff instead of running another on-demand render right away.
    clear_bad_request(&a.id).await;
    assert_eq!(
        a2.manifest(None).await.0,
        500,
        "on-demand refresh must stay bounded during the failure cooldown"
    );

    // Advance manual time so the background publisher retries and recovers `a2` without a restart
    // or manual `publisher.render()` call.
    assert!(
        eventually(|| async {
            if status::view(&c.state, &a.id).await.unwrap().config.is_some() {
                return true;
            }
            time.advance(RETRY_AFTER);
            false
        })
        .await,
        "background publisher recovers `a2` once the error clears"
    );
    let (code, _, cfg) = a2.config(None).await;
    assert_eq!(code, 200);
    assert!(cfg["profiles"]["while-a-fails"].is_object(), "{cfg}");

    // A valid replacement's first fetch is not blocked by the previous key's failure backoff.
    inject_bad_request(&a.id).await;
    let a3 = FakeEdge::new(&c, "edge-a");
    replace_key(&c, &a.id, &a3.fingerprint).await;
    assert_eq!(a3.manifest(None).await.0, 500);
    clear_bad_request(&a.id).await;
    let a4 = FakeEdge::new(&c, "edge-a");
    replace_key(&c, &a.id, &a4.fingerprint).await;
    let (code, _, manifest) = a4.manifest(None).await;
    assert_eq!(code, 200, "fresh replacement key bypasses previous key's backoff");
    assert!(manifest["config"].is_string(), "{manifest}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_install_survives_a_render_waiting_for_requests() {
    use picket_core::edges::{publish::SharedInputs, render, requests::install_now};

    let (c, _dir, _) = super::super::release::core_with_releases(&[picket_api::VERSION]).await;
    let old = FakeEdge::registered(&c, "edge-a").await;
    let mut h = hello("original");
    h["arch"] = json!("aarch64");
    let (_ws, _) = old.session(h).await;
    common::settled(&c).await;
    let model = c.state.config.model().await.unwrap();
    let shared = SharedInputs::peek(&c.state, &model).await.unwrap();
    let publisher = &c.state.edges.publisher;

    // Pause the old render at its request read. Only poll it again once the
    // replacement has requested the x86_64 release.
    let readers = common::hold_readers(&c).await;
    let inputs = publisher.edge_state(&c.state, &model.edges[&old.id], &shared);
    tokio::pin!(inputs);
    tokio::select! {
        biased;
        _ = &mut inputs => panic!("the request read should be waiting"),
        () = std::future::ready(()) => {}
    }
    drop(readers);
    let new = FakeEdge::new(&c, "edge-a");
    replace_key(&c, &old.id, &new.fingerprint).await;
    let (_new_ws, _) = new.session(hello("replacement")).await;
    let id = install_now(&c.state, &old.id, false).await.unwrap();
    let inputs = inputs.await.unwrap();
    assert_eq!(inputs.requests.install_now.as_ref().unwrap().id, id);
    let stale = render(&model, &old.id, &inputs).unwrap();
    assert!(!stale.retire.iter().any(|r| r.request_id == id));
    assert!(stale.manifest.requests.install_now.is_none());
    publisher.render(&c.state, None).await.unwrap();
    assert_eq!(new.manifest(None).await.2["requests"]["install_now"]["id"], id);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replaced_key_cannot_publish_for_its_successor() {
    use axum::extract::{Path, State};
    use axum::http::{HeaderMap, Method, StatusCode};
    use picket_core::edge_api::{EdgePeer, objects};

    let c = common::start_core(plain()).await;
    let old = FakeEdge::registered(&c, "edge-a").await;
    let new = FakeEdge::new(&c, "edge-a");
    replace_key(&c, &old.id, &new.fingerprint).await;
    common::settled(&c).await;
    let publisher = &c.state.edges.publisher;
    let before = publisher.current(&old.id).unwrap();
    // Add new work without triggering a render. Dispatch a request whose
    // authentication completed before the key change, bypassing fresh admission.
    let edge = old.id.clone();
    c.state
        .db
        .write(move |db| {
            db.execute(
                "INSERT INTO edge_requests(edge_id, kind, request_id, requested_at)
             VALUES (?1, 'flush_dns', '0123456789abcdef', ?2)",
                [edge, picket_core::clock::host_now_ts()],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let peer = EdgePeer {
        edge_id: old.id.clone(),
        edge_name: old.name,
        fingerprint: old.fingerprint,
        addr: "127.0.0.1:12345".parse().unwrap(),
    };
    let response = objects::handle(
        State(c.state.clone()),
        axum::Extension(peer),
        Method::GET,
        Path(format!("configs/{}.json", old.fp_path)),
        HeaderMap::new(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(publisher.current(&old.id).unwrap().id, before.id);
    publisher.render(&c.state, None).await.unwrap();
    assert_ne!(publisher.current(&old.id).unwrap().id, before.id);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_cannot_inherit_an_install_waiting_for_the_writer() {
    let (c, _dir, _) = super::super::release::core_with_releases(&[picket_api::VERSION]).await;
    let old = FakeEdge::registered(&c, "edge-a").await;
    let (_ws, _) = old.session(hello("original")).await;
    // Drain the hello's publication before counting submissions to the writer.
    common::settled(&c).await;
    let key = FakeEdge::new(&c, "edge-a").fingerprint;
    let id = old.id.clone();
    // Queue the key change first. The install can still read the old key
    // until we let the writer commit the replacement.
    let (go, held) = common::hold_writer(&c).await;
    let queued = c.state.db.pending_writes();
    let change = c.state.db.write(move |db| {
        let changed = db.execute("UPDATE edges SET key_sha256 = ?1 WHERE id = ?2", [key, id])?;
        Ok::<_, anyhow::Error>(changed)
    });
    let install = picket_core::edges::requests::install_now(&c.state, &old.id, false);
    let release = async {
        common::wait::poll("both writes queued", || async {
            c.state.db.pending_writes() >= queued + 2
        })
        .await;
        go.send(()).unwrap();
    };
    let (changed, result, (), ()) = tokio::join!(biased; change, install, release, held);
    assert_eq!(changed.unwrap(), 1);
    let err = result.unwrap_err();
    assert!(
        matches!(&err, picket_core::error::CoreError::Conflict(message) if message.contains("edge key changed")),
        "{err}"
    );
    let request: Option<String> = q1(
        &c,
        "SELECT request_id FROM edge_requests WHERE edge_id = ?1 AND kind = 'install_now'",
        vec![old.id],
    )
    .await;
    assert!(request.is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_change_or_a_deletion_ends_waiting_and_open_sessions() {
    // api.md §1 Key change (A1): the old key stops working at once, for a session already up and
    // for one that upgraded and still waits to send its hello.
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let rid = picket_core::edges::requests::revoke_allow(&c.state, &a.id, "a-1")
        .await
        .unwrap();
    let (mut open, _) = a.session(hello("b1")).await;
    let mut waiting = a.connect().await;
    let new = FakeEdge::new(&c, "edge-a");
    replace_key(&c, &a.id, &new.fingerprint).await;
    assert!(closed(&mut open).await, "the open session ends");
    // The waiting session's hello gets no session, and changes nothing: no status, no alert, no
    // acknowledgement of a revoke list it learned earlier, no boot.
    let mut h = hello("b2");
    h["applied"] = json!({"revoked_allows": rid});
    h["conditions"] =
        json!([{"kind": "memory_low", "since": ts(Timestamp::now() - jiff::SignedDuration::from_hours(1))}]);
    send(&mut waiting, json!({"type": "hello", "data": h})).await;
    no_welcome_for_the_key(&mut waiting).await;
    assert_ne!(
        c.state.edges.hub.live(&a.id).hello.map(|h| h.boot).as_deref(),
        Some("b2")
    );
    assert!(!alert_open(&c, &format!("edge_memory_low:{}", a.id)).await);
    let acked: Option<Option<String>> = q1(
        &c,
        "SELECT revoke_acked_at FROM temp_allows WHERE edge_id = ?1 AND allow_id = 'a-1'",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(acked, Some(None));
    let b2: Option<i64> = q1(
        &c,
        "SELECT 1 FROM edge_boots WHERE edge_id = ?1 AND boot = 'b2'",
        vec![a.id.clone()],
    )
    .await;
    assert!(b2.is_none());
    // The old key is refused on new requests (a bare 403: no edge holds it); the new key gets a
    // session.
    assert_eq!(
        a.http.get(a.url(&a.config_path())).send().await.unwrap().status(),
        reqwest::StatusCode::FORBIDDEN
    );
    let (_ws, _) = new.session(hello("b3")).await;

    // A deleted edge: its open session ends, a waiting one gets nothing.
    let d = FakeEdge::registered(&c, "edge-d").await;
    let (mut open_d, _) = d.session(hello("d1")).await;
    let mut waiting_d = d.connect().await;
    c.state
        .config
        .apply(EntityKind::Edge, Op::Delete(d.id.clone()), Actor::cli(), None)
        .await
        .unwrap();
    assert!(closed(&mut open_d).await);
    send(&mut waiting_d, json!({"type": "hello", "data": hello("d2")})).await;
    no_welcome_for_the_key(&mut waiting_d).await;
    let d2: Option<i64> = q1(
        &c,
        "SELECT 1 FROM edge_boots WHERE edge_id = ?1 AND boot = 'd2'",
        vec![d.id.clone()],
    )
    .await;
    assert!(d2.is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn websocket_sessions_keep_their_connection_share() {
    // README §2 Bounded (A3): an upgraded session keeps its connection's share of the port, so
    // sessions waiting for their hello can't push one address past its share.
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let mut held = Vec::new();
    for _ in 0..picket_core::edge_api::MAX_CONNECTIONS_PER_IP {
        held.push(a.connect().await);
    }
    assert!(
        a.http.get(a.url(&a.config_path())).send().await.is_err(),
        "this address's share is held by its sessions"
    );
    drop(held);
    assert!(
        eventually(|| async { a.http.get(a.url(&a.config_path())).send().await.is_ok() }).await,
        "the share comes back when the sessions end"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn session_messages_are_stored_at_a_capped_rate() {
    // README §2 Bounded, api.md §3 (A4): heartbeats sooner than the interval after the last
    // stored one only update the live copy; hellos are admitted at a capped rate per edge.
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (mut ws, _) = a.session(hello("b1")).await;
    let now = Timestamp::now();
    for i in 0..5u64 {
        let hb = heartbeat(
            "b1",
            now + jiff::SignedDuration::from_secs(i as i64),
            1000 * (i + 1),
            10 * i,
        );
        send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    }
    assert!(
        eventually(|| async {
            c.state
                .edges
                .hub
                .live(&a.id)
                .heartbeat
                .is_some_and(|h| h.up_ms == 5000)
        })
        .await,
        "the live copy shows the last heartbeat"
    );
    let edge = a.id.clone();
    let samples: i64 = c
        .state
        .metrics_db
        .read(move |conn| {
            conn.query_row("SELECT count(*) FROM samples WHERE edge_id = ?1", [edge], |r| {
                r.get(0)
            })
            .map_err(anyhow::Error::from)
        })
        .await
        .unwrap();
    assert_eq!(samples, 1, "one heartbeat stored per interval");
    let stored: Option<String> = q1(
        &c,
        "SELECT heartbeat_json FROM edge_status WHERE edge_id = ?1",
        vec![a.id.clone()],
    )
    .await;
    let stored: Value = serde_json::from_str(&stored.unwrap()).unwrap();
    assert_eq!(stored["up_ms"], 1000);
    drop(ws);
    // A reconnect loop with a fresh boot each time: a burst, then refused.
    let mut welcomed = 0;
    for i in 0..15 {
        let mut ws = a.connect().await;
        send(&mut ws, json!({"type": "hello", "data": hello(&format!("r{i}"))})).await;
        match recv_type(&mut ws, "welcome").await {
            Ok(_) => welcomed += 1,
            Err(e) => assert_eq!(e.close_code(), Some(1013), "r{i}: refused for the rate: {e:?}"),
        }
    }
    let burst = picket_core::edges::hub::HELLO_BURST as i64;
    assert_eq!(welcomed, burst - 1, "the first session took one hello");
    let boots: Option<i64> = q1(
        &c,
        "SELECT count(*) FROM edge_boots WHERE edge_id = ?1",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(boots, Some(burst));
}

#[tokio::test(flavor = "multi_thread")]
async fn hellos_from_a_replaced_key_spend_none_of_the_edges_tokens() {
    // README §2 Bounded, api.md §1 (CC6): an edge's hello tokens are taken only by hellos from
    // its registered key, so sessions of an old key that upgraded before the key change can't
    // lock the edge's new key out.
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let burst = picket_core::edges::hub::HELLO_BURST as usize;
    let mut waiting = Vec::new();
    for _ in 0..burst {
        waiting.push(a.connect().await);
    }
    let new = FakeEdge::new(&c, "edge-a");
    replace_key(&c, &a.id, &new.fingerprint).await;
    for (i, ws) in waiting.iter_mut().enumerate() {
        send(ws, json!({"type": "hello", "data": hello(&format!("old{i}"))})).await;
        no_welcome_for_the_key(ws).await;
    }
    drop(waiting);
    let mut ws = new.connect().await;
    send(&mut ws, json!({"type": "hello", "data": hello("b1")})).await;
    recv_type(&mut ws, "welcome")
        .await
        .expect("the new key gets its session");
}

/// Sends a hello on each of `edge`'s waiting sessions at once; each is closed for its key (1008),
/// none for the rate (1013).
async fn refused_for_the_key(edge: &FakeEdge, waiting: &mut [common::edge::Ws]) {
    for (i, ws) in waiting.iter_mut().enumerate() {
        send(
            ws,
            json!({"type": "hello", "data": hello(&format!("{}-{i}", edge.id))}),
        )
        .await;
    }
    for ws in waiting.iter_mut() {
        assert_eq!(
            common::edge::close_code(ws).await,
            Some(1008),
            "closed for the key"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_change_takes_effect_with_its_commit() {
    // #102: the key registry refreshes on the writer with the commit, so a replaced key, or a
    // deleted edge's, is refused from the moment the change commits. Its hellos, all sent at
    // once, are each closed for the key (1008), never for the rate (1013): none registers or
    // spends the edge's tokens on a registry the change hasn't reached, and the new key gets its
    // session.
    let c = common::start_core(plain()).await;
    let hub = &c.state.edges.hub;
    let burst = picket_core::edges::hub::HELLO_BURST as usize;

    let a = FakeEdge::registered(&c, "edge-a").await;
    let mut waiting = Vec::new();
    for _ in 0..burst {
        waiting.push(a.connect().await);
    }
    let new = FakeEdge::new(&c, "edge-a");
    replace_key(&c, &a.id, &new.fingerprint).await;
    assert!(
        !hub.pins(&a.id, &a.fingerprint),
        "the old key is refused as soon as the change commits"
    );
    assert!(hub.pins(&a.id, &new.fingerprint));
    refused_for_the_key(&a, &mut waiting).await;
    assert_eq!(hub.hellos_refused(), 0, "refused for the key, never for the rate");
    let mut ws = new.connect().await;
    send(&mut ws, json!({"type": "hello", "data": hello("b1")})).await;
    recv_type(&mut ws, "welcome")
        .await
        .expect("the new key gets its session");

    let d = FakeEdge::registered(&c, "edge-d").await;
    let mut waiting = Vec::new();
    for _ in 0..burst {
        waiting.push(d.connect().await);
    }
    c.state
        .config
        .apply(EntityKind::Edge, Op::Delete(d.id.clone()), Actor::cli(), None)
        .await
        .unwrap();
    assert!(
        !hub.pins(&d.id, &d.fingerprint),
        "a deleted edge's key is refused as soon as the deletion commits"
    );
    refused_for_the_key(&d, &mut waiting).await;
    assert_eq!(hub.hellos_refused(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stale_registry_asks_the_database() {
    // #102: when a commit's refresh fails, the registry may still pin a replaced key. Marked
    // stale, it vouches for nothing: the old key's hellos are closed for the key (1008) before
    // they take a token, the new key and another edge get their sessions, confirmed by the
    // database.
    let c = common::start_core(plain()).await;
    let hub = &c.state.edges.hub;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let b = FakeEdge::registered(&c, "edge-b").await;
    let mut waiting = Vec::new();
    for _ in 0..picket_core::edges::hub::HELLO_BURST as usize {
        waiting.push(a.connect().await);
    }
    let new = FakeEdge::new(&c, "edge-a");
    replace_key(&c, &a.id, &new.fingerprint).await;
    // The watch has handled the change, so nothing refreshes the registry below.
    let committed = *c.state.config.subscribe().borrow();
    let mut seen = c.state.edges.config_seen.subscribe();
    tokio::time::timeout(Duration::from_secs(10), seen.wait_for(|g| *g >= committed))
        .await
        .expect("the edge watch handles the key change")
        .unwrap();
    // The registry as a failed refresh leaves it: the old key still pinned, marked stale.
    hub.note_registered(
        &picket_core::edges::hub::Registered {
            id: a.id.clone(),
            name: "edge-a".into(),
            fingerprint: a.fingerprint.clone(),
        },
        &hub.registry_generation(),
    );
    hub.mark_registry_stale();
    assert!(hub.pins(&a.id, &a.fingerprint) && hub.registry_stale());
    refused_for_the_key(&a, &mut waiting).await;
    assert_eq!(hub.hellos_refused(), 0, "refused for the key, never for the rate");
    for (edge, boot) in [(&new, "n1"), (&b, "b1")] {
        let mut ws = edge.connect().await;
        send(&mut ws, json!({"type": "hello", "data": hello(boot)})).await;
        recv_type(&mut ws, "welcome")
            .await
            .unwrap_or_else(|e| panic!("{boot}: confirmed by the database: {e:?}"));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_heartbeat_interval_runs_from_arrival_not_from_a_late_commit() {
    // README §2 Bounded, api.md §3 (CC7): a heartbeat is stored when the interval has passed
    // since the last stored one arrived, however long the writer took to commit it.
    let c = common::start_core(plain()).await;
    let interval = Duration::from_secs(1);
    c.state.edges.hub.set_heartbeat_interval(interval);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (mut ws, _) = a.session(hello("b1")).await;
    let (release, rx) = std::sync::mpsc::channel::<()>();
    let (entered_tx, entered) = tokio::sync::oneshot::channel();
    let db = c.state.db.clone();
    let held = tokio::spawn(async move {
        db.write(move |_| {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test synchronization channel where peer may already have exited"
            )]
            let _ = entered_tx.send(());
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test wait bounded by timeout; timeout expiry is expected"
            )]
            let _ = rx.recv_timeout(Duration::from_secs(30));
            Ok::<_, anyhow::Error>(())
        })
        .await
    });
    entered.await.expect("the writer is held");
    let queued = c.state.db.pending_writes();
    let t0 = Timestamp::now();
    send(
        &mut ws,
        json!({"type": "heartbeat", "data": heartbeat("b1", t0, 1000, 1)}),
    )
    .await;
    // The first heartbeat has arrived once its write waits for the writer (other core work
    // may queue a write too) …
    common::wait::poll("the first heartbeat's write waits for the writer", || async {
        c.state.db.pending_writes() > queued
    })
    .await;
    let queued = tokio::time::Instant::now();
    // … and the writer commits it only once the interval has passed since then …
    common::wait::poll("the interval passes with the first heartbeat queued", || async {
        queued.elapsed() >= interval
    })
    .await;
    release.send(()).unwrap();
    held.await.unwrap().unwrap();
    let first = || c.state.edges.hub.live(&a.id);
    common::wait::poll("the first heartbeat is stored", || async {
        first().heartbeat.is_some_and(|h| h.up_ms == 1000)
    })
    .await;
    // Its write, which saw it stored, has ended once the writer runs a later one.
    c.state.db.write(|_| Ok::<_, anyhow::Error>(())).await.unwrap();
    // … so the second, right after the commit, arrives the interval after the first, but much
    // less than the interval after the first's commit. (Core stamps a heartbeat's arrival
    // before the time it records; past that time plus the interval, the interval has passed
    // since the arrival, whatever else queued above.)
    let arrived = first().heartbeat_at.expect("the first heartbeat's time");
    common::wait::poll(
        "the interval passes since the first heartbeat arrived",
        || async { Timestamp::now() >= arrived + interval },
    )
    .await;
    send(
        &mut ws,
        json!({"type": "heartbeat", "data": heartbeat("b1", t0 + jiff::SignedDuration::from_secs(2), 3000, 2)}),
    )
    .await;
    assert!(
        eventually(|| async {
            c.state
                .edges
                .hub
                .live(&a.id)
                .heartbeat
                .is_some_and(|h| h.up_ms == 3000)
        })
        .await
    );
    let stored: Option<String> = q1(
        &c,
        "SELECT heartbeat_json FROM edge_status WHERE edge_id = ?1",
        vec![a.id.clone()],
    )
    .await;
    let stored: Value = serde_json::from_str(&stored.unwrap()).unwrap();
    assert_eq!(stored["up_ms"], 3000, "the second heartbeat was stored");
}

/// A heartbeat that comes before the storage interval is over is stored only for what an administrator
/// waits to see, such as another state of the Guard.
#[tokio::test(flavor = "multi_thread")]
async fn a_changed_guard_is_stored_before_the_interval_ends() {
    let c = common::start_core(plain()).await;
    let hub = &c.state.edges.hub;
    hub.set_heartbeat_interval(std::time::Duration::from_secs(3600));
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (mut ws, _) = a.session(hello("b1")).await;
    // The time of the last heartbeat stored after each of these.
    let mut stored_at = vec![];
    for (up_ms, installed) in [
        (1000, None),
        (2000, None),
        (3000, Some(true)),
        (4000, Some(true)),
        (5000, None),
    ] {
        let mut hb = heartbeat("b1", "2026-11-13T10:00:00Z".parse().unwrap(), up_ms, 0);
        if let Some(installed) = installed {
            hb["guard"] = json!({"installed": installed});
        }
        send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
        let taken = || async { hub.live(&a.id).heartbeat.is_some_and(|h| h.up_ms == up_ms) };
        assert!(eventually(taken).await);
        let sql = "SELECT heartbeat_json FROM edge_status WHERE edge_id = ?1";
        let stored: Option<String> = q1(&c, sql, vec![a.id.clone()]).await;
        let stored: Value = serde_json::from_str(&stored.unwrap()).unwrap();
        stored_at.push(stored["up_ms"].as_u64().unwrap());
    }
    assert_eq!(stored_at, [1000, 1000, 3000, 3000, 5000]);
}

/// The versions an edge ran before are kept beside those it runs now, so that their lists stay a while. A
/// heartbeat that names the same ones again changes nothing. What the Guard found is kept too, until it is over.
#[tokio::test(flavor = "multi_thread")]
async fn a_heartbeat_keeps_the_versions_before_and_the_guards_findings() {
    let c = common::start_core(plain()).await;
    let hub = &c.state.edges.hub;
    hub.set_heartbeat_interval(std::time::Duration::ZERO);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (mut ws, _) = a.session(hello("b1")).await;
    let [first, second] = [b"first", b"other"].map(|x| {
        let id = picket_api::ids::object_id(x);
        picket_api::ids::short_id(&id).to_string()
    });
    let mut seen = vec![];
    for (up_ms, config, repaired, failures) in [
        (1000, &first, json!([]), json!([])),
        (2000, &second, json!(["nat"]), json!([])),
        (3000, &second, json!(["nat"]), json!(["forward"])),
        (4000, &second, json!([]), json!([])),
    ] {
        let mut hb = heartbeat("b1", "2026-11-13T10:00:00Z".parse().unwrap(), up_ms, 0);
        hb["versions"] = json!({"config": config, "bundles": {}});
        hb["guard"] = json!({"state": "ok", "repaired_issues": repaired, "failures": failures});
        send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
        let sql = "SELECT json_extract(heartbeat_json, '$.up_ms') FROM edge_status WHERE edge_id = ?1";
        let stored = || async { q1::<Option<u64>>(&c, sql, vec![a.id.clone()]).await == Some(Some(up_ms)) };
        assert!(eventually(stored).await);
        let sql =
            "SELECT json_extract(previous_versions_json, '$.config') FROM edge_status WHERE edge_id = ?1";
        let before: Option<Option<String>> = q1(&c, sql, vec![a.id.clone()]).await;
        let all = picket_core::edges::statuses(&c.state).await.unwrap();
        let guard = all.into_iter().find(|s| s.edge == a.id).unwrap().guard.unwrap();
        seen.push((before.flatten(), guard.repaired_issues, guard.failures));
    }
    let list = |l: &[&str]| l.iter().map(ToString::to_string).collect::<Vec<_>>();
    let first = Some(first);
    assert_eq!(
        seen,
        [
            (None, list(&[]), list(&[])),
            (first.clone(), list(&["nat"]), list(&[])),
            (first.clone(), list(&["nat"]), list(&["forward"])),
            (first, list(&[]), list(&[])),
        ]
    );
}

/// The edge keeps a repair of its redirect until core has taken it: core says so for each verified one that
/// a hello brings, and for no other.
#[tokio::test(flavor = "multi_thread")]
async fn a_hello_with_verified_repairs_is_answered() {
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let repair =
        |at: &str, verified: bool| json!({"repaired": {"detected_at": at, "fully_verified": verified}});
    let mut h = hello("b1");
    h["applied"] = json!({"controller_nat": {
        "k1": repair("2026-11-13T10:00:00Z", true),
        "k2": repair("2026-11-13T10:00:01Z", false),
        "k3": {},
    }});
    let (mut ws, _) = a.session(h).await;
    let ack = recv_type(&mut ws, "ack_nat_repairs").await.expect("an answer");
    assert_eq!(ack, json!([{"key": "k1", "detected_at": "2026-11-13T10:00:00Z"}]));
}
