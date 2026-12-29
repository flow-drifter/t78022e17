//! The release offer (build-and-test.md §5 "Release offer"; core.md §5, edge.md §14): a signed
//! test release registered at start; an older, a newer and a current edge; Update with
//! `auto_update` off; a bundled release failing its signature.

use crate::common;

use std::io::Cursor;
use std::path::Path;

use common::edge::{FakeEdge, eventually, heartbeat, hello, send};
use jiff::Timestamp;
use picket_core::config::model::EntityKind;
use picket_core::config::{Actor, Op};
use serde_json::json;

const VERSION: &str = picket_api::VERSION;

/// Write three different payloads. Return the exact bytes of the signed manifest.
pub(super) fn write_release(
    dir: &Path,
    arch: &str,
    sk: &minisign::SecretKey,
    pk: &minisign::PublicKey,
    comment: &str,
) -> Vec<u8> {
    write_release_of(dir, VERSION, arch, sk, pk, comment)
}

/// [`write_release`] for `version` (its bytes differ per version).
fn write_release_of(
    dir: &Path,
    version: &str,
    arch: &str,
    sk: &minisign::SecretKey,
    pk: &minisign::PublicKey,
    comment: &str,
) -> Vec<u8> {
    let d = dir.join(version).join(format!("picket-edge-{version}-{arch}"));
    std::fs::create_dir_all(&d).unwrap();
    let manifest = picket_release::generate(version, arch, |name| {
        let path = d.join(name);
        std::fs::write(&path, format!("{name} {version} {arch}").repeat(5000))?;
        std::fs::File::open(path)
    })
    .unwrap();
    let sig = minisign::sign(Some(pk), sk, Cursor::new(&manifest), Some(comment), None).unwrap();
    std::fs::write(d.join("manifest.json"), &manifest).unwrap();
    std::fs::write(d.join("manifest.json.minisig"), sig.to_string()).unwrap();
    manifest
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signed_release_is_offered_per_edge_and_served() {
    let kp = minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519).unwrap();
    let rel = tempfile::tempdir().unwrap();
    let manifest = write_release(
        rel.path(),
        "x86_64",
        &kp.sk,
        &kp.pk,
        &format!("picket-edge-manifest {VERSION} x86_64"),
    );
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            release_dir: rel.path().to_path_buf(),
            release_keys: vec![kp.pk.to_base64()],
            ..Default::default()
        },
    )
    .await;
    let offer = c.state.edges.releases.offer().expect("a release is offered");
    assert_eq!(offer.version, VERSION);
    let b3 = picket_api::ids::object_id(&manifest);
    assert_eq!(offer.manifests.get("x86_64"), Some(&b3));
    assert!(!offer.manifests.contains_key("aarch64"));

    // An edge with the oldest build that the floor lets through is offered core's version.
    let old = FakeEdge::registered(&c, "old").await;
    let mut h = hello("b1");
    h["edge_version"] = json!(format!("{}-0", picket_core::instance::UPGRADE_FLOOR));
    let (_ws1, _) = old.session(h).await;
    assert!(eventually(|| async { old.config(None).await.2["release"]["version"] == VERSION }).await);
    let cfg = old.config(None).await.2;
    assert_eq!(cfg["release"]["blake3"], b3.as_str());
    assert_eq!(cfg["release"]["auto_update"], true);
    assert!(cfg["requests"]["install_now"].is_null());

    // A newer edge (after a core rollback) is offered core's release, with nothing that asks it
    // to downgrade on core's own account, auto_update or not (#184): the router keeps serving
    // with the release it runs.
    let newer = FakeEdge::registered(&c, "newer").await;
    let mut h = hello("b2");
    h["edge_version"] = json!("999.0.0");
    h["updates_enabled"] = json!(true);
    let (_ws2, _) = newer.session(h).await;
    assert!(eventually(|| async { newer.config(None).await.2["release"]["version"] == VERSION }).await);
    let cfg = newer.config(None).await.2;
    assert_eq!(cfg["release"]["auto_update"], true);
    assert!(cfg["release"].get("rollback").is_none(), "{}", cfg["release"]);
    assert!(cfg["requests"]["install_now"].is_null());
    // The operator sees both versions and that bringing them together is a downgrade to ask for.
    let view = picket_core::edges::status::view(&c.state, &newer.id)
        .await
        .unwrap();
    let rs = serde_json::to_value(&view.release_state).unwrap();
    assert_eq!(
        rs,
        json!({"core_version": VERSION, "offered": VERSION, "running": "999.0.0",
               "relation": "edge_newer", "next": "downgrade"})
    );
    // An edge that reports the offered release as blocked is said to block it, until a heartbeat
    // says otherwise.
    use picket_core::edges::status::ReleaseNext;
    let blocking = FakeEdge::registered(&c, "blocking").await;
    let next = async || {
        picket_core::edges::status::view(&c.state, &blocking.id)
            .await
            .unwrap()
            .release_state
            .next
    };
    let mut h = hello("b3");
    h["edge_version"] = json!("999.0.0");
    h["updates_enabled"] = json!(true);
    h["blocked_release"] = json!(VERSION);
    let (mut ws3, _) = blocking.session(h).await;
    assert!(eventually(|| async { next().await == ReleaseNext::Blocked }).await);
    let hb = heartbeat("b3", c.state.clock.now(), 1000, 0);
    send(&mut ws3, json!({"type": "heartbeat", "data": hb})).await;
    assert!(eventually(|| async { next().await == ReleaseNext::Downgrade }).await);
    // Update alone doesn't downgrade: it is refused, and nothing is requested.
    let e = picket_core::edges::requests::install_now(&c.state, &newer.id, false)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("downgrade"), "{e}");
    assert!(
        matches!(
            e,
            picket_core::error::CoreError::ConflictCode("would_downgrade", _)
        ),
        "the refusal has a code of its own: {e:?}"
    );
    assert!(
        picket_core::edges::status::view(&c.state, &newer.id)
            .await
            .unwrap()
            .requests
            .is_empty(),
        "nothing was requested"
    );
    // Asked for as a downgrade, the offer carries the request, which names the release to leave.
    let req = picket_core::edges::requests::install_now(&c.state, &newer.id, true)
        .await
        .unwrap();
    assert!(
        eventually(|| async {
            let cfg = newer.config(None).await.2;
            cfg["requests"]["install_now"]["downgrade_from"] == "999.0.0"
                && cfg["requests"]["install_now"]["id"] == req.as_str()
                && cfg["requests"]["install_now"]["version"] == VERSION
        })
        .await
    );
    // Once the edge runs another release than the one it was asked to leave, the same request
    // no longer asks for a downgrade: here core's own release, so there is nothing left to do.
    let (_ws2b, _) = newer.session(hello("b2b")).await;
    assert!(
        eventually(|| async {
            let cfg = newer.config(None).await.2;
            cfg["requests"]["install_now"]["id"] == req.as_str()
                && cfg["requests"]["install_now"].get("downgrade_from").is_none()
        })
        .await
    );
    let view = picket_core::edges::status::view(&c.state, &newer.id)
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_value(&view.release_state).unwrap()["relation"],
        "same"
    );

    // A current edge: offered its own version (it installs nothing).
    let cur = FakeEdge::registered(&c, "current").await;
    let (_ws3, _) = cur.session(hello("b3")).await;
    assert!(eventually(|| async { cur.config(None).await.2["release"]["version"] == VERSION }).await);

    // An edge on another architecture gets no offer.
    let arm = FakeEdge::registered(&c, "arm").await;
    let mut h = hello("b4");
    h["arch"] = json!("aarch64");
    let (_ws4, _) = arm.session(h).await;
    // Its hello marked its config for a render before the welcome: once the publisher is idle,
    // that render is done.
    common::wait::settled(&c).await;
    assert!(arm.config(None).await.2["release"].is_null());

    // The manifest and its signature are served (immutable, ETag = BLAKE3).
    let r = old
        .get(&format!("/objects/releases/{VERSION}/x86_64/manifest.json"))
        .await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["etag"], format!("\"{b3}\"").as_str());
    assert_eq!(r.bytes().await.unwrap().as_ref(), manifest.as_slice());
    let r = old
        .get(&format!(
            "/objects/releases/{VERSION}/x86_64/manifest.json.minisig"
        ))
        .await;
    assert_eq!(r.status(), 200);
    assert!(
        r.text()
            .await
            .unwrap()
            .contains(&format!("picket-edge-manifest {VERSION} x86_64"))
    );
    assert_eq!(
        old.get(&format!("/objects/releases/{VERSION}/aarch64/manifest.json"))
            .await
            .status(),
        404
    );

    // Update with auto_update off: install_now with the offered release's version and BLAKE3.
    let mut body = c
        .state
        .config
        .model_of(EntityKind::Edge)
        .await
        .unwrap()
        .edges
        .get(&old.id)
        .cloned()
        .map(|e| serde_json::to_value(e).unwrap())
        .unwrap();
    body["auto_update"] = json!(false);
    c.state
        .config
        .apply(
            EntityKind::Edge,
            Op::Update(old.id.clone(), body),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
    let id = picket_core::edges::requests::install_now(&c.state, &old.id, false)
        .await
        .unwrap();
    assert!(
        eventually(|| async {
            let cfg = old.config(None).await.2;
            cfg["release"]["auto_update"] == false
                && cfg["requests"]["install_now"]["id"] == id.as_str()
                && cfg["requests"]["install_now"]["blake3"] == b3.as_str()
                && cfg["requests"]["install_now"]["version"] == VERSION
        })
        .await
    );
    assert!(
        !c.state
            .alerts
            .get_by_key("release_invalid")
            .await
            .unwrap()
            .is_some_and(|a| a.state == picket_core::alerts::AlertState::Open)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bundled_release_failing_its_check_offers_nothing_and_alerts() {
    let kp = minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519).unwrap();
    let other = minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519).unwrap();
    let rel = tempfile::tempdir().unwrap();
    // Signed by another key than core's release_keys.
    write_release(
        rel.path(),
        "x86_64",
        &other.sk,
        &other.pk,
        &format!("picket-edge-manifest {VERSION} x86_64"),
    );
    // Signed by the right key, but its trusted comment names another architecture.
    write_release(
        rel.path(),
        "aarch64",
        &kp.sk,
        &kp.pk,
        &format!("picket-edge-manifest {VERSION} x86_64"),
    );
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            release_dir: rel.path().to_path_buf(),
            release_keys: vec![kp.pk.to_base64()],
            ..Default::default()
        },
    )
    .await;
    assert!(c.state.edges.releases.offer().is_none());
    let a = c
        .state
        .alerts
        .get_by_key("release_invalid")
        .await
        .unwrap()
        .expect("release_invalid");
    assert_eq!(a.state, picket_core::alerts::AlertState::Open);
    let e = FakeEdge::registered(&c, "e").await;
    let (_ws, _) = e.session(hello("b1")).await;
    assert!(e.config(None).await.2["release"].is_null());
    assert_eq!(
        e.get(&format!("/objects/releases/{VERSION}/x86_64/manifest.json"))
            .await
            .status(),
        404
    );
    assert!(
        picket_core::edges::requests::install_now(&c.state, &e.id, false)
            .await
            .is_err()
    );
    // An unknown edge is 404 before the missing offer is reported (#344).
    assert!(matches!(
        picket_core::edges::requests::install_now(&c.state, "nope", false).await,
        Err(picket_core::error::CoreError::NotFound(_))
    ));

    // A release that passes its check resolves the alert.
    write_release(
        rel.path(),
        "x86_64",
        &kp.sk,
        &kp.pk,
        &format!("picket-edge-manifest {VERSION} x86_64"),
    );
    write_release(
        rel.path(),
        "aarch64",
        &kp.sk,
        &kp.pk,
        &format!("picket-edge-manifest {VERSION} aarch64"),
    );
    c.state.edges.releases.register(&c.state).await.unwrap();
    assert!(c.state.edges.releases.offer().is_some());
    let a = c
        .state
        .alerts
        .get_by_key("release_invalid")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(a.state, picket_core::alerts::AlertState::Resolved);
}

/// Runs one retention job to its end (heavy lane, P3).
async fn run_retention(c: &common::Core) {
    let mut signals = common::wait::Signals::of(&c.state);
    let before = c.state.scheduler.heavy.stats().completed;
    c.state.scheduler.heavy.submit(
        picket_core::scheduler::Priority::P3,
        Box::new(picket_core::retention::RetentionJob::of(&c.state, false)),
    );
    signals
        .until("the retention job to finish", || async {
            let s = c.state.scheduler.heavy.stats();
            s.completed > before && s.queued == 0 && s.running.is_none()
        })
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn releases_nothing_offers_go_72_hours_after_they_stop_being_offered() {
    // storage.md §4 names no retention for `edge_releases` (a spec gap; every core upgrade adds
    // one, README §2 Bounded): `edges::releases::ReleaseRetention` keeps core's own release and
    // every one a config core may still serve offers, drops the others' rows 72 h after
    // retention first found nothing offering them (never from `added_at`: a core rollback's own
    // release is old), then every blob nothing names. A blob another row still names stays.
    let kp = minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519).unwrap();
    let rel = tempfile::tempdir().unwrap();
    let manifest = write_release(
        rel.path(),
        "x86_64",
        &kp.sk,
        &kp.pk,
        &format!("picket-edge-manifest {VERSION} x86_64"),
    );
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            release_dir: rel.path().to_path_buf(),
            release_keys: vec![kp.pk.to_base64()],
            ..Default::default()
        },
    )
    .await;
    c.state.clock.pin(true);
    let b3 = picket_api::ids::object_id(&manifest);
    let long_ago = picket_core::util::ts(&(Timestamp::now() - jiff::SignedDuration::from_hours(24 * 30)));
    let dir = c.state.data_dir.clone();
    let b3_core = b3.clone();
    // An earlier core's release, one whose row names the bytes of core's own, and a release blob
    // no row names (a registration replaced it).
    let (old_b3, orphan) = c
        .state
        .db
        .write(move |conn| {
            let tx = conn.transaction()?;
            let kind = picket_core::blobs::kind::RELEASE;
            let old = picket_core::blobs::put(&tx, jiff::Timestamp::now(), &dir, kind, b"an older edge release")?;
            let orphan = picket_core::blobs::put(&tx, jiff::Timestamp::now(), &dir, kind, b"a replaced edge release")?;
            for (version, blob) in [("0.0.1", &old), ("0.0.2", &b3_core)] {
                tx.execute(
                    "INSERT INTO edge_releases(version, arch, blob, minisig, added_at, edge_blob, helper_blob, updater_blob, suricata_blob) VALUES (?1, 'x86_64', ?2, 'sig', ?3, ?2, ?2, ?2, ?2)",
                    rusqlite::params![version, blob, long_ago],
                )?;
            }
            tx.commit()?;
            Ok::<_, anyhow::Error>((old, orphan))
        })
        .await
        .unwrap();
    let e = FakeEdge::registered(&c, "e").await;
    let (_ws, _) = e.session(hello("b1")).await;
    let path = |v: &str| format!("/objects/releases/{v}/x86_64/manifest.json");
    let versions = || async {
        c.state
            .db
            .read(|conn| {
                let mut st = conn.prepare("SELECT version FROM edge_releases ORDER BY version")?;
                let v = st
                    .query_map([], |r| r.get(0))?
                    .collect::<rusqlite::Result<Vec<String>>>()?;
                Ok::<_, anyhow::Error>(v)
            })
            .await
            .unwrap()
    };
    let stored = |b: &str| {
        let p = picket_core::blobs::path(&c.state.data_dir, b).unwrap();
        let (db, b) = (c.state.db.clone(), b.to_string());
        async move {
            let row = db
                .read(move |conn| picket_core::blobs::info(conn, &b))
                .await
                .unwrap();
            (row.is_some(), p.exists())
        }
    };

    let backdate = |sql: &'static str| {
        let db = c.state.db.clone();
        async move {
            let at = picket_core::util::ts(&(Timestamp::now() - jiff::SignedDuration::from_hours(73)));
            db.write(move |conn| {
                conn.execute(sql, rusqlite::params![at, VERSION])?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        }
    };

    // Nothing offers the older ones, as retention finds now: they stay (and are served) for 72 h
    // from here, however long ago core began offering its own. The blob no row names goes.
    backdate("UPDATE edge_releases SET added_at = ?1 WHERE version = ?2").await;
    run_retention(&c).await;
    assert_eq!(c.state.scheduler.heavy.stats().failed, 0);
    assert_eq!(versions().await, vec!["0.0.1", "0.0.2", VERSION]);
    assert_eq!(stored(&old_b3).await, (true, true));
    assert_eq!(stored(&orphan).await, (false, false));
    assert_eq!(e.get(&path("0.0.1")).await.status(), 200);

    // 72 h after they stopped being offered, only core's own rows stay.
    backdate("UPDATE edge_releases SET unoffered_at = ?1 WHERE version <> ?2").await;
    // A run that can't finish removing their blobs doesn't bring them back without their files.
    let db = &c.state.db;
    let execute = |sql: &'static str| async move {
        db.write(move |conn| Ok::<_, anyhow::Error>(conn.execute_batch(sql)?))
            .await
            .unwrap();
    };
    execute("CREATE TRIGGER fails AFTER DELETE ON blobs BEGIN SELECT RAISE(ABORT, 'x'); END").await;
    {
        use picket_core::retention::{RetentionCx, RetentionHook};
        let hook = picket_core::edges::releases::ReleaseRetention::of(&c.state);
        assert!(hook.step(&RetentionCx::of(&c.state)).await.is_err());
    }
    execute("DROP TRIGGER fails").await;
    assert_eq!(versions().await, vec![VERSION]);
    run_retention(&c).await;
    assert_eq!(c.state.scheduler.heavy.stats().failed, 0);
    assert_eq!(versions().await, vec![VERSION]);
    assert_eq!(stored(&old_b3).await, (false, false));
    assert_eq!(stored(&b3).await, (true, true), "core's own release stays");
    assert_eq!(e.get(&path("0.0.1")).await.status(), 404);
    let r = e.get(&path(VERSION)).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.bytes().await.unwrap().as_ref(), manifest.as_slice());
}

/// Core with the signed releases of `versions` (x86_64) in its release directory; it registers
/// its own (`VERSION`) at start.
pub(super) async fn core_with_releases(versions: &[&str]) -> (common::Core, tempfile::TempDir, Vec<Vec<u8>>) {
    core_with_releases_on(versions, None).await
}

/// [`core_with_releases`], on the manual clock `time` when given.
async fn core_with_releases_on(
    versions: &[&str],
    time: Option<&picket_core::clock::ManualTime>,
) -> (common::Core, tempfile::TempDir, Vec<Vec<u8>>) {
    let kp = minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519).unwrap();
    let rel = tempfile::tempdir().unwrap();
    let manifests = versions
        .iter()
        .map(|v| {
            write_release_of(
                rel.path(),
                v,
                "x86_64",
                &kp.sk,
                &kp.pk,
                &format!("picket-edge-manifest {v} x86_64"),
            )
        })
        .collect();
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            release_dir: rel.path().to_path_buf(),
            release_keys: vec![kp.pk.to_base64()],
            time: time.cloned(),
            ..Default::default()
        },
    )
    .await;
    c.state.clock.pin(true);
    (c, rel, manifests)
}

/// #279: release retention reads core's clock. A release nothing offers is marked unoffered at
/// core's time and goes once core's clock is 72 h past that; core's own release stays.
#[tokio::test(flavor = "multi_thread")]
async fn release_retention_follows_core_clock() {
    const OLD: &str = "0.0.1";
    let time = picket_core::clock::ManualTime::new();
    let (c, _rel, _tars) = core_with_releases_on(&[OLD, VERSION], Some(&time)).await;
    common::settled(&c).await;
    c.state
        .edges
        .releases
        .register_version(&c.state, OLD)
        .await
        .unwrap();
    c.state.edges.releases.register(&c.state).await.unwrap();
    let rows = |v: &'static str| {
        c.state.db.read(move |conn| {
            Ok::<_, anyhow::Error>(conn.query_row(
                "SELECT count(*), max(unoffered_at) FROM edge_releases WHERE version = ?1",
                [v],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Option<String>>(1)?)),
            )?)
        })
    };
    run_retention(&c).await;
    let marked = c.state.clock.now_ts();
    let (n, unoffered) = rows(OLD).await.unwrap();
    assert!(n > 0);
    assert_eq!(unoffered, Some(marked), "unoffered at core's time");

    let keep = picket_core::edges::releases::OTHER_VERSION_KEEP;
    time.advance(keep - std::time::Duration::from_secs(60));
    run_retention(&c).await;
    assert!(rows(OLD).await.unwrap().0 > 0, "kept inside 72 h on core's clock");
    time.advance(std::time::Duration::from_secs(120));
    run_retention(&c).await;
    assert_eq!(c.state.scheduler.heavy.stats().failed, 0);
    assert_eq!(rows(OLD).await.unwrap().0, 0, "gone 72 h after on core's clock");
    assert!(rows(VERSION).await.unwrap().0 > 0, "core's own release stays");
}

/// Sets `sql` (with `?1` the time 73 h ago) in core.db.
async fn backdate_73h(c: &common::Core, sql: &'static str) {
    let at = picket_core::util::ts(&(Timestamp::now() - jiff::SignedDuration::from_hours(73)));
    c.state
        .db
        .write(move |conn| {
            conn.execute(sql, [at])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

fn release_path(v: &str) -> String {
    format!("/objects/releases/{v}/x86_64/manifest.json")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_config_gets_the_new_release_and_the_one_it_was_offered_stays() {
    // #154 (decision record 0131): a config held while a bundle doesn't fit the edge's budget
    // (bundles.md §2 Budget) holds its policy and bundle targets, not the release offer: across
    // a core upgrade the edge is offered core's release, and a request to install the previous
    // one is retired, not left pending. README §2 / storage.md §4 Pins: the release a manifest
    // core may still serve offers stays (the edge may be acting on it), and its 72 h run from
    // when none does.
    const OLD: &str = "0.0.1";
    let (c, _rel, manifests) = core_with_releases(&[OLD, VERSION]).await;
    // The core before the upgrade offered OLD, and the edge was asked to install it now.
    c.state
        .edges
        .releases
        .register_version(&c.state, OLD)
        .await
        .unwrap();
    let e = FakeEdge::registered(&c, "e").await;
    let (mut ws, _) = e.session(hello("b1")).await;
    // The edge runs this core's release, so asking for the previous one is a downgrade.
    picket_core::edges::requests::install_now(&c.state, &e.id, true)
        .await
        .unwrap();
    common::bundles::save(&c, "manual-block", "||blocked.example^\n").await;
    let head = common::bundles::build(&c, "block-common").await.unwrap();
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let held = c.state.edges.publisher.current(&e.id).unwrap();
    assert_eq!(held.manifest.release.as_ref().unwrap().version, OLD);
    assert_eq!(
        held.manifest
            .requests
            .install_now
            .as_ref()
            .map(|r| r.version.as_str()),
        Some(OLD)
    );
    // The edge fetches it: what it names is pinned.
    let (_, etag, cfg) = e.config(None).await;
    assert_eq!(etag.as_deref(), Some(held.id.as_str()));
    assert_eq!(cfg["requests"]["install_now"]["version"], OLD);
    // The edge's budget falls below the bundle it runs: its config holds.
    c.state
        .db
        .write(move |db| {
            db.execute(
                "UPDATE bundle_versions SET stats_json = json_set(stats_json, '$.edge_mem_bytes', 20971520) WHERE head_id = ?1",
                [head],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let set_budget = |mib: u32| {
        let st = c.state.clone();
        let id = e.id.clone();
        async move {
            let m = st.config.model().await.unwrap();
            let mut def = m.edges.get(&id).unwrap().clone();
            def.settings.bundle_budget_mib = mib;
            let body = serde_json::to_value(&def).unwrap();
            st.config
                .apply(EntityKind::Edge, Op::Update(id.clone(), body), Actor::cli(), None)
                .await
                .unwrap();
        }
    };
    set_budget(16).await;
    // The upgrade: core registers its own release. The config and its bundles hold; the offer
    // is core's release, and the downgrade request for OLD can't apply any more.
    c.state.edges.releases.register(&c.state).await.unwrap();
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let now = c.state.edges.publisher.current(&e.id).unwrap();
    assert_eq!(now.config_id, held.config_id, "the config holds");
    assert_eq!(now.manifest.bundles, held.manifest.bundles, "its bundles hold");
    assert_eq!(now.manifest.release.as_ref().unwrap().version, VERSION);
    assert!(now.manifest.requests.install_now.is_none());
    let view = picket_core::edges::status::view(&c.state, &e.id).await.unwrap();
    let req = view.requests.iter().find(|r| r.kind == "install_now").unwrap();
    assert_eq!(req.state, picket_core::edges::requests::RequestState::Retired);
    assert_eq!(req.retired_reason.as_deref(), Some("release_not_offered"));

    // 73 h after core began offering its own release (a core rollback's own rows are as old),
    // OLD is still served: the manifest the edge fetched last offers it.
    backdate_73h(&c, "UPDATE edge_releases SET added_at = ?1").await;
    run_retention(&c).await;
    assert_eq!(c.state.scheduler.heavy.stats().failed, 0);
    let r = e.get(&release_path(OLD)).await;
    assert_eq!(r.status(), 200, "the release the edge's last manifest offers");
    assert_eq!(r.bytes().await.unwrap().as_ref(), manifests[0].as_slice());

    // The edge fetches the new manifest and reports running what it names: nothing it may act
    // on offers OLD from here, so OLD stays 72 h more, then goes.
    let (_, _, cfg, receipt) = e.manifest_with_receipt(None).await;
    assert_eq!(cfg["release"]["version"], VERSION);
    let mut hb = heartbeat("b1", Timestamp::now(), 1000, 0);
    hb["have"] = json!({"config": [now.config_id], "fetched": now.id, "release_receipt":receipt.unwrap()});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    let unoffered = || async {
        let db = c.state.db.clone();
        db.read(move |conn| {
            Ok::<_, anyhow::Error>(conn.query_row(
                "SELECT count(*) FROM edge_releases WHERE version = ?1 AND unoffered_at IS NOT NULL",
                [OLD],
                |r| r.get::<_, i64>(0),
            )?)
        })
        .await
        .unwrap()
    };
    assert!(
        eventually(|| async {
            run_retention(&c).await;
            unoffered().await > 0
        })
        .await
    );
    assert_eq!(
        e.get(&release_path(OLD)).await.status(),
        200,
        "just stopped being offered"
    );
    backdate_73h(
        &c,
        "UPDATE edge_releases SET unoffered_at = ?1 WHERE unoffered_at IS NOT NULL",
    )
    .await;
    run_retention(&c).await;
    assert_eq!(c.state.scheduler.heavy.stats().failed, 0);
    assert_eq!(e.get(&release_path(OLD)).await.status(), 404);
    assert_eq!(e.get(&release_path(VERSION)).await.status(), 200);
}

/// A build of a later `X.Y.Z` than this core's is offered to the builds before it, and is served under its
/// name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn builds_of_one_release_are_offered_in_their_order() {
    use picket_core::edges::{requests, status};
    const NEW: &str = "999.0.2-build.4";
    let (c, _rel, manifests) = core_with_releases(&[NEW]).await;
    let releases = &c.state.edges.releases;
    assert!(releases.register_version(&c.state, NEW).await.unwrap().is_some());
    let floor_build = format!("{}-build.1", picket_core::instance::UPGRADE_FLOOR);
    for (name, running, relation, next) in [
        ("e1", "999.0.2-build.3", "edge_older", "automatic"),
        ("e2", floor_build.as_str(), "edge_older", "automatic"),
        ("e3", NEW, "same", "none"),
        ("e4", "999.0.2-build.10", "edge_newer", "downgrade"),
        ("e5", "999.0.2", "edge_newer", "downgrade"),
    ] {
        let e = FakeEdge::registered(&c, name).await;
        let mut h = hello("b1");
        h["edge_version"] = json!(running);
        h["updates_enabled"] = json!(true);
        let (_ws, _) = e.session(h).await;
        assert!(eventually(|| async { e.config(None).await.2["release"]["version"] == NEW }).await);
        let view = status::view(&c.state, &e.id).await.unwrap();
        let state = serde_json::to_value(&view.release_state).unwrap();
        assert_eq!(state["relation"], relation, "{running}");
        assert_eq!(state["next"], next, "{running}");
        let asked = requests::install_now(&c.state, &e.id, false).await;
        assert_eq!(asked.is_err(), relation == "edge_newer", "{running}");
        let r = e.get(&release_path(NEW)).await;
        assert_eq!(r.status(), 200);
        assert_eq!(r.bytes().await.unwrap().as_ref(), manifests[0].as_slice());
        for bad in ["999.0.2-", "999.0.2-build.04", "999.0.2-build.4%2Fb"] {
            assert_eq!(e.get(&release_path(bad)).await.status(), 404, "{bad}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn release_bytes_a_feed_run_also_names_are_served_and_kept() {
    // storage.md §1–§4: blobs are deduplicated by hash and keep the kind they were first
    // registered with, so a release's bytes a feed downloaded first (even a rejected run) are a
    // `download` blob. The release is served all the same (its `edge_releases` row names the
    // blob), and its blob stays while any row names it.
    const OLD: &str = "0.0.1";
    let (c, _rel, manifests) = core_with_releases(&[OLD, VERSION]).await;
    // Start-up's feed runs and builds first (they register blobs and runs of their own).
    common::settled(&c).await;
    let (dir, manifest) = (c.state.data_dir.clone(), manifests[0].clone());
    let b3 = c
        .state
        .db
        .write(move |conn| {
            let tx = conn.transaction()?;
            let b3 = picket_core::blobs::put(
                &tx,
                jiff::Timestamp::now(),
                &dir,
                picket_core::blobs::kind::DOWNLOAD,
                &manifest,
            )?;
            tx.execute(
                "INSERT INTO feed_runs(feed_id, downloaded_at, status, blob, error)
                 VALUES ('manual-block', ?2, 'rejected', ?1, 'not a list')",
                rusqlite::params![b3, picket_core::clock::host_now_ts()],
            )?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(b3)
        })
        .await
        .unwrap();
    c.state
        .edges
        .releases
        .register_version(&c.state, OLD)
        .await
        .unwrap();
    let e = FakeEdge::registered(&c, "e").await;
    let (mut ws, _) = e.session(hello("b1")).await;
    assert!(eventually(|| async { e.config(None).await.2["release"]["version"] == OLD }).await);
    let r = e.get(&release_path(OLD)).await;
    assert_eq!(r.status(), 200, "the offered release, whatever kind its blob has");
    assert_eq!(r.bytes().await.unwrap().as_ref(), manifests[0].as_slice());

    // Core moves on; 72 h later OLD's rows go, but the feed run still names the bytes.
    c.state.edges.releases.register(&c.state).await.unwrap();
    assert!(eventually(|| async { e.config(None).await.2["release"]["version"] == VERSION }).await);
    let p = c.state.edges.publisher.current(&e.id).unwrap();
    let mut hb = heartbeat("b1", Timestamp::now(), 1000, 0);
    let (_, _, _, receipt) = e.manifest_with_receipt(Some(&p.id)).await;
    hb["have"] = json!({"config": [p.config_id], "fetched": p.id, "release_receipt":receipt.unwrap()});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    let rows = || async {
        c.state
            .db
            .read(|conn| {
                Ok::<_, anyhow::Error>(conn.query_row(
                    "SELECT count(*) FROM edge_pins WHERE kind = 'config'",
                    [],
                    |r| r.get::<_, i64>(0),
                )?)
            })
            .await
            .unwrap()
    };
    assert!(eventually(|| async { rows().await == 1 }).await);
    run_retention(&c).await;
    backdate_73h(
        &c,
        "UPDATE edge_releases SET unoffered_at = ?1 WHERE unoffered_at IS NOT NULL",
    )
    .await;
    let b = b3.clone();
    let at = picket_core::util::ts(&(Timestamp::now() - jiff::SignedDuration::from_hours(73)));
    c.state
        .db
        .write(move |conn| {
            conn.execute("UPDATE blobs SET created_at = ?1 WHERE blake3 = ?2", [at, b])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    run_retention(&c).await;
    assert_eq!(c.state.scheduler.heavy.stats().failed, 0);
    assert_eq!(e.get(&release_path(OLD)).await.status(), 404);
    let p = picket_core::blobs::path(&c.state.data_dir, &b3).unwrap();
    let b = b3.clone();
    let row = c
        .state
        .db
        .read(move |conn| picket_core::blobs::info(conn, &b))
        .await
        .unwrap();
    assert!(row.is_some() && p.exists(), "the feed run still names it");
}

/// The status of `GET /objects/releases/<version>/<arch>/manifest.json[suffix]`.
async fn release_status(e: &FakeEdge, version: &str, arch: &str, suffix: &str) -> u16 {
    e.get(&format!(
        "/objects/releases/{version}/{arch}/manifest.json{suffix}"
    ))
    .await
    .status()
    .as_u16()
}

/// `edge_releases` rows of `version`.
async fn release_rows(c: &common::Core, version: &str) -> i64 {
    let v = version.to_string();
    c.state
        .db
        .read(move |conn| {
            conn.query_row(
                "SELECT count(*) FROM edge_releases WHERE version = ?1",
                [v],
                |r| r.get(0),
            )
            .map_err(anyhow::Error::from)
        })
        .await
        .unwrap()
}

/// #197, the publication boundary: a release one architecture of which fails its check
/// registers none of it. The architecture that passed isn't downloadable either, a row an earlier
/// start registered goes with it (what downloads resolve agrees with "no release offered" and
/// `release_invalid`), another version's rows stay, and a retry that passes registers every
/// architecture at once; one the directory no longer holds goes.
#[tokio::test(flavor = "multi_thread")]
async fn a_release_failing_on_one_architecture_registers_none_of_it() {
    let kp = minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519).unwrap();
    let other = minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519).unwrap();
    let rel = tempfile::tempdir().unwrap();
    for arch in ["x86_64", "aarch64"] {
        write_release(
            rel.path(),
            arch,
            &kp.sk,
            &kp.pk,
            &format!("picket-edge-manifest {VERSION} {arch}"),
        );
    }
    const OLD: &str = "0.0.9";
    write_release_of(
        rel.path(),
        OLD,
        "x86_64",
        &kp.sk,
        &kp.pk,
        &format!("picket-edge-manifest {OLD} x86_64"),
    );
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            release_dir: rel.path().to_path_buf(),
            release_keys: vec![kp.pk.to_base64()],
            ..Default::default()
        },
    )
    .await;
    let e = FakeEdge::registered(&c, "e").await;
    let (_ws, _) = e.session(hello("b1")).await;
    // Each architecture gets its own raw executable bytes over the normal edge port.
    for arch in ["aarch64", "x86_64"] {
        for name in picket_release::BINARIES {
            let response = e.get(&format!("/objects/releases/{VERSION}/{arch}/{name}")).await;
            assert_eq!(response.status(), 200);
            assert_eq!(
                response.bytes().await.unwrap().as_ref(),
                format!("{name} {VERSION} {arch}").repeat(5000).as_bytes()
            );
        }
    }
    // An earlier start's valid registration, and another version's.
    let releases = &c.state.edges.releases;
    assert!(releases.register_version(&c.state, OLD).await.unwrap().is_some());
    let offer = releases.register(&c.state).await.unwrap().expect("offered");
    assert_eq!(offer.manifests.len(), 2);
    for arch in ["x86_64", "aarch64"] {
        assert_eq!(release_status(&e, VERSION, arch, "").await, 200, "{arch}");
    }

    // aarch64 is now signed by another key: nothing of the release is registered.
    write_release(
        rel.path(),
        "aarch64",
        &other.sk,
        &other.pk,
        &format!("picket-edge-manifest {VERSION} aarch64"),
    );
    assert!(releases.register(&c.state).await.unwrap().is_none());
    assert!(releases.offer().is_none());
    let a = c
        .state
        .alerts
        .get_by_key("release_invalid")
        .await
        .unwrap()
        .expect("raised");
    assert_eq!(a.state, picket_core::alerts::AlertState::Open);
    for arch in ["x86_64", "aarch64"] {
        for suffix in ["", ".minisig"] {
            assert_eq!(
                release_status(&e, VERSION, arch, suffix).await,
                404,
                "{arch}{suffix}"
            );
        }
    }
    assert_eq!(release_rows(&c, VERSION).await, 0);
    assert!(eventually(|| async { e.config(None).await.2["release"].is_null() }).await);
    // Another version's registration is no part of this one.
    assert_eq!(release_status(&e, OLD, "x86_64", "").await, 200);

    // A retry that passes registers all of it and resolves the alert.
    write_release(
        rel.path(),
        "aarch64",
        &kp.sk,
        &kp.pk,
        &format!("picket-edge-manifest {VERSION} aarch64"),
    );
    let offer = releases.register(&c.state).await.unwrap().expect("offered");
    assert_eq!(offer.manifests.len(), 2);
    for arch in ["x86_64", "aarch64"] {
        assert_eq!(release_status(&e, VERSION, arch, "").await, 200, "{arch}");
    }
    let a = c
        .state
        .alerts
        .get_by_key("release_invalid")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(a.state, picket_core::alerts::AlertState::Resolved);

    // An architecture the directory no longer holds isn't offered or downloadable.
    let d = rel.path().join(VERSION);
    std::fs::remove_dir_all(d.join(format!("picket-edge-{VERSION}-aarch64"))).unwrap();
    let offer = releases.register(&c.state).await.unwrap().expect("offered");
    assert_eq!(offer.manifests.keys().collect::<Vec<_>>(), ["x86_64"]);
    assert_eq!(release_status(&e, VERSION, "aarch64", "").await, 404);
    assert_eq!(release_rows(&c, VERSION).await, 1);
}

/// #140 item 60: a release blob already in the store is reused only when its bytes hash to the
/// release's. One of the expected length with other bytes is repaired from the verified manifest
/// at the next registration.
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_cached_release_blob_is_repaired_from_the_verified_manifest() {
    let kp = minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519).unwrap();
    let rel = tempfile::tempdir().unwrap();
    let manifest = write_release(
        rel.path(),
        "x86_64",
        &kp.sk,
        &kp.pk,
        &format!("picket-edge-manifest {VERSION} x86_64"),
    );
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            release_dir: rel.path().to_path_buf(),
            release_keys: vec![kp.pk.to_base64()],
            ..Default::default()
        },
    )
    .await;
    let releases = &c.state.edges.releases;
    assert!(releases.register(&c.state).await.unwrap().is_some());
    let b3 = picket_api::ids::object_id(&manifest);
    let blob = picket_core::blobs::path(&c.state.data_dir, &b3).unwrap();
    assert_eq!(std::fs::read(&blob).unwrap(), manifest);

    let mut damaged = manifest.clone();
    let last = damaged.len() - 1;
    damaged[last] ^= 0xff;
    std::fs::write(&blob, &damaged).unwrap();
    assert!(releases.register(&c.state).await.unwrap().is_some());
    assert_eq!(
        std::fs::read(&blob).unwrap(),
        manifest,
        "repaired from the verified manifest"
    );
}

/// #140 review: a release that fails only to be stored (a directory of the store that can't be
/// written) is withdrawn like any failure, but marked for another registration. The background
/// retry registers again: once storage recovers, an attempt whose transaction fails (another
/// connection holds the write lock) keeps it marked, and the next one offers the release again
/// and ends the retry. A failure a check decides is not retried. Root, which can write a
/// directory it made unwritable, skips it; any other user runs it.
#[tokio::test(flavor = "multi_thread")]
async fn a_storage_failure_is_retried_until_the_release_is_offered_again() {
    use std::os::unix::fs::PermissionsExt;
    if rustix::process::geteuid().is_root() {
        eprintln!("skipped: root bypasses directory permissions");
        return;
    }
    let kp = minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519).unwrap();
    let rel = tempfile::tempdir().unwrap();
    let manifest = write_release(
        rel.path(),
        "x86_64",
        &kp.sk,
        &kp.pk,
        &format!("picket-edge-manifest {VERSION} x86_64"),
    );
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            release_dir: rel.path().to_path_buf(),
            release_keys: vec![kp.pk.to_base64()],
            ..Default::default()
        },
    )
    .await;
    let releases = &c.state.edges.releases;
    assert!(releases.register(&c.state).await.unwrap().is_some());
    assert!(!releases.storage_failed());
    super::delivery::require_http_lookup(&c).await;
    let edge = FakeEdge::registered(&c, "retry").await;
    let mut h = hello("old");
    h["lookup_modules"] = json!([]);
    let (_ws, _) = edge.session(h).await;
    let request = picket_core::edges::requests::install_now(&c.state, &edge.id, false)
        .await
        .unwrap();
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let (_, _, before) = edge.manifest(None).await;
    assert_eq!(before["requests"]["install_now"]["id"], request);
    assert_eq!(before.get("config"), Some(&serde_json::Value::Null));
    let b3 = picket_api::ids::object_id(&manifest);
    let prefix = picket_core::blobs::path(&c.state.data_dir, &b3).unwrap();
    let prefix = prefix.parent().unwrap().to_path_buf();
    std::fs::set_permissions(&prefix, std::fs::Permissions::from_mode(0o000)).unwrap();
    assert!(
        std::fs::read_dir(&prefix).is_err(),
        "not root: the directory is closed to us"
    );
    assert!(
        releases.register(&c.state).await.unwrap().is_none(),
        "withdrawn, fail closed"
    );
    assert!(releases.storage_failed(), "marked for another registration");

    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let (_, _, withdrawn) = edge.manifest(None).await;
    assert!(withdrawn["release"].is_null());
    assert!(withdrawn["requests"]["install_now"].is_null());

    // Storage recovers while another connection holds the write lock: the background retry's
    // attempts fail to commit and keep it marked.
    std::fs::set_permissions(&prefix, std::fs::Permissions::from_mode(0o750)).unwrap();
    let blocker = rusqlite::Connection::open(c.state.data_dir.join("core.db")).unwrap();
    blocker.execute_batch("BEGIN EXCLUSIVE").unwrap();
    let retry = tokio::spawn(releases.clone().retry_with_pauses(
        c.state.clone(),
        std::time::Duration::from_millis(10),
        std::time::Duration::from_millis(50),
    ));
    common::wait::poll("the background retry makes an attempt", || async {
        releases.retries() >= 1
    })
    .await;
    assert!(
        releases.storage_failed(),
        "an attempt that didn't commit keeps it marked"
    );
    assert!(releases.offer().is_none());
    assert!(!retry.is_finished(), "the retry goes on");

    // The lock goes: the next attempt offers the release and the retry ends.
    blocker.execute_batch("ROLLBACK").unwrap();
    drop(blocker);
    tokio::time::timeout(std::time::Duration::from_secs(60), retry)
        .await
        .expect("the retry ended")
        .unwrap();
    assert!(releases.offer().is_some(), "offered again");
    assert!(!releases.storage_failed());
    assert!(releases.retries() >= 2);

    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let (_, _, restored) = edge.manifest(None).await;
    assert_eq!(restored["requests"]["install_now"]["id"], request);

    // A binary that can't be read says nothing about its signature: read again later, and not refused.
    let binary = rel
        .path()
        .join(VERSION)
        .join(format!("picket-edge-{VERSION}-x86_64/picket-edge"));
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o000)).unwrap();
    assert!(
        releases.register(&c.state).await.unwrap().is_none(),
        "not offered"
    );
    assert!(releases.storage_failed(), "marked for another registration");
    let alert = c
        .state
        .alerts
        .get_by_key("release_invalid")
        .await
        .unwrap()
        .unwrap();
    assert!(
        alert.title.ends_with("can't be read or stored; core tries again"),
        "{}",
        alert.title
    );
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
    let pause = std::time::Duration::from_millis(10);
    releases
        .clone()
        .retry_with_pauses(c.state.clone(), pause, pause)
        .await;
    assert!(
        releases.offer().is_some() && !releases.storage_failed(),
        "offered again"
    );

    // A check's failure (another key's signature) is not a storage failure.
    let other = minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519).unwrap();
    write_release(
        rel.path(),
        "x86_64",
        &other.sk,
        &other.pk,
        &format!("picket-edge-manifest {VERSION} x86_64"),
    );
    assert!(releases.register(&c.state).await.unwrap().is_none());
    assert!(!releases.storage_failed());
}

/// #197, failure cleanup: a failed candidate's files no blob row names (one an interrupted
/// registration copied in before its commit, and an interrupted copy's staging file) are removed;
/// one another object registered stays. Retention removes a release blob's file before its row,
/// so a file it can't remove keeps its row and goes on a later run.
#[tokio::test(flavor = "multi_thread")]
async fn failed_registrations_and_retention_leave_no_unnamed_release_files() {
    use picket_core::retention::RetentionHook as _;
    let kp = minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519).unwrap();
    let other = minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519).unwrap();
    let rel = tempfile::tempdir().unwrap();
    let manifest = write_release(
        rel.path(),
        "x86_64",
        &kp.sk,
        &kp.pk,
        &format!("picket-edge-manifest {VERSION} x86_64"),
    );
    write_release(
        rel.path(),
        "aarch64",
        &other.sk,
        &other.pk,
        &format!("picket-edge-manifest {VERSION} aarch64"),
    );
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            release_dir: rel.path().to_path_buf(),
            release_keys: vec![kp.pk.to_base64()],
            ..Default::default()
        },
    )
    .await;
    let releases = &c.state.edges.releases;
    let b3 = picket_api::ids::object_id(&manifest);
    let blob = picket_core::blobs::path(&c.state.data_dir, &b3).unwrap();
    let place = || {
        std::fs::create_dir_all(blob.parent().unwrap()).unwrap();
        std::fs::write(&blob, &manifest).unwrap();
    };
    // What a registration interrupted before its commit left: the file in the store, no row,
    // and a staging file of a copy interrupted two hours ago.
    place();
    let staging = c.state.data_dir.join("staging");
    std::fs::create_dir_all(&staging).unwrap();
    let stale = staging.join(format!("blob-{}-0123456789abcdef.tmp", &b3[..16]));
    let fresh = staging.join(format!("blob-{}-fedcba9876543210.tmp", &b3[..16]));
    for f in [&stale, &fresh] {
        std::fs::write(f, b"partial").unwrap();
    }
    std::fs::File::options()
        .write(true)
        .open(&stale)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(7200))
        .unwrap();
    assert!(releases.register(&c.state).await.unwrap().is_none());
    assert!(!blob.exists(), "a failed candidate's unnamed file goes");
    assert!(!stale.exists(), "an interrupted copy's staging file goes");
    assert!(fresh.exists(), "a copy that may still run keeps its file");

    // The same bytes registered by another object stay.
    place();
    let b = b3.clone();
    c.state
        .db
        .write(move |conn| {
            let tx = conn.transaction()?;
            picket_core::blobs::register(
                &tx,
                &b,
                picket_core::blobs::kind::DOWNLOAD,
                1,
                &picket_core::clock::host_now_ts(),
            )?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    assert!(releases.register(&c.state).await.unwrap().is_none());
    assert!(blob.exists(), "another object's blob stays");

    // Retention: a release blob nothing names whose file can't be removed (here a directory in
    // its place) keeps its row until a later run removes the file.
    let gone = picket_api::ids::object_id(b"an unreferenced release blob");
    let p = picket_core::blobs::path(&c.state.data_dir, &gone).unwrap();
    std::fs::create_dir_all(&p).unwrap();
    let g = gone.clone();
    c.state
        .db
        .write(move |conn| {
            let tx = conn.transaction()?;
            picket_core::blobs::register(
                &tx,
                &g,
                picket_core::blobs::kind::RELEASE,
                1,
                &picket_core::clock::host_now_ts(),
            )?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let known = || async {
        let g = gone.clone();
        c.state
            .db
            .read(move |conn| picket_core::blobs::info(conn, &g))
            .await
            .unwrap()
            .is_some()
    };
    let hook = picket_core::edges::releases::ReleaseRetention::of(&c.state);
    while hook
        .step(&picket_core::retention::RetentionCx::of(&c.state))
        .await
        .unwrap()
        == picket_core::scheduler::Step::More
    {}
    assert!(known().await, "a file that can't be removed keeps its row");
    std::fs::remove_dir(&p).unwrap();
    std::fs::write(&p, b"x").unwrap();
    while hook
        .step(&picket_core::retention::RetentionCx::of(&c.state))
        .await
        .unwrap()
        == picket_core::scheduler::Step::More
    {}
    assert!(!known().await);
    assert!(!p.exists());
}

/// A registration interrupted by a crash before its commit leaves a release file no blob row
/// names; a core upgraded meanwhile offers another release, so its own cleanup never meets those
/// bytes. Every start removes the store's files no row names before anything writes blobs; a
/// registered file stays.
#[tokio::test(flavor = "multi_thread")]
async fn a_start_removes_blob_files_no_row_names() {
    let (dir, _init, _w, _e) = common::init_dir();
    common::set_settings(dir.path(), json!({"web": {"tls": "off"}}));
    let place = |bytes: &[u8]| {
        let p = picket_core::blobs::path(dir.path(), &picket_api::ids::object_id(bytes)).unwrap();
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, bytes).unwrap();
        p
    };
    let orphan = place(b"the release of an interrupted registration");
    let kept = place(b"a manual file");
    {
        let opts = picket_core::db::DbOptions::core(dir.path());
        let mut db = picket_core::db::open_connection(&opts, 1024).unwrap();
        let tx = db.transaction().unwrap();
        let b3 = picket_api::ids::object_id(b"a manual file");
        picket_core::blobs::register(
            &tx,
            &b3,
            picket_core::blobs::kind::MANUAL_FILE,
            13,
            &picket_core::clock::host_now_ts(),
        )
        .unwrap();
        tx.commit().unwrap();
    }
    let stop = tokio_util::sync::CancellationToken::new();
    let opts = picket_core::run::StartOptions {
        release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
        any_port: true,
        clock_synced: Some(true),
        disk_watch: false,
        ..Default::default()
    };
    let mut retry = common::wait::Retry::new(
        std::time::Duration::from_secs(10),
        std::time::Duration::from_millis(20),
        std::time::Duration::from_millis(500),
    );
    let _core = loop {
        match picket_core::run::start_with(dir.path(), stop.clone(), opts.clone()).await {
            Err(e) if e.code == picket_core::error::EXIT_IN_USE => {
                assert!(retry.again().await, "the port stays in use: {e:?}");
            }
            r => break r.unwrap(),
        }
    };
    assert!(!orphan.exists(), "a file no row names goes at start");
    assert!(kept.exists(), "a registered file stays");
    stop.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upgrade_floor_withdraws_the_offer_and_keeps_the_last_policy() {
    use picket_core::edges::{publish::HeldReason, requests, status};
    let (c, _dir, _) = core_with_releases(&[VERSION]).await;
    let edge = FakeEdge::registered(&c, "held").await;
    let (ws, _) = edge.session(hello("supported")).await;
    requests::install_now(&c.state, &edge.id, false).await.unwrap();
    let publisher = &c.state.edges.publisher;
    publisher.render(&c.state, None).await.unwrap();
    let (_, before, manifest) = edge.manifest(None).await;
    assert_eq!(manifest["release"]["version"], VERSION);
    assert!(manifest["requests"]["install_now"]["id"].is_string());
    drop(ws);
    let mut old = hello("below-floor");
    old["edge_version"] = json!("0.0.0");
    let (mut ws, _) = edge.session(old).await;
    let (code, withdrawn, withdrawal) = edge.manifest(before.as_deref()).await;
    assert_eq!(code, 200);
    assert_eq!(withdrawal["config"], serde_json::Value::Null);
    assert!(withdrawal["release"].is_null());
    assert!(withdrawal["requests"]["install_now"].is_null());
    let revoke = requests::revoke_allow(&c.state, &edge.id, "a-19").await.unwrap();
    publisher.render(&c.state, None).await.unwrap();
    let (code, _, held) = edge.manifest(withdrawn.as_deref()).await;
    assert_eq!(code, 200);
    assert!(held["config"].is_null() && held["release"].is_null());
    assert_eq!(
        held["requests"]["revoked_allows"],
        json!({"id": revoke, "allows": ["a-19"]})
    );
    let mut hb = heartbeat("below-floor", Timestamp::now(), 3000, 0);
    hb["applied"] = json!({"revoked_allows": revoke});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    assert!(
        eventually(|| async { edge.manifest(None).await.2["requests"]["revoked_allows"].is_null() }).await
    );
    publisher.render(&c.state, None).await.unwrap();
    let view = status::view(&c.state, &edge.id).await.unwrap();
    assert_eq!(view.config_held.unwrap().reason, HeldReason::UnsupportedRelease);
    assert!(view.release_state.offered.is_none() && view.release.is_none());
    assert_eq!(publisher.current(&edge.id).unwrap().config_id, manifest["config"]);
    assert!(
        requests::install_now(&c.state, &edge.id, true)
            .await
            .unwrap_err()
            .to_string()
            .contains("upgrade floor")
    );
    drop(ws);
    let (_ws, _) = edge.session(hello("reinstalled")).await;
    publisher.render(&c.state, None).await.unwrap();
    let (_, _, next) = edge.manifest(None).await;
    assert_eq!(next["release"]["version"], VERSION);
    assert_eq!(next["config"], manifest["config"]);
    assert!(next["requests"]["install_now"].is_null());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn config_preview_separates_retained_policy_from_withdrawal_response() {
    use picket_core::edges::{publish::HeldReason, requests, status};

    let (c, _dir, _) = core_with_releases(&[VERSION]).await;
    let edge = FakeEdge::registered(&c, "held-preview").await;
    common::settled(&c).await;
    let preview_path = format!("/edges/{}/config", edge.id);
    let preview = || {
        let c = &c;
        let path = preview_path.clone();
        async move {
            let (status, body) = common::bundles::get(c, &path).await;
            assert_eq!(status, reqwest::StatusCode::OK);
            body
        }
    };
    let pins_and_seq = || {
        let db = c.state.db.clone();
        let edge_id = edge.id.clone();
        async move {
            db.read(move |conn| {
                let mut st = conn.prepare(
                    "SELECT kind, target, id, served_seq FROM edge_pins WHERE edge_id = ?1
                     ORDER BY kind, target, id",
                )?;
                let pins: Vec<(String, String, String, i64)> = st
                    .query_map([&edge_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                    .collect::<rusqlite::Result<_>>()?;
                let mut st = conn.prepare(
                    "SELECT manifest_id, served_seq FROM edge_manifests WHERE edge_id = ?1
                     ORDER BY pub_seq",
                )?;
                let manifests: Vec<(String, Option<i64>)> = st
                    .query_map([&edge_id], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<_>>()?;
                Ok::<_, anyhow::Error>((pins, manifests))
            })
            .await
            .unwrap()
        }
    };
    let revoke_acked = || {
        let db = c.state.db.clone();
        let edge_id = edge.id.clone();
        async move {
            db.read(move |conn| {
                Ok::<_, anyhow::Error>(conn.query_row(
                    "SELECT revoke_acked_at FROM temp_allows WHERE edge_id = ?1 AND allow_id = 'a-19'",
                    [&edge_id],
                    |r| r.get::<_, Option<String>>(0),
                )?)
            })
            .await
            .unwrap()
        }
    };

    let (ws, _) = edge.session(hello("supported")).await;
    let install_id = requests::install_now(&c.state, &edge.id, false).await.unwrap();
    let publisher = &c.state.edges.publisher;
    publisher.render(&c.state, None).await.unwrap();

    // Before the hold: preview, status and authenticated fetch all agree, and reading the preview
    // pins nothing.
    let pins_before = pins_and_seq().await;
    let before_preview = preview().await;
    assert_eq!(
        pins_and_seq().await,
        pins_before,
        "preview must not pin a response"
    );
    let (code, before_etag, before_manifest) = edge.manifest(None).await;
    assert_eq!(code, 200);
    assert_eq!(before_preview["id"], before_manifest["config"]);
    assert_eq!(before_preview["manifest_id"].as_str(), before_etag.as_deref());
    assert_eq!(before_preview["manifest"], before_manifest);
    assert!(before_preview["retained"].is_null(), "{before_preview}");
    assert!(before_preview["held"].is_null(), "{before_preview}");
    assert_eq!(before_preview["manifest"]["release"]["version"], VERSION);
    assert_eq!(
        before_preview["manifest"]["requests"]["install_now"]["id"],
        install_id
    );
    let before_status = status::view(&c.state, &edge.id).await.unwrap();
    assert!(before_status.config_held.is_none());
    assert_eq!(before_status.release.as_ref().unwrap()["version"], VERSION);
    assert_eq!(before_status.release_state.offered.as_deref(), Some(VERSION));
    let retained_expected = json!({
        "id": before_preview["id"],
        "published_at": before_preview["published_at"],
        "config": before_preview["config"],
    });

    // Below the upgrade floor: preview exposes the withdrawal manifest and ETag separately from
    // the retained configuration both before and after rendering, without pinning.
    drop(ws);
    let mut old = hello("below-floor");
    old["edge_version"] = json!("0.0.0");
    let (mut ws, _) = edge.session(old).await;
    let pins_before_withdrawal = pins_and_seq().await;
    let live_preview = preview().await;
    assert_eq!(
        pins_and_seq().await,
        pins_before_withdrawal,
        "pre-render withdrawal preview must not pin"
    );
    assert!(live_preview["id"].is_null(), "{live_preview}");
    assert!(live_preview["published_at"].is_null(), "{live_preview}");
    assert!(live_preview["config"].is_null(), "{live_preview}");
    assert!(live_preview["manifest"]["config"].is_null(), "{live_preview}");
    assert!(live_preview["manifest"]["release"].is_null(), "{live_preview}");
    assert!(
        live_preview["manifest"]["requests"]["install_now"].is_null(),
        "{live_preview}"
    );
    assert_eq!(live_preview["retained"], retained_expected);
    assert_eq!(live_preview["held"]["reason"], "unsupported_release");

    publisher.render(&c.state, None).await.unwrap();
    let held_preview = preview().await;
    assert_eq!(held_preview, live_preview);
    assert_eq!(
        pins_and_seq().await,
        pins_before_withdrawal,
        "post-render withdrawal preview must not pin"
    );
    let (code, withdrawn_etag, withdrawal) = edge.manifest(before_etag.as_deref()).await;
    assert_eq!(code, 200);
    assert_eq!(held_preview["manifest_id"].as_str(), withdrawn_etag.as_deref());
    assert_eq!(held_preview["manifest"], withdrawal);
    let held_status = status::view(&c.state, &edge.id).await.unwrap();
    assert_eq!(
        held_status.config_held.unwrap().reason,
        HeldReason::UnsupportedRelease
    );
    assert!(held_status.release.is_none() && held_status.release_state.offered.is_none());
    assert_eq!(
        publisher.current(&edge.id).unwrap().config_id,
        retained_expected["id"]
    );

    // Pending revocation during withdrawal appears in the current response manifest and matches
    // the edge's fetch without pinning or acknowledging the revocation.
    let revoke = requests::revoke_allow(&c.state, &edge.id, "a-19").await.unwrap();
    publisher.render(&c.state, None).await.unwrap();
    let pins_before_revoke = pins_and_seq().await;
    let revoke_preview = preview().await;
    assert_eq!(
        pins_and_seq().await,
        pins_before_revoke,
        "revocation preview must not pin"
    );
    assert!(revoke_acked().await.is_none(), "preview must not ack revocations");
    assert!(revoke_preview["id"].is_null(), "{revoke_preview}");
    assert!(revoke_preview["manifest"]["config"].is_null(), "{revoke_preview}");
    assert!(
        revoke_preview["manifest"]["release"].is_null(),
        "{revoke_preview}"
    );
    assert_eq!(
        revoke_preview["manifest"]["requests"]["revoked_allows"],
        json!({"id": revoke, "allows": ["a-19"]})
    );
    assert_eq!(revoke_preview["retained"], retained_expected);
    assert_eq!(revoke_preview["held"]["reason"], "unsupported_release");
    let (code, revoke_etag, revoke_manifest) = edge.manifest(withdrawn_etag.as_deref()).await;
    assert_eq!(code, 200);
    assert_eq!(revoke_preview["manifest_id"].as_str(), revoke_etag.as_deref());
    assert_eq!(revoke_preview["manifest"], revoke_manifest);

    // Acknowledging the revocation clears it from both delivery and preview.
    let mut hb = heartbeat("below-floor", Timestamp::now(), 3000, 0);
    hb["applied"] = json!({"revoked_allows": revoke});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    assert!(
        eventually(|| async { edge.manifest(None).await.2["requests"]["revoked_allows"].is_null() }).await
    );
    publisher.render(&c.state, None).await.unwrap();
    assert!(revoke_acked().await.is_some());
    let acked_preview = preview().await;
    let (code, acked_etag, acked_manifest) = edge.manifest(None).await;
    assert_eq!(code, 200);
    assert!(acked_preview["manifest"]["requests"]["revoked_allows"].is_null());
    assert_eq!(acked_preview["manifest_id"].as_str(), acked_etag.as_deref());
    assert_eq!(acked_preview["manifest"], acked_manifest);
    assert_eq!(acked_preview["retained"], retained_expected);

    // Recovery restores the retained policy to the active response and clears `retained` and `held`.
    drop(ws);
    let (_ws, _) = edge.session(hello("reinstalled")).await;
    publisher.render(&c.state, None).await.unwrap();
    let pins_before_recovery = pins_and_seq().await;
    let recovered_preview = preview().await;
    assert_eq!(
        pins_and_seq().await,
        pins_before_recovery,
        "recovery preview must not pin"
    );
    assert_eq!(recovered_preview["id"], retained_expected["id"]);
    assert_eq!(
        recovered_preview["published_at"],
        retained_expected["published_at"]
    );
    assert_eq!(recovered_preview["config"], retained_expected["config"]);
    assert!(recovered_preview["retained"].is_null(), "{recovered_preview}");
    assert!(recovered_preview["held"].is_null(), "{recovered_preview}");
    assert_eq!(recovered_preview["manifest"]["release"]["version"], VERSION);
    assert!(recovered_preview["manifest"]["requests"]["install_now"].is_null());
    let (code, recovered_etag, recovered_manifest) = edge.manifest(None).await;
    assert_eq!(code, 200);
    assert_eq!(
        recovered_preview["manifest_id"].as_str(),
        recovered_etag.as_deref()
    );
    assert_eq!(recovered_preview["manifest"], recovered_manifest);
    let recovered_status = status::view(&c.state, &edge.id).await.unwrap();
    assert!(recovered_status.config_held.is_none());
    assert_eq!(recovered_status.release.as_ref().unwrap()["version"], VERSION);
    assert_eq!(recovered_status.release_state.offered.as_deref(), Some(VERSION));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signed_guard_release_is_offered_served_and_reports_external_health() {
    let kp = minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519).unwrap();
    let rel = tempfile::tempdir().unwrap();
    let gdir = rel
        .path()
        .join(VERSION)
        .join(format!("picket-unifi-guard-{VERSION}-aarch64"));
    std::fs::create_dir_all(&gdir).unwrap();
    let bin_bytes = format!("fake-guard-elf-{VERSION}").repeat(512).into_bytes();
    let bin_path = gdir.join(picket_release::GUARD_BINARY);
    std::fs::write(&bin_path, &bin_bytes).unwrap();
    let manifest =
        picket_release::generate_guard(VERSION, "aarch64", || std::fs::File::open(&bin_path)).unwrap();
    let comment = format!("picket-unifi-guard-manifest {VERSION} aarch64");
    let sig = minisign::sign(Some(&kp.pk), &kp.sk, Cursor::new(&manifest), Some(&comment), None).unwrap();
    std::fs::write(gdir.join("manifest.json"), &manifest).unwrap();
    std::fs::write(gdir.join("manifest.json.minisig"), sig.to_string()).unwrap();

    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            release_dir: rel.path().to_path_buf(),
            release_keys: vec![kp.pk.to_base64()],
            ..Default::default()
        },
    )
    .await;

    let offer = c
        .state
        .edges
        .releases
        .guard_offer()
        .expect("signed guard release is offered");
    assert_eq!(offer.version, VERSION);
    assert_eq!(offer.arch, "aarch64");
    assert_eq!(offer.manifest_blake3, picket_api::ids::object_id(&manifest));
    assert_eq!(offer.binary_blake3, picket_api::ids::object_id(&bin_bytes));
    assert_eq!(offer.size, bin_bytes.len() as u64);

    let edge = FakeEdge::registered(&c, "gw").await;
    let mut h = hello("b-guard");
    h["external_health"] = json!([
        {
            "name": "picket-unifi-guard",
            "status": "ok",
            "version": VERSION,
            "summary": "guard check passed",
            "checked_at_unix": 1700000000_u64,
            "max_age_secs": 1800_u64
        },
        {
            "name": "picket-unifi-guard-ap-020000000053",
            "status": "ok",
            "version": VERSION,
            "summary": "AP guard check passed (role=ap)",
            "checked_at_unix": 1700000005_u64,
            "max_age_secs": 1800_u64
        }
    ]);
    let (mut ws, _) = edge.session(h).await;
    assert!(eventually(|| async { edge.config(None).await.2["guard_release"]["version"] == VERSION }).await);

    // Every guard release object is served over /objects/guard-releases/<v>/aarch64/<file>.
    for (file, expected_len) in [
        ("manifest.json", manifest.len()),
        ("manifest.json.minisig", sig.to_string().len()),
        (picket_release::GUARD_BINARY, bin_bytes.len()),
    ] {
        let key = picket_api::edge_api::keys::guard_release(VERSION, "aarch64", file);
        let resp = edge.get(&format!("/objects/{key}")).await;
        assert_eq!(resp.status(), 200, "{key}");
        assert_eq!(resp.bytes().await.unwrap().len(), expected_len, "{key}");
    }

    // Positive external health and AP guard deploy status surface on EdgeStatusView,
    // and ap_guard_deploy_failed raises & clears cleanly.
    let view = picket_core::edges::status::view(&c.state, &edge.id)
        .await
        .unwrap();
    assert_eq!(view.external_health.len(), 2);
    assert_eq!(view.external_health[0].name, "picket-unifi-guard");
    assert_eq!(view.external_health[0].version.as_deref(), Some(VERSION));
    assert_eq!(view.external_health[1].name, "picket-unifi-guard-ap-020000000053");

    let mut hb = heartbeat("b-guard", Timestamp::now(), 1000, 0);
    hb["conditions"] = json!([{
        "kind": "ap_guard_deploy_failed",
        "key": "02:00:00:00:00:53",
        "since": picket_core::util::ts(&Timestamp::now()),
        "detail": {"name": "Office UX", "model": "UX", "error": "ssh timeout"}
    }]);
    hb["applied"] = json!({
        "ap_guard": {
            "02:00:00:00:00:53": {
                "state": "failed",
                "version": VERSION,
                "blake3": offer.binary_blake3,
                "at": picket_core::util::ts(&Timestamp::now()),
                "error": "ssh timeout"
            }
        }
    });
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    let key = format!("edge_ap_guard_deploy_failed:{}:02:00:00:00:00:53", edge.id);
    assert!(
        eventually(|| async {
            c.state
                .alerts
                .get_by_key(&key)
                .await
                .ok()
                .flatten()
                .is_some_and(|a| a.state == picket_core::alerts::AlertState::Open)
        })
        .await
    );
    let view = picket_core::edges::status::view(&c.state, &edge.id)
        .await
        .unwrap();
    assert!(view.ap_guard.contains_key("02:00:00:00:00:53"));
}
