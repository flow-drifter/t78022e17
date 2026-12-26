//! Exercise the mTLS client and local updater protocol independently of systemd.

mod offline;

use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};

use crate::support::{Dirs, MockCore, dirs, wait_until, write_edge_json};
use picket_edge::service::{self, Options, Running, Tuning};

const T: Duration = Duration::from_secs(30);
const REQ: &str = "0123456789abcdef";

fn tuning(d: &Dirs) -> Tuning {
    let mut t = crate::support::base_tuning(&d.data);
    picket_edge::testkit::simulate(&mut t);
    t.firewall.socket = d.run.join("no-helper.sock");
    t
}

struct Release {
    manifest: Vec<u8>,
    blake3: String,
    pk: String,
}

fn payload(name: &str) -> Vec<u8> {
    name.repeat(4096).into_bytes()
}

fn release(signed_as: &str) -> (Release, Vec<u8>) {
    let kp = minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519).unwrap();
    let arch = std::env::consts::ARCH;
    let manifest =
        picket_release::generate(signed_as, arch, |name| Ok(std::io::Cursor::new(payload(name)))).unwrap();
    let comment = format!("picket-edge-manifest {signed_as} {arch}");
    let sig = minisign::sign(Some(&kp.pk), &kp.sk, &manifest[..], Some(&comment), Some("test")).unwrap();
    (
        Release {
            blake3: picket_api::ids::object_id(&manifest),
            manifest,
            pk: kp.pk.to_base64(),
        },
        sig.to_string().into_bytes(),
    )
}

fn serve(core: &MockCore, version: &str, r: &Release, sig: &[u8]) {
    let dir = format!("releases/{version}/{}", std::env::consts::ARCH);
    core.with(|s| {
        s.objects
            .insert(format!("{dir}/manifest.json"), r.manifest.clone());
        s.objects
            .insert(format!("{dir}/manifest.json.minisig"), sig.to_vec());
        for name in picket_release::BINARIES {
            s.objects.insert(format!("{dir}/{name}"), payload(name));
        }
    });
}

fn updater(d: &Dirs) {
    updater_at(&d.data, &d.data);
}

fn updater_at(bin_dir: &std::path::Path, data_dir: &std::path::Path) {
    use std::os::fd::AsRawFd;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    std::fs::create_dir_all(bin_dir).unwrap();
    std::fs::create_dir_all(data_dir).unwrap();
    let bin = std::fs::File::open(bin_dir).unwrap();
    let listener =
        tokio::net::UnixListener::bind(format!("/proc/self/fd/{}/.update.sock", bin.as_raw_fd())).unwrap();
    let pending = data_dir.join("releases/pending.json");
    let completed = data_dir.join("complete");
    let hold = data_dir.join("hold-ack");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let p: picket_api::update::Pending =
                serde_json::from_slice(&std::fs::read(&pending).unwrap()).unwrap();
            let digest = blake3::hash(p.manifest.as_bytes());
            assert_eq!(digest.to_string(), p.blake3);
            stream.write_all(digest.as_bytes()).await.unwrap();
            for (i, name) in picket_release::BINARIES.into_iter().enumerate() {
                let index = u8::try_from(i).unwrap();
                stream.write_u8(index).await.unwrap();
                let expected = payload(name);
                let mut bytes = vec![0; expected.len()];
                stream.read_exact(&mut bytes).await.unwrap();
                assert_eq!(bytes, expected);
                assert_eq!(stream.read_u8().await.unwrap(), index);
            }
            assert!(wait_until(T, || !hold.exists()).await);
            stream.write_u8(u8::MAX).await.unwrap();
            let mut policy = [0; 40];
            if stream.read_exact(&mut policy).await.is_err() {
                continue;
            }
            std::fs::write(&completed, policy).unwrap();
            stream.write_u8(u8::MAX).await.unwrap();
        }
    });
}

fn config(release: Value) -> Value {
    json!({
        "edge": {"id": "e-01", "name": "test-edge"},
        "listeners": [],
        "release": release,
    })
}

async fn start(d: &Dirs, core: &MockCore, pk: &str) -> Running {
    start_t(d, core, pk, tuning(d)).await
}

async fn start_t(d: &Dirs, core: &MockCore, pk: &str, t: Tuning) -> Running {
    updater(d);
    write_edge_json(
        &d.config,
        Some(core),
        json!({"updates_enabled": true, "release_keys": [pk]}),
    );
    service::start(
        Options {
            config: Some(d.config.clone()),
            data_dir: Some(d.data.clone()),
            runtime_dir: d.run.clone(),
        },
        t,
        |_| {},
    )
    .await
    .unwrap()
}

fn pending(d: &Dirs) -> Option<Value> {
    std::fs::read(d.data.join("releases/pending.json"))
        .ok()
        .map(|b| serde_json::from_slice(&b).unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn release_receipt_follows_verified_fetches_including_304() {
    let core = MockCore::start().await;
    let d = dirs();
    let (rel, _) = release("9.9.9");
    let id = core.update_only(
        json!({"version":"9.9.9","auto_update":false,"blake3":rel.blake3}),
        Value::Null,
    );
    let mut fetches = core.step_config_fetches();
    let mut t = tuning(&d);
    t.convergence.every = Duration::ZERO;
    let r = start_t(&d, &core, &rel.pk, t).await;
    for expected in [None, Some(41), Some(42)] {
        let (etag, reply) = tokio::time::timeout(T, fetches.recv()).await.unwrap().unwrap();
        let have = picket_edge::report::have(&r.edge);
        assert_eq!(have.release_receipt, expected);
        assert_eq!(have.fetched, etag);
        assert_eq!(etag.as_ref(), expected.map(|_| &id));
        if expected == Some(42) {
            core.update_only(Value::Null, Value::Null);
        }
        reply.send(()).unwrap();
    }
    assert!(wait_until(T, || r.edge.convergence.load().release.is_none()).await);
    drop(fetches);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn release_only_retries_saving_the_running_policy_on_304() {
    let core = MockCore::start().await;
    let d = dirs();
    let (rel, _) = release("9.9.9");
    let first = core.set_config(&config(Value::Null));
    let r = start(&d, &core, &rel.pk).await;
    let edge = &r.edge;
    assert!(
        wait_until(T, || {
            let state = edge.state.get();
            edge.active().object_id.as_ref() == Some(&first)
                && !state.configs.is_empty()
                && state.attempt.is_none()
        })
        .await
    );

    // Force the state write after the policy swap to fail, even when run as root.
    let path = crate::support::block_state_writes(edge);
    let mut policy = config(Value::Null);
    policy["edge"]["name"] = json!("new-name");
    let next = core.set_config(&policy);
    let hash = core.config_id();
    core.changed(&next);
    assert!(wait_until(T, || edge.active().object_id.as_ref() == Some(&next)).await);
    let offer = json!({"auto_update":false,"version":"9.9.9","blake3":rel.blake3});
    let notice = core.update_only(offer, Value::Null);
    assert!(wait_until(T, || edge.convergence.load().fetched.as_ref() == Some(&notice)).await);
    assert_ne!(edge.state.get().configs[0].hash, hash);

    std::fs::remove_dir(&path).unwrap();
    core.changed(&notice);
    assert!(wait_until(T, || edge.state.get().configs[0].hash == hash).await);
    assert!(
        wait_until(T, || core
            .with(|s| s.fetches.iter().any(|v| v.as_ref() == Some(&notice))))
        .await
    );
    assert_eq!(edge.active().object_id.as_ref(), Some(&next));
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn auto_and_requested_updates_work_before_the_first_policy() {
    for auto in [true, false] {
        let core = MockCore::start().await;
        let d = dirs();
        let (rel, sig) = release("9.9.9");
        serve(&core, "9.9.9", &rel, &sig);
        let request = if auto {
            Value::Null
        } else {
            json!({"id": REQ, "version": "9.9.9", "blake3": rel.blake3})
        };
        let id = core.update_only(
            json!({"auto_update": auto, "version": "9.9.9", "blake3": rel.blake3}),
            request,
        );
        let r = start(&d, &core, &rel.pk).await;
        let complete = d.data.join("complete");
        assert!(wait_until(T, || std::fs::read(&complete).is_ok_and(|p| p == [0; 40])).await);
        assert!(r.edge.active().object_id.is_none());
        assert_eq!(r.edge.convergence.load().fetched.as_ref(), Some(&id));
        assert_eq!(
            pending(&d).unwrap()["request_id"],
            if auto { Value::Null } else { json!(REQ) }
        );
        let cli = picket_edge::release::update_command(&r.edge, false)
            .await
            .unwrap();
        assert_eq!(cli["offered"], "9.9.9");
        r.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn install_now_downloads_verifies_and_hands_over_once() {
    let core = MockCore::start().await;
    let d = dirs();
    let (rel, sig) = release("9.9.9");
    serve(&core, "9.9.9", &rel, &sig);
    let last = format!("releases/9.9.9/{}/picket-edge-update", std::env::consts::ARCH);
    std::fs::create_dir_all(&d.data).unwrap();
    let hold = d.data.join("hold-ack");
    std::fs::write(&hold, b"").unwrap();
    let id = core.set_config(&config(
        json!({"auto_update": false, "version": "9.9.9", "blake3": rel.blake3,
        "install_now": {"id": REQ, "version": "9.9.9", "blake3": rel.blake3}}),
    ));
    let r = start(&d, &core, &rel.pk).await;
    let edge = Arc::clone(&r.edge);
    assert!(wait_until(T, || crate::support::live(&edge, id.as_str())).await);
    assert!(
        wait_until(T, || pending(&d).is_some()).await,
        "pending.json written"
    );
    assert!(wait_until(T, || gets(&core, &last) == 1).await);
    assert_eq!(
        edge.state.get().applied.install_now,
        None,
        "a download is not a handoff"
    );
    let p = pending(&d).unwrap();
    assert_eq!(p["version"], "9.9.9");
    assert_eq!(p["request_id"], REQ);
    assert!(p.get("downgrade_from").is_none());
    assert_eq!(p["blake3"], rel.blake3);
    assert_eq!(p["manifest"].as_str().unwrap().as_bytes(), rel.manifest);
    assert_eq!(p["minisig"].as_str().unwrap().as_bytes(), sig);
    std::fs::remove_file(hold).unwrap();
    assert!(wait_until(T, || edge.state.get().applied.install_now.as_deref() == Some(REQ)).await);
    assert!(!d.data.join("releases/9.9.9").exists());
    for name in picket_release::BINARIES {
        assert_eq!(
            gets(
                &core,
                &format!("releases/9.9.9/{}/{name}", std::env::consts::ARCH)
            ),
            1
        );
    }
    // `picket-edge update --check` reports a pending handoff.
    let v = picket_edge::release::update_command(&edge, false).await.unwrap();
    assert_eq!(v["pending"], true);
    assert_eq!(v["offered"], "9.9.9");
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interrupted_downgrade_can_retry_after_a_durable_handoff() {
    retry_interrupted_downgrade(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retryable_result_before_handoff_ack_does_not_strand_the_downgrade() {
    retry_interrupted_downgrade(true).await;
}

async fn retry_interrupted_downgrade(delay_first_ack: bool) {
    let core = MockCore::start().await;
    let d = dirs();
    let (rel, sig) = release("0.0.1");
    serve(&core, "0.0.1", &rel, &sig);
    core.set_config(&config(json!({
        "auto_update": false, "version": "0.0.1", "blake3": rel.blake3,
        "install_now": {"id": REQ, "version": "0.0.1", "blake3": rel.blake3,
                        "downgrade_from": picket_api::VERSION}
    })));
    let hold = d.data.join("hold-ack");
    if delay_first_ack {
        std::fs::create_dir_all(&d.data).unwrap();
        std::fs::write(&hold, b"").unwrap();
    }
    let r = start(&d, &core, &rel.pk).await;
    let acknowledged = || r.edge.state.get().applied.install_now.as_deref() == Some(REQ);
    if delay_first_ack {
        // Deliver the retryable result before the edge processes the socket receipt.
        let last = format!("releases/0.0.1/{}/picket-edge-update", std::env::consts::ARCH);
        assert!(wait_until(T, || gets(&core, &last) == 1).await);
    } else {
        assert!(wait_until(T, acknowledged).await);
        std::fs::write(&hold, b"").unwrap();
    }
    let mut first = pending(&d).unwrap();
    let result = d.data.join("interrupted.json");
    std::fs::write(
        &result,
        json!({
            "result_id": "a1b2c3d4e5f60718", "request_id": REQ,
            "transfer_id": first["transfer_id"],
            "version": "0.0.1", "outcome": "failed", "stage": "stage"
        })
        .to_string(),
    )
    .unwrap();
    std::fs::remove_file(d.data.join("releases/pending.json")).unwrap();
    picket_edge::update::import_once(&r.edge, &result).await.unwrap();
    assert!(!acknowledged());
    if delay_first_ack {
        std::fs::remove_file(&hold).unwrap();
    }
    assert!(wait_until(T, || pending(&d).is_some() || acknowledged()).await);
    let mut retry = pending(&d).expect("the same request must be retried");
    let take_transfer_id = |file: &mut Value| file["transfer_id"].take().as_u64().unwrap();
    assert_ne!(take_transfer_id(&mut first), take_transfer_id(&mut retry));
    assert_eq!(retry, first, "only the local transfer ID changes");
    if !delay_first_ack {
        assert!(!acknowledged());
        std::fs::remove_file(hold).unwrap();
    }
    assert!(wait_until(T, acknowledged).await);
    assert!(
        picket_edge::update::import_once(&r.edge, &result)
            .await
            .unwrap()
            .is_none()
    );
    assert!(acknowledged());
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_release_signed_for_another_version_is_never_handed_over() {
    let core = MockCore::start().await;
    let d = dirs();
    let (rel, sig) = release("9.9.8");
    serve(&core, "9.9.9", &rel, &sig);
    let id = core.set_config(&config(
        json!({"auto_update": false, "version": "9.9.9", "blake3": rel.blake3,
        "install_now": {"id": REQ, "version": "9.9.9", "blake3": rel.blake3}}),
    ));
    let r = start(&d, &core, &rel.pk).await;
    let edge = Arc::clone(&r.edge);
    assert!(wait_until(T, || crate::support::live(&edge, id.as_str())).await);
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(pending(&d).is_none(), "nothing handed over");
    assert_ne!(edge.state.get().applied.install_now.as_deref(), Some(REQ));
    assert!(
        !d.data.join("releases/9.9.9").exists(),
        "the refused download is deleted"
    );
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn auto_update_hands_over_without_a_request_id() {
    let core = MockCore::start().await;
    let d = dirs();
    let (rel, sig) = release("9.9.9");
    serve(&core, "9.9.9", &rel, &sig);
    let id = core.set_config(&config(
        json!({"auto_update": true, "version": "9.9.9", "blake3": rel.blake3}),
    ));
    let r = start(&d, &core, &rel.pk).await;
    let edge = Arc::clone(&r.edge);
    assert!(wait_until(T, || crate::support::live(&edge, id.as_str())).await);
    assert!(
        wait_until(T, || pending(&d).is_some()).await,
        "pending.json written"
    );
    let p = pending(&d).unwrap();
    assert_eq!(p["version"], "9.9.9");
    assert!(p["request_id"].is_null());
    assert!(p["transfer_id"].is_u64());
    r.shutdown().await;

    // A downgrade is never auto-installed, whether or not the offer says `rollback` as an
    // older core's did (#184: a core rolled back on its own must leave a healthy edge on the
    // release it runs).
    for rollback in [false, true] {
        let core = MockCore::start().await;
        let d = dirs();
        let (rel, sig) = release("0.0.1");
        serve(&core, "0.0.1", &rel, &sig);
        let id = core.set_config(&config(
            json!({"auto_update": true, "version": "0.0.1", "blake3": rel.blake3, "rollback": rollback}),
        ));
        let r = start(&d, &core, &rel.pk).await;
        let edge = Arc::clone(&r.edge);
        assert!(wait_until(T, || crate::support::live(&edge, id.as_str())).await);
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(pending(&d).is_none(), "rollback {rollback}");
        assert!(!d.data.join("releases/0.0.1").exists(), "nothing downloaded");
        r.shutdown().await;
    }
}

/// An operator's downgrade is an `install_now` that names the release this edge runs as the one
/// to downgrade from: handed over as one. Any other request for an older release installs
/// nothing and counts as applied (edge.md §14): one that names another release (asked for
/// before the edge changed), and one from a core that marks its offer `rollback` on its own, as
/// a core from before #184 does after it was rolled back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_downgrade_is_installed_only_on_an_operators_request_from_the_running_release() {
    let running = picket_api::VERSION;
    let cases = [
        (
            "from the running release",
            json!({"downgrade_from": running}),
            false,
            true,
        ),
        (
            "from another release",
            json!({"downgrade_from": "99.0.0"}),
            false,
            false,
        ),
        ("an older core's rollback offer", json!({}), true, false),
        ("an ordinary request", json!({}), false, false),
    ];
    for (what, extra, rollback, handed) in cases {
        let core = MockCore::start().await;
        let d = dirs();
        let (rel, sig) = release("0.0.1");
        serve(&core, "0.0.1", &rel, &sig);
        let mut install = json!({"id": REQ, "version": "0.0.1", "blake3": rel.blake3});
        for (k, v) in extra.as_object().unwrap() {
            install[k] = v.clone();
        }
        let id = core.set_config(&config(
            json!({"auto_update": true, "version": "0.0.1", "blake3": rel.blake3, "rollback": rollback,
            "install_now": install}),
        ));
        let r = start(&d, &core, &rel.pk).await;
        let edge = Arc::clone(&r.edge);
        assert!(wait_until(T, || crate::support::live(&edge, id.as_str())).await);
        assert!(
            wait_until(T, || edge.state.get().applied.install_now.as_deref() == Some(REQ)).await,
            "{what}: the request is answered"
        );
        match pending(&d) {
            Some(p) => {
                assert!(handed, "{what}: handed over: {p}");
                assert_eq!(p["version"], "0.0.1");
                assert_eq!(p["downgrade_from"], running);
                assert_eq!(p["request_id"], REQ);
            }
            None => {
                assert!(!handed, "{what}: a requested downgrade is handed over");
                assert!(
                    !d.data.join("releases/0.0.1").exists(),
                    "{what}: nothing downloaded"
                );
            }
        }
        r.shutdown().await;
    }
}

fn manifest_key(version: &str) -> String {
    format!("releases/{version}/{}/manifest.json", std::env::consts::ARCH)
}

fn gets(core: &MockCore, key: &str) -> u32 {
    core.with(|s| s.object_gets.get(key).copied().unwrap_or(0))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_local_install_rechecks_a_corrected_signature() {
    use picket_edge::release::update_command;

    let core = MockCore::start().await;
    let d = dirs();
    let (rel, trusted) = release("9.9.9");
    let (other, untrusted) = release("9.9.9");
    assert_eq!(rel.manifest, other.manifest);
    serve(&core, "9.9.9", &rel, &untrusted);
    let mut offer = json!({"auto_update": false, "version": "9.9.9", "blake3": rel.blake3});
    let id = core.set_config(&config(offer.clone()));
    let r = start(&d, &core, &rel.pk).await;
    let edge = &r.edge;
    assert!(wait_until(T, || crate::support::live(edge, &id)).await);
    let manifest = manifest_key("9.9.9");
    let signature = format!("{manifest}.minisig");
    for attempt in 1..=2 {
        let err = update_command(edge, true).await.unwrap_err();
        assert!(err.to_string().contains("no trusted signature"), "{err}");
        assert_eq!(gets(&core, &signature), attempt);
        assert!(pending(&d).is_none());
    }

    // Change only the detached signature. Neither automatic path may retry it.
    core.with(|s| s.objects.insert(signature.clone(), trusted.clone()));
    offer["auto_update"] = json!(true);
    offer["install_now"] = json!({"id": REQ, "version": "9.9.9", "blake3": rel.blake3});
    let id = core.set_config(&config(offer));
    core.changed(&id);
    assert!(wait_until(T, || crate::support::live(edge, &id)).await);
    assert_eq!(gets(&core, &manifest), 2);
    assert!(pending(&d).is_none());

    let result = update_command(edge, true).await.unwrap();
    assert_eq!(result["handed_off"], true, "{result}");
    assert_eq!(gets(&core, &manifest), 3);
    assert_eq!(gets(&core, &signature), 3);
    let p = pending(&d).unwrap();
    assert!(p["request_id"].is_null());
    assert_eq!(p["minisig"].as_str().unwrap().as_bytes(), trusted);

    // The updater can retire the local handoff without switching releases.
    // The pending core request should now get its own verified transfer.
    std::fs::remove_file(d.data.join("releases/pending.json")).unwrap();
    edge.fetch_now.notify_one();
    assert!(wait_until(T, || edge.state.get().applied.install_now.as_deref() == Some(REQ)).await);
    assert_eq!(pending(&d).unwrap()["request_id"], REQ);
    assert_eq!(gets(&core, &signature), 4);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_auto_update_download_backs_off() {
    let core = MockCore::start().await;
    let d = dirs();
    let (rel, sig) = release("9.9.9");
    serve(&core, "9.9.9", &rel, &sig);
    // The offer names other bytes: every download fails its BLAKE3 check.
    let wrong = picket_api::ids::object_id(b"other bytes");
    let id = core.set_config(&config(
        json!({"auto_update": true, "version": "9.9.9", "blake3": wrong}),
    ));
    let mut t = tuning(&d);
    t.convergence.every = Duration::from_millis(100);
    let r = start_t(&d, &core, &rel.pk, t).await;
    let edge = Arc::clone(&r.edge);
    assert!(wait_until(T, || crate::support::live(&edge, id.as_str())).await);
    let key = manifest_key("9.9.9");
    assert!(wait_until(T, || gets(&core, &key) >= 1).await);
    // Many convergence rounds later: no second download (README §2 Bounded: retries back off).
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        gets(&core, &key),
        1,
        "the failed download isn't retried every round"
    );
    assert!(pending(&d).is_none());
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_release_download_never_holds_up_convergence() {
    let core = MockCore::start().await;
    let d = dirs();
    let (rel, sig) = release("9.9.9");
    serve(&core, "9.9.9", &rel, &sig);
    let key = manifest_key("9.9.9");
    core.with(|s| s.object_delays.insert(key.clone(), Duration::from_secs(6)));
    let offer = json!({"auto_update": true, "version": "9.9.9", "blake3": rel.blake3});
    let id = core.set_config(&config(offer.clone()));
    let started = std::time::Instant::now();
    let r = start(&d, &core, &rel.pk).await;
    let edge = Arc::clone(&r.edge);
    assert!(wait_until(T, || crate::support::live(&edge, id.as_str())).await);
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "the first config waited {:?} for the download",
        started.elapsed()
    );
    assert!(wait_until(T, || gets(&core, &key) >= 1).await, "download started");
    // A new config goes live while the manifest is still downloading.
    let mut c2 = config(offer);
    c2["logging"] = json!({"spool_after_s": 2});
    let id2 = core.set_config(&c2);
    core.changed(&id2);
    let t2 = std::time::Instant::now();
    assert!(wait_until(T, || crate::support::live(&edge, id2.as_str())).await);
    assert!(
        t2.elapsed() < Duration::from_secs(2),
        "convergence waited {:?} for the download",
        t2.elapsed()
    );
    assert!(
        wait_until(T, || pending(&d).is_some()).await,
        "handed over once the download finished"
    );
    assert_eq!(gets(&core, &key), 1, "one download");
    r.shutdown().await;
}

/// The service and CLI share a download slot even while waiting for metadata.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_cli_install_shares_the_services_handoff() {
    let core = MockCore::start().await;
    let d = dirs();
    let (rel, sig) = release("9.9.9");
    serve(&core, "9.9.9", &rel, &sig);
    let key = manifest_key("9.9.9");
    core.with(|s| s.object_delays.insert(key.clone(), Duration::from_secs(2)));
    let id = core.set_config(&config(
        json!({"auto_update": false, "version": "9.9.9", "blake3": rel.blake3,
        "install_now": {"id": REQ, "version": "9.9.9", "blake3": rel.blake3}}),
    ));
    let r = start(&d, &core, &rel.pk).await;
    let edge = Arc::clone(&r.edge);
    assert!(wait_until(T, || crate::support::live(&edge, id.as_str())).await);
    assert!(wait_until(T, || gets(&core, &key) == 1).await);
    let v = picket_edge::release::update_command(&edge, true).await.unwrap();
    assert_eq!(gets(&core, &key), 1, "no second download");
    assert_eq!(v["handed_off"], false, "{v}");
    assert_eq!(v["reason"], "a download is in progress", "{v}");
    assert!(
        wait_until(T, || pending(&d).is_some()).await,
        "pending.json written"
    );
    assert_eq!(
        pending(&d).unwrap()["request_id"],
        REQ,
        "the service's job handed it over"
    );
    assert_eq!(gets(&core, &key), 1, "one download");
    r.shutdown().await;
}

/// `picket-edge update --install` outlives the admin command that started it (edge.md §14; the
/// admin socket cuts a command off at its timeout, edge.md §15): the download goes on and hands
/// the release over, the reply says it is still downloading, and the handoff is free afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cli_install_cut_off_by_the_admin_timeout_still_hands_over() {
    let core = MockCore::start().await;
    let d = dirs();
    let (rel, sig) = release("9.9.9");
    serve(&core, "9.9.9", &rel, &sig);
    let key = manifest_key("9.9.9");
    core.with(|s| s.object_delays.insert(key.clone(), Duration::from_secs(2)));
    let id = core.set_config(&config(
        json!({"auto_update": false, "version": "9.9.9", "blake3": rel.blake3}),
    ));
    let r = start(&d, &core, &rel.pk).await;
    let edge = Arc::clone(&r.edge);
    assert!(wait_until(T, || crate::support::live(&edge, id.as_str())).await);
    edge.admin.set_timeout(Duration::from_millis(600));
    let reply = edge
        .admin
        .call(Arc::clone(&edge), "update", json!({"check": false}))
        .await;
    let v = reply.expect("the command answers before it is cut off");
    assert_eq!(v["handed_off"], false, "{v}");
    assert_eq!(v["downloading"], true, "{v}");
    assert!(
        wait_until(T, || pending(&d).is_some()).await,
        "the download went on and handed the release over"
    );
    assert_eq!(gets(&core, &key), 1, "one download");
    // The handoff is free again: once the updater has taken pending.json, another install runs.
    assert!(wait_until(T, || d.data.join("complete").exists()).await);
    std::fs::remove_file(d.data.join("releases/pending.json")).unwrap();
    edge.admin.set_timeout(picket_edge::admin::HANDLER_TIMEOUT);
    let v = install_once_free(&edge).await;
    assert_eq!(v["handed_off"], true, "{v}");
    r.shutdown().await;
}

/// Wait for the previous handoff to free the download slot before starting another install.
async fn install_once_free(edge: &Arc<picket_edge::edge::Edge>) -> Value {
    let end = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let v = picket_edge::release::update_command(edge, true).await.unwrap();
        if v["reason"] != "a download is in progress" || std::time::Instant::now() >= end {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The same, when the command's task is cancelled outright mid-download.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancelled_cli_install_still_hands_over() {
    let core = MockCore::start().await;
    let d = dirs();
    let (rel, sig) = release("9.9.9");
    serve(&core, "9.9.9", &rel, &sig);
    let key = manifest_key("9.9.9");
    core.with(|s| s.object_delays.insert(key.clone(), Duration::from_secs(2)));
    let id = core.set_config(&config(
        json!({"auto_update": false, "version": "9.9.9", "blake3": rel.blake3}),
    ));
    let r = start(&d, &core, &rel.pk).await;
    let edge = Arc::clone(&r.edge);
    assert!(wait_until(T, || crate::support::live(&edge, id.as_str())).await);
    let e = Arc::clone(&edge);
    let cli = tokio::spawn(async move { picket_edge::release::update_command(&e, true).await });
    assert!(wait_until(T, || gets(&core, &key) == 1).await, "download started");
    cli.abort();
    assert!(
        wait_until(T, || pending(&d).is_some()).await,
        "the download went on and handed the release over"
    );
    assert!(wait_until(T, || d.data.join("complete").exists()).await);
    std::fs::remove_file(d.data.join("releases/pending.json")).unwrap();
    let v = install_once_free(&edge).await;
    assert_eq!(v["handed_off"], true, "nothing stays reserved: {v}");
    r.shutdown().await;
}

/// One download at a time (edge.md §14; §2 `releases/`): installs asked for at the same moment
/// (two CLI calls; a CLI call and convergence) never both start one. Each round releases two
/// threads from a spin barrier straight into the handoff's check.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_installs_start_one_download() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let core = MockCore::start().await;
    let d = dirs();
    let (rel, sig) = release("9.9.9");
    serve(&core, "9.9.9", &rel, &sig);
    let key = manifest_key("9.9.9");
    let id = core.set_config(&config(
        json!({"auto_update": false, "version": "9.9.9", "blake3": rel.blake3}),
    ));
    let r = start(&d, &core, &rel.pk).await;
    let edge = Arc::clone(&r.edge);
    assert!(wait_until(T, || crate::support::live(&edge, id.as_str())).await);
    let releases = d.data.join("releases");
    let mut transfers = std::collections::HashSet::new();
    for round in 0..60 {
        let before = gets(&core, &key);
        let gate = Arc::new(AtomicUsize::new(0));
        let calls: Vec<_> = (0..2)
            .map(|_| {
                let (e, gate) = (Arc::clone(&edge), Arc::clone(&gate));
                let rt = tokio::runtime::Handle::current();
                tokio::task::spawn_blocking(move || {
                    gate.fetch_add(1, Ordering::SeqCst);
                    while gate.load(Ordering::SeqCst) < 2 {
                        std::hint::spin_loop();
                    }
                    rt.block_on(picket_edge::release::update_command(&e, true))
                })
            })
            .collect();
        let mut handed = 0;
        for c in calls {
            if c.await.unwrap().unwrap()["handed_off"] == true {
                handed += 1;
            }
        }
        let n = gets(&core, &key) - before;
        assert!(n <= 1, "round {round}: {n} downloads at once");
        assert_eq!(handed, 1, "round {round}: one call hands the release over");
        let transfer = pending(&d).unwrap()["transfer_id"].as_u64().unwrap();
        assert!(
            transfers.insert(transfer),
            "round {round} reused an earlier transfer"
        );
        // The updater takes the handoff. The next round starts from nothing.
        std::fs::remove_file(releases.join("pending.json")).unwrap();
    }
    r.shutdown().await;
}

/// An `install_now` the edge answered before, offered again after another (a core restored
/// from a backup replays its old requests), is answered and installs nothing; a new request
/// installs (#184).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_install_request_offered_again_installs_nothing() {
    const MISSED: &str = "0000000000000001";
    const OLD: &str = "1111111111111111";
    const NEWER: &str = "2222222222222222";
    const NEW: &str = "3333333333333333";
    let core = MockCore::start().await;
    let d = dirs();
    let (rel, sig) = release("9.9.9");
    serve(&core, "9.9.9", &rel, &sig);
    let offer = |id: &str| {
        config(
            json!({"auto_update": false, "version": "9.9.9", "blake3": rel.blake3,
            "install_now": {"id": id, "version": "9.9.9", "blake3": rel.blake3}}),
        )
    };
    core.set_config(&offer(OLD));
    let r = start(&d, &core, &rel.pk).await;
    let edge = Arc::clone(&r.edge);
    let applied = |id: &'static str| {
        let edge = Arc::clone(&edge);
        move || edge.state.get().applied.install_now.as_deref() == Some(id)
    };
    // The updater takes a handoff: the next request starts from nothing.
    let taken = |d: &Dirs| {
        std::fs::remove_file(d.data.join("releases/pending.json")).unwrap();
    };
    assert!(wait_until(T, applied(OLD)).await);
    assert_eq!(pending(&d).unwrap()["request_id"], OLD);
    taken(&d);
    let id = core.set_config(&offer(NEWER));
    core.changed(&id);
    assert!(wait_until(T, applied(NEWER)).await);
    assert_eq!(pending(&d).unwrap()["request_id"], NEWER);
    taken(&d);
    // The older result may be known or its handoff may have been lost on restart.
    let delayed = d.data.join("delayed-result.json");
    assert!(!edge.state.get().installs_seen.iter().any(|id| id == MISSED));
    for (request_id, result_id) in [(OLD, "a1b2c3d4e5f60718"), (MISSED, "a1b2c3d4e5f60719")] {
        std::fs::write(
            &delayed,
            json!({"result_id": result_id, "request_id": request_id, "version": "9.9.9", "outcome": "ok"})
                .to_string(),
        )
        .unwrap();
        picket_edge::update::import_once(&edge, &delayed).await.unwrap();
        let state = edge.state.get();
        assert_eq!(state.update.as_ref().unwrap().result_id, result_id);
        assert_eq!(state.applied.install_now.as_deref(), Some(NEWER));
        assert!(state.installs_seen.iter().any(|id| id == request_id));
    }
    let id = core.set_config(&offer(MISSED));
    core.changed(&id);
    assert!(wait_until(T, applied(MISSED)).await);
    assert!(pending(&d).is_none());
    // The old request again: answered, nothing downloaded or handed over.
    let id = core.set_config(&offer(OLD));
    core.changed(&id);
    assert!(wait_until(T, applied(OLD)).await);
    assert!(pending(&d).is_none());
    assert!(!d.data.join("releases/9.9.9").exists());
    // A request the edge never saw installs.
    let id = core.set_config(&offer(NEW));
    core.changed(&id);
    assert!(wait_until(T, applied(NEW)).await);
    assert_eq!(pending(&d).unwrap()["request_id"], NEW);
    r.shutdown().await;
}

/// Starts an edge whose updater left a failed result at `stage` for `version`, and waits until
/// it is imported.
async fn start_with_result(d: &Dirs, core: &MockCore, pk: &str, stage: &str, version: &str) -> Running {
    let path = d.data.join("update-result.json");
    std::fs::create_dir_all(&d.data).unwrap();
    std::fs::write(
        &path,
        json!({"result_id": "a1b2c3d4e5f60718", "request_id": null, "outcome": "failed",
               "stage": stage, "version": version,
               "at": picket_api::time::format_micros(&picket_api::time::Timestamp::now())})
        .to_string(),
    )
    .unwrap();
    let mut t = tuning(d);
    t.update_result = Some(path);
    let r = start_t(d, core, pk, t).await;
    let edge = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || edge.state.get().update.is_some()).await,
        "the updater's result is imported"
    );
    r
}

/// A release the updater couldn't stage (no space for its copy, say: stage `stage`) is handed
/// over again on the next request, and `picket-edge update` calls it installable; one that
/// failed verification (stage `verify`) stays blocked until core offers another (#167).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_staging_failure_does_not_block_the_release() {
    for (stage, handed_over) in [("stage", true), ("verify", false)] {
        let core = MockCore::start().await;
        let d = dirs();
        let (rel, sig) = release("9.9.9");
        serve(&core, "9.9.9", &rel, &sig);
        let id = core.set_config(&config(
            json!({"auto_update": false, "version": "9.9.9", "blake3": rel.blake3}),
        ));
        let r = start_with_result(&d, &core, &rel.pk, stage, "9.9.9").await;
        let edge = Arc::clone(&r.edge);
        assert!(wait_until(T, || crate::support::live(&edge, id.as_str())).await);
        let v = picket_edge::release::update_command(&edge, false).await.unwrap();
        assert_eq!(v["installable"], handed_over, "{stage}: {v}");
        if !handed_over {
            let retry = picket_edge::release::update_command(&edge, true).await.unwrap();
            assert_eq!(retry["installable"], false, "{retry}");
            assert_eq!(gets(&core, &manifest_key("9.9.9")), 0);
        }
        // The operator asks for it again.
        let id = core.set_config(&config(
            json!({"auto_update": false, "version": "9.9.9", "blake3": rel.blake3,
            "install_now": {"id": REQ, "version": "9.9.9", "blake3": rel.blake3}}),
        ));
        core.changed(&id);
        assert!(
            wait_until(T, || edge.state.get().applied.install_now.as_deref() == Some(REQ)).await,
            "{stage}: the request is answered"
        );
        assert_eq!(pending(&d).is_some(), handed_over, "{stage}");
        r.shutdown().await;
    }
}

/// While the updater's result can't be read, it isn't known whether the offered release is blocked:
/// nothing is installed, and the operator's request isn't answered, which would use it up. It goes on
/// by itself once the file can be read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_install_request_waits_while_the_last_result_cannot_be_read() {
    let core = MockCore::start().await;
    let d = dirs();
    let (rel, sig) = release("9.9.9");
    serve(&core, "9.9.9", &rel, &sig);
    let result = d.data.join("update-result.json");
    std::fs::create_dir_all(&result).unwrap();
    let id = core.set_config(&config(
        json!({"auto_update": true, "version": "9.9.9", "blake3": rel.blake3,
        "install_now": {"id": REQ, "version": "9.9.9", "blake3": rel.blake3}}),
    ));
    let mut t = tuning(&d);
    t.update_result = Some(result.clone());
    let r = start_t(&d, &core, &rel.pk, t).await;
    let edge = Arc::clone(&r.edge);
    assert!(wait_until(T, || crate::support::live(&edge, id.as_str())).await);
    let v = picket_edge::release::update_command(&edge, true).await.unwrap();
    assert_eq!(v["installable"], false, "{v}");
    assert!(v["reason"].as_str().unwrap().contains("can't be read"), "{v}");
    assert_eq!(edge.state.get().applied.install_now, None, "not answered");
    assert!(pending(&d).is_none());
    assert_eq!(gets(&core, &manifest_key("9.9.9")), 0);

    std::fs::remove_dir(&result).unwrap();
    edge.fetch_now.notify_one();
    assert!(wait_until(T, || edge.state.get().applied.install_now.as_deref() == Some(REQ)).await);
    assert_eq!(pending(&d).unwrap()["request_id"], REQ);
    r.shutdown().await;
}

/// #810: When core's offer carries both `auto_update: true` and a waiting `install_now` request,
/// `pending.json` disappearing between `hand_off` and the auto-update check must not let an
/// automatic update claim the slot without the request's ID.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn auto_update_does_not_take_the_place_of_a_waiting_install_request() {
    use async_trait::async_trait;
    use picket_api::edge_config::{InstallNow, ReleaseOffer};
    use picket_edge::hooks::UpdateHandoff;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct RacingHandoff {
        hand_offs: Arc<AtomicUsize>,
        auto_updates: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl UpdateHandoff for RacingHandoff {
        async fn hand_off(
            &self,
            edge: &Arc<picket_edge::edge::Edge>,
            _req: &InstallNow,
            _offer: &ReleaseOffer,
        ) -> anyhow::Result<()> {
            // Simulate the updater retiring the previous pending.json right after hand_off sees it.
            drop(std::fs::remove_file(
                edge.layout.releases_dir().join("pending.json"),
            ));
            self.hand_offs.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        async fn auto_update(
            &self,
            _edge: &Arc<picket_edge::edge::Edge>,
            _offer: &ReleaseOffer,
        ) -> anyhow::Result<()> {
            self.auto_updates.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    let core = MockCore::start().await;
    let d = dirs();
    let (rel, sig) = release("9.9.9");
    serve(&core, "9.9.9", &rel, &sig);
    std::fs::create_dir_all(d.data.join("releases")).unwrap();
    std::fs::write(d.data.join("releases/pending.json"), b"{}").unwrap();
    let id = core.set_config(&config(json!({
        "auto_update": true,
        "version": "9.9.9",
        "blake3": rel.blake3,
        "install_now": {"id": REQ, "version": "9.9.9", "blake3": rel.blake3}
    })));
    write_edge_json(
        &d.config,
        Some(&core),
        json!({"updates_enabled": true, "release_keys": [rel.pk]}),
    );
    let hand_offs = Arc::new(AtomicUsize::new(0));
    let auto_updates = Arc::new(AtomicUsize::new(0));
    let r = service::start(
        Options {
            config: Some(d.config.clone()),
            data_dir: Some(d.data.clone()),
            runtime_dir: d.run.clone(),
        },
        tuning(&d),
        {
            let hand_offs = Arc::clone(&hand_offs);
            let auto_updates = Arc::clone(&auto_updates);
            move |hooks| {
                hooks.set_handoff(Box::new(RacingHandoff {
                    hand_offs,
                    auto_updates,
                }));
            }
        },
    )
    .await
    .unwrap();
    assert!(wait_until(T, || crate::support::live(&r.edge, &id)).await);
    assert!(wait_until(T, || hand_offs.load(Ordering::SeqCst) >= 1).await);
    assert!(!d.data.join("releases/pending.json").exists());
    // Trigger another convergence round with pending.json absent and install_now still waiting.
    r.edge.fetch_now.notify_one();
    assert!(wait_until(T, || hand_offs.load(Ordering::SeqCst) >= 2).await);
    assert_eq!(
        auto_updates.load(Ordering::SeqCst),
        0,
        "auto_update must never preempt a waiting install_now request"
    );
    r.shutdown().await;
}

/// Minimal `picket_edge_update::system::System` backed by a temporary root so #721 tests can
/// drive the real `picket_edge_update::update::run` alongside the real `picket_edge` service.
struct RealUpdaterHarness {
    _tmp: tempfile::TempDir,
    root: picket_edge_update::fsx::Root,
    sys: MockUpdaterSys,
}

struct MockUpdaterSys {
    st: std::sync::Mutex<MockUpdaterState>,
}

struct MockUpdaterState {
    clock: Duration,
    rand: u64,
    owners: std::collections::HashMap<std::path::PathBuf, (u32, u32)>,
    fail_systemctl: Vec<(String, u32)>,
    units_json: Vec<u8>,
    /// When `Some`, stream these binary payloads to the updater instead of timing out.
    payloads: std::collections::HashMap<[u8; 32], [Vec<u8>; picket_release::BINARIES.len()]>,
}

impl MockUpdaterSys {
    fn new(units_json: Vec<u8>) -> Self {
        Self {
            st: std::sync::Mutex::new(MockUpdaterState {
                clock: Duration::ZERO,
                rand: 0x2000,
                owners: std::collections::HashMap::new(),
                fail_systemctl: Vec::new(),
                units_json,
                payloads: std::collections::HashMap::new(),
            }),
        }
    }

    fn fail(&self, prefix: &str, times: u32) {
        self.st
            .lock()
            .unwrap()
            .fail_systemctl
            .push((prefix.to_owned(), times));
    }
}

impl picket_edge_update::system::System for MockUpdaterSys {
    fn systemctl(&self, args: &[&str]) -> std::io::Result<picket_edge_update::system::CmdOutput> {
        let line = format!("systemctl {}", args.join(" "));
        let verb = args.first().copied().unwrap_or("");
        {
            let mut st = self.st.lock().unwrap();
            for (pat, rem) in &mut st.fail_systemctl {
                if *rem > 0 && line.starts_with(pat.as_str()) {
                    *rem -= 1;
                    return Ok(picket_edge_update::system::CmdOutput {
                        status: Some(1),
                        stdout: String::new(),
                        stderr: "injected failure".into(),
                    });
                }
            }
        }
        let stdout = match verb {
            "is-enabled" => "enabled\n",
            "is-active" => "active\n",
            _ => "",
        };
        Ok(picket_edge_update::system::CmdOutput {
            status: Some(0),
            stdout: stdout.into(),
            stderr: String::new(),
        })
    }

    fn sysusers(&self, _: &std::path::Path) -> std::io::Result<picket_edge_update::system::CmdOutput> {
        Ok(picket_edge_update::system::CmdOutput {
            status: Some(0),
            stdout: String::new(),
            stderr: String::new(),
        })
    }

    fn run(
        &self,
        _: &std::path::Path,
        _: &[&str],
        _: Option<(u32, u32)>,
    ) -> std::io::Result<picket_edge_update::system::CmdOutput> {
        unimplemented!("only uninstall runs programs")
    }

    fn analyze_verify(
        &self,
        _: &[std::path::PathBuf],
    ) -> std::io::Result<picket_edge_update::system::CmdOutput> {
        Ok(picket_edge_update::system::CmdOutput {
            status: Some(0),
            stdout: String::new(),
            stderr: String::new(),
        })
    }

    fn device_model(&self) -> std::io::Result<String> {
        Ok("UniFi Cloud Gateway Fiber".into())
    }

    fn run_units(
        &self,
        _: &std::path::Path,
        _: &str,
    ) -> Result<Vec<u8>, picket_edge_update::system::RunError> {
        Ok(self.st.lock().unwrap().units_json.clone())
    }

    fn is_root(&self) -> bool {
        true
    }

    fn booted_with_systemd(&self) -> bool {
        true
    }

    fn now(&self) -> std::time::SystemTime {
        std::time::SystemTime::now()
    }

    fn monotonic(&self) -> Duration {
        self.st.lock().unwrap().clock
    }

    fn sleep(&self, d: Duration) {
        self.st.lock().unwrap().clock += d;
    }

    fn boot_id(&self) -> std::io::Result<String> {
        Ok("boot-1".into())
    }

    fn host_arch(&self) -> String {
        std::env::consts::ARCH.into()
    }

    fn random_u64(&self) -> std::io::Result<u64> {
        let mut st = self.st.lock().unwrap();
        st.rand = st
            .rand
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        Ok(st.rand)
    }

    fn release_stream(
        &self,
        _: &picket_edge_update::fsx::Dir,
        _: u32,
    ) -> std::io::Result<std::os::unix::net::UnixStream> {
        use std::io::{Read, Write};
        let payloads = self.st.lock().unwrap().payloads.clone();
        if payloads.is_empty() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        let (updater, mut edge) = std::os::unix::net::UnixStream::pair()?;
        std::thread::spawn(move || -> std::io::Result<()> {
            let mut id = [0; 32];
            edge.read_exact(&mut id)?;
            let files = payloads
                .get(&id)
                .ok_or_else(|| std::io::Error::other("unexpected manifest"))?;
            let mut index = [0];
            loop {
                edge.read_exact(&mut index)?;
                if index[0] == u8::MAX {
                    edge.write_all(&[0; 40])?;
                    edge.read_exact(&mut index)?;
                    return Ok(());
                }
                edge.write_all(&files[usize::from(index[0])])?;
                edge.write_all(&index)?;
            }
        });
        Ok(updater)
    }

    fn chown(&self, _: &std::fs::File, logical: &std::path::Path, uid: u32, gid: u32) -> std::io::Result<()> {
        self.st
            .lock()
            .unwrap()
            .owners
            .insert(logical.to_path_buf(), (uid, gid));
        Ok(())
    }

    fn owner(&self, _: &std::fs::Metadata, logical: &std::path::Path) -> (u32, u32) {
        self.st
            .lock()
            .unwrap()
            .owners
            .get(logical)
            .copied()
            .unwrap_or((0, 0))
    }

    fn mount_id(&self, _: &std::fs::File, _: &std::fs::Metadata, _: &std::path::Path) -> Option<u32> {
        Some(22)
    }

    fn mountinfo(&self) -> std::io::Result<String> {
        Ok("22 1 179:2 / / rw - ext4 /dev/root rw\n".into())
    }
}

impl RealUpdaterHarness {
    fn new(release_keys: &[String], edge_json_mode: u32) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let root_path = tmp.path();
        std::fs::set_permissions(root_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        for rel in [
            "etc/systemd/system",
            "data/picket/bin/1.4.0",
            "data/picket/etc",
            "data/picket/var/releases",
        ] {
            let mut cur = root_path.to_path_buf();
            for part in std::path::Path::new(rel).components() {
                cur.push(part);
                if std::fs::symlink_metadata(&cur).is_err() {
                    std::fs::create_dir(&cur).unwrap();
                }
                std::fs::set_permissions(&cur, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        std::os::unix::fs::symlink("1.4.0", root_path.join("data/picket/bin/current")).unwrap();
        std::fs::write(
            root_path.join("etc/group"),
            "root:x:0:\npicket:x:880:\npicket-helper:x:881:\n",
        )
        .unwrap();
        let edge_json = root_path.join("data/picket/etc/edge.json");
        std::fs::write(
            &edge_json,
            json!({
                "data_dir": "/data/picket/var",
                "release_keys": release_keys,
            })
            .to_string(),
        )
        .unwrap();
        std::fs::set_permissions(&edge_json, std::fs::Permissions::from_mode(edge_json_mode)).unwrap();
        let settings =
            picket_edge_update::platform::Settings::defaults(&picket_edge_update::platform::LAYOUT);
        let units = picket_edge_update::units::render(&settings);
        for (name, text) in &units {
            std::fs::write(root_path.join("etc/systemd/system").join(name), text).unwrap();
        }
        let units_json = serde_json::to_vec(&picket_edge_update::api::UnitsOutput {
            format: picket_edge_update::api::UNITS_FORMAT,
            units,
        })
        .unwrap();
        let root = picket_edge_update::fsx::Root::new(root_path);
        let sys = MockUpdaterSys::new(units_json);
        Self { _tmp: tmp, root, sys }
    }

    fn result_path(&self) -> std::path::PathBuf {
        self.root.real("/data/picket/bin/update-result.json")
    }

    fn pending_path(&self) -> std::path::PathBuf {
        self.root.real("/data/picket/var/releases/pending.json")
    }

    fn bin_dir(&self) -> std::path::PathBuf {
        self.root.real("/data/picket/bin")
    }

    fn register_payload(&self, rel: &Release) {
        let digest = blake3::hash(&rel.manifest);
        let files = picket_release::BINARIES.map(payload);
        self.sys
            .st
            .lock()
            .unwrap()
            .payloads
            .insert(*digest.as_bytes(), files);
    }

    fn write_pending(&self, version: &str, rel: &Release, sig: &[u8], request_id: Option<&str>, tid: u64) {
        let pending = picket_api::update::Pending {
            transfer_id: tid,
            version: version.into(),
            blake3: rel.blake3.clone(),
            manifest: String::from_utf8(rel.manifest.clone()).unwrap(),
            minisig: String::from_utf8(sig.to_vec()).unwrap(),
            request_id: request_id.map(Into::into),
            downgrade_from: None,
        };
        std::fs::write(self.pending_path(), serde_json::to_vec(&pending).unwrap()).unwrap();
    }

    fn run_update(&self) -> picket_edge_update::update::RunEnd {
        picket_edge_update::update::run(&picket_edge_update::update::Env {
            root: &self.root,
            sys: &self.sys,
            data_dir: Some("/data/picket/var".into()),
        })
        .unwrap()
    }
}

fn update_failed_events(core: &MockCore) -> Vec<Value> {
    core.with(|s| {
        s.logs
            .iter()
            .filter(|v| v["kind"] == "update_failed")
            .cloned()
            .collect()
    })
}

/// #721: A failed rollback step can leave the snapshot behind after the first trigger retires.
/// When a later request wakes recovery (restarting the edge and losing its sender), the staging
/// failure must not hide the earlier rollback event or release block across delayed import and an
/// edge restart, and the later request must still be allowed to proceed without misattribution.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rollback_result_survives_a_later_staging_failure_and_edge_restart() {
    const REQ1: &str = "1111111111111111";
    const REQ2: &str = "2222222222222222";

    let (rel1, sig1) = release("9.9.1");
    let (rel2, sig2) = release("9.9.2");
    let up = RealUpdaterHarness::new(&[rel1.pk.clone(), rel2.pk.clone()], 0o640);
    up.register_payload(&rel1);
    // Readiness never arrives (no .update-ready.json), and unit reenable fails during rollback
    // while helper/edge still restart, leaving .units-prev behind after pending.json retires.
    up.sys.fail("systemctl reenable picket-edge.service", 4);
    up.write_pending("9.9.1", &rel1, &sig1, Some(REQ1), 1001);
    let picket_edge_update::update::RunEnd::Result(rollback) = up.run_update() else {
        panic!("expected rollback failure");
    };
    assert_eq!(rollback.stage.as_deref(), Some("rollback"));
    assert_eq!(rollback.request_id.as_deref(), Some(REQ1));
    assert_eq!(rollback.version, "9.9.1");
    assert!(!up.pending_path().exists());
    assert!(up.bin_dir().join(".units-prev").exists());

    // Before the edge imports the rollback result, a second request wakes recovery. Recovery
    // completes (restarting the edge), then the waiting request loses its sender at stage.
    up.sys.st.lock().unwrap().payloads.clear();
    up.write_pending("9.9.2", &rel2, &sig2, Some(REQ2), 2002);
    let picket_edge_update::update::RunEnd::Result(staged) = up.run_update() else {
        panic!("expected stage failure");
    };
    assert_eq!(staged.stage.as_deref(), Some("stage"));
    assert_eq!(staged.request_id.as_deref(), Some(REQ2));
    assert_eq!(staged.version, "9.9.2");
    assert_ne!(staged.result_id, rollback.result_id);
    assert!(!up.bin_dir().join(".units-prev").exists());

    // Now start the real edge pointing at the updater's result file.
    let core = MockCore::start().await;
    let d = dirs();
    updater_at(&up.bin_dir(), &d.data);
    serve(&core, "9.9.1", &rel1, &sig1);
    serve(&core, "9.9.2", &rel2, &sig2);
    let id1 = core.set_config(&config(json!({
        "auto_update": false, "version": "9.9.1", "blake3": rel1.blake3,
        "install_now": {"id": REQ1, "version": "9.9.1", "blake3": rel1.blake3}
    })));
    write_edge_json(
        &d.config,
        Some(&core),
        json!({"updates_enabled": true, "release_keys": [rel1.pk, rel2.pk]}),
    );
    let mut t = tuning(&d);
    t.update_result = Some(up.result_path());
    t.import_every = Duration::from_millis(50);
    let r = service::start(
        Options {
            config: Some(d.config.clone()),
            data_dir: Some(d.data.clone()),
            runtime_dir: d.run.clone(),
        },
        t,
        |_| {},
    )
    .await
    .unwrap();
    let edge = Arc::clone(&r.edge);
    assert!(wait_until(T, || crate::support::live(&edge, &id1)).await);
    assert!(
        wait_until(T, || {
            let s = edge.state.get();
            s.has_seen_result(&rollback.result_id) && s.has_seen_result(&staged.result_id)
        })
        .await,
        "both rollback and staging failure results are imported"
    );
    let evs = update_failed_events(&core);
    assert_eq!(evs[0]["result_id"], rollback.result_id);
    assert_eq!(evs[0]["stage"], "rollback");
    assert_eq!(evs[0]["version"], "9.9.1");
    assert_eq!(evs[1]["result_id"], staged.result_id);
    assert_eq!(evs[1]["stage"], "stage");
    assert_eq!(evs[1]["version"], "9.9.2");

    // 9.9.1 stays blocked and REQ1 is already settled; no handoff occurs for 9.9.1.
    assert_eq!(edge.state.get().rollback_from.as_deref(), Some("9.9.1"));
    assert_eq!(
        picket_edge::report::hello(&edge).blocked_release.as_deref(),
        Some("9.9.1")
    );
    assert_eq!(edge.state.get().applied.install_now.as_deref(), Some(REQ1));
    let cli = picket_edge::release::update_command(&edge, false).await.unwrap();
    assert_eq!(cli["installable"], false, "{cli}");
    assert!(pending(&d).is_none());

    // Restart the edge against the same state and result file: neither event duplicates and
    // 9.9.1 remains blocked.
    r.shutdown().await;
    let mut t = tuning(&d);
    t.update_result = Some(up.result_path());
    t.import_every = Duration::from_millis(50);
    let r = service::start(
        Options {
            config: Some(d.config.clone()),
            data_dir: Some(d.data.clone()),
            runtime_dir: d.run.clone(),
        },
        t,
        |_| {},
    )
    .await
    .unwrap();
    let edge = Arc::clone(&r.edge);
    assert!(wait_until(T, || crate::support::live(&edge, &id1)).await);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        update_failed_events(&core).len(),
        2,
        "stable result IDs deduplicate"
    );
    assert_eq!(edge.state.get().rollback_from.as_deref(), Some("9.9.1"));

    // Offering 9.9.2 with REQ2 now proceeds without attributing either failure to it.
    let id2 = core.set_config(&config(json!({
        "auto_update": false, "version": "9.9.2", "blake3": rel2.blake3,
        "install_now": {"id": REQ2, "version": "9.9.2", "blake3": rel2.blake3}
    })));
    core.changed(&id2);
    assert!(
        wait_until(T, || edge.state.get().applied.install_now.as_deref()
            == Some(REQ2))
        .await
    );
    assert_eq!(pending(&d).unwrap()["request_id"], REQ2);
    assert_eq!(pending(&d).unwrap()["version"], "9.9.2");
    r.shutdown().await;
}

/// #721 (comment 1): When the edge accepts a corrected signature after an earlier preflight
/// refusal, the privileged updater rejects it at `verify` (e.g. untrusted settings file), and
/// event delivery is delayed so `import_once` has not yet set `rollback_from`, another
/// `picket-edge update --install` for that version must be blocked immediately while retryable
/// staging failures remain eligible for backoff.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unimported_verify_failure_blocks_local_reinstall_before_event_delivery() {
    use picket_edge::release::update_command;

    let core = MockCore::start().await;
    let d = dirs();
    let (rel, trusted_by_edge) = release("9.9.9");
    let (other, untrusted) = release("9.9.9");
    assert_eq!(rel.manifest, other.manifest);
    serve(&core, "9.9.9", &rel, &untrusted);
    let id = core.set_config(&config(json!({
        "auto_update": false, "version": "9.9.9", "blake3": rel.blake3
    })));

    // Mode 0o664 makes the updater refuse to trust edge.json's release_keys and fall back to its
    // compiled-in key, so the updater rejects what the edge accepts.
    let up = RealUpdaterHarness::new(std::slice::from_ref(&rel.pk), 0o664);
    let mut t = tuning(&d);
    t.update_result = Some(up.result_path());
    t.import_every = Duration::from_millis(50);
    write_edge_json(
        &d.config,
        Some(&core),
        json!({"updates_enabled": true, "release_keys": [rel.pk]}),
    );
    let r = service::start(
        Options {
            config: Some(d.config.clone()),
            data_dir: Some(up.root.real("/data/picket/var")),
            runtime_dir: d.run.clone(),
        },
        t,
        |_| {},
    )
    .await
    .unwrap();
    let edge = Arc::clone(&r.edge);
    assert!(wait_until(T, || crate::support::live(&edge, &id)).await);

    let manifest = manifest_key("9.9.9");
    let signature = format!("{manifest}.minisig");
    // Step 1: earlier preflight signature refusal on the edge.
    let err = update_command(&edge, true).await.unwrap_err();
    assert!(err.to_string().contains("no trusted signature"), "{err}");
    assert_eq!(gets(&core, &signature), 1);

    // Step 2: replace with a signature the edge trusts (and updater rejects).
    core.with(|s| s.objects.insert(signature.clone(), trusted_by_edge.clone()));
    let e_cmd = Arc::clone(&edge);
    let install_task = tokio::spawn(async move { update_command(&e_cmd, true).await });
    assert!(wait_until(T, || up.pending_path().exists()).await);
    // Hold event delivery at MockCore before writing bin/update-result.json so import_loop reads
    // the verify result and pauses before persisting rollback_from.
    let mut log_posts = core.step_log_posts();
    // Run the real updater: it rejects at verify, writes bin/update-result.json, deletes pending.json.
    let picket_edge_update::update::RunEnd::Result(verify_res) = up.run_update() else {
        panic!("expected verify failure");
    };
    assert_eq!(verify_res.stage.as_deref(), Some("verify"));
    assert!(!up.pending_path().exists());
    // Wait for the transfer slot to be released (connect fails once pending.json is gone).
    assert!(install_task.await.unwrap().is_err());
    assert_eq!(gets(&core, &signature), 2);

    let (batch, release_receipt) = loop {
        let (batch, tx) = tokio::time::timeout(T, log_posts.recv()).await.unwrap().unwrap();
        if batch.iter().any(|v| v["kind"] == "update_failed") {
            break (batch, tx);
        }
        tx.send(()).unwrap();
    };
    assert_eq!(batch.iter().filter(|v| v["kind"] == "update_failed").count(), 1);
    assert_eq!(
        edge.state.get().rollback_from,
        None,
        "event delivery has not completed yet"
    );

    // Step 3: retrying the same version via `picket-edge update --install` is blocked immediately.
    let blocked = update_command(&edge, true).await.unwrap();
    assert_eq!(blocked["installable"], false, "{blocked}");
    assert_eq!(gets(&core, &manifest), 2, "no second transfer queued");
    assert_eq!(gets(&core, &signature), 2);
    assert!(!up.pending_path().exists());

    // Release event delivery: the original verify result is imported and rollback_from is persisted.
    release_receipt.send(()).unwrap();
    core.resume_log_posts();
    drop(log_posts);
    assert!(wait_until(T, || edge.state.get().has_seen_result(&verify_res.result_id)).await);
    assert_eq!(edge.state.get().rollback_from.as_deref(), Some("9.9.9"));
    let evs = update_failed_events(&core);
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0]["result_id"], verify_res.result_id);
    assert_eq!(evs[0]["stage"], "verify");

    // Contrast: a retryable stage failure for a different version stays installable while unimported.
    let (rel_b, sig_b) = release("9.9.10");
    serve(&core, "9.9.10", &rel_b, &sig_b);
    let up_b = RealUpdaterHarness::new(std::slice::from_ref(&rel_b.pk), 0o640);
    up_b.write_pending("9.9.10", &rel_b, &sig_b, None, 3003);
    let picket_edge_update::update::RunEnd::Result(stage_res) = up_b.run_update() else {
        panic!("expected stage failure");
    };
    assert_eq!(stage_res.stage.as_deref(), Some("stage"));
    assert!(
        !picket_edge::update::blocks_version(
            &picket_edge::state::State::default(),
            Some(&up_b.result_path()),
            "9.9.10"
        )
        .unwrap()
    );

    r.shutdown().await;
}

/// #721 (comment 2, case 1): The edge accepts signature S1 which the updater rejects at `verify`.
/// Before the edge reads that result, a second attempt with signature S2 (trusted by both) fails
/// at `stage`. Both the terminal `verify` event and the version block must survive.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn staging_failure_after_unread_verify_failure_preserves_terminal_event_and_block() {
    let (rel_s1, sig_s1) = release("9.9.9");
    let (rel_s2, sig_s2) = release("9.9.9");
    assert_eq!(rel_s1.manifest, rel_s2.manifest);

    // Updater trusts only S2's key (edge trusts S1 first, then S2).
    let up = RealUpdaterHarness::new(std::slice::from_ref(&rel_s2.pk), 0o640);
    up.write_pending("9.9.9", &rel_s1, &sig_s1, None, 4001);
    let picket_edge_update::update::RunEnd::Result(verify_res) = up.run_update() else {
        panic!("expected verify failure");
    };
    assert_eq!(verify_res.stage.as_deref(), Some("verify"));

    // Before the edge reads bin/update-result.json, a second attempt with S2 fails at stage.
    up.write_pending("9.9.9", &rel_s2, &sig_s2, None, 4002);
    let picket_edge_update::update::RunEnd::Result(stage_res) = up.run_update() else {
        panic!("expected stage failure");
    };
    assert_eq!(stage_res.stage.as_deref(), Some("stage"));
    assert_ne!(stage_res.result_id, verify_res.result_id);

    // Now the edge starts and imports bin/update-result.json.
    let core = MockCore::start().await;
    let d = dirs();
    serve(&core, "9.9.9", &rel_s2, &sig_s2);
    let id = core.set_config(&config(json!({
        "auto_update": false, "version": "9.9.9", "blake3": rel_s2.blake3
    })));
    let mut t = tuning(&d);
    t.update_result = Some(up.result_path());
    t.import_every = Duration::from_millis(50);
    let r = start_t(&d, &core, &rel_s2.pk, t).await;
    let edge = Arc::clone(&r.edge);
    assert!(wait_until(T, || crate::support::live(&edge, &id)).await);
    assert!(
        wait_until(T, || {
            let s = edge.state.get();
            s.has_seen_result(&verify_res.result_id) && s.has_seen_result(&stage_res.result_id)
        })
        .await
    );
    let evs = update_failed_events(&core);
    assert_eq!(evs[0]["result_id"], verify_res.result_id);
    assert_eq!(evs[0]["stage"], "verify");
    assert_eq!(evs[0]["version"], "9.9.9");
    assert_eq!(evs[1]["result_id"], stage_res.result_id);
    assert_eq!(evs[1]["stage"], "stage");
    assert_eq!(evs[1]["version"], "9.9.9");
    assert_eq!(edge.state.get().rollback_from.as_deref(), Some("9.9.9"));
    let cli = picket_edge::release::update_command(&edge, false).await.unwrap();
    assert_eq!(cli["installable"], false, "{cli}");
    r.shutdown().await;
}

/// #721 (comment 2, case 2): A retryable `stage` failure for an `install_now` request is read
/// into memory by `import_once` while its event receipt is delayed. A second transfer for the
/// same request earns a durable acknowledgement before the older receipt completes. Releasing the
/// older receipt must leave the newer transfer's acknowledgement intact.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delayed_retryable_stage_receipt_preserves_newer_transfers_acknowledgement() {
    let core = MockCore::start().await;
    let d = dirs();
    let (rel, sig) = release("9.9.9");
    serve(&core, "9.9.9", &rel, &sig);

    let up = RealUpdaterHarness::new(std::slice::from_ref(&rel.pk), 0o640);
    let id0 = core.set_config(&config(Value::Null));
    write_edge_json(
        &d.config,
        Some(&core),
        json!({"updates_enabled": true, "release_keys": [rel.pk]}),
    );
    let mut t = tuning(&d);
    t.update_result = Some(up.result_path());
    t.import_every = Duration::from_millis(50);
    let r = service::start(
        Options {
            config: Some(d.config.clone()),
            data_dir: Some(d.data.clone()),
            runtime_dir: d.run.clone(),
        },
        t,
        |_| {},
    )
    .await
    .unwrap();
    let edge = Arc::clone(&r.edge);
    assert!(wait_until(T, || crate::support::live(&edge, &id0)).await);

    // Hold event delivery at MockCore before writing bin/update-result.json so import_loop reads
    // Transfer 1's retryable stage failure into memory and pauses awaiting receipt.
    let mut log_posts = core.step_log_posts();

    // Produce a real updater stage failure for Transfer 1 of REQ, then start the updater socket
    // for Transfer 2 (after run_update's delete_leftovers has run).
    const TRANSFER_1: u64 = 5001;
    up.write_pending("9.9.9", &rel, &sig, Some(REQ), TRANSFER_1);
    let picket_edge_update::update::RunEnd::Result(stage_res) = up.run_update() else {
        panic!("expected stage failure");
    };
    assert_eq!(stage_res.stage.as_deref(), Some("stage"));
    assert_eq!(stage_res.request_id.as_deref(), Some(REQ));
    assert_eq!(stage_res.transfer_id, Some(TRANSFER_1));
    updater_at(&up.bin_dir(), &d.data);

    // Step 1: import_loop reads Transfer 1's retryable stage result into memory and awaits receipt.
    let release_receipt = loop {
        let (batch, tx) = tokio::time::timeout(T, log_posts.recv()).await.unwrap().unwrap();
        if batch
            .iter()
            .any(|v| v["kind"] == "update_failed" && v["result_id"] == stage_res.result_id)
        {
            break tx;
        }
        tx.send(()).unwrap();
    };

    // Step 2: while Transfer 1's receipt is still held, a second transfer for the same REQ earns
    // a durable acknowledgement from the updater socket.
    let id1 = core.set_config(&config(json!({
        "auto_update": false,
        "version": "9.9.9",
        "blake3": rel.blake3,
        "install_now": {"id": REQ, "version": "9.9.9", "blake3": rel.blake3}
    })));
    core.changed(&id1);
    assert!(wait_until(T, || edge.state.get().applied.install_now.as_deref() == Some(REQ)).await);
    let transfer_2 = pending(&d).unwrap()["transfer_id"].as_u64().unwrap();
    assert_ne!(transfer_2, TRANSFER_1);
    assert_eq!(edge.state.get().install_transfer_id, Some(transfer_2));

    // Step 3: release Transfer 1's delayed receipt. Transfer 2's acknowledgement must stay intact.
    release_receipt.send(()).unwrap();
    core.resume_log_posts();
    drop(log_posts);
    assert!(wait_until(T, || edge.state.get().has_seen_result(&stage_res.result_id)).await);
    let state = edge.state.get();
    assert_eq!(state.applied.install_now.as_deref(), Some(REQ));
    assert_eq!(state.install_transfer_id, Some(transfer_2));
    assert!(state.has_seen_result(&stage_res.result_id));
    assert!(state.has_seen_transfer(TRANSFER_1));
    assert_eq!(update_failed_events(&core).len(), 1);
    r.shutdown().await;
}

/// #721: Because `result::append` keeps blocking failures ahead of retryable churn, an old
/// blocking failure can stay in `bin/update-result.json` across > 32 subsequent imports. The edge
/// must keep every imported ID still in the file in `results_seen` (never re-importing it or
/// re-blocking its version) and prune IDs once the file evicts them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn imported_blocking_failure_is_not_reimported_after_many_later_stage_failures() {
    use picket_edge_update::api::{Outcome, UpdateResult, stage};
    use picket_edge_update::result::{MAX_PREVIOUS_RESULTS, append};

    let core = MockCore::start().await;
    let d = dirs();
    let (rel, _) = release("9.9.9");
    let id0 = core.set_config(&config(Value::Null));
    let mut t = tuning(&d);
    t.update_result = Some(d.data.join("unused-result.json"));
    let r = start_t(&d, &core, &rel.pk, t).await;
    let edge = Arc::clone(&r.edge);
    assert!(wait_until(T, || crate::support::live(&edge, &id0)).await);

    let result_path = d.data.join("retained-result.json");
    let now = picket_api::time::format_micros(&picket_api::time::Timestamp::now());
    let make = |id: &str, st: &str, version: &str| UpdateResult {
        result_id: id.into(),
        request_id: None,
        transfer_id: None,
        outcome: Outcome::Failed,
        stage: Some(st.into()),
        version: version.into(),
        at: now.clone(),
    };

    // Import an initial blocking rollback failure for 9.9.1.
    let rollback = make("rb-991", stage::ROLLBACK, "9.9.1");
    let mut history = vec![rollback.clone()];
    let file = append(Vec::new(), rollback.clone());
    std::fs::write(&result_path, serde_json::to_vec(&file).unwrap()).unwrap();
    picket_edge::update::import_once(&edge, &result_path)
        .await
        .unwrap();
    assert_eq!(edge.state.get().rollback_from.as_deref(), Some("9.9.1"));
    assert_eq!(update_failed_events(&core).len(), 1);

    // Clear rollback_from as convergence does once core offers another release.
    edge.state.update(|s| s.rollback_from = None).unwrap();

    // Append and import 40 subsequent retryable stage failures while rb-991 stays retained in
    // bin/update-result.json due to priority eviction.
    for i in 0..40usize {
        let next = make(&format!("stage-{i}"), stage::STAGE, "9.9.2");
        let file = append(history, next);
        std::fs::write(&result_path, serde_json::to_vec(&file).unwrap()).unwrap();
        history = file.previous;
        history.push(file.latest);
        picket_edge::update::import_once(&edge, &result_path)
            .await
            .unwrap();
    }

    assert!(
        history.iter().any(|item| item.result_id == "rb-991"),
        "blocking rollback must still be retained in the result file"
    );
    let state = edge.state.get();
    assert!(state.has_seen_result("rb-991"));
    assert!(state.results_seen.len() <= MAX_PREVIOUS_RESULTS + 1);
    assert_eq!(
        state.update.as_ref().map(|u| u.result_id.as_str()),
        Some("stage-39")
    );
    assert_eq!(state.rollback_from, None);
    assert!(!picket_edge::update::blocks_version(&state, Some(&result_path), "9.9.1").unwrap());
    let evs = update_failed_events(&core);
    assert_eq!(evs.len(), 41);
    assert_eq!(
        evs.iter().filter(|e| e["result_id"] == "rb-991").count(),
        1,
        "rb-991 must never be re-imported"
    );

    // Startup scan must not re-block 9.9.1 either.
    picket_edge::update::record_startup_results(&edge.state, Some(&result_path)).unwrap();
    assert_eq!(edge.state.get().rollback_from, None);

    // Once newer blocking failures finally evict rb-991 from the file, results_seen prunes it.
    for i in 0..=MAX_PREVIOUS_RESULTS {
        let next = make(&format!("verify-{i}"), stage::VERIFY, &format!("9.10.{i}"));
        let file = append(history, next);
        std::fs::write(&result_path, serde_json::to_vec(&file).unwrap()).unwrap();
        history = file.previous;
        history.push(file.latest);
    }
    assert!(!history.iter().any(|item| item.result_id == "rb-991"));
    picket_edge::update::import_once(&edge, &result_path)
        .await
        .unwrap();
    let state = edge.state.get();
    assert!(!state.results_seen.iter().any(|id| id == "rb-991"));
    assert!(state.results_seen.len() <= MAX_PREVIOUS_RESULTS + 1);
    r.shutdown().await;
}
