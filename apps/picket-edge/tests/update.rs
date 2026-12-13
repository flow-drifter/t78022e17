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
    let mut t = Tuning {
        platform: Some(picket_edge::paths::HostPlatform::Debian),
        clock: Some(picket_edge::clock::Clock::fixed(true)),
        update_result: Some(d.data.join("no-update-result.json")),
        service: Some(false),
        firmware_file: d.data.join("no-such-version-file"),
        ..Default::default()
    };
    t.session.backoff_min = Duration::from_millis(50);
    t.session.backoff_max = Duration::from_millis(300);
    t.convergence.retry_min = Duration::from_millis(50);
    t.convergence.retry_max = Duration::from_millis(300);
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
    use std::os::fd::AsRawFd;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    std::fs::create_dir_all(&d.data).unwrap();
    let bin = std::fs::File::open(&d.data).unwrap();
    let listener =
        tokio::net::UnixListener::bind(format!("/proc/self/fd/{}/.update.sock", bin.as_raw_fd())).unwrap();
    let pending = d.data.join("releases/pending.json");
    let completed = d.data.join("complete");
    let hold = d.data.join("hold-ack");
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
        "edge": {"id": "e-01", "name": "test-edge", "platform": "debian"},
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
    let path = d.data.join("state.json");
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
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
    assert!(wait_until(T, || edge.active().object_id.as_deref() == Some(id.as_str())).await);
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
            "result_id": "a1b2c3d4e5f60718", "request_id": REQ, "version": "0.0.1",
            "outcome": "failed", "stage": "stage"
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
    assert!(wait_until(T, || edge.active().object_id.as_deref() == Some(id.as_str())).await);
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
    assert!(wait_until(T, || edge.active().object_id.as_deref() == Some(id.as_str())).await);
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
        assert!(wait_until(T, || edge.active().object_id.as_deref() == Some(id.as_str())).await);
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
        assert!(wait_until(T, || edge.active().object_id.as_deref() == Some(id.as_str())).await);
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
    assert!(wait_until(T, || edge.active().object_id.as_deref() == Some(&id)).await);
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
    assert!(wait_until(T, || edge.active().object_id.as_deref() == Some(&id)).await);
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
    assert!(wait_until(T, || edge.active().object_id.as_deref() == Some(id.as_str())).await);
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
    assert!(wait_until(T, || edge.active().object_id.as_deref() == Some(id.as_str())).await);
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
    assert!(wait_until(T, || edge.active().object_id.as_deref() == Some(id2.as_str())).await);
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
    assert!(wait_until(T, || edge.active().object_id.as_deref() == Some(id.as_str())).await);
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
    assert!(wait_until(T, || edge.active().object_id.as_deref() == Some(id.as_str())).await);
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
    assert!(wait_until(T, || edge.active().object_id.as_deref() == Some(id.as_str())).await);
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
    assert!(wait_until(T, || edge.active().object_id.as_deref() == Some(id.as_str())).await);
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
        assert!(wait_until(T, || edge.active().object_id.as_deref() == Some(id.as_str())).await);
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
