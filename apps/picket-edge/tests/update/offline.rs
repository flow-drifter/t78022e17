//! Real service restarts against the same data tree. Only the updater peer
//! and an incompatible loader are stand-ins.

use super::*;
use crate::bundlekit::{build_bundle, parse_rules, publish};
use crate::dnsh::{Act, Ans, FakeUpstream, Q, a, plain_upstream, udp_q};
use picket_bundle::compile::{BuildOptions, CompileOptions, build, compile_rules};
use picket_edge::bundles::record::Record;
use picket_edge::dns::interfaces::{Interfaces, Table};
use picket_edge::hooks::{Activation, ActivationTarget, Activator};
use picket_edge::state::StateStore;
use picket_edge_update::{
    release::{HANDOFF, Handoff},
    snapshot::NAME,
    update::READY_FILE,
};
use picket_rules::matcher::BundlePurpose;
use std::fs;
use std::path::Path;

const RUN: &str = "aaaaaaaaaaaaaaaa";

fn trial(d: &Dirs, baseline: [u8; 40]) {
    fs::create_dir_all(d.data.join(NAME)).unwrap();
    let link = d.data.join("current");
    if fs::symlink_metadata(&link).is_err() {
        std::os::unix::fs::symlink(picket_api::release_version(), link).unwrap();
    }
    let handoff = Handoff {
        version: picket_api::release_version().to_owned(),
        result_id: RUN.into(),
        policy: baseline[..32].try_into().unwrap(),
        bound_listeners: u64::from_le_bytes(baseline[32..].try_into().unwrap()),
    };
    fs::write(d.data.join(HANDOFF), serde_json::to_vec(&handoff).unwrap()).unwrap();
}

fn confirm(d: &Dirs) {
    let result = json!({"outcome":"ok", "result_id":RUN, "version":picket_api::release_version()});
    fs::write(tuning(d).update_result.unwrap(), result.to_string()).unwrap();
}

// The candidate decodes the config but cannot load one bundle. Everything
// the original reader needs, including the head itself, is still intact.
struct MissingBundle(&'static str);

#[async_trait::async_trait]
impl Activator for MissingBundle {
    async fn activate(&self, edge: &picket_edge::edge::Edge, target: &ActivationTarget) -> Activation {
        let result = edge.bundles.activate(edge, target).await;
        let mut active = edge.active();
        assert!(
            Arc::make_mut(&mut Arc::make_mut(&mut active).bundles)
                .bundles
                .remove(self.0)
                .is_some()
        );
        edge.active.store(active);
        result
    }
}

async fn restart(d: &Dirs, missing: Option<&'static str>) -> Running {
    restart_with(d, missing, tuning(d)).await
}

async fn restart_with(d: &Dirs, missing: Option<&'static str>, settings: Tuning) -> Running {
    service::start(
        Options {
            config: Some(d.config.clone()),
            data_dir: Some(d.data.clone()),
            runtime_dir: d.run.clone(),
        },
        settings,
        |hooks| {
            if let Some(name) = missing {
                hooks.set_activator(Box::new(MissingBundle(name)));
            }
        },
    )
    .await
    .unwrap()
}

async fn offline_handoff(d: &Dirs, up: &FakeUpstream) -> [u8; 40] {
    let core = MockCore::start().await;
    let source = serving(d, &core, up, false).await;
    answers(&source).await;
    let handoff = picket_edge::release::update_command(&source.edge, true)
        .await
        .unwrap();
    assert_eq!(handoff["handed_off"], true);
    let policy = fs::read(d.data.join("complete")).unwrap().try_into().unwrap();
    drop(core);
    answers(&source).await;
    source.shutdown().await;
    policy
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trial_waits_for_a_slow_ssd_before_loading_its_only_copy_of_the_filters() {
    let up =
        FakeUpstream::plain(|m, _| Act::Answer(Ans::records(vec![a(&m.qname, "93.184.216.34", 0)]))).await;
    let d = dirs();
    let policy = offline_handoff(&d, &up).await;

    // Keep the same store, accessible only after the drive passes its first check.
    let ssd = d.data.with_file_name("ssd");
    fs::create_dir_all(&ssd).unwrap();
    fs::rename(d.data.join("bundles"), ssd.join("bundles")).unwrap();
    let mut config: Value = serde_json::from_slice(&fs::read(&d.config).unwrap()).unwrap();
    config["ssd_dir"] = json!(ssd);
    fs::write(&d.config, config.to_string()).unwrap();
    trial(&d, policy);
    let (release, blocked) = std::sync::mpsc::channel::<()>();
    let blocked = std::sync::Mutex::new(blocked);
    let mut settings = tuning(&d);
    settings.storage.ssd_check = Some(Arc::new(move || {
        assert_eq!(
            blocked.lock().unwrap().recv_timeout(T),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
        );
        Ok(())
    }));
    let startup = restart_with(&d, None, settings);
    tokio::pin!(startup);
    // Hold the check past the two-second deadline for an ordinary boot.
    assert!(
        tokio::time::timeout(Duration::from_millis(2500), &mut startup)
            .await
            .is_err()
    );
    assert_admin_waiting(&d).await;
    assert!(!d.data.join(READY_FILE).exists());
    drop(release);
    let candidate = tokio::time::timeout(T, startup).await.unwrap();
    assert!(candidate.edge.storage.ssd_passing());
    answers(&candidate).await;
    assert!(wait_until(T, || d.data.join(READY_FILE).exists()).await);
    assert!(up.seen().iter().all(|q| !q.msg.qname.starts_with("blocked.")));
    candidate.shutdown().await;
}

/// Stores a running allow of the client at 127.0.0.1.
fn store_allow(d: &Dirs) {
    let now = picket_api::time::Timestamp::now();
    let client = "127.0.0.1".parse().unwrap();
    let allow = picket_edge::allows::StoredAllow {
        allow_id: "own".into(),
        kind: picket_api::logs::AllowKind::Dns,
        device: picket_edge::neighbours::format_mac(&picket_edge::testkit::mac(client)),
        device_name: None,
        source_addr: "127.0.0.1".into(),
        target: "blocked.example".into(),
        subdomains: None,
        block_id: Some("k3j9q2".into()),
        profile: Some("default".into()),
        block_time: None,
        block_ttl: None,
        addresses: vec![],
        created_at: now,
        expires_at: now + jiff::SignedDuration::from_secs(3600),
        extra: Default::default(),
    };
    let (logs, _rx) = picket_edge::logs::LogProducer::new("b".into(), Arc::default());
    picket_edge::allows::AllowsStore::load(&d.data.join("allows.json"), logs)
        .upsert(allow)
        .unwrap();
}

/// A new release that can't read the stored UniFi assignment runs without any, under which every
/// allow would end. Its trial fails for that, so the allows stay for the previous release.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_trial_ends_no_allow() {
    let up =
        FakeUpstream::plain(|m, _| Act::Answer(Ans::records(vec![a(&m.qname, "93.184.216.34", 0)]))).await;
    let d = dirs();
    let policy = offline_handoff(&d, &up).await;
    store_allow(&d);
    let allows = d.data.join("allows.json");
    let before = fs::read(&allows).unwrap();
    let assignments: Vec<_> = fs::read_dir(d.data.join("assignments"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    let readable: Vec<_> = assignments.iter().map(|p| fs::read(p).unwrap()).collect();
    assert!(!assignments.is_empty());
    for p in &assignments {
        fs::write(p, b"{}").unwrap();
    }

    trial(&d, policy);
    let candidate = restart(&d, None).await;
    let edge = &candidate.edge;
    assert!(edge.active().config.is_some() && edge.assignment.held().is_none());
    assert!(
        edge.dns.listeners.local_addrs("lan").is_empty(),
        "the trial failed"
    );
    edge.bypass.recheck_all(edge).await;
    candidate.shutdown().await;
    assert_eq!(fs::read(&allows).unwrap(), before);

    // Rolled back, the previous release reads its assignment and goes on with the allow.
    fs::remove_dir(d.data.join(NAME)).unwrap();
    for (p, bytes) in assignments.iter().zip(readable) {
        fs::write(p, bytes).unwrap();
    }
    let previous = restart(&d, None).await;
    let listeners = &previous.edge.dns.listeners;
    assert!(wait_until(T, || !listeners.local_addrs("lan").is_empty()).await);
    let addr = listeners.local_addrs("lan")[0];
    assert_eq!(udp_q(addr, &Q::new("blocked.example", 1)).await.rcode, 0);
    previous.shutdown().await;
}

/// A trial activates its stored config before anything reads the interfaces, so no device can
/// be placed yet: a running temporary allow waits for that instead of ending (#758).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_running_allow_survives_the_update_trial() {
    let up =
        FakeUpstream::plain(|m, _| Act::Answer(Ans::records(vec![a(&m.qname, "93.184.216.34", 0)]))).await;
    let d = dirs();
    let policy = offline_handoff(&d, &up).await;
    store_allow(&d);

    trial(&d, policy);
    let mut settings = tuning(&d);
    let links = settings.interfaces.take().unwrap().snapshot();
    let links = links.last_table();
    settings.interfaces = Some(Interfaces::simulated(Table::default()));
    let candidate = restart_with(&d, None, settings).await;
    let edge = &candidate.edge;
    let held = || edge.allows.list().iter().any(|a| a.allow_id == "own");
    assert!(edge.active().config.is_some(), "the trial runs the stored policy");
    edge.bypass.recheck_all(edge).await;
    assert!(held(), "no interface is known yet");
    edge.dns.interfaces.set(Table {
        names: links.names.clone(),
        addrs: links.addrs.clone(),
        nets: links.nets.clone(),
        ..Table::default()
    });
    edge.bypass.recheck_all(edge).await;
    assert!(held(), "judged on its network, and still allowed");
    let listeners = &edge.dns.listeners;
    assert!(wait_until(T, || !listeners.local_addrs("lan").is_empty()).await);
    let addr = listeners.local_addrs("lan")[0];
    assert_eq!(udp_q(addr, &Q::new("blocked.example", 1)).await.rcode, 0);
    candidate.shutdown().await;
}

async fn assert_admin_waiting(d: &Dirs) {
    let socket = d.run.join(picket_edge::paths::ADMIN_SOCKET);
    let status = tokio::time::timeout(
        Duration::from_secs(3),
        picket_edge::admin::call(&socket, "status", json!({})),
    )
    .await
    .expect("admin must answer while trial readiness is pending")
    .unwrap();
    assert_eq!(status.get("ready_version"), Some(&Value::Null));
}

async fn answers(r: &Running) {
    let listeners = &r.edge.dns.listeners;
    assert!(wait_until(T, || !listeners.local_addrs("lan").is_empty()).await);
    let addr = listeners.local_addrs("lan")[0];
    let blocked = udp_q(addr, &Q::new("blocked.example", 1)).await;
    assert_eq!(blocked.rcode, 3);
    assert!(blocked.ede_codes().contains(&15));
    let allowed = udp_q(addr, &Q::new("allowed.example", 1)).await;
    assert_eq!(
        allowed.ips(),
        ["93.184.216.34".parse::<std::net::IpAddr>().unwrap()]
    );
}

async fn serving(d: &Dirs, core: &MockCore, up: &FakeUpstream, memory_only: bool) -> Running {
    let (rel, sig) = release("9.9.9");
    serve(core, "9.9.9", &rel, &sig);
    let block = build_bundle("b", &["||allowed.example^", "||blocked.example^"], None);
    let rules = parse_rules(&["||allowed.example^"]);
    let allow = build(
        &compile_rules(&rules, &CompileOptions::new(BundlePurpose::Allow, None)),
        &BuildOptions::new("a", BundlePurpose::Allow),
    )
    .unwrap();
    let a = publish(core, &allow.head, &allow.blobs);
    let b = publish(core, &block.head, &block.blobs);
    let id = core.set_config(&json!({
        "edge":{"id":"e-01","name":"test-edge"},
        "listeners":[{"id":"lan","proto":"dns","bind":"127.0.0.1:0"}],
        "lan":"default",
        "profiles":{"default":{"upstream_group":"g","allow":["a"],"block":["b"],
            "block_response":{"type":"nxdomain","ttl":10},
            "temporary_allows":{"self_service":true,"max_duration":"1d"}}},
        "upstreams":{"up":plain_upstream(up,"udp")},
        "upstream_groups":{"g":{"upstreams":["up"],"strategy":"failover"}},
        "bundles":{"a":a,"b":b},
        "release":{"auto_update":false,"version":"9.9.9","blake3":rel.blake3}
    }));
    let r = if memory_only {
        updater(d);
        write_edge_json(
            &d.config,
            Some(core),
            json!({"updates_enabled":true,"release_keys":[rel.pk],"ssd_dir":d.data.with_file_name("absent-ssd")}),
        );
        restart(d, None).await
    } else {
        start(d, core, &rel.pk).await
    };
    assert!(wait_until(T, || crate::support::live(&r.edge, &id)).await);
    r
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn release_changes_while_policy_is_held_keep_dns_filtering() {
    use picket_edge::release::update_command;

    let up =
        FakeUpstream::plain(|m, _| Act::Answer(Ans::records(vec![a(&m.qname, "93.184.216.34", 0)]))).await;
    let d = dirs();
    let core = MockCore::start().await;
    let r = serving(&d, &core, &up, false).await;
    let active = r.edge.active().object_id.clone().unwrap();
    let policy = core.with(|s| s.config.clone().unwrap());
    answers(&r).await;

    let replacement = json!({"auto_update":false,"version":"9.9.10","blake3":"a".repeat(64)});
    for offer in [replacement, Value::Null] {
        let id = core.update_only(offer.clone(), Value::Null);
        assert!(wait_until(T, || r.edge.convergence.load().fetched.as_ref() == Some(&id)).await);
        let cli = update_command(&r.edge, false).await.unwrap();
        assert_eq!(cli["offered"], offer["version"]);
        assert_eq!(r.edge.active().object_id.as_ref(), Some(&active));
        answers(&r).await;
    }
    core.with(|s| s.config = Some(policy));
    core.changed(&active);
    assert!(wait_until(T, || r.edge.convergence.load().fetched.as_ref() == Some(&active)).await);
    assert_eq!(update_command(&r.edge, false).await.unwrap()["offered"], "9.9.9");
    answers(&r).await;
    assert!(up.seen().iter().all(|q| !q.msg.qname.starts_with("blocked.")));
    r.shutdown().await;
}

async fn wait_saved(source: &Running) {
    assert!(
        wait_until(T, || {
            let state = source.edge.state.get();
            // The session with core stores that the edge has started (`starts`) before it takes a message.
            !state.configs.is_empty() && state.attempt.is_none() && state.starts == 0
        })
        .await
    );
}

/// The new version starts from the filters on disk, so the edge hands over only with every file of
/// theirs there: each one missing, or a folder in its place, holds the update off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_update_waits_for_every_stored_filter_file() {
    use picket_bundle::head::{Head, RICH};
    use picket_edge::release::{pending_path, update_command};

    fn files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        for e in fs::read_dir(dir).unwrap() {
            let path = e.unwrap().path();
            if path.is_dir() {
                files(&path, out);
            } else {
                out.push(path);
            }
        }
    }

    let up =
        FakeUpstream::plain(|m, _| Act::Answer(Ans::records(vec![a(&m.qname, "93.184.216.34", 0)]))).await;
    let d = dirs();
    let core = MockCore::start().await;
    let source = serving(&d, &core, &up, false).await;
    let edge = &source.edge;
    wait_saved(&source).await;
    // Places the filters now: the edge's first round of its own would put back what goes missing
    // below.
    edge.bundles.follow_locations(edge).await;
    let mut stored = Vec::new();
    for bundle in ["a", "b"] {
        files(&edge.layout.bundles_dir().join(bundle), &mut stored);
    }
    // Not needed: one of two copies of `rich.json`, which bundles may share, and the overrides, which
    // only make a later change of the bundle cheaper.
    let heads: Vec<Head> = stored
        .iter()
        .filter_map(|f| Head::from_bytes(&fs::read(f).unwrap()).ok())
        .collect();
    assert_eq!(heads.len(), 2);
    let needed = |f: &Path| {
        let name = f.file_name().unwrap();
        let copies = stored.iter().filter(|x| x.file_name() == Some(name)).count();
        !heads.iter().any(|h| {
            h.overrides.as_ref().is_some_and(|o| name == o.blob.as_str())
                || (copies > 1 && h.segment(RICH).is_some_and(|id| name == id))
        })
    };
    let stored: Vec<_> = stored.iter().filter(|f| needed(f)).collect();
    assert!(stored.len() >= 4, "{stored:?}");
    let aside = d.data.with_file_name("aside");
    for file in stored {
        for folder in [false, true] {
            fs::rename(file, &aside).unwrap();
            if folder {
                fs::create_dir(file).unwrap();
            }
            let error = update_command(edge, true)
                .await
                .expect_err(&file.display().to_string());
            assert!(
                format!("{error:#}").contains("missing"),
                "{}: {error:#}",
                file.display()
            );
            assert!(!d.data.join("complete").exists());
            if folder {
                fs::remove_dir(file).unwrap();
            }
            fs::rename(&aside, file).unwrap();
            // As the updater does once it has lost the stream.
            fs::remove_file(pending_path(edge)).unwrap();
        }
    }
    assert_eq!(update_command(edge, true).await.unwrap()["handed_off"], true);
    source.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_restart_selection_defers_handoff_until_repaired() {
    use picket_edge::release::update_command;
    use picket_edge::state::StoredConfig;

    let up =
        FakeUpstream::plain(|m, _| Act::Answer(Ans::records(vec![a(&m.qname, "93.184.216.34", 0)]))).await;
    let d = dirs();
    let core = MockCore::start().await;
    let source = serving(&d, &core, &up, false).await;
    let edge = &source.edge;
    answers(&source).await;
    wait_saved(&source).await;
    let root = edge.layout.bundles_dir();
    let record = Record::load(&root).unwrap();
    let mut stale = record.clone();
    stale.configs[0].bundles.remove("b").unwrap();
    stale.save(&root).unwrap();
    let error = update_command(edge, true).await.unwrap_err();
    assert!(format!("{error:#}").contains("filter references"), "{error:#}");
    assert!(!d.data.join("complete").exists());
    answers(&source).await;
    // Retire the failed request as the updater would after losing the stream.
    fs::remove_file(picket_edge::release::pending_path(edge)).unwrap();
    record.save(&root).unwrap();

    // A failed write can leave another config stored than the one that runs.
    let bytes = br#"{"edge":{"id":"e-01","name":"older"},"listeners":[]}"#;
    let hash = picket_api::ids::object_id(bytes);
    let path = edge.layout.config_dir().join(format!("{hash}.json"));
    fs::write(&path, bytes).unwrap();
    edge.state
        .update(|s| {
            s.configs.insert(0, StoredConfig { hash });
        })
        .unwrap();
    let error = update_command(edge, true).await.unwrap_err();
    assert!(format!("{error:#}").contains("configuration"), "{error:#}");
    assert!(!d.data.join("complete").exists());
    answers(&source).await;
    fs::remove_file(picket_edge::release::pending_path(edge)).unwrap();

    fs::remove_file(path).unwrap();
    edge.state
        .update(|s| {
            s.configs.remove(0);
        })
        .unwrap();
    assert_eq!(update_command(edge, true).await.unwrap()["handed_off"], true);
    source.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_update_waits_for_a_stored_config_whose_verdict_set_loads() {
    use picket_bundle::verdict::VerdictKind;
    use picket_edge::release::update_command;

    let d = dirs();
    let core = MockCore::start().await;
    let (rel, sig) = release("9.9.9");
    serve(&core, "9.9.9", &rel, &sig);
    let offer = json!({"auto_update":false,"version":"9.9.9","blake3":rel.blake3});
    let mut cfg = config(offer.clone());
    core.set_config(&cfg);
    let source = start(&d, &core, &rel.pk).await;
    wait_saved(&source).await;

    cfg["profiles"] = json!({"default":{"lookup_providers":[{"provider":"vp","timing":"before_answer"}]}});
    cfg["lookup_providers"] =
        json!({"vp":{"module":"dns","cache_generation":"0123456789abcdef","config":{}}});
    let next = core.set_config(&cfg);
    let newer = core.config_id();
    core.changed(&next);
    let edge = &source.edge;
    assert!(
        wait_until(T, || {
            let state = edge.state.get();
            state.configs[0].hash == newer && state.attempt.is_none()
        })
        .await
    );
    let root = edge.layout.bundles_dir();
    let mut stale = Record::load(&root).unwrap();
    let (set, blobs) = crate::bundlekit::verdict_set(
        "vp",
        "0123456789abcdef",
        &[("listed.example", VerdictKind::Block)],
    );
    let head = set.to_blob();
    stale.configs[0].verdict_sets.insert("vp".into(), head.id.clone());
    stale.save(&root).unwrap();
    let error = update_command(edge, true).await.unwrap_err();
    assert!(format!("{error:#}").contains("filter references"), "{error:#}");
    assert!(!d.data.join("complete").exists());
    source.shutdown().await;
    fs::remove_file(d.data.join("releases/pending.json")).unwrap();

    // On restart the config fails to load that set, whose files core has lost: the edge runs none, not
    // the one before it, and has no policy an update could keep.
    let provider = d.data.join("verdicts/vp");
    fs::create_dir_all(provider.join("heads")).unwrap();
    fs::create_dir_all(provider.join("blobs")).unwrap();
    fs::write(provider.join(format!("heads/{}.json", head.id)), head.bytes).unwrap();
    core.update_only(offer, Value::Null);
    let mut settings = tuning(&d);
    settings.bundles.start_retry = Duration::from_millis(50);
    let closed = restart_with(&d, None, settings).await;
    assert!(wait_until(T, || closed.edge.convergence.load().release.is_some()).await);
    assert_eq!(closed.edge.state.get().configs[0].hash, newer);
    assert_eq!(closed.edge.active().config, None);
    let error = update_command(&closed.edge, true).await.unwrap_err();
    assert!(format!("{error:#}").contains("has not loaded"), "{error:#}");
    fs::remove_file(d.data.join("releases/pending.json")).unwrap();

    // With its files there, it comes up by itself, and an update keeps it.
    // Each in one step: the edge is trying all the while, and deletes a file it finds half written.
    for (id, bytes) in blobs {
        fs::write(provider.join("new"), bytes).unwrap();
        fs::rename(provider.join("new"), provider.join("blobs").join(id)).unwrap();
    }
    assert!(wait_until(T, || closed.edge.active().config_hash.as_ref() == Some(&newer)).await);
    assert_eq!(
        update_command(&closed.edge, true).await.unwrap()["handed_off"],
        true
    );
    closed.shutdown().await;
    drop(core);
    trial(&d, fs::read(d.data.join("complete")).unwrap().try_into().unwrap());
    let candidate = restart(&d, None).await;
    assert!(wait_until(T, || d.data.join(READY_FILE).exists()).await);
    assert_eq!(candidate.edge.active().config_hash.as_ref(), Some(&newer));
    candidate.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restart_selection_preserves_a_working_fallback_and_an_absent_bundle() {
    use picket_edge::release::update_command;

    let up =
        FakeUpstream::plain(|m, _| Act::Answer(Ans::records(vec![a(&m.qname, "93.184.216.34", 0)]))).await;
    let d = dirs();
    let core = MockCore::start().await;
    let initial = serving(&d, &core, &up, false).await;
    wait_saved(&initial).await;
    let root = initial.edge.layout.bundles_dir();
    let offer = initial.edge.convergence.load().release.clone().unwrap();
    initial.shutdown().await;
    core.update_only(json!(offer), Value::Null);

    // Neither desired head exists. Only b has a usable fallback.
    let mut record = Record::load(&root).unwrap();
    for name in ["a", "b"] {
        record.configs[0].bundles.insert(name.into(), "0".repeat(64));
    }
    record.heads.remove("a").unwrap();
    record.save(&root).unwrap();
    let source = restart(&d, None).await;
    assert!(
        wait_until(T, || source.edge.convergence.load().release.is_some()
            && !source.edge.dns.listeners.local_addrs("lan").is_empty())
        .await
    );
    let active = source.edge.active();
    assert_eq!(active.bundles.bundles.len(), 1);
    assert_eq!(active.bundles.bundles["b"].head(), record.heads["b"].active);

    let saved = Record::load(&root).unwrap();
    let mut changed = saved.clone();
    changed.heads.remove("b").unwrap();
    changed.save(&root).unwrap();
    let error = update_command(&source.edge, true).await.unwrap_err();
    assert!(format!("{error:#}").contains("fallback"), "{error:#}");
    fs::remove_file(picket_edge::release::pending_path(&source.edge)).unwrap();
    saved.save(&root).unwrap();
    assert_eq!(
        update_command(&source.edge, true).await.unwrap()["handed_off"],
        true
    );
    source.shutdown().await;
    drop(core);
    trial(&d, fs::read(d.data.join("complete")).unwrap().try_into().unwrap());
    let candidate = restart(&d, None).await;
    assert!(wait_until(T, || d.data.join(READY_FILE).exists()).await);
    candidate.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn memory_only_filters_defer_the_switch_and_keep_serving() {
    let up =
        FakeUpstream::plain(|m, _| Act::Answer(Ans::records(vec![a(&m.qname, "93.184.216.34", 0)]))).await;
    let d = dirs();
    let core = MockCore::start().await;
    let source = serving(&d, &core, &up, true).await;
    answers(&source).await;
    let error = picket_edge::release::update_command(&source.edge, true)
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("in memory only"), "{error:#}");
    assert!(!d.data.join("complete").exists());
    answers(&source).await;
    source.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restarted_trial_cannot_reuse_its_first_readiness_report() {
    let up =
        FakeUpstream::plain(|m, _| Act::Answer(Ans::records(vec![a(&m.qname, "93.184.216.34", 0)]))).await;
    let d = dirs();
    let policy = offline_handoff(&d, &up).await;
    trial(&d, policy);
    let first = restart(&d, None).await;
    assert!(wait_until(T, || d.data.join(READY_FILE).exists()).await);
    first.shutdown().await;

    // No updater result yet. The same attempt starts again without one required filter.
    let second = restart(&d, Some("b")).await;
    assert!(second.edge.dns.listeners.local_addrs("lan").is_empty());
    assert!(!d.data.join(READY_FILE).exists());
    second.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offline_load_finds_shared_rich_data_in_a_later_bundle() {
    use picket_bundle::head::{Head, RICH};
    let up =
        FakeUpstream::plain(|m, _| Act::Answer(Ans::records(vec![a(&m.qname, "93.184.216.34", 0)]))).await;
    let d = dirs();
    let core = MockCore::start().await;
    let source = serving(&d, &core, &up, false).await;
    let root = d.data.join("bundles");
    let rich = |name: &str| {
        let id = source.edge.active().bundles.bundles[name].head().to_owned();
        let bytes = fs::read(root.join(name).join("heads").join(format!("{id}.json"))).unwrap();
        Head::from_bytes(&bytes)
            .unwrap()
            .segment(RICH)
            .unwrap()
            .to_owned()
    };
    let id = rich("a");
    assert_eq!(id, rich("b"));
    // Equivalent to activating b first and later adding a from the shared memory cache.
    let first = root.join("a/blobs").join(&id);
    let later = root.join("b/blobs").join(&id);
    if first.exists() {
        fs::rename(first, &later).unwrap();
    }
    assert!(later.exists());
    let handoff = picket_edge::release::update_command(&source.edge, true)
        .await
        .unwrap();
    assert_eq!(handoff["handed_off"], true);
    let policy = fs::read(d.data.join("complete")).unwrap().try_into().unwrap();
    drop(core);
    source.shutdown().await;
    trial(&d, policy);
    let candidate = restart(&d, None).await;
    assert_eq!(candidate.edge.active().bundles.bundles.len(), 2);
    answers(&candidate).await;
    assert!(wait_until(T, || d.data.join(READY_FILE).exists()).await);
    candidate.shutdown().await;

    fs::remove_dir(d.data.join(NAME)).unwrap();
    let previous = restart(&d, None).await;
    answers(&previous).await;
    previous.shutdown().await;
}

/// The handoff's check that the filters are stored, and the trial's start with core down, find
/// the rich.json the remaining bundle shares with a removed one: the bundle that loaded it from
/// the shared cache keeps its own copy, which outlives the other bundle's collection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offline_handoff_finds_shared_rich_data_after_the_first_bundle_is_collected() {
    use picket_bundle::head::RICH;
    let up =
        FakeUpstream::plain(|m, _| Act::Answer(Ans::records(vec![a(&m.qname, "93.184.216.34", 0)]))).await;
    let d = dirs();
    let core = MockCore::start().await;
    let (rel, sig) = release("9.9.9");
    serve(&core, "9.9.9", &rel, &sig);
    let allow = build(
        &compile_rules(
            &parse_rules(&["||allowed.example^"]),
            &CompileOptions::new(BundlePurpose::Allow, None),
        ),
        &BuildOptions::new("a", BundlePurpose::Allow),
    )
    .unwrap();
    let block = build_bundle("b", &["||blocked.example^"], None);
    let rich = allow.head.segment(RICH).unwrap().to_owned();
    assert_eq!(block.head.segment(RICH), Some(rich.as_str()));
    let a_id = publish(&core, &allow.head, &allow.blobs);
    let b_id = publish(&core, &block.head, &block.blobs);
    let policy = |bundles: Value, allow: &[&str], block: &[&str]| {
        json!({
            "edge":{"id":"e-01","name":"test-edge"},
            "listeners":[{"id":"lan","proto":"dns","bind":"127.0.0.1:0"}],
            "lan":"default",
            "profiles":{"default":{"upstream_group":"g","allow":allow,"block":block,
                "block_response":{"type":"nxdomain","ttl":10},
                "temporary_allows":{"self_service":true,"max_duration":"1d"}}},
            "upstreams":{"up":plain_upstream(&up,"udp")},
            "upstream_groups":{"g":{"upstreams":["up"],"strategy":"failover"}},
            "bundles":bundles,
            "release":{"auto_update":false,"version":"9.9.9","blake3":rel.blake3}
        })
    };
    let id = core.set_config(&policy(json!({"a": a_id}), &["a"], &[]));
    let source = start(&d, &core, &rel.pk).await;
    assert!(wait_until(T, || crate::support::live(&source.edge, &id)).await);
    // b activates after a loaded the shared file: a cache hit.
    let id = core.set_config(&policy(json!({"a": a_id, "b": b_id}), &["a"], &["b"]));
    core.changed(&id);
    assert!(wait_until(T, || crate::support::live(&source.edge, &id)).await);
    let id = core.set_config(&policy(json!({"b": b_id}), &[], &["b"]));
    core.changed(&id);
    assert!(wait_until(T, || crate::support::live(&source.edge, &id)).await);
    let root = d.data.join("bundles");
    assert!(
        wait_until(T, || !root.join("a/blobs").join(&rich).exists()).await,
        "a's files collected"
    );
    assert!(root.join("b/blobs").join(&rich).exists());
    answers(&source).await;

    let handoff = picket_edge::release::update_command(&source.edge, true)
        .await
        .unwrap();
    assert_eq!(handoff["handed_off"], true);
    let policy = fs::read(d.data.join("complete")).unwrap().try_into().unwrap();
    drop(core);
    source.shutdown().await;
    trial(&d, policy);
    let candidate = restart(&d, None).await;
    assert_eq!(candidate.edge.active().bundles.bundles.len(), 1);
    answers(&candidate).await;
    assert!(wait_until(T, || d.data.join(READY_FILE).exists()).await);
    candidate.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offline_switch_preserves_allow_and_block_filters_through_rollback() {
    let up =
        FakeUpstream::plain(|m, _| Act::Answer(Ans::records(vec![a(&m.qname, "93.184.216.34", 0)]))).await;
    let d = dirs();
    let policy = offline_handoff(&d, &up).await;
    let state = d.data.join("state.json");
    let record = d.data.join("bundles/active.json");
    for missing in ["a", "b"] {
        let original = (fs::read(&state).unwrap(), fs::read(&record).unwrap());
        trial(&d, policy);
        let candidate = restart(&d, Some(missing)).await;
        assert!(candidate.edge.dns.listeners.local_addrs("lan").is_empty());
        assert!(candidate.edge.state.get().ready_version.is_none());
        assert!(!d.data.join(READY_FILE).exists());
        candidate.shutdown().await;
        assert_eq!(original, (fs::read(&state).unwrap(), fs::read(&record).unwrap()));
        fs::remove_dir(d.data.join(NAME)).unwrap();
        let previous = restart(&d, None).await;
        answers(&previous).await;
        previous.shutdown().await;
    }
    trial(&d, policy);
    let success = restart(&d, None).await;
    answers(&success).await;
    assert!(wait_until(T, || d.data.join(READY_FILE).exists()).await);
    assert!(success.edge.core.load().is_none());
    confirm(&d);
    assert!(wait_until(T, || success.edge.core.load().is_some()).await);
    answers(&success).await;
    assert!(up.seen().iter().all(|q| !q.msg.qname.starts_with("blocked.")));
    success.shutdown().await;
}

/// The updater points `bin/current` back while systemd is starting the candidate again: that
/// process stops before it writes anything, with the snapshot still there (a rollback) or not (an
/// install over an interrupted update). The start after it, through `bin/current`, is the previous
/// release's and runs. Both are the same build: only its directory names a release.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_candidate_that_lost_its_place_as_it_started_writes_nothing() {
    let d = dirs();
    fs::create_dir_all(&d.data).unwrap();
    write_edge_json(&d.config, None, json!({}));
    let program = Path::new(env!("CARGO_BIN_EXE_picket-edge"));
    // Beside the program, so that it can be linked: a copy just written may be busy.
    let install = tempfile::tempdir_in(program.parent().unwrap()).unwrap();
    let bin = install.path();
    for version in ["1.0.0", "2.0.0"] {
        fs::create_dir(bin.join(version)).unwrap();
        fs::hard_link(program, bin.join(version).join("picket-edge")).unwrap();
    }
    let handoff = Handoff {
        version: "2.0.0".into(),
        result_id: RUN.into(),
        policy: [0; 32],
        bound_listeners: 0,
    };
    fs::write(bin.join(HANDOFF), serde_json::to_vec(&handoff).unwrap()).unwrap();
    std::os::unix::fs::symlink("1.0.0", bin.join("current")).unwrap();
    let state = d.data.join("state.json");
    fs::write(&state, r#"{"starts":7}"#).unwrap();
    let run = |release: &str| {
        tokio::process::Command::new(bin.join(release).join("picket-edge"))
            .arg("run")
            .arg("--config")
            .arg(&d.config)
            .arg("--data-dir")
            .arg(&d.data)
            .arg("--runtime-dir")
            .arg(&d.run)
            .env_remove("NOTIFY_SOCKET")
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap()
    };

    for snapshot in [true, false] {
        if snapshot {
            fs::create_dir(bin.join(NAME)).unwrap();
        } else {
            fs::remove_dir(bin.join(NAME)).unwrap();
        }
        let candidate = tokio::time::timeout(T, run("2.0.0").wait_with_output())
            .await
            .expect("it stops")
            .unwrap();
        let said = String::from_utf8_lossy(&candidate.stderr);
        assert!(
            !candidate.status.success() && said.contains("no longer the current release"),
            "snapshot {snapshot}: {said}"
        );
        assert_eq!(fs::read(&state).unwrap(), br#"{"starts":7}"#);
    }

    let mut previous = run("current");
    let starts = || StateStore::load(&state).unwrap().get().starts;
    assert!(wait_until(T, || starts() == 8).await, "the previous release runs");
    assert!(wait_until(T, || d.run.join(picket_edge::paths::ADMIN_SOCKET).exists()).await);
    assert!(previous.try_wait().unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_trial_without_stored_policy_still_requires_an_empty_handoff() {
    let d = dirs();
    write_edge_json(&d.config, None, json!({}));
    let mut missing = [0; 40];
    missing[0] = 1;
    trial(&d, missing);
    let lost = restart(&d, None).await;
    assert!(!d.data.join(READY_FILE).exists());
    lost.shutdown().await;
    trial(&d, [0; 40]);
    let empty = restart(&d, None).await;
    assert!(empty.edge.dns.listeners.status().is_empty());
    assert!(empty.socket.exists());
    assert!(wait_until(T, || d.data.join(READY_FILE).exists()).await);
    let report: Value = serde_json::from_slice(&fs::read(d.data.join(READY_FILE)).unwrap()).unwrap();
    assert_eq!(report["result_id"], RUN);
    assert_eq!(report["ready_version"], picket_api::release_version());
    confirm(&d);
    assert!(wait_until(T, || d.data.join("state.json").exists()).await);
    empty.shutdown().await;
}

/// Sockets holding `bind` in UDP and TCP, so a `dns` listener can't open it.
type Busy = (std::net::TcpListener, std::net::UdpSocket);

fn hold(bind: &str) -> Busy {
    (
        std::net::TcpListener::bind(bind).unwrap(),
        std::net::UdpSocket::bind(bind).unwrap(),
    )
}

/// A port of `ip` free in both protocols, held, and its `ip:port`.
fn busy_port(ip: &str) -> (Busy, String) {
    let busy = crate::dnsh::reserve_dns_port(ip.parse().unwrap(), &[]);
    let addr = busy.0.local_addr().unwrap();
    (busy, addr.to_string())
}

/// Hands over to a trial with `listeners` configured, of which the ones at `binds` open.
async fn listener_handoff(d: &Dirs, listeners: Value, binds: &[&str]) {
    let core = MockCore::start().await;
    let (rel, sig) = release("9.9.9");
    serve(&core, "9.9.9", &rel, &sig);
    let mut cfg = config(json!({"auto_update":false,"version":"9.9.9","blake3":rel.blake3}));
    let expected = listeners
        .as_array()
        .unwrap()
        .len()
        .min(picket_api::edge_limits::LISTENERS);
    cfg["listeners"] = listeners;
    let id = core.set_config(&cfg);
    updater(d);
    write_edge_json(
        &d.config,
        Some(&core),
        json!({
            "updates_enabled":true, "release_keys":[rel.pk]
        }),
    );
    let source = restart(d, None).await;
    assert!(
        wait_until(T, || {
            source.edge.active().object_id.as_ref() == Some(&id)
                && source.edge.dns.listeners.status().len() == expected
        })
        .await
    );
    for bind in binds {
        assert!(
            source
                .edge
                .dns
                .listeners
                .status()
                .iter()
                .any(|s| s.bind == *bind && s.local.is_some())
        );
    }
    let reply = picket_edge::release::update_command(&source.edge, true)
        .await
        .unwrap();
    assert_eq!(reply["handed_off"], true);
    // A stopped edge's process is gone, and its sockets with it.
    for l in source.edge.dns.listeners.status().iter() {
        source.edge.dns.listeners.end_tasks_for_test(&l.id).await;
    }
    source.shutdown().await;
    trial(d, fs::read(d.data.join("complete")).unwrap().try_into().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn listener_trial_accepts_enrolled_policy_before_listener_assignment() {
    let d = dirs();
    listener_handoff(&d, json!([]), &[]).await;
    let candidate = restart(&d, None).await;
    assert!(candidate.edge.active().config_hash.is_some());
    assert!(candidate.socket.exists());
    assert!(wait_until(T, || d.data.join(READY_FILE).exists()).await);
    candidate.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn listener_trial_waits_for_the_admin_socket_to_recover() {
    let d = dirs();
    let (busy, lan) = busy_port("127.0.0.1");
    listener_handoff(&d, json!([{"id":"lan","proto":"dns","bind":lan}]), &[]).await;
    // The candidate can now bind a port that the source could not use.
    drop(busy);
    write_edge_json(&d.config, None, json!({}));
    let socket = d.run.join(picket_edge::paths::ADMIN_SOCKET);
    // A regular file at the socket path makes the first bind fail.
    fs::write(&socket, b"occupied").unwrap();
    let mut settings = tuning(&d);
    settings.supervisor.min = Duration::from_millis(50);
    let candidate = restart_with(&d, None, settings).await;
    assert!(wait_until(T, || candidate.edge.dns.listeners.all_bound()).await);
    assert!(!wait_until(Duration::from_millis(250), || d.data.join(READY_FILE).exists()).await);
    fs::remove_file(&socket).unwrap();
    assert!(wait_until(T, || picket_edge::admin::edge_answers(&socket)).await);
    assert!(wait_until(T, || d.data.join(READY_FILE).exists()).await);
    candidate.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn listener_trial_serves_admin_while_the_ready_file_is_unwritable() {
    let d = dirs();
    listener_handoff(&d, json!([]), &[]).await;
    let socket = d.run.join(picket_edge::paths::ADMIN_SOCKET);
    fs::write(&socket, b"occupied").unwrap();
    let mut settings = tuning(&d);
    settings.supervisor.min = Duration::from_millis(50);
    settings.dns.rebind_every = Duration::from_millis(100);
    let candidate = restart_with(&d, None, settings).await;

    // Fail the rename after startup clears stale reports, before admin binds.
    let ready = d.data.join(READY_FILE);
    fs::create_dir(&ready).unwrap();
    // Hold the state writer across the bind. Even a stalled readiness write
    // must leave status available to diagnose the trial.
    let (locked, acquired) = tokio::sync::oneshot::channel();
    let (release, blocked) = std::sync::mpsc::channel::<()>();
    let state = Arc::clone(&candidate.edge.state);
    let writer = tokio::task::spawn_blocking(move || {
        state.update(|_| {
            locked.send(()).unwrap();
            blocked.recv_timeout(T).unwrap();
        })
    });
    acquired.await.unwrap();
    fs::remove_file(&socket).unwrap();
    assert!(wait_until(T, || socket.exists()).await);
    assert_admin_waiting(&d).await;
    release.send(()).unwrap();
    writer.await.unwrap().unwrap();
    let reported = || candidate.edge.state.get().ready_version.is_some();
    assert!(!wait_until(Duration::from_millis(250), reported).await);
    assert_admin_waiting(&d).await;
    fs::remove_dir(&ready).unwrap();
    assert!(wait_until(T, || ready.is_file()).await);
    candidate.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn listener_trial_includes_a_bind_recovered_during_download() {
    let d = dirs();
    let core = MockCore::start().await;
    let (rel, sig) = release("9.9.9");
    serve(&core, "9.9.9", &rel, &sig);
    let mut cfg = config(json!({"auto_update":false,"version":"9.9.9","blake3":rel.blake3}));
    // The retry needs both protocols on the same port.
    let (busy, address) = busy_port("127.0.0.3");
    cfg["listeners"] = json!([{"id":"lan","proto":"dns","bind":address}]);
    core.set_config(&cfg);
    updater(&d);
    write_edge_json(
        &d.config,
        Some(&core),
        json!({"updates_enabled":true, "release_keys":[rel.pk]}),
    );
    let mut settings = tuning(&d);
    settings.dns.rebind_every = Duration::from_millis(50);
    let source = restart_with(&d, None, settings).await;
    let listeners = &source.edge.dns.listeners;
    assert!(wait_until(T, || !listeners.status().is_empty()).await);
    assert!(listeners.local_addrs("lan").is_empty());
    let hold = d.data.join("hold-ack");
    fs::write(&hold, b"").unwrap();
    let edge = Arc::clone(&source.edge);
    let update = tokio::spawn(async move { picket_edge::release::update_command(&edge, true).await });
    assert!(wait_until(T, || pending(&d).is_some()).await);
    drop(busy);
    assert!(wait_until(T, || listeners.all_bound()).await);
    fs::remove_file(hold).unwrap();
    assert_eq!(update.await.unwrap().unwrap()["handed_off"], true);
    let baseline = fs::read(d.data.join("complete")).unwrap();
    assert_eq!(baseline[32..], 1u64.to_le_bytes());
    source.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn listener_trial_preserves_the_last_runtime_listener_when_config_exceeds_the_limit() {
    let d = dirs();
    let limit = picket_api::edge_limits::LISTENERS;
    let (_busy, held) = busy_port("127.0.0.2");
    let mut listeners: Vec<_> = (0..=limit)
        .map(|i| json!({"id":format!("dns-{i}"), "proto":"dns", "bind":held}))
        .collect();
    // Only the last listener inside the runtime limit may bind.
    listeners[limit - 1]["bind"] = json!("127.0.0.1:0");
    listener_handoff(&d, Value::Array(listeners), &["127.0.0.1:0"]).await;
    let handoff: Handoff = serde_json::from_slice(&fs::read(d.data.join(HANDOFF)).unwrap()).unwrap();
    assert_eq!(handoff.bound_listeners, 1u64 << (limit - 1));
    let candidate = restart(&d, None).await;
    assert!(wait_until(T, || d.data.join(READY_FILE).exists()).await);
    assert_eq!(candidate.edge.dns.listeners.status().len(), limit);
    assert!(candidate.edge.dns.listeners.status()[limit - 1].local.is_some());
    candidate.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn listener_trial_requires_each_working_bind_and_allows_existing_failures() {
    // Change only which ports are taken, keeping the stored policy identical.
    for (before, after, ready) in [
        ([true, true], [true, false], false),
        ([false, true], [true, false], false),
        ([false, true], [false, true], true),
        ([false, true], [true, true], true),
    ] {
        let d = dirs();
        let (lan_busy, lan) = busy_port("127.0.0.1");
        let (iot_busy, iot) = busy_port("127.0.0.2");
        drop((lan_busy, iot_busy));
        let binds = [lan.as_str(), iot.as_str()];
        let take =
            |free: [bool; 2]| -> Vec<Busy> { (0..2).filter(|&i| !free[i]).map(|i| hold(binds[i])).collect() };
        let free: Vec<&str> = (0..2).filter(|&i| before[i]).map(|i| binds[i]).collect();
        let listeners = json!([
            {"id":"lan", "proto":"dns", "bind":lan},
            {"id":"iot", "proto":"dns", "bind":iot}
        ]);
        let busy = take(before);
        listener_handoff(&d, listeners, &free).await;
        drop(busy);
        let _busy = take(after);
        write_edge_json(&d.config, None, json!({}));
        let candidate = restart(&d, None).await;
        assert!(
            wait_until(T, || {
                let status = candidate.edge.dns.listeners.status();
                status.iter().map(|s| s.local.is_some()).eq(after)
            })
            .await
        );
        let timeout = if ready { T } else { Duration::from_millis(500) };
        assert_eq!(
            wait_until(timeout, || d.data.join(READY_FILE).exists()).await,
            ready,
            "{before:?} to {after:?}"
        );
        candidate.shutdown().await;
    }
}

/// Replaces the manifest's UniFi assignment lease on `core` while keeping the same config,
/// returning `(new_assignment_id, object_key)`.
fn publish_replacement_assignment(
    core: &MockCore,
    edge: &picket_edge::edge::Edge,
    extra_client_mac: &str,
    delay: Option<Duration>,
    unavailable: bool,
) -> (String, String) {
    let cur = edge.assignment.held().expect("source holds initial assignment");
    let mut next = (*cur.assignment).clone();
    next.clients.push(picket_api::unifi::ClientAssignment {
        mac: extra_client_mac.into(),
        profiles: vec!["default".into()],
        allowed: vec![],
    });
    let bytes = picket_api::ids::canonical_json(&serde_json::to_value(&next).unwrap());
    let new_id = picket_api::ids::object_id(&bytes);
    assert_ne!(new_id, cur.lease.id);
    let key = format!("assignments/{}/{new_id}.json", edge.identity.fp_path());
    let now = jiff::Timestamp::now().as_second();
    let manifest_id = core.with(|s| {
        s.objects.insert(key.clone(), bytes);
        if let Some(d) = delay {
            s.object_delays.insert(key.clone(), d);
        }
        if unavailable {
            s.unavailable.insert(key.clone());
        }
        let mut m: Value = serde_json::from_slice(s.config.as_ref().unwrap()).unwrap();
        m["assignment"] = json!({
            "id": new_id,
            "observed_at": now - 5,
            "expires_at": now + 3600,
        });
        let raw = picket_api::ids::canonical_json(&m);
        let mid = picket_api::ids::object_id(&raw);
        s.config = Some(raw);
        mid
    });
    core.changed(&manifest_id);
    (new_id, key)
}

/// The old assignment stays stored until its replacement is there: an update meanwhile starts with it, and the
/// release before it stores no other one any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn handoff_keeps_the_assignment_whose_replacement_isnt_there_yet() {
    use picket_edge::release::update_command;

    for (delay, unavailable) in [(Some(Duration::from_secs(3600)), false), (None, true)] {
        let up = FakeUpstream::plain(|m, _| Act::Answer(Ans::records(vec![a(&m.qname, "93.184.216.34", 0)])))
            .await;
        let d = dirs();
        let core = MockCore::start().await;
        let source = serving(&d, &core, &up, false).await;
        answers(&source).await;
        wait_saved(&source).await;
        let held = |edge: &picket_edge::edge::Edge| edge.assignment.held().map(|h| h.lease.id.clone());
        let first = held(&source.edge);

        let mac = "02:00:00:00:00:92";
        let (_, key) = publish_replacement_assignment(&core, &source.edge, mac, delay, unavailable);
        let asked = || core.with(|s| s.object_gets.get(&key).copied().unwrap_or(0));
        assert!(wait_until(T, || asked() >= 1).await);
        let reply = update_command(&source.edge, true).await.unwrap();
        assert_eq!(reply["handed_off"], true);
        let policy: [u8; 40] = fs::read(d.data.join("complete")).unwrap().try_into().unwrap();
        if unavailable {
            // Now it can be fetched.
            let n = asked();
            core.with(|s| s.unavailable.clear());
            source.edge.fetch_now.notify_one();
            assert!(wait_until(T, || asked() > n + 1).await);
            assert_eq!(held(&source.edge), first);
        }
        drop(core);
        source.shutdown().await;

        trial(&d, policy);
        let candidate = restart(&d, None).await;
        assert!(wait_until(T, || d.data.join(READY_FILE).exists()).await);
        assert_eq!(held(&candidate.edge), first);
        answers(&candidate).await;
        candidate.shutdown().await;
    }
}

/// An assignment is replaced in two writes, its file first. A start between them has the old one whole, whose file
/// stays until `state.json` names the new one. An update waits for that and starts with the new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_assignment_is_whole_at_every_moment_of_its_replacement() {
    use picket_edge::release::update_command;

    let up =
        FakeUpstream::plain(|m, _| Act::Answer(Ans::records(vec![a(&m.qname, "93.184.216.34", 0)]))).await;
    let d = dirs();
    let core = MockCore::start().await;
    let source = serving(&d, &core, &up, false).await;
    answers(&source).await;
    wait_saved(&source).await;
    let id = |held: Option<Arc<picket_edge::assignment::Held>>| held.map(|h| h.lease.id.clone());
    let first = id(source.edge.assignment.held());
    // What a start now would hold: only an assignment whose file is the one its lease names.
    let after_restart = || {
        let layout = picket_edge::paths::DataLayout::new(&d.data);
        let state = picket_edge::state::StateStore::load(&layout.state_json()).unwrap();
        id(picket_edge::assignment::Assignments::load(&layout, &state.get()).held())
    };
    let files = || fs::read_dir(d.data.join("assignments")).unwrap().count();
    assert_eq!((after_restart(), files()), (first.clone(), 1));

    // No write of `state.json` gets through meanwhile.
    let (held, is_held) = tokio::sync::oneshot::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let hold = tokio::task::spawn_blocking({
        let edge = Arc::clone(&source.edge);
        move || {
            edge.state.update(|_| {
                held.send(()).unwrap();
                // Ends when the test drops the sender, a failed one too.
                assert!(released.recv().is_err());
            })
        }
    });
    is_held.await.unwrap();
    let (next, _) = publish_replacement_assignment(&core, &source.edge, "02:00:00:00:00:94", None, false);
    assert!(
        wait_until(T, || files() == 2).await,
        "the new one's file is there"
    );
    assert_eq!(after_restart(), first, "and the old one is whole");
    assert_eq!(id(source.edge.assignment.held()), first);

    let updating = tokio::spawn({
        let edge = Arc::clone(&source.edge);
        async move { update_command(&edge, true).await }
    });
    drop(release);
    hold.await.unwrap().unwrap();
    assert_eq!(updating.await.unwrap().unwrap()["handed_off"], true);
    assert!(wait_until(T, || after_restart().as_ref() == Some(&next) && files() == 1).await);
    let policy: [u8; 40] = fs::read(d.data.join("complete")).unwrap().try_into().unwrap();
    drop(core);
    source.shutdown().await;

    trial(&d, policy);
    let candidate = restart(&d, None).await;
    assert!(wait_until(T, || d.data.join(READY_FILE).exists()).await);
    assert_eq!(id(candidate.edge.assignment.held()), Some(next));
    answers(&candidate).await;
    candidate.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn handoff_refuses_after_failed_assignment_save_until_repaired() {
    use picket_edge::release::{pending_path, update_command};
    use std::os::unix::fs::PermissionsExt;

    struct RestorePerms(std::path::PathBuf, fs::Permissions);
    impl Drop for RestorePerms {
        fn drop(&mut self) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort test cleanup restoring directory permissions"
            )]
            let _ = fs::set_permissions(&self.0, self.1.clone());
        }
    }

    let up =
        FakeUpstream::plain(|m, _| Act::Answer(Ans::records(vec![a(&m.qname, "93.184.216.34", 0)]))).await;
    let d = dirs();
    let core = MockCore::start().await;
    let source = serving(&d, &core, &up, false).await;
    answers(&source).await;
    wait_saved(&source).await;

    let assignments_dir = d.data.join("assignments");
    let orig_perms = fs::metadata(&assignments_dir).unwrap().permissions();
    let guard = RestorePerms(assignments_dir.clone(), orig_perms);
    fs::set_permissions(&assignments_dir, fs::Permissions::from_mode(0o500)).unwrap();

    let (a2_id, key) = publish_replacement_assignment(&core, &source.edge, "02:00:00:00:00:93", None, false);
    assert!(
        wait_until(T, || {
            core.with(|s| s.object_gets.get(&key).copied().unwrap_or(0) >= 1)
                && source.edge.assignment.held().is_some_and(|h| h.lease.id == a2_id)
        })
        .await,
        "the new one is held"
    );
    // Its lease may be stored, without the assignment: a restart applies nothing.
    let after_restart = || {
        let layout = picket_edge::paths::DataLayout::new(&d.data);
        let state = picket_edge::state::StateStore::load(&layout.state_json()).unwrap();
        let held = picket_edge::assignment::Assignments::load(&layout, &state.get()).held();
        held.map(|h| h.lease.id.clone())
    };
    assert_eq!(after_restart(), None);

    let err = update_command(&source.edge, true).await.unwrap_err();
    assert!(
        format!("{err:#}").contains("UniFi assignment"),
        "expected assignment refusal after failed save, got {err:#}"
    );
    assert!(!d.data.join("complete").exists());
    assert_eq!(after_restart(), None, "the superseded lease never comes back");

    // Restore directory write permission; next round persists A2 and handoff succeeds.
    drop(guard);
    fs::remove_file(pending_path(&source.edge)).unwrap();
    source.edge.fetch_now.notify_one();
    assert!(wait_until(T, || after_restart().as_ref() == Some(&a2_id)).await);
    let reply = update_command(&source.edge, true).await.unwrap();
    assert_eq!(reply["handed_off"], true);
    let policy: [u8; 40] = fs::read(d.data.join("complete")).unwrap().try_into().unwrap();
    drop(core);
    source.shutdown().await;

    trial(&d, policy);
    let candidate = restart(&d, None).await;
    assert!(wait_until(T, || d.data.join(READY_FILE).exists()).await);
    answers(&candidate).await;
    candidate.shutdown().await;
}

/// An edge closed after crashes takes a release from core (#2304): the trial is closed too, whatever is
/// stored. Core's config runs once the update is confirmed. An edge that recovered after its handoff
/// isn't taken for a closed one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_edge_takes_a_release() {
    let up =
        FakeUpstream::plain(|m, _| Act::Answer(Ans::records(vec![a(&m.qname, "93.184.216.34", 0)]))).await;
    let core = MockCore::start().await;
    let d = dirs();
    let first = serving(&d, &core, &up, false).await;
    wait_saved(&first).await;
    // Core's object, which a config from the disk doesn't name.
    let object = first.edge.active().object_id.clone();
    let offer = json!(first.edge.convergence.load().release);
    let policy = core.with(|s| s.config.clone());
    first.shutdown().await;

    crate::starts::crashed(&d, 3);
    // Core offers the release, and nothing to run.
    core.update_only(offer, Value::Null);
    let source = restart(&d, None).await;
    assert!(wait_until(T, || source.edge.convergence.load().release.is_some()).await);
    assert!(source.edge.closed && source.edge.active().config.is_none());
    let done = picket_edge::release::update_command(&source.edge, true)
        .await
        .unwrap();
    assert_eq!(done["handed_off"], true, "{done}");
    source.shutdown().await;
    // As the release before the candidate left it.
    let state = picket_edge::state::StateStore::load(&d.data.join("state.json")).unwrap();
    state
        .update(|s| s.failed_starts.as_mut().unwrap().version = "0.0.1".into())
        .unwrap();

    let handed_over: [u8; 40] = fs::read(d.data.join("complete")).unwrap().try_into().unwrap();
    trial(&d, handed_over);
    let candidate = restart(&d, None).await;
    let edge = &candidate.edge;
    assert!(wait_until(T, || d.data.join(READY_FILE).exists()).await);
    assert!(edge.closed && edge.active().config.is_none());
    assert!(edge.dns.listeners.status().is_empty());
    assert!(edge.conditions.is_set("start_fallback", None));

    core.with(|s| s.config = policy);
    confirm(&d);
    assert!(wait_until(T, || edge.active().object_id == object).await);
    answers(&candidate).await;
    assert!(wait_until(T, || edge.state.get().failed_starts.is_none()).await);
    assert!(wait_until(T, || !edge.conditions.is_set("start_fallback", None)).await);
    candidate.shutdown().await;

    fs::remove_file(tuning(&d).update_result.unwrap()).unwrap();
    trial(&d, handed_over);
    let refused = restart(&d, None).await;
    assert!(!refused.edge.closed && refused.edge.active().config.is_some());
    assert!(refused.edge.dns.listeners.local_addrs("lan").is_empty());
    assert!(!d.data.join(READY_FILE).exists());
    refused.shutdown().await;
    assert!(up.seen().iter().all(|q| !q.msg.qname.starts_with("blocked.")));
}

/// Records what this release leaves on a gateway, for the upgrade tests of later ones
/// (`fixtures/releases/README.md`): its files after a handoff, and in `complete` the policy they stand for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "run by scripts/record-release-data.sh, which gives PICKET_RELEASE_DATA"]
async fn record_release_data() {
    let out = std::env::var("PICKET_RELEASE_DATA").unwrap();
    let up =
        FakeUpstream::plain(|m, _| Act::Answer(Ans::records(vec![a(&m.qname, "93.184.216.34", 0)]))).await;
    let d = dirs();
    offline_handoff(&d, &up).await;
    let made = tokio::process::Command::new("tar")
        .args(["--sort=name", "--owner=0", "--group=0", "--numeric-owner", "-C"])
        .arg(d.config.parent().unwrap())
        .arg("-czf")
        .arg(Path::new(&out).join("edge.tar.gz"))
        .args(["edge.json", "edge"])
        .status()
        .await
        .unwrap();
    assert!(made.success());
}

/// Moves the times of the recorded UniFi assignment, which counts for a day, as if it had been read an hour
/// ago: the edge refuses its clients once it has ended.
fn as_if_recorded_now(state: &Path) {
    let mut s: Value = serde_json::from_slice(&fs::read(state).unwrap()).unwrap();
    let now = picket_api::time::Timestamp::now().as_second();
    let since = now - 3600 - s["unifi_assignment"]["observed_at"].as_i64().unwrap();
    for (of, time) in [
        ("unifi_assignment", "observed_at"),
        ("unifi_assignment", "expires_at"),
        ("unifi_clock_floor", "at"),
    ] {
        let t = &mut s[of][time];
        *t = json!(t.as_i64().unwrap() + since);
    }
    fs::write(state, s.to_string()).unwrap();
}

/// The first start of this release on the files of each release it can be updated from, with core out of
/// reach: it has to filter as before, or the updater goes back to the old one. That takes readers for the
/// old forms of bundles, configuration and state. With a list gone it must not report ready.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_update_from_every_supported_release_filters_offline() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let policy: Value =
        serde_json::from_slice(&fs::read(root.join("packaging/upgrade.json")).unwrap()).unwrap();
    let releases: Vec<String> = serde_json::from_value(policy["releases"].clone()).unwrap();
    let floor = releases
        .iter()
        .position(|v| *v == policy["upgrade_floor"])
        .unwrap();
    let earlier = releases.iter().rev().skip(1).rev().skip(floor);
    for release in earlier {
        for whole in [true, false] {
            let d = dirs();
            let dev = d.config.parent().unwrap();
            fs::create_dir_all(dev).unwrap();
            let unpacked = tokio::process::Command::new("tar")
                .args(["--no-same-owner", "-C"])
                .arg(dev)
                .arg("-xzf")
                .arg(root.join("fixtures/releases").join(release).join("edge.tar.gz"))
                .status()
                .await
                .unwrap();
            assert!(unpacked.success(), "{release}");
            as_if_recorded_now(&d.data.join("state.json"));
            let policy: [u8; 40] = fs::read(d.data.join("complete")).unwrap().try_into().unwrap();
            assert_ne!(policy[..32], [0; 32], "{release}: the recording has a policy");
            if !whole {
                fs::remove_dir_all(d.data.join("bundles/b")).unwrap();
            }
            trial(&d, policy);
            let candidate = restart(&d, None).await;
            if whole {
                assert!(
                    wait_until(T, || d.data.join(READY_FILE).exists()).await,
                    "{release}: this release doesn't take over its policy"
                );
                let addr = candidate.edge.dns.listeners.local_addrs("lan")[0];
                let blocked = udp_q(addr, &Q::new("blocked.example", 1)).await;
                assert_eq!(blocked.rcode, 3, "{release}");
                assert!(blocked.ede_codes().contains(&15), "{release}");
                // The other list allows it, so it is asked upstream. The recorded one isn't there to answer.
                let allowed = udp_q(addr, &Q::new("allowed.example", 1)).await;
                assert_eq!(allowed.rcode, 2, "{release}");
                assert!(!allowed.ede_codes().contains(&15), "{release}");
            } else {
                // Whatever it does about the missing list, it has had the time a whole start takes many times.
                assert!(
                    !wait_until(Duration::from_secs(3), || d.data.join(READY_FILE).exists()).await,
                    "{release}: ready without a list"
                );
                assert_admin_waiting(&d).await;
            }
            candidate.shutdown().await;
        }
    }
}
