//! The real edge beside core. A change to the edge runs only the modules of these tests that name this
//! one or `picket_edge` (`scripts/ci-rust-scope.py`), so what needs a real edge belongs here.

use std::time::Duration;

use reqwest::{Method, StatusCode};
use serde_json::json;

use super::Core;
use super::bundles::get;
use super::edge::{Dirs, eventually};
use super::unifi::{put_controller, send_ui};

/// Short waits and a fixed clock, for a real edge in `d`.
pub fn tuning(d: &Dirs) -> picket_edge::service::Tuning {
    let mut t = picket_edge::service::Tuning {
        clock: Some(picket_edge::clock::Clock::fixed(true)),
        update_result: Some(d.result.clone()),
        service: Some(false),
        firmware_file: d.data.join("no-such-version-file"),
        import_every: Duration::from_millis(200),
        ..Default::default()
    };
    picket_edge::testkit::simulate(&mut t);
    t.session.heartbeat = Duration::from_millis(300);
    t.session.backoff_min = Duration::from_millis(50);
    t.session.backoff_max = Duration::from_millis(300);
    t.convergence.retry_min = Duration::from_millis(50);
    t.convergence.retry_max = Duration::from_millis(300);
    t.shipper.tick = Duration::from_millis(50);
    t.shipper.retry_min = Duration::from_millis(20);
    t.shipper.retry_max = Duration::from_millis(100);
    t.supervisor.min = Duration::from_millis(20);
    t
}

/// Starts the real edge against `c`, with its config file and directories where given, and
/// approves it. Returns it with its id.
pub async fn start_real(
    c: &Core,
    config: &std::path::Path,
    data: &std::path::Path,
    run: &std::path::Path,
    tuning: picket_edge::service::Tuning,
) -> (picket_edge::service::Running, String) {
    std::fs::create_dir_all(config.parent().unwrap()).unwrap();
    std::fs::write(
        config,
        serde_json::to_vec_pretty(&json!({
            "core_url": format!("https://127.0.0.1:{}", c.info.edge.port()),
            "core_key": c.info.fingerprint,
            "updates_enabled": false,
        }))
        .unwrap(),
    )
    .unwrap();
    let r = picket_edge::service::start(
        picket_edge::service::Options {
            config: Some(config.to_owned()),
            data_dir: Some(data.to_owned()),
            runtime_dir: run.to_owned(),
        },
        tuning,
        |_| {},
    )
    .await
    .unwrap();
    let fp = r.edge.identity.fingerprint.clone();
    assert!(
        eventually(|| async {
            picket_core::edges::list_pending(&c.state.db)
                .await
                .unwrap()
                .iter()
                .any(|p| p.key == fp)
        })
        .await
    );
    let approved = picket_core::edges::approve_pending(
        &c.state.config,
        &fp,
        picket_core::config::model::EdgeDef {
            name: "ucg".into(),
            ..Default::default()
        },
        picket_core::config::Actor::cli(),
    )
    .await
    .unwrap();
    (r, approved.id)
}

/// Connects the real edge `running`, whose id is `edge` and which runs on the simulated LAN, to a
/// controller that lists it, and gives its clients `profile`; returns once the edge holds that
/// assignment. The controller serves until dropped.
pub async fn assign_simulated(
    c: &Core,
    running: &picket_edge::edge::Edge,
    edge: &str,
    profile: &str,
) -> picket_unifi::testkit::Server {
    // Ids as UniFi Network 10 gave them.
    let (site, network) = ("00000000a1b2c3d4e5f60700", "00000000a1b2c3d4e5f60718");
    let subnets = &picket_edge::testkit::SUBNETS;
    let server = picket_edge::testkit::controller_named(subnets, site, network).await;
    let conn = picket_edge::testkit::connection(&server);
    let body =
        json!({"url": conn["url"], "pin_sha256": conn["pin_sha256"], "api_key_secret": "unifi_test_key"});
    let generation = put_controller(c, edge, conn["api_key"].as_str().unwrap(), body).await;
    let read = || async {
        let (_, v) = get(c, "/unifi/status").await;
        let status = v["edges"].as_array()?.iter().find(|e| e["edge"] == edge)?;
        status["site"]["read_id"].as_str().map(str::to_owned)
    };
    assert!(
        eventually(|| async { read().await.is_some() }).await,
        "the edge reads its controller: {}",
        get(c, "/unifi/status").await.1
    );
    let binding =
        json!({"edge": edge, "generation": generation, "object": conn["network"], "profile": profile});
    let change = json!({"upsert":[binding]});
    let (st, preview) = send_ui(c, Method::POST, "/unifi/preview", Some(change.clone())).await;
    assert_eq!(st, StatusCode::OK, "{preview}");
    let path = format!(
        "/unifi/bindings?token={}",
        preview["edges"][0]["token"].as_str().unwrap()
    );
    let (st, v) = send_ui(c, Method::POST, &path, Some(change)).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    // The assignment of the first read has no profile yet: the edge refuses DNS under that one.
    let gives = || {
        let held = running.assignment.held()?;
        held.assignment.networks.first()?.profile.clone()
    };
    assert!(
        eventually(|| async { gives().as_deref() == Some(profile) }).await,
        "the edge holds the assignment that gives {profile}"
    );
    server
}
