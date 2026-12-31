//! The data that earlier releases left behind (`fixtures/releases/README.md`), upgraded by this one: the
//! way every start of a new release takes, then what Core says about it, compared with what the release said.

use std::path::{Path, PathBuf};

use picket_core::clock::ManualTime;
use picket_core::instance::InitOutcome;
use picket_core::run::StartOptions;
use serde_json::Value;

use crate::common::bundles::{get, ui};
use crate::common::{self, Core};

/// Answers that a later release changed on purpose: the release it came from, the path of the value in
/// `answers.json` up to its first differing part, and why. An entry goes with the release's folder.
const EXPECTED: &[(&str, &str, &str)] = &[];

/// What follows from the test's own start: another release, without a signing key, on other ports and without
/// TLS ([`plain_http`]).
const OF_THE_TEST: &[&str] = &[
    "/identity.plain_http:",
    "/identity.services.",
    "/identity.version:",
    "/settings.lanca.web_tls:",
    "/settings.release_keys:",
    "/settings.settings.web.tls:",
    "/settings.stored:",
    "/settings.version:",
];

/// Without the alert for an old UniFi Network: its floor follows `packaging/firmware.json`, not the release
/// that left the data, and rises often.
fn without_version_alerts(mut answers: Value) -> Value {
    if let Some(items) = answers["items"].as_array_mut() {
        items.retain(|a| a["kind"] != "unifi_version_unsupported");
    }
    answers
}

pub(super) struct Release {
    dir: PathBuf,
    pub(super) version: String,
    pub(super) about: Value,
    pub(super) answers: Value,
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn json(path: &Path) -> Value {
    let text = std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_slice(&text).unwrap()
}

/// The releases this one has to upgrade from: from the floor up to the one before it.
pub(super) fn earlier() -> Vec<Release> {
    let policy = json(&root().join("packaging/upgrade.json"));
    let mut listed: Vec<String> = serde_json::from_value(policy["releases"].clone()).unwrap();
    let floor = listed.iter().position(|v| *v == policy["upgrade_floor"]).unwrap();
    listed.pop(); // the one this build belongs to, as its build script checks
    listed
        .into_iter()
        .skip(floor)
        .map(|version| {
            let dir = root().join("fixtures/releases").join(&version);
            Release {
                about: json(&dir.join("about.json")),
                answers: json(&dir.join("answers.json")),
                version,
                dir,
            }
        })
        .collect()
}

/// Every part of `was` that `now` has otherwise, by its path.
fn differences(was: &Value, now: &Value, path: &str, out: &mut Vec<String>) {
    match (was, now) {
        (Value::Object(a), Value::Object(b)) => {
            for (k, v) in a {
                let path = format!("{path}.{k}");
                match b.get(k) {
                    Some(n) => differences(v, n, &path, out),
                    None => out.push(format!("{path}: gone")),
                }
            }
        }
        (Value::Array(a), Value::Array(b)) if a.len() == b.len() => {
            for (i, (v, n)) in a.iter().zip(b).enumerate() {
                differences(v, n, &format!("{path}[{i}]"), out);
            }
        }
        _ if was == now => {}
        _ => out.push(format!("{path}: was {was}, is {now}")),
    }
}

async fn compare(c: &Core, r: &Release, skip: &[&str]) {
    let mut found = Vec::new();
    let answers = r.answers.as_object().unwrap();
    assert!(answers.len() > 20, "{} answers", answers.len());
    for (path, was) in answers.iter().filter(|(p, _)| !skip.contains(&p.as_str())) {
        let (status, now) = get(c, path).await;
        assert!(status.is_success(), "{path}: {status} {now}");
        if path.starts_with("/alerts?") {
            let (was, now) = (without_version_alerts(was.clone()), without_version_alerts(now));
            differences(&was, &now, path, &mut found);
        } else {
            differences(was, &now, path, &mut found);
        }
    }
    found.retain(|f| !OF_THE_TEST.iter().any(|at| f.starts_with(at)));
    found.retain(|f| {
        !EXPECTED
            .iter()
            .any(|(v, at, _)| *v == r.version && f.starts_with(at))
    });
    assert!(found.is_empty(), "{}: {}", r.version, found.join("\n"));
    let (_, bundles) = get(c, "/bundle-status").await;
    let bundles = bundles.as_array().unwrap();
    assert!(!bundles.is_empty());
    for b in bundles {
        assert_eq!(b["status"], "ok", "{}: {b}", r.version);
    }
}

/// The tests' requests go without TLS, which needs a setting. Written as the release would have it: nothing
/// of this one may open the file yet.
fn plain_http(dir: &Path) {
    let db = rusqlite::Connection::open(dir.join("core.db")).unwrap();
    let row = "INSERT OR REPLACE INTO settings(key, value_json) VALUES ('web.tls', '\"off\"')";
    db.execute(row, []).unwrap();
}

pub(super) fn init_outcome(dir: &Path) -> InitOutcome {
    InitOutcome {
        marker: picket_core::instance::require_marker(dir).unwrap(),
        password: String::new(),
        fingerprint: String::new(),
        identity_preplaced: false,
        restarted: false,
    }
}

/// At the time of the recording: retention would delete the logs otherwise, sooner or later.
pub(super) fn options(r: &Release) -> StartOptions {
    let at = r.about["recorded_at"].as_str().unwrap().parse().unwrap();
    StartOptions {
        release_dir: "/nonexistent/picket-core/edge".into(),
        time: Some(ManualTime::starting_at(at)),
        ..Default::default()
    }
}

/// The data directory the release left behind.
pub(super) async fn unpacked(r: &Release) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let unpacked = tokio::process::Command::new("tar")
        .args(["--strip-components=1", "--no-same-owner", "-xzf"])
        .arg(r.dir.join("core.tar.gz"))
        .arg("-C")
        .arg(dir.path())
        .status()
        .await
        .unwrap();
    assert!(unpacked.success());
    plain_http(dir.path());
    dir
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn data_of_every_supported_release_is_upgraded() {
    for r in earlier() {
        let dir = unpacked(&r).await;
        let marker = init_outcome(dir.path());
        assert_eq!(marker.marker.confirmed_release, r.version);
        let c = common::start_core_in(dir, marker, options(&r)).await;
        let now = picket_core::instance::require_marker(c.dir.path()).unwrap();
        assert_eq!(now.confirmed_release, picket_api::VERSION);
        assert!(
            r.answers["/logs/totals"].to_string().len() > 20,
            "the recording has logs"
        );
        compare(&c, &r, &[]).await;
        {
            // Core runs without foreign keys, so nothing else says that a step left a row without its parent.
            let db = rusqlite::Connection::open(c.dir.path().join("core.db")).unwrap();
            let mut st = db.prepare("PRAGMA foreign_key_check").unwrap();
            let dangling: Vec<String> = st
                .query_map([], |r| r.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            assert!(dangling.is_empty(), "{}: {dangling:?}", r.version);
        }

        // An instance that was upgraded makes backups this release takes.
        let backup = ui(&c, reqwest::Method::GET, "/instance/backup")
            .send()
            .await
            .unwrap();
        assert!(backup.status().is_success());
        let made = tempfile::tempdir().unwrap();
        let file = made.path().join("backup.tar.zst");
        std::fs::write(&file, backup.bytes().await.unwrap()).unwrap();
        restored(&r, &file).await;
        restored(&r, &r.dir.join("backup.tar.zst")).await;
    }
}

async fn restored(r: &Release, archive: &Path) {
    let (dir, init, _, _) = common::init_dir();
    let out = common::run_bin(&[
        "recover",
        "--data-dir",
        dir.path().to_str().unwrap(),
        "--archive",
        archive.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}: {}",
        r.version,
        String::from_utf8_lossy(&out.stderr)
    );
    // The restored database, which the next start installs.
    let candidates = dir.path().join("recovery/candidates");
    for op in std::fs::read_dir(candidates).unwrap() {
        plain_http(&op.unwrap().path().join("data"));
    }
    let c = common::start_core_in(dir, init, options(r)).await;
    // A backup has no logs, and its dataset gets a new id.
    compare(&c, r, &["/logs/totals", "/identity", "/account"]).await;
}
