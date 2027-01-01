//! The data that earlier releases left behind (`fixtures/releases/README.md`), upgraded by this one: the
//! way every start of a new release takes, then what Core says about it, compared with what the release said.

use std::path::{Path, PathBuf};

use picket_api::edge_config::BEFORE_ANSWER_MAX_MS;
use picket_core::clock::ManualTime;
use picket_core::instance::InitOutcome;
use picket_core::run::StartOptions;
use serde_json::Value;

use crate::common::bundles::{get, ui};
use crate::common::{self, Core};

/// Answers that a later release changed on purpose: the release it came from, the path of the value in
/// `answers.json` up to its first differing part, and why. An entry goes with the release's folder.
const EXPECTED: &[(&str, &str, &str)] = &[
    ("1.0.4", "/bundles.items[allow-common].feeds", PICKET_LISTS),
    ("1.0.4", "/bundles.items[allow-common].revision", PICKET_LISTS),
    ("1.0.4", "/bundles.items[block-common].feeds", PICKET_LISTS),
    ("1.0.4", "/bundles.items[block-common].revision", PICKET_LISTS),
    ("1.0.4", "/bundles.items[lookup-exclude].feeds", PICKET_LISTS),
    ("1.0.4", "/bundles.items[lookup-exclude].revision", PICKET_LISTS),
    ("1.0.4", "/bundles.items[warn-common].revision", PICKET_LISTS),
    ("1.0.4", "/feeds.items[canaries].system", CANARIES),
    ("1.0.5", "/bundles.items[allow-common].feeds", PICKET_LISTS),
    ("1.0.5", "/bundles.items[allow-common].revision", PICKET_LISTS),
    ("1.0.5", "/bundles.items[block-common].feeds", PICKET_LISTS),
    ("1.0.5", "/bundles.items[block-common].revision", PICKET_LISTS),
    ("1.0.5", "/bundles.items[lookup-exclude].feeds", PICKET_LISTS),
    ("1.0.5", "/bundles.items[lookup-exclude].revision", PICKET_LISTS),
    ("1.0.5", "/bundles.items[warn-common].revision", PICKET_LISTS),
    ("1.0.5", "/feeds.items[canaries].system", CANARIES),
];
const PICKET_LISTS: &str =
    "the system bundles got Picket's own lists, with every rule off, and say which entries are Picket's";
const CANARIES: &str = "the list is the admin's from now on, and can be deleted; Picket has its own";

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

/// With the browser rules that a manual list stores since 1.0.6 without being set to, which `EXPECTED` can't
/// say for all lists at once. Goes with the folder of 1.0.5.
fn manual_lists_store_browser_rules(mut feeds: Value) -> Value {
    for f in feeds["items"].as_array_mut().unwrap() {
        if f["provider"].is_null() {
            f["modes"]["browser"]["mode"] = "replace".into();
        }
    }
    feeds
}

/// With the default budget for lookups before the answer, which leaves each provider its own limit since 1.0.7.
/// No recorded profile sets one, so each follows the new default.
// until-floor: 1.0.7
fn lookups_take_their_own_time(mut profiles: Value) -> Value {
    for p in profiles["items"].as_array_mut().unwrap() {
        if p["before_answer_budget_ms"] == 150 {
            p["before_answer_budget_ms"] = BEFORE_ANSWER_MAX_MS.into();
        }
    }
    profiles
}

struct Release {
    dir: PathBuf,
    version: String,
    about: Value,
    answers: Value,
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn json(path: &Path) -> Value {
    let text = std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_slice(&text).unwrap()
}

/// The releases this one has to upgrade from: from the floor up to the one before it.
fn earlier() -> Vec<Release> {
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
        // Entities by their id: one more doesn't hide what changed in the others.
        (Value::Array(a), Value::Array(b)) if !a.is_empty() && a.iter().all(|v| v["id"].is_string()) => {
            for v in a {
                let path = format!("{path}[{}]", v["id"].as_str().unwrap());
                match b.iter().find(|n| n["id"] == v["id"]) {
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
        } else if path == "/feeds" {
            let was = manual_lists_store_browser_rules(was.clone());
            differences(&was, &now, path, &mut found);
        } else if path == "/profiles" {
            let was = lookups_take_their_own_time(was.clone());
            differences(&was, &now, path, &mut found);
        } else if path.ends_with("/resolved") {
            differences(was, &now, path, &mut found);
            // One that the profile sets only now doesn't follow its default any more.
            for (k, v) in now["stored"].as_object().unwrap() {
                if was["stored"].get(k).is_none() {
                    found.push(format!("{path}.stored.{k}: was not set, is {v}"));
                }
            }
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

/// Whether the release had no defaults of Picket's own apart from the admin's, which came with schema 122.
// until-floor: 1.0.6
fn before_picket_defaults(r: &Release) -> bool {
    r.about["schema"]["core"].as_i64().unwrap() < 122
}

/// What the upgrade to schema 122 leaves as it was (`db::upgrades::core_121`): no profile follows a default
/// upstream group, and no rule of Picket's own lists takes effect, without an alert about it. An instance that
/// had these defaults already keeps them in effect.
async fn defaults_stay_as_they_were(c: &Core, r: &Release) {
    if !before_picket_defaults(r) {
        return defaults_stay_in_effect(c, r).await;
    }
    for p in r.answers["/profiles"]["items"].as_array().unwrap() {
        let id = p["id"].as_str().unwrap();
        let (_, now) = get(c, &format!("/profiles/{id}/resolved")).await;
        assert_eq!(
            now["stored"]["upstream_group"], p["upstream_group"],
            "{}: {id}",
            r.version
        );
    }
    for list in ["picket--allow", "picket--block", "picket--lookup-exclude"] {
        let (_, rules) = get(c, &format!("/feeds/{list}/picket-rules")).await;
        let rules = rules.as_array().unwrap();
        assert!(
            !rules.is_empty() && rules.iter().all(|r| r["on"] == false && r["why"] == "upgrade"),
            "{rules:?}"
        );
    }
    let (_, alerts) = get(c, "/alerts?kind=picket_rules_off").await;
    assert_eq!(alerts["items"], serde_json::json!([]));
}

/// The default profile of the recordings still follows Picket's default upstream group, and each rule of
/// Picket's own lists is on or off as it was: all on in a recording that doesn't say.
async fn defaults_stay_in_effect(c: &Core, r: &Release) {
    let (_, profile) = get(c, "/profiles/default/resolved").await;
    let stored = profile["stored"].as_object().unwrap();
    let group = stored.get("upstream_group").unwrap_or(&Value::Null);
    assert!(group.is_null(), "{}: {profile}", r.version);
    for list in ["picket--allow", "picket--block", "picket--lookup-exclude"] {
        let path = format!("/feeds/{list}/picket-rules");
        // until-floor: 1.0.7
        if r.answers.get(&path).is_some() {
            continue; // compared with the others
        }
        let (_, rules) = get(c, &path).await;
        let rules = rules.as_array().unwrap();
        assert!(
            !rules.is_empty() && rules.iter().all(|r| r["on"] == true),
            "{}: {rules:?}",
            r.version
        );
    }
    let (_, alerts) = get(c, "/alerts?kind=picket_rules_off").await;
    assert_eq!(alerts["items"], serde_json::json!([]), "{}", r.version);
}

/// An update ignores nothing by itself: each block bundle uses the common list, which is new and empty. One
/// that the release had already is in its answers, with what the admin ignored and, from 1.0.7 on, where.
async fn nothing_more_is_ignored(c: &Core, r: &Release) {
    if before_picket_defaults(r) {
        let (_, bundle) = get(c, "/bundles/ignore-common").await;
        assert_eq!(bundle["purpose"], "ignore", "{}: {bundle}", r.version);
        assert_eq!(bundle["feeds"], serde_json::json!([{"feed": "manual-ignore"}]));
        let (_, entries) = get(c, "/feeds/manual-ignore/entries").await;
        assert_eq!(entries["items"], serde_json::json!([]), "{entries}");
    }
    // One that follows the default says nothing, and still has to.
    for was in r.answers["/bundles"]["items"].as_array().unwrap() {
        let (_, now) = get(c, &format!("/bundles/{}", was["id"].as_str().unwrap())).await;
        assert_eq!(now["ignore"], was["ignore"], "{}: {now}", r.version);
    }
    // until-floor: 1.0.7
    if r.answers.get("/feeds/manual-ignore/uses").is_some() {
        return;
    }
    let (_, uses) = get(c, "/feeds/manual-ignore/uses").await;
    let model = c.state.config.model().await.unwrap();
    let blocks = model.bundles.values().filter(|b| b.purpose.as_str() == "block");
    let blocks: Vec<&String> = blocks.map(|b| &b.id).collect();
    assert_eq!(uses["ignored_in"], serde_json::json!(blocks), "{}", r.version);
}

/// No recorded profile sets a budget for lookups, and the upgrade doesn't make the new default a choice of theirs.
/// The config that the gateways of the recording are served has the budget in the form they read: a number of
/// milliseconds, and no more than the minute that `dns::runtime` of each supported release takes as it is.
async fn lookups_follow_the_new_budget(c: &Core, r: &Release) {
    for p in r.answers["/profiles"]["items"].as_array().unwrap() {
        let id = p["id"].as_str().unwrap();
        let (_, now) = get(c, &format!("/profiles/{id}/resolved")).await;
        let stored = now["stored"].as_object().unwrap();
        assert!(
            !stored.contains_key("before_answer_budget_ms"),
            "{}: {id}: {now}",
            r.version
        );
    }
    let edges = r.answers["/edges"]["items"].as_array().unwrap();
    assert!(!edges.is_empty());
    for edge in edges {
        let id = edge["id"].as_str().unwrap();
        let (status, served) = get(c, &format!("/edges/{id}/config")).await;
        assert!(status.is_success(), "{}: {served}", r.version);
        let profiles = served["config"]["profiles"].as_object().unwrap();
        assert!(!profiles.is_empty());
        for (profile, p) in profiles {
            let budget = p["before_answer_budget_ms"].as_u64();
            assert_eq!(
                budget,
                Some(BEFORE_ANSWER_MAX_MS.into()),
                "{}: {profile}",
                r.version
            );
            assert!(budget <= Some(60_000));
        }
    }
}

/// The tests' requests go without TLS, which needs a setting. Written as the release would have it: nothing
/// of this one may open the file yet.
fn plain_http(dir: &Path) {
    let db = rusqlite::Connection::open(dir.join("core.db")).unwrap();
    let row = "INSERT OR REPLACE INTO settings(key, value_json) VALUES ('web.tls', '\"off\"')";
    db.execute(row, []).unwrap();
}

fn init_outcome(dir: &Path) -> InitOutcome {
    InitOutcome {
        marker: picket_core::instance::require_marker(dir).unwrap(),
        password: String::new(),
        fingerprint: String::new(),
        identity_preplaced: false,
        restarted: false,
    }
}

/// At the time of the recording: retention would delete the logs otherwise, sooner or later.
fn options(r: &Release) -> StartOptions {
    let at = r.about["recorded_at"].as_str().unwrap().parse().unwrap();
    StartOptions {
        release_dir: "/nonexistent/picket-core/edge".into(),
        time: Some(ManualTime::starting_at(at)),
        ..Default::default()
    }
}

/// The data directory the release left behind.
async fn unpacked(r: &Release) -> tempfile::TempDir {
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
        defaults_stay_as_they_were(&c, &r).await;
        nothing_more_is_ignored(&c, &r).await;
        lookups_follow_the_new_budget(&c, &r).await;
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

/// A new instance that is about to start with the backup restored.
fn recovered(r: &Release, archive: &Path) -> (tempfile::TempDir, InitOutcome) {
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
    (dir, init)
}

async fn restored(r: &Release, archive: &Path) {
    let (dir, init) = recovered(r, archive);
    let c = common::start_core_in(dir, init, options(r)).await;
    // A backup has no logs, and its dataset gets a new id.
    compare(&c, r, &["/logs/totals", "/identity", "/account"]).await;
    defaults_stay_as_they_were(&c, r).await;
}

/// As if the next release had a new rule in the list that allows.
fn with_new_allow(dir: &Path) {
    let db = rusqlite::Connection::open(dir.join("core.db")).unwrap();
    db.execute_batch(
        "DELETE FROM picket_off WHERE owner_id = 'picket--allow';
         DELETE FROM manual_files WHERE feed_id = 'picket--allow';",
    )
    .unwrap();
}

async fn started_with_new_allow(c: Core, opts: StartOptions) -> Core {
    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);
    with_new_allow(dir.path());
    common::start_core_in(dir, init, opts).await
}

async fn allow_is_on(c: &Core, what: &str) {
    let (_, rules) = get(c, "/feeds/picket--allow/picket-rules").await;
    assert_eq!(rules[0]["on"], true, "{what}: {rules}");
    let (_, alerts) = get(c, "/alerts?kind=picket_rules_off").await;
    assert_eq!(alerts["items"], serde_json::json!([]), "{what}");
}

/// Core leaves a new allow off while it can't tell what the admin's lists block
/// (`config::picket::own_block`). Lists in good order never look like that, however they came to be.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lists_in_good_order_let_a_new_allow_on() {
    let c = common::start_core_with(
        Some(serde_json::json!({"web": {"tls": "off"}})),
        StartOptions::default(),
    )
    .await;
    let put = async |feed: &str, text: &'static str| {
        let (_, file) = get(&c, &format!("/feeds/{feed}/file")).await;
        let path = format!(
            "/feeds/{feed}/file?base_version={}",
            file["version"].as_str().unwrap()
        );
        let sent = ui(&c, reqwest::Method::PUT, &path)
            .header("content-type", "text/plain")
            .body(text);
        assert!(sent.send().await.unwrap().status().is_success());
        common::settled(&c).await;
    };
    // The same text again makes no run; and a list that is empty again.
    for text in ["||x.example^\n", "||x.example^\n"] {
        put("manual-block", text).await;
    }
    for text in ["||y.example^\n", ""] {
        put("manual-warn", text).await;
    }
    // Imports, merged and replacing. One of a name that Picket allows says that the block has no effect.
    for (feed, mode, text, warned) in [
        ("lookup-exclude", "merge", "||z.example^\n", false),
        ("manual-block", "merge", "||ipv4only.arpa^\n", true),
        (
            "manual-block",
            "replace",
            "||ipv4only.arpa^\n||w.example^\n",
            true,
        ),
        ("manual-block", "replace", "||w.example^\n", false),
    ] {
        let (_, file) = get(&c, &format!("/feeds/{feed}/file")).await;
        let base = file["version"].as_str().unwrap();
        let path = format!("/feeds/{feed}/import?mode={mode}&base_version={base}");
        let sent = ui(&c, reqwest::Method::POST, &path)
            .header("content-type", "text/plain")
            .body(text);
        let did: Value = sent.send().await.unwrap().json().await.unwrap();
        assert_eq!(did["changed"], true, "{did}");
        assert_eq!(did["warnings"][0]["code"] == "picket_allows", warned, "{did}");
        common::settled(&c).await;
    }
    let feeds = ["manual-block", "manual-warn", "lookup-exclude"].map(|f| serde_json::json!({"feed": f}));
    let all = serde_json::json!({"id": "block-common", "name": "Common blocks", "purpose": "block", "feeds": feeds});
    let saved = ui(&c, reqwest::Method::PUT, "/bundles/block-common")
        .json(&all)
        .send()
        .await
        .unwrap();
    assert!(saved.status().is_success());
    let c = started_with_new_allow(c, StartOptions::default()).await;
    allow_is_on(&c, "a new install").await;
    // A list whose run was lost, which the start reads by itself.
    c.stop.cancel();
    let db = rusqlite::Connection::open(c.dir.path().join("core.db")).unwrap();
    db.execute("DELETE FROM feed_runs WHERE feed_id = 'manual-block'", [])
        .unwrap();
    drop(db);
    let c = started_with_new_allow(c, StartOptions::default()).await;
    allow_is_on(&c, "a lost run").await;
    let c = started_with_new_allow(c, StartOptions::default()).await;
    allow_is_on(&c, "after the start's own run").await;

    for r in earlier() {
        let dir = unpacked(&r).await;
        let marker = init_outcome(dir.path());
        let c = common::start_core_in(dir, marker, options(&r)).await;
        let c = started_with_new_allow(c, options(&r)).await;
        allow_is_on(&c, &format!("{} upgraded", r.version)).await;

        let (dir, init) = recovered(&r, &r.dir.join("backup.tar.zst"));
        for op in std::fs::read_dir(dir.path().join("recovery/candidates")).unwrap() {
            with_new_allow(&op.unwrap().path().join("data"));
        }
        let c = common::start_core_in(dir, init, options(&r)).await;
        allow_is_on(&c, &format!("{} restored", r.version)).await;
    }
}
