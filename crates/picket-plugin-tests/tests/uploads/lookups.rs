//! Plugins with a lookup module.

use super::*;
use picket_lookup::plugin::Declined;
use picket_provider_sdk::testkit::{Reply, ReplyBody, TestServer};
use tokio_util::sync::CancellationToken;

fn provider(id: &str, config: Value) -> Value {
    json!({"id": id, "name": "The service", "module": "faulty_lookup", "config": config})
}

impl Core {
    async fn create(&self, id: &str, config: Value) {
        let body = provider(id, config);
        let (status, body) = self.send(Method::POST, "/lookup-providers", body).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }

    /// The provider's self-test, which asks about the name in its settings.
    async fn test(&self, id: &str) -> Value {
        let path = format!("/lookup-providers/{id}/test");
        let (status, body) = self.send(Method::POST, &path, json!({})).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    async fn switch_on(&self, module: &str) -> (StatusCode, Value) {
        let path = format!("/plugins/{module}/on");
        let (_, look) = self.send(Method::POST, &format!("{path}/look"), json!({})).await;
        self.send(Method::POST, &path, json!({"build": look["build"]}))
            .await
    }

    async fn alert(&self, kind: &str) -> bool {
        let key = format!("{kind}:faulty_lookup");
        let alert = self.state.alerts.get_by_key(&key).await.unwrap();
        alert.is_some_and(|a| a.resolved_at.is_none())
    }

    /// A provider's settings and the build that its answer is from.
    async fn lookup_rows(&self) -> Vec<(String, String, bool)> {
        let sql = "SELECT p.id, p.config_json, p.plugin_identity IS (SELECT identity FROM plugins)
                AND p.plugin_answer_json IS NOT NULL FROM lookup_providers p ORDER BY p.id";
        let read = self.state.db.read(move |c| {
            let mut st = c.prepare(sql)?;
            let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok::<_, anyhow::Error>(out)
        });
        read.await.unwrap()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn upload_use_replace_and_remove() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    let summary = c.upload("faulty_lookup", "1.0.0").await;
    assert_eq!(
        (&summary["kind"], &summary["module"]),
        (&json!("lookup"), &json!("faulty_lookup"))
    );
    let modules = c.get("/lookup-modules").await;
    let known = |id: &str| modules.as_array().unwrap().iter().any(|m| m["id"] == id);
    assert!(known("faulty_lookup") && known("dns"));
    let idle = json!({"running": false, "crashes": 0, "memory": null});
    assert_eq!(c.plugin().await["process"], idle, "nothing uses it yet");

    c.create("asked", json!({"test": "a.test"})).await;
    assert_eq!(c.test("asked").await["result"], "pass");
    let plugin = c.plugin().await;
    assert_eq!(plugin["process"]["running"], true);
    assert!(
        plugin["process"]["memory"].as_u64().unwrap() > 100_000,
        "{plugin}"
    );
    assert_eq!(
        plugin["providers"],
        json!([{"id": "asked", "name": "The service", "enabled": true}])
    );

    // The gateway doesn't run it.
    let mut profile = c.get("/profiles/default").await;
    let attached = |timing: &str| json!([{"provider": "asked", "timing": timing}]);
    profile["lookup_providers"] = attached("before_answer");
    let (status, body) = c.send(Method::PUT, "/profiles/default", profile.clone()).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(body.to_string().contains("plugin_before_answer"), "{body}");
    profile["lookup_providers"] = attached("after_answer");
    let (status, body) = c.send(Method::PUT, "/profiles/default", profile).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // A crash fails its lookup and says so. The next build begins without the pause.
    c.create("crash", json!({"test": "exit.test"})).await;
    let crash = c.test("crash").await;
    assert!(crash.to_string().contains("exit status: 3"), "{crash}");
    let plugin = c.plugin().await;
    assert_eq!(plugin["process"]["crashes"], 1);
    let log = c.log_of("faulty_lookup").await;
    assert!(
        log.contains("exit status: 3") && log.contains("asked about a.test"),
        "{log}"
    );
    // Each build tests all providers at once, and this one would take the others with it.
    let harmless = provider("crash", json!({"test": "b.test"}));
    let (status, body) = c.send(Method::PUT, "/lookup-providers/crash", harmless).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let summary = c.upload("faulty_lookup", "1.0.1").await;
    assert_eq!(summary["replaces"], "1.0.0");
    assert_eq!(c.test("asked").await["result"], "pass");
    assert_eq!(c.plugin().await["process"]["crashes"], 0);
    until("the old file to go", async || c.files() == (1, 0)).await;

    // Removed: its providers wait, through a restart too.
    let body = json!({"providers": ["asked", "crash"]});
    let (status, body) = c.send(Method::DELETE, "/plugins/faulty_lookup", body).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    until("the alert", async || c.alert("plugin_missing").await).await;
    let c = killed_and_started(c, options(&srv)).await;
    let removed = "the plugin \"faulty_lookup\" was removed";
    assert_eq!(c.plugin().await["waiting"], removed);
    assert!(c.test("asked").await.to_string().contains("was removed"));
    let (status, body) = c
        .send(
            Method::PUT,
            "/lookup-providers/asked",
            provider("asked", json!({"test": "b.test"})),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(body.to_string().contains("was removed"), "{body}");
    c.upload("faulty_lookup", "1.0.0").await;
    assert_eq!(c.test("asked").await["result"], "pass");
    until("the alert to end", async || !c.alert("plugin_missing").await).await;

    // It can't take the place of a built-in module, of either kind.
    for (name, says) in [
        ("http_json", "a built-in lookup module"),
        ("lookup_as_http", "a built-in download module"),
    ] {
        let permit = c.permit().await;
        let (status, body) = c.put(&permit, program(name, "99.0.0")).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.to_string().contains(says), "{body}");
    }
}

/// Another release of Picket can have a download module of a lookup plugin's name. Neither takes the other's
/// place.
#[tokio::test(flavor = "multi_thread")]
async fn a_later_download_module_of_the_same_name() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    c.upload("faulty_lookup", "1.0.0").await;
    c.create("asked", json!({"test": "a.test"})).await;
    let mut list = super::provider("https://lists.example/open");
    list["module"] = "http".into();
    list.as_object_mut().unwrap().remove("files");
    let (status, body) = c.send(Method::POST, "/feed-providers", list).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(c.checked_after(&Value::Null).await);

    let c = changed_offline(c, options(&srv), |dir| {
        sql(
            dir,
            "UPDATE plugins SET module = 'http', core_release = '0.0.1',
                    description_json = json_set(description_json, '$.id', 'http');
             UPDATE lookup_providers SET module = 'http';",
        );
    })
    .await;
    let plugin = c.plugin().await;
    assert_eq!(
        json!([
            plugin["kind"],
            plugin["waiting"],
            plugin["built_in"],
            plugin["set_aside"]
        ]),
        json!(["lookup", null, null, false])
    );
    assert_eq!(
        plugin["providers"],
        json!([{"id": "asked", "name": "The service", "enabled": true}])
    );
    assert_eq!(c.test("asked").await["result"], "pass");
    let (status, _) = c.send(Method::GET, "/plugins/http/built-in", Value::Null).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let list = c.get("/feed-providers/list").await;
    assert!(c.check().await, "the built-in module checks its list");

    let body = json!({"providers": ["asked"]});
    let (status, body) = c.send(Method::DELETE, "/plugins/http", body).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert!(c.test("asked").await.to_string().contains("was removed"));
    assert_eq!(c.get("/feed-providers/list").await["config"], list["config"]);
    assert!(c.check().await, "and goes on after the plugin");
}

#[tokio::test(flavor = "multi_thread")]
async fn another_build_brings_its_defaults_and_refusals_for_lookups() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    c.upload("faulty_lookup", "1.0.0").await;
    c.create("a", json!({"test": "a.test"})).await;
    c.create("b", json!({"strict": true})).await;
    c.create("c", json!({"part": "own"})).await;
    let part = |rows: &[(String, String, bool)], n: usize| {
        assert!(rows[n].2, "the build that is installed answered: {rows:?}");
        serde_json::from_str::<Value>(&rows[n].1).unwrap()["part"].clone()
    };
    assert_eq!(part(&c.lookup_rows().await, 0), "old");

    let three = c.upload("faulty_lookup", "3.0.0").await;
    let setting = json!({"key": "part", "old": "old", "new": "new"});
    assert_eq!(
        three["changed"],
        json!([{"id": "a", "name": "The service", "settings": [setting]}])
    );
    assert_eq!(three["kept"][0]["id"], "b", "{three}");
    let rows = c.lookup_rows().await;
    let parts = [0, 1, 2].map(|n| part(&rows, n));
    assert_eq!(parts, ["new", "old", "own"]);
    // The value that it keeps is its own from now on, so that its next save isn't refused for the new default.
    let kept = c.get("/lookup-providers/b/resolved").await["stored"]["config"].clone();
    assert_eq!(kept, json!({"strict": true, "part": "old"}));
    let mut renamed = provider("b", kept);
    renamed["name"] = "Another name".into();
    let (status, body) = c.send(Method::PUT, "/lookup-providers/b", renamed).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rows = c.lookup_rows().await;
    let answer = c.test("a").await;
    assert_eq!(answer["result"], "pass");

    for (version, says) in [("4.0.0", "version 4"), ("5.0.0", "config.part is a secret")] {
        let permit = c.permit().await;
        let (status, body) = c.put(&permit, program("faulty_lookup", version)).await;
        assert_eq!(
            (status, &body["error"]["code"]),
            (StatusCode::CONFLICT, &json!("plugin_refuses")),
            "{body}"
        );
        assert!(body.to_string().contains(says), "{body}");
    }
    // A restart asks nothing and changes nothing.
    let c = killed_and_started(c, options(&srv)).await;
    assert_eq!(c.lookup_rows().await, rows);
    assert_eq!(c.plugin().await["waiting"], Value::Null);
    assert_eq!(c.plugin().await["process"]["running"], false);
}

/// What is damaged on the disk makes only its plugin wait, or fail. Core starts, and says why.
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_lookup_plugin() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    c.upload("faulty_lookup", "1.0.0").await;
    c.create("asked", json!({"test": "a.test"})).await;
    c.create("crash", json!({"test": "exit.test"})).await;
    // The file goes while core runs. The process goes on until it ends.
    let folder = c.dir.path().join("plugins");
    let file = std::fs::read_dir(&folder)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    std::fs::remove_file(&file).unwrap();
    let gone = "the plugin's file isn't there";
    until("the next start", async || {
        c.test("crash").await;
        c.test("asked").await.to_string().contains(gone)
    })
    .await;
    let log = c.log_of("faulty_lookup").await;
    assert!(log.contains(gone), "{log}");
    let summary = c.upload("faulty_lookup", "1.0.0").await;
    assert_eq!(summary["already_installed"], false, "it is repaired");
    until("the end of the pause", async || {
        c.test("asked").await["result"] == "pass"
    })
    .await;

    // Its answer about the provider's settings.
    let damage = c.state.db.write(|db| {
        Ok::<_, anyhow::Error>(db.execute("UPDATE lookup_providers SET plugin_answer_json = '{'", [])?)
    });
    assert_eq!(damage.await.unwrap(), 2);
    let c = killed_and_started(c, options(&srv)).await;
    let waiting = c.plugin().await["waiting"].clone();
    assert!(waiting.as_str().unwrap().contains("damaged"), "{waiting}");
    let name = |name: &str, test: &str| {
        let mut body = provider("asked", json!({"test": test}));
        body["name"] = name.into();
        body
    };
    let path = "/lookup-providers/asked";
    let (status, body) = c.send(Method::PUT, path, name("Another name", "a.test")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = c.send(Method::PUT, path, name("Another name", "b.test")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    c.upload("faulty_lookup", "1.0.0").await;
    until("a lookup that no crash ends", async || {
        c.test("asked").await["result"] == "pass"
    })
    .await;
}

/// A lookup under way when the plugin is replaced gets its answer from the build that it began with.
#[tokio::test(flavor = "multi_thread")]
async fn a_lookup_goes_on_while_its_plugin_is_replaced() {
    let release = CancellationToken::new();
    let gate = release.clone();
    let srv = TestServer::start(&["api.example"], move |_| {
        let mut reply = Reply::ok("");
        reply.body = ReplyBody::Gated {
            chunk: bytes::Bytes::new(),
            release: gate.clone(),
        };
        reply
    })
    .await;
    let c = Arc::new(start(options(&srv)).await);
    c.upload("faulty_lookup", "1.0.0").await;
    c.create("asked", json!({"test": "held.test"})).await;
    let under_way = {
        let c = c.clone();
        tokio::spawn(async move { c.test("asked").await })
    };
    until("the lookup's request", async || !srv.seen().is_empty()).await;
    c.upload("faulty_lookup", "2.0.0").await;
    assert_eq!(c.plugin().await["version"], "2.0.0");
    assert_eq!(c.files().0, 2, "the old build still answers");
    assert!(!under_way.is_finished());
    release.cancel();
    assert_eq!(under_way.await.unwrap()["result"], "pass");
    until("the old build to go", async || c.files() == (1, 0)).await;
}

/// The names that people looked up aren't in what Core writes for others to keep, nor is what the plugin says of
/// itself. Diagnostics has both.
#[tokio::test(flavor = "multi_thread")]
async fn names_stay_in_cores_memory() {
    #[derive(Clone, Default)]
    struct Kept(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Kept {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let kept = Kept::default();
    let to = kept.clone();
    // Each test has a process of its own.
    tracing_subscriber::fmt()
        .with_max_level(tracing_subscriber::filter::LevelFilter::TRACE)
        .with_writer(move || to.clone())
        .init();
    let srv = server().await;
    let c = start(options(&srv)).await;
    c.upload("faulty_lookup", "1.0.0").await;
    c.create("asked", json!({"test": "looked-up.test"})).await;
    c.test("asked").await;
    c.create("crash", json!({"test": "exit.test"})).await;
    c.test("crash").await;
    let lines = [
        "describes its module",
        "looks at the settings",
        "asked about looked-up.test",
        "a call failed: ",
    ];
    let has = async || {
        let log = c.log_of("faulty_lookup").await;
        lines.iter().all(|l| log.contains(l))
    };
    until("the plugin's log", has).await;
    // One that never says its module. It can have been a lookup plugin.
    let permit = c.permit().await;
    let (status, _) = c.put(&permit, program("ends", "1.0.0")).await;
    assert_eq!(status, StatusCode::CONFLICT);
    until("what it wrote", async || {
        let log = c.get("/diagnostics/core?q=GLIBC_2.99").await;
        log["items"].to_string().contains("the refused upload wrote")
    })
    .await;
    let text = String::from_utf8_lossy(&kept.0.lock().unwrap()).into_owned();
    assert!(text.contains("a plugin was installed"), "nothing was kept");
    for line in lines.iter().chain(&["the refused upload wrote"]) {
        assert!(!text.contains(line), "{line}");
    }
}

/// So does one under way when the plugin is switched off. The next one waits.
#[tokio::test(flavor = "multi_thread")]
async fn a_lookup_goes_on_while_its_plugin_is_switched_off() {
    let release = CancellationToken::new();
    let gate = release.clone();
    let asked = std::sync::atomic::AtomicUsize::new(0);
    let srv = TestServer::start(&["api.example"], move |_| {
        // A new provider is tested at once by itself.
        if asked.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0 {
            return Reply::ok("");
        }
        let mut reply = Reply::ok("");
        reply.body = ReplyBody::Gated {
            chunk: bytes::Bytes::new(),
            release: gate.clone(),
        };
        reply
    })
    .await;
    let c = Arc::new(start(options(&srv)).await);
    c.upload("faulty_lookup", "1.0.0").await;
    c.create("asked", json!({"test": "held.test"})).await;
    until("its first test", async || {
        let status = c.get("/lookup-providers/asked/status").await;
        status["last_self_test"].to_string().contains("pass")
    })
    .await;
    let before = srv.seen().len();
    let under_way = {
        let c = c.clone();
        tokio::spawn(async move { c.test("asked").await })
    };
    until("the lookup's request", async || srv.seen().len() > before).await;
    let named = json!({"providers": ["asked"]});
    let (status, body) = c.send(Method::POST, "/plugins/faulty_lookup/off", named).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert!(!under_way.is_finished());
    assert!(c.test("asked").await.to_string().contains("is switched off"));
    release.cancel();
    assert_eq!(under_way.await.unwrap()["result"], "pass");
    assert_eq!(c.files(), (1, 0), "its file stays");
}

/// Off, a lookup plugin's process ends and its providers wait, without an alert, through a restart too.
#[tokio::test(flavor = "multi_thread")]
async fn a_lookup_plugin_is_switched_off_and_on() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    c.upload("faulty_lookup", "1.0.0").await;
    c.create("asked", json!({"test": "a.test"})).await;
    assert_eq!(c.test("asked").await["result"], "pass");
    let named = json!({"providers": ["asked"]});
    let (status, body) = c.send(Method::POST, "/plugins/faulty_lookup/off", named).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    until("its process to end", async || {
        c.plugin().await["process"].is_null()
    })
    .await;
    let is_off = async |c: &Core| {
        let plugin = c.plugin().await;
        assert_eq!(
            (&plugin["off"], &plugin["waiting"]),
            (
                &json!(true),
                &json!("the plugin \"faulty_lookup\" is switched off")
            )
        );
        assert!(c.test("asked").await.to_string().contains("is switched off"));
        assert!(!c.alert("plugin_missing").await);
        let modules = c.get("/lookup-modules").await;
        let module = modules
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["id"] == "faulty_lookup");
        assert_eq!(module.unwrap()["off"], true);
    };
    is_off(&c).await;
    let c = killed_and_started(c, options(&srv)).await;
    is_off(&c).await;
    assert_eq!(c.upload("faulty_lookup", "1.0.1").await["stays_off"], true);
    is_off(&c).await;
    let c = killed_and_started(c, options(&srv)).await;
    is_off(&c).await;
    let (status, body) = c.switch_on("faulty_lookup").await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert_eq!(c.test("asked").await["result"], "pass");
    let c = killed_and_started(c, options(&srv)).await;
    assert_eq!(c.test("asked").await["result"], "pass");
    assert_eq!(c.plugin().await["version"], "1.0.1");
}

/// What another build changes for the providers isn't lost when it comes while the plugin is off.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_while_off_brings_its_defaults_for_lookups() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    c.upload("faulty_lookup", "1.0.0").await;
    c.create("a", json!({"test": "a.test"})).await;
    c.create("b", json!({"strict": true})).await;
    let named = json!({"providers": ["a", "b"]});
    let (status, body) = c.send(Method::POST, "/plugins/faulty_lookup/off", named).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let three = c.upload("faulty_lookup", "3.0.0").await;
    assert_eq!(
        (&three["changed"][0]["id"], &three["kept"][0]["id"]),
        (&json!("a"), &json!("b"))
    );
    let (status, body) = c.switch_on("faulty_lookup").await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let rows = c.lookup_rows().await;
    let part = |n: usize| {
        assert!(rows[n].2, "the build that is installed answered: {rows:?}");
        serde_json::from_str::<Value>(&rows[n].1).unwrap()["part"].clone()
    };
    assert_eq!([part(0), part(1)], ["new", "old"]);
    assert_eq!(c.test("a").await["result"], "pass");
    // The value that it keeps is its own, so that its next save isn't refused for the new default.
    let kept = c.get("/lookup-providers/b/resolved").await["stored"]["config"].clone();
    assert_eq!(kept, json!({"strict": true, "part": "old"}));
}

impl Core {
    async fn is_open(&self, key: &str) -> bool {
        let alert = self.state.alerts.get_by_key(key).await.unwrap();
        alert.is_some_and(|a| a.resolved_at.is_none())
    }
}

/// Switching off ends the alert. A plugin that is still wrong afterwards gets it again.
#[tokio::test(flavor = "multi_thread")]
async fn a_plugin_that_is_still_wrong_after_off_and_on_gets_its_alert_again() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    c.upload("faulty_lookup", "1.0.0").await;
    c.create("asked", json!({"test": "clean.test"})).await;
    let key = "lookup_self_test_failed:asked";
    let raised = async || {
        c.test("asked").await;
        c.is_open(key).await
    };
    until("the alert", raised).await;
    let named = json!({"providers": ["asked"]});
    let (status, body) = c.send(Method::POST, "/plugins/faulty_lookup/off", named).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    until("the alert to end", async || !c.is_open(key).await).await;

    let (status, body) = c.switch_on("faulty_lookup").await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    until("the alert to come back", raised).await;
    let alert = c.state.alerts.get_by_key(key).await.unwrap().unwrap();
    assert!(alert.details["flush"].is_object(), "{alert:?}");
}

/// What the client remembers of its last calls is no news of a plugin that is off.
#[tokio::test(flavor = "multi_thread")]
async fn a_plugin_that_is_off_is_neither_down_nor_refused() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    c.upload("faulty_lookup", "1.0.0").await;
    c.create("refused", json!({"test": "no-key.test"})).await;
    c.create("paused", json!({"test": "too-many.test"})).await;
    c.test("refused").await;
    c.test("paused").await;
    let begin = tokio::time::Instant::now();
    let sampled = async |minutes: u64| {
        let at = begin + Duration::from_secs(60 * minutes);
        picket_core::lookups::sample_at(&c.state, at).await.unwrap();
        (
            c.is_open("lookup_provider_auth_failed:refused").await,
            c.is_open("lookup_provider_down:paused").await,
        )
    };
    sampled(0).await;
    assert_eq!(sampled(16).await, (true, true));
    let named = json!({"providers": ["refused", "paused"]});
    let (status, body) = c.send(Method::POST, "/plugins/faulty_lookup/off", named).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert_eq!(sampled(17).await, (false, false));
    assert_eq!(sampled(40).await, (false, false));
}

/// A build that a test scripts, in the place of an uploaded file.
struct Scripted {
    refuses: fn(&Value) -> bool,
    /// What it crashes at.
    crashes: fn(&Value) -> bool,
    /// Told of each question. The answer waits for the second one.
    held: Option<(Arc<tokio::sync::Notify>, CancellationToken)>,
}

#[async_trait::async_trait]
impl picket_lookup::plugin::Runner for Scripted {
    async fn describe(&self, config: &Value) -> Result<picket_lookup::plugin::ConfigDescription, Declined> {
        if let Some((asked, release)) = &self.held {
            asked.notify_one();
            release.cancelled().await;
        }
        if (self.crashes)(config) {
            return Err(Declined::Unanswered("it crashed".into()));
        }
        if (self.refuses)(config) {
            return Err(Declined::Refused("not this one".into()));
        }
        Ok(picket_lookup::plugin::ConfigDescription {
            self_test: None,
            batch: None,
        })
    }
    async fn lookup(
        &self,
        _: &picket_lookup::LookupCtx,
        _: &Value,
        _: &[&str],
        _: bool,
    ) -> Result<std::collections::BTreeMap<String, picket_lookup::Answer>, picket_lookup::LookupError> {
        Err(picket_lookup::LookupError::RouteUnavailable("a test".into()))
    }
}

impl Core {
    /// Installs a build of `faulty_lookup` whose settings have these defaults. It refuses what `refuses` says.
    async fn scripted(&self, version: &str, defaults: Value, runner: Scripted) {
        self.try_scripted(version, defaults, runner).await.unwrap();
    }

    async fn try_scripted(
        &self,
        version: &str,
        defaults: Value,
        runner: impl picket_lookup::plugin::Runner + 'static,
    ) -> picket_core::error::CoreResult<()> {
        let property = |(key, default): (&String, &Value)| (key.clone(), json!({"default": default}));
        let properties: serde_json::Map<_, _> = defaults.as_object().unwrap().iter().map(property).collect();
        let upload = picket_core::plugins::lookup::Upload {
            identity: version.into(),
            module: picket_lookup::plugin::ModuleDescription {
                id: "faulty_lookup".into(),
                name: None,
                config_schema: json!({"type": "object", "properties": properties}),
            },
            version: version.into(),
            file_name: "scripted".into(),
            size: 1,
        };
        let by = picket_core::plugins::switch::By::Upload(picket_core::config::Actor::system());
        picket_core::plugins::lookup::install(&self.state, &upload, Arc::new(runner), &by).await
    }

    async fn generation(&self, id: &str) -> Value {
        self.get(&format!("/lookup-providers/{id}")).await["cache_generation"].clone()
    }
}

fn takes_all() -> Scripted {
    Scripted {
        refuses: |_| false,
        crashes: |_| false,
        held: None,
    }
}

/// A build whose process crashes as often as a test says.
#[derive(Clone, Default)]
struct Crashing(Arc<std::sync::Mutex<Crashes>>);

#[derive(Default)]
struct Crashes {
    held_back: Option<u32>,
    failing: bool,
    until: Option<tokio::time::Instant>,
}

#[async_trait::async_trait]
impl picket_lookup::plugin::Runner for Crashing {
    async fn describe(&self, config: &Value) -> Result<picket_lookup::plugin::ConfigDescription, Declined> {
        takes_all().describe(config).await
    }
    async fn lookup(
        &self,
        ctx: &picket_lookup::LookupCtx,
        config: &Value,
        names: &[&str],
        batch: bool,
    ) -> Result<std::collections::BTreeMap<String, picket_lookup::Answer>, picket_lookup::LookupError> {
        takes_all().lookup(ctx, config, names, batch).await
    }
    fn failing(&self) -> Option<String> {
        self.0
            .lock()
            .unwrap()
            .failing
            .then(|| "it ended at looked-up.test".into())
    }
    fn held_back(&self) -> Option<u32> {
        self.0.lock().unwrap().held_back
    }
    fn paused_until(&self) -> Option<tokio::time::Instant> {
        self.0.lock().unwrap().until
    }
}

const CRASHING: &str = "plugin_crashing:faulty_lookup";

impl Core {
    /// Installs a build that [`Crashing`] scripts.
    async fn crashing(&self, version: &str) -> Crashing {
        let plugin = Crashing::default();
        self.try_scripted(version, json!({}), plugin.clone())
            .await
            .unwrap();
        plugin
    }

    /// The lookups hear of a change of the providers after its reply.
    async fn providers_are(&self, ids: &[&str]) {
        until("the lookups to know the providers", async || {
            self.state.lookups.model().lookup_providers.keys().eq(ids)
        })
        .await;
    }

    /// A look at the providers, this long after `begin`.
    async fn sampled(&self, begin: tokio::time::Instant, seconds: u64) {
        let at = begin + Duration::from_secs(seconds);
        picket_core::lookups::sample_at(&self.state, at).await.unwrap();
    }

    async fn queue(&self, provider: &'static str, names: std::ops::Range<u32>) {
        let write = self.state.db.write(move |db| {
            for n in names {
                db.execute(
                    "INSERT INTO lookup_queue(provider_id, name, reason, first_seen, next_at, context_json)
                     VALUES (?1, 'looked-up-' || ?2 || '.test', 'new', '2026-12-20T10:00:00Z', '2999-01-01T00:00:00Z', '{}')",
                    rusqlite::params![provider, n],
                )?;
            }
            Ok::<_, anyhow::Error>(())
        });
        write.await.unwrap();
    }
}

/// One alert for a plugin whose crashes hold its lookups back. It is written again after a crash, not at each look.
#[tokio::test(flavor = "multi_thread")]
async fn a_plugin_that_keeps_crashing_gets_one_alert() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    let plugin = c.crashing("1.0.0").await;
    c.create("a", json!({})).await;
    c.create("b", json!({})).await;
    c.providers_are(&["a", "b"]).await;
    c.queue("a", 0..3).await;
    c.queue("b", 0..1).await;
    let begin = tokio::time::Instant::now();
    c.sampled(begin, 0).await;
    assert!(!c.is_open(CRASHING).await);

    *plugin.0.lock().unwrap() = Crashes {
        held_back: Some(10),
        failing: false,
        until: Some(begin + Duration::from_secs(300)),
    };
    c.sampled(begin, 30).await;
    let alert = async || c.state.alerts.get_by_key(CRASHING).await.unwrap().unwrap();
    let first = alert().await;
    assert_eq!(
        first.title,
        "Plugin faulty_lookup has crashed 10 times: 2 lookup providers wait for it"
    );
    let d = &first.details;
    assert_eq!(
        (&d["crashes"], &d["lookups_waiting"], &d["count"]),
        (&json!(10), &json!(4), &json!(2))
    );
    let named = |id: &str| json!({"id": id, "name": "The service"});
    assert_eq!(d["providers"], json!([named("a"), named("b")]));
    assert!(d["asked_again_at"].is_string(), "{d}");
    assert!(!d.to_string().contains("looked-up"), "{d}");

    c.queue("a", 3..9).await;
    c.sampled(begin, 60).await;
    assert_eq!(alert().await.details, first.details, "no crash since");
    plugin.0.lock().unwrap().held_back = Some(11);
    c.sampled(begin, 90).await;
    let second = alert().await;
    assert_eq!(
        (&second.details["crashes"], &second.details["lookups_waiting"]),
        (&json!(11), &json!(10))
    );
    assert_eq!((second.id, second.count), (first.id, 1));

    // It answers nothing any more: that has an alert already.
    {
        let mut crashes = plugin.0.lock().unwrap();
        (crashes.held_back, crashes.failing) = (Some(12), true);
    }
    for seconds in [120, 1200] {
        c.sampled(begin, seconds).await;
        let d = alert().await.details;
        assert_eq!(d["crashes"], 12);
        assert!(!d.to_string().contains("looked-up"), "{d}");
        assert!(c.is_open(CRASHING).await);
        assert!(!c.is_open("lookup_provider_down:a").await, "{seconds}");
    }
    *plugin.0.lock().unwrap() = Crashes::default();
    c.sampled(begin, 1230).await;
    assert!(!c.is_open(CRASHING).await);
}

/// A plugin that answers nothing has the alert of its providers, which ends first.
#[tokio::test(flavor = "multi_thread")]
async fn a_plugin_whose_providers_are_down_gets_no_second_alert() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    let plugin = c.crashing("1.0.0").await;
    c.create("a", json!({})).await;
    c.providers_are(&["a"]).await;
    let begin = tokio::time::Instant::now();
    *plugin.0.lock().unwrap() = Crashes {
        held_back: Some(10),
        failing: true,
        until: None,
    };
    let down = "lookup_provider_down:a";
    let open = async || (c.is_open(down).await, c.is_open(CRASHING).await);
    c.sampled(begin, 0).await;
    assert_eq!(open().await, (false, false));
    c.sampled(begin, 900).await;
    assert_eq!(open().await, (true, false));
    // It answered once. The provider counts as down for two minutes more.
    plugin.0.lock().unwrap().failing = false;
    c.sampled(begin, 930).await;
    assert_eq!(open().await, (true, false));
    c.sampled(begin, 1020).await;
    c.sampled(begin, 1050).await;
    assert_eq!(open().await, (false, true));
}

/// The alert ends when the plugin is replaced, switched off or removed, and with its last provider.
#[tokio::test(flavor = "multi_thread")]
async fn the_alert_of_a_crashing_plugin_ends_with_it() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    let begin = tokio::time::Instant::now();
    let crashes = async |version: &str| {
        let plugin = c.crashing(version).await;
        c.sampled(begin, 0).await;
        assert!(!c.is_open(CRASHING).await, "{version}: another build");
        plugin.0.lock().unwrap().held_back = Some(10);
        c.sampled(begin, 0).await;
        assert!(c.is_open(CRASHING).await, "{version}");
    };
    c.crashing("0.1.0").await;
    c.create("a", json!({})).await;
    c.providers_are(&["a"]).await;
    crashes("1.0.0").await;
    crashes("1.0.1").await;

    let named = json!({"providers": ["a"]});
    let (status, body) = c
        .send(Method::POST, "/plugins/faulty_lookup/off", named.clone())
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    c.sampled(begin, 0).await;
    assert!(!c.is_open(CRASHING).await, "off");

    c.upload("faulty_lookup", "1.0.0").await;
    let (status, body) = c.switch_on("faulty_lookup").await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    crashes("1.0.2").await;
    let (status, body) = c.send(Method::DELETE, "/plugins/faulty_lookup", named).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    c.sampled(begin, 0).await;
    assert!(!c.is_open(CRASHING).await, "removed");

    crashes("1.0.3").await;
    let (status, body) = c.send(Method::DELETE, "/lookup-providers/a", json!({})).await;
    assert!(status.is_success(), "{body}");
    c.providers_are(&[]).await;
    c.sampled(begin, 0).await;
    assert!(!c.is_open(CRASHING).await, "no provider");
}

/// A flush isn't a change of the configuration that the update's plan is made again for.
#[tokio::test(flavor = "multi_thread")]
async fn a_flush_during_an_update_stays() {
    let srv = server().await;
    let c = Arc::new(start(options(&srv)).await);
    c.scripted("1.0.0", json!({"part": "old"}), takes_all()).await;
    c.create("a", json!({})).await;
    let before = c.generation("a").await;

    let (asked, release) = (Arc::new(tokio::sync::Notify::new()), CancellationToken::new());
    let runner = Scripted {
        held: Some((asked.clone(), release.clone())),
        ..takes_all()
    };
    let update = {
        let c = c.clone();
        tokio::spawn(async move { c.scripted("2.0.0", json!({"part": "new"}), runner).await })
    };
    asked.notified().await;
    let (status, body) = c.send(Method::POST, "/lookup-providers/a/flush", json!({})).await;
    assert!(status.is_success(), "{status} {body}");
    let flushed = c.generation("a").await;
    assert_ne!(flushed, before);
    release.cancel();
    update.await.unwrap();
    assert_eq!(c.generation("a").await, flushed);
    let provider = c.get("/lookup-providers/a").await;
    assert_eq!(provider["config"]["part"], "new", "{provider}");
}

/// The answers for the new defaults come on top of those for the settings that are stored.
#[tokio::test(flavor = "multi_thread")]
async fn an_update_brings_its_defaults_to_many_providers() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    c.scripted("1.0.0", json!({"part": "old"}), takes_all()).await;
    // Asked about first, and still needed at the end.
    c.create("a", json!({"part": "own"})).await;
    for n in 0..40 {
        c.create(&format!("p{n}"), json!({"n": n})).await;
    }
    c.scripted("2.0.0", json!({"part": "new"}), takes_all()).await;
    let rows = c.lookup_rows().await;
    assert_eq!(rows.len(), 41);
    for (id, config, _) in rows.into_iter().filter(|(id, ..)| id != "a") {
        assert!(config.contains(r#""part":"new""#), "{id}: {config}");
    }
}

/// A provider that the new defaults aren't for keeps what it had, and can be saved. That can be no value at all.
#[tokio::test(flavor = "multi_thread")]
async fn a_provider_that_keeps_its_settings_can_be_saved() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    let strict = |config: &Value| config["strict"] == true && config["part"] == "new";
    let refuses: [fn(&Value) -> bool; 3] = [
        strict,
        |config| {
            // It takes no null where it has a default.
            config["strict"] == true && config["part"] == "new" || config.get("more") == Some(&Value::Null)
        },
        // It takes null for all of `options` only, and none for `more`.
        |config| !config["options"].is_null() || config.get("more") == Some(&Value::Null),
    ];
    for (n, (before, now, refuses, kept)) in [
        (
            json!({"part": null}),
            json!({"part": "new"}),
            refuses[0],
            json!({"strict": true, "part": null}),
        ),
        (
            json!({}),
            json!({"part": "new"}),
            refuses[0],
            json!({"strict": true, "part": null}),
        ),
        (
            json!({"part": "old"}),
            json!({"part": "new", "more": 1}),
            refuses[1],
            json!({"strict": true, "part": "old"}),
        ),
        (
            json!({}),
            json!({"part": "new", "more": 1}),
            refuses[1],
            json!({"strict": true, "part": null}),
        ),
        (
            json!({}),
            json!({"options": {"mode": "new", "depth": 1}, "more": 1}),
            refuses[2],
            json!({"strict": true, "options": null}),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        c.scripted(&format!("1.0.{n}"), before, takes_all()).await;
        c.create("a", json!({"strict": true})).await;
        let runner = Scripted {
            refuses,
            ..takes_all()
        };
        c.scripted(&format!("2.0.{n}"), now, runner).await;
        let resolved = c.get("/lookup-providers/a/resolved").await;
        let stored = resolved["stored"]["config"].clone();
        assert_eq!(stored, kept);
        let running = c.get("/lookup-providers/a").await["config"].clone();
        assert_eq!(resolved["effective"]["config"], running, "what it runs with");
        let mut renamed = provider("a", stored);
        renamed["name"] = "Another name".into();
        let (status, body) = c.send(Method::PUT, "/lookup-providers/a", renamed).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, body) = c.send(Method::DELETE, "/lookup-providers/a", json!({})).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
}

/// Another build can bring other defaults while somebody edits. What they compose from the old ones isn't saved.
#[tokio::test(flavor = "multi_thread")]
async fn a_save_from_before_an_update_is_refused() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    c.scripted("1.0.0", json!({"part": "old"}), takes_all()).await;
    c.create("a", json!({})).await;
    let read = c.get("/lookup-providers/a/resolved").await;
    let save = format!(
        "/lookup-providers/a?base_revision={}",
        read["revision"].as_str().unwrap()
    );
    c.scripted("2.0.0", json!({"part": "new"}), takes_all()).await;
    let (status, body) = c.send(Method::PUT, &save, provider("a", json!({}))).await;
    assert_eq!(
        (status, &body["error"]["code"]),
        (StatusCode::CONFLICT, &json!("intent_changed")),
        "{body}"
    );
}

/// A plugin that crashes at a question hasn't refused anything: the update ends with that and stores nothing, and
/// the next one brings the provider its default. So it is where the question is about a value to keep.
#[tokio::test(flavor = "multi_thread")]
async fn a_crash_during_an_update_isnt_a_refusal() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    let crashes_at_first = Scripted {
        crashes: |config| config["part"] == "new",
        ..takes_all()
    };
    let crashes_later = Scripted {
        refuses: |config| config["part"] == "new",
        crashes: |config| config.get("part").is_some_and(Value::is_null),
        ..takes_all()
    };
    for (n, runner) in [crashes_at_first, crashes_later].into_iter().enumerate() {
        c.scripted(&format!("1.0.{n}"), json!({}), takes_all()).await;
        c.create("a", json!({})).await;
        let stored = async || c.get("/lookup-providers/a/resolved").await["stored"]["config"].clone();
        let before = stored().await;
        let next = format!("2.0.{n}");
        let update = c.try_scripted(&next, json!({"part": "new"}), runner).await;
        let why = update.unwrap_err().to_string();
        assert!(
            why.contains("it crashed") && why.contains("nothing has changed"),
            "{why}"
        );
        assert_eq!(stored().await, before);
        assert_eq!(c.plugin().await["version"], format!("1.0.{n}"));

        c.scripted(&format!("2.0.{n}"), json!({"part": "new"}), takes_all())
            .await;
        assert_eq!(c.get("/lookup-providers/a").await["config"]["part"], "new");
        let (status, body) = c.send(Method::DELETE, "/lookup-providers/a", json!({})).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
}
