//! `http` against a local HTTPS server: the probe, each rung of the ladder, 304s, ETags,
//! redirects, oversized, slow, gzip and HTML bodies, change times, a provider's one file and a
//! URL gone (`Missing`) (build-and-test.md §5 "Download modules").

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::json;

use super::*;
use picket_provider_sdk::download::CooldownGate;
use picket_provider_sdk::download::http::HttpClient;
use picket_provider_sdk::testkit::{
    Reply, ReplyBody, Seen, Staging, TestClient, TestServer, cancel_while_reading,
};

const HOST: &str = "lists.example";

fn ctx(client: Arc<TestClient>, dir: &std::path::Path, last_ok: Option<Timestamp>) -> Ctx {
    Ctx::new(client, "f1", dir, 1 << 20, Default::default()).with_now(Timestamp::now(), last_ok)
}

/// A provider's check of its one file, [`FILE`].
async fn check1(
    m: &Module,
    ctx: &Ctx,
    cfg: &serde_json::Value,
    last: Option<&LastRun>,
) -> Result<CheckOutcome, CheckError> {
    let feeds = [FileCheck {
        file: FILE.into(),
        last: last.cloned(),
    }];
    let pc = m.check(ctx, cfg, None, &feeds, &[]).await?;
    assert!(pc.listing.is_none(), "http lists no files");
    let (f, r) = pc.files.into_iter().next().unwrap();
    assert_eq!(f, FILE);
    r
}

fn last_of(out: &CheckOutcome) -> LastRun {
    match out {
        CheckOutcome::Changed {
            updated_at,
            version,
            state,
            ..
        } => LastRun {
            updated_at: *updated_at,
            version: version.clone(),
            state: state.clone(),
        },
        o => panic!("expected Changed: {o:?}"),
    }
}

fn method_of(l: &LastRun) -> String {
    l.state["method"].as_str().unwrap_or_default().to_string()
}

/// A server that serves `body` with an ETag and honours `If-None-Match`.
fn etag_server(body: Arc<Mutex<(String, String)>>) -> impl Fn(&Seen) -> Reply + Send + Sync + 'static {
    move |s: &Seen| {
        let (b, etag) = body.lock().unwrap().clone();
        if s.header("if-none-match") == Some(etag.as_str()) {
            return Reply::status(304);
        }
        Reply::ok(b).header("etag", &etag)
    }
}

#[tokio::test]
async fn conditional_rung_with_etags_and_304() {
    let body = Arc::new(Mutex::new(("||a.example^\n".to_string(), "\"v1\"".to_string())));
    let srv = TestServer::start(&[HOST], etag_server(body.clone())).await;
    let d = Staging::new();
    let cfg = json!({"url": format!("https://{HOST}/list.txt")});

    let out = check1(&Module, &ctx(srv.client(), d.path(), None), &cfg, None)
        .await
        .unwrap();
    let last = last_of(&out);
    assert_eq!(method_of(&last), "conditional");
    assert_eq!(last.version, "\"v1\"");
    // probe: a plain GET then the conditional probe.
    assert_eq!(srv.seen().len(), 2);
    drop(out);
    assert_eq!(
        std::fs::read_dir(d.path()).unwrap().count(),
        0,
        "the staged file went with the outcome"
    );

    srv.clear();
    let out = check1(&Module, &ctx(srv.client(), d.path(), None), &cfg, Some(&last))
        .await
        .unwrap();
    assert!(
        matches!(
            out,
            CheckOutcome::Unchanged {
                method: "conditional",
                ..
            }
        ),
        "{out:?}"
    );
    assert_eq!(srv.seen()[0].header("if-none-match"), Some("\"v1\""));

    // New content: Changed with the new ETag.
    *body.lock().unwrap() = ("||b.example^\n".into(), "\"v2\"".into());
    let out = check1(&Module, &ctx(srv.client(), d.path(), None), &cfg, Some(&last))
        .await
        .unwrap();
    let last2 = last_of(&out);
    assert_eq!(last2.version, "\"v2\"");
    drop(out);

    // A new ETag with the same body: Unchanged, with the new validator kept.
    *body.lock().unwrap() = ("||b.example^\n".into(), "\"v3\"".into());
    match check1(&Module, &ctx(srv.client(), d.path(), None), &cfg, Some(&last2))
        .await
        .unwrap()
    {
        CheckOutcome::Unchanged { state: Some(st), .. } => assert_eq!(st["etag"], "\"v3\""),
        o => panic!("{o:?}"),
    }
}

#[tokio::test]
async fn range_rung_and_full_backstop() {
    let body = Arc::new(Mutex::new(
        "! Last modified: 2026-11-20T10:00:00Z\n||a.example^\n".to_string(),
    ));
    // The server answers ranges with 206.
    let srv206 = {
        let b = body.clone();
        TestServer::start(&[HOST], move |s: &Seen| {
            let text = b.lock().unwrap().clone();
            if s.header("range").is_some() {
                let mut r = Reply::ok(text.clone()).header(
                    "content-range",
                    &format!("bytes 0-{}/{}", text.len() - 1, text.len()),
                );
                r.status = 206;
                return r;
            }
            Reply::ok(text)
        })
        .await
    };
    let d = Staging::new();
    let cfg = json!({"url": format!("https://{HOST}/list.txt")});

    let out = check1(&Module, &ctx(srv206.client(), d.path(), None), &cfg, None)
        .await
        .unwrap();
    let last = last_of(&out);
    assert_eq!(method_of(&last), "range");
    match &out {
        CheckOutcome::Changed { change_times, .. } => assert_eq!(
            change_times,
            &vec![ChangeTime::Exact("2026-11-20T10:00:00Z".parse().unwrap())],
            "the header date line is the change time"
        ),
        _ => unreachable!(),
    }
    drop(out);
    srv206.clear();
    let out = check1(&Module, &ctx(srv206.client(), d.path(), None), &cfg, Some(&last))
        .await
        .unwrap();
    assert!(
        matches!(out, CheckOutcome::Unchanged { method: "range", .. }),
        "{out:?}"
    );
    assert_eq!(srv206.seen().len(), 1, "only the first 4 KiB");

    // A size change: the range differs, so a full GET follows.
    body.lock().unwrap().push_str("||b.example^\n");
    let out = check1(&Module, &ctx(srv206.client(), d.path(), None), &cfg, Some(&last))
        .await
        .unwrap();
    assert!(
        matches!(out, CheckOutcome::Changed { method: "full", .. }),
        "{out:?}"
    );

    // The backstop: a day after the last full GET, a full GET even if the range matches.
    let mut stale = last.clone();
    stale.state["last_full"] = json!(picket_provider_sdk::time::format_micros(
        &(Timestamp::now() - jiff::SignedDuration::from_hours(25))
    ));
    body.lock().unwrap().clear();
    body.lock()
        .unwrap()
        .push_str("! Last modified: 2026-11-20T10:00:00Z\n||a.example^\n");
    srv206.clear();
    let out = check1(&Module, &ctx(srv206.client(), d.path(), None), &cfg, Some(&stale))
        .await
        .unwrap();
    assert!(
        matches!(out, CheckOutcome::Unchanged { method: "full", .. }),
        "{out:?}"
    );
    assert!(srv206.seen().iter().all(|s| s.header("range").is_none()));
}

/// The start of a file, its size and its date line say together whether it is the same: another start or another
/// size alone means a download.
#[tokio::test]
async fn a_range_check_finds_a_change_of_the_start_or_the_size() {
    let head = "! Last modified: 2026-11-20T10:00:00Z\n||a.example^\n";
    let list = format!("{head}{}", "||filler.example^\n".repeat(400));
    let texts = [
        (list.clone(), "range"),
        (list.replace("||a.", "||b."), "full"),
        (list.clone() + "||last.example^\n", "full"),
    ];
    let served = Arc::new(Mutex::new(list.clone()));
    let b = served.clone();
    let srv = TestServer::start(&[HOST], move |s: &Seen| {
        let text = b.lock().unwrap().clone();
        if s.header("range").is_none() {
            return Reply::ok(text);
        }
        let end = usize::try_from(HEAD_BYTES).unwrap();
        let range = format!("bytes 0-{}/{}", end - 1, text.len());
        let mut r = Reply::ok(text[..end].to_owned()).header("content-range", &range);
        r.status = 206;
        r
    })
    .await;
    let d = Staging::new();
    let cfg = json!({"url": format!("https://{HOST}/list.txt")});
    let check = async |last: Option<&LastRun>| {
        check1(&Module, &ctx(srv.client(), d.path(), None), &cfg, last)
            .await
            .unwrap()
    };
    let last = last_of(&check(None).await);
    assert_eq!(method_of(&last), "range");
    for (text, method) in texts {
        *served.lock().unwrap() = text;
        match check(Some(&last)).await {
            CheckOutcome::Unchanged { method: m, .. } => assert_eq!((m, method), ("range", "range")),
            CheckOutcome::Changed { method: m, .. } => assert_eq!((m, method), ("full", "full")),
        }
    }
}

#[tokio::test]
async fn full_rung_compares_bodies() {
    let srv = TestServer::start(&[HOST], |_| Reply::ok("1.2.3.4\n")).await;
    let d = Staging::new();
    let cfg = json!({"url": format!("https://{HOST}/ips.txt")});

    let past = Timestamp::now() - jiff::SignedDuration::from_hours(1);
    let out = check1(&Module, &ctx(srv.client(), d.path(), Some(past)), &cfg, None)
        .await
        .unwrap();
    let last = last_of(&out);
    assert_eq!(method_of(&last), "full");
    assert_eq!(last.version, hex::encode(sha2::Sha256::digest(b"1.2.3.4\n")));
    match &out {
        CheckOutcome::Changed { change_times, .. } => {
            assert!(
                matches!(change_times[0], ChangeTime::Interval { .. }),
                "no date: an interval"
            )
        }
        _ => unreachable!(),
    }
    let out = check1(&Module, &ctx(srv.client(), d.path(), None), &cfg, Some(&last))
        .await
        .unwrap();
    assert!(matches!(out, CheckOutcome::Unchanged { method: "full", .. }));
}

#[tokio::test]
async fn last_modified_is_the_change_time_and_gzip_is_decoded() {
    let srv = TestServer::start(&[HOST], |_| {
        Reply::ok("||gz.example^\n".repeat(100))
            .header("last-modified", "Fri, 20 Nov 2026 10:00:00 GMT")
            .gzip()
    })
    .await;
    let d = Staging::new();
    let cfg = json!({"url": format!("https://{HOST}/list.txt")});
    let out = check1(&Module, &ctx(srv.client(), d.path(), None), &cfg, None)
        .await
        .unwrap();
    match out {
        CheckOutcome::Changed {
            file,
            change_times,
            updated_at,
            ..
        } => {
            assert_eq!(
                std::fs::read(file.path()).unwrap(),
                "||gz.example^\n".repeat(100).as_bytes()
            );
            let t: Timestamp = "2026-11-20T10:00:00Z".parse().unwrap();
            assert_eq!(change_times, vec![ChangeTime::Exact(t)]);
            assert_eq!(updated_at, t);
        }
        o => panic!("{o:?}"),
    }
    let ae = srv.seen()[0].header("accept-encoding").unwrap().replace(' ', "");
    assert_eq!(ae, "gzip");
    assert_eq!(
        srv.seen()[0].header("user-agent"),
        picket_provider_sdk::user_agent().to_str().ok()
    );
}

#[tokio::test]
async fn failed_checks() {
    let srv = TestServer::start(&[HOST], |s: &Seen| match s.path.as_str() {
        "/html" => Reply::ok("<html>login</html>").header("content-type", "text/html; charset=utf-8"),
        "/500" => Reply::status(500),
        "/404" => Reply::status(404),
        "/big" => Reply::ok(vec![b'a'; 2 << 20]),
        "/slow" => Reply {
            status: 200,
            headers: vec![],
            body: ReplyBody::Slow {
                chunk: bytes::Bytes::from_static(b"a\n"),
                count: 10,
                delay: Duration::from_secs(3),
            },
        },
        _ => Reply::ok("ok\n"),
    })
    .await;
    let d = Staging::new();
    let opts = Arc::new(TestClient::with_idle_timeout(&srv, Duration::from_millis(500)));
    for path in ["/html", "/500", "/404", "/big", "/slow"] {
        let cfg = json!({"url": format!("https://{HOST}{path}")});
        let r = check1(&Module, &ctx(opts.clone(), d.path(), None), &cfg, None).await;
        if path == "/404" {
            assert!(matches!(r, Err(CheckError::Missing)), "{path}: {r:?}");
        } else if path == "/big" {
            assert!(
                matches!(r, Err(CheckError::OverDownloadLimit(_))),
                "{path}: {r:?}"
            );
        } else {
            assert!(matches!(r, Err(CheckError::Failed(_))), "{path}: {r:?}");
        }
        assert_eq!(
            std::fs::read_dir(d.path()).unwrap().count(),
            0,
            "{path}: nothing staged is left behind"
        );
    }
}

#[tokio::test]
async fn redirects_are_bounded_https_only_and_drop_credentials() {
    let srv = TestServer::start(&[HOST, "mirror.example"], |s: &Seen| match s.path.as_str() {
        "/moved" => Reply::status(302).header("location", "https://mirror.example/list.txt"),
        "/loop" => Reply::status(302).header("location", "/loop"),
        "/plain" => Reply::status(301).header("location", "http://mirror.example/list.txt"),
        "/userinfo" => Reply::status(302).header("location", "https://u:pw@mirror.example/list.txt"),
        "/relative" => Reply::status(302).header("location", "/list.txt"),
        _ => Reply::ok("||r.example^\n"),
    })
    .await;
    let d = Staging::new();
    let cfg = json!({"url": format!("https://{HOST}/moved"), "headers": {"X-Api-Key": "k-123456789", "Accept": "text/plain", "User-Agent": "feed-agent/1"}});
    let out = check1(&Module, &ctx(srv.client(), d.path(), None), &cfg, None)
        .await
        .unwrap();
    assert!(matches!(out, CheckOutcome::Changed { .. }));
    let seen = srv.seen();
    assert_eq!(
        seen[0].header("x-api-key"),
        Some("k-123456789"),
        "to the configured host"
    );
    assert_eq!(seen[1].host, "mirror.example");
    assert_eq!(seen[1].header("x-api-key"), None, "never across a redirect");
    assert_eq!(seen[1].header("accept"), Some("text/plain"), "plain headers stay");
    assert!(
        seen.iter().all(|s| s.all("user-agent") == ["feed-agent/1"]),
        "the configured User-Agent replaces the default"
    );

    let cfg = json!({"url": format!("https://{HOST}/loop")});
    let e = check1(&Module, &ctx(srv.client(), d.path(), None), &cfg, None)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("redirects"), "{e}");
    let cfg = json!({"url": format!("https://{HOST}/plain")});
    let e = check1(&Module, &ctx(srv.client(), d.path(), None), &cfg, None)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("HTTPS"), "{e}");

    // README §2 Secrets: no credential crosses a redirect, user info included. A Location's
    // user info is dropped (reqwest would send it as Basic auth), and a request URL with user
    // info isn't sent at all (a relative redirect would keep it on every hop).
    srv.clear();
    let cfg = json!({"url": format!("https://{HOST}/userinfo")});
    check1(&Module, &ctx(srv.client(), d.path(), None), &cfg, None)
        .await
        .unwrap();
    let seen = srv.seen();
    assert!(seen.iter().any(|s| s.host == "mirror.example"), "{seen:?}");
    assert!(
        seen.iter().all(|s| s.header("authorization").is_none()),
        "{seen:?}"
    );
    let http = srv.client();
    for url in [
        format!("https://u:pw@{HOST}/relative"),
        format!("https://u@{HOST}/relative"),
    ] {
        let e = http.send(Req::get(Url::parse(&url).unwrap())).await.unwrap_err();
        assert!(e.to_string().contains("user name or password"), "{url}: {e}");
    }
}

#[test]
fn config_checks() {
    let p = Module;
    // providers.md §3: one https URL, a query part of it; no fragment.
    for ok in [
        json!({"url": "https://a.example/x/"}),
        json!({"url": "https://a.example/list.txt"}),
        json!({"url": "https://a.example/?format=abp"}),
        json!({"url": "https://a.example/", "headers": {"Authorization": "Bearer ${secret:k}"}}),
    ] {
        assert!(p.normalize_config(&ok).is_ok(), "{ok}");
    }
    for bad in [
        json!({"url": "http://a.example/x"}),
        json!({"url": "https://a.example/x#part"}),
        json!({"url": "https://a.example/", "headers": {"Range": "x"}}),
        json!({"url": "https://a.example/", "date_line_regex": "("}),
        json!({"url": "https://a.example/", "extra": 1}),
        json!({"base_url": "https://a.example/x/"}),
    ] {
        assert!(p.normalize_config(&bad).is_err(), "{bad}");
    }
    // A header that no request can carry is refused with its name, never its value.
    for (name, value, want) in [
        (
            "X-Key",
            "line\nbreak",
            "the value of header x-key is not valid header text",
        ),
        (
            "Accept",
            "nul\0",
            "the value of header accept is not valid header text",
        ),
        ("X Key", "v", "\"X Key\" is not a header name"),
    ] {
        let cfg = json!({"url": "https://a.example/", "headers": {name: value}});
        let e = p.normalize_config(&cfg).unwrap_err();
        assert_eq!(e, format!("headers: {want}"));
    }
    // README §2 Secrets: no user info in a URL, written in clear or as a reference.
    for url in [
        "https://u:pw@a.example/x/",
        "https://u:${secret:pw}@a.example/x/",
        "https://u@a.example/x/",
    ] {
        let e = p.normalize_config(&json!({ "url": url })).unwrap_err();
        assert!(e.contains("use a header with a secret"), "{url}: {e}");
        let e = check_url(url).unwrap_err();
        assert!(e.contains("use a header with a secret"), "{url}: {e}");
    }
    // The location is the URL as providers are matched by it: scheme and host lowercase, no
    // default port or fragment, otherwise exact (the query too).
    assert_eq!(
        p.location(&json!({"url": "HTTPS://Lists.Example:443/A/b.txt?x=1#f"})),
        "https://lists.example/A/b.txt?x=1"
    );
    assert_eq!(
        url_key(&Url::parse("https://a.example:8443/x").unwrap()),
        "https://a.example:8443/x"
    );
    // One file, `response`; no file name is empty.
    assert!(p.check_file(&json!({}), FILE, false).is_ok());
    for bad in ["", " ", "./", "a.txt", "?x=1"] {
        let e = p.check_file(&json!({}), bad, false).unwrap_err();
        assert!(e.contains("\"response\""), "{bad}: {e}");
    }
    assert_eq!(p.fixed_file(), Some("response"));
    assert_eq!(p.default_files()[0].0, "response");
    assert_eq!(content_range_total("bytes 0-4095/123456"), Some(123456));
    assert_eq!(content_range_total("bytes 0-4095/*"), None);
    assert_eq!(content_range_total("junk"), None);
}

/// A provider is one URL: its one file is checked there; a `404` or `410` is `Missing`; any
/// other file name fails without a request.
#[tokio::test]
async fn one_file_per_provider_and_a_missing_url() {
    let srv = TestServer::start(&[HOST], |s: &Seen| match (s.path.as_str(), s.query.as_deref()) {
        ("/lists/a.txt", Some("v=2")) => Reply::ok("a.example\n").header("etag", "\"a1\""),
        ("/lists/gone.txt", _) => Reply::status(410),
        ("/lists/nope.txt", _) => Reply::status(404),
        _ => Reply::status(500),
    })
    .await;
    let d = Staging::new();
    let c = ctx(srv.client(), d.path(), None);
    let files = |names: &[&str]| -> Vec<FileCheck> {
        names
            .iter()
            .map(|f| FileCheck {
                file: f.to_string(),
                last: None,
            })
            .collect()
    };
    let cfg = json!({"url": format!("https://{HOST}/lists/a.txt?v=2")});
    let pc = Module
        .check(&c, &cfg, None, &files(&[FILE, "b.txt"]), &[])
        .await
        .unwrap();
    assert!(matches!(pc.files[0], (ref f, Ok(CheckOutcome::Changed { .. })) if f == FILE));
    assert!(matches!(&pc.files[1].1, Err(CheckError::Failed(e)) if e.to_string().contains("one file")));
    assert!(
        srv.seen()
            .iter()
            .all(|s| s.path == "/lists/a.txt" && s.query.as_deref() == Some("v=2")),
        "only the URL, query and all"
    );
    for gone in ["gone.txt", "nope.txt"] {
        let cfg = json!({"url": format!("https://{HOST}/lists/{gone}")});
        assert!(
            matches!(check1(&Module, &c, &cfg, None).await, Err(CheckError::Missing)),
            "{gone}"
        );
    }
}

// ---- Server cooldowns (issue #65) ----

#[test]
fn pause_scope_is_the_origin() {
    let m = Module;
    let scope = |u: &str| m.pause_scope(&json!({ "url": u }));
    assert_eq!(scope("https://lists.example/a.txt"), "http:https://lists.example");
    assert_eq!(
        scope("https://Lists.Example:443/b.txt?x=1"),
        scope("https://lists.example/a.txt"),
        "one origin, whatever the path, query, case or default port"
    );
    assert_ne!(
        scope("https://other.example/a.txt"),
        scope("https://lists.example/a.txt")
    );
    assert_ne!(
        scope("https://lists.example:8443/a.txt"),
        scope("https://lists.example/a.txt")
    );
    assert_eq!(m.pause_scope(&json!({})), "http");
}

/// A `429` or `503` with `Retry-After` is `RateLimited` until then (past an hour too), noted in
/// the context; without one it is an ordinary failure.
#[tokio::test]
async fn retry_after_is_a_cooldown() {
    let srv = TestServer::start(&[HOST], |s: &Seen| match s.path.as_str() {
        "/429" => Reply::status(429).header("retry-after", "7200"),
        "/503" => Reply::status(503).header("retry-after", "30"),
        "/bare429" => Reply::status(429),
        _ => Reply::ok("ok\n"),
    })
    .await;
    let d = Staging::new();
    for (path, secs) in [("/429", 7200), ("/503", 30)] {
        let cfg = json!({"url": format!("https://{HOST}{path}")});
        let c = ctx(srv.client(), d.path(), None);
        let t0 = Timestamp::now();
        match check1(&Module, &c, &cfg, None).await {
            Err(CheckError::RateLimited { until }) => {
                let s = (until - t0).as_secs();
                assert!((secs - 5..=secs + 5).contains(&s), "{path}: {s}");
                assert_eq!(c.take_cooldown(), Some(until), "{path}: noted");
            }
            o => panic!("{path}: {o:?}"),
        }
    }
    let cfg = json!({"url": format!("https://{HOST}/bare429")});
    let c = ctx(srv.client(), d.path(), None);
    assert!(matches!(
        check1(&Module, &c, &cfg, None).await,
        Err(CheckError::Failed(_))
    ));
    assert_eq!(c.take_cooldown(), None, "no cooldown without Retry-After");
}

/// While core holds the provider's scope paused (a sibling's cooldown that started during this
/// check), no request goes out.
#[tokio::test]
async fn no_request_while_the_scope_cools_down() {
    let srv = TestServer::start(&[HOST], |_| Reply::ok("ok\n")).await;
    let d = Staging::new();
    let cfg = json!({"url": format!("https://{HOST}/list.txt")});
    let gate = |held: Option<Timestamp>, paused: Arc<Mutex<Vec<Timestamp>>>| CooldownGate {
        held: Arc::new(move || held),
        pause: Arc::new(move |u| paused.lock().unwrap().push(u)),
    };
    let until = Timestamp::now() + jiff::SignedDuration::from_hours(3);
    let paused = Arc::new(Mutex::new(vec![]));
    let c = ctx(srv.client(), d.path(), None).with_cooldown_gate(gate(Some(until), paused.clone()));
    match check1(&Module, &c, &cfg, None).await {
        Err(CheckError::RateLimited { until: u }) => assert_eq!(u, until),
        o => panic!("{o:?}"),
    }
    assert!(srv.seen().is_empty(), "{:?}", srv.seen());
    // A pause already over holds nothing.
    let past = Timestamp::now() - jiff::SignedDuration::from_secs(1);
    let c = ctx(srv.client(), d.path(), None).with_cooldown_gate(gate(Some(past), paused.clone()));
    assert!(check1(&Module, &c, &cfg, None).await.is_ok());
    assert!(paused.lock().unwrap().is_empty(), "nothing noted");
}

/// A cooldown the server asks for pauses core's scope at once, before the check ends, so a
/// sibling's check already under way sends nothing more.
#[tokio::test]
async fn a_cooldown_pauses_the_scope_at_once() {
    let srv = TestServer::start(&[HOST], |_| Reply::status(503).header("retry-after", "4000")).await;
    let d = Staging::new();
    let cfg = json!({"url": format!("https://{HOST}/list.txt")});
    let paused = Arc::new(Mutex::new(Vec::<Timestamp>::new()));
    let p2 = paused.clone();
    let c = ctx(srv.client(), d.path(), None).with_cooldown_gate(CooldownGate {
        held: Arc::new(|| None),
        pause: Arc::new(move |u| p2.lock().unwrap().push(u)),
    });
    let Err(CheckError::RateLimited { until }) = check1(&Module, &c, &cfg, None).await else {
        panic!("rate limited")
    };
    assert_eq!(*paused.lock().unwrap(), vec![until]);
}

/// A probe answered `429` after its download keeps the download, sends no further probe, leaves
/// `method` unset and notes the cooldown; the next check probes again and finds the same body
/// unchanged.
#[tokio::test]
async fn a_probe_cut_short_by_a_cooldown_probes_again() {
    let limited = Arc::new(Mutex::new(true));
    let l2 = limited.clone();
    let srv = TestServer::start(&[HOST], move |s: &Seen| {
        if s.header("if-none-match").is_some() {
            if *l2.lock().unwrap() {
                return Reply::status(429).header("retry-after", "600");
            }
            return Reply::status(304);
        }
        Reply::ok("||a.example^\n").header("etag", "\"v1\"")
    })
    .await;
    let d = Staging::new();
    let cfg = json!({"url": format!("https://{HOST}/list.txt")});
    let c = ctx(srv.client(), d.path(), None);
    let out = check1(&Module, &c, &cfg, None).await.unwrap();
    let last = last_of(&out);
    assert!(last.state.get("method").is_none(), "{}", last.state);
    assert_eq!(
        srv.seen().len(),
        2,
        "the GET and the conditional probe, no Range probe"
    );
    let noted = c.take_cooldown().expect("the cooldown is noted");
    assert!(noted > Timestamp::now() + jiff::SignedDuration::from_mins(9));
    drop(out);

    *limited.lock().unwrap() = false;
    srv.clear();
    let c = ctx(srv.client(), d.path(), None);
    match check1(&Module, &c, &cfg, Some(&last)).await.unwrap() {
        CheckOutcome::Unchanged { state: Some(st), .. } => assert_eq!(st["method"], "conditional"),
        o => panic!("{o:?}"),
    }
    assert_eq!(srv.seen().len(), 2, "probed again");
}

/// The `range` rung's full GET after a differing head is behind the cooldown too: a `503` with
/// `Retry-After` is `RateLimited`, and once noted no later request of the check goes out.
#[tokio::test]
async fn the_range_fallback_honours_a_cooldown() {
    let srv = TestServer::start(&[HOST], |s: &Seen| {
        if s.header("range").is_some() {
            let text = "! Last modified: 2026-11-21T10:00:00Z\n||b.example^\n";
            let mut r = Reply::ok(text).header(
                "content-range",
                &format!("bytes 0-{}/{}", text.len() - 1, text.len()),
            );
            r.status = 206;
            return r;
        }
        Reply::status(503).header("retry-after", "5400")
    })
    .await;
    let d = Staging::new();
    let cfg = json!({"url": format!("https://{HOST}/list.txt")});
    let last = LastRun {
        updated_at: Timestamp::now(),
        version: "v0".into(),
        state: json!({"method": "range", "size": 1, "head_sha256": "00", "last_full": picket_provider_sdk::time::format_micros(&Timestamp::now())}),
    };
    let c = ctx(srv.client(), d.path(), None);
    let t0 = Timestamp::now();
    match check1(&Module, &c, &cfg, Some(&last)).await {
        Err(CheckError::RateLimited { until }) => {
            let s = (until - t0).as_secs();
            assert!((5395..=5405).contains(&s), "an hour and a half, kept whole: {s}");
        }
        o => panic!("{o:?}"),
    }
    let seen = srv.seen();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(seen[0].header("range").is_some() && seen[1].header("range").is_none());
    // The same context asks nothing more.
    srv.clear();
    assert!(matches!(
        check1(&Module, &c, &cfg, Some(&last)).await,
        Err(CheckError::RateLimited { .. })
    ));
    assert!(srv.seen().is_empty());
}

#[tokio::test]
async fn archive_checks_share_one_get_and_compare_each_selected_file() {
    use picket_provider_sdk::testkit::{gzip, tar};
    let first = tar(&[(b"a", 0, b"A"), (b"b", 0, b"B")]);
    let compressed = gzip(&first);
    let cost = u64::try_from(compressed.len()).unwrap();
    let remote = Arc::new(Mutex::new((compressed, Some("\"v1\""))));
    let srv = TestServer::start(&[HOST], {
        let remote = remote.clone();
        move |req| {
            let (body, etag) = remote.lock().unwrap().clone();
            if let Some(etag) = etag {
                if req.header("if-none-match") == Some(etag) {
                    return Reply::status(304);
                }
                return Reply::ok(body).header("etag", etag).gzip();
            }
            Reply::ok(body)
        }
    })
    .await;
    let dir = Staging::new();
    let ctx = ctx(srv.client(), dir.path(), None);
    let cfg = json!({"url":format!("https://{HOST}/data")});
    let mut feeds: Vec<_> = ["a", "b"]
        .into_iter()
        .map(|s| FileCheck {
            file: s.into(),
            last: None,
        })
        .collect();
    let out = Module.check(&ctx, &cfg, None, &feeds, &[]).await.unwrap();
    assert_eq!(out.listing.unwrap().files, ["a", "b"]);
    assert_eq!(
        out.files
            .iter()
            .map(|(_, r)| match r {
                Ok(CheckOutcome::Changed { bytes, .. }) => *bytes,
                _ => panic!("expected member"),
            })
            .sum::<u64>(),
        cost
    );
    for (f, (_, r)) in feeds.iter_mut().zip(out.files) {
        f.last = Some(last_of(&r.unwrap()));
    }
    let state = out.state;
    assert_eq!(srv.seen().len(), 1);
    srv.clear();
    let out = Module.check(&ctx, &cfg, Some(&state), &feeds, &[]).await.unwrap();
    assert!(out.files.iter().all(|(_, r)| matches!(
        r,
        Ok(CheckOutcome::Unchanged {
            method: "conditional",
            ..
        })
    )));
    assert_eq!(srv.seen().len(), 1);
    assert_eq!(srv.seen()[0].header("if-none-match"), Some("\"v1\""));
    srv.clear();
    *remote.lock().unwrap() = (tar(&[(b"a", 0, b"A"), (b"c", 0, b"NEW")]), None);
    feeds.push(FileCheck {
        file: "c".into(),
        last: None,
    });
    let out = Module.check(&ctx, &cfg, Some(&state), &feeds, &[]).await.unwrap();
    assert_eq!(out.listing.unwrap().files, ["a", "c"]);
    assert!(matches!(out.files[0].1, Ok(CheckOutcome::Unchanged { .. })));
    assert!(matches!(out.files[1].1, Err(CheckError::Missing)));
    assert!(matches!(out.files[2].1, Ok(CheckOutcome::Changed { .. })));
    assert_eq!(srv.seen().len(), 1);
    assert!(srv.seen()[0].header("if-none-match").is_none());
    drop(out.files);
    srv.clear();
    let confirmed = Module
        .check(&ctx, &cfg, Some(&out.state), &feeds, &[])
        .await
        .unwrap();
    assert!(srv.seen()[0].header("range").is_none() && srv.seen()[0].header("if-none-match").is_none());
    assert_eq!(srv.seen().len(), 1);
    drop(confirmed);
    // A later invalid member invalidates the earlier valid member and its staging.
    *remote.lock().unwrap() = (tar(&[(b"a", 0, b"partial"), (b"../bad", 0, b"x")]), None);
    let err = Module
        .check(&ctx, &cfg, Some(&out.state), &feeds, &[])
        .await
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        r#"unsafe archive member path: "../bad" has a .. segment"#
    );
    assert_eq!(
        super::archive::ArchiveRefusal::of_error(&err.to_string()),
        Some(super::archive::ArchiveRefusal::UnsafePath)
    );
    drop(ctx);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[tokio::test]
async fn cancelling_a_pending_archive_download_releases_staging() {
    use tokio_util::sync::CancellationToken;
    let started = CancellationToken::new();
    let unblock = CancellationToken::new();
    let srv = TestServer::start(&[HOST], {
        let started = started.clone();
        let release = unblock.clone();
        move |_| {
            started.cancel();
            let mut reply = Reply::status(200);
            reply.body = ReplyBody::Gated {
                chunk: bytes::Bytes::new(),
                release: release.clone(),
            };
            reply
        }
    })
    .await;
    let dir = Staging::new();
    let ctx = ctx(srv.client(), dir.path(), None);
    let cancel = ctx.cancel.clone();
    let task = tokio::spawn(async move {
        let cfg = json!({"url":format!("https://{HOST}/data"),"archive":"tar"});
        Module.check(&ctx, &cfg, None, &[], &[]).await
    });
    started.cancelled().await;
    cancel.cancel();
    assert!(task.await.unwrap().is_err());
    unblock.cancel();
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[tokio::test]
async fn a_validator_confirms_removed_members_until_the_archive_changes() {
    let data = picket_provider_sdk::testkit::tar(&[(b"a", 0, b"one")]);
    let server = TestServer::start(&[HOST], move |r| {
        if r.header("if-none-match") == Some("\"v1\"") {
            Reply::status(304)
        } else {
            Reply::ok(data.clone()).header("etag", "\"v1\"")
        }
    })
    .await;
    let dir = Staging::new();
    let ctx = ctx(server.client(), dir.path(), None);
    let cfg = json!({"url":format!("https://{HOST}/data"),"archive":"tar"});
    let feeds = [FileCheck {
        file: "removed".into(),
        last: None,
    }];
    let original = Module.check(&ctx, &cfg, None, &feeds, &[]).await.unwrap();
    assert!(matches!(original.files[0].1, Err(CheckError::Missing)));
    server.clear();
    let confirmed = Module
        .check(&ctx, &cfg, Some(&original.state), &feeds, &[])
        .await
        .unwrap();
    assert!(matches!(confirmed.files[0].1, Err(CheckError::Missing)));
    assert!(confirmed.listing.is_none());
    assert_eq!(server.seen().len(), 1);
    assert_eq!(server.seen()[0].header("if-none-match"), Some("\"v1\""));
}

#[tokio::test]
async fn an_auto_source_returning_to_one_file_replaces_the_old_archive_listing() {
    use picket_provider_sdk::testkit::{gzip, tar};
    let original = tar(&[(b"old", 0, b"old data")]);
    let wire = Arc::new(Mutex::new(original.clone()));
    let server = TestServer::start(&[HOST], {
        let wire = wire.clone();
        move |_| Reply::ok(wire.lock().unwrap().clone())
    })
    .await;
    let dir = Staging::new();
    let ctx = ctx(server.client(), dir.path(), None);
    let cfg = json!({"url":format!("https://{HOST}/data")});
    let feeds: Vec<_> = ["old", FILE]
        .into_iter()
        .map(|file| FileCheck {
            file: file.into(),
            last: None,
        })
        .collect();
    for singleton in [gzip(b"new data"), b"new data".to_vec()] {
        *wire.lock().unwrap() = original.clone();
        let tar = Module.check(&ctx, &cfg, None, &feeds, &[]).await.unwrap();
        assert!(Module.retain_listing(&tar.state));
        assert_eq!(tar.listing.unwrap().files, ["old"]);
        *wire.lock().unwrap() = singleton;
        let fixed = Module
            .check(&ctx, &cfg, Some(&tar.state), &feeds, &[])
            .await
            .unwrap();
        assert_eq!(fixed.listing.unwrap().files, [FILE]);
        assert!(!Module.retain_listing(&fixed.state));
        let again = Module
            .check(&ctx, &cfg, Some(&fixed.state), &feeds, &[])
            .await
            .unwrap();
        assert!(again.listing.is_none());
        assert!(matches!(again.files[0].1, Err(CheckError::Missing)));
        assert!(matches!(fixed.files[0].1, Err(CheckError::Missing)));
        assert!(matches!(fixed.files[1].1, Ok(CheckOutcome::Changed { .. })));
    }
}

#[tokio::test]
async fn archive_validators_belong_to_the_final_redirect_target() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let moved = Arc::new(AtomicBool::new(false));
    let srv = TestServer::start(&[HOST], {
        let moved = moved.clone();
        move |s| match s.path.as_str() {
            "/entry" => {
                Reply::status(302).header("location", if moved.load(Ordering::SeqCst) { "/b" } else { "/a" })
            }
            _ if s.header("if-none-match").is_some() => Reply::status(304),
            path => Reply::ok(picket_provider_sdk::testkit::tar(&[(
                &path.as_bytes()[1..],
                0,
                b"file",
            )]))
            .header("etag", "\"shared\""),
        }
    })
    .await;
    let dir = Staging::new();
    let c = ctx(srv.client(), dir.path(), None);
    let cfg = json!({"url":format!("https://{HOST}/entry")});
    let first = Module.check(&c, &cfg, None, &[], &[]).await.unwrap();
    assert_eq!(first.listing.unwrap().files, ["a"]);
    moved.store(true, Ordering::SeqCst);
    let next = Module
        .check(&c, &cfg, Some(&first.state), &[], &[])
        .await
        .unwrap();
    assert_eq!(next.listing.unwrap().files, ["b"]);
    let seen = srv.seen();
    assert!(seen.last().unwrap().header("if-none-match").is_none());
}

#[tokio::test]
async fn member_identity_uses_the_plain_body_digest_and_charges_the_archive() {
    let body = picket_provider_sdk::testkit::tar(&[(b"response", 0, b"new"), (b"other", 0, &[b'x'; 8192])]);
    let cost = u64::try_from(body.len()).unwrap();
    let srv = TestServer::start(&[HOST], move |_| Reply::ok(body.clone())).await;
    let dir = Staging::new();
    let c = ctx(srv.client(), dir.path(), None);
    let cfg = json!({"url":format!("https://{HOST}/data")});
    for (previous, changed) in [(b"old", true), (b"new", false)] {
        let last = LastRun {
            updated_at: c.now,
            version: hex::encode(sha2::Sha256::digest(b"new")),
            state: json!({"sha256":hex::encode(sha2::Sha256::digest(previous))}),
        };
        let files = [FileCheck {
            file: FILE.into(),
            last: Some(last),
        }];
        let result = Module.check(&c, &cfg, None, &files, &[]).await.unwrap();
        match &result.files[0].1 {
            Ok(CheckOutcome::Changed { bytes, file, .. }) => {
                assert!(changed);
                assert_eq!((*bytes, file.size()), (cost, 3));
            }
            Ok(CheckOutcome::Unchanged { bytes, .. }) => {
                assert!(!changed);
                assert_eq!(*bytes, cost);
            }
            other => panic!("{other:?}"),
        }
    }
}

#[tokio::test]
async fn cancellation_during_either_probe_leaves_the_method_open() {
    for conditional in [true, false] {
        let cancel = tokio_util::sync::CancellationToken::new();
        let srv = TestServer::start(&[HOST], {
            let cancel = cancel.clone();
            move |s| {
                if s.header(if conditional { "if-none-match" } else { "range" })
                    .is_some()
                {
                    cancel.cancel();
                }
                let reply = Reply::ok("list");
                if conditional {
                    reply.header("etag", "\"v1\"")
                } else {
                    reply
                }
            }
        })
        .await;
        let dir = Staging::new();
        let mut c = ctx(srv.client(), dir.path(), None);
        c.cancel = cancel;
        let cfg = json!({"url":format!("https://{HOST}/data")});
        let outcome = check1(&Module, &c, &cfg, None).await.unwrap();
        assert!(last_of(&outcome).state.get("method").is_none());
        assert_eq!(srv.seen().len(), 2);
    }
}

#[test]
fn a_date_line_regex_is_bounded() {
    assert!(compile_regex(Some(&"a".repeat(MAX_REGEX))).unwrap().is_some());
    assert!(compile_regex(Some(&"a".repeat(MAX_REGEX + 1))).is_err());
    // Short, but large once compiled.
    assert!(compile_regex(Some(r"\w{20}")).is_err());
    assert!(compile_regex(Some(r"Updated: (\d{4}-\d{2}-\d{2})")).is_ok());
    assert!(compile_regex(Some("(")).is_err());
}

/// A 304 counts only from the redirect target that gave the validators, whichever part of its
/// address changed. The same target stays one cheap 304.
#[tokio::test]
async fn plain_validators_belong_to_the_final_redirect_target() {
    const MIRROR: &str = "mirror.example";
    for (from, to) in [
        (format!("https://{HOST}/a"), format!("https://{HOST}/b")),
        (
            format!("https://{HOST}/a?list=1"),
            format!("https://{HOST}/a?list=2"),
        ),
        (format!("https://{HOST}/a"), format!("https://{MIRROR}/a")),
    ] {
        for validator in ["etag", "last-modified"] {
            let target = Arc::new(Mutex::new(from.clone()));
            let srv = TestServer::start(&[HOST, MIRROR], {
                let (target, from) = (target.clone(), from.clone());
                move |s| {
                    if s.path == "/entry" {
                        return Reply::status(302).header("location", &target.lock().unwrap());
                    }
                    if s.header("if-none-match").is_some() || s.header("if-modified-since").is_some() {
                        return Reply::status(304);
                    }
                    let body = if *target.lock().unwrap() == from {
                        "||a.example^\n"
                    } else {
                        "||b.example^\n"
                    };
                    let value = if validator == "etag" {
                        "\"shared\""
                    } else {
                        "Wed, 01 Oct 2025 00:00:00 GMT"
                    };
                    Reply::ok(body).header(validator, value)
                }
            })
            .await;
            let dir = Staging::new();
            let c = ctx(srv.client(), dir.path(), None);
            let cfg = json!({"url": format!("https://{HOST}/entry")});
            let last = last_of(&check1(&Module, &c, &cfg, None).await.unwrap());
            assert_eq!(method_of(&last), "conditional");

            srv.clear();
            let same = check1(&Module, &c, &cfg, Some(&last)).await.unwrap();
            assert!(
                matches!(
                    same,
                    CheckOutcome::Unchanged {
                        method: "conditional",
                        state: None,
                        ..
                    }
                ),
                "{same:?}"
            );
            assert_eq!(srv.seen().len(), 2, "the redirect and its 304");

            *target.lock().unwrap() = to.clone();
            let out = check1(&Module, &c, &cfg, Some(&last)).await.unwrap();
            let moved = last_of(&out);
            assert_ne!(moved.state["sha256"], last.state["sha256"], "{from} to {to}");
            let seen = srv.seen();
            let full = seen.last().unwrap();
            assert!(full.header("if-none-match").is_none() && full.header("if-modified-since").is_none());

            srv.clear();
            let again = check1(&Module, &c, &cfg, Some(&moved)).await.unwrap();
            assert!(
                matches!(
                    again,
                    CheckOutcome::Unchanged {
                        method: "conditional",
                        ..
                    }
                ),
                "{again:?}"
            );
            assert_eq!(srv.seen().len(), 2, "the new target is kept");
        }
    }
}

/// The same body at a new target is unchanged, and the new target is kept for the next check.
#[tokio::test]
async fn an_unchanged_body_at_a_new_target_keeps_the_target() {
    let target = Arc::new(Mutex::new("/a"));
    let srv = TestServer::start(&[HOST], {
        let target = target.clone();
        move |s| {
            if s.path == "/entry" {
                return Reply::status(302).header("location", *target.lock().unwrap());
            }
            if s.header("if-none-match").is_some() {
                return Reply::status(304);
            }
            Reply::ok("||a.example^\n").header("etag", "\"v1\"")
        }
    })
    .await;
    let dir = Staging::new();
    let c = ctx(srv.client(), dir.path(), None);
    let cfg = json!({"url": format!("https://{HOST}/entry")});
    let mut last = last_of(&check1(&Module, &c, &cfg, None).await.unwrap());
    *target.lock().unwrap() = "/b";
    match check1(&Module, &c, &cfg, Some(&last)).await.unwrap() {
        CheckOutcome::Unchanged {
            state: Some(state),
            method: "full",
            ..
        } => {
            assert_ne!(state["target_hash"], last.state["target_hash"]);
            assert_eq!(state["method"], "conditional");
            last.state = state;
        }
        o => panic!("{o:?}"),
    }
    srv.clear();
    let again = check1(&Module, &c, &cfg, Some(&last)).await.unwrap();
    assert!(
        matches!(
            again,
            CheckOutcome::Unchanged {
                method: "conditional",
                ..
            }
        ),
        "{again:?}"
    );
    assert_eq!(srv.seen().len(), 2);
}

/// A server that never finishes the start of the file, which a range check reads, doesn't hold up a
/// cancelled check.
#[tokio::test]
async fn a_stalled_range_ends_when_the_check_is_cancelled() {
    let srv = TestServer::start(&[HOST], |s| {
        let mut reply = Reply::ok("a.example\n");
        if s.header("range").is_some() {
            reply.status = 206;
            reply = reply.header("content-range", "bytes 0-9/10");
            reply.body = ReplyBody::Gated {
                chunk: Default::default(),
                release: Default::default(),
            };
        }
        reply
    })
    .await;
    let d = Staging::new();
    let cfg = json!({"url": format!("https://{HOST}/list.txt")});
    let mut ctx = ctx(srv.client(), d.path(), None);
    // The probe leaves that body unread.
    let first = last_of(&check1(&Module, &ctx, &cfg, None).await.unwrap());
    assert_eq!(method_of(&first), "range");
    cancel_while_reading(&mut ctx, |resp| resp.status == 206);
    let out = check1(&Module, &ctx, &cfg, Some(&first)).await;
    assert!(
        matches!(&out, Err(CheckError::Failed(e)) if matches!(e.downcast_ref(), Some(HttpError::Cancelled))),
        "{out:?}"
    );
}

/// An archive has its own limit, and the setting for lists applies to the lists in it and to an answer that
/// is one, whether or not the server gives the size.
#[tokio::test]
async fn an_archive_and_a_list_have_limits_of_their_own() {
    let small: &[u8] = b"a.example\n";
    // Twice the limit of a list (1 MiB), which a list may not be and an archive may.
    let large = vec![b'a'; 2 << 20];
    let tar = |member: &[u8]| {
        picket_provider_sdk::testkit::tar(&[(b"list", b'0', member), (b"other", b'0', &vec![b'x'; 2 << 20])])
    };
    let bodies = [
        ("list", large.clone()),
        ("tar", tar(small)),
        ("large", tar(&large)),
    ];
    let srv = TestServer::start(&[HOST], move |s: &Seen| {
        if s.path == "/slow" {
            // The rest would take minutes.
            return Reply {
                status: 200,
                headers: vec![("content-length".into(), (2 << 20).to_string())],
                body: ReplyBody::Slow {
                    chunk: vec![b'a'; 4096].into(),
                    count: 512,
                    delay: Duration::from_secs(1),
                },
            };
        }
        let (name, sized) = s.path[1..].split_once('/').unwrap();
        let body = bodies.iter().find(|(n, _)| *n == name).unwrap().1.clone();
        let reply = Reply::ok(body);
        if sized == "sized" { reply } else { reply.gzip() }
    })
    .await;
    let dir = Staging::new();
    let check = async |archive: &str, path: String, limit: u64| {
        let cfg = json!({"url": format!("https://{HOST}/{path}"), "archive": archive, "archive_limits": {"compressed_bytes": limit}});
        let file = if path.starts_with("list") || path == "slow" {
            FILE
        } else {
            "list"
        };
        let feeds = [FileCheck {
            file: file.into(),
            last: None,
        }];
        let ctx = ctx(srv.client(), dir.path(), None);
        let checked = Module.check(&ctx, &cfg, None, &feeds, &[]).await;
        match checked.and_then(|mut check| check.files.remove(0).1) {
            Ok(CheckOutcome::Changed { file, .. }) => format!("{} bytes", file.size()),
            Ok(other) => panic!("{archive} {path}: {other:?}"),
            Err(CheckError::OverDownloadLimit(over)) => format!("over the {} MiB of a list", over.0 >> 20),
            Err(e) => e.to_string(),
        }
    };
    let over_list = "over the 1 MiB of a list";
    let over_archive = "archive over its compressed size limit: more than 1048576 bytes";
    for size in ["sized", "unsized"] {
        for (archive, body, limit, want) in [
            ("auto", "tar", 4 << 20, "10 bytes"),
            ("auto", "tar", 1 << 20, over_archive),
            ("tar", "tar", 4 << 20, "10 bytes"),
            ("tar", "tar", 1 << 20, over_archive),
            ("tar", "large", 8 << 20, over_list),
            ("gzip", "list", 1 << 20, over_archive),
            ("auto", "list", 4 << 20, over_list),
            ("none", "list", 4 << 20, over_list),
            ("none", "tar", 4 << 20, over_list),
        ] {
            let got = check(archive, format!("{body}/{size}"), limit).await;
            assert_eq!(got, want, "{archive} {body} {size}");
        }
    }
    for archive in ["auto", "none"] {
        assert_eq!(check(archive, "slow".into(), 4 << 20).await, over_list);
    }
    assert_eq!(dir.files(), 0);
}
