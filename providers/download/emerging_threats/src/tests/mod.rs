//! `emerging_threats` download module tests against a local HTTPS server.

use std::path::Path;
use std::sync::{Arc, Mutex};

use jiff::Timestamp;
use serde_json::json;

use picket_provider_sdk::download::HttpError;
use picket_provider_sdk::download::archive::ArchiveRefusal;
use picket_provider_sdk::download::{
    ChangeTime, CheckError, CheckOutcome, Ctx, DownloadModule, FeedFormat, FileCheck, HttpClient, LastRun,
};
use picket_provider_sdk::testkit::{Reply, ReplyBody, Staging, TestServer, cancel_while_reading, gzip, tar};

use super::*;

const HOST: &str = "rules.emergingthreats.net";

fn ctx(http: Arc<dyn HttpClient>, dir: &Path, now: Timestamp, last_ok: Option<Timestamp>) -> Ctx {
    Ctx::new(http, "emerging-threats", dir, 16 << 20, Default::default()).with_now(now, last_ok)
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
        CheckOutcome::Unchanged { .. } => panic!("expected Changed outcome"),
    }
}

fn archive_with(entries: &[(&[u8], &[u8])]) -> (Vec<u8>, String) {
    let tar_entries: Vec<(&[u8], u8, &[u8])> = entries.iter().map(|(n, b)| (*n, b'0', *b)).collect();
    let gz = gzip(&tar(&tar_entries));
    let digest = md5::hex_digest(&gz);
    (gz, digest)
}

#[test]
fn validates_config_and_helpers() {
    assert_eq!(Module.id(), "emerging_threats");
    assert!(Module.lists_files());
    assert_eq!(Module.fixed_file(), None);
    assert_eq!(Module.formats(), &[FeedFormat::Suricata, FeedFormat::Plain]);
    assert_eq!(Module.default_feed(), json!({"format": "suricata"}));

    assert!(Module.normalize_config(&json!({})).is_ok());
    assert_eq!(
        Module
            .normalize_config(&json!({"suricata_version": " 8.0.7 "}))
            .unwrap()
            .config["suricata_version"],
        "8.0.7"
    );
    for bad in ["", "8", "8.0.7.1.2", "../7.0.3", "8.0-beta", "8..7", "8.0.7/x"] {
        assert!(
            Module
                .normalize_config(&json!({"suricata_version": bad}))
                .is_err(),
            "{bad:?}"
        );
    }
    assert!(
        Module
            .normalize_config(&json!({"base_url": "https://mirror.example/et"}))
            .is_ok()
    );
    for bad_url in [
        "http://mirror.example",
        "https://mirror.example/et?a=1",
        "https://mirror.example/et#frag",
        "https://user:pass@mirror.example",
    ] {
        assert!(
            Module.normalize_config(&json!({"base_url": bad_url})).is_err(),
            "{bad_url:?}"
        );
    }

    assert_eq!(
        Module.location(&json!({"suricata_version": "8.0.7"})),
        "https://rules.emergingthreats.net/open/suricata-8.0.7/emerging.rules.tar.gz"
    );
    assert_eq!(
        Module.location(&json!({
            "suricata_version": "8.0.7",
            "base_url": "https://RULES.EMERGINGTHREATS.NET:443/"
        })),
        Module.location(&json!({}))
    );
    assert_ne!(
        Module.location(&json!({"suricata_version": "7.0.3"})),
        Module.location(&json!({"suricata_version": "8.0.7"}))
    );

    assert!(
        Module
            .check_file(&json!({}), "rules/emerging-malware.rules", true)
            .is_ok()
    );
    assert!(Module.check_file(&json!({}), "rules/*.rules", true).is_ok());
    assert!(Module.check_file(&json!({}), "../escape.rules", true).is_err());

    assert_eq!(parse_version("11360\n").unwrap(), "11360");
    assert!(parse_version("").is_err());
    assert!(parse_version("<html>error</html>").is_err());
    assert_eq!(
        parse_md5("9F51FF4E038E0F7D7E4C5BB12EC04203  emerging.rules.tar.gz\n").unwrap(),
        "9f51ff4e038e0f7d7e4c5bb12ec04203"
    );
    assert!(parse_md5("not-an-md5").is_err());
}

#[tokio::test]
async fn version_polling_md5_verification_and_incremental_updates() {
    #[derive(Clone)]
    struct Remote {
        version: String,
        version_etag: String,
        archive: Vec<u8>,
        md5: String,
        last_modified: String,
    }

    let (arch1, md5_1) = archive_with(&[
        (
            b"rules/emerging-malware.rules",
            b"alert dns any any -> any any (sid:1;)\n",
        ),
        (b"rules/compromised-ips.txt", b"198.51.100.1\n"),
        (
            b"rules/emerging-info.rules",
            b"alert dns any any -> any any (sid:2;)\n",
        ),
    ]);
    let lm1 = "Fri, 18 Dec 2026 22:14:35 GMT".to_string();
    let remote = Arc::new(Mutex::new(Remote {
        version: "11360".into(),
        version_etag: "\"v-11360\"".into(),
        archive: arch1.clone(),
        md5: md5_1,
        last_modified: lm1.clone(),
    }));
    let srv = TestServer::start(&[HOST], {
        let remote = remote.clone();
        move |req| {
            let r = remote.lock().unwrap().clone();
            match req.path.as_str() {
                "/open/suricata-8.0.7/version.txt" => {
                    if req.header("if-none-match") == Some(r.version_etag.as_str()) {
                        return Reply::status(304);
                    }
                    Reply::ok(format!("{}\n", r.version))
                        .header("etag", &r.version_etag)
                        .header("last-modified", &r.last_modified)
                }
                "/open/suricata-8.0.7/emerging.rules.tar.gz" => {
                    Reply::ok(r.archive).header("last-modified", &r.last_modified)
                }
                "/open/suricata-8.0.7/emerging.rules.tar.gz.md5" => Reply::ok(format!("{}\n", r.md5)),
                _ => Reply::status(404),
            }
        }
    })
    .await;

    let now: Timestamp = "2026-12-19T08:00:00Z".parse().unwrap();
    let dir = Staging::new();
    let c = ctx(srv.client(), dir.path(), now, None);
    let cfg = json!({});

    // 1. Initial check: downloads version.txt, emerging.rules.tar.gz, and .md5.
    let mut feeds = vec![
        FileCheck {
            file: "rules/emerging-malware.rules".into(),
            last: None,
        },
        FileCheck {
            file: "rules/compromised-ips.txt".into(),
            last: None,
        },
    ];
    let first = Module.check(&c, &cfg, None, &feeds, &[]).await.unwrap();
    assert_eq!(
        first.listing.unwrap().files,
        [
            "rules/emerging-malware.rules",
            "rules/compromised-ips.txt",
            "rules/emerging-info.rules"
        ]
    );
    assert_eq!(srv.seen().len(), 3);
    let expected_ua = picket_provider_sdk::user_agent();
    assert!(
        srv.seen()
            .iter()
            .all(|req| req.header("user-agent") == expected_ua.to_str().ok()),
        "ET Open requests should send Picket's default Chrome User-Agent"
    );
    for (f, (_, res)) in feeds.iter_mut().zip(&first.files) {
        let out = res.as_ref().unwrap();
        match out {
            CheckOutcome::Changed { change_times, .. } => {
                assert!(matches!(change_times.as_slice(), [ChangeTime::Exact(_)]));
            }
            _ => panic!("expected Changed"),
        }
        f.last = Some(last_of(out));
    }
    let state = first.state;
    drop(first.files);

    // 2. Unchanged via 304 on version.txt: only 1 request, tarball never touched.
    srv.clear();
    let second = Module.check(&c, &cfg, Some(&state), &feeds, &[]).await.unwrap();
    assert_eq!(srv.seen().len(), 1);
    assert_eq!(srv.seen()[0].path, "/open/suricata-8.0.7/version.txt");
    assert_eq!(srv.seen()[0].header("if-none-match"), Some("\"v-11360\""));
    assert!(second.listing.is_none());
    assert!(second.files.iter().all(|(_, r)| matches!(
        r,
        Ok(CheckOutcome::Unchanged {
            method: "conditional",
            ..
        })
    )));

    // 3. Unchanged via 200 on version.txt (new ETag, same version integer): still 1 request.
    remote.lock().unwrap().version_etag = "\"v-11360-repacked\"".into();
    srv.clear();
    let third = Module
        .check(&c, &cfg, Some(&second.state), &feeds, &[])
        .await
        .unwrap();
    assert_eq!(srv.seen().len(), 1);
    assert!(third.files.iter().all(|(_, r)| matches!(
        r,
        Ok(CheckOutcome::Unchanged {
            method: "version",
            ..
        })
    )));

    // 4. Adding a newly selected feed forces a tarball download even when version.txt is unchanged.
    feeds.push(FileCheck {
        file: "rules/emerging-info.rules".into(),
        last: None,
    });
    srv.clear();
    let fourth = Module
        .check(&c, &cfg, Some(&third.state), &feeds, &[])
        .await
        .unwrap();
    assert_eq!(srv.seen().len(), 3);
    assert!(matches!(fourth.files[0].1, Ok(CheckOutcome::Unchanged { .. })));
    assert!(matches!(fourth.files[1].1, Ok(CheckOutcome::Unchanged { .. })));
    assert!(matches!(fourth.files[2].1, Ok(CheckOutcome::Changed { .. })));
    feeds[2].last = Some(last_of(fourth.files[2].1.as_ref().unwrap()));
    let state = fourth.state;
    drop(fourth.files);

    // 5. Version increments: only modified member reports Changed; removed member reports Missing.
    let (arch2, md5_2) = archive_with(&[
        (
            b"rules/emerging-malware.rules",
            b"alert dns any any -> any any (sid:1; rev:2;)\n",
        ),
        (b"rules/compromised-ips.txt", b"198.51.100.1\n"),
    ]);
    {
        let mut r = remote.lock().unwrap();
        r.version = "11361".into();
        r.version_etag = "\"v-11361\"".into();
        r.archive = arch2;
        r.md5 = md5_2;
        r.last_modified = "Sat, 19 Dec 2026 07:00:00 GMT".into();
    }
    srv.clear();
    let fifth = Module.check(&c, &cfg, Some(&state), &feeds, &[]).await.unwrap();
    assert_eq!(srv.seen().len(), 3);
    assert!(matches!(fifth.files[0].1, Ok(CheckOutcome::Changed { .. })));
    assert!(matches!(fifth.files[1].1, Ok(CheckOutcome::Unchanged { .. })));
    assert!(matches!(fifth.files[2].1, Err(CheckError::Missing)));
    drop(fifth.files);
    assert_eq!(dir.files(), 0);
}

#[tokio::test]
async fn changing_suricata_version_ignores_previous_state() {
    let (arch8, md5_8) = archive_with(&[(
        b"rules/botcc.rules",
        b"alert ip any any -> 198.51.100.8 any (sid:1;)\n",
    )]);
    let (arch7, md5_7) = archive_with(&[(
        b"rules/botcc.rules",
        b"alert ip any any -> 198.51.100.7 any (sid:1;)\n",
    )]);
    let srv = TestServer::start(&[HOST], move |req| match req.path.as_str() {
        "/open/suricata-8.0.7/version.txt" | "/open/suricata-7.0.3/version.txt" => Reply::ok("11360\n"),
        "/open/suricata-8.0.7/emerging.rules.tar.gz" => Reply::ok(arch8.clone()),
        "/open/suricata-8.0.7/emerging.rules.tar.gz.md5" => Reply::ok(md5_8.clone()),
        "/open/suricata-7.0.3/emerging.rules.tar.gz" => Reply::ok(arch7.clone()),
        "/open/suricata-7.0.3/emerging.rules.tar.gz.md5" => Reply::ok(md5_7.clone()),
        _ => Reply::status(404),
    })
    .await;

    let now: Timestamp = "2026-12-19T08:00:00Z".parse().unwrap();
    let dir = Staging::new();
    let c = ctx(srv.client(), dir.path(), now, None);
    let mut feeds = [FileCheck {
        file: "rules/botcc.rules".into(),
        last: None,
    }];
    let r8 = Module
        .check(&c, &json!({"suricata_version": "8.0.7"}), None, &feeds, &[])
        .await
        .unwrap();
    feeds[0].last = Some(last_of(r8.files[0].1.as_ref().unwrap()));
    drop(r8.files);

    srv.clear();
    let r7 = Module
        .check(
            &c,
            &json!({"suricata_version": "7.0.3"}),
            Some(&r8.state),
            &feeds,
            &[],
        )
        .await
        .unwrap();
    assert_eq!(srv.seen().len(), 3);
    assert!(matches!(r7.files[0].1, Ok(CheckOutcome::Changed { .. })));
    drop(r7.files);
    assert_eq!(dir.files(), 0);
}

#[tokio::test]
async fn rejects_md5_mismatch_and_missing_md5_without_leaking_staging() {
    let (arch, _good_md5) = archive_with(&[(
        b"rules/botcc.rules",
        b"alert ip any any -> 198.51.100.2 any (sid:1;)\n",
    )]);
    let md5_reply = Arc::new(Mutex::new(Reply::ok("00000000000000000000000000000000\n")));
    let srv = TestServer::start(&[HOST], {
        let arch = arch.clone();
        let md5_reply = md5_reply.clone();
        move |req| match req.path.as_str() {
            "/open/suricata-8.0.7/version.txt" => Reply::ok("11360\n"),
            "/open/suricata-8.0.7/emerging.rules.tar.gz" => Reply::ok(arch.clone()),
            "/open/suricata-8.0.7/emerging.rules.tar.gz.md5" => md5_reply.lock().unwrap().clone(),
            _ => Reply::status(404),
        }
    })
    .await;

    let now: Timestamp = "2026-12-19T08:00:00Z".parse().unwrap();
    let dir = Staging::new();
    let c = ctx(srv.client(), dir.path(), now, None);
    let feeds = [FileCheck {
        file: "rules/botcc.rules".into(),
        last: None,
    }];

    let err = Module.check(&c, &json!({}), None, &feeds, &[]).await.unwrap_err();
    assert!(err.to_string().contains("MD5 mismatch"), "{err}");
    assert_eq!(dir.files(), 0);

    *md5_reply.lock().unwrap() = Reply::status(404);
    let err = Module.check(&c, &json!({}), None, &feeds, &[]).await.unwrap_err();
    assert!(err.to_string().contains("404"), "{err}");
    assert_eq!(dir.files(), 0);
}

#[tokio::test]
async fn falls_back_to_archive_conditional_get_when_version_txt_missing() {
    let (arch, digest) = archive_with(&[(
        b"rules/drop.rules",
        b"alert ip 198.51.100.0/24 any -> any any (sid:1;)\n",
    )]);
    let srv = TestServer::start(&[HOST], move |req| match req.path.as_str() {
        "/open/suricata-8.0.7/version.txt" => Reply::status(404),
        "/open/suricata-8.0.7/emerging.rules.tar.gz" => {
            if req.header("if-none-match") == Some("\"tar-1\"") {
                Reply::status(304)
            } else {
                Reply::ok(arch.clone()).header("etag", "\"tar-1\"")
            }
        }
        "/open/suricata-8.0.7/emerging.rules.tar.gz.md5" => Reply::ok(format!("{digest}\n")),
        _ => Reply::status(404),
    })
    .await;

    let now: Timestamp = "2026-12-19T08:00:00Z".parse().unwrap();
    let dir = Staging::new();
    let c = ctx(srv.client(), dir.path(), now, None);
    let mut feeds = [FileCheck {
        file: "rules/drop.rules".into(),
        last: None,
    }];
    let first = Module.check(&c, &json!({}), None, &feeds, &[]).await.unwrap();
    feeds[0].last = Some(last_of(first.files[0].1.as_ref().unwrap()));
    drop(first.files);

    srv.clear();
    let second = Module
        .check(&c, &json!({}), Some(&first.state), &feeds, &[])
        .await
        .unwrap();
    assert_eq!(srv.seen().len(), 2); // version.txt (404) + archive (304)
    assert!(matches!(
        second.files[0].1,
        Ok(CheckOutcome::Unchanged {
            method: "conditional",
            ..
        })
    ));
}

#[tokio::test]
async fn enforces_30_minute_default_cooldown_on_429_and_refuses_unsafe_archives() {
    let mode = Arc::new(Mutex::new("429"));
    let (bad_arch, bad_md5) = archive_with(&[(b"../escape.rules", b"bad")]);
    let srv = TestServer::start(&[HOST], {
        let mode = mode.clone();
        move |req| match (*mode.lock().unwrap(), req.path.as_str()) {
            ("429", _) => Reply::status(429),
            ("unsafe", "/open/suricata-8.0.7/version.txt") => Reply::ok("11360\n"),
            ("unsafe", "/open/suricata-8.0.7/emerging.rules.tar.gz") => Reply::ok(bad_arch.clone()),
            ("unsafe", "/open/suricata-8.0.7/emerging.rules.tar.gz.md5") => Reply::ok(bad_md5.clone()),
            _ => Reply::status(404),
        }
    })
    .await;

    let now: Timestamp = "2026-12-19T08:00:00Z".parse().unwrap();
    let dir = Staging::new();
    let c = ctx(srv.client(), dir.path(), now, None);

    let err = Module.check(&c, &json!({}), None, &[], &[]).await.unwrap_err();
    match err {
        CheckError::RateLimited { until } => {
            assert!(until >= now.checked_add(RATE_LIMIT_COOLDOWN).unwrap());
        }
        other => panic!("expected RateLimited, got {other:?}"),
    }
    // Subsequent call within cooldown makes no HTTP request.
    srv.clear();
    assert!(matches!(
        Module.check(&c, &json!({}), None, &[], &[]).await,
        Err(CheckError::RateLimited { .. })
    ));
    assert!(srv.seen().is_empty());

    // Unsafe archive member fails with UnsafePath and cleans up staging.
    *mode.lock().unwrap() = "unsafe";
    let c2 = ctx(srv.client(), dir.path(), now, None);
    let err = Module.check(&c2, &json!({}), None, &[], &[]).await.unwrap_err();
    assert_eq!(
        ArchiveRefusal::of_error(&err.to_string()),
        Some(ArchiveRefusal::UnsafePath),
        "{err}"
    );
    assert_eq!(dir.files(), 0);
}

#[tokio::test]
async fn does_not_latch_new_version_when_archive_md5_is_stale() {
    #[derive(Clone)]
    struct Remote {
        version: String,
        version_etag: String,
        archive: Vec<u8>,
        md5: String,
    }
    let (arch1, md5_1) = archive_with(&[(
        b"rules/botcc.rules",
        b"alert ip any any -> 198.51.100.1 any (sid:1;)\n",
    )]);
    let (arch2, md5_2) = archive_with(&[(
        b"rules/botcc.rules",
        b"alert ip any any -> 198.51.100.2 any (sid:1; rev:2;)\n",
    )]);
    let remote = Arc::new(Mutex::new(Remote {
        version: "11360".into(),
        version_etag: "\"v-11360\"".into(),
        archive: arch1,
        md5: md5_1,
    }));
    let srv = TestServer::start(&[HOST], {
        let remote = remote.clone();
        move |req| {
            let r = remote.lock().unwrap().clone();
            match req.path.as_str() {
                "/open/suricata-8.0.7/version.txt" => {
                    if req.header("if-none-match") == Some(r.version_etag.as_str()) {
                        return Reply::status(304);
                    }
                    Reply::ok(format!("{}\n", r.version)).header("etag", &r.version_etag)
                }
                "/open/suricata-8.0.7/emerging.rules.tar.gz" => Reply::ok(r.archive),
                "/open/suricata-8.0.7/emerging.rules.tar.gz.md5" => Reply::ok(format!("{}\n", r.md5)),
                _ => Reply::status(404),
            }
        }
    })
    .await;

    let now: Timestamp = "2026-12-19T08:00:00Z".parse().unwrap();
    let dir = Staging::new();
    let c = ctx(srv.client(), dir.path(), now, None);
    let mut feeds = [FileCheck {
        file: "rules/botcc.rules".into(),
        last: None,
    }];
    let r1 = Module.check(&c, &json!({}), None, &feeds, &[]).await.unwrap();
    feeds[0].last = Some(last_of(r1.files[0].1.as_ref().unwrap()));
    drop(r1.files);

    // CDN lag: version.txt advances to 11361 while archive + md5 are still 11360's bytes.
    {
        let mut r = remote.lock().unwrap();
        r.version = "11361".into();
        r.version_etag = "\"v-11361\"".into();
    }
    let r2 = Module
        .check(&c, &json!({}), Some(&r1.state), &feeds, &[])
        .await
        .unwrap();
    assert!(matches!(r2.files[0].1, Ok(CheckOutcome::Unchanged { .. })));
    assert_eq!(r2.state["ruleset_version"], "11360");
    drop(r2.files);

    // Once the new tarball propagates, the next check fetches it and records 11361.
    {
        let mut r = remote.lock().unwrap();
        r.archive = arch2;
        r.md5 = md5_2;
    }
    let r3 = Module
        .check(&c, &json!({}), Some(&r2.state), &feeds, &[])
        .await
        .unwrap();
    assert!(matches!(r3.files[0].1, Ok(CheckOutcome::Changed { .. })));
    assert_eq!(r3.state["ruleset_version"], "11361");
    drop(r3.files);
    assert_eq!(dir.files(), 0);
}

#[tokio::test]
async fn honours_retry_after_on_429_and_503_and_refuses_html_responses() {
    let mode = Arc::new(Mutex::new("429_ra"));
    let (arch, _digest) = archive_with(&[(
        b"rules/botcc.rules",
        b"alert ip any any -> 198.51.100.1 any (sid:1;)\n",
    )]);
    let srv = TestServer::start(&[HOST], {
        let mode = mode.clone();
        move |req| match (*mode.lock().unwrap(), req.path.as_str()) {
            ("429_ra", _) => Reply::status(429).header("retry-after", "120"),
            ("503_ra", _) => Reply::status(503).header("retry-after", "90"),
            ("html_ver", "/open/suricata-8.0.7/version.txt") => {
                Reply::ok("<html>captive</html>").header("content-type", "text/html; charset=utf-8")
            }
            ("html_arch", "/open/suricata-8.0.7/version.txt") => Reply::ok("11360\n"),
            ("html_arch", "/open/suricata-8.0.7/emerging.rules.tar.gz") => {
                Reply::ok("<html>error</html>").header("content-type", "text/html")
            }
            ("html_md5", "/open/suricata-8.0.7/version.txt") => Reply::ok("11360\n"),
            ("html_md5", "/open/suricata-8.0.7/emerging.rules.tar.gz") => Reply::ok(arch.clone()),
            ("html_md5", "/open/suricata-8.0.7/emerging.rules.tar.gz.md5") => {
                Reply::ok("<html>err</html>").header("content-type", "text/html")
            }
            _ => Reply::status(404),
        }
    })
    .await;

    let dir = Staging::new();

    for (m, secs) in [("429_ra", 120i64), ("503_ra", 90i64)] {
        *mode.lock().unwrap() = m;
        let before = Timestamp::now();
        let c = ctx(srv.client(), dir.path(), before, None);
        match Module.check(&c, &json!({}), None, &[], &[]).await.unwrap_err() {
            CheckError::RateLimited { until } => {
                let lo = before.checked_add(jiff::SignedDuration::from_secs(secs)).unwrap();
                let hi = Timestamp::now()
                    .checked_add(jiff::SignedDuration::from_secs(secs + 10))
                    .unwrap();
                assert!(until >= lo && until <= hi, "{m}: {until} not in [{lo}, {hi}]");
            }
            other => panic!("{m}: expected RateLimited, got {other:?}"),
        }
    }

    let now = Timestamp::now();
    for m in ["html_ver", "html_arch", "html_md5"] {
        *mode.lock().unwrap() = m;
        let c = ctx(srv.client(), dir.path(), now, None);
        let err = Module.check(&c, &json!({}), None, &[], &[]).await.unwrap_err();
        assert!(err.to_string().contains("text/html"), "{m}: {err}");
        assert_eq!(dir.files(), 0, "{m}");
    }
}

#[tokio::test]
async fn provider_state_hashes_mirror_url_instead_of_storing_plaintext() {
    let (arch, digest) = archive_with(&[(
        b"rules/botcc.rules",
        b"alert ip any any -> 198.51.100.1 any (sid:1;)\n",
    )]);
    let srv = TestServer::start(&["mirror.example"], move |req| match req.path.as_str() {
        "/secret-mirror-token/open/suricata-8.0.7/version.txt" => Reply::ok("11360\n"),
        "/secret-mirror-token/open/suricata-8.0.7/emerging.rules.tar.gz" => Reply::ok(arch.clone()),
        "/secret-mirror-token/open/suricata-8.0.7/emerging.rules.tar.gz.md5" => {
            Reply::ok(format!("{digest}\n"))
        }
        _ => Reply::status(404),
    })
    .await;

    let now = Timestamp::now();
    let dir = Staging::new();
    let c = ctx(srv.client(), dir.path(), now, None);
    let cfg = json!({"base_url": "https://mirror.example/secret-mirror-token"});
    let res = Module.check(&c, &cfg, None, &[], &[]).await.unwrap();
    let serialized = res.state.to_string();
    assert!(!serialized.contains("secret-mirror-token"), "{serialized}");
    assert!(!serialized.contains("mirror.example"), "{serialized}");
}

/// A server that never finishes `version.txt` doesn't hold up a cancelled check.
#[tokio::test]
async fn a_stalled_version_ends_when_the_check_is_cancelled() {
    let srv = TestServer::start(&["rules.emergingthreats.net"], |_| Reply {
        body: ReplyBody::Gated {
            chunk: Default::default(),
            release: Default::default(),
        },
        ..Reply::ok("")
    })
    .await;
    let staging = Staging::new();
    let mut ctx = staging.ctx(&srv);
    cancel_while_reading(&mut ctx, |_| true);
    let out = Module.check(&ctx, &json!({}), None, &[], &[]).await;
    assert!(
        matches!(&out, Err(CheckError::Failed(e)) if matches!(e.downcast_ref(), Some(HttpError::Cancelled))),
        "{out:?}"
    );
}

/// A 304 counts only from the redirect target that gave the validators, for the version and, where the server
/// has none, for the archive. The same target stays one cheap 304.
#[tokio::test]
async fn validators_belong_to_the_final_redirect_target() {
    for with_version in [true, false] {
        let target = Arc::new(Mutex::new("a"));
        let srv = TestServer::start(&[HOST], {
            let target = target.clone();
            move |s| {
                let now = *target.lock().unwrap();
                if let Some(file) = s.path.strip_prefix("/open/suricata-8.0.7/") {
                    return Reply::status(302).header("location", &format!("/{now}/{file}"));
                }
                let (dir, file) = s.path.trim_start_matches('/').split_once('/').unwrap();
                let rule = format!("alert dns any any -> any any (msg:\"{dir}\"; sid:1;)\n");
                let (archive, md5) = archive_with(&[(b"rules/x.rules", rule.as_bytes())]);
                let body = match file {
                    "version.txt" if !with_version => return Reply::status(404),
                    "version.txt" => format!("{dir}1\n").into_bytes(),
                    "emerging.rules.tar.gz" => archive,
                    _ => return Reply::ok(md5),
                };
                if s.header("if-modified-since").is_some() {
                    return Reply::status(304);
                }
                Reply::ok(body).header("last-modified", "Fri, 18 Dec 2026 22:14:35 GMT")
            }
        })
        .await;
        let now: Timestamp = "2026-12-19T08:00:00Z".parse().unwrap();
        let dir = Staging::new();
        let c = ctx(srv.client(), dir.path(), now, None);
        let mut feeds = [FileCheck {
            file: "rules/x.rules".into(),
            last: None,
        }];
        let mut state = None;
        for to in ["a", "b"] {
            *target.lock().unwrap() = to;
            let out = Module
                .check(&c, &json!({}), state.as_ref(), &feeds, &[])
                .await
                .unwrap();
            let Ok(CheckOutcome::Changed { file, .. }) = &out.files[0].1 else {
                panic!("{to}, version {with_version}: {:?}", out.files);
            };
            let text = std::fs::read_to_string(file.path()).unwrap();
            assert!(text.contains(&format!("msg:\"{to}\"")), "{text}");
            feeds[0].last = Some(last_of(out.files[0].1.as_ref().unwrap()));
            srv.clear();
            let same = Module
                .check(&c, &json!({}), Some(&out.state), &feeds, &[])
                .await
                .unwrap();
            assert!(
                matches!(
                    same.files[0].1,
                    Ok(CheckOutcome::Unchanged {
                        method: "conditional",
                        ..
                    })
                ),
                "{to}, version {with_version}: {:?}",
                same.files
            );
            assert_eq!(srv.seen().len(), if with_version { 2 } else { 4 });
            state = Some(same.state);
        }
        // State from before the target was kept: the version file is read once more, and keeps it.
        if with_version {
            let mut old = state.unwrap();
            old.as_object_mut().unwrap().remove("version_target").unwrap();
            srv.clear();
            let out = Module
                .check(&c, &json!({}), Some(&old), &feeds, &[])
                .await
                .unwrap();
            assert!(
                matches!(
                    out.files[0].1,
                    Ok(CheckOutcome::Unchanged {
                        method: "version",
                        ..
                    })
                ),
                "{:?}",
                out.files
            );
            assert!(out.state["version_target"].is_string());
            assert!(srv.seen().iter().all(|s| s.path.ends_with("version.txt")));
        }
    }
}

/// A 304 that nothing was asked with confirms nothing.
#[tokio::test]
async fn a_304_without_a_validator_confirms_nothing() {
    let served = std::sync::atomic::AtomicBool::new(false);
    let (archive, md5) = archive_with(&[(b"rules/x.rules", b"alert dns any any -> any any (sid:1;)\n")]);
    let srv = TestServer::start(&[HOST], move |s| {
        if s.path.ends_with(".md5") {
            return Reply::ok(md5.clone());
        }
        if s.path.ends_with(".gz") {
            return Reply::ok(archive.clone());
        }
        if served.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return Reply::status(304);
        }
        Reply::ok("1\n")
    })
    .await;
    let now: Timestamp = "2026-12-19T08:00:00Z".parse().unwrap();
    let dir = Staging::new();
    let c = ctx(srv.client(), dir.path(), now, None);
    let mut feeds = [FileCheck {
        file: "rules/x.rules".into(),
        last: None,
    }];
    let first = Module.check(&c, &json!({}), None, &feeds, &[]).await.unwrap();
    feeds[0].last = Some(last_of(first.files[0].1.as_ref().unwrap()));
    let second = Module
        .check(&c, &json!({}), Some(&first.state), &feeds, &[])
        .await;
    assert!(second.is_err());
}
