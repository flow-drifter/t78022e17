//! `http_json` tests (providers.md §5; build-and-test.md §5 "Lookup sharing": each `http_json`
//! status, and which count against health). Recorded bodies are in this directory.

use std::collections::BTreeMap;
use std::time::Duration;

use jiff::Timestamp;
use serde_json::{Value, json};

use super::{Config, MAX_BODY, interpret};
use picket_provider_sdk::lookup::{HttpError, HttpResponse, LookupError, Verdict};
use picket_provider_sdk::testkit::MockHttp;

const HIGH: &str = include_str!("risk-high.json");
const LOW: &str = include_str!("risk-low.json");
const MIDDLE: &str = include_str!("risk-middle.json");
const NO_SCORE: &str = include_str!("no-score.json");
const HTML: &str = include_str!("captive-portal.html");

fn spec_cfg() -> Value {
    json!({"method": "GET", "url": "https://api.example.net/v1/domain/{domain}",
           "headers": {"Authorization": "Bearer ${secret:key}"},
           "verdict": {"path": "$.risk_score", "block_if": ">= 7.0", "clean_if": "< 4.0"}})
}

fn cfg(v: Value) -> Config {
    serde_json::from_value(v).unwrap()
}

fn now() -> Timestamp {
    "2026-11-21T10:00:00Z".parse::<Timestamp>().unwrap()
}

fn ok(status: u16, body: &str) -> Result<HttpResponse, HttpError> {
    Ok(MockHttp::response(status, &[], body.as_bytes()))
}

#[test]
fn status_table() {
    let c = cfg(spec_cfg());
    let v = |r| interpret(&c, r, now());
    // 200: parsed.
    assert_eq!(
        v(ok(200, HIGH)).unwrap().verdict,
        Verdict::Block {
            score: Some(8.5),
            reason: "$.risk_score >= 7.0".into()
        }
    );
    assert_eq!(v(ok(200, LOW)).unwrap().verdict, Verdict::Clean);
    assert_eq!(
        v(ok(200, MIDDLE)).unwrap().verdict,
        Verdict::Unknown,
        "no comparison matched"
    );
    assert_eq!(
        v(ok(200, NO_SCORE)).unwrap().verdict,
        Verdict::Unknown,
        "the path selects nothing"
    );
    assert!(
        matches!(v(ok(200, HTML)), Err(LookupError::Failed(_))),
        "not JSON"
    );
    // A compressed body is named where the body is read; the other statuses keep their meaning.
    let gzip = |status, h: &[(&str, &str)]| {
        let h = [&[("content-encoding", "gzip")], h].concat();
        v(Ok(MockHttp::response(status, &h, b"\x1f\x8b\x08")))
    };
    assert!(
        matches!(gzip(200, &[]), Err(LookupError::Failed(e)) if e.to_string().contains("compressed body"))
    );
    assert!(matches!(gzip(401, &[]), Err(LookupError::InvalidCredentials(_))));
    assert!(matches!(
        gzip(403, &[("retry-after", "60")]),
        Err(LookupError::Refused {
            retry_after: Some(_),
            ..
        })
    ));
    assert_eq!(gzip(404, &[]).unwrap().verdict, Verdict::Unknown);
    for status in [429, 503] {
        assert!(matches!(
            gzip(status, &[("retry-after", "60")]),
            Err(LookupError::Rejected { retry_after: Some(_) })
        ));
    }
    assert!(v(ok(200, HIGH)).unwrap().detail.is_none());
    // 404: Unknown.
    assert_eq!(v(ok(404, "{}")).unwrap().verdict, Verdict::Unknown);
    // 429: Rejected, with Retry-After in seconds or as an HTTP date; none or unreadable: None.
    let r429 = |h: &[(&str, &str)]| v(Ok(MockHttp::response(429, h, b"")));
    assert!(matches!(
        r429(&[("retry-after", "120")]),
        Err(LookupError::Rejected { retry_after: Some(d) }) if d == Duration::from_secs(120)
    ));
    assert!(matches!(
        r429(&[("retry-after", "Sat, 21 Nov 2026 10:05:00 GMT")]),
        Err(LookupError::Rejected { retry_after: Some(d) }) if d == Duration::from_secs(300)
    ));
    assert!(matches!(
        r429(&[]),
        Err(LookupError::Rejected { retry_after: None })
    ));
    assert!(matches!(
        r429(&[("retry-after", "later")]),
        Err(LookupError::Rejected { retry_after: None })
    ));
    // 503 with valid Retry-After: Rejected (honoring cooldown); without: Failed.
    assert!(matches!(
        v(Ok(MockHttp::response(503, &[("retry-after", "90")], b""))),
        Err(LookupError::Rejected { retry_after: Some(d) }) if d == Duration::from_secs(90)
    ));
    assert!(matches!(
        v(Ok(MockHttp::response(503, &[("retry-after", "not-a-date")], b""))),
        Err(LookupError::Failed(_))
    ));
    // 5xx without Retry-After, timeouts and transport errors: Failed.
    for s in [500, 502, 503, 599] {
        assert!(matches!(v(ok(s, "")), Err(LookupError::Failed(_))), "{s}");
    }
    for e in [
        HttpError::Timeout("waiting for the answer".into()),
        HttpError::Connect("refused".into()),
        HttpError::Transport("reset".into()),
        HttpError::TooLarge(MAX_BODY as u64),
    ] {
        assert!(matches!(v(Err(e.clone())), Err(LookupError::Failed(_))), "{e}");
    }
    // 401: InvalidCredentials; 403: Refused (honoring Retry-After if present).
    assert!(matches!(v(ok(401, "")), Err(LookupError::InvalidCredentials(_))));
    assert!(matches!(
        v(ok(403, "")),
        Err(LookupError::Refused {
            retry_after: None,
            ..
        })
    ));
    assert!(matches!(
        v(Ok(MockHttp::response(403, &[("retry-after", "45")], b""))),
        Err(LookupError::Refused { retry_after: Some(d), .. }) if d == Duration::from_secs(45)
    ));
    assert!(matches!(
        v(Err(HttpError::RouteUnavailable("no IPv6 route".into()))),
        Err(LookupError::RouteUnavailable(_))
    ));
    // Any other status, redirects included: Other.
    for s in [201, 204, 301, 302, 307, 308, 400, 410, 451] {
        assert!(matches!(v(ok(s, "")), Err(LookupError::Other(_))), "{s}");
    }
    assert!(matches!(
        v(Err(HttpError::Refused("scheme".into()))),
        Err(LookupError::Other(_))
    ));
    // A body past the cap is Failed even if a client hands it over.
    let big = format!("{{\"risk_score\": 9, \"pad\": \"{}\"}}", "x".repeat(MAX_BODY));
    assert!(matches!(v(ok(200, &big)), Err(LookupError::Failed(_))));
}

/// Review round 2, CR7: a Block's reason holds `block_if` as written (the client then redacts
/// it), not trimmed: a secret resolved into it with its own surrounding spaces stays whole.
/// README §2 Secrets: the checked config's `Debug` (and the raw config's) prints no resolved
/// secret: not the query, user info or header values.
#[test]
fn config_debug_leaves_secrets_out() {
    let v = json!({"url": "https://api.example/v1/{domain}?key=SECRET1&format=json",
                   "headers": {"X-Api-Key": "SECRET2"},
                   "verdict": {"path": "$.risk", "block_if": ">= 7"}});
    let c = cfg(v.clone());
    let raw: super::RawConfig = serde_json::from_value(v).unwrap();
    let text = format!("{c:?} {raw:?}");
    for leak in ["SECRET1", "SECRET2", "format=json"] {
        assert!(!text.contains(leak), "{leak} in {text}");
    }
    assert!(text.contains("https://api.example/v1/{domain}"), "{text}");
    assert!(text.contains("x-api-key") && text.contains("X-Api-Key"), "{text}");
    assert_eq!(
        super::template_for_logs("https://u:p@{domain}.dnsbl.example/x?k=v#f"),
        "https://{domain}.dnsbl.example/x"
    );
}

/// README §2 Secrets: a resolved secret anywhere in the config (the URL's host or path, a verdict
/// comparison) is redacted from the checked and raw configs' `{:?}`.
#[test]
fn config_debug_redacts_secrets_in_host_path_and_comparisons() {
    let secrets: BTreeMap<String, String> = [
        ("dqs", "dqskeyhost2024"),
        ("ipqs", "ipqspathkey2025"),
        ("token", "comparetoken2026"),
        ("hdr", "headervalue2027"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    let v = json!({"url": "https://${secret:dqs}.zen.example/url/${secret:ipqs}/{domain}",
                   "headers": {"X-Key": "${secret:hdr}"},
                   "verdict": {"path": "$.v", "block_if": "== \"${secret:token}\""}});
    let resolved = picket_provider_sdk::secrets::resolve(&v, &secrets)
        .unwrap()
        .config;
    let c = cfg(resolved.clone());
    let raw: super::RawConfig = serde_json::from_value(resolved).unwrap();
    for text in [format!("{c:?}"), format!("{raw:?}"), format!("{c:#?}")] {
        for s in secrets.values() {
            assert!(!text.contains(s.as_str()), "{s} in {text}");
        }
        assert!(
            text.contains("${secret:token}") && text.contains("${secret:ipqs}"),
            "{text}"
        );
    }
}

#[test]
fn reason_keeps_block_if_as_written() {
    let c = cfg(json!({"url": "https://x.example/{domain}",
                       "verdict": {"path": "$.s", "block_if": "  == true  "}}));
    assert_eq!(
        c.decide(&json!({"s": true})),
        Verdict::Block {
            score: None,
            reason: "$.s   == true  ".into()
        }
    );
}

#[test]
fn comparisons_and_paths() {
    let c = cfg(json!({"url": "https://x.example/{domain}",
                       "verdict": {"path": "$.data[0].category", "block_if": "== \"malicious\""}}));
    let doc = json!({"data": [{"category": "malicious"}]});
    assert_eq!(
        c.decide(&doc),
        Verdict::Block {
            score: None,
            reason: "$.data[0].category == \"malicious\"".into()
        }
    );
    assert_eq!(
        c.decide(&json!({"data": [{"category": "benign"}]})),
        Verdict::Unknown
    );
    // block_if is checked first.
    let c = cfg(json!({"url": "https://x.example/{domain}",
                       "verdict": {"path": "$.s", "block_if": ">= 5", "clean_if": ">= 1"}}));
    assert!(matches!(c.decide(&json!({"s": 6})), Verdict::Block { .. }));
    assert_eq!(c.decide(&json!({"s": 2})), Verdict::Clean);
    // Only clean_if.
    let c = cfg(json!({"url": "https://x.example/{domain}",
                       "verdict": {"path": "$.listed", "clean_if": "== false"}}));
    assert_eq!(c.decide(&json!({"listed": false})), Verdict::Clean);
    assert_eq!(c.decide(&json!({"listed": true})), Verdict::Unknown);
    // An array answer blocks when any element matches; values of another type give Unknown.
    let c = cfg(json!({"url": "https://x.example/{domain}",
                       "verdict": {"path": "$.categories[*]", "block_if": "== \"malware\""}}));
    assert_eq!(
        c.decide(&json!({"categories": ["phishing", "malware"]})),
        Verdict::Block {
            score: None,
            reason: "$.categories[*] == \"malware\"".into()
        }
    );
    assert_eq!(c.decide(&json!({"categories": ["phishing"]})), Verdict::Unknown);
    assert_eq!(c.decide(&json!({"categories": []})), Verdict::Unknown);
    assert_eq!(c.decide(&json!({"categories": [1, true]})), Verdict::Unknown);
    // A Block's score is the first selected value that passes block_if.
    let c = cfg(json!({"url": "https://x.example/{domain}",
                       "verdict": {"path": "$.matches[*].score", "block_if": ">= 7", "clean_if": "< 3"}}));
    assert!(matches!(
        c.decide(&json!({"matches": [{"score": 2}, {"score": 9}, {"score": 8}]})),
        Verdict::Block { score: Some(s), .. } if s == 9.0
    ));
    assert_eq!(
        c.decide(&json!({"matches": [{"score": 2}, {"score": 5}]})),
        Verdict::Clean
    );
}

#[test]
fn request_formation() {
    let c = cfg(
        json!({"method": "POST", "url": "https://api.example.net/v1/{domain}/info?d={domain}&k=1",
                       "headers": {"Authorization": "Bearer abc", "Accept": "application/vnd.x+json"},
                       "verdict": {"path": "$.s", "block_if": ">= 1"}}),
    );
    let req = c.request("a b/c?d#e").unwrap();
    assert_eq!(req.method, http::Method::POST);
    assert_eq!(
        req.url.as_str(),
        "https://api.example.net/v1/a%20b%2Fc%3Fd%23e/info?d=a%20b%2Fc%3Fd%23e&k=1"
    );
    assert_eq!(
        *req.header_value(&http::header::AUTHORIZATION).unwrap(),
        "Bearer abc"
    );
    assert_eq!(
        *req.header_value(&http::header::ACCEPT).unwrap(),
        "application/vnd.x+json"
    );
    // Only what a config may hold in clear isn't a credential.
    let marks: Vec<_> = req
        .headers
        .iter()
        .map(|h| (h.name.as_str(), h.credential, h.value.is_sensitive()))
        .collect();
    assert_eq!(marks, [("accept", false, false), ("authorization", true, true)]);
    assert_eq!(req.max_body, MAX_BODY);
    assert!(req.body.is_none());
    let c = cfg(spec_cfg());
    let req = c.request("bad.example.org").unwrap();
    assert_eq!(req.method, http::Method::GET);
    assert_eq!(
        req.url.as_str(),
        "https://api.example.net/v1/domain/bad.example.org"
    );
    assert_eq!(
        *req.header_value(&http::header::ACCEPT).unwrap(),
        "application/json"
    );
}

#[test]
fn config_checks() {
    let base = |url: &str, headers: Value, verdict: Value| {
        serde_json::from_value::<Config>(json!({"url": url, "headers": headers, "verdict": verdict}))
            .map_err(|e| e.to_string())
    };
    let v = json!({"path": "$.s", "block_if": ">= 1"});
    assert!(base("https://x.example/{domain}", json!({}), v.clone()).is_ok());
    for (url, why) in [
        ("http://x.example/{domain}", "https"),
        ("https://x.example/d", "{domain}"),
        ("https://{domain}.x.example/", "after the host"),
        ("https://user:pw@x.example/{domain}", "user info"),
        ("https://x.example/{domain}#frag", "fragment"),
        ("not a url {domain}", "url"),
    ] {
        let e = base(url, json!({}), v.clone()).unwrap_err();
        assert!(e.contains(why), "{url}: {e}");
    }
    let secret = "s3cr3t-value";
    for (headers, why) in [
        (json!({"Host": "x"}), "set by the client"),
        (json!({"bad header": "x"}), "invalid header name"),
        (
            json!({"X-Key": format!("{secret}\r\nInjected: 1")}),
            "invalid value",
        ),
        (json!({"X-Key": "x".repeat(5000)}), "over"),
    ] {
        let e = base("https://x.example/{domain}", headers.clone(), v.clone()).unwrap_err();
        assert!(e.contains(why), "{headers}: {e}");
        assert!(
            !e.contains(secret),
            "a header value never appears in an error: {e}"
        );
    }
    for (verdict, why) in [
        (
            json!({"path": "/s", "block_if": ">= 1"}),
            "verdict.path: not a JSONPath query",
        ),
        (
            json!({"path": "$..a..b", "block_if": ">= 1"}),
            "verdict.path: at most 1 descendant",
        ),
        (
            json!({"path": format!("$.{}", "a".repeat(600)), "block_if": ">= 1"}),
            "verdict.path: path over 512 bytes",
        ),
        (json!({"path": "$.s"}), "block_if, clean_if or both"),
        (json!({"path": "$.s", "block_if": "about 7"}), "block_if"),
        (json!({"path": "$.s", "clean_if": "< x"}), "clean_if"),
    ] {
        let e = base("https://x.example/{domain}", json!({}), verdict.clone()).unwrap_err();
        assert!(e.contains(why), "{verdict}: {e}");
    }
    let many: BTreeMap<String, String> = (0..33).map(|i| (format!("x-h{i}"), "v".into())).collect();
    assert!(base("https://x.example/{domain}", json!(many), v).is_err());
}

#[test]
fn http_json_optional_self_test() {
    use picket_provider_sdk::lookup::{Expect, LookupModule};
    assert!(super::Module.self_test(&spec_cfg()).is_none());
    let mut with_test = spec_cfg();
    with_test["self_test"] = json!({"name": "bad.example.org", "expect": "block", "cron": "0 * * * *"});
    let st = super::Module.self_test(&with_test).unwrap();
    assert_eq!(st.name, "bad.example.org");
    assert_eq!(st.expect, Expect::Block);
    assert_eq!(st.cron, "0 * * * *");
    let mut bad = spec_cfg();
    bad["self_test"] = json!({"name": "bad name", "expect": "block", "cron": "0 * * * *"});
    assert!(serde_json::from_value::<Config>(bad).is_err());
    // Unknown keys are refused, not dropped.
    let mut unknown = spec_cfg();
    unknown["self_test"] =
        json!({"name": "bad.example.org", "expect": "block", "cron": "0 * * * *", "every": "1h"});
    let e = serde_json::from_value::<Config>(unknown).unwrap_err().to_string();
    assert!(e.contains("unknown field `every`"), "{e}");
}

#[test]
fn a_quoted_name_is_cut_between_characters() {
    assert_eq!(super::cut("abc", 3), "abc");
    assert_eq!(super::cut("abc", 2), "ab");
    assert_eq!(super::cut("aäb", 2), "a");
    assert_eq!(super::cut("ä", 1), "");
}
