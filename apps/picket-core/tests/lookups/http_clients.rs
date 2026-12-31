//! What core's two HTTP clients for providers have in common, the downloads' and the lookups': one table
//! of cases against both.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use picket_core::lookups::clients::CoreHttp;
use picket_download::client::{Fault, Http, HttpError, HttpOptions, HttpRoute, OnRedirect, ProxyTrust, Req};
use picket_download::testkit::{TestRelay, http_options};
use picket_lookup::{HttpClient as _, HttpRequest, Request};
use picket_provider_sdk::testkit::{Reply, TestServer};
use picket_proxy::{RouteProbe, RouteSelector, RouteSkipReason, RouteStatus};

use crate::common::proxy::{Kind, PROXY_NAME, Proxy};

/// What came of a request: the answer's status, `Retry-After` and body, or the kind of failure.
#[derive(Clone, Debug, PartialEq)]
enum Got {
    Answer(u16, Option<String>, String),
    Failed(&'static str),
}

fn ok(body: &str) -> Got {
    Got::Answer(200, None, body.into())
}

fn kind(e: &Fault) -> Got {
    Got::Failed(match e {
        Fault::Timeout(_) => "timeout",
        Fault::Connect(_) => "connect",
        Fault::Transport(_) => "transport",
        Fault::Refused(_) => "refused",
        Fault::RouteUnavailable(_) => "no route",
        Fault::TooLarge(_) => "too large",
    })
}

fn retry_after(head: &picket_lookup::Head) -> Option<String> {
    head.header("retry-after").map(str::to_owned)
}

async fn download(opts: &HttpOptions, url: &str) -> Got {
    let req = Req::get(url.parse().unwrap()).on_redirect(OnRedirect::Return);
    match Http::new(opts.clone()).unwrap().send(req).await {
        Ok(r) => {
            let (status, after) = (r.status.as_u16(), retry_after(&r));
            let body = r.bytes_limited(1 << 10).await.unwrap();
            Got::Answer(status, after, String::from_utf8_lossy(&body).into())
        }
        Err(HttpError::Http(e)) => kind(&e),
        Err(e) => panic!("{url}: {e:?}"),
    }
}

async fn lookup(opts: &HttpOptions, url: &str) -> Got {
    let req = HttpRequest {
        request: Request::new(http::Method::GET, url.parse().unwrap()),
        timeout: Duration::from_secs(10),
        max_body: 1 << 10,
    };
    match CoreHttp::new(opts).unwrap().send(req).await {
        Ok(r) => Got::Answer(
            r.status.as_u16(),
            retry_after(&r),
            String::from_utf8_lossy(&r.body).into(),
        ),
        Err(e) => kind(&e),
    }
}

/// `/<status>`: that status with a small body, compressed for `/<status>/gzip`.
fn answer(path: &str) -> Reply {
    let mut parts = path.trim_start_matches('/').split('/');
    let status: u16 = parts.next().unwrap().parse().unwrap();
    let mut reply = Reply::ok("body");
    reply.status = status;
    let reply = match status {
        302 => reply.header("location", "/200"),
        403 | 429 | 503 => reply.header("retry-after", "60"),
        _ => reply,
    };
    match parts.next() {
        Some("gzip") => reply.gzip(),
        _ => reply,
    }
}

/// A kernel without any route.
#[derive(Debug)]
struct NoRoute;

impl RouteProbe for NoRoute {
    fn probe(&self, _: IpAddr) -> RouteStatus {
        RouteStatus::Unreachable(RouteSkipReason::DestinationUnreachable)
    }
}

#[tokio::test]
async fn both_clients_treat_a_request_alike() {
    let srv = TestServer::start(&["api.example"], |r| answer(&r.path)).await;
    let other = TestServer::start(&["api.example"], |_| Reply::ok("other")).await;
    let pem = |s: &TestServer| {
        use base64::Engine as _;
        let der = base64::engine::general_purpose::STANDARD.encode(&s.root_der);
        Some(format!(
            "-----BEGIN CERTIFICATE-----\n{der}\n-----END CERTIFICATE-----\n"
        ))
    };
    let direct = http_options(&srv);
    let store = |trust_store| HttpOptions {
        trust_store,
        extra_roots: vec![],
        ..direct.clone()
    };
    // Through a proxy the name isn't resolved here: `resolve` has nothing for it.
    let (https, relay) = tokio::join!(
        Proxy::forwarding(Kind::Https, srv.addr),
        TestRelay::start(srv.addr)
    );
    let through = |route| HttpOptions {
        proxy: Some(route),
        resolve: vec![],
        ..direct.clone()
    };
    let proxied = through(
        HttpRoute::connect_proxy(https.addr, true, Some(PROXY_NAME), None)
            .unwrap()
            .with_proxy_trust_store(Some(ProxyTrust {
                pem: https.pem.clone(),
                mozilla_roots: false,
            }))
            .unwrap(),
    );
    let relayed = through(HttpRoute::Relay(relay.route()));
    let unroutable = HttpOptions {
        routes: Some(RouteSelector::with_probe(Arc::new(NoRoute))),
        ..direct.clone()
    };
    let by_ip = |a: SocketAddr| format!("https://{a}/200");

    let alike = [
        (
            "direct",
            &direct,
            "https://api.example/200".to_owned(),
            ok("body"),
        ),
        (
            "a compressed answer",
            &direct,
            "https://api.example/200/gzip".into(),
            ok("body"),
        ),
        (
            "a compressed refusal",
            &direct,
            "https://api.example/429/gzip".into(),
            Got::Answer(429, Some("60".into()), "body".into()),
        ),
        (
            "a redirect",
            &direct,
            "https://api.example/302".into(),
            Got::Answer(302, None, "body".into()),
        ),
        (
            "its own certificate",
            &store(pem(&srv)),
            "https://api.example/200".into(),
            ok("body"),
        ),
        (
            "through a proxy",
            &proxied,
            "https://api.example/200".into(),
            ok("body"),
        ),
        (
            "through a relay",
            &relayed,
            "https://api.example/200".into(),
            ok("body"),
        ),
        (
            "no route to the address",
            &unroutable,
            by_ip(srv.addr),
            Got::Failed("no route"),
        ),
        (
            "plain HTTP",
            &direct,
            "http://api.example/200".into(),
            Got::Failed("refused"),
        ),
    ];
    for (case, opts, url, want) in alike {
        let got = tokio::join!(download(opts, &url), lookup(opts, &url));
        assert_eq!(got, (want.clone(), want), "{case}");
    }

    // A lookup has a kind of its own for a server that can't be reached or verified.
    let stranger = store(pem(&other));
    let url = "https://api.example/200";
    assert_eq!(download(&stranger, url).await, Got::Failed("transport"));
    assert_eq!(lookup(&stranger, url).await, Got::Failed("connect"));

    // User info is refused before anything connects, whatever the route.
    let (seen, tunnels, sessions) = (srv.seen().len(), https.connections(), forwarded(&relay));
    for opts in [&direct, &proxied, &relayed] {
        for url in ["https://user@api.example/200", "https://:key@api.example/200"] {
            let got = tokio::join!(download(opts, url), lookup(opts, url));
            assert_eq!(got, (Got::Failed("refused"), Got::Failed("refused")), "{url}");
        }
    }
    assert_eq!(
        (srv.seen().len(), https.connections(), forwarded(&relay)),
        (seen, tunnels, sessions)
    );
}

fn forwarded(relay: &TestRelay) -> usize {
    relay.forwarded.load(std::sync::atomic::Ordering::SeqCst)
}

/// A relay's client decodes nothing. A download refuses a compressed answer, which it would store as the
/// file. A lookup gets it with its status, so a refusal or a pause keeps its meaning, and `http_json`
/// fails only the 200, whose body it reads.
#[tokio::test]
async fn a_compressed_answer_through_a_relay_keeps_its_status_for_a_lookup() {
    use picket_lookup::{LookupError, Verdict};
    let srv = TestServer::start(&["api.example"], |r| answer(&r.path)).await;
    let relay = TestRelay::start(srv.addr).await;
    let opts = HttpOptions {
        proxy: Some(HttpRoute::Relay(relay.route())),
        resolve: vec![],
        ..http_options(&srv)
    };
    let http = CoreHttp::new(&opts).unwrap();
    let cfg: picket_lookup_http_json::Config = serde_json::from_value(serde_json::json!({
        "url": "https://api.example/{domain}",
        "verdict": {"path": "$.score", "block_if": ">= 1"},
    }))
    .unwrap();
    let now = "2026-01-01T00:00:00Z".parse().unwrap();
    let after = Some(Duration::from_secs(60));
    for status in [200u16, 401, 403, 404, 429, 503] {
        let url = format!("https://api.example/{status}/gzip");
        assert_eq!(download(&opts, &url).await, Got::Failed("transport"), "{status}");
        let req = HttpRequest {
            request: Request::new(http::Method::GET, url.parse().unwrap()),
            timeout: Duration::from_secs(10),
            max_body: 1 << 10,
        };
        let r = picket_lookup_http_json::interpret(&cfg, http.send(req).await, now);
        let as_meant = match (status, &r) {
            (200, Err(LookupError::Failed(e))) => e.to_string().contains("compressed body"),
            (401, Err(LookupError::InvalidCredentials(_))) => true,
            (403, Err(LookupError::Refused { retry_after, .. }))
            | (429 | 503, Err(LookupError::Rejected { retry_after })) => *retry_after == after,
            (404, Ok(a)) => a.verdict == Verdict::Unknown,
            _ => false,
        };
        assert!(as_meant, "{status}: {r:?}");
    }
}
