//! Local benign fixtures only: an mTLS relay and an HTTPS origin on loopback.

use std::sync::atomic::{AtomicUsize, Ordering};

use crate::client::{Fault, Http, HttpError, HttpOptions, HttpRoute, OnRedirect, Req, RouteGuard};
use crate::testkit::TestRelay;
use picket_provider_sdk::testkit::{Reply, TestServer};

use super::*;

/// The relay's route on a client trusting `server`'s CA for destinations, its route guard counted.
fn options(server: &TestServer, relay: &TestRelay, admitted: &Arc<AtomicUsize>) -> HttpOptions {
    let calls = Arc::clone(admitted);
    HttpOptions {
        extra_roots: vec![server.root_der.clone()],
        proxy: Some(HttpRoute::Relay(relay.route())),
        route_guard: Some(RouteGuard::new(move || {
            calls.fetch_add(1, Ordering::SeqCst);
            async { Ok(()) }
        })),
        ..HttpOptions::default()
    }
}

#[tokio::test]
async fn a_download_goes_through_the_relay_with_its_redirects_and_route_guard() {
    let server = TestServer::start(&["feed.example"], |r| match r.path.as_str() {
        "/list" => Reply::status(302).header("location", "/moved"),
        _ => Reply::ok("1.2.3.4\n"),
    })
    .await;
    let relay = TestRelay::start(server.addr).await;
    let admitted = Arc::new(AtomicUsize::new(0));
    // No resolver and no override: the name is never looked up, only sent inside the relay's
    // session as the destination's TLS name.
    let http = Http::new(options(&server, &relay, &admitted)).unwrap();
    let resp = http
        .send(Req::get("https://feed.example/list".parse().unwrap()))
        .await
        .unwrap();
    assert_eq!((resp.status.as_u16(), resp.redirects), (200, 1));
    assert_eq!(&resp.bytes_limited(1 << 10).await.unwrap()[..], b"1.2.3.4\n");
    let seen = server.seen();
    assert_eq!(seen.len(), 2);
    for s in &seen {
        assert_eq!(s.host, "feed.example");
        assert_eq!(
            s.header("accept-encoding"),
            Some("identity"),
            "bodies come as sent"
        );
        assert_eq!(
            s.all("user-agent"),
            [picket_provider_sdk::user_agent().to_str().unwrap()]
        );
    }
    // A request's own `User-Agent` replaces the default, after the redirect too.
    let own = Req::get("https://feed.example/list".parse().unwrap())
        .header("user-agent", "feed-agent/1")
        .unwrap();
    assert_eq!(http.send(own).await.unwrap().status.as_u16(), 200);
    let seen = server.seen();
    assert_eq!(seen.len(), 4);
    for s in &seen[2..] {
        assert_eq!(s.all("user-agent"), ["feed-agent/1"]);
    }
    // Each hop and the connection were admitted by the route guard.
    assert!(admitted.load(Ordering::SeqCst) >= 3);
    assert!(relay.forwarded.load(Ordering::SeqCst) >= 1);
}

#[tokio::test]
async fn a_redirect_through_the_relay_is_returned_when_the_request_does_not_follow() {
    let server = TestServer::start(&["feed.example"], |_| {
        Reply::status(307).header("location", "/moved")
    })
    .await;
    let relay = TestRelay::start(server.addr).await;
    let admitted = Arc::new(AtomicUsize::new(0));
    let http = Http::new(options(&server, &relay, &admitted)).unwrap();
    let req = Req::post("https://feed.example/list".parse().unwrap(), "query".into());
    let resp = http.send(req.on_redirect(OnRedirect::Return)).await.unwrap();
    assert_eq!((resp.status.as_u16(), resp.redirects), (307, 0));
    assert_eq!(resp.header("location"), Some("/moved"));
    let seen = server.seen();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(
        (seen[0].path.as_str(), &seen[0].body[..]),
        ("/list", &b"query"[..])
    );
    // The request and its connection were admitted by the route guard.
    assert!(admitted.load(Ordering::SeqCst) >= 2);
    assert_eq!(relay.forwarded.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_host_the_relays_origin_does_not_serve_fails_its_certificate_check() {
    let server = TestServer::start(&["feed.example"], |_| {
        Reply::status(302).header("location", "https://cdn.example/x")
    })
    .await;
    let relay = TestRelay::start(server.addr).await;
    let admitted = Arc::new(AtomicUsize::new(0));
    let http = Http::new(options(&server, &relay, &admitted)).unwrap();
    for url in ["https://cdn.example/x", "https://feed.example/list"] {
        let err = http.send(Req::get(url.parse().unwrap())).await.unwrap_err();
        assert!(
            matches!(&err, HttpError::Http(Fault::Transport(t)) if t.contains("certificate")),
            "{url}: {err}"
        );
    }
}

#[tokio::test]
async fn a_route_guard_refusal_opens_no_connection() {
    let server = TestServer::start(&["feed.example"], |_| Reply::ok("ok")).await;
    let relay = TestRelay::start(server.addr).await;
    let mut opts = HttpOptions {
        extra_roots: vec![server.root_der.clone()],
        proxy: Some(HttpRoute::Relay(relay.route())),
        ..HttpOptions::default()
    };
    let first = Arc::new(AtomicUsize::new(0));
    let calls = Arc::clone(&first);
    opts.route_guard = Some(RouteGuard::new(move || {
        let n = calls.fetch_add(1, Ordering::SeqCst);
        async move {
            if n == 0 {
                Ok(())
            } else {
                Err(HttpError::RouteChanged)
            }
        }
    }));
    let err = Http::new(opts)
        .unwrap()
        .send(Req::get("https://feed.example/list".parse().unwrap()))
        .await
        .unwrap_err();
    assert!(matches!(err, HttpError::RouteChanged), "{err}");
    assert_eq!(relay.forwarded.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_content_encoded_body_is_refused_rather_than_read_as_the_body() {
    // Compressed; and a coding in a second field after `identity` (not plain text either).
    let server = TestServer::start(&["feed.example"], |r| match r.path.as_str() {
        "/gzip" => Reply::ok("{\"a\": 1}").gzip(),
        _ => {
            let mut reply = Reply::ok("{\"a\": 1}");
            reply.headers.push(("content-encoding".into(), "identity".into()));
            reply.headers.push(("content-encoding".into(), "br".into()));
            reply
        }
    })
    .await;
    let relay = TestRelay::start(server.addr).await;
    let admitted = Arc::new(AtomicUsize::new(0));
    let http = Http::new(options(&server, &relay, &admitted)).unwrap();
    for path in ["/gzip", "/repeated"] {
        let err = http
            .send(Req::get(format!("https://feed.example{path}").parse().unwrap()))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, HttpError::Http(Fault::Transport(t)) if t.contains("content-encoded")),
            "{path}: {err}"
        );
    }
}
