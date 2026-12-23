//! Provider CONNECT requests, proxy authentication and both TLS handshakes on loopback.
use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use picket_core::modules::download::client::{Http, HttpRoute, ProxyTrust, Req};
use picket_provider_sdk::testkit::tls_server;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const NAME: &str = "relay.example";
const PASSWORD: &str = "test%2F/@:pass";

struct Proxy {
    addr: std::net::SocketAddr,
    root: Option<Vec<u8>>,
    tunnels: Arc<Mutex<Vec<String>>>,
    stop: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl Proxy {
    async fn start(target: std::net::SocketAddr, tls: bool) -> Self {
        Self::listen(target, "127.0.0.1:0", tls.then_some(NAME), true).await
    }

    async fn listen(
        target: std::net::SocketAddr,
        bind: &str,
        identity: Option<&str>,
        authenticated: bool,
    ) -> Self {
        let listener = picket_proxy::testkit::ports::listen_keeping_port(bind.parse().unwrap()).await;
        let addr = listener.local_addr().unwrap();
        let (root, acceptor) = identity.map(|name| tls_server(&[name])).unzip();
        let tunnels = Arc::new(Mutex::new(Vec::new()));
        let stop = CancellationToken::new();
        let shutdown = stop.clone();
        let recorded = tunnels.clone();
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                let stream = tokio::select! {
                    _ = shutdown.cancelled() => break,
                    Some(result) = connections.join_next() => { result.unwrap(); continue; }
                    result = listener.accept() => result.unwrap().0,
                };
                let acceptor = acceptor.clone();
                let recorded = recorded.clone();
                connections.spawn(async move {
                    if let Some(tls) = acceptor {
                        if let Ok(stream) = tls.accept(stream).await {
                            serve(stream, target, &recorded, authenticated).await;
                        }
                    } else {
                        serve(stream, target, &recorded, authenticated).await;
                    }
                });
            }
            connections.abort_all();
            while let Some(result) = connections.join_next().await {
                if let Err(error) = result
                    && error.is_panic()
                {
                    std::panic::resume_unwind(error.into_panic());
                }
            }
        });
        Self {
            addr,
            root,
            tunnels,
            stop,
            task,
        }
    }

    async fn stop(self) {
        self.stop.cancel();
        self.task.await.unwrap();
    }
}

async fn serve(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    target: std::net::SocketAddr,
    tunnels: &Mutex<Vec<String>>,
    authenticated: bool,
) {
    let mut stream = BufReader::new(stream);
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        let Ok(n) = (&mut stream).take(8192).read_line(&mut line).await else {
            return;
        };
        if n == 0 || n == 8192 || lines.len() > 32 {
            return;
        }
        if line == "\r\n" {
            break;
        }
        lines.push(line.trim_end().to_owned());
    }
    let authority = lines[0]
        .strip_prefix("CONNECT ")
        .unwrap()
        .strip_suffix(" HTTP/1.1")
        .unwrap();
    assert!([format!("{LISTS}:443"), format!("{SQS}:443")].contains(&authority.to_string()));
    let expected = authenticated.then(|| format!("Basic {}", STANDARD.encode(format!("reader:{PASSWORD}"))));
    let authorization = lines
        .iter()
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case("proxy-authorization"))
        .map(|(_, v)| v.trim());
    // A client that hangs up first (a provider's route rebuilt mid-request) ends the
    // connection: a broken pipe here is the client's choice, not a proxy fault.
    if authorization != expected.as_deref() {
        // Whether the refusal reached the client changes nothing here.
        stream
            .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
            .await
            .ok();
        return;
    }
    tunnels.lock().unwrap().push(authority.to_string());
    let mut destination = TcpStream::connect(target).await.unwrap();
    if stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
    {
        return;
    }
    // Client cancellation during shutdown or after a certificate refusal closes the tunnel.
    let _result = tokio::io::copy_bidirectional(&mut stream, &mut destination).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn http_and_https_proxies_tunnel_downloads_and_signed_queue_operations() {
    for protocol in ["http", "https"] {
        let (server, queue, _) = servers().await;
        let direct = TestServer::start(&[LISTS, SQS], |_| Reply::status(503)).await;
        let proxy = Proxy::start(server.addr, protocol == "https").await;
        let mut feed_http = picket_download::testkit::http_options(&direct);
        feed_http.extra_roots.push(server.root_der.clone());
        feed_http.extra_roots.extend(proxy.root.clone());
        let c = common::start_core_with(
            Some(json!({"web":{"tls":"off"}})),
            picket_core::run::StartOptions {
                feed_http,
                ..Default::default()
            },
        )
        .await;
        secrets(&c).await;
        save_config(
            &c,
            Method::PUT,
            "/secrets/proxy-password",
            &json!({"value": PASSWORD}),
        )
        .await;
        save_config(&c, Method::PUT, "/secrets/proxy-user", &json!({"value":"reader"})).await;
        let mut def = json!({"id":"relay", "name":"Relay", "protocol":protocol, "address":proxy.addr,
            "authentication":{"username_secret":"${secret:proxy-user}","password_secret":"${secret:proxy-password}"}});
        if protocol == "https" {
            def["tls_server_name"] = json!(NAME);
        }
        save_config(&c, Method::POST, "/proxies", &def).await;
        let mut q_def = super::queue("q", QUEUE);
        q_def["proxy"] = json!("relay");
        save_config(&c, Method::POST, "/sqs-queues", &q_def).await;
        let mut feed = provider("1m", "1h");
        feed["proxy"] = json!("relay");
        save_config(&c, Method::POST, "/feed-providers", &feed).await;
        wait_receives(&queue, 1).await;
        wait_until("initial download", || async {
            server.seen().iter().any(|r| r.host == LISTS)
        })
        .await;
        quiet(&c, "q", "the initial check and its ingest").await;
        let checks = sqs_checks(&c).await;
        c.state.feeds.clear_last_check("q");
        queue.lock().unwrap().push("connect");
        wait_until("signed delete through CONNECT", || async {
            !queue.lock().unwrap().deleted.is_empty()
        })
        .await;
        // The nudge's own check downloads through CONNECT too.
        wait_until("the nudge's check", || async { sqs_checks(&c).await > checks }).await;
        quiet(&c, "q", "the nudge's check and its ingest").await;
        let tunnels = proxy.tunnels.lock().unwrap().clone();
        for host in [LISTS, SQS] {
            assert!(tunnels.contains(&format!("{host}:443")));
        }
        assert!(
            server
                .seen()
                .iter()
                .all(|r| r.header("proxy-authorization").is_none())
        );
        assert!(queue.lock().unwrap().bad_auth.is_empty());

        save_config(
            &c,
            Method::PUT,
            "/secrets/proxy-password",
            &json!({"value":"wrong-password"}),
        )
        .await;
        wait_until("proxy authentication failure", || async {
            trigger_state(&c).await["receive_failing_since"].is_string()
        })
        .await;
        let error = trigger_state(&c).await["last_error"].as_str().unwrap().to_owned();
        assert!(
            !error.contains(PASSWORD) && !error.contains("wrong-password"),
            "{error}"
        );
        save_config(
            &c,
            Method::PUT,
            "/secrets/proxy-user",
            &json!({"value":"invalid:user"}),
        )
        .await;
        wait_until("invalid Basic username refused locally", || async {
            trigger_state(&c).await["last_error"]
                .as_str()
                .is_some_and(|e| e.contains("Basic proxy username") && !e.contains("invalid:user"))
        })
        .await;
        save_config(&c, Method::PUT, "/secrets/proxy-user", &json!({"value":"reader"})).await;
        proxy.stop().await;
        save_config(
            &c,
            Method::PUT,
            "/secrets/proxy-password",
            &json!({"value":PASSWORD}),
        )
        .await;
        wait_until("offline proxy error", || async {
            trigger_state(&c).await["last_error"].as_str().is_some_and(|e| {
                e != error
                    && e.to_ascii_lowercase().contains("connect")
                    && !e.contains("Basic proxy username")
            })
        })
        .await;
        assert!(
            direct.seen().is_empty(),
            "a request escaped its selected CONNECT proxy"
        );
        c.stop.cancel();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn https_connect_requires_valid_certificates_for_proxy_and_destination() {
    let server = TestServer::start(&[LISTS], |_| Reply::ok("ok")).await;
    let direct = TestServer::start(&[LISTS], |_| Reply::status(503)).await;
    let proxy = Proxy::start(server.addr, true).await;
    for (name, trust_proxy, trust_destination, expected_tunnels) in [
        (Some(NAME), false, true, 0),
        (Some("wrong.example"), true, true, 0),
        (None, true, true, 0),
        (Some(NAME), true, false, 1),
    ] {
        let mut opts = picket_download::testkit::http_options(&direct);
        if trust_proxy {
            opts.extra_roots.extend(proxy.root.clone());
        }
        if trust_destination {
            opts.extra_roots.push(server.root_der.clone());
        }
        opts.proxy = Some(
            HttpRoute::connect_proxy(proxy.addr, true, name, Some(("reader".into(), PASSWORD.into())))
                .unwrap(),
        );
        let http = Http::new(opts).unwrap();
        assert!(
            http.send(Req::get(format!("https://{LISTS}/list").parse().unwrap()))
                .await
                .is_err()
        );
        assert_eq!(proxy.tunnels.lock().unwrap().len(), expected_tunnels);
        assert!(server.seen().is_empty() && direct.seen().is_empty());
    }
    proxy.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn https_proxy_without_a_server_name_verifies_its_ipv4_or_ipv6_address() {
    let server = TestServer::start(&[LISTS], |_| Reply::ok("ok")).await;
    for (bind, identity) in [("127.0.0.1:0", "127.0.0.1"), ("[::1]:0", "::1")] {
        let proxy = Proxy::listen(server.addr, bind, Some(identity), false).await;
        let mut opts = picket_download::testkit::http_options(&server);
        opts.extra_roots.extend(proxy.root.clone());
        opts.proxy = Some(HttpRoute::connect_proxy(proxy.addr, true, None, None).unwrap());
        let http = Http::new(opts).unwrap();
        let resp = http
            .send(Req::get(format!("https://{LISTS}/list").parse().unwrap()))
            .await
            .unwrap();
        assert!(resp.status.is_success());
        assert_eq!(proxy.tunnels.lock().unwrap().as_slice(), [format!("{LISTS}:443")]);
        proxy.stop().await;
    }
}

/// Poll the fixture and the client together. A missing connection or stalled handshake
/// fails the test within the deadline and drops both futures and the listener.
async fn expect_refused_handshake(http: Http, exchange: impl Future<Output = ()>, scenario: &str) {
    let request = Req::get(format!("https://{LISTS}/list").parse().unwrap());
    let (result, ()) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(http.send(request), exchange)
    })
    .await
    .unwrap_or_else(|_| panic!("timed out during {scenario}"));
    assert!(result.is_err(), "client accepted {scenario}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_plain_http_proxy_cannot_downgrade_an_https_proxy_connection() {
    let server = TestServer::start(&[LISTS], |_| Reply::ok("ok")).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let exchange = async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut prefix = [0u8; 3];
        stream.read_exact(&mut prefix).await.unwrap();
        assert_eq!(&prefix[..2], &[0x16, 0x03]); // TLS handshake record.
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
    };
    let mut opts = picket_download::testkit::http_options(&server);
    opts.proxy = Some(
        HttpRoute::connect_proxy(address, true, None, Some(("reader".into(), PASSWORD.into()))).unwrap(),
    );
    expect_refused_handshake(Http::new(opts).unwrap(), exchange, "plaintext reply to TLS").await;
    assert!(server.seen().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn cross_host_redirects_use_the_selected_connect_proxy_and_strip_origin_credentials() {
    let server = TestServer::start(&[LISTS, SQS], |req| {
        if req.host == LISTS {
            Reply::status(302).header("location", &format!("https://{SQS}/next"))
        } else {
            Reply::ok("ok")
        }
    })
    .await;
    let direct = TestServer::start(&[LISTS, SQS], |_| Reply::status(503)).await;
    for tls in [false, true] {
        server.clear();
        let proxy = Proxy::start(server.addr, tls).await;
        let mut opts = picket_download::testkit::http_options(&direct);
        opts.extra_roots.push(server.root_der.clone());
        opts.extra_roots.extend(proxy.root.clone());
        opts.proxy = Some(
            HttpRoute::connect_proxy(
                proxy.addr,
                tls,
                tls.then_some(NAME),
                Some(("reader".into(), PASSWORD.into())),
            )
            .unwrap(),
        );
        let req = Req::get(format!("https://{LISTS}/start").parse().unwrap())
            .credential("authorization", "Bearer test")
            .unwrap();
        assert!(
            Http::new(opts)
                .unwrap()
                .send(req)
                .await
                .unwrap()
                .status
                .is_success()
        );
        assert_eq!(
            *proxy.tunnels.lock().unwrap(),
            [format!("{LISTS}:443"), format!("{SQS}:443")]
        );
        let requests = server.seen();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].header("authorization"), Some("Bearer test"));
        assert!(requests[1].header("authorization").is_none());
        assert!(requests.iter().all(|r| r.header("proxy-authorization").is_none()));
        assert!(direct.seen().is_empty());
        proxy.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn changing_one_proxys_protocol_or_tls_identity_preserves_the_other_queue_route() {
    const BLUE_QUEUE: &str = "https://sqs.us-east-1.amazonaws.com/123456789012/blue";
    let (red, red_queue, _) = servers().await;
    let (blue, blue_queue, _) = servers_for(BLUE_QUEUE).await;
    let direct = TestServer::start(&[LISTS, SQS], |_| Reply::status(503)).await;
    let (socks, stop_socks) = socks_fixture(red.addr, None).await;
    let http = Proxy::listen(red.addr, "127.0.0.1:0", None, false).await;
    let https = Proxy::listen(red.addr, "127.0.0.1:0", Some(NAME), false).await;
    let other = Proxy::listen(blue.addr, "127.0.0.1:0", None, false).await;
    let mut feed_http = picket_download::testkit::http_options(&direct);
    feed_http
        .extra_roots
        .extend([red.root_der.clone(), blue.root_der.clone()]);
    feed_http.extra_roots.extend(https.root.clone());
    let c = common::start_core_with(
        Some(json!({"web":{"tls":"off"}})),
        picket_core::run::StartOptions {
            feed_http,
            ..Default::default()
        },
    )
    .await;
    secrets(&c).await;
    let mut route = json!({"id":"red","name":"Red","address":socks});
    save_config(&c, Method::POST, "/proxies", &route).await;
    save_config(
        &c,
        Method::POST,
        "/proxies",
        &json!({"id":"blue","name":"Blue","protocol":"http","address":other.addr}),
    )
    .await;
    for (id, proxy, queue) in [("q", "red", QUEUE), ("b", "blue", BLUE_QUEUE)] {
        let mut q_def = super::queue(id, queue);
        q_def["proxy"] = json!(proxy);
        save_config(&c, Method::POST, "/sqs-queues", &q_def).await;
        let mut def = provider("1m", "1h");
        def["id"] = json!(id);
        def["proxy"] = json!(proxy);
        def["trigger"]["queue"] = json!(id);
        save_config(&c, Method::POST, "/feed-providers", &def).await;
    }
    wait_receives(&red_queue, 1).await;
    wait_receives(&blue_queue, 1).await;
    for id in ["q", "b"] {
        let core = &c;
        wait_until("the provider's first check", || async move {
            q_i64(
                core,
                &format!("SELECT count(*) FROM feed_provider_checks WHERE provider_id = '{id}'"),
            )
            .await
                >= 1
        })
        .await;
        quiet(&c, id, "the first check and its ingest").await;
    }
    let red_checks = || {
        q_i64(
            &c,
            "SELECT count(*) FROM feed_provider_checks WHERE provider_id = 'q'",
        )
    };
    for (protocol, proxy) in [("http", &http), ("https", &https)] {
        let checked = red_checks().await;
        route["protocol"] = json!(protocol);
        route["address"] = json!(proxy.addr);
        if protocol == "https" {
            route["tls_server_name"] = json!(NAME);
        }
        save_config(&c, Method::PUT, "/proxies/red", &route).await;
        wait_until("new protocol carries red queue receives", || async {
            proxy.tunnels.lock().unwrap().contains(&format!("{SQS}:443"))
        })
        .await;
        // The route change starts a check of its own over the new route. It has to be over
        // before the gate is cleared for the nudge below: ending after that, it would set the
        // provider's last check again and hold the nudge's check for `min_interval`.
        wait_until("the route change's check", || async {
            red_checks().await > checked
        })
        .await;
        quiet(&c, "q", "the route change's check and its ingest").await;
        c.state.feeds.clear_last_check("q");
        let receipt = {
            let mut queue = red_queue.lock().unwrap();
            queue.push(protocol);
            format!("rh-{protocol}-{}", queue.next)
        };
        wait_until("red queue deletes over its new proxy", || async {
            red_queue.lock().unwrap().deleted.contains(&receipt)
        })
        .await;
        quiet(&c, "q", "the red nudge's check and its ingest").await;
    }
    route["tls_server_name"] = json!("wrong.example");
    save_config(&c, Method::PUT, "/proxies/red", &route).await;
    wait_until("red proxy certificate rejected", || async {
        trigger_state(&c).await["receive_failing_since"].is_string()
    })
    .await;
    let received = *red_queue.lock().unwrap().receives.borrow();
    c.state.feeds.clear_last_check("b");
    blue_queue.lock().unwrap().push("unaffected");
    wait_until(
        "blue receives and deletes despite the red TLS failure",
        || async {
            blue_queue
                .lock()
                .unwrap()
                .deleted
                .iter()
                .any(|r| r == "rh-unaffected-1")
        },
    )
    .await;
    assert_eq!(*red_queue.lock().unwrap().receives.borrow(), received);
    assert!(blue_queue.lock().unwrap().bad_auth.is_empty());
    assert!(direct.seen().is_empty());
    c.stop.cancel();
    stop_socks.await;
    http.stop().await;
    https.stop().await;
    other.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_or_dropped_connect_never_reaches_the_direct_destination() {
    let direct = TestServer::start(&[LISTS], |_| Reply::ok("unexpected")).await;
    for reply in ["403 Forbidden", "502 Bad Gateway", ""] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let exchange = async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            let mut request = String::new();
            stream.read_line(&mut request).await.unwrap();
            assert_eq!(request, format!("CONNECT {LISTS}:443 HTTP/1.1\r\n"));
            if !reply.is_empty() {
                stream
                    .write_all(format!("HTTP/1.1 {reply}\r\nContent-Length: 0\r\n\r\n").as_bytes())
                    .await
                    .unwrap();
            }
        };
        let mut opts = picket_download::testkit::http_options(&direct);
        opts.proxy = Some(HttpRoute::connect_proxy(address, false, None, None).unwrap());
        expect_refused_handshake(Http::new(opts).unwrap(), exchange, "rejected or dropped CONNECT").await;
        assert!(direct.seen().is_empty());
    }
}

/// A CA's DER as PEM, a trust store's text.
fn pem_of(der: &[u8]) -> String {
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        STANDARD.encode(der)
    )
}

/// Decision record 0220: an HTTPS proxy's own certificate is checked against the proxy's trust
/// store, the destination's inside the tunnel against the provider's, and neither vouches for the
/// other hop. A proxy with its own private CA and a destination with another: each store verifies
/// only its own hop, swapping them fails, and the test hook's extra roots (which trust both CAs)
/// change nothing once a store is set. A destination with the proxy's own name is refused.
#[tokio::test(flavor = "multi_thread")]
async fn proxy_and_destination_trust_stores_each_verify_only_their_own_hop() {
    let server = TestServer::start(&[LISTS, NAME], |_| Reply::ok("ok")).await;
    let direct = TestServer::start(&[LISTS], |_| Reply::status(503)).await;
    let proxy = Proxy::listen(server.addr, "127.0.0.1:0", Some(NAME), false).await;
    let proxy_ca = pem_of(proxy.root.as_ref().unwrap());
    let destination_ca = pem_of(&server.root_der);
    let trust = |pem: &str, mozilla_roots| ProxyTrust {
        pem: pem.to_owned(),
        mozilla_roots,
    };
    // (proxy hop, destination): whether each store adds the public roots (#73).
    let send_with = |proxy_store: Option<&str>,
                     destination_store: Option<&str>,
                     (proxy_mozilla, destination_mozilla): (bool, bool)| {
        let mut opts = picket_download::testkit::http_options(&direct);
        // Both CAs among the extra roots, which stand in for the public roots here: only a store
        // that replaces them keeps a hop from trusting both.
        opts.extra_roots.push(server.root_der.clone());
        opts.extra_roots.extend(proxy.root.clone());
        opts.trust_store = destination_store.map(str::to_owned);
        opts.mozilla_roots = destination_mozilla;
        opts.proxy = Some(
            HttpRoute::connect_proxy(proxy.addr, true, Some(NAME), None)
                .unwrap()
                .with_proxy_trust_store(proxy_store.map(|p| trust(p, proxy_mozilla)))
                .unwrap(),
        );
        let http = Http::new(opts).unwrap();
        async move {
            http.send(Req::get(format!("https://{LISTS}/list").parse().unwrap()))
                .await
        }
    };
    let send = |proxy_store, destination_store| send_with(proxy_store, destination_store, (false, false));
    // Each store on its own hop.
    let ok = send(Some(&proxy_ca), Some(&destination_ca)).await.unwrap();
    assert!(ok.status.is_success());
    assert_eq!(proxy.tunnels.lock().unwrap().len(), 1);
    // Swapped: the proxy hop fails, so no tunnel is even asked for.
    assert!(send(Some(&destination_ca), Some(&proxy_ca)).await.is_err());
    assert_eq!(
        proxy.tunnels.lock().unwrap().len(),
        1,
        "no CONNECT past a refused proxy certificate"
    );
    // The proxy's CA never vouches for the destination...
    assert!(send(Some(&proxy_ca), Some(&proxy_ca)).await.is_err());
    assert_eq!(
        proxy.tunnels.lock().unwrap().len(),
        2,
        "the tunnel opened, the destination refused"
    );
    // ... nor the destination's for the proxy.
    assert!(send(Some(&destination_ca), Some(&destination_ca)).await.is_err());
    assert_eq!(proxy.tunnels.lock().unwrap().len(), 2);
    // A destination store alone leaves the proxy hop on the public roots (and the extra roots).
    assert!(
        send(None, Some(&destination_ca))
            .await
            .unwrap()
            .status
            .is_success()
    );
    assert!(send(None, Some(&proxy_ca)).await.is_err());
    // #73: a store that adds to the public roots trusts them on its own hop only. Each store holds
    // the other hop's CA, so a hop succeeds only through the public (here: extra) roots.
    let tunnels = proxy.tunnels.lock().unwrap().len();
    assert!(
        send_with(Some(&destination_ca), Some(&proxy_ca), (true, true))
            .await
            .unwrap()
            .status
            .is_success()
    );
    assert_eq!(proxy.tunnels.lock().unwrap().len(), tunnels + 1);
    // The proxy's store adds them, the destination's doesn't: the tunnel opens, the destination
    // is refused.
    assert!(
        send_with(Some(&destination_ca), Some(&proxy_ca), (true, false))
            .await
            .is_err()
    );
    assert_eq!(proxy.tunnels.lock().unwrap().len(), tunnels + 2);
    // The destination's adds them, the proxy's doesn't: refused at the proxy, no tunnel.
    assert!(
        send_with(Some(&destination_ca), Some(&proxy_ca), (false, true))
            .await
            .is_err()
    );
    assert_eq!(
        proxy.tunnels.lock().unwrap().len(),
        tunnels + 2,
        "no CONNECT past a refused proxy certificate"
    );
    // The proxy's own name as a destination is refused before anything connects.
    let mut opts = picket_download::testkit::http_options(&direct);
    opts.proxy = Some(
        HttpRoute::connect_proxy(proxy.addr, true, Some(NAME), None)
            .unwrap()
            .with_proxy_trust_store(Some(trust(&proxy_ca, false)))
            .unwrap(),
    );
    let tunnels = proxy.tunnels.lock().unwrap().len();
    let refused = Http::new(opts)
        .unwrap()
        .send(Req::get(format!("https://{NAME}/x").parse().unwrap()))
        .await;
    assert!(refused.is_err());
    assert_eq!(proxy.tunnels.lock().unwrap().len(), tunnels);
    assert!(direct.seen().is_empty());
    proxy.stop().await;
}

/// The same separation through core's configuration: an HTTPS proxy names its CA's trust store,
/// the provider names the destination's, and its downloads go through; with the two stores
/// swapped on the proxy and the provider, they fail. A plain proxy takes no store.
#[tokio::test(flavor = "multi_thread")]
async fn a_proxy_and_its_provider_each_trust_their_own_store() {
    let server = TestServer::start(&[LISTS], |_| Reply::ok("a.example\n")).await;
    let direct = TestServer::start(&[LISTS], |_| Reply::status(503)).await;
    let proxy = Proxy::listen(server.addr, "127.0.0.1:0", Some(NAME), false).await;
    // No extra roots: only the stores trust either private CA.
    let c = common::start_core_with(
        Some(json!({"web":{"tls":"off"}})),
        picket_core::run::StartOptions {
            feed_http: picket_download::testkit::http_options(&direct),
            ..Default::default()
        },
    )
    .await;
    for (id, der) in [
        ("proxy-ca", proxy.root.clone().unwrap()),
        ("lists-ca", server.root_der.clone()),
    ] {
        save_config(
            &c,
            Method::POST,
            "/trust-stores",
            &json!({"id": id, "name": id, "pem": pem_of(&der)}),
        )
        .await;
    }
    let relay = |store: &str| json!({"id":"relay","name":"Relay","protocol":"https","address":proxy.addr,"tls_server_name":NAME,"trust_store":store});
    save_config(&c, Method::POST, "/proxies", &relay("proxy-ca")).await;
    let lists = |store: &str| {
        json!({"id":"lists","name":"Lists","module":"http","proxy":"relay","trust_store":store,
        "config":{"url":format!("https://{LISTS}/a.txt")},"files":[{"match":"response","feed":{"format":"plain"}}]})
    };
    save_config(&c, Method::POST, "/feed-providers", &lists("lists-ca")).await;
    let count = |sql: &'static str| {
        let state = c.state.clone();
        async move {
            state
                .db
                .read(move |db| Ok::<_, anyhow::Error>(db.query_row(sql, [], |r| r.get::<_, i64>(0))?))
                .await
                .unwrap()
        }
    };
    wait_until("the download through the proxy", || async {
        count("SELECT count(*) FROM feed_runs WHERE feed_id = 'lists' AND status = 'accepted'").await >= 1
    })
    .await;
    assert!(proxy.tunnels.lock().unwrap().contains(&format!("{LISTS}:443")));
    // "Used by" names the proxy as one of the store's users.
    let (_, refs) = common::bundles::get(&c, "/references?kind=trust_store&id=proxy-ca").await;
    assert!(
        refs["used_by"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["kind"] == "proxy" && u["id"] == "relay"),
        "{refs}"
    );
    // Swapped: every check fails.
    wait_until("the first checks settle", || async {
        !c.state.feeds.is_checking("lists")
    })
    .await;
    let accepted =
        count("SELECT count(*) FROM feed_runs WHERE feed_id = 'lists' AND status = 'accepted'").await;
    save_config(&c, Method::PUT, "/proxies/relay", &relay("lists-ca")).await;
    save_config(&c, Method::PUT, "/feed-providers/lists", &lists("proxy-ca")).await;
    let failed =
        count("SELECT count(*) FROM feed_provider_checks WHERE provider_id = 'lists' AND ok = 0").await;
    check_provider(&c, "lists").await;
    wait_until("the swapped stores' check fails", || async {
        count("SELECT count(*) FROM feed_provider_checks WHERE provider_id = 'lists' AND ok = 0").await
            > failed
    })
    .await;
    wait_until("the swapped stores' checks settle", || async {
        !c.state.feeds.is_checking("lists")
    })
    .await;
    assert_eq!(
        count("SELECT count(*) FROM feed_runs WHERE feed_id = 'lists' AND status = 'accepted'").await,
        accepted,
        "nothing was downloaded through the swapped stores"
    );
    // A plain HTTP proxy has no certificate of its own to check.
    let r = ui(&c, Method::POST, "/proxies")
        .json(&json!({"id":"plain","name":"Plain","protocol":"http","address":proxy.addr,"trust_store":"proxy-ca"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(r.text().await.unwrap().contains("trust_store_not_https"));
    assert!(direct.seen().is_empty());
    c.stop.cancel();
    proxy.stop().await;
}
