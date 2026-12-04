//! Provider CONNECT requests, proxy authentication and both TLS handshakes on loopback.
use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use picket_core::modules::download::{
    client::{Http, HttpRoute, Req},
    testkit::tls_server,
};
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
        let listener = TcpListener::bind(bind).await.unwrap();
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
            connections.shutdown().await;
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
    if authorization != expected.as_deref() {
        stream
            .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        return;
    }
    tunnels.lock().unwrap().push(authority.to_string());
    let mut destination = TcpStream::connect(target).await.unwrap();
    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .unwrap();
    // Client cancellation during shutdown or after a certificate refusal closes the tunnel.
    let _result = tokio::io::copy_bidirectional(&mut stream, &mut destination).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn http_and_https_proxies_tunnel_downloads_and_signed_queue_operations() {
    for protocol in ["http", "https"] {
        let (server, queue, _) = servers().await;
        let direct = TestServer::start(&[LISTS, SQS], |_| Reply::status(503)).await;
        let proxy = Proxy::start(server.addr, protocol == "https").await;
        let mut feed_http = direct.http_options();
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
        let mut def = json!({"id":"relay", "name":"Relay", "protocol":protocol, "address":proxy.addr,
            "authentication":{"username":"reader","password_secret":"${secret:proxy-password}"}});
        if protocol == "https" {
            def["tls_server_name"] = json!(NAME);
        }
        save_config(&c, Method::POST, "/proxies", &def).await;
        let mut feed = provider("1m", "1h");
        feed["proxy"] = json!("relay");
        save_config(&c, Method::POST, "/feed-providers", &feed).await;
        wait_receives(&queue, 1).await;
        wait_until("initial download finished", || async {
            server.seen().iter().any(|r| r.host == LISTS) && !c.state.feeds.is_checking("q")
        })
        .await;
        c.state.feeds.clear_last_check("q");
        queue.lock().unwrap().push("connect");
        wait_until("download and signed delete through CONNECT", || async {
            !queue.lock().unwrap().deleted.is_empty() && server.seen().iter().any(|r| r.host == LISTS)
        })
        .await;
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
        proxy.stop().await;
        save_config(
            &c,
            Method::PUT,
            "/secrets/proxy-password",
            &json!({"value":PASSWORD}),
        )
        .await;
        wait_until("offline proxy error", || async {
            trigger_state(&c).await["last_error"]
                .as_str()
                .is_some_and(|e| e != error)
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
        (NAME, false, true, 0),
        ("wrong.example", true, true, 0),
        (NAME, true, false, 1),
    ] {
        let mut opts = direct.http_options();
        if trust_proxy {
            opts.extra_roots.extend(proxy.root.clone());
        }
        if trust_destination {
            opts.extra_roots.push(server.root_der.clone());
        }
        opts.proxy = Some(
            HttpRoute::connect_proxy(
                proxy.addr,
                true,
                Some(name),
                Some(("reader".into(), PASSWORD.into())),
            )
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
        let mut opts = server.http_options();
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

#[tokio::test(flavor = "multi_thread")]
async fn a_plain_http_proxy_cannot_downgrade_an_https_proxy_connection() {
    let server = TestServer::start(&[LISTS], |_| Reply::ok("ok")).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let proxy = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut prefix = [0u8; 3];
        stream.read_exact(&mut prefix).await.unwrap();
        assert_eq!(&prefix[..2], &[0x16, 0x03]); // TLS handshake record.
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
    });
    let mut opts = server.http_options();
    opts.proxy = Some(
        HttpRoute::connect_proxy(address, true, None, Some(("reader".into(), PASSWORD.into()))).unwrap(),
    );
    let result = Http::new(opts)
        .unwrap()
        .send(Req::get(format!("https://{LISTS}/list").parse().unwrap()))
        .await;
    assert!(result.is_err());
    proxy.await.unwrap();
    assert!(server.seen().is_empty());
}
