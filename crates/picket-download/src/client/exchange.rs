//! What Core's downloads and lookups share ([`Exchange`]): one provider's connections, the checks of
//! its route, and one request with its answer.
//!
//! It is HTTPS only, sends no URL's user name or password, follows no redirect, sets no deadline but the
//! one for connecting, and leaves the body to its caller. What each side adds is in the client on top: [`super::Http`]
//! (redirects, deadlines, a body that streams) and core's lookup client (one deadline over everything,
//! a whole, bounded body).

use std::sync::Arc;
use std::time::Duration;

use picket_provider_sdk::download::http::{HttpError, refuse_user_info};
use picket_provider_sdk::http::{HttpError as Fault, Request};

use super::{HttpOptions, HttpRoute, RelayClient, SendError, Transport, client_tls, resolver};

/// How many idle connections a client keeps to one host, and how long.
#[derive(Clone, Copy, Debug)]
pub struct Pool {
    pub per_host: usize,
    pub idle: Duration,
}

/// Why a request got no answer.
#[derive(Debug)]
pub enum ExchangeError {
    /// It wasn't sent: its URL, the route guard or the route itself forbids it.
    NotSent(HttpError),
    /// It was, or its connection couldn't be opened.
    Failed(SendError),
}

impl From<Fault> for ExchangeError {
    fn from(e: Fault) -> Self {
        Self::NotSent(e.into())
    }
}

/// One provider's connections and route. Cheap to clone.
#[derive(Clone)]
pub struct Exchange {
    client: Transport,
    opts: Arc<HttpOptions>,
}

impl Exchange {
    /// Connections as `opts` says: names resolved by core's resolver group or the host, or left to
    /// the proxy, whose own certificate is checked against its own trust store. Through an mTLS relay
    /// every request goes to the relay's origin.
    pub fn new(opts: HttpOptions, pool: Pool) -> anyhow::Result<Self> {
        let mut tls = client_tls(&opts)?;
        tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let client = match &opts.proxy {
            Some(HttpRoute::Relay(relay)) => Transport::Relay(RelayClient::new(
                relay.clone(),
                tls,
                opts.route_guard.clone(),
                opts.connect_timeout,
                pool,
            )),
            _ => Transport::Reqwest(reqwest_client(&opts, tls, pool)?),
        };
        Ok(Self {
            client,
            opts: Arc::new(opts),
        })
    }

    pub fn options(&self) -> &HttpOptions {
        &self.opts
    }

    /// Whether requests go through an mTLS relay, whose client decodes no body.
    pub fn is_relayed(&self) -> bool {
        matches!(self.client, Transport::Relay(_))
    }

    /// Checks `req` and the route, sends it, and returns once the response's head arrived. The proxy's
    /// watch hears how it went.
    pub async fn send(&self, req: Request) -> Result<reqwest::Response, ExchangeError> {
        self.check_url(&req)?;
        if let Some(guard) = &self.opts.route_guard {
            guard.check().await.map_err(ExchangeError::NotSent)?;
        }
        self.check_route(&req)?;
        let mut sending = reqwest::Request::new(req.method, req.url);
        for h in req.headers {
            sending.headers_mut().append(h.name, h.value);
        }
        sending
            .headers_mut()
            .entry(http::header::USER_AGENT)
            .or_insert_with(picket_provider_sdk::user_agent);
        *sending.body_mut() = req.body.map(Into::into);
        let sent = self.client.execute(sending);
        let sent = match &self.opts.proxy_watch {
            Some(watch) => watch.send(sent).await,
            None => sent.await,
        };
        sent.map_err(|e| match e.route_unavailable() {
            Some(skip) => Fault::RouteUnavailable(skip.to_string()).into(),
            None => ExchangeError::Failed(e),
        })
    }

    fn check_url(&self, req: &Request) -> Result<(), ExchangeError> {
        if req.url.scheme() != "https" {
            return Err(Fault::Refused("providers are reached over HTTPS only".into()).into());
        }
        // It would go out as part of the address (HTTP/2's `:authority`); credentials go in headers.
        refuse_user_info(&req.url).map_err(ExchangeError::NotSent)?;
        if let Some(route) = &self.opts.proxy {
            route
                .validate_http_destination(&req.url)
                .map_err(|e| Fault::Refused(format!("{e:#}")))?;
        }
        Ok(())
    }

    /// Fails when this sender has no route to the proxy, or without one to the URL's address. (A
    /// name's addresses are checked when it is resolved.)
    fn check_route(&self, req: &Request) -> Result<(), ExchangeError> {
        let routes = self.opts.routes.as_ref();
        let skip = match (&self.opts.proxy, &self.opts.proxy_watch) {
            (Some(_), Some(watch)) => watch.dialer.0.route_status(&watch.proxy).skip_reason(),
            (Some(proxy), None) => {
                routes.and_then(|r| r.check_proxy(proxy.address().ip(), true).skip_reason())
            }
            (None, _) => {
                let ip = match req.url.host() {
                    Some(url::Host::Ipv4(ip)) => Some(std::net::IpAddr::V4(ip)),
                    Some(url::Host::Ipv6(ip)) => Some(std::net::IpAddr::V6(ip)),
                    _ => None,
                };
                routes.zip(ip).and_then(|(r, ip)| r.check(ip).skip_reason())
            }
        };
        match skip {
            Some(skip) => Err(Fault::RouteUnavailable(skip.to_string()).into()),
            None => Ok(()),
        }
    }
}

fn reqwest_client(
    opts: &HttpOptions,
    tls: rustls::ClientConfig,
    pool: Pool,
) -> anyhow::Result<reqwest::Client> {
    let mut b = reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .gzip(true)
        .no_proxy()
        .referer(false)
        // The resolver group's lookup is part of connecting: its budget (each member's attempt in
        // turn) comes on top of the TCP/TLS one, so a silent member can't spend the connection's
        // time before a healthy one is asked.
        .connect_timeout(opts.connect_timeout + resolver::lookup_budget(opts.resolver.as_ref()))
        .pool_idle_timeout(pool.idle)
        .pool_max_idle_per_host(pool.per_host);
    if let Some(guard) = opts.route_guard.clone() {
        // Hyper can reconnect internally, including after an idle socket fails.
        // Check at the connector as well as at the HTTP request boundary.
        b = b.connector_layer(tower::filter::AsyncFilterLayer::new(move |destination| {
            let check = guard.check();
            async move { check.await.map(|()| destination) }
        }));
    }
    if let Some(route) = &opts.proxy {
        return Ok(route.configure_http(b)?.build()?);
    }
    for (host, addr) in &opts.resolve {
        b = b.resolve(host, *addr);
    }
    if let Some(group) = &opts.resolver {
        let r =
            resolver::CoreResolver::with_routes(group, opts.routes.clone(), opts.resolver_observer.clone())?;
        #[cfg(feature = "testkit")]
        let r = r.with_answer_port(opts.test_dns_port);
        b = b.dns_resolver(Arc::new(r));
    } else if let Some(routes) = &opts.routes {
        b = b.dns_resolver(Arc::new(resolver::SystemRouteResolver::new(Arc::clone(routes))));
    }
    Ok(b.build()?)
}
