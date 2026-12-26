//! Outbound routes for HTTPS provider requests. HTTP and HTTPS proxies receive CONNECT
//! with the destination authority. Destination TLS is established inside the tunnel.
//!
//! An HTTPS proxy's own certificate is checked against the proxy's trust store (or the public
//! roots), never the provider's: [`HttpRoute::https_proxy`] gives the client the proxy's TLS
//! identity and certificates, so it checks that one name against them and every destination
//! against its own roots (decision record 0220). A destination with the proxy's own name is
//! refused ([`HttpRoute::validate_http_destination`]), so the two never meet.
//!
//! reqwest can't speak through an mTLS relay ([`HttpRoute::Relay`]): a client for one dials
//! [`crate::MtlsTunnel`] itself (`picket_download::client`).

use std::{fmt, net::SocketAddr, sync::Arc};

use anyhow::{Result, ensure};
use reqwest::{ClientBuilder, Url, header::HeaderValue};

use crate::Socks5;

#[derive(Clone, PartialEq, Eq)]
pub enum HttpRoute {
    Socks5(Socks5),
    Connect(ConnectProxy),
    /// An mTLS relay to its fixed origin (#327): not a reqwest proxy ([`HttpRoute::configure_http`]).
    Relay(crate::MtlsTunnel),
}

#[derive(Clone, PartialEq, Eq)]
pub struct ConnectProxy {
    endpoint: Url,
    address: SocketAddr,
    authorization: Option<HeaderValue>,
    /// An HTTPS proxy's trust store: what vouches for the proxy's own certificate. `None`: the
    /// public roots.
    trust_store: Option<ProxyTrust>,
}

/// What vouches for an HTTPS proxy's own certificate (#73): a trust store's certificates (PEM),
/// alone or beside Mozilla's roots. Never a destination inside the tunnel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyTrust {
    pub pem: String,
    /// Mozilla's roots are trusted too (the store's `mozilla_roots`).
    pub mozilla_roots: bool,
}

impl fmt::Debug for HttpRoute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Socks5(socks) => socks.fmt(f),
            Self::Connect(proxy) => f
                .debug_struct("ConnectProxy")
                .field("endpoint", &proxy.endpoint.as_str())
                .finish_non_exhaustive(),
            Self::Relay(relay) => relay.fmt(f),
        }
    }
}

/// A DNS certificate identity, never a second bootstrap address, URL or port.
pub fn valid_tls_name(name: &str) -> bool {
    rustls_pki_types::DnsName::try_from(name).is_ok()
        && matches!(url::Host::parse(name), Ok(url::Host::Domain(host)) if host.eq_ignore_ascii_case(name))
}

fn basic_header(credentials: (String, String)) -> Result<HeaderValue> {
    let mut header = HeaderValue::from_str(&crate::stream::basic_credentials(credentials)?)?;
    header.set_sensitive(true);
    Ok(header)
}

/// All proxied destinations are resolved remotely. An HTTPS proxy name has a static
/// address override. Any other local lookup is a routing error.
pub(super) struct NoLocalDns;

impl reqwest::dns::Resolve for NoLocalDns {
    fn resolve(&self, _: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async { Err("local DNS is disabled for proxied requests".into()) })
    }
}

impl HttpRoute {
    pub fn connect_proxy(
        address: SocketAddr,
        tls: bool,
        tls_name: Option<&str>,
        credentials: Option<(String, String)>,
    ) -> Result<Self> {
        let scheme = if tls { "https" } else { "http" };
        let mut endpoint = Url::parse(&format!("{scheme}://{address}"))?;
        if let Some(name) = tls_name {
            ensure!(
                tls && valid_tls_name(name),
                "TLS server name must be a DNS name on an HTTPS proxy"
            );
            endpoint.set_host(Some(name))?;
        }
        let authorization = credentials.map(basic_header).transpose()?;
        Ok(Self::Connect(ConnectProxy {
            endpoint,
            address,
            authorization,
            trust_store: None,
        }))
    }

    /// The trust store that vouches for an HTTPS proxy's own certificate; `None` for the public
    /// roots. Only an HTTPS proxy has a certificate to check.
    pub fn with_proxy_trust_store(self, trust_store: Option<ProxyTrust>) -> Result<Self> {
        match (self, trust_store) {
            // `None` selects the public roots: it clears a store set before.
            (Self::Connect(mut proxy), None) => {
                proxy.trust_store = None;
                Ok(Self::Connect(proxy))
            }
            (route, None) => Ok(route),
            (Self::Connect(mut proxy), Some(pem)) if proxy.endpoint.scheme() == "https" => {
                proxy.trust_store = Some(pem);
                Ok(Self::Connect(proxy))
            }
            _ => anyhow::bail!("only an HTTPS proxy takes a trust store"),
        }
    }

    /// An HTTPS proxy's TLS identity (its TLS server name, else its address) and the trust store
    /// that vouches for it (`None`: the public roots). `None` for a route without a TLS hop of
    /// its own.
    pub fn https_proxy(&self) -> Option<(rustls_pki_types::ServerName<'static>, Option<&ProxyTrust>)> {
        let Self::Connect(proxy) = self else { return None };
        if proxy.endpoint.scheme() != "https" {
            return None;
        }
        let name = match proxy.endpoint.domain() {
            Some(domain) => rustls_pki_types::ServerName::try_from(domain.to_owned()).ok()?,
            None => rustls_pki_types::ServerName::IpAddress(proxy.address.ip().into()),
        };
        Some((name, proxy.trust_store.as_ref()))
    }

    /// The proxy's own numeric address and port (next hop).
    pub fn address(&self) -> SocketAddr {
        match self {
            Self::Socks5(s) => s.address(),
            Self::Connect(c) => c.address,
            Self::Relay(r) => r.address(),
        }
    }

    pub fn validate_http_destination(&self, url: &Url) -> Result<()> {
        if let Self::Socks5(route) = self {
            route.validate_http_destination(url)?;
        }
        // The proxy's own name is checked against the proxy's trust store: a destination of
        // that name would be too.
        if let Some((proxy, _)) = self.https_proxy()
            && url.host().is_some_and(|host| same_host(&proxy, &host))
        {
            anyhow::bail!(
                "the destination has the HTTPS proxy's own name; reach it directly or through another route"
            );
        }
        Ok(())
    }

    pub fn configure_http(&self, mut builder: ClientBuilder) -> Result<ClientBuilder> {
        let route = match self {
            Self::Socks5(socks) => return socks.configure_http(builder),
            Self::Connect(route) => route,
            Self::Relay(_) => anyhow::bail!("reqwest can't reach an mTLS relay; its client dials it"),
        };
        builder = builder.dns_resolver(Arc::new(NoLocalDns));
        // All destinations on this client go through CONNECT. Only the proxy name is dialed.
        if let Some(host) = route.endpoint.domain() {
            builder = builder.resolve(host, route.address);
        }
        let mut proxy = reqwest::Proxy::all(route.endpoint.clone())?;
        if let Some(auth) = &route.authorization {
            proxy = proxy.custom_http_auth(auth.clone());
        }
        Ok(builder.proxy(proxy))
    }
}

/// Whether a URL's host is the same TLS identity as `name` (DNS names without case or a
/// trailing dot; addresses as addresses).
pub fn same_host(name: &rustls_pki_types::ServerName<'_>, host: &url::Host<&str>) -> bool {
    use rustls_pki_types::ServerName;
    let dns = |s: &str| s.trim_end_matches('.').to_ascii_lowercase();
    match (name, host) {
        (ServerName::DnsName(n), url::Host::Domain(d)) => dns(n.as_ref()) == dns(d),
        (ServerName::IpAddress(ip), url::Host::Ipv4(a)) => {
            std::net::IpAddr::from(*ip) == std::net::IpAddr::V4(*a)
        }
        (ServerName::IpAddress(ip), url::Host::Ipv6(a)) => {
            std::net::IpAddr::from(*ip) == std::net::IpAddr::V6(*a)
        }
        _ => false,
    }
}

/// Whether two TLS identities are the same (DNS names without case or a trailing dot).
pub fn same_name(a: &rustls_pki_types::ServerName<'_>, b: &rustls_pki_types::ServerName<'_>) -> bool {
    use rustls_pki_types::ServerName;
    match (a, b) {
        (ServerName::DnsName(x), ServerName::DnsName(y)) => x
            .as_ref()
            .trim_end_matches('.')
            .eq_ignore_ascii_case(y.as_ref().trim_end_matches('.')),
        (ServerName::IpAddress(x), ServerName::IpAddress(y)) => x == y,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_https_proxy_has_a_tls_identity_and_takes_a_trust_store() {
        let addr: SocketAddr = "192.0.2.10:8443".parse().unwrap();
        let named = HttpRoute::connect_proxy(addr, true, Some("relay.example"), None).unwrap();
        let (name, store) = named.https_proxy().unwrap();
        assert!(same_name(
            &name,
            &rustls_pki_types::ServerName::try_from("RELAY.example.").unwrap()
        ));
        assert_eq!(store, None);
        // `None` after a store clears it: the public roots again.
        let cleared = named
            .clone()
            .with_proxy_trust_store(Some(pem()))
            .and_then(|r| r.with_proxy_trust_store(None))
            .unwrap();
        assert_eq!(cleared.https_proxy().map(|(_, t)| t.is_none()), Some(true));
        let named = named.with_proxy_trust_store(Some(pem())).unwrap();
        assert_eq!(named.https_proxy().unwrap().1, Some(&pem()));
        // Its own name is no destination; any other is.
        for url in ["https://relay.example/x", "https://Relay.Example./x"] {
            assert!(
                named.validate_http_destination(&url.parse().unwrap()).is_err(),
                "{url}"
            );
        }
        assert!(
            named
                .validate_http_destination(&"https://lists.example/x".parse().unwrap())
                .is_ok()
        );
        let by_ip = HttpRoute::connect_proxy(addr, true, None, None).unwrap();
        assert!(matches!(
            by_ip.https_proxy().unwrap().0,
            rustls_pki_types::ServerName::IpAddress(_)
        ));
        assert!(
            by_ip
                .validate_http_destination(&"https://192.0.2.10/x".parse().unwrap())
                .is_err()
        );
        let v6 = HttpRoute::connect_proxy("[2001:db8::1]:8443".parse().unwrap(), true, None, None).unwrap();
        for (url, ok) in [
            ("https://[2001:db8::1]/x", false),
            ("https://[2001:db8::2]/x", true),
        ] {
            assert_eq!(
                v6.validate_http_destination(&url.parse().unwrap()).is_ok(),
                ok,
                "{url}"
            );
        }
        let (ip, v6) = (by_ip.https_proxy().unwrap().0, v6.https_proxy().unwrap().0);
        assert!(same_name(&ip, &ip) && !same_name(&ip, &v6) && !same_name(&ip, &name));
        // A plain HTTP proxy and SOCKS5 have no TLS hop and take no store.
        let plain = HttpRoute::connect_proxy(addr, false, None, None).unwrap();
        assert!(plain.https_proxy().is_none());
        assert!(plain.clone().with_proxy_trust_store(Some(pem())).is_err());
        assert!(plain.with_proxy_trust_store(None).is_ok());
        let socks = HttpRoute::Socks5(crate::Socks5::new(addr, None).unwrap());
        assert!(socks.with_proxy_trust_store(Some(pem())).is_err());
    }

    fn pem() -> ProxyTrust {
        ProxyTrust {
            pem: "PEM".into(),
            mozilla_roots: true,
        }
    }

    #[test]
    fn tls_identity_accepts_dns_names_and_rejects_addresses_and_url_syntax() {
        for name in ["Relay.Example", "relay.example.", "xn--bcher-kva.example"] {
            assert!(valid_tls_name(name), "{name}");
        }
        for name in [
            "127.0.0.1",
            "[::1]",
            "relay:443",
            "*.example",
            "bücher.example",
            "https://relay.example",
        ] {
            assert!(!valid_tls_name(name), "{name}");
        }
    }

    #[test]
    fn basic_credentials_are_validated_and_redacted() {
        for (username, password) in [("name:part", "pass"), ("name", "pass\nword")] {
            assert!(basic_header((username.into(), password.into())).is_err());
        }
        let header = basic_header(("user".into(), "password".into())).unwrap();
        assert!(header.is_sensitive());
        assert!(!format!("{header:?}").contains(header.to_str().unwrap()));
    }
}
