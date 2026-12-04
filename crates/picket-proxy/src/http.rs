//! Outbound routes for HTTPS provider requests. HTTP and HTTPS proxies receive CONNECT
//! with the destination authority. Destination TLS is established inside the tunnel.

use std::{fmt, net::SocketAddr, sync::Arc};

use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use reqwest::{ClientBuilder, Url, header::HeaderValue};

use crate::Socks5;

#[derive(Clone, PartialEq, Eq)]
pub enum HttpRoute {
    Socks5(Socks5),
    Connect(ConnectProxy),
}

#[derive(Clone, PartialEq, Eq)]
pub struct ConnectProxy {
    endpoint: Url,
    address: SocketAddr,
    authorization: Option<HeaderValue>,
}

impl fmt::Debug for HttpRoute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Socks5(socks) => socks.fmt(f),
            Self::Connect(proxy) => f
                .debug_struct("ConnectProxy")
                .field("endpoint", &proxy.endpoint.as_str())
                .finish_non_exhaustive(),
        }
    }
}

/// A DNS certificate identity, never a second bootstrap address, URL or port.
pub fn valid_tls_name(name: &str) -> bool {
    rustls_pki_types::DnsName::try_from(name).is_ok()
        && matches!(url::Host::parse(name), Ok(url::Host::Domain(host)) if host.eq_ignore_ascii_case(name))
}

fn basic_header((user, password): (String, String)) -> Result<HeaderValue> {
    ensure!(
        (1..=255).contains(&user.len()) && (1..=255).contains(&password.len()),
        "proxy username and password must each contain 1 to 255 bytes"
    );
    ensure!(
        !user.contains(':') && !user.chars().any(char::is_control),
        "Basic proxy username contains a colon or control character"
    );
    ensure!(
        !password.chars().any(char::is_control),
        "Basic proxy password contains a control character"
    );
    let encoded = STANDARD.encode(format!("{user}:{password}"));
    let mut header = HeaderValue::from_str(&format!("Basic {encoded}"))?;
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
        }))
    }

    pub fn validate_http_destination(&self, url: &Url) -> Result<()> {
        if let Self::Socks5(route) = self {
            route.validate_http_destination(url)?;
        }
        Ok(())
    }

    pub fn configure_http(&self, mut builder: ClientBuilder) -> Result<ClientBuilder> {
        let route = match self {
            Self::Socks5(socks) => return socks.configure_http(builder),
            Self::Connect(route) => route,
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

#[cfg(test)]
mod tests {
    use super::*;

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
