//! Client TLS for upstreams and lookup servers (edge.md §6): a server is named by IP plus TLS
//! name (hard rule 9), verified against `trust_store` (PEM text), alone or beside the Mozilla
//! roots as its store's `mozilla_roots` says (#73), or the Mozilla roots without one
//! (`picket_api::roots`: `webpki-roots` less the roots with a TLS distrust-after date). One
//! `ClientConfig` per endpoint, kept across reconnects, so its in-memory session cache gives
//! resumption.

use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::{CertificateDer, ServerName, pem::PemObject};

/// Most certificates read from one `trust_store` (README §2 Bounded); core refuses more at save
/// time (`picket_api::edge_limits`).
pub const MAX_TRUST_CERTS: usize = picket_api::edge_limits::TRUST_STORE_CERTS;

/// The roots: `trust_store`'s certificates, beside the Mozilla roots when `mozilla_roots` is set
/// (then it may hold none), or the Mozilla roots without a store. A store that adds nothing and
/// holds no certificate is refused, so nothing falls back to the public roots.
pub fn roots(trust_store: Option<&str>, mozilla_roots: bool) -> Result<RootCertStore> {
    let mut store = RootCertStore::empty();
    match trust_store {
        None => store.extend(picket_api::roots::mozilla()),
        Some(pem) => {
            if mozilla_roots {
                store.extend(picket_api::roots::mozilla());
            }
            let mut n = 0usize;
            for c in CertificateDer::pem_slice_iter(pem.as_bytes()).take(MAX_TRUST_CERTS) {
                let c = c.map_err(|e| anyhow!("trust_store: {e}"))?;
                store.add(c).context("trust_store certificate")?;
                n += 1;
            }
            // None is fine only for a store that adds the Mozilla roots and holds nothing at
            // all: text that reads as no certificate is refused, never quietly left out.
            if n == 0 && !(mozilla_roots && pem.trim().is_empty()) {
                return Err(anyhow!("trust_store holds no certificate"));
            }
        }
    }
    Ok(store)
}

/// A client config for lookup providers' HTTPS APIs, TLS 1.2 and 1.3, ALPN `alpn`: the
/// provider's `trust_store` (PEM), alone or beside the Mozilla roots as `mozilla_roots` says, or
/// the Mozilla roots without one; `extra` (PEM; tests add a local CA) goes wherever the Mozilla
/// roots do.
pub fn web_client_config(
    trust_store: Option<&str>,
    mozilla_roots: bool,
    extra: Option<&str>,
    alpn: &[&[u8]],
) -> Result<Arc<ClientConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut store = roots(trust_store, mozilla_roots)?;
    if let (true, Some(pem)) = (trust_store.is_none() || mozilla_roots, extra) {
        for c in CertificateDer::pem_slice_iter(pem.as_bytes()).take(MAX_TRUST_CERTS) {
            store
                .add(c.map_err(|e| anyhow!("extra roots: {e}"))?)
                .context("extra root")?;
        }
    }
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .context("TLS versions")?
        .with_root_certificates(store)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Ok(Arc::new(cfg))
}

/// A client config for DNS servers: the given roots, TLS 1.3 only (`tls13_only`: upstreams, which
/// carry the clients' queries) or 1.2 and 1.3 (lookup providers' servers), and ALPN `alpn`.
pub fn client_config(
    trust_store: Option<&str>,
    mozilla_roots: bool,
    alpn: &[&[u8]],
    tls13_only: bool,
) -> Result<Arc<ClientConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let versions: &[&'static rustls::SupportedProtocolVersion] = if tls13_only {
        &[&rustls::version::TLS13]
    } else {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    };
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .context("TLS versions")?
        .with_root_certificates(roots(trust_store, mozilla_roots)?)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Ok(Arc::new(cfg))
}

/// The name a server's certificate is checked against: its TLS name, or its IP when none is set.
pub fn server_name(tls_host: Option<&str>, ip: IpAddr) -> Result<ServerName<'static>> {
    match tls_host {
        Some(h) if !h.is_empty() => {
            ServerName::try_from(h.to_owned()).map_err(|_| anyhow!("bad TLS name {h:?}"))
        }
        _ => Ok(ServerName::IpAddress(ip.into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ca_pem() -> String {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.self_signed(&key).unwrap().pem()
    }

    /// #73: a store's certificates alone, or beside the Mozilla roots as Picket trusts them
    /// (`picket_api::roots`, whose tests check the distrusted ones are left out); a store that adds
    /// them may hold no certificate.
    #[test]
    fn a_store_adds_to_the_mozilla_roots_or_replaces_them() {
        let mozilla = picket_api::roots::mozilla().count();
        assert_eq!(roots(None, false).unwrap().len(), mozilla);
        assert_eq!(roots(None, true).unwrap().len(), mozilla);
        let pem = ca_pem();
        assert_eq!(roots(Some(&pem), false).unwrap().len(), 1, "the store alone");
        assert_eq!(
            roots(Some(&pem), true).unwrap().len(),
            mozilla + 1,
            "the store beside them"
        );
        assert_eq!(
            roots(Some(""), true).unwrap().len(),
            mozilla,
            "no certificate: Mozilla's roots"
        );
        assert!(
            roots(Some(""), false).is_err(),
            "an empty store alone trusts nothing"
        );
        assert!(
            roots(Some("not a certificate"), true).is_err(),
            "text with no certificate is refused, Mozilla's roots or not"
        );
    }
}
