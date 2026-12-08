//! Core's named proxies as its own DNS clients reach them (#66; decision record 0210): core's
//! resolver (hickory, through a group's [`GroupRoute`](picket_download::client::resolver::GroupRoute)),
//! and the cross-check, the DNSSEC audit and `dns` lookup providers (`lookups::clients::CoreDns`).
//!
//! - **Read when dialed.** Each connection reads the proxy's definition from the published
//!   references ([`super::shared::Refs::proxies`]) and its credentials from their sources, so an
//!   edit or a rotation reaches the next connection. Clients that keep connections (core's
//!   resolver) are rebuilt when the group's route changes: it names the proxy's definition and
//!   its credentials' revisions ([`super::shared::group_route`]).
//! - **No fallback.** A proxy that is gone, a credential with no value, or a proxy that fails
//!   fails the connection: nothing connects directly instead.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use arc_swap::ArcSwap;
use futures_util::future::BoxFuture;
use picket_download::client::resolver::{Dialer, Dialers};
use picket_proxy::{Destination, HttpConnect, ProxyTls, Socks5, StreamRoute, Tunnel};
use tokio::time::Instant;

use super::model::{ProxyAuth, ProxyProtocol};
use super::shared::{ProxyRef, Refs};
use super::sources::Sources;

/// Dials through core's proxies (module docs).
pub struct ProxyDialer {
    refs: Arc<ArcSwap<Refs>>,
    sources: Arc<Sources>,
}

impl ProxyDialer {
    pub fn new(refs: Arc<ArcSwap<Refs>>, sources: Arc<Sources>) -> Arc<Self> {
        Arc::new(Self { refs, sources })
    }

    /// This dialer as the options and routes of core's clients take it.
    pub fn dialers(self: &Arc<Self>) -> Dialers {
        Dialers(Arc::clone(self) as Arc<dyn Dialer>)
    }

    /// The credentials of `p` as its sources give them now.
    async fn credentials(&self, p: &ProxyRef) -> Result<Option<(String, String)>, String> {
        let Some(auth) = &p.def.authentication else {
            return Ok(None);
        };
        let names: Vec<String> = auth.secret_fields().map(|(_, n)| n.clone()).collect();
        let values = self
            .sources
            .values(&names)
            .await
            .map_err(|e| format!("its credentials can't be read: {e}"))?;
        let username = match auth {
            ProxyAuth::PlainUsername { username, .. } => username.clone(),
            ProxyAuth::SecretUsername { username_secret, .. } => values
                .get(username_secret)
                .cloned()
                .ok_or("its username secret has no value")?,
        };
        let password = values
            .get(auth.password_secret())
            .cloned()
            .ok_or("its password secret has no value")?;
        Ok(Some((username, password)))
    }

    /// Proxy `id` as a stream route, read now: its credentials only with the definition they
    /// were read for, so a proxy edited meanwhile never gets them on its old endpoint.
    async fn route(&self, id: &str) -> Result<StreamRoute, String> {
        let now = || self.refs.load().proxies.get(id).cloned();
        let p = now().ok_or("it doesn't exist")?;
        let credentials = self.credentials(&p).await?;
        if now().as_ref() != Some(&p) {
            return Err("its definition changed while its credentials were read; try again".into());
        }
        let msg = |e: anyhow::Error| format!("{e:#}");
        Ok(match p.def.protocol {
            ProxyProtocol::Socks5 => {
                StreamRoute::Socks5(Socks5::new(p.def.address, credentials).map_err(msg)?)
            }
            ProxyProtocol::Http => {
                StreamRoute::Connect(HttpConnect::new(p.def.address, None, credentials).map_err(msg)?)
            }
            ProxyProtocol::Https => {
                let roots = picket_download::client::store_roots(
                    p.trust.pem.as_deref(),
                    p.trust.mozilla_roots,
                    &[],
                    "the proxy's trust store",
                )
                .map_err(msg)?;
                let tls = ProxyTls::new(p.def.tls_server_name.as_deref(), roots).map_err(msg)?;
                StreamRoute::Connect(HttpConnect::new(p.def.address, Some(tls), credentials).map_err(msg)?)
            }
        })
    }

    /// Opens a tunnel through proxy `id` to `destination` by `deadline`.
    pub async fn tunnel(&self, id: &str, destination: SocketAddr, deadline: Instant) -> io::Result<Tunnel> {
        let fail = |e: String| io::Error::other(format!("proxy {id}: {e}"));
        // Reading the proxy (its credentials from their sources) is bounded by the same deadline.
        let route = tokio::time::timeout_at(deadline, self.route(id))
            .await
            .map_err(|_| fail("its definition and credentials weren't read in time".into()))?
            .map_err(fail)?;
        route
            .connect(Destination::Address(destination), deadline)
            .await
            .map_err(|e| fail(e.to_string()))
    }
}

impl Dialer for ProxyDialer {
    fn dial(
        &self,
        proxy: &str,
        destination: SocketAddr,
        deadline: Instant,
    ) -> BoxFuture<'static, io::Result<Tunnel>> {
        let (refs, sources, proxy) = (
            Arc::clone(&self.refs),
            Arc::clone(&self.sources),
            proxy.to_owned(),
        );
        Box::pin(async move {
            ProxyDialer { refs, sources }
                .tunnel(&proxy, destination, deadline)
                .await
        })
    }
}
