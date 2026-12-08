//! Resolve the provider's current route for each check and signed SQS operation, and the roots
//! its downloads trust: the provider's trust store when it names one, alone or beside Mozilla's
//! roots as the store says (decision record 0220, #73). SQS keeps the public roots: the store is for the feed's own servers, not AWS. An HTTPS
//! proxy's own certificate is checked against the proxy's trust store, apart from the
//! destination's inside its tunnel.
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use rusqlite::OptionalExtension;

use super::{Feeds, sqs::PollOwner};
use crate::config::ConfigStore;
use crate::config::model::{ProxyAuth, ProxyDef, ProxyProtocol};
use crate::config::trust::Roots;
use crate::error::CoreError;
use crate::modules::download::client::{
    Http, HttpError, HttpOptions, HttpRoute, ProxyTrust, ProxyWatch, RouteGuard, Socks5,
};
use crate::settings::ResolverGroup;
use crate::state::SharedState;

/// A check keeps its selected route. A live queue task may adopt route edits while it
/// still owns the persisted provider and trigger.
#[derive(Clone)]
pub(super) enum Selection {
    Check {
        proxy: Option<String>,
        revision: RouteRevision,
    },
    Sqs(Arc<PollOwner>),
}

#[derive(PartialEq)]
struct RouteSnapshot {
    definition: Option<ProxyDef>,
    revision: RouteRevision,
    /// The provider's trust store as PEM and flag (`config::trust::Roots`; nothing is trusted
    /// when the store it names is gone); the public roots without one.
    trust_store: Roots,
    /// The selected HTTPS proxy's trust store, likewise; `None` for the public roots.
    proxy_trust_store: Option<ProxyTrust>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct RouteRevision {
    pub(super) creation_gen: Option<i64>,
    pub(super) proxy_gen: i64,
}

pub(super) fn route_changed() -> CoreError {
    CoreError::Conflict("The provider selection or outbound route changed. Retry the request.".into())
}

async fn snapshot(config: &ConfigStore, provider: &str, selection: Selection) -> Result<RouteSnapshot> {
    let id = provider.to_owned();
    config
        .db()
        .read(move |db| {
            // Both ownership and route must refer to the same committed configuration.
            let tx = db.unchecked_transaction()?;
            if let Selection::Sqs(owner) = &selection {
                ensure!(
                    owner.is_current(&tx)?,
                    "SQS task no longer owns this provider and trigger"
                );
            }
            let (selected, body, creation_gen, proxy_gen, store, pem, proxy_pem, mozilla, proxy_mozilla) = tx
                .query_row(
                    "SELECT f.proxy_id, p.body_json, s.creation_gen, coalesce(s.proxy_gen, 0),
                            f.trust_store_id, t.pem, pt.pem, t.mozilla_roots, pt.mozilla_roots
                     FROM feed_providers f LEFT JOIN proxies p ON p.id = f.proxy_id
                     LEFT JOIN trust_stores t ON t.id = f.trust_store_id
                     LEFT JOIN trust_stores pt ON pt.id = json_extract(p.body_json, '$.trust_store')
                     LEFT JOIN feed_provider_state s ON s.provider_id = f.id WHERE f.id = ?1",
                    [id],
                    |row| {
                        Ok((
                            row.get::<_, Option<String>>(0)?,
                            row.get::<_, Option<String>>(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get::<_, Option<String>>(4)?,
                            row.get::<_, Option<String>>(5)?,
                            row.get::<_, Option<String>>(6)?,
                            row.get::<_, Option<bool>>(7)?,
                            row.get::<_, Option<bool>>(8)?,
                        ))
                    },
                )
                .optional()?
                .ok_or_else(route_changed)?;
            let revision = RouteRevision {
                creation_gen,
                proxy_gen,
            };
            if let Selection::Check {
                proxy,
                revision: expected,
            } = selection
            {
                ensure!(proxy == selected && expected == revision, route_changed());
            }
            let definition: Option<ProxyDef> = match (selected, body) {
                (None, _) => None,
                (Some(_), Some(body)) => Some(serde_json::from_str(&body)?),
                (Some(_), None) => bail!("selected proxy does not exist"),
            };
            let trust_store = match store {
                Some(_) => Roots::of_store(pem.as_deref(), mozilla.unwrap_or(false)),
                None => Roots::default(),
            };
            let proxy_trust_store =
                definition
                    .as_ref()
                    .and_then(|d| d.trust_store.as_ref())
                    .map(|_| ProxyTrust {
                        pem: proxy_pem.unwrap_or_default(),
                        mozilla_roots: proxy_mozilla.unwrap_or(false),
                    });
            Ok(RouteSnapshot {
                definition,
                revision,
                trust_store,
                proxy_trust_store,
            })
        })
        .await
}

/// The effective route a concrete client is allowed to use. Keep its provider generation
/// even when successive proxy definitions happen to have the same address and credentials.
#[derive(PartialEq)]
struct ProviderRoute {
    snapshot: RouteSnapshot,
    proxy: Option<HttpRoute>,
    resolver: Option<ResolverGroup>,
    owner: Option<Arc<PollOwner>>,
    /// The roots its requests trust: the trust store for downloads, the public roots
    /// (`Roots::default()`) for SQS.
    trust_store: Roots,
}

/// Core's resolver as a direct route uses it now: the `resolver` setting's group resolved to
/// its members (#11, `ConfigStore::refs`), so an edit to the group or one of its upstreams is a
/// route change too.
pub(super) fn direct_resolver(config: &ConfigStore) -> Option<ResolverGroup> {
    config.core_resolver()
}

impl ProviderRoute {
    async fn load(config: &ConfigStore, provider: &str, selection: Selection) -> Result<Self> {
        let stored = snapshot(config, provider, selection.clone()).await?;
        let (proxy, resolver) = match &stored.definition {
            Some(def) => {
                let route = resolve_proxy(config, def, stored.proxy_trust_store.clone()).await?;
                if def.authentication.is_some() {
                    // An external source can finish after a route edit has committed.
                    ensure!(
                        snapshot(config, provider, selection.clone()).await? == stored,
                        route_changed()
                    );
                }
                (Some(route), None)
            }
            None => (None, direct_resolver(config)),
        };
        let (owner, trust_store) = match selection {
            Selection::Sqs(owner) => (Some(owner), Roots::default()),
            Selection::Check { .. } => (None, stored.trust_store.clone()),
        };
        Ok(Self {
            snapshot: stored,
            proxy,
            resolver,
            owner,
            trust_store,
        })
    }

    fn guard(&self, config: ConfigStore, provider: String) -> RouteGuard {
        let expected = self.snapshot.revision;
        let selected = self.snapshot.definition.as_ref().map(|p| p.id.clone());
        let owner = self.owner.clone();
        let direct = selected.is_none();
        let resolver = self.resolver.clone().map(Arc::new);
        RouteGuard::new(move || {
            let config = config.clone();
            let expected_resolver = resolver.clone();
            let (id, selected, owner) = (provider.clone(), selected.clone(), owner.clone());
            async move {
                // Local secret rotation advances proxy_gen in the same transaction.
                // Admission reads only route metadata. External credentials were resolved
                // once for this operation before it took a pool.
                let current = config
                    .db()
                    .read(move |db| -> Result<bool> {
                        let tx = db.unchecked_transaction()?;
                        if let Some(owner) = owner
                            && !owner.is_current(&tx)?
                        {
                            return Ok(false);
                        }
                        Ok(tx.query_row(
                            "SELECT EXISTS (SELECT 1 FROM feed_providers f
                         LEFT JOIN feed_provider_state s ON s.provider_id = f.id
                         WHERE f.id = ?1 AND f.proxy_id IS ?2 AND s.creation_gen IS ?3
                         AND coalesce(s.proxy_gen, 0) = ?4)",
                            rusqlite::params![id, selected, expected.creation_gen, expected.proxy_gen],
                            |row| row.get(0),
                        )?)
                    })
                    .await;
                let resolver_matches =
                    !direct || expected_resolver.as_deref() == direct_resolver(&config).as_ref();
                match current {
                    Ok(true) if resolver_matches => Ok(()),
                    Ok(_) => Err(HttpError::RouteChanged),
                    Err(_) => Err(HttpError::Refused("provider route is unavailable".into())),
                }
            }
        })
    }
}

pub(crate) async fn resolve_proxy(
    config: &ConfigStore,
    proxy: &ProxyDef,
    proxy_trust_store: Option<ProxyTrust>,
) -> Result<HttpRoute> {
    let credentials = if let Some(auth) = &proxy.authentication {
        let values = config
            .secret_values(auth.secret_fields().map(|(_, name)| name.clone()).collect())
            .await?;
        picket_lookup::secrets::remember_values(&values);
        let username = match auth {
            ProxyAuth::PlainUsername { username, .. } => username,
            ProxyAuth::SecretUsername { username_secret, .. } => values
                .get(username_secret)
                .context("Proxy username secret is unavailable")?,
        };
        let password = values
            .get(auth.password_secret())
            .context("Proxy password secret is unavailable")?;
        Some((username.clone(), password.clone()))
    } else {
        None
    };
    match proxy.protocol {
        ProxyProtocol::Socks5 => Ok(HttpRoute::Socks5(Socks5::new(proxy.address, credentials)?)),
        ProxyProtocol::Http | ProxyProtocol::Https => HttpRoute::connect_proxy(
            proxy.address,
            proxy.protocol == ProxyProtocol::Https,
            proxy.tls_server_name.as_deref(),
            credentials,
        )?
        // Only the proxy's own certificate: destinations keep the provider's roots.
        .with_proxy_trust_store(proxy_trust_store),
    }
}

/// Poll ownership is checked on each SQS connection. A download does not own that trigger.
#[derive(Default)]
pub(super) struct ProviderPools {
    downloads: Option<(Arc<ProviderRoute>, Http)>,
    sqs: Option<(Arc<ProviderRoute>, Http)>,
}

impl ProviderPools {
    pub(super) fn forget_sqs(&mut self) {
        self.sqs = None;
    }
}

impl Feeds {
    pub(super) async fn provider_http(
        &self,
        state: &SharedState,
        provider: &str,
        selection: Selection,
    ) -> Result<Http> {
        let route = Arc::new(ProviderRoute::load(&state.config, provider, selection).await?);
        let mut pool = self
            .provider_pools
            .lock()
            .map_err(|_| anyhow::anyhow!("provider HTTP pool unavailable"))?;
        let pools = pool.entry(provider.to_owned()).or_default();
        let slot = if route.owner.is_some() {
            &mut pools.sqs
        } else {
            &mut pools.downloads
        };
        if let Some((previous, http)) = slot {
            if previous == &route {
                return Ok(http.clone());
            }
            ensure!(
                previous.snapshot.revision <= route.snapshot.revision,
                route_changed()
            );
        }
        let opts = HttpOptions {
            proxy: route.proxy.clone(),
            resolver: route.resolver.clone(),
            trust_store: route.trust_store.pem.clone(),
            mozilla_roots: route.trust_store.mozilla_roots,
            route_guard: Some(route.guard(state.config.clone(), provider.to_owned())),
            // Its requests tell core whether they reached the proxy (#303).
            proxy_watch: route.snapshot.definition.as_ref().map(|p| ProxyWatch {
                proxy: p.id.clone(),
                dialer: state.config.dialer(),
            }),
            ..self.http_opts.clone()
        };
        let http = match &self.transport {
            Some(factory) => factory.build(opts)?,
            None => Http::new(opts)?,
        };
        *slot = Some((route, http.clone()));
        Ok(http)
    }
}
