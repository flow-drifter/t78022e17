//! Resolve the provider's current route for each check, and the roots its downloads trust: the
//! provider's trust store when it names one, alone or beside Mozilla's roots as the store says
//! (decision record 0220, #73); and an SQS queue's route for each signed operation, through the
//! queue's proxy with the public roots. An HTTPS proxy's own certificate is checked against the
//! proxy's trust store, apart from the destination's inside its tunnel.
use std::sync::Arc;

use anyhow::{Result, bail, ensure};
use picket_proxy::Credentials;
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

/// A check keeps its selected route.
#[derive(Clone)]
pub(super) enum Selection {
    Check {
        proxy: Option<String>,
        revision: RouteRevision,
    },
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
            let Selection::Check {
                proxy,
                revision: expected,
            } = selection;
            ensure!(proxy == selected && expected == revision, route_changed());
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
pub(super) struct ProviderRoute {
    snapshot: RouteSnapshot,
    proxy: Option<HttpRoute>,
    resolver: Option<ResolverGroup>,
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
        Ok(Self {
            snapshot: stored,
            proxy,
            resolver,
        })
    }

    fn guard(&self, config: ConfigStore, provider: String) -> RouteGuard {
        let expected = self.snapshot.revision;
        let selected = self.snapshot.definition.as_ref().map(|p| p.id.clone());
        let direct = selected.is_none();
        let resolver = self.resolver.clone().map(Arc::new);
        RouteGuard::new(move || {
            let config = config.clone();
            let expected_resolver = resolver.clone();
            let (id, selected) = (provider.clone(), selected.clone());
            async move {
                // Local secret rotation advances proxy_gen in the same transaction.
                // Admission reads only route metadata. External credentials were resolved
                // once for this operation before it took a pool.
                let current = config
                    .db()
                    .read(move |db| -> Result<bool> {
                        Ok(db.query_row(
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
        Some(
            auth.credentials(|n| values.get(n).cloned())
                .map_err(|e| anyhow::anyhow!("Proxy credentials are unavailable: {e}"))?,
        )
    } else {
        None
    };
    let basic = credentials.clone().and_then(Credentials::basic);
    match proxy.protocol {
        ProxyProtocol::Socks5 => Ok(HttpRoute::Socks5(Socks5::new(proxy.address, basic)?)),
        ProxyProtocol::Http | ProxyProtocol::Https => HttpRoute::connect_proxy(
            proxy.address,
            proxy.protocol == ProxyProtocol::Https,
            proxy.tls_server_name.as_deref(),
            basic,
        )?
        // Only the proxy's own certificate: destinations keep the provider's roots.
        .with_proxy_trust_store(proxy_trust_store),
        ProxyProtocol::MtlsTunnel => {
            let (
                Some(ProxyAuth::ClientCertificate {
                    client_certificate, ..
                }),
                Some(Credentials::ClientKey(key)),
            ) = (&proxy.authentication, credentials)
            else {
                bail!("an mTLS relay needs its client certificate and key");
            };
            // The relay's own certificate, checked against its trust store (the public roots
            // without one); destinations keep the provider's roots inside its tunnel.
            let roots = crate::modules::download::client::store_roots(
                proxy_trust_store.as_ref().map(|t| t.pem.as_str()),
                proxy_trust_store.as_ref().is_some_and(|t| t.mozilla_roots),
                &[],
                "the proxy's trust store",
            )?;
            Ok(HttpRoute::Relay(picket_proxy::MtlsTunnel::new(
                proxy.address,
                proxy.tls_server_name.as_deref(),
                roots,
                client_certificate,
                &key,
            )?))
        }
    }
}

/// A provider's download pool, for the route it was built for.
pub(super) type ProviderPool = (Arc<ProviderRoute>, Http);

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
        let slot = pool.entry(provider.to_owned());
        if let std::collections::hash_map::Entry::Occupied(slot) = &slot {
            let (previous, http) = slot.get();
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
            trust_store: route.snapshot.trust_store.pem.clone(),
            mozilla_roots: route.snapshot.trust_store.mozilla_roots,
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
        slot.insert_entry((route, http.clone()));
        Ok(http)
    }

    /// The HTTP client of an SQS queue's task: through the queue's proxy (no direct fallback),
    /// with the public roots. Each connection is admitted only while the task still owns the
    /// queue ([`PollOwner::is_current`]: a change to the queue or its proxy gives it a new
    /// generation).
    pub(super) async fn queue_http(&self, state: &SharedState, owner: Arc<PollOwner>) -> Result<Http> {
        let route = Arc::new(QueueRoute::load(&state.config, owner).await?);
        let mut pools = self
            .queue_pools
            .lock()
            .map_err(|_| anyhow::anyhow!("SQS HTTP pool unavailable"))?;
        if let Some((previous, http)) = pools.get(route.owner.id())
            && previous == &route
        {
            return Ok(http.clone());
        }
        let direct = route.proxy.is_none();
        let resolver = route.resolver.clone().map(Arc::new);
        let (config, guard_owner) = (state.config.clone(), Arc::clone(&route.owner));
        let guard = RouteGuard::new(move || {
            let (config, owner, expected) = (config.clone(), Arc::clone(&guard_owner), resolver.clone());
            async move {
                let current = config.db().read(move |db| owner.is_current(db)).await;
                let resolver_matches = !direct || expected.as_deref() == direct_resolver(&config).as_ref();
                match current {
                    Ok(true) if resolver_matches => Ok(()),
                    Ok(_) => Err(HttpError::RouteChanged),
                    Err(_) => Err(HttpError::Refused("SQS queue route is unavailable".into())),
                }
            }
        });
        let opts = HttpOptions {
            proxy: route.proxy.clone(),
            resolver: route.resolver.clone(),
            trust_store: Roots::default().pem,
            mozilla_roots: Roots::default().mozilla_roots,
            route_guard: Some(guard),
            // Its requests tell core whether they reached the proxy (#303).
            proxy_watch: route.definition.as_ref().map(|p| ProxyWatch {
                proxy: p.id.clone(),
                dialer: state.config.dialer(),
            }),
            ..self.http_opts.clone()
        };
        let http = match &self.transport {
            Some(factory) => factory.build(opts)?,
            None => Http::new(opts)?,
        };
        pools.insert(route.owner.id().to_owned(), (route, http.clone()));
        Ok(http)
    }

    /// Drops the pools of queues no task polls.
    pub(super) fn retain_queue_pools(&self, keep: impl Fn(&str) -> bool) {
        if let Ok(mut pools) = self.queue_pools.lock() {
            pools.retain(|q, _| keep(q));
        }
    }
}

/// An SQS queue's route: its proxy (and that proxy's trust store) as stored while the task owns
/// the queue, or a direct connection with core's resolver.
#[derive(PartialEq)]
pub(super) struct QueueRoute {
    owner: Arc<PollOwner>,
    definition: Option<ProxyDef>,
    proxy_trust_store: Option<ProxyTrust>,
    proxy: Option<HttpRoute>,
    resolver: Option<ResolverGroup>,
}

impl QueueRoute {
    async fn load(config: &ConfigStore, owner: Arc<PollOwner>) -> Result<Self> {
        let read = |owner: Arc<PollOwner>| async move {
            config
                .db()
                .read(move |db| {
                    let tx = db.unchecked_transaction()?;
                    ensure!(owner.is_current(&tx)?, route_changed());
                    let Some(proxy) = &owner.queue.proxy else {
                        return Ok((None, None));
                    };
                    let (body, pem, mozilla): (String, Option<String>, Option<bool>) = tx
                        .query_row(
                            "SELECT p.body_json, t.pem, t.mozilla_roots FROM proxies p
                             LEFT JOIN trust_stores t ON t.id = json_extract(p.body_json, '$.trust_store')
                             WHERE p.id = ?1",
                            [proxy],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                        )
                        .optional()?
                        .ok_or_else(|| anyhow::anyhow!("selected proxy does not exist"))?;
                    let def: ProxyDef = serde_json::from_str(&body)?;
                    let trust = def.trust_store.as_ref().map(|_| ProxyTrust {
                        pem: pem.unwrap_or_default(),
                        mozilla_roots: mozilla.unwrap_or(false),
                    });
                    Ok((Some(def), trust))
                })
                .await
        };
        let (definition, proxy_trust_store) = read(Arc::clone(&owner)).await?;
        let (proxy, resolver) = match &definition {
            Some(def) => {
                let route = resolve_proxy(config, def, proxy_trust_store.clone()).await?;
                if def.authentication.is_some() {
                    // An external source can finish after a route edit has committed.
                    ensure!(
                        read(Arc::clone(&owner)).await? == (definition.clone(), proxy_trust_store.clone()),
                        route_changed()
                    );
                }
                (Some(route), None)
            }
            None => (None, direct_resolver(config)),
        };
        Ok(Self {
            owner,
            definition,
            proxy_trust_store,
            proxy,
            resolver,
        })
    }
}
