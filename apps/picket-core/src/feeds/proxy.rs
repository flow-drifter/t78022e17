//! Resolve the provider's current route for each check and signed SQS operation.
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use rusqlite::OptionalExtension;

use super::{Feeds, sqs::PollOwner};
use crate::config::model::{ProxyAuth, ProxyDef};
use crate::modules::download::client::{Http, HttpOptions, Socks5};
use crate::state::SharedState;

/// A check keeps its selected route. A live queue task may adopt route edits while it
/// still owns the persisted provider and trigger.
#[derive(Clone)]
pub(super) enum Selection {
    Check(Option<String>),
    Sqs(Arc<PollOwner>),
}

#[derive(PartialEq)]
struct ProxySnapshot {
    definition: ProxyDef,
    creation_gen: Option<i64>,
    proxy_gen: i64,
}

async fn snapshot(
    state: &SharedState,
    provider: &str,
    selection: Selection,
) -> Result<Option<ProxySnapshot>> {
    let id = provider.to_owned();
    state
        .db
        .read(move |db| {
            // Both ownership and route must refer to the same committed configuration.
            let tx = db.unchecked_transaction()?;
            if let Selection::Sqs(owner) = &selection {
                ensure!(
                    owner.is_current(&tx)?,
                    "SQS task no longer owns this provider and trigger"
                );
            }
            let (selected, body, creation_gen, proxy_gen) = tx
                .query_row(
                    "SELECT f.proxy_id, p.body_json, s.creation_gen, coalesce(s.proxy_gen, 0)
                     FROM feed_providers f LEFT JOIN proxies p ON p.id = f.proxy_id
                     LEFT JOIN feed_provider_state s ON s.provider_id = f.id WHERE f.id = ?1",
                    [id],
                    |row| {
                        Ok((
                            row.get::<_, Option<String>>(0)?,
                            row.get::<_, Option<String>>(1)?,
                            row.get(2)?,
                            row.get(3)?,
                        ))
                    },
                )
                .optional()?
                .context("feed provider no longer exists")?;
            if let Selection::Check(expected) = selection {
                ensure!(expected == selected, "provider route changed during the check");
            }
            match (selected, body) {
                (None, _) => Ok(None),
                (Some(_), Some(body)) => Ok(Some(ProxySnapshot {
                    definition: serde_json::from_str(&body)?,
                    creation_gen,
                    proxy_gen,
                })),
                (Some(_), None) => bail!("selected SOCKS5 proxy does not exist"),
            }
        })
        .await
}

impl Feeds {
    pub(super) async fn provider_http(
        &self,
        state: &SharedState,
        provider: &str,
        selection: Selection,
    ) -> Result<Http> {
        let Some(route) = snapshot(state, provider, selection.clone()).await? else {
            return self.http(&state.settings().resolver);
        };
        let credentials = if let Some(auth) = &route.definition.authentication {
            let values = state
                .config
                .secret_values(auth.secret_fields().map(|(_, name)| name.clone()).collect())
                .await?;
            picket_lookup::secrets::remember_values(&values);
            let username = match auth {
                ProxyAuth::PlainUsername { username, .. } => username,
                ProxyAuth::SecretUsername { username_secret, .. } => values
                    .get(username_secret)
                    .context("SOCKS5 username secret is unavailable")?,
            };
            let password = values
                .get(auth.password_secret())
                .context("SOCKS5 password secret is unavailable")?;
            // Secret sources can be asynchronous and external. Discard their answer if
            // a cutover committed while we were reading it, before it can reach a socket.
            ensure!(
                snapshot(state, provider, selection).await?.as_ref() == Some(&route),
                "provider proxy changed while resolving its credentials"
            );
            Some((username.clone(), password.clone()))
        } else {
            None
        };
        let route = Socks5::new(route.definition.address, credentials)?;
        let mut pool = self
            .proxied_http
            .lock()
            .map_err(|_| anyhow::anyhow!("provider HTTP pool unavailable"))?;
        if let Some((previous, http)) = pool.get(provider)
            && previous == &route
        {
            return Ok(http.clone());
        }
        let opts = HttpOptions {
            proxy: Some(route.clone()),
            resolver: None,
            ..self.http_opts.clone()
        };
        let http = match &self.transport {
            Some(factory) => factory.build(opts)?,
            None => Http::new(opts)?,
        };
        pool.insert(provider.to_owned(), (route, http.clone()));
        Ok(http)
    }
}
