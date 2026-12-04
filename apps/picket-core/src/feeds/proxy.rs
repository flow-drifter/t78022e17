//! Resolve the provider's current route for each check and signed SQS operation.
use anyhow::{Context, Result, bail, ensure};
use rusqlite::OptionalExtension;

use super::Feeds;
use crate::config::model::{ProxyAuth, ProxyDef};
use crate::modules::download::client::{Http, HttpOptions, Socks5};
use crate::state::SharedState;

/// A scheduled check keeps its selected route. Queue operations read the live selection.
pub(super) enum Selection<'a> {
    Check(&'a Option<String>),
    Current,
}

impl Feeds {
    pub(super) async fn provider_http(
        &self,
        state: &SharedState,
        provider: &str,
        selection: Selection<'_>,
    ) -> Result<Http> {
        let expected = match selection {
            Selection::Check(id) => Some(id.clone()),
            Selection::Current => None,
        };
        let id = provider.to_owned();
        let def = state
            .db
            .read(move |db| {
                // A missing provider or proxy must fail closed. Only an explicit NULL selection
                // denotes the direct route.
                let (selected, body) = db
                    .query_row(
                        "SELECT f.proxy_id, p.body_json FROM feed_providers f
                 LEFT JOIN proxies p ON p.id = f.proxy_id WHERE f.id = ?1",
                        [id],
                        |row| Ok((row.get::<_, Option<String>>(0)?, row.get::<_, Option<String>>(1)?)),
                    )
                    .optional()?
                    .context("feed provider no longer exists")?;
                ensure!(
                    expected.as_ref().is_none_or(|route| route == &selected),
                    "provider route changed during the check"
                );
                match (selected, body) {
                    (None, _) => Ok(None),
                    (Some(_), Some(body)) => Ok(Some(serde_json::from_str::<ProxyDef>(&body)?)),
                    (Some(_), None) => bail!("selected SOCKS5 proxy does not exist"),
                }
            })
            .await?;
        let Some(def) = def else {
            return self.http(&state.settings().resolver);
        };
        let credentials = if let Some(auth) = &def.authentication {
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
            Some((username.clone(), password.clone()))
        } else {
            None
        };
        let route = Socks5::new(def.address, credentials)?;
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
