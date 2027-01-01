//! Proxies (#38): named routes for outbound connections.
//!
//! - **Validation.** An mTLS tunnel's client certificate is stored normalized, as a trust
//!   store's PEM is (#354). A proxy is never deleted while a feed provider, an SQS queue, an upstream
//!   group or a lookup provider uses it (#66); the refusal names them.
//! - **Storage.** The `proxies` row.
//! - **Sets off.** A change to how the proxy connects (address, protocol, authentication, TLS
//!   name or trust store) gives every feed provider that uses it a new route
//!   ([`SetOff::ProviderRoute`]), and every SQS queue that uses it a new poll generation.

use anyhow::Result;
use rusqlite::Transaction;
use serde_json::Value;

use super::{Cascade, Decode, Handler, SetOff, invalidate_provider_route, parse, with_path_id};
use crate::config::model::{EntityKind, Model, ProxyAuth, ProxyDef};
use crate::config::store::write_proxy;
use crate::error::{CoreError, CoreResult};

pub(crate) struct Proxy;

impl Handler for Proxy {
    const KIND: EntityKind = EntityKind::Proxy;
    type Def = ProxyDef;

    fn decode(_m: &Model, body: Value, cx: &mut Decode) -> CoreResult<ProxyDef> {
        let mut p: ProxyDef = parse(Self::KIND, with_path_id(body, cx.path_id()))?;
        // Stored as plain PEM, so the tunnel's PEM reader takes exactly what validation took.
        if let Some(ProxyAuth::ClientCertificate {
            client_certificate, ..
        }) = &mut p.authentication
        {
            *client_certificate = crate::config::trust::normalized(client_certificate);
        }
        Ok(p)
    }

    fn id(def: &mut ProxyDef) -> &mut String {
        &mut def.id
    }

    fn store(m: &mut Model, id: &str, p: ProxyDef, _cx: &mut Decode) -> CoreResult<()> {
        m.proxies.insert(id.into(), p);
        Ok(())
    }

    fn refuse_delete(before: &Model, id: &str) -> CoreResult<()> {
        let named = |kind: &str, names: Vec<&str>| {
            (!names.is_empty()).then(|| format!("{kind} {}", names.join(", ")))
        };
        let uses = |p: &Option<String>| p.as_deref() == Some(id);
        let users: Vec<String> = [
            named(
                "feed providers",
                before
                    .feed_providers
                    .values()
                    .filter(|p| uses(&p.proxy))
                    .map(|p| p.name.as_str())
                    .collect(),
            ),
            named(
                "SQS queues",
                before
                    .sqs_queues
                    .values()
                    .filter(|q| uses(&q.proxy))
                    .map(|q| q.name.as_str())
                    .collect(),
            ),
            named(
                "upstream groups",
                before
                    .upstream_groups
                    .values()
                    .filter(|g| uses(&g.proxy))
                    .map(|g| g.name.as_str())
                    .collect(),
            ),
            named(
                "lookup providers",
                before
                    .lookup_providers
                    .values()
                    .filter(|p| crate::config::shared::provider_proxy(p) == Some(id))
                    .map(|p| p.name.as_str())
                    .collect(),
            ),
        ]
        .into_iter()
        .flatten()
        .collect();
        if users.is_empty() {
            Ok(())
        } else {
            Err(CoreError::Conflict(format!(
                "proxy {:?} is used by {}",
                before.proxies.get(id).map_or(id, |p| &p.name),
                users.join("; ")
            )))
        }
    }

    fn remove(m: &mut Model, id: &str, _cascade: &mut Cascade) {
        m.proxies.remove(id);
    }

    fn write(tx: &Transaction<'_>, m: &Model, id: &str) -> Result<()> {
        write_proxy(tx, &m.proxies[id])
    }

    fn persist(
        tx: &Transaction<'_>,
        _now: jiff::Timestamp,
        before: &Model,
        after: &Model,
        id: &str,
        set_off: &mut Vec<SetOff>,
    ) -> Result<()> {
        let proxy = &after.proxies[id];
        write_proxy(tx, proxy)?;
        if before.proxies.get(id).is_some_and(|old| {
            old.address != proxy.address
                || old.authentication != proxy.authentication
                || old.protocol != proxy.protocol
                || old.tls_server_name != proxy.tls_server_name
                || old.trust_store != proxy.trust_store
        }) {
            invalidate_consumers(tx, after, id, set_off)?;
        }
        Ok(())
    }

    fn delete_rows(tx: &Transaction<'_>, _now: jiff::Timestamp, id: &str) -> Result<()> {
        tx.execute("DELETE FROM proxies WHERE id = ?1", [id])?;
        Ok(())
    }
}

/// Discards in-flight observations and HTTP validators of every consumer of a changed route.
pub(super) fn invalidate_consumers(
    tx: &Transaction<'_>,
    m: &Model,
    proxy: &str,
    set_off: &mut Vec<SetOff>,
) -> Result<()> {
    let mut providers = tx.prepare("SELECT id FROM feed_providers WHERE proxy_id = ?1")?;
    let ids: Vec<String> = providers
        .query_map([proxy], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<_>>()?;
    for id in ids {
        invalidate_provider_route(tx, m, &id, set_off)?;
    }
    let mut queues = tx.prepare("SELECT id FROM sqs_queues WHERE proxy_id = ?1")?;
    let ids: Vec<String> = queues
        .query_map([proxy], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<_>>()?;
    for id in ids {
        super::sqs_queue::new_gen(tx, &id)?;
    }
    Ok(())
}
