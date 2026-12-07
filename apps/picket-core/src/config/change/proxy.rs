//! Proxies (#38): named routes for outbound connections.
//!
//! - **Validation.** A proxy is never deleted while a feed provider uses it.
//! - **Storage.** The `proxies` row.
//! - **Sets off.** A change to how the proxy connects (address, protocol, authentication, TLS
//!   name or trust store) gives every feed provider that uses it a new route
//!   ([`SetOff::ProviderRoute`]).

use anyhow::Result;
use rusqlite::Transaction;
use serde_json::Value;

use super::{Cascade, Decode, Handler, SetOff, invalidate_provider_route, parse, with_path_id};
use crate::config::model::{EntityKind, Model, ProxyDef};
use crate::config::store::write_proxy;
use crate::error::{CoreError, CoreResult};

pub(crate) struct Proxy;

impl Handler for Proxy {
    const KIND: EntityKind = EntityKind::Proxy;
    type Def = ProxyDef;

    fn decode(_m: &Model, body: Value, cx: &mut Decode) -> CoreResult<ProxyDef> {
        parse(Self::KIND, with_path_id(body, cx.path_id()))
    }

    fn id(def: &mut ProxyDef) -> &mut String {
        &mut def.id
    }

    fn store(m: &mut Model, id: &str, p: ProxyDef, _cx: &mut Decode) -> CoreResult<()> {
        m.proxies.insert(id.into(), p);
        Ok(())
    }

    fn refuse_delete(before: &Model, id: &str) -> CoreResult<()> {
        let users: Vec<_> = before
            .feed_providers
            .values()
            .filter(|p| p.proxy.as_deref() == Some(id))
            .map(|p| p.id.as_str())
            .collect();
        if users.is_empty() {
            Ok(())
        } else {
            Err(CoreError::Conflict(format!(
                "proxy {id:?} is used by feed providers {}",
                users.join(", ")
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
            invalidate_consumers(tx, id, set_off)?;
        }
        Ok(())
    }

    fn delete_rows(tx: &Transaction<'_>, id: &str) -> Result<()> {
        tx.execute("DELETE FROM proxies WHERE id = ?1", [id])?;
        Ok(())
    }
}

/// Discards in-flight observations and HTTP validators of every consumer of a changed route.
pub(super) fn invalidate_consumers(
    tx: &Transaction<'_>,
    proxy: &str,
    set_off: &mut Vec<SetOff>,
) -> Result<()> {
    let mut providers = tx.prepare("SELECT id FROM feed_providers WHERE proxy_id = ?1")?;
    let ids: Vec<String> = providers
        .query_map([proxy], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<_>>()?;
    for id in ids {
        invalidate_provider_route(tx, &id, set_off)?;
    }
    Ok(())
}
