//! Trust stores (decision record 0220): named sets of CA certificates.
//!
//! - **Validation.** The PEM is stored normalized; the certificate summaries are read-only. A
//!   store is never deleted while something trusts it (its "Used by", [`refs`]).
//! - **Storage.** The `trust_stores` row.
//! - **Sets off.** New certificates give every feed provider that trusts the store, directly
//!   or through its HTTPS proxy, a new route ([`SetOff::ProviderRoute`]), and every UniFi
//!   controller that trusts it a new generation.

use anyhow::Result;
use rusqlite::Transaction;
use serde_json::Value;

use super::{Cascade, Decode, Handler, SetOff, invalidate_provider_route, parse, with_path_id};
use crate::config::model::{EntityKind, Model, TrustStoreDef};
use crate::config::refs;
use crate::config::store::write_trust_store;
use crate::error::{CoreError, CoreResult};

pub(crate) struct TrustStore;

impl Handler for TrustStore {
    const KIND: EntityKind = EntityKind::TrustStore;
    type Def = TrustStoreDef;

    fn decode(_m: &Model, body: Value, cx: &mut Decode) -> CoreResult<TrustStoreDef> {
        let mut t: TrustStoreDef = parse(Self::KIND, with_path_id(body, cx.path_id()))?;
        // Read-only: what a read shows of the certificates is worked out from the PEM.
        t.certificates.clear();
        // Stored as plain PEM, so every reader takes exactly what validation took.
        t.pem = crate::config::trust::normalized(&t.pem);
        Ok(t)
    }

    fn id(def: &mut TrustStoreDef) -> &mut String {
        &mut def.id
    }

    fn store(m: &mut Model, id: &str, t: TrustStoreDef, _cx: &mut Decode) -> CoreResult<()> {
        m.trust_stores.insert(id.into(), t);
        Ok(())
    }

    fn refuse_delete(before: &Model, id: &str) -> CoreResult<()> {
        let users: Vec<String> = refs::of(before, Self::KIND, id)
            .used_by
            .iter()
            .map(|r| {
                format!(
                    "{} {:?}",
                    r.kind.as_str().replace('_', " "),
                    r.name.as_ref().unwrap_or(&r.id)
                )
            })
            .collect();
        if users.is_empty() {
            Ok(())
        } else {
            Err(CoreError::Conflict(format!(
                "trust store {:?} is used by {}: choose another trust store there first",
                before.trust_stores.get(id).map_or(id, |t| &t.name),
                users.join(", ")
            )))
        }
    }

    fn remove(m: &mut Model, id: &str, _cascade: &mut Cascade) {
        m.trust_stores.remove(id);
    }

    fn write(tx: &Transaction<'_>, m: &Model, id: &str) -> Result<()> {
        write_trust_store(tx, &m.trust_stores[id])
    }

    fn persist(
        tx: &Transaction<'_>,
        now: jiff::Timestamp,
        before: &Model,
        after: &Model,
        id: &str,
        set_off: &mut Vec<SetOff>,
    ) -> Result<()> {
        let store = &after.trust_stores[id];
        write_trust_store(tx, store)?;
        if before
            .trust_stores
            .get(id)
            .is_some_and(|old| old.pem != store.pem || old.mozilla_roots != store.mozilla_roots)
        {
            crate::unifi::store::trust_store_changed(tx, now, id)?;
            let mut providers = tx.prepare("SELECT id FROM feed_providers WHERE trust_store_id = ?1")?;
            let ids: Vec<String> = providers
                .query_map([id], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<_>>()?;
            for provider in ids {
                invalidate_provider_route(tx, after, &provider, set_off)?;
            }
            for proxy in after
                .proxies
                .values()
                .filter(|p| p.trust_store.as_deref() == Some(id))
            {
                super::proxy::invalidate_consumers(tx, after, &proxy.id, set_off)?;
            }
        }
        Ok(())
    }

    fn delete_rows(tx: &Transaction<'_>, _now: jiff::Timestamp, id: &str) -> Result<()> {
        tx.execute("DELETE FROM trust_stores WHERE id = ?1", [id])?;
        Ok(())
    }
}
