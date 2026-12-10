//! Networks: named address sets that listeners, clients and settings refer to.
//!
//! - **Validation.** Built-in networks can't be edited or deleted; a network still in use can't
//!   be deleted ([`networks::refuse_delete`]). Entries are stored normalized.
//! - **Storage.** The `networks` row.
//! - **Sets off.** The configuration objects of the edges that use it
//!   ([`crate::edges::effects`]), and core's shared references ([`crate::config::shared`]).

use anyhow::Result;
use rusqlite::Transaction;
use serde_json::Value;

use super::{Cascade, Decode, Handler, parse, with_path_id};
use crate::config::model::{EntityKind, Model, NetworkDef};
use crate::config::networks;
use crate::config::store::write_network;
use crate::error::{CoreError, CoreResult};

pub(crate) struct Network;

impl Handler for Network {
    const KIND: EntityKind = EntityKind::Network;
    type Def = NetworkDef;

    fn decode(_m: &Model, body: Value, cx: &mut Decode) -> CoreResult<NetworkDef> {
        if let Some(p) = cx.path_id().filter(|p| networks::is_builtin(p)) {
            return Err(CoreError::Forbidden(format!(
                "network {p:?} is built in: it can't be edited or deleted"
            )));
        }
        let mut n: NetworkDef = parse(Self::KIND, with_path_id(body, cx.path_id()))?;
        n.system = false;
        n.entries = n.entries.iter().map(|e| networks::normalize_entry(e)).collect();
        Ok(n)
    }

    fn id(def: &mut NetworkDef) -> &mut String {
        &mut def.id
    }

    fn store(m: &mut Model, id: &str, n: NetworkDef, _cx: &mut Decode) -> CoreResult<()> {
        m.networks.insert(id.into(), n);
        Ok(())
    }

    fn guard_delete(before: &Model, id: &str) -> CoreResult<()> {
        networks::refuse_delete(before, id)
    }

    fn remove(m: &mut Model, id: &str, _cascade: &mut Cascade) {
        m.networks.remove(id);
    }

    fn write(tx: &Transaction<'_>, m: &Model, id: &str) -> Result<()> {
        write_network(tx, &m.networks[id])
    }

    fn delete_rows(tx: &Transaction<'_>, _now: jiff::Timestamp, id: &str) -> Result<()> {
        tx.execute("DELETE FROM networks WHERE id = ?1", [id])?;
        Ok(())
    }
}
