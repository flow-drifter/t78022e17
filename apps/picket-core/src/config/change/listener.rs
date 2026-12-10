//! Listeners: where edges answer queries.
//!
//! - **Validation.** The edge assignment is stored sorted and without duplicates.
//! - **Storage.** The `listeners` row and its `listener_edges` assignment.
//! - **Sets off.** The configuration objects of the edges it is assigned to
//!   ([`crate::edges::effects`]).

use anyhow::Result;
use rusqlite::Transaction;
use serde_json::Value;

use super::{Cascade, Decode, Handler, parse};
use crate::config::model::{EntityKind, ListenerDef, Model};
use crate::config::store::write_listener;
use crate::error::CoreResult;

pub(crate) struct Listener;

impl Handler for Listener {
    const KIND: EntityKind = EntityKind::Listener;
    type Def = ListenerDef;

    fn decode(_m: &Model, body: Value, _cx: &mut Decode) -> CoreResult<ListenerDef> {
        let mut l: ListenerDef = parse(Self::KIND, body)?;
        l.edges.sort();
        l.edges.dedup();
        Ok(l)
    }

    fn id(def: &mut ListenerDef) -> &mut String {
        &mut def.id
    }

    fn store(m: &mut Model, id: &str, l: ListenerDef, _cx: &mut Decode) -> CoreResult<()> {
        m.listeners.insert(id.into(), l);
        Ok(())
    }

    fn remove(m: &mut Model, id: &str, _cascade: &mut Cascade) {
        m.listeners.remove(id);
    }

    fn write(tx: &Transaction<'_>, m: &Model, id: &str) -> Result<()> {
        write_listener(tx, &m.listeners[id])
    }

    fn delete_rows(tx: &Transaction<'_>, _now: jiff::Timestamp, id: &str) -> Result<()> {
        tx.execute("DELETE FROM listeners WHERE id = ?1", [id])?;
        tx.execute("DELETE FROM listener_edges WHERE listener_id = ?1", [id])?;
        Ok(())
    }
}
