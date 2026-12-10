//! Clients: named sources, matched in order. A client's id is its name.
//!
//! - **Validation.** MAC addresses are stored normalized. A client keeps its position; a new one
//!   goes last.
//! - **Storage.** The `clients` row.
//! - **Sets off.** The configuration objects of the edges that run it
//!   ([`crate::edges::effects`]).

use anyhow::Result;
use rusqlite::Transaction;
use serde_json::Value;

use super::{Cascade, Decode, Handler, parse};
use crate::config::model::{ClientDef, EntityKind, Model};
use crate::config::store::write_client;
use crate::error::CoreResult;

pub(crate) struct Client;

/// The revision of a client entry as stored (`ClientDef::revision`, #266): what a save
/// conditional on a read of it compares (`SaveOpts::base_revision`).
pub fn client_revision(stored: &Value) -> [u8; 16] {
    crate::config::layers::revision(stored, &Value::Null)
}

impl Handler for Client {
    const KIND: EntityKind = EntityKind::Client;
    type Def = ClientDef;

    fn decode(_m: &Model, body: Value, _cx: &mut Decode) -> CoreResult<ClientDef> {
        let mut c: ClientDef = parse(Self::KIND, body)?;
        // Read-only: a body made from a read carries it.
        c.revision = None;
        c.macs = c
            .macs
            .iter()
            .map(|x| crate::net::normalize_mac(x).unwrap_or_else(|| x.clone()))
            .collect();
        Ok(c)
    }

    fn revision(m: &Model, id: &str) -> Option<[u8; 16]> {
        m.entity_value(Self::KIND, id).map(|v| client_revision(&v))
    }

    fn id(def: &mut ClientDef) -> &mut String {
        &mut def.name
    }

    fn store(m: &mut Model, id: &str, mut c: ClientDef, _cx: &mut Decode) -> CoreResult<()> {
        let old_pos = m.clients.iter().find(|x| x.name == id).and_then(|x| x.position);
        let next = m
            .clients
            .iter()
            .filter_map(|x| x.position)
            .max()
            .map_or(0, |p| p.saturating_add(1));
        c.position = Some(c.position.or(old_pos).unwrap_or(next));
        m.clients.retain(|x| x.name != id);
        m.clients.push(c);
        m.clients
            .sort_by(|a, b| a.position.cmp(&b.position).then(a.name.cmp(&b.name)));
        Ok(())
    }

    fn remove(m: &mut Model, id: &str, _cascade: &mut Cascade) {
        m.clients.retain(|c| c.name != id);
    }

    fn write(tx: &Transaction<'_>, m: &Model, id: &str) -> Result<()> {
        if let Some(c) = m.clients.iter().find(|c| c.name == id) {
            write_client(tx, c)?;
        }
        Ok(())
    }

    fn delete_rows(tx: &Transaction<'_>, _now: jiff::Timestamp, id: &str) -> Result<()> {
        tx.execute("DELETE FROM clients WHERE name = ?1", [id])?;
        Ok(())
    }
}
