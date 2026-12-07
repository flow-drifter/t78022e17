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
use crate::error::{CoreError, CoreResult};

pub(crate) struct Client;

pub(crate) fn check_owner(m: &Model, id: &str, expect: &super::ClientOwnerExpect) -> CoreResult<()> {
    let owner =
        crate::logs::protection::device_owner(m, expect.device.as_deref(), expect.mac.as_deref(), expect.ip);
    if owner.as_deref() != Some(id) {
        let safe_id = crate::util::sanitize_for_message(id, 128);
        let msg = match owner {
            Some(other) => format!(
                "this device is no longer matched by client {safe_id:?} (matched by {:?} now); review the updated client list before saving. Nothing changed.",
                crate::util::sanitize_for_message(&other, 128)
            ),
            None => format!(
                "this device is no longer matched by client {safe_id:?}; review the updated client list before saving. Nothing changed."
            ),
        };
        return Err(CoreError::ConflictCode(super::CLIENT_OWNER_CHANGED, msg));
    }
    Ok(())
}

impl Handler for Client {
    const KIND: EntityKind = EntityKind::Client;
    type Def = ClientDef;

    fn decode(_m: &Model, body: Value, _cx: &mut Decode) -> CoreResult<ClientDef> {
        let mut c: ClientDef = parse(Self::KIND, body)?;
        c.macs = c
            .macs
            .iter()
            .map(|x| crate::net::normalize_mac(x).unwrap_or_else(|| x.clone()))
            .collect();
        Ok(c)
    }

    fn id(def: &mut ClientDef) -> &mut String {
        &mut def.name
    }

    fn store(m: &mut Model, id: &str, mut c: ClientDef, cx: &mut Decode) -> CoreResult<()> {
        if cx.path_id().is_some()
            && cx.opts.profile_only
            && let Some(existing) = m.clients.iter().find(|x| x.name == id)
        {
            let mut updated = existing.clone();
            updated.profile = c.profile;
            c = updated;
        }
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

    fn delete_rows(tx: &Transaction<'_>, id: &str) -> Result<()> {
        tx.execute("DELETE FROM clients WHERE name = ?1", [id])?;
        Ok(())
    }
}
