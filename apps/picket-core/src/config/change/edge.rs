//! Edges (core.md §4): registered by name and key. Live defaults (#71): the body is the edge's
//! intent ([`edge_live`]): its identity and host fields, and the settings it sets; what
//! it leaves out follows the release's defaults.
//!
//! - **Validation.** The intent resolves against the code defaults; an unknown
//!   setting is refused. A create without an id gets `gw-` and random hex. `created_at` is kept.
//! - **Storage.** The `edges` row: the effective settings and the intent. A delete takes everything kept for the edge: its listener
//!   assignments, status, requests, grants, pins, keys, envelopes and manifests.
//! - **Sets off.** Registering a key ends its pending entry ([`SetOff::EdgeKeyRegistered`]).
//!   The edge's configuration object follows from the model ([`crate::edges::effects`]).

use anyhow::Result;
use rusqlite::Transaction;
use serde_json::Value;

use super::{Cascade, Decode, Handler, SetOff, object, unresolved};
use crate::config::edge_live;
use crate::config::model::{EdgeDef, EntityKind, Model};
use crate::config::store::write_edge;
use crate::error::CoreResult;

pub(crate) struct Edge;

impl Handler for Edge {
    const KIND: EntityKind = EntityKind::Edge;
    type Def = EdgeDef;
    const EDGE_MODULES: bool = true;

    fn decode(_m: &Model, body: Value, cx: &mut Decode) -> CoreResult<EdgeDef> {
        object(Self::KIND, &body)?;
        let (managed, stored) = edge_live::split(&body);
        let mut e = edge_live::resolve(&managed, &stored)
            .map_err(|e| unresolved(&e))?
            .0;
        if cx.path_id.is_none() && e.id.is_empty() {
            e.id = format!("gw-{}", crate::util::random_hex(4));
        }
        Ok(e)
    }

    fn revision(m: &Model, id: &str) -> Option<[u8; 16]> {
        m.edges.get(id).map(edge_live::revision)
    }

    fn id(def: &mut EdgeDef) -> &mut String {
        &mut def.id
    }

    fn store(m: &mut Model, id: &str, mut e: EdgeDef, cx: &mut Decode) -> CoreResult<()> {
        // The log retention is core's, whatever the body says (`edges::render`).
        e.settings.logging.retention_h = crate::edges::render::log_retention_h(&m.settings);
        e.created_at = match m.edges.get(id) {
            Some(old) => old.created_at.clone(),
            None => Some(crate::util::ts(&cx.now)),
        };
        m.edges.insert(id.into(), e);
        Ok(())
    }

    fn remove(m: &mut Model, id: &str, _cascade: &mut Cascade) {
        m.edges.remove(id);
    }

    fn write(tx: &Transaction<'_>, m: &Model, id: &str) -> Result<()> {
        write_edge(tx, &m.edges[id])
    }

    fn persist(
        tx: &Transaction<'_>,
        _now: jiff::Timestamp,
        _before: &Model,
        after: &Model,
        id: &str,
        set_off: &mut Vec<SetOff>,
    ) -> Result<()> {
        let e = &after.edges[id];
        write_edge(tx, e)?;
        // A registered (or replaced) key is no longer pending (core.md §4), in the same
        // transaction as the registration.
        if tx.execute("DELETE FROM edge_pending WHERE key_sha256 = ?1", [&e.key])? > 0 {
            set_off.push(SetOff::EdgeKeyRegistered(id.into()));
        }
        Ok(())
    }

    fn delete_rows(tx: &Transaction<'_>, now: jiff::Timestamp, id: &str) -> Result<()> {
        let now = crate::util::ts(&now);
        tx.execute("DELETE FROM edges WHERE id = ?1", [id])?;
        tx.execute("DELETE FROM edge_status WHERE edge_id = ?1", [id])?;
        tx.execute("DELETE FROM edge_nat_unverified WHERE edge_id = ?1", [id])?;
        // Foreign keys are off, so its `ON DELETE CASCADE` does nothing.
        tx.execute("DELETE FROM edge_external_health WHERE edge_id = ?1", [id])?;
        // Its current boot is superseded now, so boot retention ages it out; query records
        // still read its version until then.
        tx.execute(
            "UPDATE edge_boots SET superseded_at = ?2 WHERE edge_id = ?1 AND superseded_at IS NULL",
            [id, now.as_str()],
        )?;
        // A deleted edge never acknowledges a revoke or logs an end: its active allows (pending
        // revokes included) end now, and revoke-only placeholders, which show nowhere, go.
        // Expired and revoked allows keep their outcome; retention ages them all out.
        tx.execute(
            &format!(
                "UPDATE temp_allows SET ended_at = ?2 WHERE edge_id = ?1 AND {}",
                crate::lookups::api::ACTIVE_ALLOW_SQL.replace("?now", "?2")
            ),
            [id, now.as_str()],
        )?;
        tx.execute(
            "DELETE FROM temp_allows WHERE edge_id = ?1 AND created_at IS NULL AND ended_at IS NULL
               AND revoke_requested_at IS NOT NULL AND revoke_acked_at IS NULL",
            [id],
        )?;
        tx.execute("DELETE FROM edge_requests WHERE edge_id = ?1", [id])?;
        // Grants wait for their edge as requests do (A-26): an edge added later under the
        // same id must not receive them.
        tx.execute("DELETE FROM edge_grants WHERE edge_id = ?1", [id])?;
        // storage.md §4: deleting an edge drops its pins.
        tx.execute("DELETE FROM edge_pins WHERE edge_id = ?1", [id])?;
        tx.execute("DELETE FROM edge_named WHERE edge_id = ?1", [id])?;
        // Decision record 0131: its secrets key, the envelopes sealed to it and its manifests
        // go with it. An edge added later under the same id reports its own key and gets
        // new manifests; nothing else reads these. Its configs stay for the query records
        // that name them (retention).
        tx.execute("DELETE FROM edge_keys WHERE edge_id = ?1", [id])?;
        tx.execute("DELETE FROM edge_envelopes WHERE edge_id = ?1", [id])?;
        tx.execute("DELETE FROM edge_manifests WHERE edge_id = ?1", [id])?;
        tx.execute("DELETE FROM activation_query_bounds WHERE edge_id = ?1", [id])?;
        tx.execute("DELETE FROM activation_windows WHERE edge_id = ?1", [id])?;
        Ok(())
    }
}
