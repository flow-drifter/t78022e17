//! Forward zones: names a profile answers through another upstream group.
//!
//! - **Validation.** The zone is stored without its trailing dot.
//! - **Storage.** The `forward_zones` row.
//! - **Sets off.** The configuration objects of the edges that run it
//!   ([`crate::edges::effects`]).

use anyhow::Result;
use rusqlite::Transaction;
use serde_json::Value;

use super::{Cascade, Decode, Handler, parse};
use crate::config::model::{EntityKind, ForwardZoneDef, Model};
use crate::config::store::write_zone;
use crate::error::CoreResult;

pub(crate) struct ForwardZone;

impl Handler for ForwardZone {
    const KIND: EntityKind = EntityKind::ForwardZone;
    // A group's route, or a zone selecting a routed group, needs edges that run routes (#66).
    const EDGE_MODULES: bool = true;
    type Def = ForwardZoneDef;

    fn decode(_m: &Model, body: Value, _cx: &mut Decode) -> CoreResult<ForwardZoneDef> {
        let mut z: ForwardZoneDef = parse(Self::KIND, body)?;
        z.zone = z.zone.trim_end_matches('.').to_string();
        Ok(z)
    }

    fn id(def: &mut ForwardZoneDef) -> &mut String {
        &mut def.id
    }

    fn store(m: &mut Model, id: &str, z: ForwardZoneDef, _cx: &mut Decode) -> CoreResult<()> {
        m.forward_zones.insert(id.into(), z);
        Ok(())
    }

    fn remove(m: &mut Model, id: &str, _cascade: &mut Cascade) {
        m.forward_zones.remove(id);
    }

    fn write(tx: &Transaction<'_>, m: &Model, id: &str) -> Result<()> {
        write_zone(tx, &m.forward_zones[id])
    }

    fn delete_rows(tx: &Transaction<'_>, id: &str) -> Result<()> {
        tx.execute("DELETE FROM forward_zones WHERE id = ?1", [id])?;
        Ok(())
    }
}
