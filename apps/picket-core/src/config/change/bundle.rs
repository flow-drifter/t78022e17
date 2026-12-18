//! Bundles: feeds compiled into one rule set for edges.
//!
//! - **Validation.** `system` is the system's to set, and `trial_profile` a feed trial's
//!   (`web::trials`): a save keeps the stored one. `hot`, the default tier, is stored as unset on
//!   block bundles.
//! - **Storage.** The `bundles` row and its `bundle_feeds`. A delete ends a preset install
//!   waiting to attach feeds to it.
//! - **Sets off.** A build when the compiler's view of it changes, and the configuration objects
//!   of the edges that name it ([`crate::edges::effects`]).

use anyhow::Result;
use rusqlite::Transaction;
use serde_json::Value;

use super::{Cascade, Decode, Handler, parse};
use crate::config::model::{BundleDef, BundlePurpose, EntityKind, Model, Tier};
use crate::config::store::write_bundle;
use crate::config::system;
use crate::error::CoreResult;

pub(crate) struct Bundle;

impl Handler for Bundle {
    const KIND: EntityKind = EntityKind::Bundle;
    type Def = BundleDef;

    fn decode(_m: &Model, body: Value, _cx: &mut Decode) -> CoreResult<BundleDef> {
        let mut b: BundleDef = parse(Self::KIND, body)?;
        // `hot` is the default tier; store it as unset so non-block bundles stay clean.
        for f in &mut b.feeds {
            if f.tier == Some(Tier::Hot) && b.purpose == BundlePurpose::Block {
                f.tier = None;
            }
        }
        Ok(b)
    }

    fn id(def: &mut BundleDef) -> &mut String {
        &mut def.id
    }

    fn store(m: &mut Model, id: &str, mut b: BundleDef, _cx: &mut Decode) -> CoreResult<()> {
        b.system = system::is_system(Self::KIND, id);
        b.trial_profile = m.bundles.get(id).and_then(|old| old.trial_profile.clone());
        m.bundles.insert(id.into(), b);
        Ok(())
    }

    fn remove(m: &mut Model, id: &str, _cascade: &mut Cascade) {
        m.bundles.remove(id);
    }

    fn write(tx: &Transaction<'_>, m: &Model, id: &str) -> Result<()> {
        write_bundle(tx, &m.bundles[id])
    }

    fn persist(
        tx: &Transaction<'_>,
        _now: jiff::Timestamp,
        before: &Model,
        after: &Model,
        id: &str,
        _set_off: &mut Vec<super::SetOff>,
    ) -> Result<()> {
        Self::write(tx, after, id)?;
        if !before.bundles.contains_key(id) {
            // A bundle created (again) never takes a dry run or a split of one deleted before.
            tx.execute("DELETE FROM tier_dry_runs WHERE bundle_id = ?1", [id])?;
        }
        Ok(())
    }

    fn delete_rows(tx: &Transaction<'_>, _now: jiff::Timestamp, id: &str) -> Result<()> {
        tx.execute("DELETE FROM bundles WHERE id = ?1", [id])?;
        tx.execute("DELETE FROM bundle_feeds WHERE bundle_id = ?1", [id])?;
        tx.execute("DELETE FROM tier_dry_runs WHERE bundle_id = ?1", [id])?;
        // A preset install waiting to attach feeds to it ends here, visibly: a bundle made
        // again with this id is not the one the install meant.
        tx.execute(
            "UPDATE preset_pending SET state = 'bundle_missing' WHERE bundle_id = ?1 AND state = 'waiting'",
            [id],
        )?;
        Ok(())
    }
}
