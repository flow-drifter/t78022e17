//! Bundles: feeds compiled into one rule set for edges.
//!
//! - **Validation.** `system` is the system's to set, `revision` is computed on read (ignored on
//!   save), and `trial_profile` is a feed trial's (`web::trials`): a public save keeps the stored
//!   one. `hot`, the default tier, is stored as unset on block bundles.
//!   Which entries are Picket's, and which of those are off, follows [`picket::keep_entries`].
//! - **Storage.** The `bundles` row, its `bundle_feeds` and its rows of `picket_off`. A delete ends a preset install
//!   waiting to attach feeds to it.
//! - **Sets off.** A build when the compiler's view of it changes, and the configuration objects
//!   of the edges that name it ([`crate::edges::effects`]).

use anyhow::Result;
use rusqlite::Transaction;
use serde_json::Value;

use super::{Cascade, Decode, Handler, parse};
use crate::config::model::{BundleDef, BundlePurpose, EntityKind, Model, Tier};
use crate::config::store::write_bundle;
use crate::config::{picket, system};
use crate::error::{CoreError, CoreResult};

/// Content revision of a bundle definition (16 bytes of BLAKE3, rendered as 32 lowercase hex
/// digits on [`BundleDef::revision`]). Changes whenever any stored field of the bundle changes.
pub(crate) fn revision(b: &BundleDef) -> [u8; 16] {
    revision_of_value(&serde_json::to_value(b).unwrap_or_default())
}

/// Content revision of a serialised [`BundleDef`] without its read-only `revision` field (as held
/// in the [`Model`]).
pub(crate) fn revision_of_value(v: &Value) -> [u8; 16] {
    let bytes = serde_json::to_vec(v).unwrap_or_default();
    let mut out = [0u8; 16];
    out.copy_from_slice(&blake3::hash(&bytes).as_bytes()[..16]);
    out
}

pub(crate) struct Bundle;

impl Handler for Bundle {
    const KIND: EntityKind = EntityKind::Bundle;
    type Def = BundleDef;

    fn revision(m: &Model, id: &str) -> Option<[u8; 16]> {
        m.bundles.get(id).map(revision)
    }

    fn decode(_m: &Model, body: Value, cx: &mut Decode) -> CoreResult<BundleDef> {
        cx.picket_off_given = body.get("picket_off").is_some();
        let mut b: BundleDef = parse(Self::KIND, body)?;
        // Read-only: computed from the stored definition on read.
        b.revision = None;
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

    fn store(m: &mut Model, id: &str, mut b: BundleDef, cx: &mut Decode) -> CoreResult<()> {
        // An admin's own can have an id that became Picket's later.
        let old = m.bundles.get(id);
        b.system = old.map_or_else(|| system::is_system(Self::KIND, id), |b| b.system);
        let purpose = old.map(|b| b.purpose);
        if !b.system
            && id == system::DEFAULT_IGNORE_BUNDLE
            && b.purpose == BundlePurpose::Ignore
            && purpose != Some(b.purpose)
        {
            return Err(CoreError::Invalid(format!(
                "purpose: {id} is the id of Picket's own ignore bundle, which every block bundle uses by default; make your ignore bundle with another id"
            )));
        }
        b.id = id.into();
        let kept = picket::keep_entries(m, m.bundles.get(id), &mut b, cx.picket_off_given)?;
        cx.kept_entries = kept;
        if cx.opts.set_trial_profile {
            b.trial_start_revision = b.trial_profile.as_ref().map(|_| revision(&b));
        } else {
            let old = m.bundles.get(id);
            b.trial_profile = old.and_then(|b| b.trial_profile.clone());
            b.trial_start_revision = old.and_then(|b| b.trial_start_revision);
        }
        m.bundles.insert(id.into(), b);
        Ok(())
    }

    fn system(before: &Model, id: &str) -> bool {
        let bundle = before.bundles.get(id);
        bundle.map_or_else(|| system::is_system(Self::KIND, id), |b| b.system)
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
            // A bundle created (again) never takes a dry run, split, or guardrail rows of one
            // deleted before.
            tx.execute("DELETE FROM tier_dry_runs WHERE bundle_id = ?1", [id])?;
            tx.execute("DELETE FROM bundle_psl_hits WHERE bundle_id = ?1", [id])?;
            tx.execute("DELETE FROM bundle_cancellers WHERE bundle_id = ?1", [id])?;
        }
        Ok(())
    }

    fn delete_rows(tx: &Transaction<'_>, _now: jiff::Timestamp, id: &str) -> Result<()> {
        tx.execute("DELETE FROM bundles WHERE id = ?1", [id])?;
        tx.execute("DELETE FROM bundle_feeds WHERE bundle_id = ?1", [id])?;
        tx.execute("DELETE FROM suricata_rules_served WHERE name = ?1", [id])?;
        tx.execute("DELETE FROM tier_dry_runs WHERE bundle_id = ?1", [id])?;
        tx.execute("DELETE FROM bundle_psl_hits WHERE bundle_id = ?1", [id])?;
        tx.execute("DELETE FROM bundle_cancellers WHERE bundle_id = ?1", [id])?;
        // A preset install waiting to attach feeds to it ends here, visibly: a bundle made
        // again with this id is not the one the install meant.
        tx.execute(
            "UPDATE preset_pending SET state = 'bundle_missing' WHERE bundle_id = ?1 AND state = 'waiting'",
            [id],
        )?;
        Ok(())
    }
}
