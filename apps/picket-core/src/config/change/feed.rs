//! Feeds (feeds.md): rule lists bundles take. Live defaults (#70): the body is the feed's intent
//! ([`feed_live`]): its own fields and the parsing settings and update gates it sets.
//!
//! - **Validation.** `POST feeds` creates manual feeds only: a provider feed is added by its
//!   provider's `files`. A feed's provider and file never change. The system's manual feeds
//!   can't be deleted, and Picket's own lists (`config::picket`) not edited either.
//! - **Storage.** The `feeds` row. A delete takes its manual file, state and waiting imports,
//!   and schedules the purge of its entries and runs.
//! - **Sets off.** A new feed starts a source generation and model epoch
//!   ([`SetOff::FeedSource`], [`SetOff::FeedEpoch`]). Deleting a provider feed adds its file to
//!   the provider's `exclude`, so it doesn't come back, and takes it out of the bundles that
//!   use it; the bundles are built again ([`crate::edges::effects`]).

use anyhow::Result;
use rusqlite::{Transaction, params};
use serde_json::Value;

use super::{Cascade, Decode, Handler, SetOff, bundle_revision, invalid, object, unresolved};
use crate::config::feed_live;
use crate::config::model::{EntityKind, FeedDef, FormatOptions, Model};
use crate::config::store::write_feed;
use crate::config::system;
use crate::error::CoreResult;

pub(crate) struct Feed;

impl Handler for Feed {
    const KIND: EntityKind = EntityKind::Feed;
    type Def = FeedDef;

    fn revision(m: &Model, id: &str) -> Option<[u8; 16]> {
        m.feeds.get(id).map(feed_live::feed_revision)
    }

    fn decode(m: &Model, body: Value, cx: &mut Decode) -> CoreResult<FeedDef> {
        object(Self::KIND, &body)?;
        let (mut managed, stored) = feed_live::split_feed(&body);
        // A manual feed's defaults depend on the stored provider (none), not the body's.
        if let Some(old) = cx.path_id().and_then(|p| m.feeds.get(p)) {
            for (k, v) in [("provider", &old.provider), ("file", &old.file)] {
                // Left out (or null): the stored one. Anything else stays for the checks in
                // `store` (another value, a value of the wrong type).
                if managed.get(k).is_none_or(Value::is_null) {
                    managed.insert(k.into(), serde_json::to_value(v).unwrap_or(Value::Null));
                }
            }
        }
        let (mut f, _) = feed_live::resolve_feed(&managed, &stored).map_err(|e| unresolved(&e))?;
        if cx.path_id().is_none()
            && let Some(stored) = &mut f.stored
        {
            // The defaults a new manual feed takes are the inherited ones: only their place changes.
            feed_live::with_starting_options(stored, &FormatOptions::default().effective(f.format));
        }
        Ok(f)
    }

    fn id(def: &mut FeedDef) -> &mut String {
        &mut def.id
    }

    fn store(m: &mut Model, id: &str, mut f: FeedDef, _cx: &mut Decode) -> CoreResult<()> {
        match m.feeds.get(id) {
            None => {
                // feeds.md §1: nobody adds a provider feed but its provider's `files`.
                if f.provider.is_some() || f.file.is_some() {
                    return Err(invalid(
                        "a provider feed is added by its provider's files: add the file to the provider's files (or add it by URL); POST feeds creates manual feeds",
                    ));
                }
            }
            Some(old) if old.picket => {
                return Err(invalid(format!(
                    "{:?} is Picket's own list, which its releases keep up to date. Switch its rules off one by one, or the list in its bundle",
                    old.name
                )));
            }
            Some(old) => {
                // A feed's provider and file never change (feeds.md §1): kept as stored.
                let other_provider = f.provider.is_some() && f.provider != old.provider;
                let other_file = f.file.is_some() && f.file != old.file;
                if other_provider || other_file {
                    return Err(invalid(
                        "a feed's provider and file never change; Export and Import carry its entries to another feed",
                    ));
                }
                f.provider = old.provider.clone();
                f.file = old.file.clone();
            }
        }
        f.system = system::is_system(Self::KIND, id) && f.is_manual();
        f.picket = false;
        f.rule_policy = f.rule_policy.resolved(f.is_manual());
        m.feeds.insert(id.into(), f);
        Ok(())
    }

    fn system(before: &Model, id: &str) -> bool {
        before.feeds.get(id).is_some_and(|f| f.system)
    }

    fn remove(m: &mut Model, id: &str, cascade: &mut Cascade) {
        // Deleting a provider feed adds its file to the provider's `exclude`, so it doesn't
        // come back (feeds.md §1): as a literal, which excludes no sibling.
        let mut excluded_by = None;
        if let Some(f) = m.feeds.get(id)
            && let (Some(p), Some(file)) = (&f.provider, &f.file)
            && let Some(pd) = m.feed_providers.get_mut(p)
            && !pd
                .exclude
                .iter()
                .any(|x| crate::modules::download::glob::matches(x, file))
        {
            pd.exclude.push(crate::modules::download::glob::escape(file));
            excluded_by = Some(p.clone());
        }
        m.feeds.remove(id);
        // Removing a feed also removes it from every bundle. Advance the cleanup baseline
        // only for an untouched trial, so this cascade cannot erase an independent edit.
        for (bid, b) in &mut m.bundles {
            if !b.feeds.iter().any(|f| f.feed == id) {
                continue;
            }
            let untouched = b
                .trial_start_revision
                .is_some_and(|start| start == bundle_revision(b));
            b.feeds.retain(|f| f.feed != id);
            if untouched {
                b.trial_start_revision = Some(bundle_revision(b));
            }
            cascade.rewritten.push((EntityKind::Bundle, bid.clone()));
        }
        if let Some(p) = excluded_by {
            cascade.rewritten.push((EntityKind::FeedProvider, p));
        }
    }

    fn write(tx: &Transaction<'_>, m: &Model, id: &str) -> Result<()> {
        write_feed(tx, &m.feeds[id])
    }

    fn persist(
        tx: &Transaction<'_>,
        now: jiff::Timestamp,
        before: &Model,
        after: &Model,
        id: &str,
        set_off: &mut Vec<SetOff>,
    ) -> Result<()> {
        write_feed(tx, &after.feeds[id])?;
        let created = !before.feeds.contains_key(id);
        if after.feeds[id].is_manual() && created {
            tx.execute("DELETE FROM manual_files WHERE feed_id = ?1", [id])?;
        }
        // A new source generation and model epoch for a new feed (one created again with a
        // deleted feed's id too), in this transaction: a check or run that started before
        // stores nothing it observed (`feeds::store::source_current`).
        if created {
            crate::feeds::store::new_source_gen(tx, id)?;
            tx.execute(
                "UPDATE feed_state SET epoch_at = ?2 WHERE feed_id = ?1",
                params![id, crate::util::ts(&now)],
            )?;
            set_off.push(SetOff::FeedSource(id.into()));
            set_off.push(SetOff::FeedEpoch(id.into()));
        } else if before
            .feeds
            .get(id)
            .is_some_and(|old| old.format != after.feeds[id].format)
        {
            crate::feeds::store::set_confirmed_format(tx, id, None)?;
        }
        Ok(())
    }

    fn delete_rows(tx: &Transaction<'_>, now: jiff::Timestamp, id: &str) -> Result<()> {
        tx.execute("DELETE FROM feeds WHERE id = ?1", [id])?;
        tx.execute("DELETE FROM manual_files WHERE feed_id = ?1", [id])?;
        tx.execute("DELETE FROM feed_state WHERE feed_id = ?1", [id])?;
        // Its imports waiting for their runs go with it (feeds.md §4: bound to the feed they
        // were checked against), so nothing pins their blobs for retention (storage.md §4).
        tx.execute("DELETE FROM feed_imports WHERE feed_id = ?1", [id])?;
        // Its entries and runs are retired by a purge recorded with the deletion, so a feed
        // created again with this id starts clean (storage.md §4; `feeds::purge`).
        crate::feeds::purge::schedule_in(tx, now, id)?;
        Ok(())
    }
}
