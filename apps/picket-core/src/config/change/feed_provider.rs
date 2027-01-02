//! Feed providers: where feeds come from. Live defaults: the body is the provider's intent
//! ([`feed_live`]). Its `config` keys and `trigger` are stored as overrides; the definition is
//! resolved from the code defaults, the feed preset it names and those overrides.
//!
//! - **Validation.** The intent resolves against its download module and preset; the module
//!   normalizes its config (a change is reported as a `converted` warning). Saves are checked
//!   against the preset ([`Handler::PRESETS`]). Only a save that sets the address or changes the
//!   preset approves a move of its credentials to another host ([`feed_live::kept_source`]). A
//!   provider with feeds, or a system provider, can't be deleted. Pattern edits (`files` and
//!   `exclude`) are prospective: existing feeds stay in place until removed explicitly.
//! - **Storage.** The `feed_providers` row. A delete takes its state, a preset install waiting
//!   for its feeds, and the provider's own secrets and maintenance tasks. A new source or route,
//!   or disabling it, cancels its maintenance tasks.
//! - **Sets off:** a new source, route, listing or trigger ([`SetOff`]) for the provider and its
//!   feeds; a new model epoch for each feed when it points elsewhere. A save creates the feeds its
//!   `files` now select; existing feeds remain until deleted explicitly.

use anyhow::Result;
use rusqlite::{Transaction, params};
use serde_json::Value;

use super::{Cascade, Decode, Handler, Selected, SetOff, object, unresolved};
use crate::config::feed_live;
use crate::config::model::{EntityKind, FeedProviderDef, Model};
use crate::config::store::write_feed_provider;
use crate::config::system;
use crate::error::{CoreError, CoreResult};

pub(crate) struct FeedProvider;

impl Handler for FeedProvider {
    const KIND: EntityKind = EntityKind::FeedProvider;
    type Def = FeedProviderDef;
    const PRESETS: bool = true;

    fn revision(m: &Model, id: &str) -> Option<[u8; 16]> {
        m.feed_providers.get(id).map(feed_live::provider_revision)
    }

    fn decode(m: &Model, body: Value, _cx: &mut Decode) -> CoreResult<FeedProviderDef> {
        object(Self::KIND, &body)?;
        let (managed, stored) = feed_live::split_provider(&body);
        Ok(feed_live::resolve_provider(&m.modules, &managed, &stored)
            .map_err(|e| unresolved(&e))?
            .0)
    }

    fn id(def: &mut FeedProviderDef) -> &mut String {
        &mut def.id
    }

    fn store(m: &mut Model, id: &str, mut p: FeedProviderDef, cx: &mut Decode) -> CoreResult<()> {
        p.system = system::is_system(Self::KIND, id) || m.feed_providers.get(id).is_some_and(|o| o.system);
        // Only a save that sets the address here or changes the preset approves a move of
        // its credentials to another host (#70, `feed_live::kept_source`).
        if let Some(old) = m.feed_providers.get(id) {
            // Settings that this save leaves alone stay as the plugin accepted them, whether or not it
            // is there.
            let same = |a: &FeedProviderDef, b: &FeedProviderDef| {
                let own = |p| feed_live::stored_of_provider(p).get("config").cloned();
                a.module == b.module && a.preset == b.preset && own(a) == own(b)
            };
            if m.modules.downloads.plugin(&p.module).is_some() && same(old, &p) {
                p.config = old.config.clone();
            }
            p = feed_live::kept_source(&m.modules, old, p);
        }
        // The module's stored form of the config; a config it refuses is reported by
        // validation. A key it changes is set here.
        if let Ok(n) = m.modules.downloads.normalize(&p.module, &p.config)
            && n.config != p.config
        {
            feed_live::with_normalized_config(&mut p, n.config);
            cx.notes.extend(n.notice);
        }
        m.feed_providers.insert(id.into(), p);
        Ok(())
    }

    fn system(before: &Model, id: &str) -> bool {
        system::is_system(Self::KIND, id) || before.feed_providers.get(id).is_some_and(|p| p.system)
    }

    fn refuse_delete(before: &Model, id: &str) -> CoreResult<()> {
        // providers.md §2: a provider can't be deleted while a feed uses it.
        let feeds: Vec<&str> = before
            .feeds
            .values()
            .filter(|f| f.provider.as_deref() == Some(id))
            .map(|f| f.name.as_str())
            .collect();
        if feeds.is_empty() {
            Ok(())
        } else {
            Err(CoreError::Conflict(format!(
                "feed provider {:?} still has feeds ({}); delete them first (Export keeps a feed's entries and dates)",
                before.feed_providers.get(id).map_or(id, |p| &p.name),
                feeds.join(", ")
            )))
        }
    }

    fn remove(m: &mut Model, id: &str, _cascade: &mut Cascade) {
        m.feed_providers.remove(id);
    }

    fn write(tx: &Transaction<'_>, m: &Model, id: &str) -> Result<()> {
        write_feed_provider(tx, &m.modules, &m.feed_providers[id])
    }

    /// Writes the provider and what its edit changes (feeds.md §3 "Editing a feed provider"):
    /// a new `module` or `config` clears the `last` of the provider and of each of its feeds (a
    /// module may keep the provider's, [`keeps_state`]), gives them new source generations and makes
    /// the provider due at once; one that points
    /// elsewhere (the module's `epoch_key`) also starts a new model epoch for each feed and
    /// drops the listing. An edit of `files` or `exclude` of a module that lists files, with no
    /// whole listing to apply it to (one limited to the patterns, or none), resets the
    /// provider's state, so it lists again; with one, any wait before listing again ends unless
    /// that listing is current
    /// ([`crate::modules::download::ProviderCheck::state_after_edit`]).
    fn persist(
        tx: &Transaction<'_>,
        now: jiff::Timestamp,
        before: &Model,
        after: &Model,
        id: &str,
        set_off: &mut Vec<SetOff>,
    ) -> Result<()> {
        let p = &after.feed_providers[id];
        write_feed_provider(tx, &after.modules, p)?;
        let old = before.feed_providers.get(id);
        let reg = &after.modules.downloads;
        let key = |d: &FeedProviderDef| {
            reg.get(&d.module)
                .map(|m| format!("{}|{}", d.module, m.epoch_key(&d.config)))
                .unwrap_or_default()
        };
        let created = old.is_none();
        let route_changed = old.is_some_and(|o| o.proxy != p.proxy || o.trust_store != p.trust_store);
        let source_changed =
            route_changed || old.is_some_and(|o| o.module != p.module || o.config != p.config);
        let elsewhere = old.is_some_and(|o| key(o) != key(p));
        if created || source_changed {
            persist_source_change(
                tx,
                now,
                after,
                p,
                SourceChange {
                    created,
                    route_changed,
                    elsewhere,
                },
                set_off,
            )?;
        }
        if elsewhere {
            // The backup stood in for the old source.
            crate::feeds::store::end_backup(tx, id)?;
        }
        let selection_changed = old.is_some_and(|o| o.files != p.files || o.exclude != p.exclude);
        if created || source_changed || selection_changed {
            // A check listing for the old selection or source stores no provider state or
            // listing and adds no feeds (`feeds::store::provider_list_current`).
            new_list_gen(tx, id, set_off)?;
        }
        if selection_changed && reg.get(&p.module).is_some_and(|m| m.can_list(&p.config)) {
            persist_selection_edit(tx, id)?;
        }
        // A disabled provider runs no maintenance: its pending tasks go (a source or route change
        // took them above).
        tx.execute(
            "DELETE FROM provider_tasks WHERE provider_id = ?1 AND NOT ?2",
            params![id, p.enabled],
        )?;
        let trigger_changed = old.is_some_and(|o| o.trigger != p.trigger);
        if trigger_changed || old.is_some_and(|o| o.enabled != p.enabled) {
            // A poller must lose its receipts even if two edits restore identical settings
            // before the next runtime reload. A route-only edit keeps the same owner.
            tx.execute(
                "UPDATE feed_provider_state SET trigger_gen = trigger_gen + 1 WHERE provider_id = ?1",
                [id],
            )?;
            set_off.push(SetOff::ProviderTrigger(id.into()));
        }
        if old.is_some_and(|o| o.sqs_queue() != p.sqs_queue()) {
            // Its last nudge and any pending SQS payloads belonged to another queue.
            crate::feeds::sqs::clear_provider_pending(tx, id)?;
            tx.execute(
                "UPDATE feed_provider_state SET last_nudge_at = NULL, last_nudge_message = NULL
                 WHERE provider_id = ?1",
                [id],
            )?;
        }
        if trigger_changed {
            // Mark the provider's schedule dirty atomically with the trigger edit so a restart
            // before `trigger_edited` persists its re-derived asks and `next_check_at` recovers
            // on startup.
            tx.execute(
                "UPDATE feed_provider_state SET schedule_dirty = 1 WHERE provider_id = ?1",
                [id],
            )?;
        }
        Ok(())
    }

    fn delete_rows(tx: &Transaction<'_>, _now: jiff::Timestamp, id: &str) -> Result<()> {
        crate::feeds::sqs::clear_provider_pending(tx, id)?;
        tx.execute("DELETE FROM feed_providers WHERE id = ?1", [id])?;
        tx.execute("DELETE FROM feed_provider_state WHERE provider_id = ?1", [id])?;
        // A provider created again with its id starts without this one's checks and failures.
        tx.execute("DELETE FROM feed_provider_checks WHERE provider_id = ?1", [id])?;
        tx.execute(
            "DELETE FROM feed_provider_file_formats WHERE provider_id = ?1",
            [id],
        )?;
        // A preset install waiting for the provider's feeds goes with it, and so do the
        // provider's own secrets and maintenance tasks.
        tx.execute("DELETE FROM preset_pending WHERE provider_id = ?1", [id])?;
        crate::feeds::provider_store::delete_provider(tx, id)?;
        Ok(())
    }

    /// A save creates the feeds its `files` now select (feeds.md §1), journaled each.
    fn after_journal(
        tx: &Transaction<'_>,
        now: jiff::Timestamp,
        m: &mut Model,
        id: &str,
    ) -> CoreResult<Selected> {
        let applied = crate::feeds::select::apply_in(tx, now, m, id, None).map_err(CoreError::Other)?;
        Ok(Selected {
            added: applied.created,
            skipped: applied.skipped,
            over_limit: applied.capacity_skipped,
        })
    }
}

/// A provider whose connection route changed (its proxy, the proxy's settings or trust, or its
/// own trust store): a new source and route generation, so checks, redirects and SQS
/// connections in flight stop and pooled clients are rebuilt.
pub(super) fn invalidate_provider_route(
    tx: &Transaction<'_>,
    m: &Model,
    id: &str,
    set_off: &mut Vec<SetOff>,
) -> Result<()> {
    invalidate_provider_source(tx, id, false, keeps_state(m, id), set_off)?;
    new_route_gen(tx, id, set_off)?;
    new_list_gen(tx, id, set_off)?;
    let mut feeds = tx.prepare("SELECT id FROM feeds WHERE provider_id = ?1")?;
    let feed_ids: Vec<String> = feeds
        .query_map([id], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<_>>()?;
    for feed in feed_ids {
        invalidate_feed_source(tx, &feed, set_off)?;
    }
    Ok(())
}

/// Whether the provider's module goes on with its state after an edit that leaves the source where it is
/// ([`crate::modules::download::DownloadModule::keeps_state_after_edit`]).
fn keeps_state(m: &Model, id: &str) -> bool {
    let module = m.feed_providers.get(id).map(|p| &p.module);
    let module = module.and_then(|module| m.modules.downloads.get(module));
    module.is_some_and(|module| module.keeps_state_after_edit())
}

/// A provider checks its source again: a new source generation, its last check forgotten, and its state
/// too unless `keep_state`.
fn invalidate_provider_source(
    tx: &Transaction<'_>,
    id: &str,
    created: bool,
    keep_state: bool,
    set_off: &mut Vec<SetOff>,
) -> Result<()> {
    crate::feeds::store::new_provider_source_gen(tx, id)?;
    if keep_state {
        // Releases before 1.0.7 kept no `followed` (MISP's `ProviderState`), and only a check adds it, for the feeds it
        // sees. So that of a feed that is off can still be only in the feed's own state, which the edit clears. The
        // module gets those states as `files`. Goes once an upgrade step has put them into `followed`.
        tx.execute(
            "UPDATE feed_provider_state SET state_json = json_patch(coalesce(state_json, '{}'), coalesce((
                 SELECT json_object('files', json_group_object(f.file, json_extract(s.last_json, '$.state')))
                 FROM feeds f JOIN feed_state s ON s.feed_id = f.id
                 WHERE f.provider_id = ?1 AND f.file IS NOT NULL AND json_valid(s.last_json)
                     AND json_type(s.last_json, '$.state') = 'object'
                 HAVING count(*) > 0), '{}'))
             WHERE provider_id = ?1",
            [id],
        )?;
    }
    // Pending SQS payloads and maintenance tasks belonged to the previous source.
    crate::feeds::sqs::clear_provider_pending(tx, id)?;
    crate::feeds::provider_store::delete_tasks(tx, id)?;
    // The check of the old source no longer holds the new one back: a restart before the next
    // check starts the provider as a live edit does (no last check, so no `min_interval` wait). Nor does it
    // look as if the end of core had cut a check off, which is one that began after the last one.
    tx.execute(
        "UPDATE feed_provider_state SET state_json = CASE WHEN ?3 THEN state_json END,
            state_after_edit_json = NULL, next_check_at = NULL, due_cause = ?2, last_check_at = NULL,
            check_started_at = NULL
         WHERE provider_id = ?1",
        params![id, if created { "first" } else { "edit" }, keep_state],
    )?;
    set_off.push(SetOff::ProviderSource(id.into()));
    Ok(())
}

pub(super) fn check_in_full(tx: &Transaction<'_>, m: &Model, id: &str) -> Result<()> {
    let mut set_off = Vec::new();
    invalidate_provider_source(tx, id, false, false, &mut set_off)?;
    new_list_gen(tx, id, &mut set_off)?;
    for f in m.feeds.values().filter(|f| f.provider.as_deref() == Some(id)) {
        invalidate_feed_source(tx, &f.id, &mut set_off)?;
    }
    Ok(())
}

fn new_route_gen(tx: &Transaction<'_>, id: &str, set_off: &mut Vec<SetOff>) -> Result<()> {
    tx.execute(
        "UPDATE feed_provider_state SET proxy_gen = proxy_gen + 1 WHERE provider_id = ?1",
        [id],
    )?;
    set_off.push(SetOff::ProviderRoute(id.into()));
    Ok(())
}

fn new_list_gen(tx: &Transaction<'_>, id: &str, set_off: &mut Vec<SetOff>) -> Result<()> {
    crate::feeds::store::new_provider_list_gen(tx, id)?;
    set_off.push(SetOff::ProviderListing(id.into()));
    Ok(())
}

fn invalidate_feed_source(tx: &Transaction<'_>, id: &str, set_off: &mut Vec<SetOff>) -> Result<()> {
    tx.execute(
        "UPDATE feed_state SET last_json = NULL, next_check_at = NULL WHERE feed_id = ?1",
        [id],
    )?;
    crate::feeds::store::new_source_gen(tx, id)?;
    set_off.push(SetOff::FeedSource(id.into()));
    Ok(())
}

/// A new model epoch for a feed whose provider points elsewhere now (feed-scheduling.md §4): a
/// fresh model, warm start and seen_blake3; the staleness reference is dropped (§8), and so is
/// the old source's `! Expires:` floor (a new source's list says its own).
fn new_model_epoch(
    tx: &Transaction<'_>,
    now: jiff::Timestamp,
    feed: &str,
    set_off: &mut Vec<SetOff>,
) -> Result<()> {
    tx.execute(
        "UPDATE feed_state SET epoch_at = ?2, seen_blake3 = NULL, stale_ref_json = NULL,
            warm_started_at = NULL, warm_span_at = NULL, next_ask_at = NULL,
            expires_s = NULL
         WHERE feed_id = ?1",
        params![feed, crate::util::ts(&now)],
    )?;
    set_off.push(SetOff::FeedEpoch(feed.into()));
    Ok(())
}

struct SourceChange {
    created: bool,
    route_changed: bool,
    elsewhere: bool,
}

fn persist_source_change(
    tx: &Transaction<'_>,
    now: jiff::Timestamp,
    after: &Model,
    p: &FeedProviderDef,
    change: SourceChange,
    set_off: &mut Vec<SetOff>,
) -> Result<()> {
    let id = &p.id;
    let reg = &after.modules.downloads;
    let keep_state = !change.created && !change.elsewhere && keeps_state(after, id);
    invalidate_provider_source(tx, id, change.created, keep_state, set_off)?;
    if change.route_changed {
        new_route_gen(tx, id, set_off)?;
    }
    if change.elsewhere || reg.get(&p.module).is_some_and(|m| !m.can_list(&p.config)) {
        // What the old source's listing selected and skipped goes with it: the new
        // source's first listing (or, for a provider that never lists, the selection
        // right after) decides them again, so no warning keeps the old source's files.
        // The last `k` choice replayed the old source's history.
        tx.execute(
            "UPDATE feed_provider_state SET listing_json = NULL, skipped_json = NULL,
                 capacity_skipped_json = NULL, k_choice_json = CASE WHEN ?2 THEN NULL ELSE k_choice_json END
             WHERE provider_id = ?1",
            params![id, change.elsewhere],
        )?;
        if change.elsewhere {
            tx.execute(
                "DELETE FROM feed_provider_file_formats WHERE provider_id = ?1",
                [id],
            )?;
        }
    }
    for f in after.feeds.values().filter(|f| f.provider.as_deref() == Some(id)) {
        invalidate_feed_source(tx, &f.id, set_off)?;
        if change.elsewhere {
            new_model_epoch(tx, now, &f.id, set_off)?;
        }
    }
    Ok(())
}

fn persist_selection_edit(tx: &Transaction<'_>, id: &str) -> Result<()> {
    if crate::feeds::select::stored_listing(tx, id)?.is_none_or(|l| !l.whole) {
        // Without a whole listing to apply the new patterns to (one limited to the old
        // ones, or none: a walk that couldn't finish, whose retry delay lives in the
        // state), list again at once.
        tx.execute(
            "UPDATE feed_provider_state SET state_json = NULL, state_after_edit_json = NULL, next_check_at = NULL,
                due_cause = 'edit' WHERE provider_id = ?1",
            [id],
        )?;
        return Ok(());
    }
    // A whole listing is kept, but a newer one that couldn't finish may be waiting
    // for its retry (an older head's listing beside a failed walk at the current
    // head): the last check said which state ends that wait, and the provider lists again at once,
    // so the edit isn't applied to an obsolete listing alone.
    tx.execute(
        "UPDATE feed_provider_state SET state_json = state_after_edit_json, state_after_edit_json = NULL,
            next_check_at = NULL, due_cause = 'edit'
         WHERE provider_id = ?1 AND state_after_edit_json IS NOT NULL",
        [id],
    )?;
    Ok(())
}
