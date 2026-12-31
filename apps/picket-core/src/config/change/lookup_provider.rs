//! Lookup providers (providers.md): services asked about names. Live defaults (#12): the body
//! is the provider's intent ([`live`]). What it sends is stored as overrides (a field it leaves
//! out inherits; a full object overrides every field); the definition is resolved from the code
//! defaults, the preset it names and those overrides.
//!
//! - **Validation.** The intent resolves against its module and preset. Saves are checked
//!   against that preset ([`Handler::PRESETS`]); saves and deletes against the lookup modules
//!   the edges report ([`Handler::EDGE_MODULES`]). The cache generation and the last self-test
//!   are core's.
//! - **Storage.** The `lookup_providers` row. A delete takes its queue items, verdicts and
//!   blocks. A save that takes a query type out of its scope takes the queue items.
//! - **Sets off.** A save with **Clear cached verdicts** (`clear_cached_verdicts=true`) moves
//!   the cache generation on and deletes the provider's verdicts and blocks ([`SetOff::VerdictsCleared`]).
//!   The publisher rebuilds the set if a profile attaches this provider `before_answer`.
//!   The configuration objects of the edges that run it
//!   follow from the model ([`crate::edges::effects`]).

use anyhow::Result;
use rusqlite::Transaction;
use serde_json::Value;

use super::{Cascade, Decode, Handler, SetOff, object, unresolved};
use crate::config::live;
use crate::config::model::{EntityKind, LookupProviderDef, Model};
use crate::config::store::write_provider;
use crate::error::CoreResult;

pub(crate) struct LookupProvider;

impl Handler for LookupProvider {
    const KIND: EntityKind = EntityKind::LookupProvider;
    type Def = LookupProviderDef;
    const EDGE_MODULES: bool = true;
    const PRESETS: bool = true;

    fn revision(m: &Model, id: &str) -> Option<[u8; 16]> {
        m.lookup_providers.get(id).map(live::revision)
    }

    fn decode(m: &Model, mut body: Value, _cx: &mut Decode) -> CoreResult<LookupProviderDef> {
        // Edges compare a query's type with these as text, so each is stored as they write it.
        if let Some(types) = body.pointer_mut("/scope/qtypes").and_then(Value::as_array_mut) {
            for t in types {
                if let Some(n) = t.as_str().and_then(picket_wire::types::rtype_from_text) {
                    *t = picket_wire::types::TypeText(n).to_string().into();
                }
            }
        }
        let (managed, stored) = live::split(&body);
        object(Self::KIND, &body)?;
        Ok(live::resolve(&m.modules, &managed, &stored)
            .map_err(|e| unresolved(&e))?
            .0)
    }

    fn id(def: &mut LookupProviderDef) -> &mut String {
        &mut def.id
    }

    fn store(m: &mut Model, id: &str, mut p: LookupProviderDef, cx: &mut Decode) -> CoreResult<()> {
        match m.lookup_providers.get(id) {
            None => p.cache_generation = picket_api::ids::new_id64(),
            Some(old) => {
                // providers.md §4: **Clear cached verdicts on save**. Only an explicit `true`
                // clears (#189): a save that doesn't ask keeps the verdicts, a config change
                // included, so what the form shows (unticked, its option left out) is what
                // the save does. Proposing the tick when the config changed is the form's.
                p.cache_generation = if cx.opts.clear_cached_verdicts == Some(true) {
                    picket_api::ids::new_id64()
                } else {
                    old.cache_generation.clone()
                };
                p.last_self_test = old.last_self_test.clone();
            }
        }
        m.lookup_providers.insert(id.into(), p);
        Ok(())
    }

    fn remove(m: &mut Model, id: &str, _cascade: &mut Cascade) {
        m.lookup_providers.remove(id);
    }

    fn write(tx: &Transaction<'_>, m: &Model, id: &str) -> Result<()> {
        write_provider(tx, &m.modules, &m.lookup_providers[id])
    }

    fn persist(
        tx: &Transaction<'_>,
        now: jiff::Timestamp,
        before: &Model,
        after: &Model,
        id: &str,
        set_off: &mut Vec<SetOff>,
    ) -> Result<()> {
        let p = &after.lookup_providers[id];
        write_provider(tx, &after.modules, p)?;
        if let Some(old) = before.lookup_providers.get(id) {
            let kept = &p.settings.scope.qtypes;
            if old.settings.scope.qtypes.iter().any(|t| !kept.contains(t)) {
                crate::lookups::queue::drop_provider_in(tx, id)?;
            }
        }
        if let Some(old) = before.lookup_providers.get(id)
            && old.cache_generation != p.cache_generation
        {
            // A generation change deletes verdicts, tombstones and cached Blocks for alerts.
            tx.execute("DELETE FROM lookup_verdicts WHERE provider_id = ?1", [id])?;
            tx.execute("DELETE FROM lookup_blocks WHERE provider_id = ?1", [id])?;
            let sync = crate::lookups::sync_providers(after).iter().any(|s| s == id);
            let confirmed_now = !sync || after.edges.is_empty();
            let now_s = crate::util::ts(&now);
            crate::lookups::record_flush_in(
                tx,
                &crate::lookups::FlushInsert {
                    provider_id: id,
                    scope: "all",
                    edge_id: None,
                    request_id: None,
                    cache_generation: &p.cache_generation,
                    requested_at: &now_s,
                    confirmed_at: confirmed_now.then_some(now_s.as_str()),
                },
            )?;
            set_off.push(SetOff::VerdictsCleared(id.into()));
        }
        Ok(())
    }

    fn delete_rows(tx: &Transaction<'_>, _now: jiff::Timestamp, id: &str) -> Result<()> {
        // Deleting a provider deletes its queue items, verdicts, blocks and flush history.
        tx.execute("DELETE FROM lookup_providers WHERE id = ?1", [id])?;
        crate::lookups::queue::drop_provider_in(tx, id)?;
        tx.execute("DELETE FROM lookup_verdicts WHERE provider_id = ?1", [id])?;
        tx.execute("DELETE FROM lookup_blocks WHERE provider_id = ?1", [id])?;
        tx.execute("DELETE FROM lookup_flushes WHERE provider_id = ?1", [id])?;
        Ok(())
    }
}
