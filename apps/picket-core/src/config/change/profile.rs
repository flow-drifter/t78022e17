//! Profiles: what a client's queries get. Live defaults (#71): the body is the profile's intent
//! ([`profile_live`]): its identity and relationships, and the behaviour it sets; what it leaves
//! out follows the release's defaults.
//!
//! - **Validation.** The intent resolves against the code defaults; an unknown field is refused.
//!   `system` is the system's to set. Saves and deletes are checked against the lookup modules
//!   the edges report ([`Handler::EDGE_MODULES`]).
//! - **Storage.** The `profiles` row: the effective definition and the intent. Removing a trial
//!   bundle from its owning profile (or deleting that profile) retires unused, unchanged
//!   generated bundles. Edited or shared bundles stay as ordinary bundles.
//! - **Sets off.** The configuration objects of the edges that run it
//!   ([`crate::edges::effects`]). Adding a provider's first `before_answer` attachment makes
//!   the publisher build its verdict set. Removing its last such attachment retires the set.

use std::collections::BTreeSet;

use anyhow::Result;
use rusqlite::{Transaction, params};
use serde_json::Value;

use super::{Cascade, Decode, Handler, SaveOpts, SetOff, bundle_revision, object, unresolved};
use crate::config::model::{EntityKind, Model, ProfileDef};
use crate::config::store::write_profile;
use crate::config::system;
use crate::config::{profile_live, refs};
use crate::error::CoreResult;

pub(crate) struct Profile;

impl Handler for Profile {
    const KIND: EntityKind = EntityKind::Profile;
    type Def = ProfileDef;
    const EDGE_MODULES: bool = true;

    fn decode(m: &Model, body: Value, cx: &mut Decode) -> CoreResult<ProfileDef> {
        object(Self::KIND, &body)?;
        let (mut managed, stored) = profile_live::split(&body);
        if !managed.contains_key("dns_name") {
            let fallback = match cx.path_id() {
                Some(id) => m
                    .profiles
                    .get(id)
                    .map(|p| p.edge.dns_name.clone())
                    .unwrap_or_else(|| id.to_owned()),
                None => managed
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            };
            managed.insert("dns_name".into(), Value::String(fallback));
        }
        if !managed.contains_key("upstream_group")
            && let Some(p) = cx.path_id().and_then(|id| m.profiles.get(id))
        {
            managed.insert(
                "upstream_group".into(),
                Value::String(p.edge.upstream_group.clone()),
            );
        }
        Ok(profile_live::resolve(&managed, &stored)
            .map_err(|e| unresolved(&e))?
            .0)
    }

    fn revision(m: &Model, id: &str) -> Option<[u8; 16]> {
        m.profiles.get(id).map(profile_live::revision)
    }

    fn id(def: &mut ProfileDef) -> &mut String {
        &mut def.id
    }

    fn store(m: &mut Model, id: &str, mut p: ProfileDef, _cx: &mut Decode) -> CoreResult<()> {
        p.system = system::is_system(Self::KIND, id);
        m.profiles.insert(id.into(), p);
        Ok(())
    }

    fn remove(m: &mut Model, id: &str, _cascade: &mut Cascade) {
        m.profiles.remove(id);
    }

    fn cascade(after: &mut Model, id: &str, opts: SaveOpts, cascade: &mut Cascade) {
        let active: BTreeSet<String> = after
            .profiles
            .get(id)
            .map(|p| p.trial_bundles.iter().cloned().collect())
            .unwrap_or_default();
        // `after.bundles` is a `BTreeMap`, so candidate bundles are processed in deterministic id order.
        let owned: Vec<String> = after
            .bundles
            .iter()
            .filter(|(bid, b)| {
                b.trial_profile.as_deref() == Some(id)
                    && !active.contains(bid.as_str())
                    && !b.system
                    && !system::is_system(EntityKind::Bundle, bid)
            })
            .map(|(bid, _)| bid.clone())
            .collect();
        for bid in owned {
            // A profile revision doesn't cover bundle edits. Only a dedicated trial action
            // can retire an edited definition, and only the revision it acted on.
            let b = &after.bundles[&bid];
            let current = Some(bundle_revision(b));
            if (b.trial_start_revision == current || opts.trial_end_revision == current)
                && refs::of(after, EntityKind::Bundle, &bid).used_by.is_empty()
            {
                after.bundles.remove(&bid);
                cascade.deleted.push((EntityKind::Bundle, bid));
            } else if let Some(b) = after.bundles.get_mut(&bid) {
                b.trial_profile = None;
                b.trial_start_revision = None;
                cascade.rewritten.push((EntityKind::Bundle, bid));
            }
        }
    }

    fn write(tx: &Transaction<'_>, m: &Model, id: &str) -> Result<()> {
        write_profile(tx, &m.profiles[id])?;
        crate::unifi::store::expire_unwanted_writes(tx)?;
        Ok(())
    }

    fn persist(
        tx: &Transaction<'_>,
        now: jiff::Timestamp,
        _before: &Model,
        after: &Model,
        id: &str,
        _set_off: &mut Vec<SetOff>,
    ) -> Result<()> {
        Self::write(tx, after, id)?;
        let active: BTreeSet<&str> = after.profiles[id]
            .trial_bundles
            .iter()
            .map(String::as_str)
            .collect();
        let existing: Vec<String> = {
            let mut st = tx.prepare("SELECT bundle_id FROM profile_trials WHERE profile_id = ?1")?;
            st.query_map([id], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?
        };
        for b in existing {
            if !active.contains(b.as_str()) {
                tx.execute(
                    "DELETE FROM profile_trials WHERE profile_id = ?1 AND bundle_id = ?2",
                    params![id, b],
                )?;
            }
        }
        let started_at = crate::util::ts(&now);
        for b in active {
            tx.execute(
                "INSERT OR IGNORE INTO profile_trials(profile_id, bundle_id, started_at) VALUES (?1, ?2, ?3)",
                params![id, b, started_at],
            )?;
        }
        Ok(())
    }

    fn delete_rows(tx: &Transaction<'_>, _now: jiff::Timestamp, id: &str) -> Result<()> {
        tx.execute("DELETE FROM profile_trials WHERE profile_id = ?1", [id])?;
        tx.execute("DELETE FROM profiles WHERE id = ?1", [id])?;
        crate::unifi::store::expire_unwanted_writes(tx)?;
        Ok(())
    }
}
