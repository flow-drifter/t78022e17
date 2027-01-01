//! Upstreams: the resolvers groups forward to. Live defaults (#12): the body is the upstream's
//! intent ([`net_live`]).
//!
//! - **Validation.** The intent resolves against the code defaults. A member of a group's
//!   preset is the group's: it can't be replaced or deleted on its own. Saves are checked
//!   against the preset they name ([`Handler::PRESETS`]).
//! - **Storage.** The `upstreams` row.
//! - **Sets off.** The configuration objects of the edges whose groups use it
//!   ([`crate::edges::effects`]).

use anyhow::Result;
use rusqlite::Transaction;
use serde_json::Value;

use super::{Cascade, Decode, Handler, invalid, object, unresolved};
use crate::config::model::{EntityKind, Model, UpstreamDef};
use crate::config::net_live;
use crate::config::store::write_upstream;
use crate::error::{CoreError, CoreResult};

pub(crate) struct Upstream;

/// The names of the upstream and of the group, if `id` is a member that a group's preset gives it.
fn preset_member<'a>(m: &'a Model, id: &str) -> Option<(&'a str, &'a str)> {
    let u = m.upstreams.get(id)?;
    let owner = u.owner.as_ref()?;
    Some((&u.name, m.upstream_groups.get(owner).map_or(owner, |g| &g.name)))
}

impl Handler for Upstream {
    const KIND: EntityKind = EntityKind::Upstream;
    type Def = UpstreamDef;
    const PRESETS: bool = true;

    fn revision(m: &Model, id: &str) -> Option<[u8; 16]> {
        m.upstreams.get(id).map(net_live::revision_of_upstream)
    }

    fn decode(_m: &Model, body: Value, _cx: &mut Decode) -> CoreResult<UpstreamDef> {
        object(Self::KIND, &body)?;
        let (managed, stored) = net_live::split(net_live::Kind::Upstream, &body);
        Ok(net_live::resolve_upstream(&managed, &stored)
            .map_err(|e| unresolved(&e))?
            .0)
    }

    fn id(def: &mut UpstreamDef) -> &mut String {
        &mut def.id
    }

    fn store(m: &mut Model, id: &str, u: UpstreamDef, _cx: &mut Decode) -> CoreResult<()> {
        if let Some((upstream, group)) = preset_member(m, id) {
            return Err(invalid(format!(
                "upstream {upstream:?} is a member of group {group:?}'s preset: change the group (leave the member out, or add your own upstreams)"
            )));
        }
        m.upstreams.insert(id.into(), u);
        Ok(())
    }

    fn refuse_delete(before: &Model, id: &str) -> CoreResult<()> {
        match preset_member(before, id) {
            Some((upstream, group)) => Err(CoreError::Conflict(format!(
                "upstream {upstream:?} is a member of group {group:?}'s preset: leave it out of that group instead (exclude its slot)"
            ))),
            None => Ok(()),
        }
    }

    fn remove(m: &mut Model, id: &str, _cascade: &mut Cascade) {
        m.upstreams.remove(id);
    }

    fn write(tx: &Transaction<'_>, m: &Model, id: &str) -> Result<()> {
        write_upstream(tx, &m.upstreams[id])
    }

    fn delete_rows(tx: &Transaction<'_>, _now: jiff::Timestamp, id: &str) -> Result<()> {
        tx.execute("DELETE FROM upstreams WHERE id = ?1", [id])?;
        Ok(())
    }
}
