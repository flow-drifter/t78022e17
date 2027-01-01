//! Upstream groups: the upstreams a profile, a forward zone, core's resolver or the DNSSEC
//! cross-check forwards to. Live defaults (#12): the body is the group's intent ([`net_live`]);
//! its preset's members are built again in the model.
//!
//! - **Validation.** The intent resolves against the code defaults and the preset it names.
//!   Saves are checked against that preset ([`Handler::PRESETS`]). `cloudflare` and
//!   `cloudflare-security` are system objects.
//! - **Storage.** The `upstream_groups` row; its preset's members are not stored.
//! - **Sets off.** The configuration objects of the edges whose profiles and zones use it
//!   ([`crate::edges::effects`]), and core's shared references ([`crate::config::shared`]).

use anyhow::Result;
use rusqlite::Transaction;
use serde_json::Value;

use super::{Cascade, Decode, Handler, object, unresolved};
use crate::config::model::{EntityKind, Model, UpstreamGroupDef};
use crate::config::net_live;
use crate::config::store::write_group;
use crate::error::CoreResult;

pub(crate) struct UpstreamGroup;

impl Handler for UpstreamGroup {
    const KIND: EntityKind = EntityKind::UpstreamGroup;
    type Def = UpstreamGroupDef;
    const PRESETS: bool = true;

    fn revision(m: &Model, id: &str) -> Option<[u8; 16]> {
        m.upstream_groups.get(id).map(net_live::revision_of_group)
    }

    fn decode(_m: &Model, body: Value, cx: &mut Decode) -> CoreResult<UpstreamGroupDef> {
        object(Self::KIND, &body)?;
        let mut body = body;
        // The path's id, also over an empty one: the members' ids are built from it.
        if let (Some(id), Some(fields)) = (cx.path_id(), body.as_object_mut())
            && fields.get("id").and_then(Value::as_str).is_none_or(str::is_empty)
        {
            fields.insert("id".into(), Value::String(id.into()));
        }
        let (managed, stored) = net_live::split(net_live::Kind::Group, &body);
        Ok(net_live::resolve_group(&managed, &stored)
            .map_err(|e| unresolved(&e))?
            .0)
    }

    fn id(def: &mut UpstreamGroupDef) -> &mut String {
        &mut def.id
    }

    fn store(m: &mut Model, id: &str, g: UpstreamGroupDef, _cx: &mut Decode) -> CoreResult<()> {
        m.upstream_groups.insert(id.into(), g);
        net_live::add_owned(m);
        Ok(())
    }

    fn remove(m: &mut Model, id: &str, _cascade: &mut Cascade) {
        m.upstream_groups.remove(id);
        // Its owned members go with it.
        net_live::add_owned(m);
    }

    fn write(tx: &Transaction<'_>, m: &Model, id: &str) -> Result<()> {
        write_group(tx, &m.upstream_groups[id])
    }

    fn delete_rows(tx: &Transaction<'_>, _now: jiff::Timestamp, id: &str) -> Result<()> {
        tx.execute("DELETE FROM upstream_groups WHERE id = ?1", [id])?;
        Ok(())
    }
}
