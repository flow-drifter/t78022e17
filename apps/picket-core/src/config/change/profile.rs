//! Profiles: what a client's queries get.
//!
//! - **Validation.** `system` is the system's to set. Saves and deletes are checked against the
//!   lookup modules the edges report ([`Handler::EDGE_MODULES`]).
//! - **Storage.** The `profiles` row.
//! - **Sets off.** The configuration objects of the edges that run it
//!   ([`crate::edges::effects`]). Adding a provider's first `before_answer` attachment makes
//!   the publisher build its verdict set. Removing its last such attachment retires the set.

use anyhow::Result;
use rusqlite::Transaction;
use serde_json::Value;

use super::{Cascade, Decode, Handler, parse};
use crate::config::model::{EntityKind, Model, ProfileDef};
use crate::config::store::write_profile;
use crate::config::system;
use crate::error::CoreResult;

pub(crate) struct Profile;

impl Handler for Profile {
    const KIND: EntityKind = EntityKind::Profile;
    type Def = ProfileDef;
    const EDGE_MODULES: bool = true;

    fn decode(_m: &Model, body: Value, _cx: &mut Decode) -> CoreResult<ProfileDef> {
        parse(Self::KIND, body)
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

    fn write(tx: &Transaction<'_>, m: &Model, id: &str) -> Result<()> {
        write_profile(tx, &m.profiles[id])
    }

    fn delete_rows(tx: &Transaction<'_>, id: &str) -> Result<()> {
        tx.execute("DELETE FROM profiles WHERE id = ?1", [id])?;
        Ok(())
    }
}
