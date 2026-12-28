//! The integration's rows in `core.db` (`db::schema`).

use std::collections::BTreeMap;

use jiff::Timestamp;
use picket_api::unifi::{
    AssignmentLease, Capabilities, ControllerError, ControllerWrite, GroupKind, Inventory, ObjectRole,
    SiteInventory, WriteOp, WriteResult, WriteState,
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};

use super::objects::Deletion;
use super::{Binding, Controller, Issued, WRITE_TTL_S};
use crate::error::{CoreError, CoreResult};

/// A stored snapshot before it is parsed.
pub struct SnapshotRow {
    /// The edge whose controller it was read from.
    pub edge: String,
    pub site: String,
    pub read_id: String,
    pub observed_at: Timestamp,
    pub adoption: bool,
    pub max_age_s: u64,
    pub body: String,
}

pub struct InputRows {
    pub controllers: Vec<Controller>,
    pub snapshots: Vec<SnapshotRow>,
    pub bindings: Vec<Binding>,
    pub nat_targets: super::nat::Targets,
    pub nat_rules: Vec<super::nat::RuleRow>,
    pub approvals: super::nat::Approvals,
}

/// Everything a render pass reads, from an already-open transaction or connection.
pub fn load_inputs_from(c: &Connection) -> CoreResult<InputRows> {
    Ok(InputRows {
        controllers: controllers(c)?,
        snapshots: snapshots(c)?,
        bindings: bindings(c, None)?,
        nat_targets: super::nat::load_targets(c)?,
        nat_rules: super::nat::load_rules(c)?,
        approvals: super::nat::load_approvals(c)?,
    })
}

/// Everything a render pass reads, from one snapshot of the database.
pub fn load_inputs(c: &Connection) -> CoreResult<InputRows> {
    let tx = c.unchecked_transaction()?;
    let out = load_inputs_from(&tx)?;
    tx.commit()?;
    Ok(out)
}

/// The version of the Network application that `edge`'s snapshot was read from.
pub fn snapshot_version(c: &Connection, edge: &str) -> rusqlite::Result<Option<String>> {
    let version = c
        .query_row(
            "SELECT r.version FROM unifi_sites s JOIN unifi_reads r ON r.read_id = s.read_id
             WHERE s.edge_id = ?1",
            [edge],
            |r| r.get(0),
        )
        .optional()?;
    Ok(version.flatten())
}

/// The read each edge's snapshot is, by edge.
pub fn snapshot_reads(c: &Connection) -> rusqlite::Result<BTreeMap<String, String>> {
    c.prepare("SELECT edge_id, read_id FROM unifi_sites")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect()
}

const CONTROLLER_COLUMNS: &str =
    "generation, edge_id, url, api_key_secret, trust_store_id, pin_sha256, refresh_s,
    max_age_s, updated_at, multi_site_refused, proven_url";

fn controller_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Controller> {
    Ok(Controller {
        generation: r.get(0)?,
        edge: r.get(1)?,
        url: r.get(2)?,
        api_key_secret: r.get(3)?,
        trust_store: r.get(4)?,
        pin_sha256: r.get(5)?,
        refresh_s: r.get(6)?,
        max_age_s: r.get::<_, i64>(7)?.try_into().unwrap_or(0),
        updated_at: r.get(8)?,
        multi_site_refused: r.get(9)?,
        proven_url: r.get(10)?,
    })
}

/// Every edge's controller, by edge.
pub fn controllers(c: &Connection) -> rusqlite::Result<Vec<Controller>> {
    let mut st = c.prepare(&format!(
        "SELECT {CONTROLLER_COLUMNS} FROM unifi_controllers ORDER BY edge_id"
    ))?;
    st.query_map([], controller_row)?.collect()
}

/// `edge`'s controller.
pub fn controller(c: &Connection, edge: &str) -> rusqlite::Result<Option<Controller>> {
    c.query_row(
        &format!("SELECT {CONTROLLER_COLUMNS} FROM unifi_controllers WHERE edge_id = ?1"),
        [edge],
        controller_row,
    )
    .optional()
}

/// Whether `a` and `b` are reached with the same key and trust: with others, it is another controller
/// as far as what it said can be believed.
fn same_credentials(a: &Controller, b: &Controller) -> bool {
    (&a.api_key_secret, &a.trust_store, &a.pin_sha256) == (&b.api_key_secret, &b.trust_store, &b.pin_sha256)
}

/// Which console a complete read shows, against the one recorded of the same generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Console {
    /// The recorded one, or the first one read.
    Same,
    Other,
    /// At a new address, or with a new site id: no gateway is connected to tell the console by.
    Unclear,
}

/// Judges the read `s` of the controller `c`. Its site must always be the recorded one. At a new address,
/// and when UniFi calls the site by another id than before, the recorded gateway must be connected too: a
/// copy of the site, restored on another console, has the same id, and names the same old one. Another site
/// counts as another console only once a gateway is connected, if one is recorded: UniFi may not have seen
/// its gateway yet, nor name the old ids, in its first answers after an update.
pub fn console(tx: &Transaction<'_>, c: &Controller, s: &SiteInventory) -> rusqlite::Result<Console> {
    let Some(recorded) = recorded_console(tx, &c.edge)? else {
        return Ok(Console::Same);
    };
    let same_site = recorded.site == s.id;
    if same_site && c.proven() && recorded.current_site == s.current_id {
        return Ok(Console::Same);
    }
    let mut connected = connected_gateways(s).peekable();
    Ok(
        if connected.peek().is_none() && (same_site || recorded.gateway.is_some()) {
            Console::Unclear
        } else if same_site && connected.any(|m| Some(m) == recorded.gateway.as_deref()) {
            Console::Same
        } else {
            Console::Other
        },
    )
}

fn connected_gateways(s: &SiteInventory) -> impl Iterator<Item = &str> {
    s.devices
        .iter()
        .filter(|d| d.is_gateway && d.connected)
        .map(|d| d.mac.as_str())
}

/// The console `edge`'s snapshot is of.
struct RecordedConsole {
    site: String,
    /// What UniFi called the site then.
    current_site: String,
    /// The MAC of its gateway, if one is known.
    gateway: Option<String>,
}

fn recorded_console(c: &Connection, edge: &str) -> rusqlite::Result<Option<RecordedConsole>> {
    c.query_row(
        "SELECT site_id, current_site_id, gateway_mac FROM unifi_sites WHERE edge_id = ?1",
        [edge],
        |r| {
            Ok(RecordedConsole {
                site: r.get(0)?,
                current_site: r.get(1)?,
                gateway: r.get(2)?,
            })
        },
    )
    .optional()
}

/// When a read last showed that UniFi calls the site of `edge`'s snapshot by another id.
pub fn renamed_at(c: &Connection, edge: &str) -> rusqlite::Result<Option<Timestamp>> {
    let at: Option<Option<String>> = c
        .query_row(
            "SELECT renamed_at FROM unifi_sites WHERE edge_id = ?1",
            [edge],
            |r| r.get(0),
        )
        .optional()?;
    Ok(at.flatten().and_then(|at| crate::util::parse_ts(&at)))
}

/// The console at `edge`'s address in force is the one its generation is of.
pub fn set_proven(tx: &Transaction<'_>, edge: &str) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE unifi_controllers SET proven_url = url WHERE edge_id = ?1",
        [edge],
    )?;
    Ok(())
}

/// Forgets what `edge`'s controller said: its snapshot and reads, and that an assignment is current. Bindings
/// and writes stay, under their generation (they no longer apply), and so do issued assignments (replay
/// evidence).
fn forget_controller(tx: &Transaction<'_>, edge: &str) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM unifi_sites WHERE edge_id = ?1", [edge])?;
    tx.execute("DELETE FROM unifi_reads WHERE edge_id = ?1", [edge])?;
    keep_none(tx, edge)
}

/// `edge` has no current assignment: its manifest names none.
pub fn keep_none(c: &Connection, edge: &str) -> rusqlite::Result<()> {
    c.execute(
        "UPDATE unifi_edge_state SET assignment_id = NULL, read_id = NULL, observed_at = NULL, issued_at = NULL
          WHERE edge_id = ?1 AND assignment_id IS NOT NULL",
        [edge],
    )?;
    Ok(())
}

/// An in-place change of a secret or trust store can point a controller that uses it at another
/// inventory even when the controller settings still name the same secret and trust store: each
/// such controller starts a new generation. `updated_at` moves with it, which gives the edge the
/// same time for its first read as after a replaced controller (`INITIAL_SNAPSHOT_GRACE_S`).
fn renew(tx: &Transaction<'_>, now: Timestamp, column: &str, value: &str) -> rusqlite::Result<()> {
    let edges: Vec<String> = tx
        .prepare(&format!(
            "SELECT edge_id FROM unifi_controllers WHERE {column} = ?1"
        ))?
        .query_map([value], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for edge in edges {
        forget_controller(tx, &edge)?;
        tx.execute(
            "UPDATE unifi_controllers SET generation = ?1, multi_site_refused = 0, updated_at = ?2,
                proven_url = url
             WHERE edge_id = ?3",
            params![picket_api::ids::new_id64(), crate::util::ts(&now), edge],
        )?;
    }
    Ok(())
}

/// `edge`'s controller is another console than the one recorded ([`Console::Other`]): it starts anew.
pub fn console_changed(tx: &Transaction<'_>, now: Timestamp, edge: &str) -> rusqlite::Result<()> {
    renew(tx, now, "edge_id", edge)
}

/// Secret `name`'s value changed: every controller whose API key it holds starts anew.
pub fn secret_changed(tx: &Transaction<'_>, now: Timestamp, name: &str) -> rusqlite::Result<()> {
    renew(tx, now, "api_key_secret", name)
}

/// Trust store `id`'s certificates changed: every controller that trusts it starts anew.
pub fn trust_store_changed(tx: &Transaction<'_>, now: Timestamp, id: &str) -> rusqlite::Result<()> {
    renew(tx, now, "trust_store_id", id)
}

/// Sets `v.edge`'s controller (`v.generation` is ignored). The generation stays when only its times
/// change, and when only its address does and it is known which console to expect there: `proven_url`
/// then stays behind until a read has shown it ([`console`]). Else a new generation starts, and the old
/// one's snapshot and reads go, in one transaction. Returns the controller as stored.
pub fn put_controller(tx: &Transaction, v: &Controller) -> CoreResult<Controller> {
    let known = recorded_console(tx, &v.edge)?.is_some_and(|c| c.gateway.is_some());
    let (generation, multi_site_refused, proven_url) = match controller(tx, &v.edge)? {
        Some(old) if same_credentials(&old, v) && (old.url == v.url || known) => {
            (old.generation, old.multi_site_refused, old.proven_url)
        }
        _ => {
            forget_controller(tx, &v.edge)?;
            (picket_api::ids::new_id64(), false, v.url.clone())
        }
    };
    let v = Controller {
        generation,
        multi_site_refused,
        proven_url,
        ..v.clone()
    };
    tx.execute(
        "INSERT INTO unifi_controllers(edge_id, generation, url, api_key_secret, trust_store_id, pin_sha256,
            refresh_s, max_age_s, updated_at, multi_site_refused, proven_url)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
         ON CONFLICT(edge_id) DO UPDATE SET generation = ?2, url = ?3, api_key_secret = ?4,
            trust_store_id = ?5, pin_sha256 = ?6, refresh_s = ?7, max_age_s = ?8, updated_at = ?9,
            multi_site_refused = ?10, proven_url = ?11",
        params![
            v.edge,
            v.generation,
            v.url,
            v.api_key_secret,
            v.trust_store,
            v.pin_sha256,
            v.refresh_s,
            crate::util::sat_i64(v.max_age_s),
            v.updated_at,
            v.multi_site_refused,
            v.proven_url,
        ],
    )?;
    // Shortening the lifetime revokes the tail of every current lease. Only a
    // fresh read can start another one, even if the operator raises the limit again.
    tx.execute(
        "UPDATE unifi_sites SET max_age_s = ?1 WHERE edge_id = ?2 AND max_age_s > ?1",
        params![crate::util::sat_i64(v.max_age_s), v.edge],
    )?;
    Ok(v)
}

/// `edge`'s controller generation now, in a transaction.
pub fn generation(c: &Connection, edge: &str) -> rusqlite::Result<Option<String>> {
    c.query_row(
        "SELECT generation FROM unifi_controllers WHERE edge_id = ?1",
        [edge],
        |r| r.get(0),
    )
    .optional()
}

pub(super) fn snapshots(c: &Connection) -> rusqlite::Result<Vec<SnapshotRow>> {
    let mut st = c.prepare(
        "SELECT s.site_id, s.read_id, s.observed_at, coalesce(r.cap_adoption, 0), s.body_json, s.max_age_s,
            s.edge_id
         FROM unifi_sites s LEFT JOIN unifi_reads r ON r.read_id = s.read_id ORDER BY s.edge_id",
    )?;
    st.query_map([], |r| {
        Ok(SnapshotRow {
            edge: r.get(6)?,
            site: r.get(0)?,
            read_id: r.get(1)?,
            observed_at: crate::util::parse_ts(&r.get::<_, String>(2)?).unwrap_or_default(),
            adoption: r.get(3)?,
            body: r.get(4)?,
            max_age_s: r.get::<_, i64>(5)?.try_into().unwrap_or(0),
        })
    })?
    .collect()
}

const BINDING_COLUMNS: &str =
    "id, edge_id, object_id, profile_id, additional, name_at_bind, created_at, updated_at, generation";

fn binding_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Binding> {
    Ok(Binding {
        id: r.get(0)?,
        edge: r.get(1)?,
        object: r.get(2)?,
        profile: r.get(3)?,
        additional: r.get(4)?,
        name_at_bind: r.get(5)?,
        created_at: r.get(6)?,
        updated_at: r.get(7)?,
        generation: r.get(8)?,
    })
}

/// The bindings, of one edge with `edge`, in a stable order.
pub fn bindings(c: &Connection, edge: Option<&str>) -> rusqlite::Result<Vec<Binding>> {
    let mut st = c.prepare(&format!(
        "SELECT {BINDING_COLUMNS} FROM unifi_bindings WHERE (?1 IS NULL OR edge_id = ?1)
         ORDER BY edge_id, object_id, additional, profile_id"
    ))?;
    st.query_map([edge], binding_row)?.collect()
}

pub fn insert_binding(c: &Connection, b: &Binding) -> rusqlite::Result<()> {
    c.execute(
        &format!("INSERT INTO unifi_bindings({BINDING_COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)"),
        params![
            b.id,
            b.edge,
            b.object,
            b.profile,
            b.additional,
            b.name_at_bind,
            b.created_at,
            b.updated_at,
            b.generation
        ],
    )?;
    Ok(())
}

pub fn update_binding(c: &Connection, b: &Binding) -> rusqlite::Result<()> {
    c.execute(
        "UPDATE unifi_bindings SET profile_id = ?2, updated_at = ?3, generation = ?4 WHERE id = ?1",
        params![b.id, b.profile, b.updated_at, b.generation],
    )?;
    Ok(())
}

pub fn delete_binding(c: &Connection, id: &str) -> rusqlite::Result<bool> {
    Ok(c.execute("DELETE FROM unifi_bindings WHERE id = ?1", [id])? > 0)
}

/// Refuses a configuration delete that would leave the integration naming what is gone: a
/// profile a binding maps to, a controller's trust store. Deleting an edge deletes its controller,
/// bindings and assignment state; deleting a profile keeps which groups and tags go with it. Call in
/// the delete's transaction.
pub fn check_delete(
    tx: &Transaction<'_>,
    kind: crate::config::EntityKind,
    id: &str,
    now: Timestamp,
) -> CoreResult<()> {
    use crate::config::EntityKind as K;
    let exists = |sql: &str| -> rusqlite::Result<bool> { tx.query_row(sql, [id], |r| r.get(0)) };
    let refused = match kind {
        K::Profile => exists("SELECT EXISTS (SELECT 1 FROM unifi_bindings WHERE profile_id = ?1)")?
            .then(|| format!("UniFi networks use profile {id:?}: change their profiles first")),
        K::TrustStore => exists("SELECT EXISTS (SELECT 1 FROM unifi_controllers WHERE trust_store_id = ?1)")?
            .then(|| format!("a UniFi controller trusts trust store {id:?}: change the controller first")),
        _ => None,
    };
    if let Some(m) = refused {
        return Err(CoreError::Conflict(m));
    }
    if kind == K::Profile {
        keep_deletions(tx, id, now)?;
    }
    if kind == K::Edge {
        forget_controller(tx, id)?;
        tx.execute("DELETE FROM unifi_deletions WHERE edge_id = ?1", [id])?;
        tx.execute("DELETE FROM unifi_controllers WHERE edge_id = ?1", [id])?;
        tx.execute("DELETE FROM unifi_bindings WHERE edge_id = ?1", [id])?;
        tx.execute("DELETE FROM unifi_edge_state WHERE edge_id = ?1", [id])?;
        super::nat::forget_edge(tx, id)?;
    }
    Ok(())
}

/// A secret delete is refused while a controller's API key names it.
pub fn secret_in_use(tx: &Transaction<'_>, name: &str) -> rusqlite::Result<bool> {
    tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM unifi_controllers WHERE api_key_secret = ?1)",
        [name],
        |r| r.get(0),
    )
}

/// Keeps the ids of deleted profile `id`'s groups and tags (`unifi_deletions`), on every edge: those
/// its snapshot holds, and those made since it was read.
fn keep_deletions(tx: &Transaction<'_>, id: &str, now: Timestamp) -> CoreResult<()> {
    let now = crate::util::ts(&now);
    let names = ObjectRole::ALL.map(|r| r.object_name(id));
    let mut found: Vec<(String, String, GroupKind, String, String)> = Vec::new();
    for c in controllers(tx)? {
        let inv = snapshot_inventory(tx, &c.edge)?.unwrap_or_default();
        for (kind, list) in super::objects::lists(&inv) {
            for g in list.iter().filter(|g| names.contains(&g.name)) {
                found.push((
                    c.edge.clone(),
                    c.generation.clone(),
                    kind,
                    g.id.clone(),
                    g.name.clone(),
                ));
            }
        }
        let mut st = tx.prepare(&format!(
            "SELECT {WRITE_COLUMNS} FROM unifi_writes
             WHERE edge_id = ?1 AND generation = ?2 AND op_kind = 'create_group' AND created_object IS NOT NULL"
        ))?;
        for w in st.query_map(params![c.edge, c.generation], write_row)? {
            // One the snapshot holds goes by its name there.
            if let Some(w) = w?
                && let (WriteOp::CreateGroup { kind, name }, Some(object)) = (w.op, w.created)
                && names.contains(&name)
                && !super::objects::lists(&inv)
                    .iter()
                    .any(|(k, l)| *k == kind && l.iter().any(|g| g.id == object))
            {
                found.push((c.edge.clone(), c.generation.clone(), kind, object, name));
            }
        }
    }
    for (edge, generation, kind, object, name) in found {
        keep_deletion(tx, &edge, &generation, kind, &object, &name, &now)?;
    }
    Ok(())
}

fn keep_deletion(
    c: &Connection,
    edge: &str,
    generation: &str,
    kind: GroupKind,
    object: &str,
    name: &str,
    at: &str,
) -> rusqlite::Result<()> {
    c.execute(
        "INSERT OR REPLACE INTO unifi_deletions(edge_id, generation, kind, object_id, name, at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![edge, generation, kind_str(kind), object, name, at],
    )?;
    Ok(())
}

/// Keeps for deletion the object that write `id` made, when its profile was deleted before the
/// edge reported it.
fn keep_late_creation(c: &Connection, id: &str, now: &str) -> rusqlite::Result<()> {
    let w = c
        .query_row(
            &format!("SELECT {WRITE_COLUMNS} FROM unifi_writes WHERE write_id = ?1"),
            [id],
            write_row,
        )
        .optional()?
        .flatten();
    if let Some(w) = w
        && let (WriteOp::CreateGroup { kind, name }, Some(object)) = (&w.op, &w.created)
        && !still_wanted(c, &w.op)?
    {
        keep_deletion(c, &w.edge, &w.generation, *kind, object, name, now)?;
    }
    Ok(())
}

fn kind_str(k: GroupKind) -> &'static str {
    match k {
        GroupKind::ClientGroup => "client_group",
        GroupKind::DeviceTag => "device_tag",
    }
}

/// The groups and tags of deleted profiles still to delete on `edge`'s controller `generation`.
pub fn deletions(c: &Connection, edge: &str, generation: &str) -> rusqlite::Result<Vec<Deletion>> {
    let mut st = c.prepare(
        "SELECT kind, object_id, name, at FROM unifi_deletions WHERE edge_id = ?1 AND generation = ?2
         ORDER BY kind, object_id",
    )?;
    st.query_map(params![edge, generation], |r| {
        Ok(Deletion {
            edge: edge.to_owned(),
            generation: generation.to_owned(),
            kind: if r.get::<_, String>(0)? == "device_tag" {
                GroupKind::DeviceTag
            } else {
                GroupKind::ClientGroup
            },
            id: r.get(1)?,
            name: r.get(2)?,
            at: r.get(3)?,
        })
    })?
    .collect()
}

/// Drops the deletions that are done: of a controller no longer in force, of an object a snapshot
/// read since no longer holds, or whose profile exists again (the object is its again).
pub fn prune_deletions(c: &mut Connection) -> CoreResult<()> {
    let tx = c.transaction()?;
    tx.execute(
        "DELETE FROM unifi_deletions WHERE NOT EXISTS (SELECT 1 FROM unifi_controllers u
           WHERE u.edge_id = unifi_deletions.edge_id AND u.generation = unifi_deletions.generation)",
        [],
    )?;
    for c in controllers(&tx)? {
        let waiting = deletions(&tx, &c.edge, &c.generation)?;
        if waiting.is_empty() {
            continue;
        }
        let snap: Option<(String, String)> = tx
            .query_row(
                "SELECT s.body_json, r.started_at FROM unifi_sites s JOIN unifi_reads r ON r.read_id = s.read_id
                 WHERE s.edge_id = ?1 AND r.clock_synced = 1",
                [&c.edge],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let inv: Option<SiteInventory> = snap.as_ref().and_then(|(b, _)| serde_json::from_str(b).ok());
        for d in waiting {
            // The read's start is by the edge's clock, which may run ahead of core's.
            let read = snap.as_ref().and_then(|(_, at)| crate::util::parse_ts(at));
            let since = read
                .zip(crate::util::parse_ts(&d.at))
                .is_some_and(|(read, at)| read - at > jiff::SignedDuration::from_secs(super::MAX_SKEW_S));
            let gone = since
                && inv.as_ref().is_some_and(|i| {
                    !super::objects::lists(i)
                        .iter()
                        .any(|(k, l)| *k == d.kind && l.iter().any(|g| g.id == d.id))
                });
            let again = match ObjectRole::of(&d.name) {
                Some((role, p)) => valid_object(&tx, role, p)?,
                None => true,
            };
            if gone || again {
                tx.execute(
                    "DELETE FROM unifi_deletions WHERE edge_id = ?1 AND kind = ?2 AND object_id = ?3",
                    params![d.edge, kind_str(d.kind), d.id],
                )?;
            }
        }
    }
    tx.commit()?;
    Ok(())
}

/// `edge`'s writes of controller `generation` asked for lately, newest first: within a day, so one
/// that failed is still known when it is due again. One dated ahead of `now` isn't among them, or it
/// would stay the newest, and nothing be asked for again, until that time.
pub fn recent_writes(
    c: &Connection,
    edge: &str,
    generation: &str,
    now: Timestamp,
) -> rusqlite::Result<Vec<WriteRow>> {
    let since = crate::util::ts(&(now - jiff::SignedDuration::from_hours(24)));
    let mut st = c.prepare(&format!(
        "SELECT {WRITE_COLUMNS} FROM unifi_writes WHERE edge_id = ?1 AND generation = ?2 AND requested_at > ?3
           AND requested_at <= ?4 ORDER BY requested_at DESC, write_id DESC"
    ))?;
    let latest = crate::util::ts(&crate::clock::latest(now));
    st.query_map(params![edge, generation, since, latest], write_row)?
        .filter_map(Result::transpose)
        .collect()
}

/// Keeps `issued` as `edge`'s current assignment: its body (once), and the edge's state. One
/// built under a controller generation no longer in force is refused (`Conflict`), in the
/// transaction that would keep it, so an edge is never leased a replaced controller's revision.
pub fn keep_issued(c: &mut Connection, edge: &str, issued: &Issued, now: &str) -> CoreResult<()> {
    let tx = c.transaction()?;
    if generation(&tx, edge)?.as_deref() != Some(issued.assignment.generation.as_str()) {
        return Err(CoreError::Conflict(
            "the UniFi controller changed while the assignment was built; it is built again".into(),
        ));
    }
    let body = String::from_utf8_lossy(&issued.bytes).into_owned();
    tx.execute(
        "INSERT INTO unifi_assignments(edge_id, assignment_id, generation, site_id, created_at, body_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT DO NOTHING",
        params![
            edge,
            issued.lease.id,
            issued.assignment.generation,
            issued.assignment.site,
            now,
            body
        ],
    )?;
    let observed = crate::util::ts(&issued.observed_at);
    tx.execute(
        "INSERT INTO unifi_edge_state(edge_id, assignment_id, read_id, observed_at, issued_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(edge_id) DO UPDATE SET issued_at = CASE WHEN assignment_id IS ?2 THEN issued_at ELSE ?5 END,
            assignment_id = ?2, read_id = ?3, observed_at = ?4",
        params![edge, issued.lease.id, issued.read_id, observed, now],
    )?;
    tx.commit()?;
    Ok(())
}

/// The bytes of `edge`'s assignment `id`, as served, with when it was made.
pub fn assignment_body(c: &Connection, edge: &str, id: &str) -> rusqlite::Result<Option<(Vec<u8>, String)>> {
    c.query_row(
        "SELECT CAST(body_json AS BLOB), created_at FROM unifi_assignments WHERE edge_id = ?1 AND assignment_id = ?2",
        params![edge, id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
}

/// What an edge reported applying (`have.assignment`), in its status transaction.
pub fn applied(
    tx: &Transaction<'_>,
    edge: &str,
    assignment: Option<&AssignmentLease>,
    now: &str,
) -> rusqlite::Result<()> {
    let id = assignment.map(|l| l.id.as_str());
    let observed_at = assignment.map(|l| l.observed_at);
    let expires_at = assignment.map(|l| l.expires_at);
    let read_id = assignment.and_then(|l| l.read_id.as_deref());
    if let Some(id) = id {
        tx.execute(
            "UPDATE unifi_assignments SET last_used_at = ?3 WHERE edge_id = ?1 AND assignment_id = ?2",
            params![edge, id, now],
        )?;
    }
    // A row only once the edge was issued or applies one: other edges report none at every
    // heartbeat.
    tx.execute(
        "UPDATE unifi_edge_state SET applied_at = CASE
                WHEN applied_id IS ?2
                 AND applied_observed_at IS ?3
                 AND applied_expires_at IS ?4
                 AND applied_read_id IS ?5
                THEN applied_at
                ELSE ?6
            END,
            applied_id = ?2,
            applied_observed_at = ?3,
            applied_expires_at = ?4,
            applied_read_id = ?5
         WHERE edge_id = ?1",
        params![edge, id, observed_at, expires_at, read_id, now],
    )?;
    if assignment.is_some() {
        tx.execute(
            "INSERT INTO unifi_edge_state(
                edge_id, applied_id, applied_observed_at, applied_expires_at, applied_read_id, applied_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(edge_id) DO NOTHING",
            params![edge, id, observed_at, expires_at, read_id, now],
        )?;
    }
    Ok(())
}

/// Drops assignments no edge has used within `cutoff`, except each edge's current and applied
/// one. Returns how many went.
pub fn prune_assignments(tx: &Transaction<'_>, cutoff: &str) -> rusqlite::Result<usize> {
    tx.execute(
        "DELETE FROM unifi_assignments WHERE coalesce(last_used_at, created_at) < ?1
            AND NOT EXISTS (SELECT 1 FROM unifi_edge_state s WHERE s.edge_id = unifi_assignments.edge_id
                AND unifi_assignments.assignment_id IN (s.assignment_id, s.applied_id))",
        [cutoff],
    )
}

/// Per edge: the assignment issued now and the lease the edge last reported applying.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EdgeStateRow {
    pub assignment_id: Option<String>,
    pub read_id: Option<String>,
    pub observed_at: Option<String>,
    pub applied_id: Option<String>,
    pub applied_lease: Option<AssignmentLease>,
    pub applied_at: Option<String>,
}

pub fn edge_states(c: &Connection) -> rusqlite::Result<BTreeMap<String, EdgeStateRow>> {
    let mut st = c.prepare(
        "SELECT edge_id, assignment_id, read_id, observed_at, applied_id, applied_observed_at,
                applied_expires_at, applied_read_id, applied_at
         FROM unifi_edge_state",
    )?;
    st.query_map([], |r| {
        let applied_id: Option<String> = r.get(4)?;
        let applied_observed_at: Option<i64> = r.get(5)?;
        let applied_expires_at: Option<i64> = r.get(6)?;
        let applied_read_id: Option<String> = r.get(7)?;
        let applied_lease = match (&applied_id, applied_observed_at, applied_expires_at) {
            (Some(id), Some(observed_at), Some(expires_at)) => Some(AssignmentLease {
                id: id.clone(),
                observed_at,
                expires_at,
                read_id: applied_read_id,
            }),
            _ => None,
        };
        Ok((
            r.get(0)?,
            EdgeStateRow {
                assignment_id: r.get(1)?,
                read_id: r.get(2)?,
                observed_at: r.get(3)?,
                applied_id,
                applied_lease,
                applied_at: r.get(8)?,
            },
        ))
    })?
    .collect()
}

// ---------------------------------------------------------------------------------------------
// Reads

/// A stored read.
pub struct ReadRow {
    pub read_id: String,
    pub edge: String,
    pub started_at: String,
    pub observed_at: String,
    pub received_at: String,
    pub complete: bool,
    pub version: Option<String>,
    pub capabilities: Capabilities,
    pub error: Option<ControllerError>,
}

const READ_COLUMNS: &str = "read_id, edge_id, started_at, observed_at, received_at, complete, version,
    cap_groups, cap_tags, cap_adoption, cap_port_history, cap_nat, error_code, error_detail";

fn read_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ReadRow> {
    let code: Option<String> = r.get(12)?;
    Ok(ReadRow {
        read_id: r.get(0)?,
        edge: r.get(1)?,
        started_at: r.get(2)?,
        observed_at: r.get(3)?,
        received_at: r.get(4)?,
        complete: r.get(5)?,
        version: r.get(6)?,
        capabilities: Capabilities {
            groups: r.get(7)?,
            tags: r.get(8)?,
            adoption: r.get(9)?,
            port_history: r.get(10)?,
            nat: r.get(11)?,
        },
        error: code.map(|code| ControllerError {
            code,
            detail: r.get::<_, Option<String>>(13).ok().flatten().unwrap_or_default(),
        }),
    })
}

/// Whether a multi-site refusal currently holds for `edge`'s controller: set on a
/// `multi_site_unsupported` read and cleared only by an accepted complete read of a supported
/// controller (or controller replacement).
pub fn multi_site_refused(c: &Connection, edge: &str) -> rusqlite::Result<bool> {
    Ok(c.query_row(
        "SELECT multi_site_refused FROM unifi_controllers WHERE edge_id = ?1",
        [edge],
        |r| r.get(0),
    )
    .optional()?
    .unwrap_or(false))
}

/// Records or clears the multi-site refusal flag on `edge`'s controller.
pub fn set_multi_site_refused(tx: &Transaction<'_>, edge: &str, refused: bool) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE unifi_controllers SET multi_site_refused = ?2 WHERE edge_id = ?1",
        params![edge, refused],
    )?;
    Ok(())
}

/// `edge`'s newest read, and its newest complete one, ordered by arrival sequence (`seq`).
pub fn last_reads(c: &Connection, edge: &str) -> rusqlite::Result<(Option<ReadRow>, Option<ReadRow>)> {
    let q = |filter: &str| {
        c.query_row(
            &format!(
                "SELECT {READ_COLUMNS} FROM unifi_reads WHERE edge_id = ?1 {filter}
                 ORDER BY seq DESC LIMIT 1"
            ),
            [edge],
            read_row,
        )
        .optional()
    };
    Ok((q("")?, q("AND complete = 1")?))
}

pub fn read_known(c: &Connection, read_id: &str) -> rusqlite::Result<bool> {
    c.query_row(
        "SELECT EXISTS (SELECT 1 FROM unifi_reads WHERE read_id = ?1)",
        [read_id],
        |r| r.get(0),
    )
}

/// Stores a read's metadata (`observed_at` as core dated it), keeping the
/// newest reads and those a snapshot rests on.
pub fn insert_read(
    tx: &Transaction<'_>,
    edge: &str,
    inv: &Inventory,
    started_at: &str,
    observed_at: &str,
    received_at: &str,
) -> rusqlite::Result<()> {
    let caps = &inv.capabilities;
    tx.execute(
        &format!("INSERT INTO unifi_reads({READ_COLUMNS}, clock_synced) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)"),
        params![
            inv.read_id,
            edge,
            started_at,
            observed_at,
            received_at,
            inv.complete,
            inv.version,
            caps.groups,
            caps.tags,
            caps.adoption,
            caps.port_history,
            caps.nat,
            inv.error.as_ref().map(|e| e.code.clone()),
            inv.error.as_ref().map(|e| e.detail.clone()),
            inv.clock_synced,
        ],
    )?;
    Ok(())
}

/// Snapshot rows must point to the new read before pruning, even when the clock went back.
/// Keeps `edge`'s newest reads by arrival sequence (`seq`).
pub fn prune_reads(tx: &Transaction, edge: &str) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM unifi_reads WHERE edge_id = ?1 AND read_id NOT IN (SELECT read_id FROM unifi_sites)
           AND seq NOT IN (SELECT seq FROM unifi_reads WHERE edge_id = ?1
               ORDER BY seq DESC LIMIT 20)",
        [edge],
    )?;
    Ok(())
}

/// Whether `edge` has a complete read without a controller error, other than `read_id`, observed
/// at or after `observed_at` and before `future` (all formatted by `util::ts`, so they compare as
/// text). A read dated from `future` on was made while Core's clock ran ahead, and says nothing
/// of order once it stepped back.
pub fn later_complete_read(
    tx: &Transaction<'_>,
    edge: &str,
    read_id: &str,
    observed_at: &str,
    future: &str,
) -> rusqlite::Result<bool> {
    tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM unifi_reads WHERE edge_id = ?1 AND complete = 1
           AND error_code IS NULL AND read_id <> ?2 AND observed_at >= ?3 AND observed_at < ?4)",
        params![edge, read_id, observed_at, future],
        |r| r.get(0),
    )
}

/// The observed time of `edge`'s snapshot.
pub fn snapshot_observed(tx: &Transaction<'_>, edge: &str) -> rusqlite::Result<Option<String>> {
    tx.query_row(
        "SELECT observed_at FROM unifi_sites WHERE edge_id = ?1",
        [edge],
        |r| r.get(0),
    )
    .optional()
}

/// The site `edge`'s snapshot is of.
pub fn snapshot_site(c: &Connection, edge: &str) -> rusqlite::Result<Option<String>> {
    c.query_row(
        "SELECT site_id FROM unifi_sites WHERE edge_id = ?1",
        [edge],
        |r| r.get(0),
    )
    .optional()
}

/// The lists of `edge`'s snapshot.
pub fn snapshot_inventory(c: &Connection, edge: &str) -> rusqlite::Result<Option<SiteInventory>> {
    let body: Option<String> = c
        .query_row(
            "SELECT body_json FROM unifi_sites WHERE edge_id = ?1",
            [edge],
            |r| r.get(0),
        )
        .optional()?;
    Ok(body.and_then(|b| serde_json::from_str(&b).ok()))
}

/// Stores `s` as `edge`'s snapshot, and the gateway it lists as the edge's. The console's gateway is the
/// one connected: with none or several, the one known before stays.
pub fn put_site(
    tx: &Transaction<'_>,
    edge: &str,
    s: &SiteInventory,
    read_id: &str,
    observed_at: &str,
    max_age_s: u64,
) -> CoreResult<()> {
    let body = serde_json::to_string(s).map_err(anyhow::Error::from)?;
    let mut connected = connected_gateways(s);
    let gateway_mac = connected.next().filter(|_| connected.next().is_none());
    tx.execute(
        "INSERT INTO unifi_sites(edge_id, site_id, name, descr, read_id, observed_at, max_age_s, body_json,
            gateway_mac, current_site_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
         ON CONFLICT(edge_id) DO UPDATE SET site_id = ?2, name = ?3, descr = ?4, read_id = ?5, observed_at = ?6,
            max_age_s = ?7, body_json = ?8, gateway_mac = coalesce(?9, gateway_mac), current_site_id = ?10,
            renamed_at = CASE WHEN current_site_id = ?10 THEN renamed_at ELSE ?6 END",
        params![
            edge,
            s.id,
            s.name,
            s.desc,
            read_id,
            observed_at,
            crate::util::sat_i64(max_age_s),
            body,
            gateway_mac,
            s.current_id
        ],
    )?;
    let known = tx
        .query_row(
            "SELECT gateway_id FROM unifi_edge_state WHERE edge_id = ?1",
            [edge],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten();
    if let Some(id) = gateway_of(s, known.as_deref()) {
        tx.execute(
            "INSERT INTO unifi_edge_state(edge_id, gateway_id) VALUES (?1, ?2)
             ON CONFLICT(edge_id) DO UPDATE SET gateway_id = ?2",
            [edge, id],
        )?;
    }
    Ok(())
}

/// The gateway an edge runs on, by its controller's lists. Of several (a high-availability pair, a
/// replaced one still listed), a connected one, then the one `known` so far.
fn gateway_of<'a>(s: &'a SiteInventory, known: Option<&str>) -> Option<&'a str> {
    s.devices
        .iter()
        .filter(|d| d.is_gateway)
        .filter_map(|d| Some((d, d.id.as_deref()?)))
        .min_by_key(|(d, id)| (!d.connected, Some(*id) != known, d.mac.as_str()))
        .map(|(_, id)| id)
}

/// Each edge's gateway, by its controller's id.
pub fn gateways(c: &Connection) -> rusqlite::Result<BTreeMap<String, String>> {
    c.prepare("SELECT edge_id, gateway_id FROM unifi_edge_state WHERE gateway_id IS NOT NULL")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect()
}

/// The capabilities of the read `edge`'s snapshot rests on.
pub fn site_capabilities(tx: &Connection, edge: &str) -> rusqlite::Result<Option<Capabilities>> {
    tx.query_row(
        &format!(
            "SELECT {READ_COLUMNS} FROM unifi_reads WHERE read_id = (SELECT read_id FROM unifi_sites WHERE edge_id = ?1)"
        ),
        [edge],
        read_row,
    )
    .optional()
    .map(|r| r.map(|r| r.capabilities))
}

/// When each edge's snapshot was read, with the lifetime it was stored with, by edge.
pub fn site_times(c: &Connection) -> rusqlite::Result<BTreeMap<String, (Timestamp, u64)>> {
    let mut st = c.prepare("SELECT edge_id, observed_at, max_age_s FROM unifi_sites")?;
    st.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
        ))
    })?
    .filter_map(|r| match r {
        Ok((edge, at, max_age)) => {
            crate::util::parse_ts(&at).map(|t| Ok((edge, (t, u64::try_from(max_age).unwrap_or(0)))))
        }
        Err(e) => Some(Err(e)),
    })
    .collect()
}

/// The open alerts [`super::watch`] keeps, and those resolved by hand (`false`), which
/// settle once nothing calls for them.
pub fn open_alerts(c: &Connection) -> CoreResult<Vec<(String, bool)>> {
    let mut st = c.prepare(
        "SELECT dedupe_key, state = 'open' FROM alerts WHERE (state = 'open' OR resolved_by_hand = 1)
           AND kind IN ('unifi_snapshot_stale', 'unifi_snapshot_expired', 'unifi_profile_object',
                        'unifi_profiles_lost', 'unifi_version_unsupported')",
    )?;
    Ok(st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?)
}

// ---------------------------------------------------------------------------------------------
// Writes

/// A stored write.
#[derive(Clone, Debug)]
pub struct WriteRow {
    pub id: String,
    pub generation: String,
    pub site: String,
    pub edge: String,
    pub op: WriteOp,
    pub requested_at: String,
    pub state: String,
    pub error: Option<ControllerError>,
    pub created: Option<String>,
    pub reported_at: Option<String>,
    /// When the edge made it, by its clock (Unix seconds).
    pub written_at: Option<i64>,
    pub verified_read: Option<String>,
    pub verified_observed_at: Option<String>,
}

const WRITE_COLUMNS: &str =
    "write_id, site_id, edge_id, op_json, requested_at, state, error_code, error_detail,
    created_object, reported_at, verified_read_id, verified_observed_at, generation, written_at";

fn write_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Option<WriteRow>> {
    let Ok(op) = serde_json::from_str::<WriteOp>(&r.get::<_, String>(3)?) else {
        return Ok(None);
    };
    let code: Option<String> = r.get(6)?;
    Ok(Some(WriteRow {
        id: r.get(0)?,
        site: r.get(1)?,
        edge: r.get(2)?,
        op,
        requested_at: r.get(4)?,
        state: r.get(5)?,
        error: code.map(|code| ControllerError {
            code,
            detail: r.get::<_, Option<String>>(7).ok().flatten().unwrap_or_default(),
        }),
        created: r.get(8)?,
        reported_at: r.get(9)?,
        verified_read: r.get(10)?,
        verified_observed_at: r.get(11)?,
        generation: r.get(12)?,
        written_at: r.get(13)?,
    }))
}

/// The kind and target of an op (`unifi_writes.op_kind`, `target`).
pub fn op_kind(op: &WriteOp) -> (&'static str, &str) {
    match op {
        WriteOp::RenameClient { mac, .. } => ("rename_client", mac),
        WriteOp::RenameDevice { mac, .. } => ("rename_device", mac),
        WriteOp::SetProfiles { mac, .. } => ("set_profiles", mac),
        WriteOp::RemoveMember { mac, .. } => ("remove_member", mac),
        WriteOp::CreateGroup { name, .. } => ("create_group", name),
        WriteOp::MergeGroups { name, .. } => ("merge_groups", name),
        WriteOp::DeleteGroup { name, .. } => ("delete_group", name),
    }
}

pub fn insert_write(c: &Connection, w: &ControllerWrite, edge: &str, now: &str) -> CoreResult<()> {
    let (kind, target) = op_kind(&w.op);
    let op = serde_json::to_string(&w.op).map_err(anyhow::Error::from)?;
    c.execute(
        "INSERT INTO unifi_writes(write_id, generation, site_id, edge_id, op_kind, target, op_json, requested_at, state)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'requested')",
        params![w.id, w.generation, w.site, edge, kind, target, op, now],
    )?;
    Ok(())
}

fn ttl_cutoff(now: Timestamp) -> String {
    crate::util::ts(&(now - jiff::SignedDuration::from_secs(WRITE_TTL_S)))
}

/// SQL: the write is of its edge's controller in force.
const CURRENT: &str = "EXISTS (SELECT 1 FROM unifi_controllers u WHERE u.edge_id = w.edge_id
    AND u.generation = w.generation)";

/// SQL: the write is listed in its edge's manifest (`?cutoff`: now less [`WRITE_TTL_S`]): still
/// `requested`, young enough, of the controller in force ([`CURRENT`]).
fn listed_sql(cutoff: &str) -> String {
    format!("w.state = 'requested' AND w.requested_at > {cutoff} AND {CURRENT}")
}

/// Whether `op` still fits the profiles there are: a group is made or merged only for a profile
/// that exists, and deleted only for one that doesn't, and a member gets only profiles that exist.
/// The profile may have been deleted, or made again, since it was asked for.
fn still_wanted(c: &Connection, op: &WriteOp) -> rusqlite::Result<bool> {
    let (name, deletes) = match op {
        WriteOp::CreateGroup { name, .. } | WriteOp::MergeGroups { name, .. } => (name, false),
        WriteOp::DeleteGroup { name, .. } => (name, true),
        WriteOp::SetProfiles { profile, allowed, .. } => {
            if let Some(p) = profile
                && !valid_object(c, ObjectRole::Profile, p)?
            {
                return Ok(false);
            }
            for p in allowed {
                if !profile_exists(c, p)? {
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        WriteOp::RenameClient { .. } | WriteOp::RenameDevice { .. } | WriteOp::RemoveMember { .. } => {
            return Ok(true);
        }
    };
    let exists = match ObjectRole::of(name) {
        Some((role, profile)) => valid_object(c, role, profile)?,
        None => false,
    };
    Ok(exists != deletes)
}

pub fn valid_object(c: &Connection, role: ObjectRole, profile: &str) -> rusqlite::Result<bool> {
    if role == ObjectRole::Profile && profile == picket_api::unifi::NONE_PROFILE {
        return Ok(true);
    }
    profile_exists(c, profile)
}

pub fn profile_exists(c: &Connection, id: &str) -> rusqlite::Result<bool> {
    c.query_row(
        "SELECT EXISTS (SELECT 1 FROM profiles WHERE id = ?1)",
        [id],
        |r| r.get(0),
    )
}

/// Marks `requested` writes that no longer match existing profiles (`!still_wanted`) as
/// `expired`, preserving valid cleanup writes and late-result handling (`state IN ('requested', 'expired')`).
pub fn expire_unwanted_writes(tx: &Transaction<'_>) -> rusqlite::Result<usize> {
    let rows: Vec<WriteRow> = {
        let mut st = tx.prepare(&format!(
            "SELECT {WRITE_COLUMNS} FROM unifi_writes WHERE state = 'requested'"
        ))?;
        st.query_map([], write_row)?
            .filter_map(Result::transpose)
            .collect::<rusqlite::Result<_>>()?
    };
    let mut expired = 0;
    for w in rows {
        if !still_wanted(tx, &w.op)? {
            expired += tx.execute(
                "UPDATE unifi_writes SET state = 'expired' WHERE write_id = ?1 AND state = 'requested'",
                [&w.id],
            )?;
        }
    }
    Ok(expired)
}

/// The writes `edge` is asked to make now. The edge asks again right before it makes each.
/// Withheld while a multi-site refusal holds; filtered by [`still_wanted`] before applying
/// [`picket_api::unifi::MAX_CONTROLLER_WRITES`] so obsolete rows cannot crowd newer writes out. In the
/// order they were stored, not by their dates: the clock may have stepped in between.
pub fn listed_writes(c: &Connection, edge: &str, now: Timestamp) -> rusqlite::Result<Vec<ControllerWrite>> {
    if multi_site_refused(c, edge)? {
        return Ok(Vec::new());
    }
    let mut st = c.prepare(&format!(
        "SELECT {WRITE_COLUMNS} FROM unifi_writes w WHERE w.edge_id = ?1 AND {} ORDER BY w.rowid",
        listed_sql("?2")
    ))?;
    let rows = st.query_map(params![edge, ttl_cutoff(now)], write_row)?;
    let mut out = Vec::new();
    for r in rows {
        if out.len() >= picket_api::unifi::MAX_CONTROLLER_WRITES {
            break;
        }
        if let Some(w) = r?
            && still_wanted(c, &w.op)?
        {
            out.push(ControllerWrite {
                id: w.id,
                generation: w.generation,
                site: w.site,
                op: w.op,
            });
        }
    }
    Ok(out)
}

/// Expires the writes that still wait though they are dated ahead of `now`: once the clock has been right
/// (since `last_step`, [`crate::clock::Clock::last_step`]) for as long as a write waits, theirs is over.
pub fn expire_writes_dated_ahead(
    tx: &Transaction<'_>,
    now: Timestamp,
    last_step: Timestamp,
) -> rusqlite::Result<usize> {
    if (now - last_step).as_secs() < WRITE_TTL_S {
        return Ok(0);
    }
    tx.execute(
        "UPDATE unifi_writes SET state = 'expired' WHERE state = 'requested' AND requested_at > ?1",
        [crate::util::ts(&crate::clock::latest(now))],
    )
}

/// How many deliverable writes are waiting for `edge` now (excluding requests made obsolete by
/// profile deletion or recreation).
pub fn waiting_writes(c: &Connection, edge: &str, now: Timestamp) -> rusqlite::Result<usize> {
    let mut st = c.prepare(&format!(
        "SELECT {WRITE_COLUMNS} FROM unifi_writes w WHERE w.edge_id = ?1 AND {}",
        listed_sql("?2")
    ))?;
    let rows = st.query_map(params![edge, ttl_cutoff(now)], write_row)?;
    let mut count = 0;
    for r in rows {
        if let Some(w) = r?
            && still_wanted(c, &w.op)?
        {
            count += 1;
        }
    }
    Ok(count)
}

/// Each write acknowledgement or conflict can request a new read. An earlier
/// unverified write must not hide later requests once the edge has read for it.
pub fn refresh_request(c: &Connection, edge: &str, now: Timestamp) -> rusqlite::Result<Option<String>> {
    let keep = now - jiff::SignedDuration::from_secs(super::CONFLICT_REFRESH_KEEP_S);
    c.query_row(
        "SELECT refresh_id FROM unifi_controllers WHERE edge_id = ?1 AND refresh_id IS NOT NULL
           AND refresh_at > ?2",
        params![edge, crate::util::ts(&keep)],
        |r| r.get(0),
    )
    .optional()
}

/// Asks `edge` for a read of its controller because it reports an assignment conflict: a new
/// refresh id, unless one was set less than `gap_s` ago. A time ahead of `now` (a clock set
/// back) never holds one off. True when a new id was set.
pub fn request_conflict_refresh(
    c: &Connection,
    edge: &str,
    now: Timestamp,
    gap_s: i64,
) -> rusqlite::Result<bool> {
    let id = picket_api::ids::new_id64();
    let (now_s, cutoff) = (
        crate::util::ts(&now),
        crate::util::ts(&(now - jiff::SignedDuration::from_secs(gap_s))),
    );
    let set = c.execute(
        "UPDATE unifi_controllers SET refresh_id = ?1, refresh_at = ?2
         WHERE edge_id = ?4 AND (refresh_at IS NULL OR refresh_at <= ?3 OR refresh_at > ?2)",
        params![id, now_s, cutoff, edge],
    )?;
    Ok(set > 0)
}

/// Accept the first result from the assigned edge even if disabling writes
/// expired an in-flight request. Only requested rows are eligible for delivery.
/// A write the controller accepted is verified at once when
/// the edge's snapshot rests on a read that started after it and shows it (the read can reach
/// core before the report). True when any changed.
pub fn ack_writes(
    tx: &Transaction<'_>,
    edge: &str,
    reported: &BTreeMap<String, WriteResult>,
    now: &str,
) -> rusqlite::Result<bool> {
    let mut changed = false;
    let mut made = Vec::new();
    for (id, r) in reported.iter().take(picket_api::unifi::MAX_CONTROLLER_WRITES) {
        let state = match r.state {
            WriteState::Accepted => "accepted",
            WriteState::Verified => "verified",
            WriteState::Failed => "failed",
        };
        let n = tx.execute(
            "UPDATE unifi_writes SET state = ?3, error_code = ?4, error_detail = ?5, created_object = ?6, reported_at = ?7,
                written_at = ?8
             WHERE write_id = ?1 AND edge_id = ?2 AND state IN ('requested', 'expired')",
            params![
                id,
                edge,
                state,
                r.error.as_ref().map(|e| e.code.clone()),
                r.error.as_ref().map(|e| e.detail.clone()),
                r.created,
                now,
                r.at
            ],
        )?;
        changed |= n > 0;
        if n > 0 && r.state != WriteState::Failed {
            made.push(id.clone());
        }
    }
    for id in made {
        keep_late_creation(tx, &id, now)?;
        verify_by_snapshot(tx, &id)?;
        tx.execute(
            "UPDATE unifi_controllers SET refresh_id = ?1, refresh_at = ?2
             WHERE edge_id = ?3 AND EXISTS (
                SELECT 1 FROM unifi_writes WHERE write_id = ?1
                  AND generation = unifi_controllers.generation AND verified_read_id IS NULL)",
            params![id, now, edge],
        )?;
    }
    Ok(changed)
}

/// Verifies write `id` by its edge's snapshot, when that rests on a read of the write's
/// generation that started after the write was made and shows it.
fn verify_by_snapshot(tx: &Transaction<'_>, id: &str) -> rusqlite::Result<()> {
    let Some(w) = tx
        .query_row(
            &format!("SELECT {WRITE_COLUMNS} FROM unifi_writes WHERE write_id = ?1"),
            [id],
            write_row,
        )
        .optional()?
        .flatten()
    else {
        return Ok(());
    };
    if generation(tx, &w.edge)?.as_deref() != Some(w.generation.as_str()) {
        return Ok(());
    }
    let snap: Option<(String, String, String, String)> = tx
        .query_row(
            "SELECT s.read_id, s.observed_at, r.started_at, s.body_json FROM unifi_sites s
               JOIN unifi_reads r ON r.read_id = s.read_id
              WHERE s.edge_id = ?1 AND r.clock_synced = 1",
            [&w.edge],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((read_id, observed_at, started_at, body)) = snap else {
        return Ok(());
    };
    let Some(started) = crate::util::parse_ts(&started_at) else {
        return Ok(());
    };
    if !made_before(w.written_at, started) {
        return Ok(());
    }
    let Ok(inv) = serde_json::from_str::<SiteInventory>(&body) else {
        return Ok(());
    };
    if w.op.confirmed_by(&inv) {
        tx.execute(
            "UPDATE unifi_writes
                SET state = 'verified', verified_read_id = ?2, verified_observed_at = ?3,
                    error_code = NULL, error_detail = NULL
              WHERE write_id = ?1 AND verified_read_id IS NULL",
            params![w.id, read_id, observed_at],
        )?;
    }
    Ok(())
}

/// Whether a write the edge made at `written_at` (its clock, whole seconds, taken once the
/// write returned) certainly came before a read that started at `started` (the same clock): a
/// read that started within that second may have come first.
fn made_before(written_at: Option<i64>, started: Timestamp) -> bool {
    written_at.is_some_and(|w| started.as_second() > w)
}

/// A complete read of `edge`'s controller under `generation`, started at `started_at` (the
/// edge's clock): writes of that generation the edge made before it started, and that it shows,
/// are verified by it.
pub fn verify_writes(
    tx: &Transaction<'_>,
    edge: &str,
    inv: &SiteInventory,
    generation: &str,
    read_id: &str,
    observed_at: &str,
    started_at: Timestamp,
) -> rusqlite::Result<usize> {
    let rows: Vec<WriteRow> = {
        let mut st = tx.prepare(&format!(
            "SELECT {WRITE_COLUMNS} FROM unifi_writes WHERE edge_id = ?1 AND generation = ?2
               AND state IN ('accepted', 'verified') AND verified_read_id IS NULL"
        ))?;
        st.query_map(params![edge, generation], write_row)?
            .filter_map(Result::transpose)
            .collect::<rusqlite::Result<_>>()?
    };
    let mut n = 0;
    for w in rows {
        if made_before(w.written_at, started_at) && w.op.confirmed_by(inv) {
            n += tx.execute(
                "UPDATE unifi_writes
                    SET state = 'verified', verified_read_id = ?2, verified_observed_at = ?3,
                        error_code = NULL, error_detail = NULL
                  WHERE write_id = ?1",
                params![w.id, read_id, observed_at],
            )?;
        }
    }
    Ok(n)
}

/// Writes, of one edge with `edge`, newest first, at most `limit`.
pub fn list_writes(c: &Connection, edge: Option<&str>, limit: usize) -> rusqlite::Result<Vec<WriteRow>> {
    let mut st = c.prepare(&format!(
        "SELECT {WRITE_COLUMNS} FROM unifi_writes WHERE (?1 IS NULL OR edge_id = ?1)
         ORDER BY requested_at DESC, write_id DESC LIMIT ?2"
    ))?;
    st.query_map(params![edge, crate::util::sat_i64(limit)], write_row)?
        .filter_map(Result::transpose)
        .collect()
}

/// Drops writes older than `cutoff` that no longer wait.
pub fn prune_writes(tx: &Transaction<'_>, cutoff: &str) -> rusqlite::Result<usize> {
    tx.execute("DELETE FROM unifi_writes WHERE requested_at < ?1", [cutoff])
}
