//! The integration's rows in `core.db` (`db::schema`, version 38).

use std::collections::BTreeMap;

use jiff::Timestamp;
use picket_api::unifi::{
    Capabilities, ControllerError, ControllerWrite, Inventory, Role, SiteInventory, WriteOp, WriteResult,
    WriteState,
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};

use super::{Binding, BindingKind, Controller, Issued, WRITE_TTL_S};
use crate::error::{CoreError, CoreResult};

/// A stored snapshot before it is parsed.
pub struct SnapshotRow {
    pub site: String,
    pub name: String,
    pub desc: String,
    pub read_id: String,
    pub observed_at: Timestamp,
    pub adoption: bool,
    pub body: String,
}

pub struct InputRows {
    pub controller: Option<Controller>,
    pub snapshots: Vec<SnapshotRow>,
    pub bindings: Vec<Binding>,
    pub nat_targets: super::nat::Targets,
}

/// Everything a render pass reads, from one snapshot of the database.
pub fn load_inputs(c: &Connection) -> CoreResult<InputRows> {
    let tx = c.unchecked_transaction()?;
    let out = InputRows {
        controller: controller(&tx)?,
        snapshots: snapshots(&tx)?,
        bindings: bindings(&tx, None)?,
        nat_targets: super::nat::load_targets(&tx)?,
    };
    tx.commit()?;
    Ok(out)
}

pub fn controller(c: &Connection) -> rusqlite::Result<Option<Controller>> {
    c.query_row(
        "SELECT edge_id, url, api_key_secret, trust_store_id, pin_sha256, writes, refresh_s, max_age_s, updated_at
         FROM unifi_controller WHERE id = 1",
        [],
        |r| {
            Ok(Controller {
                edge: r.get(0)?,
                url: r.get(1)?,
                api_key_secret: r.get(2)?,
                trust_store: r.get(3)?,
                pin_sha256: r.get(4)?,
                writes: r.get(5)?,
                refresh_s: r.get(6)?,
                max_age_s: r.get::<_, i64>(7)?.try_into().unwrap_or(0),
                updated_at: r.get(8)?,
            })
        },
    )
    .optional()
}

pub fn put_controller(c: &Connection, v: &Controller) -> rusqlite::Result<()> {
    c.execute(
        "INSERT INTO unifi_controller(id, edge_id, url, api_key_secret, trust_store_id, pin_sha256, writes, refresh_s,
            max_age_s, updated_at)
         VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(id) DO UPDATE SET edge_id = ?1, url = ?2, api_key_secret = ?3, trust_store_id = ?4,
            pin_sha256 = ?5, writes = ?6, refresh_s = ?7, max_age_s = ?8, updated_at = ?9",
        params![
            v.edge,
            v.url,
            v.api_key_secret,
            v.trust_store,
            v.pin_sha256,
            v.writes,
            v.refresh_s,
            crate::util::sat_i64(v.max_age_s),
            v.updated_at
        ],
    )?;
    Ok(())
}

pub fn delete_controller(c: &Connection) -> rusqlite::Result<bool> {
    Ok(c.execute("DELETE FROM unifi_controller", [])? > 0)
}

fn snapshots(c: &Connection) -> rusqlite::Result<Vec<SnapshotRow>> {
    let mut st = c.prepare(
        "SELECT s.site_id, s.name, s.descr, s.read_id, s.observed_at, coalesce(r.cap_adoption, 0), s.body_json
         FROM unifi_sites s LEFT JOIN unifi_reads r ON r.read_id = s.read_id ORDER BY s.site_id",
    )?;
    st.query_map([], |r| {
        Ok(SnapshotRow {
            site: r.get(0)?,
            name: r.get(1)?,
            desc: r.get(2)?,
            read_id: r.get(3)?,
            observed_at: crate::util::parse_ts(&r.get::<_, String>(4)?).unwrap_or_default(),
            adoption: r.get(5)?,
            body: r.get(6)?,
        })
    })?
    .collect()
}

const BINDING_COLUMNS: &str = "id, edge_id, site_id, kind, object_id, profile_id, additional, ctag, name_at_bind, created_at, updated_at";

fn binding_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Binding> {
    Ok(Binding {
        id: r.get(0)?,
        edge: r.get(1)?,
        site: r.get(2)?,
        kind: BindingKind::parse(&r.get::<_, String>(3)?).unwrap_or(BindingKind::Network),
        object: r.get(4)?,
        profile: r.get(5)?,
        additional: r.get(6)?,
        ctag: r.get(7)?,
        name_at_bind: r.get(8)?,
        created_at: r.get(9)?,
        updated_at: r.get(10)?,
    })
}

/// The bindings, of one edge with `edge`, in a stable order.
pub fn bindings(c: &Connection, edge: Option<&str>) -> rusqlite::Result<Vec<Binding>> {
    let mut st = c.prepare(&format!(
        "SELECT {BINDING_COLUMNS} FROM unifi_bindings WHERE (?1 IS NULL OR edge_id = ?1)
         ORDER BY edge_id, kind, object_id, additional, profile_id"
    ))?;
    st.query_map([edge], binding_row)?.collect()
}

pub fn binding(c: &Connection, id: &str) -> rusqlite::Result<Option<Binding>> {
    c.query_row(
        &format!("SELECT {BINDING_COLUMNS} FROM unifi_bindings WHERE id = ?1"),
        [id],
        binding_row,
    )
    .optional()
}

pub fn insert_binding(c: &Connection, b: &Binding) -> rusqlite::Result<()> {
    c.execute(
        &format!("INSERT INTO unifi_bindings({BINDING_COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)"),
        params![
            b.id,
            b.edge,
            b.site,
            b.kind.as_str(),
            b.object,
            b.profile,
            b.additional,
            b.ctag,
            b.name_at_bind,
            b.created_at,
            b.updated_at
        ],
    )?;
    Ok(())
}

pub fn update_binding(c: &Connection, b: &Binding) -> rusqlite::Result<()> {
    c.execute(
        "UPDATE unifi_bindings SET profile_id = ?2, ctag = ?3, updated_at = ?4 WHERE id = ?1",
        params![b.id, b.profile, b.ctag, b.updated_at],
    )?;
    Ok(())
}

pub fn delete_binding(c: &Connection, id: &str) -> rusqlite::Result<bool> {
    Ok(c.execute("DELETE FROM unifi_bindings WHERE id = ?1", [id])? > 0)
}

/// Refuses a configuration delete that would leave the integration naming what is gone: a
/// profile a binding maps to, the designated edge, the controller's trust store. Deleting any
/// other edge deletes its bindings and assignment state. Call in the delete's transaction.
pub fn check_delete(tx: &Transaction<'_>, kind: crate::config::EntityKind, id: &str) -> CoreResult<()> {
    use crate::config::EntityKind as K;
    let exists = |sql: &str| -> rusqlite::Result<bool> { tx.query_row(sql, [id], |r| r.get(0)) };
    let refused = match kind {
        K::Profile => exists("SELECT EXISTS (SELECT 1 FROM unifi_bindings WHERE profile_id = ?1)")?
            .then(|| format!("UniFi bindings map to profile {id:?}: delete or change them first")),
        K::Edge => exists("SELECT EXISTS (SELECT 1 FROM unifi_controller WHERE edge_id = ?1)")?.then(|| {
            format!(
                "edge {id:?} is the UniFi controller's designated edge: change or delete the controller first"
            )
        }),
        K::TrustStore => exists("SELECT EXISTS (SELECT 1 FROM unifi_controller WHERE trust_store_id = ?1)")?
            .then(|| format!("the UniFi controller trusts trust store {id:?}: change the controller first")),
        _ => None,
    };
    if let Some(m) = refused {
        return Err(CoreError::Conflict(m));
    }
    if kind == K::Edge {
        tx.execute("DELETE FROM unifi_bindings WHERE edge_id = ?1", [id])?;
        tx.execute("DELETE FROM unifi_edge_state WHERE edge_id = ?1", [id])?;
        super::nat::forget_edge(tx, id)?;
    }
    Ok(())
}

/// A secret delete is refused while the controller's API key names it.
pub fn secret_in_use(tx: &Transaction<'_>, name: &str) -> rusqlite::Result<bool> {
    tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM unifi_controller WHERE api_key_secret = ?1)",
        [name],
        |r| r.get(0),
    )
}

/// Keeps `issued` as `edge`'s current assignment: its body (once), and the edge's state.
pub fn keep_issued(c: &mut Connection, edge: &str, issued: &Issued, now: &str) -> CoreResult<()> {
    let tx = c.transaction()?;
    let body = String::from_utf8_lossy(&issued.bytes).into_owned();
    tx.execute(
        "INSERT INTO unifi_assignments(edge_id, assignment_id, site_id, created_at, body_json)
         VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT DO NOTHING",
        params![edge, issued.lease.id, issued.assignment.site, now, body],
    )?;
    let observed = crate::util::ts(&Timestamp::from_second(issued.lease.observed_at).unwrap_or_default());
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
    assignment: Option<&str>,
    now: &str,
) -> rusqlite::Result<()> {
    if let Some(id) = assignment {
        tx.execute(
            "UPDATE unifi_assignments SET last_used_at = ?3 WHERE edge_id = ?1 AND assignment_id = ?2",
            params![edge, id, now],
        )?;
    }
    // A row only once the edge was issued or applies one: other edges report none at every
    // heartbeat.
    tx.execute(
        "UPDATE unifi_edge_state SET applied_at = CASE WHEN applied_id IS ?2 THEN applied_at ELSE ?3 END,
            applied_id = ?2
         WHERE edge_id = ?1",
        params![edge, assignment, now],
    )?;
    if assignment.is_some() {
        tx.execute(
            "INSERT INTO unifi_edge_state(edge_id, applied_id, applied_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(edge_id) DO NOTHING",
            params![edge, assignment, now],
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

/// Per edge: (assignment issued, read it rests on, its observed_at, applied, applied_at).
pub type EdgeStateRow = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

pub fn edge_states(c: &Connection) -> rusqlite::Result<BTreeMap<String, EdgeStateRow>> {
    let mut st = c.prepare(
        "SELECT edge_id, assignment_id, read_id, observed_at, applied_id, applied_at FROM unifi_edge_state",
    )?;
    st.query_map([], |r| {
        Ok((r.get(0)?, (r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))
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

const READ_COLUMNS: &str = "read_id, edge_id, started_at, observed_at, received_at, complete, version, role,
    cap_groups, cap_tags, cap_adoption, cap_port_history, cap_nat, cap_writes, error_code, error_detail";

fn role_str(r: Role) -> &'static str {
    match r {
        Role::Admin => "admin",
        Role::ReadOnly => "readonly",
        Role::Unknown => "unknown",
    }
}

fn read_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ReadRow> {
    let code: Option<String> = r.get(14)?;
    Ok(ReadRow {
        read_id: r.get(0)?,
        edge: r.get(1)?,
        started_at: r.get(2)?,
        observed_at: r.get(3)?,
        received_at: r.get(4)?,
        complete: r.get(5)?,
        version: r.get(6)?,
        capabilities: Capabilities {
            role: match r.get::<_, String>(7)?.as_str() {
                "admin" => Role::Admin,
                "readonly" => Role::ReadOnly,
                _ => Role::Unknown,
            },
            groups: r.get(8)?,
            tags: r.get(9)?,
            adoption: r.get(10)?,
            port_history: r.get(11)?,
            nat: r.get(12)?,
            writes: r.get(13)?,
        },
        error: code.map(|code| ControllerError {
            code,
            detail: r.get::<_, Option<String>>(15).ok().flatten().unwrap_or_default(),
        }),
    })
}

/// The newest read, and the newest complete one.
pub fn last_reads(c: &Connection) -> rusqlite::Result<(Option<ReadRow>, Option<ReadRow>)> {
    let q = |filter: &str| {
        c.query_row(
            &format!(
                "SELECT {READ_COLUMNS} FROM unifi_reads {filter} ORDER BY received_at DESC, read_id LIMIT 1"
            ),
            [],
            read_row,
        )
        .optional()
    };
    Ok((q("")?, q("WHERE complete = 1")?))
}

pub fn read_known(c: &Connection, read_id: &str) -> rusqlite::Result<bool> {
    c.query_row(
        "SELECT EXISTS (SELECT 1 FROM unifi_reads WHERE read_id = ?1)",
        [read_id],
        |r| r.get(0),
    )
}

/// Stores a read's metadata (`observed_at` already no later than `received_at`), keeping the
/// newest reads and those a snapshot rests on.
pub fn insert_read(
    tx: &Transaction<'_>,
    edge: &str,
    inv: &Inventory,
    observed_at: &str,
    received_at: &str,
) -> rusqlite::Result<()> {
    let caps = &inv.capabilities;
    tx.execute(
        &format!("INSERT INTO unifi_reads({READ_COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)"),
        params![
            inv.read_id,
            edge,
            crate::util::ts(&inv.started_at),
            observed_at,
            received_at,
            inv.complete,
            inv.version,
            role_str(caps.role),
            caps.groups,
            caps.tags,
            caps.adoption,
            caps.port_history,
            caps.nat,
            caps.writes,
            inv.error.as_ref().map(|e| e.code.clone()),
            inv.error.as_ref().map(|e| e.detail.clone()),
        ],
    )?;
    tx.execute(
        "DELETE FROM unifi_reads WHERE read_id NOT IN (SELECT read_id FROM unifi_sites)
           AND read_id NOT IN (SELECT read_id FROM unifi_reads ORDER BY received_at DESC LIMIT 20)",
        [],
    )?;
    Ok(())
}

/// The observed time of `site`'s snapshot.
pub fn site_observed(tx: &Transaction<'_>, site: &str) -> rusqlite::Result<Option<String>> {
    tx.query_row(
        "SELECT observed_at FROM unifi_sites WHERE site_id = ?1",
        [site],
        |r| r.get(0),
    )
    .optional()
}

pub fn put_site(tx: &Transaction<'_>, s: &SiteInventory, read_id: &str, observed_at: &str) -> CoreResult<()> {
    let body = serde_json::to_string(s).map_err(anyhow::Error::from)?;
    tx.execute(
        "INSERT INTO unifi_sites(site_id, name, descr, read_id, observed_at, body_json) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(site_id) DO UPDATE SET name = ?2, descr = ?3, read_id = ?4, observed_at = ?5, body_json = ?6",
        params![s.id, s.name, s.desc, read_id, observed_at, body],
    )?;
    Ok(())
}

/// When each site's snapshot was read.
pub fn site_times(c: &Connection) -> rusqlite::Result<BTreeMap<String, Timestamp>> {
    let mut st = c.prepare("SELECT site_id, observed_at FROM unifi_sites")?;
    st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .filter_map(|r| match r {
            Ok((site, at)) => crate::util::parse_ts(&at).map(|t| Ok((site, t))),
            Err(e) => Some(Err(e)),
        })
        .collect()
}

pub fn open_snapshot_alerts(c: &Connection) -> CoreResult<Vec<String>> {
    let mut st = c.prepare(
        "SELECT dedupe_key FROM alerts WHERE state = 'open'
           AND kind IN ('unifi_snapshot_stale', 'unifi_snapshot_expired')",
    )?;
    Ok(st.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?)
}

// ---------------------------------------------------------------------------------------------
// Writes

/// A stored write.
#[derive(Clone, Debug)]
pub struct WriteRow {
    pub id: String,
    pub site: String,
    pub edge: String,
    pub op: WriteOp,
    pub requested_at: String,
    pub state: String,
    pub error: Option<ControllerError>,
    pub created: Option<String>,
    pub reported_at: Option<String>,
    pub verified_read: Option<String>,
    pub verified_observed_at: Option<String>,
}

const WRITE_COLUMNS: &str =
    "write_id, site_id, edge_id, op_json, requested_at, state, error_code, error_detail,
    created_object, reported_at, verified_read_id, verified_observed_at";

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
    }))
}

/// The kind and target of an op (`unifi_writes.op_kind`, `target`).
pub fn op_kind(op: &WriteOp) -> (&'static str, &str) {
    match op {
        WriteOp::RenameClient { mac, .. } => ("rename_client", mac),
        WriteOp::SetClientGroups { mac, .. } => ("set_client_groups", mac),
        WriteOp::SetDeviceTags { mac, .. } => ("set_device_tags", mac),
        WriteOp::CreateGroup { name, .. } => ("create_group", name),
    }
}

pub fn insert_write(c: &Connection, w: &ControllerWrite, edge: &str, now: &str) -> CoreResult<()> {
    let (kind, target) = op_kind(&w.op);
    let op = serde_json::to_string(&w.op).map_err(anyhow::Error::from)?;
    c.execute(
        "INSERT INTO unifi_writes(write_id, site_id, edge_id, op_kind, target, op_json, requested_at, state)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'requested')",
        params![w.id, w.site, edge, kind, target, op, now],
    )?;
    Ok(())
}

fn ttl_cutoff(now: Timestamp) -> String {
    crate::util::ts(&(now - jiff::SignedDuration::from_secs(WRITE_TTL_S)))
}

/// SQL: the write is listed in its edge's manifest (`?cutoff`: now less [`WRITE_TTL_S`]): still
/// `requested`, young enough, for the designated edge with writes enabled.
const LISTED: &str = "w.state = 'requested' AND w.requested_at > ?cutoff
    AND EXISTS (SELECT 1 FROM unifi_controller u WHERE u.edge_id = w.edge_id AND u.writes = 1)";

pub fn listed_writes(c: &Connection, edge: &str, now: Timestamp) -> rusqlite::Result<Vec<ControllerWrite>> {
    let mut st = c.prepare(&format!(
        "SELECT {WRITE_COLUMNS} FROM unifi_writes w WHERE w.edge_id = ?1 AND {} ORDER BY w.requested_at, w.write_id LIMIT ?3",
        LISTED.replace("?cutoff", "?2")
    ))?;
    let rows = st.query_map(
        params![
            edge,
            ttl_cutoff(now),
            crate::util::sat_i64(picket_api::unifi::MAX_CONTROLLER_WRITES)
        ],
        write_row,
    )?;
    let mut out = Vec::new();
    for r in rows {
        if let Some(w) = r? {
            out.push(ControllerWrite {
                id: w.id,
                site: w.site,
                op: w.op,
            });
        }
    }
    Ok(out)
}

/// How many writes are listed for `edge` now.
pub fn waiting_writes(c: &Connection, edge: &str, now: Timestamp) -> rusqlite::Result<usize> {
    let n: i64 = c.query_row(
        &format!(
            "SELECT count(*) FROM unifi_writes w WHERE w.edge_id = ?1 AND {}",
            LISTED.replace("?cutoff", "?2")
        ),
        params![edge, ttl_cutoff(now)],
        |r| r.get(0),
    )?;
    Ok(usize::try_from(n).unwrap_or(0))
}

/// What the designated edge reported of its writes (`applied.controller_writes`): each still
/// `requested` takes the edge's state. True when any changed.
pub fn ack_writes(
    tx: &Transaction<'_>,
    edge: &str,
    reported: &BTreeMap<String, WriteResult>,
    now: &str,
) -> rusqlite::Result<bool> {
    let mut changed = false;
    for (id, r) in reported.iter().take(picket_api::unifi::MAX_CONTROLLER_WRITES) {
        let state = match r.state {
            WriteState::Accepted => "accepted",
            WriteState::Verified => "verified",
            WriteState::Failed => "failed",
        };
        changed |= tx.execute(
            "UPDATE unifi_writes SET state = ?3, error_code = ?4, error_detail = ?5, created_object = ?6, reported_at = ?7
             WHERE write_id = ?1 AND edge_id = ?2 AND state = 'requested'",
            params![
                id,
                edge,
                state,
                r.error.as_ref().map(|e| e.code.clone()),
                r.error.as_ref().map(|e| e.detail.clone()),
                r.created,
                now
            ],
        )? > 0;
    }
    Ok(changed)
}

/// Whether `inv` shows the effect of `op`.
pub fn shows(inv: &SiteInventory, op: &WriteOp, created: Option<&str>) -> bool {
    let member =
        |groups: &[picket_api::unifi::Group], g: &str, mac: &str, client_groups: Option<&[String]>| {
            groups
                .iter()
                .any(|x| x.id == g && x.members.iter().any(|m| m == mac))
                || client_groups.is_some_and(|cg| cg.iter().any(|x| x == g))
        };
    match op {
        WriteOp::RenameClient { mac, name } => inv
            .clients
            .iter()
            .any(|c| &c.mac == mac && c.name.as_deref().unwrap_or("") == name),
        WriteOp::SetClientGroups { mac, add, remove } => {
            let cg = inv
                .clients
                .iter()
                .find(|c| &c.mac == mac)
                .map(|c| c.groups.as_slice());
            add.iter().all(|g| member(&inv.groups, g, mac, cg))
                && !remove.iter().any(|g| member(&inv.groups, g, mac, cg))
        }
        WriteOp::SetDeviceTags { mac, add, remove } => {
            add.iter().all(|g| member(&inv.tags, g, mac, None))
                && !remove.iter().any(|g| member(&inv.tags, g, mac, None))
        }
        WriteOp::CreateGroup { kind, name } => {
            let list = match kind {
                picket_api::unifi::GroupKind::ClientGroup => &inv.groups,
                picket_api::unifi::GroupKind::DeviceTag => &inv.tags,
            };
            list.iter()
                .any(|g| &g.name == name && created.is_none_or(|id| g.id == id))
        }
    }
}

/// A complete read of `site`: accepted (or edge-verified) writes it shows are `verified` by it.
pub fn verify_writes(
    tx: &Transaction<'_>,
    inv: &SiteInventory,
    read_id: &str,
    observed_at: &str,
) -> rusqlite::Result<usize> {
    let rows: Vec<WriteRow> = {
        let mut st = tx.prepare(&format!(
            "SELECT {WRITE_COLUMNS} FROM unifi_writes WHERE site_id = ?1 AND state IN ('accepted', 'verified')
               AND verified_read_id IS NULL"
        ))?;
        st.query_map([&inv.id], write_row)?
            .filter_map(Result::transpose)
            .collect::<rusqlite::Result<_>>()?
    };
    let mut n = 0;
    for w in rows {
        if shows(inv, &w.op, w.created.as_deref()) {
            n += tx.execute(
                "UPDATE unifi_writes SET state = 'verified', verified_read_id = ?2, verified_observed_at = ?3
                 WHERE write_id = ?1",
                params![w.id, read_id, observed_at],
            )?;
        }
    }
    Ok(n)
}

/// Writes, newest first, at most `limit`.
pub fn list_writes(c: &Connection, site: Option<&str>, limit: usize) -> rusqlite::Result<Vec<WriteRow>> {
    let mut st = c.prepare(&format!(
        "SELECT {WRITE_COLUMNS} FROM unifi_writes WHERE (?1 IS NULL OR site_id = ?1)
         ORDER BY requested_at DESC, write_id DESC LIMIT ?2"
    ))?;
    st.query_map(params![site, crate::util::sat_i64(limit)], write_row)?
        .filter_map(Result::transpose)
        .collect()
}

/// Drops writes older than `cutoff` that no longer wait.
pub fn prune_writes(tx: &Transaction<'_>, cutoff: &str) -> rusqlite::Result<usize> {
    tx.execute("DELETE FROM unifi_writes WHERE requested_at < ?1", [cutoff])
}
