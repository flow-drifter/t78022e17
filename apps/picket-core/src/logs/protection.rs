//! A device's effective protection and a profile's reach (UI need A-4), from the query log:
//!
//! - **Observed:** the profiles a device's records name, with how the edge chose each
//!   (`selected`, from the record: never relabelled with today's assignments).
//! - **Reach:** the devices whose records name a profile in the range, by how the edge chose it.

use std::collections::{BTreeMap, HashMap};

use anyhow::Result;
use rusqlite::OptionalExtension;
use schemars::JsonSchema;
use serde::Serialize;

use super::partition::LogStore;
use super::query::{Scope, partitions_between};
use crate::web::range::RangeUsed;

/// The most distinct rows a device's observed list or a profile's reach holds; past it the
/// answer says it is not complete.
pub const MAX_ROWS: usize = 1000;
// The descriptions that state it say 1000.
const _: () = assert!(MAX_ROWS == 1000);

/// Profiles the device's records name in the range, by how the edge chose them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Observed {
    pub profile: Option<String>,
    /// How the edge chose it (`network_profile`, `group_profile`, `named_tag`, …); null when the
    /// record names no profile.
    pub selected: Option<String>,
    pub edge: String,
    pub listener: String,
    pub queries: i64,
    pub last_seen: String,
}

/// `GET /devices/{id}/protection`.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Protection {
    /// The device's MAC.
    pub device: String,
    /// Newest first.
    pub observed: Vec<Observed>,
    /// False when the 1,000-row cap cut `observed`.
    pub complete: bool,
    pub range: RangeUsed,
}

/// One device a profile reached.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Reached {
    /// The device's key (its MAC, else address), as `/devices` lists it.
    pub device: String,
    /// How the edge chose the profile for it; null when not recorded.
    pub selected: Option<String>,
    pub queries: i64,
    pub last_seen: String,
}

/// `GET /profiles/{id}/reach`.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Reach {
    pub profile: String,
    /// One row per device and way, most queries first.
    pub devices: Vec<Reached>,
    /// Distinct devices per way (`not_recorded` for records that don't say).
    pub by_reason: BTreeMap<String, u64>,
    /// Distinct devices in all.
    pub devices_total: u64,
    /// False when the 1,000-row cap on devices cut the answer (counts are then at least).
    pub complete: bool,
    pub range: RangeUsed,
}

fn selected_col(p: &super::partition::Partition) -> &'static str {
    if p.has_column("events", "selected") {
        "selected"
    } else {
        "NULL"
    }
}

fn not_trial_only(p: &super::partition::Partition) -> &'static str {
    if p.has_column("events", "trial_only") {
        "AND trial_only = 0"
    } else {
        ""
    }
}

fn bounds(scope: &Scope) -> (String, String) {
    (crate::util::ts(&scope.from), crate::util::ts(&scope.to))
}

/// Records grouped by (profile, way, edge, listener), with the count and newest time of each.
type Groups = HashMap<(Option<String>, Option<String>, String, String), (i64, String)>;

/// Newest usable address and its event timestamp, with query-listing tie breaks.
pub fn last_address(store: &LogStore, key: &str, scope: &Scope) -> Result<Option<(String, String)>> {
    let (from, to) = bounds(scope);
    for hour in partitions_between(store, scope.from, scope.to)? {
        let Some(p) = store.open(&hour, false)? else {
            continue;
        };
        let sql = format!(
            "SELECT ts, client_ip FROM events
             WHERE (device = ?1 OR (device IS NULL AND client_ip = ?1))
               AND ts >= ?2 AND ts < ?3 AND (?4 IS NULL OR edge_id = ?4) AND client_ip IS NOT NULL {}
             ORDER BY ts DESC, edge_id DESC, boot DESC, seq DESC LIMIT 1",
            not_trial_only(&p)
        );
        let hit = p
            .conn
            .query_row(&sql, rusqlite::params![key, from, to, scope.edge], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        if hit.is_some() {
            return Ok(hit);
        }
    }
    Ok(None)
}

/// The device's records in `scope`, grouped by profile, way, edge and listener (newest first).
#[derive(Debug, Default)]
pub struct Seen {
    pub observed: Vec<Observed>,
    /// False when cut at [`MAX_ROWS`].
    pub complete: bool,
}

/// The records in `scope` of the device with this MAC ([`Seen`]).
pub fn observed(store: &LogStore, mac: &str, scope: &Scope) -> Result<Seen> {
    let (from, to) = bounds(scope);
    let mut acc: Groups = HashMap::new();
    let mut complete = true;
    for hour in partitions_between(store, scope.from, scope.to)? {
        let Some(p) = store.open(&hour, false)? else {
            continue;
        };
        let sql = format!(
            "SELECT profile, {}, edge_id, listener, count(*), max(ts) FROM events
             WHERE device = ?1
               AND ts >= ?2 AND ts < ?3 AND (?4 IS NULL OR edge_id = ?4) {}
             GROUP BY 1, 2, 3, 4",
            selected_col(&p),
            not_trial_only(&p)
        );
        let mut st = p.conn.prepare(&sql)?;
        let mut rows = st.query(rusqlite::params![mac, from, to, scope.edge])?;
        while let Some(r) = rows.next()? {
            let k = (
                r.get::<_, Option<String>>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                r.get::<_, Option<String>>(3)?.unwrap_or_default(),
            );
            let n: i64 = r.get(4)?;
            let ts: String = r.get::<_, Option<String>>(5)?.unwrap_or_default();
            if !acc.contains_key(&k) && acc.len() >= MAX_ROWS {
                complete = false;
                continue;
            }
            let e = acc.entry(k).or_insert((0, String::new()));
            e.0 += n;
            if ts > e.1 {
                e.1 = ts;
            }
        }
    }
    let mut v: Vec<Observed> = acc
        .into_iter()
        .map(
            |((profile, selected, edge, listener), (queries, last_seen))| Observed {
                profile,
                selected,
                edge,
                listener,
                queries,
                last_seen,
            },
        )
        .collect();
    v.sort_by(|a, b| b.last_seen.cmp(&a.last_seen).then(b.queries.cmp(&a.queries)));
    Ok(Seen {
        observed: v,
        complete,
    })
}

/// The devices whose records name `profile` in `scope`, by way.
pub fn reach(store: &LogStore, profile: &str, scope: &Scope) -> Result<(Vec<Reached>, bool)> {
    let (from, to) = bounds(scope);
    let mut acc: HashMap<(String, Option<String>), (i64, String)> = HashMap::new();
    let mut complete = true;
    for hour in partitions_between(store, scope.from, scope.to)? {
        let Some(p) = store.open(&hour, false)? else {
            continue;
        };
        let sql = format!(
            "SELECT coalesce(device, client_ip), {}, count(*), max(ts) FROM events
             WHERE profile = ?1 AND ts >= ?2 AND ts < ?3 AND (?4 IS NULL OR edge_id = ?4) {}
             GROUP BY 1, 2",
            selected_col(&p),
            not_trial_only(&p)
        );
        let mut st = p.conn.prepare(&sql)?;
        let mut rows = st.query(rusqlite::params![profile, from, to, scope.edge])?;
        while let Some(r) = rows.next()? {
            let Some(dev) = r.get::<_, Option<String>>(0)? else {
                continue;
            };
            let k = (dev, r.get::<_, Option<String>>(1)?);
            let n: i64 = r.get(2)?;
            let ts: String = r.get::<_, Option<String>>(3)?.unwrap_or_default();
            if !acc.contains_key(&k) && acc.len() >= MAX_ROWS {
                complete = false;
                continue;
            }
            let e = acc.entry(k).or_insert((0, String::new()));
            e.0 += n;
            if ts > e.1 {
                e.1 = ts;
            }
        }
    }
    let mut v: Vec<Reached> = acc
        .into_iter()
        .map(|((device, selected), (queries, last_seen))| Reached {
            device,
            selected,
            queries,
            last_seen,
        })
        .collect();
    v.sort_by(|a, b| b.queries.cmp(&a.queries).then(a.device.cmp(&b.device)));
    Ok((v, complete))
}

/// Distinct devices per way, and in all.
pub fn by_reason(rows: &[Reached]) -> (BTreeMap<String, u64>, u64) {
    let mut per: BTreeMap<String, std::collections::BTreeSet<&str>> = BTreeMap::new();
    let mut all = std::collections::BTreeSet::new();
    for r in rows {
        per.entry(r.selected.clone().unwrap_or_else(|| "not_recorded".into()))
            .or_default()
            .insert(&r.device);
        all.insert(r.device.as_str());
    }
    (
        per.into_iter().map(|(k, v)| (k, v.len() as u64)).collect(),
        all.len() as u64,
    )
}

/// A MAC device key: six `:`-separated pairs of hex digits, in either case. An IPv6 address of
/// the same length (`2001:db8::ab:cd:e`) is not one.
pub(crate) fn is_mac_key(key: &str) -> bool {
    key.len() == 17
        && key.split(':').count() == 6
        && key
            .split(':')
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_six_hex_pairs_make_a_mac_key() {
        for key in ["aa:bb:cc:dd:ee:02", "AA:BB:CC:DD:EE:0F"] {
            assert!(is_mac_key(key), "{key}");
        }
        // 17 characters and 6 colon-separated parts, but not six pairs of hex digits.
        for key in [
            "2001:db8::ab:cd:e",
            "aaa:b:cc:dd:ee:ff",
            "aa:bb:cc:dd:ee:gg",
            "aa-bb-cc-dd-ee-ff",
            "aa:bb:cc:dd:ee:f",
        ] {
            assert!(!is_mac_key(key), "{key}");
        }
    }
}
