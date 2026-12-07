//! A device's effective protection and a profile's reach (UI need A-4).
//!
//! - **Configured:** the profile the current configuration gives a plain request from the
//!   device, chosen as the edge chooses (edge.md §5 "Profile choice",
//!   `picket-edge` `dns::profiles::Chooser`): the client entry listing its MAC, then the entries
//!   whose `source_ips` hold its address, most specific first, then `settings.default_profile`,
//!   passing over a profile that doesn't exist or whose `admitted_sources` don't admit the device.
//!   A listener endpoint (a DoH path, a DoT name) can name another profile before any of this:
//!   that is what `observed` shows.
//! - **Observed:** what happened, from the query log in the range: the profiles its records name,
//!   with how the edge chose each (`selected`, from the record: never relabelled with today's
//!   assignments). A record from an older edge or partition says nothing (`selected` null).
//! - **Reach:** the devices whose records name a profile in the range, by how the edge chose it.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

use anyhow::Result;
use ipnet::IpNet;
use jiff::Timestamp;
use rusqlite::OptionalExtension;
use schemars::JsonSchema;
use serde::Serialize;

use super::partition::{LogStore, Partition};
use super::query::{Scope, partitions_between};
use crate::config::Model;
use crate::config::model::ClientDef;
use crate::web::range::RangeUsed;

/// The most distinct rows a device's observed list or a profile's reach holds; past it the
/// answer says it is not complete.
pub const MAX_ROWS: usize = 1000;
// The descriptions that state it say 1000.
const _: () = assert!(MAX_ROWS == 1000);

/// What the configuration gives a plain request from the device now.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Configured {
    /// Null when no profile admits the device or preview admission depends on a missing address.
    pub profile: Option<String>,
    /// `client_mac`, `client_range`, `default`, `listener_endpoint`, `none` (refused),
    /// or `unknown_address` (preview needs the source address).
    pub reason: String,
    /// The client entry that gives it, for `client_mac` and `client_range`.
    pub client: Option<String>,
}

/// Profiles the device's records name in the range, by how the edge chose them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Observed {
    pub profile: Option<String>,
    /// `listener_endpoint`, `client_mac`, `client_range`, `default`; null when the record
    /// doesn't say (an older edge or partition).
    pub selected: Option<String>,
    pub edge: String,
    pub listener: String,
    pub queries: i64,
    pub last_seen: String,
}

/// `GET /devices/{key}/protection`.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Protection {
    pub device: String,
    /// The client entry naming the device, if any.
    pub client: Option<String>,
    pub configured: Configured,
    /// Newest first.
    pub observed: Vec<Observed>,
    /// False when the 1,000-row cap cut `observed`.
    pub complete: bool,
    pub range: RangeUsed,
}

/// One device a profile reached.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Reached {
    /// The device's key (its client name, else MAC, else address), as `/devices` lists it.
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
    /// What the configuration says now: the client entries that give the profile, and whether
    /// it is the default profile. Devices choosing it by a listener endpoint are only in the
    /// records.
    pub clients: Vec<String>,
    pub is_default: bool,
    pub range: RangeUsed,
}

fn ip_of(s: &str) -> Option<IpAddr> {
    s.parse::<IpAddr>().ok().map(|ip| ip.to_canonical())
}

fn net_of(s: &str) -> Option<IpNet> {
    let s = s.trim();
    let net = s
        .parse::<IpNet>()
        .ok()
        .or_else(|| ip_of(s).map(IpNet::from))?
        .trunc();
    // The edge folds mapped IPv6 ranges to IPv4 after removing host bits.
    if let IpNet::V6(v6) = net
        && v6.prefix_len() >= 96
        && let Some(v4) = v6.addr().to_ipv4_mapped()
    {
        return ipnet::Ipv4Net::new(v4, v6.prefix_len() - 96).ok().map(IpNet::V4);
    }
    Some(net)
}

/// `profile`'s `admitted_sources` admit the device (its MAC or address), as the edge compiles
/// them: ranges, MACs, and client names standing for their entries' MACs and ranges.
fn admits(model: &Model, profile: &str, mac: Option<&str>, ip: Option<IpAddr>) -> bool {
    let Some(p) = model.profiles.get(profile) else {
        return false;
    };
    let mac_ok = |m: &str| mac.is_some_and(|x| x.eq_ignore_ascii_case(m));
    let ip_ok = |n: &str| net_of(n).zip(ip).is_some_and(|(n, ip)| n.contains(&ip));
    crate::config::networks::admitted_sources(model, p)
        .iter()
        .any(|s| {
            if net_of(s).is_some() {
                return ip_ok(s);
            }
            if s.len() == 17 && s.contains(':') {
                return mac_ok(s);
            }
            model
                .clients
                .iter()
                .filter(|c| c.name == *s)
                .any(|c| c.macs.iter().any(|m| mac_ok(m)) || c.source_ips.iter().any(|n| ip_ok(n)))
        })
}

/// The client entries whose `source_ips` hold `ip`, most specific range first (ties in list
/// order).
fn range_clients(clients: &[ClientDef], ip: IpAddr) -> Vec<&ClientDef> {
    // Clients::build gives each canonical prefix to its first owner, even if it has no usable profile.
    let mut owners = HashSet::new();
    let mut v: Vec<(u8, usize, &ClientDef)> = clients
        .iter()
        .enumerate()
        .filter_map(|(i, c)| {
            let best = c
                .source_ips
                .iter()
                .filter_map(|s| net_of(s))
                .filter(|n| owners.insert(*n))
                .filter(|n| n.contains(&ip))
                .map(|n| n.prefix_len())
                .max()?;
            Some((best, i, c))
        })
        .collect();
    v.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    v.into_iter().map(|(_, _, c)| c).collect()
}

/// The entry that names a query's device and supplies its rule tags: MAC first, otherwise
/// the most specific source range, even if that entry assigns no profile (edge.md §5).
pub(crate) fn naming_client<'a>(
    model: &'a Model,
    mac: Option<&str>,
    ip: Option<IpAddr>,
) -> Option<&'a ClientDef> {
    mac.and_then(|m| {
        model
            .clients
            .iter()
            .find(|c| c.macs.iter().any(|x| x.eq_ignore_ascii_case(m)))
    })
    .or_else(|| ip.and_then(|ip| range_clients(&model.clients, ip).into_iter().next()))
}

/// The profile the configuration gives a plain request from a device with `mac` and `ip` now.
pub fn configured(model: &Model, mac: Option<&str>, ip: Option<IpAddr>) -> Configured {
    let usable = |p: &Option<String>| p.as_ref().filter(|p| admits(model, p, mac, ip)).cloned();
    if let Some(m) = mac
        && let Some(c) = model
            .clients
            .iter()
            .find(|c| c.macs.iter().any(|x| x.eq_ignore_ascii_case(m)))
        && let Some(p) = usable(&c.profile)
    {
        return Configured {
            profile: Some(p),
            reason: "client_mac".into(),
            client: Some(c.name.clone()),
        };
    }
    if let Some(ip) = ip {
        for c in range_clients(&model.clients, ip) {
            if let Some(p) = usable(&c.profile) {
                return Configured {
                    profile: Some(p),
                    reason: "client_range".into(),
                    client: Some(c.name.clone()),
                };
            }
        }
    }
    if let Some(p) = usable(&model.settings.default_profile.clone()) {
        return Configured {
            profile: Some(p),
            reason: "default".into(),
            client: None,
        };
    }
    Configured {
        profile: None,
        reason: "none".into(),
        client: None,
    }
}

/// Whether a missing address can admit an earlier profile than the selected fallback.
/// Direct MAC admission of the assigned or named profile needs no address.
pub(crate) fn missing_address_can_change_profile(
    model: &Model,
    mac: Option<&str>,
    named: Option<&str>,
    selected: &Configured,
) -> bool {
    let may_admit = |profile: &str, ranges: Option<&[IpNet]>| {
        let Some(p) = model.profiles.get(profile) else {
            return false;
        };
        let within = ranges.unwrap_or_default();
        if ranges.is_some() && within.is_empty() {
            return false;
        }
        if admits(model, profile, mac, None) {
            return true;
        }
        let intersects = |net: IpNet| {
            ranges.is_none()
                || within
                    .iter()
                    .any(|r| r.contains(&net.network()) || net.contains(&r.network()))
        };
        crate::config::networks::admitted_sources(model, p)
            .iter()
            .any(|s| {
                net_of(s).is_some_and(&intersects)
                    || model
                        .clients
                        .iter()
                        .filter(|c| c.name == *s)
                        .any(|c| c.source_ips.iter().filter_map(|r| net_of(r)).any(&intersects))
            })
    };
    if let Some(p) = named {
        return !admits(model, p, mac, None) && may_admit(p, None);
    }
    if let Some(c) = naming_client(model, mac, None)
        && let Some(p) = c.profile.as_deref()
    {
        if admits(model, p, mac, None) {
            return false;
        }
        if may_admit(p, None) {
            return true;
        }
    }
    let mut owners = HashSet::new();
    model.clients.iter().any(|c| {
        let ranges: Vec<_> = c
            .source_ips
            .iter()
            .filter_map(|s| net_of(s))
            .filter(|net| owners.insert(*net))
            .collect();
        c.profile
            .as_deref()
            .is_some_and(|p| selected.profile.as_deref() != Some(p) && may_admit(p, Some(&ranges)))
    })
}

fn selected_col(p: &super::partition::Partition) -> &'static str {
    if p.has_column("events", "selected") {
        "selected"
    } else {
        "NULL"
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
        let hit = p
            .conn
            .query_row(
                "SELECT ts, client_ip FROM events
             WHERE (device = ?1 OR (device IS NULL AND client_ip = ?1))
               AND ts >= ?2 AND ts < ?3 AND (?4 IS NULL OR edge_id = ?4) AND client_ip IS NOT NULL
             ORDER BY ts DESC, edge_id DESC, boot DESC, seq DESC LIMIT 1",
                rusqlite::params![key, from, to, scope.edge],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if hit.is_some() {
            return Ok(hit);
        }
    }
    Ok(None)
}

type ObservedGroupKey = (Option<String>, Option<String>, String, String);
type ObservedDedupResult = (Vec<(ObservedGroupKey, i64, String)>, Option<String>);
type ReachGroupRow = ((String, Option<String>), i64, String);

fn observed_dedup_rows(
    store: &LogStore,
    hour: Timestamp,
    p: &Partition,
    key: &str,
    scope: &Scope,
) -> Result<ObservedDedupResult> {
    let sql = format!(
        "SELECT edge_id, boot, seq, ts, profile, {} AS selected, listener, client_ip
         FROM events
         WHERE (device = ?1 OR (device IS NULL AND client_ip = ?1))
           AND (?2 IS NULL OR edge_id = ?2)",
        selected_col(p)
    );
    let mut st = p.conn.prepare(&sql)?;
    let mut rows = st.query(rusqlite::params![key, scope.edge])?;
    let mut shadow = super::record::LegacyShadowCheck::new(store, hour);
    let mut grouped: Groups = HashMap::new();
    let mut newest_ip: Option<(String, String, String, i64, String)> = None;
    while let Some(r) = rows.next()? {
        let edge: String = r.get(0)?;
        let boot: String = r.get(1)?;
        let seq: i64 = r.get(2)?;
        let ts: String = r.get(3)?;
        let Some(parsed) = crate::util::parse_stored_ts(&ts) else {
            continue;
        };
        if parsed < scope.from || parsed >= scope.to || shadow.is_shadowed_event(&edge, &boot, seq, &ts)? {
            continue;
        }
        let k = (
            r.get::<_, Option<String>>(4)?,
            r.get::<_, Option<String>>(5)?,
            edge.clone(),
            r.get::<_, Option<String>>(6)?.unwrap_or_default(),
        );
        if let Some(ip) = r.get::<_, Option<String>>(7)? {
            let better = newest_ip.as_ref().is_none_or(|(nt, ne, nb, ns, _)| {
                crate::blobs::cmp_ts(&ts, nt)
                    .then_with(|| edge.cmp(ne))
                    .then_with(|| boot.cmp(nb))
                    .then_with(|| seq.cmp(ns))
                    .is_gt()
            });
            if better {
                newest_ip = Some((ts.clone(), edge, boot, seq, ip));
            }
        }
        let e = grouped.entry(k).or_insert((0, String::new()));
        e.0 += 1;
        if e.1.is_empty() || crate::blobs::cmp_ts(&ts, &e.1).is_gt() {
            e.1 = ts;
        }
    }
    Ok((
        grouped.into_iter().map(|(k, (n, ts))| (k, n, ts)).collect(),
        newest_ip.map(|x| x.4),
    ))
}

fn reach_dedup_rows(
    store: &LogStore,
    hour: Timestamp,
    p: &Partition,
    profile: &str,
    scope: &Scope,
) -> Result<Vec<ReachGroupRow>> {
    let sql = format!(
        "SELECT edge_id, boot, seq, ts, coalesce(device, client_ip), {}
         FROM events WHERE profile = ?1 AND (?2 IS NULL OR edge_id = ?2)",
        selected_col(p)
    );
    let mut st = p.conn.prepare(&sql)?;
    let mut rows = st.query(rusqlite::params![profile, scope.edge])?;
    let mut shadow = super::record::LegacyShadowCheck::new(store, hour);
    let mut grouped: HashMap<(String, Option<String>), (i64, String)> = HashMap::new();
    while let Some(r) = rows.next()? {
        let edge: String = r.get(0)?;
        let boot: String = r.get(1)?;
        let seq: i64 = r.get(2)?;
        let ts: String = r.get(3)?;
        let Some(parsed) = crate::util::parse_stored_ts(&ts) else {
            continue;
        };
        if parsed < scope.from || parsed >= scope.to || shadow.is_shadowed_event(&edge, &boot, seq, &ts)? {
            continue;
        }
        let Some(dev) = r.get::<_, Option<String>>(4)? else {
            continue;
        };
        let k = (dev, r.get::<_, Option<String>>(5)?);
        let e = grouped.entry(k).or_insert((0, String::new()));
        e.0 += 1;
        if e.1.is_empty() || crate::blobs::cmp_ts(&ts, &e.1).is_gt() {
            e.1 = ts;
        }
    }
    Ok(grouped.into_iter().map(|(k, (n, ts))| (k, n, ts)).collect())
}

/// The device's records in `scope`, grouped by profile, way, edge and listener (newest first),
/// with the address it was last seen with; false when cut at [`MAX_ROWS`].
pub fn observed(store: &LogStore, key: &str, scope: &Scope) -> Result<(Vec<Observed>, Option<String>, bool)> {
    let (from, to) = bounds(scope);
    let mut acc: Groups = HashMap::new();
    let mut last: Option<String> = None;
    let mut complete = true;
    for hour in partitions_between(store, scope.from, scope.to)? {
        let Some(p) = store.open(&hour, false)? else {
            continue;
        };
        let (part_rows, part_ip) = if super::record::prev_pre_epoch_hour(hour).is_some() {
            observed_dedup_rows(store, hour, &p, key, scope)?
        } else {
            let sql = format!(
                "SELECT profile, selected, edge_id, listener, count(*), max(ts), newest_ip FROM (
                   SELECT profile, {} AS selected, edge_id, listener, ts,
                          first_value(client_ip) OVER (
                            ORDER BY client_ip IS NULL, ts DESC, edge_id DESC, boot DESC, seq DESC
                          ) AS newest_ip
                   FROM events WHERE (device = ?1 OR (device IS NULL AND client_ip = ?1))
                     AND ts >= ?2 AND ts < ?3 AND (?4 IS NULL OR edge_id = ?4)
                 ) GROUP BY profile, selected, edge_id, listener",
                selected_col(&p)
            );
            let mut st = p.conn.prepare(&sql)?;
            let mut rows = st.query(rusqlite::params![key, from, to, scope.edge])?;
            let mut out = Vec::new();
            let mut ip = None;
            while let Some(r) = rows.next()? {
                let k = (
                    r.get::<_, Option<String>>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                    r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                );
                let n: i64 = r.get(4)?;
                let ts: String = r.get::<_, Option<String>>(5)?.unwrap_or_default();
                if ip.is_none() {
                    ip = r.get(6)?;
                }
                out.push((k, n, ts));
            }
            (out, ip)
        };
        if last.is_none() {
            last = part_ip;
        }
        for (k, n, ts) in part_rows {
            if !acc.contains_key(&k) && acc.len() >= MAX_ROWS {
                complete = false;
                continue;
            }
            let e = acc.entry(k).or_insert((0, String::new()));
            e.0 += n;
            if e.1.is_empty() || crate::blobs::cmp_ts(&ts, &e.1).is_gt() {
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
    v.sort_by(|a, b| crate::blobs::cmp_ts(&b.last_seen, &a.last_seen).then(b.queries.cmp(&a.queries)));
    Ok((v, last, complete))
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
        let part_rows = if super::record::prev_pre_epoch_hour(hour).is_some() {
            reach_dedup_rows(store, hour, &p, profile, scope)?
        } else {
            let sql = format!(
                "SELECT coalesce(device, client_ip), {}, count(*), max(ts) FROM events
                 WHERE profile = ?1 AND ts >= ?2 AND ts < ?3 AND (?4 IS NULL OR edge_id = ?4)
                 GROUP BY 1, 2",
                selected_col(&p)
            );
            let mut st = p.conn.prepare(&sql)?;
            let mut rows = st.query(rusqlite::params![profile, from, to, scope.edge])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                let Some(dev) = r.get::<_, Option<String>>(0)? else {
                    continue;
                };
                let k = (dev, r.get::<_, Option<String>>(1)?);
                let n: i64 = r.get(2)?;
                let ts: String = r.get::<_, Option<String>>(3)?.unwrap_or_default();
                out.push((k, n, ts));
            }
            out
        };
        for (k, n, ts) in part_rows {
            if !acc.contains_key(&k) && acc.len() >= MAX_ROWS {
                complete = false;
                continue;
            }
            let e = acc.entry(k).or_insert((0, String::new()));
            e.0 += n;
            if e.1.is_empty() || crate::blobs::cmp_ts(&ts, &e.1).is_gt() {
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

/// The MAC and address a device key gives `configured`: a MAC key is its MAC; a client name is
/// that entry's first MAC; an address is itself; else the address it was last seen with.
pub fn identity(
    model: &Model,
    key: &str,
    last_ip: Option<&str>,
) -> (Option<String>, Option<IpAddr>, Option<String>) {
    let entry = model.clients.iter().find(|c| c.name == key);
    let mac = if is_mac_key(key) {
        Some(key.to_ascii_lowercase())
    } else {
        entry.and_then(|c| c.macs.first().map(|m| m.to_ascii_lowercase()))
    };
    let ip = ip_of(key).or_else(|| last_ip.and_then(ip_of));
    let client = entry.map(|c| c.name.clone()).or_else(|| {
        mac.as_deref().and_then(|m| {
            model
                .clients
                .iter()
                .find(|c| c.macs.iter().any(|x| x.eq_ignore_ascii_case(m)))
                .map(|c| c.name.clone())
        })
    });
    (mac, ip, client)
}

/// The scope's bounds as a range (for the answer).
pub fn scope_range(scope: &Scope) -> crate::web::range::Range {
    crate::web::range::Range {
        from: scope.from,
        to: scope.to,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::model::ProfileDef;

    fn model() -> Model {
        let mut m = Model::default();
        for (id, sources) in [
            ("kids", vec!["192.168.0.0/16"]),
            ("adults", vec!["aa:bb:cc:dd:ee:01"]),
            ("strict", vec!["0.0.0.0/0"]),
        ] {
            let mut p = ProfileDef {
                id: id.into(),
                name: id.into(),
                ..Default::default()
            };
            m.networks.insert(
                id.into(),
                crate::config::model::NetworkDef {
                    id: id.into(),
                    name: id.into(),
                    entries: sources.into_iter().map(str::to_string).collect(),
                    system: false,
                },
            );
            p.admitted_sources = vec![crate::config::model::SourceRef::Network(id.into())];
            m.profiles.insert(id.into(), p);
        }
        m.clients = vec![
            ClientDef {
                name: "tablet".into(),
                macs: vec!["aa:bb:cc:dd:ee:02".into()],
                profile: Some("kids".into()),
                ..Default::default()
            },
            ClientDef {
                name: "lan".into(),
                source_ips: vec!["192.168.0.0/16".into()],
                profile: Some("kids".into()),
                ..Default::default()
            },
            ClientDef {
                name: "office".into(),
                source_ips: vec!["192.168.1.0/24".into()],
                profile: Some("adults".into()),
                ..Default::default()
            },
        ];
        m.settings.default_profile = Some("strict".into());
        m
    }

    #[test]
    fn configured_follows_the_edges_choice() {
        let m = model();
        let ip = |s: &str| s.parse::<IpAddr>().ok();
        let c = configured(&m, Some("aa:bb:cc:dd:ee:02"), ip("10.0.0.1"));
        assert_eq!(
            (c.profile.as_deref(), c.reason.as_str()),
            (Some("strict"), "default"),
            "kids doesn't admit 10/8"
        );
        let c = configured(&m, Some("aa:bb:cc:dd:ee:02"), ip("192.168.5.5"));
        assert_eq!(
            (c.profile.as_deref(), c.reason.as_str(), c.client.as_deref()),
            (Some("kids"), "client_mac", Some("tablet"))
        );
        // The most specific range first, passing over a profile that doesn't admit the device.
        let c = configured(&m, None, ip("192.168.1.9"));
        assert_eq!(
            (c.profile.as_deref(), c.reason.as_str(), c.client.as_deref()),
            (Some("kids"), "client_range", Some("lan"))
        );
        let c = configured(&m, Some("aa:bb:cc:dd:ee:01"), ip("192.168.1.9"));
        assert_eq!(
            (c.profile.as_deref(), c.client.as_deref()),
            (Some("adults"), Some("office"))
        );
        let c = configured(&m, None, ip("172.16.0.1"));
        assert_eq!(
            (c.profile.as_deref(), c.reason.as_str()),
            (Some("strict"), "default")
        );
    }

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
        let (mac, ip, _) = identity(&model(), "2001:db8::ab:cd:e", None);
        assert_eq!(mac, None, "an IPv6 device key is an address, not a MAC");
        assert_eq!(ip, "2001:db8::ab:cd:e".parse().ok());
        let (mac, _, client) = identity(&model(), "AA:BB:CC:DD:EE:02", None);
        assert_eq!(
            (mac.as_deref(), client.as_deref()),
            (Some("aa:bb:cc:dd:ee:02"), Some("tablet"))
        );
    }
}
