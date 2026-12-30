//! The conditions registry (edge.md §11, api.md §3): the ongoing problems `hello` and every
//! heartbeat carry. Each change (appeared, cleared) goes to the journal and to core as a
//! `condition` record through the normal spool, so changes between snapshots reach core.
//!
//! A condition's `since` is counted on the monotonic clock and dated only when a report is made
//! (now, less how long it has held), so a wall clock stepped meanwhile, as when it synchronises
//! after a boot, never makes a condition look older or newer than it is (#1410).
//!
//! A source that reports its whole set at once ([`Conditions::sync_kinds`]) owns its findings: a
//! condition two sources report (`unifi_conflict` for one feature, found by the helper in
//! iptables and by the edge in files, edge-unifi.md §7) holds while either reports it.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use arc_swap::ArcSwap;

use picket_api::logs::{ConditionChange, ConditionRecord, LogRecord};
use picket_api::session::{Condition, MAX_CONDITIONS};
use picket_api::time::Timestamp;

use crate::logs::{LogProducer, placeholder_header};
use std::sync::PoisonError;

type Key = (String, Option<String>);

/// A source of [`Conditions::sync_kinds`] reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Source {
    /// picket-edge-helper's `conditions` event (edge-firewall.md §4).
    Helper,
    /// The edge's own check of UniFi's files.
    UnifiFiles,
    /// Local external health drop-in files under `/run/picket-health/*.json`.
    ExternalHealth,
    /// Core-driven AP guard deployment and update worker, for its per-AP and release findings.
    ApGuard,
    /// The AP guard report receiver's own bind and setup, kept apart from [`Source::ApGuard`] so
    /// each clears without the other: the receiver can recover while core sends no target list.
    ApGuardReceiver,
    /// The update of the guard installed on this gateway itself ([`crate::gateway_guard`]).
    GatewayGuard,
}

/// Each synced condition's reporters, with their details.
type Claims = BTreeMap<Key, BTreeMap<Source, Option<serde_json::Value>>>;

/// A condition holding, with when it began on the monotonic clock (its `since` is dated from it).
#[derive(Clone)]
struct Held {
    condition: Condition,
    began: Instant,
}

/// The conditions holding now.
pub struct Conditions {
    map: ArcSwap<BTreeMap<Key, Held>>,
    write: Mutex<()>,
    /// Taken before `write`, never while holding it.
    claims: Mutex<Claims>,
    logs: LogProducer,
}

impl Conditions {
    pub fn new(logs: LogProducer) -> Arc<Self> {
        Arc::new(Self {
            map: ArcSwap::from_pointee(BTreeMap::new()),
            write: Mutex::new(()),
            claims: Mutex::new(BTreeMap::new()),
            logs,
        })
    }

    /// Sets a condition. A new one begins now, with an `appeared` record; one that holds
    /// already keeps when it began, and a changed detail is reported as a new `appeared` record.
    pub fn set(&self, kind: &str, key: Option<&str>, detail: Option<serde_json::Value>) {
        let _g = self.write.lock().unwrap_or_else(PoisonError::into_inner);
        let k: Key = (kind.to_owned(), key.map(str::to_owned));
        let cur = self.map.load();
        let (began, changed) = match cur.get(&k) {
            Some(h) if h.condition.detail == detail => return,
            Some(h) => (h.began, true),
            None => (Instant::now(), false),
        };
        let mut next = BTreeMap::clone(&cur);
        next.insert(
            k,
            Held {
                condition: Condition {
                    kind: kind.to_owned(),
                    key: key.map(str::to_owned),
                    // Dated by `snapshot`.
                    since: Timestamp::UNIX_EPOCH,
                    detail: detail.clone(),
                },
                began,
            },
        );
        self.map.store(Arc::new(next));
        tracing::warn!(
            "condition {}{} {}{}",
            kind,
            key.map(|k| format!("[{k}]")).unwrap_or_default(),
            if changed { "changed" } else { "appeared" },
            detail
                .as_ref()
                .map(|d| format!(": {}", crate::diag::cap(d)))
                .unwrap_or_default()
        );
        self.record(kind, key, ConditionChange::Appeared, detail);
    }

    /// Clears a condition if it holds.
    pub fn clear(&self, kind: &str, key: Option<&str>) {
        let _g = self.write.lock().unwrap_or_else(PoisonError::into_inner);
        let k: Key = (kind.to_owned(), key.map(str::to_owned));
        let cur = self.map.load();
        if !cur.contains_key(&k) {
            return;
        }
        let mut next = BTreeMap::clone(&cur);
        next.remove(&k);
        self.map.store(Arc::new(next));
        tracing::warn!(
            "condition {}{} cleared",
            kind,
            key.map(|k| format!("[{k}]")).unwrap_or_default()
        );
        self.record(kind, key, ConditionChange::Cleared, None);
    }

    /// Sets or clears by a flag.
    pub fn set_if(&self, on: bool, kind: &str, key: Option<&str>, detail: Option<serde_json::Value>) {
        if on {
            self.set(kind, key, detail);
        } else {
            self.clear(kind, key);
        }
    }

    /// Makes `source`'s findings of `kinds` exactly `current` (a source that reports its whole
    /// set at once, such as the helper's `conditions` event, edge-firewall.md §4). A condition
    /// holds while any source reports it (the first source's detail wins) and clears when the
    /// last one stops.
    pub fn sync_kinds(
        &self,
        source: Source,
        kinds: &[&str],
        current: &[(String, Option<String>, Option<serde_json::Value>)],
    ) {
        let mut claims = self.claims.lock().unwrap_or_else(PoisonError::into_inner);
        let mut touched: BTreeSet<Key> = BTreeSet::new();
        for (key, by) in claims.iter_mut() {
            if kinds.contains(&key.0.as_str())
                && by.contains_key(&source)
                && !current.iter().any(|(k, ky, _)| *k == key.0 && *ky == key.1)
            {
                by.remove(&source);
                touched.insert(key.clone());
            }
        }
        for (kind, key, detail) in current {
            if kinds.contains(&kind.as_str()) {
                let k: Key = (kind.clone(), key.clone());
                claims
                    .entry(k.clone())
                    .or_default()
                    .insert(source, detail.clone());
                touched.insert(k);
            }
        }
        for k in touched {
            let detail = claims.get(&k).and_then(|by| by.values().next().cloned());
            match detail {
                Some(d) => self.set(&k.0, k.1.as_deref(), d),
                None => {
                    claims.remove(&k);
                    self.clear(&k.0, k.1.as_deref());
                }
            }
        }
    }

    pub fn is_set(&self, kind: &str, key: Option<&str>) -> bool {
        // Called on the DNS path. Borrow the keys in the common small snapshot
        // and bound the scan when a large number of conditions are active.
        let map = self.map.load();
        if map.len() <= 32 {
            map.keys().any(|(k, v)| k == kind && v.as_deref() == key)
        } else {
            map.contains_key(&(kind.to_owned(), key.map(str::to_owned)))
        }
    }

    /// [`Conditions::snapshot_at`] as a report (`hello`, a heartbeat) carries it: of each kind at most
    /// one more than core keeps of all, which tells it that there are more. Thousands of devices may
    /// have a conflict, and core takes only so large a message.
    pub fn report_at(&self, now: Timestamp) -> Vec<Condition> {
        let mut list = self.snapshot_at(now);
        let mut sent: BTreeMap<String, usize> = BTreeMap::new();
        list.retain(|c| {
            let n = sent.entry(c.kind.clone()).or_default();
            *n += 1;
            *n <= MAX_CONDITIONS + 1
        });
        list
    }

    /// Every condition holding now, each `since` dated now less how long it has held.
    pub fn snapshot(&self) -> Vec<Condition> {
        self.snapshot_at(Timestamp::now())
    }

    /// [`Conditions::snapshot`] dated from `now`, the time of the report it goes in, so a clock stepped while the report is built moves both alike.
    pub fn snapshot_at(&self, now: Timestamp) -> Vec<Condition> {
        let at = Instant::now();
        self.map
            .load()
            .values()
            .map(|h| Condition {
                since: dated(now, at.saturating_duration_since(h.began)),
                ..h.condition.clone()
            })
            .collect()
    }

    fn record(
        &self,
        kind: &str,
        key: Option<&str>,
        change: ConditionChange,
        detail: Option<serde_json::Value>,
    ) {
        self.logs.emit(LogRecord::Condition(ConditionRecord {
            h: placeholder_header(),
            kind: kind.to_owned(),
            key: key.map(str::to_owned),
            change,
            time: Timestamp::now(),
            detail,
        }));
    }
}

/// `now` less `held` (the epoch for a span no timestamp before `now` holds).
fn dated(now: Timestamp, held: std::time::Duration) -> Timestamp {
    jiff::SignedDuration::try_from(held)
        .ok()
        .and_then(|d| now.checked_sub(d).ok())
        .unwrap_or(Timestamp::UNIX_EPOCH)
}

#[cfg(test)]
mod tests {
    use super::*;
    use picket_api::session::condition_kind::*;

    #[test]
    fn set_clear_and_records() {
        let (p, mut rx) = LogProducer::new("b".into(), Arc::default());
        let c = Conditions::new(p);
        c.set(SSD_UNAVAILABLE, None, Some("unmounted".into()));
        let began = c.map.load()[&(SSD_UNAVAILABLE.to_owned(), None)].began;
        c.set(SSD_UNAVAILABLE, None, Some("unmounted".into())); // no change, no record
        c.set(SSD_UNAVAILABLE, None, Some("low_space".into())); // detail change
        let held = &c.map.load()[&(SSD_UNAVAILABLE.to_owned(), None)];
        assert_eq!(held.began, began, "it keeps when it began while it holds");
        let snap = c.snapshot();
        assert!(snap[0].since <= Timestamp::now());
        assert_eq!(snap[0].detail, Some("low_space".into()));
        c.clear(SSD_UNAVAILABLE, None);
        c.clear(SSD_UNAVAILABLE, None); // nothing to clear
        assert!(c.snapshot().is_empty());
        let mut changes = vec![];
        while let Ok(e) = rx.rx.try_recv() {
            let v: serde_json::Value = serde_json::from_str(&e.line).unwrap();
            assert_eq!(v["t"], "condition");
            changes.push((v["change"].as_str().unwrap().to_owned(), v["detail"].clone()));
        }
        assert_eq!(changes.len(), 3);
        assert_eq!(changes[0].0, "appeared");
        assert_eq!(changes[1].1, "low_space");
        assert_eq!(changes[2].0, "cleared");
    }

    /// `since` is the report's time less how long the condition has held on the monotonic clock,
    /// so a wall clock stepped since it began (synchronised after a boot) doesn't age it.
    #[test]
    fn since_is_dated_from_how_long_it_has_held() {
        let now: Timestamp = "2026-06-01T12:00:00Z".parse().unwrap();
        let held = std::time::Duration::from_secs(45);
        assert_eq!(dated(now, held), "2026-06-01T11:59:15Z".parse().unwrap());
        assert_eq!(dated(now, std::time::Duration::ZERO), now);
        assert_eq!(dated(now, std::time::Duration::MAX), Timestamp::UNIX_EPOCH);
        let (p, _rx) = LogProducer::new("b".into(), Arc::default());
        let c = Conditions::new(p);
        c.set(UNIFI_ASSIGNMENT, Some("unverifiable"), None);
        // Just begun: dated at the report's time, whatever the wall clock said when it was set.
        let report = "2030-01-01T00:00:00Z".parse().unwrap();
        let since = c.snapshot_at(report)[0].since;
        assert!(
            since <= report && report.duration_since(since) < jiff::SignedDuration::from_secs(5),
            "{since}"
        );
    }

    /// A site where thousands of devices have a conflict doesn't cost the edge its session: core refuses
    /// a hello over its size, and the edge would send the same one again.
    #[test]
    fn a_report_names_only_so_many_conditions_of_a_kind() {
        let (p, _rx) = LogProducer::new("b".into(), Arc::default());
        let c = Conditions::new(p);
        for i in 0..MAX_CONDITIONS + 50 {
            c.set(UNIFI_ASSIGNMENT_CONFLICT, Some(&format!("group:{i:04}")), None);
        }
        c.set(UPSTREAM_DOWN, Some("cloudflare"), None);
        let now = Timestamp::UNIX_EPOCH;
        let report = c.report_at(now);
        let of = |kind: &str| report.iter().filter(|c| c.kind == kind).count();
        assert_eq!(of(UNIFI_ASSIGNMENT_CONFLICT), MAX_CONDITIONS + 1);
        assert_eq!(of(UPSTREAM_DOWN), 1);
        let keys = |list: &[Condition]| list.iter().map(|c| c.key.clone()).collect::<Vec<_>>();
        assert_eq!(keys(&report), keys(&c.report_at(now)), "the same ones each time");
        assert_eq!(c.snapshot().len(), MAX_CONDITIONS + 51, "the edge knows them all");
    }

    #[test]
    fn sync_kinds_replaces_a_source_set() {
        let (p, _rx) = LogProducer::new("b".into(), Arc::default());
        let c = Conditions::new(p);
        c.set(UPSTREAM_DOWN, Some("cloudflare"), None);
        c.sync_kinds(
            Source::Helper,
            &[REDIRECT_MISSING, UNIFI_CONFLICT],
            &[(REDIRECT_MISSING.into(), Some("ipv4".into()), None)],
        );
        assert!(c.is_set(REDIRECT_MISSING, Some("ipv4")));
        c.sync_kinds(Source::Helper, &[REDIRECT_MISSING, UNIFI_CONFLICT], &[]);
        assert!(!c.is_set(REDIRECT_MISSING, Some("ipv4")));
        assert!(
            c.is_set(UPSTREAM_DOWN, Some("cloudflare")),
            "other kinds untouched"
        );
    }

    /// edge-unifi.md §7: the helper (iptables) and the edge (files) both report `unifi_conflict`
    /// by feature; one source's report never clears the other's finding.
    #[test]
    fn a_condition_two_sources_report_holds_while_either_does() {
        let (p, mut rx) = LogProducer::new("b".into(), Arc::default());
        let c = Conditions::new(p);
        let dnsfilter = |d: Option<&str>| {
            vec![(
                UNIFI_CONFLICT.to_owned(),
                Some("dnsfilter".to_owned()),
                d.map(serde_json::Value::from),
            )]
        };
        let shield = vec![(UNIFI_CONFLICT.to_owned(), Some("dns_shield".to_owned()), None)];
        c.sync_kinds(Source::UnifiFiles, &[UNIFI_CONFLICT], &dnsfilter(None));
        c.sync_kinds(Source::Helper, &[UNIFI_CONFLICT], &dnsfilter(None));
        c.sync_kinds(Source::Helper, &[UNIFI_CONFLICT], &[]);
        assert!(
            c.is_set(UNIFI_CONFLICT, Some("dnsfilter")),
            "the files still show it"
        );
        c.sync_kinds(Source::Helper, &[UNIFI_CONFLICT], &shield);
        c.sync_kinds(Source::UnifiFiles, &[UNIFI_CONFLICT], &[]);
        assert!(!c.is_set(UNIFI_CONFLICT, Some("dnsfilter")), "nobody reports it");
        assert!(
            c.is_set(UNIFI_CONFLICT, Some("dns_shield")),
            "the helper's own finding"
        );
        c.sync_kinds(Source::Helper, &[UNIFI_CONFLICT], &[]);
        assert!(c.snapshot().is_empty());
        let changes: Vec<String> = std::iter::from_fn(|| rx.rx.try_recv().ok())
            .map(|e| {
                let v: serde_json::Value = serde_json::from_str(&e.line).unwrap();
                format!("{} {}", v["key"].as_str().unwrap(), v["change"].as_str().unwrap())
            })
            .collect();
        assert_eq!(
            changes,
            [
                "dnsfilter appeared",
                "dns_shield appeared",
                "dnsfilter cleared",
                "dns_shield cleared"
            ],
            "one record per change, none for a second source's report"
        );
    }
}
