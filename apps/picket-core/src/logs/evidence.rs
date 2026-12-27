//! Alert evidence (core.md §9 "Evidence"), copied from ingested records.
//!
//! - A security alert keeps full copies of its related log records, `response` included: those
//!   matching its dedup key's subject ([`EvidenceRule`]: a registrable domain, matched against
//!   the query name and, for an alert about an answer, the names and addresses in the record's
//!   answer; optionally one device, profiles or decisions), first those in the window when it is
//!   raised (the backfill), then each new one as it is analysed after ingest ([`capture_in`]),
//!   until the alert is deleted. They outlive the logs. A copy is the whole logged record
//!   ([`record_json`]: api.md §5 with its lookups, versions and EDNS, plus core's fields).
//! - **Rule and backfill together:** the rule row is made in the raising transaction
//!   ([`raise_security_with_rule_in`]) with the backfill's work: every partition's `analysis`
//!   progress (`log_progress`) at that moment. The backfill copies and counts exactly the records
//!   at or below it; live capture, inside each analysis transaction before that progress moves,
//!   takes every later record. The two never overlap, so each record is counted once, whatever
//!   copies the caps evict. The backfill runs in bounded steps (one partition window each, a
//!   light-lane job), each step's copies and its new progress in one transaction, so a restart
//!   resumes it ([`start_backfills`]; README §2 Restarts).
//! - At most `alerts.evidence_per_alert` copies per alert: half the first and half the latest
//!   (the oldest of the latest half goes when a new one comes), plus exact counts per client and
//!   per name. Each alert tracks at most [`MAX_DISTINCT`] distinct clients and names; further
//!   ones go into one "other" count (`client_other`, `name_other`), and the alert shows that its
//!   breakdown is incomplete. When the setting is lowered, the worker trims the alerts that hold
//!   more (`trim_round`), `TRIM_STEP` copies in one transaction, and again after a restart.
//! - Each upstream answer the copies reference is copied once per alert
//!   (`alert_evidence_answers`, source `log`) and goes when no kept copy references it. A copy of
//!   a record stored with `answer_missing` is marked incomplete.
//! - **UI events:** each transaction that copies or counts records for an alert (a backfill
//!   step, an analysis batch's live capture) collects the alert in a [`Touched`], and right after
//!   its commit, on the writer, notes it for the coalesced `alert` event
//!   ([`Alerts::evidence_changed`]; api.md §7), so an open alert's view re-reads its evidence
//!   then, not only at its next raise. One note per alert per transaction: a batch's capture
//!   costs at most one listing per alert, and the event lists at most 64 (README §2 Bounded).
//! - The copies, answers, counts and `wire_mismatch` examples of all alerts share
//!   `alerts.evidence_total_mib` ([`Capture`]): every insert is charged when it is made (a count
//!   row at [`COUNT_ROW_BYTES`]), after a recount of what is stored ([`Capture::ensure_counted`]),
//!   and every eviction or delete gives its bytes back. The last tenth is for the first
//!   [`FIRST_COPIES`] copies of each alert, so busy alerts leave room for new ones. What doesn't fit isn't
//!   copied, counts go on (new clients and names into "other"), and `alert_evidence_full` is
//!   raised ([`check_budget`]): a warning from 80 % on, critical once something didn't fit. It stays
//!   critical until less than 80 % is used and what didn't fit would.
//!
//! [`raise_security_with_rule_in`] is the entry point for any module that raises a security
//! alert.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};

use super::record::{AnswerValues, Rec};
use super::replay::Value;
use crate::alerts::{Alerts, Changes, RaiseSpec, Severity};
use crate::state::{AppState, SharedState};

/// Distinct clients and names one alert counts before "other" (core.md §9).
pub const MAX_DISTINCT: i64 = 1000;
/// Copies of each alert that may use the last tenth of the budget.
const FIRST_COPIES: i64 = 20;

/// What of `total` is for any evidence: all but the last tenth.
fn shared(total: u64) -> u64 {
    total - total / 10
}

/// Bytes one count row is charged against the budget.
pub const COUNT_ROW_BYTES: u64 = 64;
/// Records one backfill step reads from a partition (rowids scanned when the rule needs each
/// record's answer; records matching its name otherwise).
const BACKFILL_STEP: i64 = 1024;
/// Copies one transaction deletes at most of an alert over a lowered limit.
const TRIM_STEP: i64 = 1024;
/// Partitions one rule's backfill names at most (the log window is 72 h by default; a longer
/// configured window keeps its newest hours).
const MAX_BACKFILL_HOURS: usize = 24 * 90;

/// Which records an alert's evidence copies.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct EvidenceRule {
    /// Records whose query name is this name or under it (the registrable domain, or the full
    /// name for a name with none). The root, `.`, means its own records only.
    pub domain: String,
    /// Only this device (`category_blocked` keys on (device, domain)): an edge's
    /// record's `<edge>/<device_key>`, else its `device`, else its client address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    /// Only this edge's records (`category_answered` keys on the edge and device): the same
    /// address or name on another edge is another network's device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge: Option<String>,
    /// Only records of these profiles (empty: any).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profiles: Vec<String>,
    /// Only records with these decisions (empty: any).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub decisions: Vec<String>,
    /// Also records whose answer holds a name under `domain` (its CNAME chain and HTTPS/SVCB
    /// targets, from the referenced answer, else `response`, else the preview): an alert raised
    /// for a target in the answer (`category_answered`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub answers: bool,
    /// Also records whose answer holds one of these addresses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ips: Vec<String>,
}

/// True when log-text `name` is `domain` or under it. The root, `.`, holds only its own name
/// (spelled `.` or empty), and an empty `domain` none.
pub fn under(name: &str, domain: &str) -> bool {
    let n = name.trim_end_matches('.');
    if domain == "." {
        return n.is_empty();
    }
    let d = domain.trim_end_matches('.');
    !d.is_empty()
        && (n.eq_ignore_ascii_case(d)
            || (n.len() > d.len()
                && n.as_bytes()[n.len() - d.len() - 1] == b'.'
                && n[n.len() - d.len()..].eq_ignore_ascii_case(d)))
}

/// A record's device for grouping: its `device`, else its client address (core.md §9).
pub fn device_of(r: &Rec) -> String {
    r.device.clone().unwrap_or_else(|| r.client_ip.clone())
}

/// A record's device for alert grouping and evidence rules: an edge's stable key on
/// its edge (`<edge>/<device_key>`), so distinct devices behind one shared name, group or port
/// stay apart and one device keeps its alerts across renames; else [`device_of`].
pub fn group_of(r: &Rec) -> String {
    match &r.device_key {
        Some(k) => format!("{}/{k}", r.edge),
        None => device_of(r),
    }
}

/// The text form of an address, as rules and the answered tables hold it.
fn ip_text(ip: &std::net::IpAddr) -> String {
    picket_rules::ip::canonical_ip(*ip).to_string()
}

impl EvidenceRule {
    /// The rule's lookup domain (`alert_evidence_rules.domain`): lowercase, without a final dot,
    /// the root as `.`.
    pub fn lookup_domain(&self) -> String {
        if self.domain == "." {
            return self.domain.clone();
        }
        self.domain.trim_end_matches('.').to_ascii_lowercase()
    }

    /// True when the rule looks into records' answers (names or addresses).
    pub fn needs_answers(&self) -> bool {
        self.answers || !self.ips.is_empty()
    }

    /// The device, profile and decision filters. A record kept only for a trial is never evidence:
    /// the profile's query log leaves it out, and a copy would outlive the log.
    fn filters(&self, r: &Rec) -> bool {
        !r.trial_only
            && self.device.as_ref().is_none_or(|d| *d == group_of(r))
            && self.edge.as_ref().is_none_or(|e| *e == r.edge)
            && (self.profiles.is_empty() || r.profile.as_ref().is_some_and(|p| self.profiles.contains(p)))
            && (self.decisions.is_empty() || self.decisions.contains(&r.decision))
    }

    /// True when `r` is one of the alert's related records (see the type's docs).
    pub fn matches(&self, r: &Rec) -> bool {
        if !self.filters(r) {
            return false;
        }
        if under(&r.qname, &self.domain) {
            return true;
        }
        self.needs_answers() && self.matches_answer(&r.answer_values())
    }

    /// The answer half of [`EvidenceRule::matches`].
    fn matches_answer(&self, av: &AnswerValues) -> bool {
        if self.answers {
            let names = av.cname.iter().chain(av.targets.iter());
            if names
                .filter(|v| matches!(v, Value::Name(_)))
                .any(|v| under(&v.text(), &self.domain))
            {
                return true;
            }
        }
        !self.ips.is_empty()
            && av.addrs.iter().any(|(v, _)| match v {
                Value::Ip(ip) => {
                    let t = ip_text(ip);
                    self.ips.iter().any(|x| {
                        x.parse::<std::net::IpAddr>()
                            .map(|a| ip_text(&a) == t)
                            .unwrap_or(false)
                    })
                }
                Value::Name(_) => false,
            })
    }
}

/// The evidence budget (core.md §9 `alerts.evidence_total_mib`) and the backfill worker's wake.
///
/// `used` holds the bytes stored, counted from the tables once before the first admission after
/// start ([`Capture::ensure_counted`], on the writer) and kept current by charging every insert
/// when it is made and releasing a delete only once its transaction has committed (an eviction's
/// bytes come back to the caller in [`Copied::freed`]), so `used` never falls below what is
/// stored, whatever rolls back; a periodic recount on the writer gives back what a rolled-back
/// insert charged.
pub struct Capture {
    /// Bytes in use.
    used: AtomicU64,
    /// `used` was counted from the tables since start.
    counted: AtomicBool,
    /// The most bytes a refused charge asked for; 0 when none was refused since [`check_budget`]
    /// last found room.
    refused: AtomicU64,
    /// The backfill worker runs (it was started) and its wake.
    worker: AtomicBool,
    wake: tokio::sync::Notify,
}

impl Default for Capture {
    fn default() -> Self {
        Self {
            used: AtomicU64::new(0),
            counted: AtomicBool::new(false),
            refused: AtomicU64::new(0),
            worker: AtomicBool::new(false),
            wake: tokio::sync::Notify::new(),
        }
    }
}

/// The JSON copy of a record (core.md §9 "full copies of its related log records, `response`
/// included"): the whole logged record (api.md §5) — the query-log API's record with the
/// record's `lookups` (each provider's verdict, reason and detail), its `versions` block, the
/// client's `edns` and its `response` (base64) — so provider verdicts and the versions that
/// decided survive the logs' retention.
pub fn record_json(r: &Rec) -> String {
    let mut v = serde_json::to_value(super::query::record_view(r)).unwrap_or_default();
    if let Some(o) = v.as_object_mut() {
        let parsed = |s: &Option<String>| {
            s.as_deref()
                .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
        };
        o.insert(
            "lookups".into(),
            parsed(&r.lookups_json).unwrap_or_else(|| serde_json::Value::Array(Vec::new())),
        );
        if let Ok(versions) = serde_json::from_str::<serde_json::Value>(&r.versions_json) {
            o.insert("versions".into(), versions);
        }
        if let Some(edns) = parsed(&r.edns_json) {
            o.insert("edns".into(), edns);
        }
        if let Some(resp) = r.response.as_ref() {
            use base64::Engine;
            o.insert(
                "response".into(),
                serde_json::Value::String(base64::engine::general_purpose::STANDARD.encode(resp)),
            );
        }
        if let Some(aid) = r.attempt_id.as_ref() {
            o.insert("attempt_id".into(), serde_json::Value::String(aid.clone()));
        }
        if let Some(pid) = r.publication_id {
            o.insert("publication_id".into(), serde_json::Value::from(pid));
        }
        if r.temp_allowed {
            o.insert("temp_allowed".into(), serde_json::Value::Bool(true));
        }
        if let Some(cap) = r.ttl_cap {
            o.insert("ttl_cap".into(), serde_json::Value::from(cap));
        }
    }
    serde_json::to_string(&v).unwrap_or_else(|_| "{}".into())
}

/// The alerts whose evidence one transaction changed: records copied or counted (core.md §9
/// Evidence), noted for their `alert` UI event once it commits ([`Alerts::evidence_changed`]).
/// Bounded by the alerts with an evidence rule (the alert table's caps, `alerts`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Touched(BTreeSet<i64>);

impl Touched {
    pub fn add(&mut self, alert_id: i64) {
        self.0.insert(alert_id);
    }

    /// Adds `other`'s alerts (a savepoint's, once it is released).
    pub fn extend(&mut self, other: Touched) {
        self.0.extend(other.0);
    }

    pub fn ids(&self) -> &BTreeSet<i64> {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// What one copy did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Copied {
    /// The record was new to the alert's evidence: counted, and copied when the budget had room
    /// (`copied`). False for a record already copied: nothing changed.
    pub counted: bool,
    pub copied: bool,
    /// The budget's change (charged less freed).
    pub bytes: i64,
    /// Bytes of older copies (and their answers) the copy evicted. The caller gives them back
    /// ([`Capture::release`]) once its transaction has committed: a rollback brings them back.
    pub freed: u64,
}

impl Capture {
    pub fn used(&self) -> u64 {
        self.used.load(Ordering::Relaxed)
    }

    /// Recounts the bytes in use from the tables. Run it on the writer (inside a write closure),
    /// so no insert or delete is in flight beside it and the count is exact.
    pub fn recount(&self, c: &Connection) -> rusqlite::Result<u64> {
        let n: i64 = c.query_row(
            "SELECT coalesce((SELECT sum(octet_length(record_json)) FROM alert_evidence), 0)
                  + coalesce((SELECT sum(octet_length(wire)) FROM alert_evidence_answers), 0)
                  + coalesce((SELECT sum(octet_length(record_json) + coalesce(octet_length(wire), 0)
                                        + coalesce(octet_length(decoded_json), 0)) FROM wire_examples), 0)
                  + coalesce((SELECT count(*) * ?1 FROM alert_evidence_counts WHERE kind IN ('client', 'name')), 0)",
            [COUNT_ROW_BYTES],
            |r| r.get(0),
        )?;
        let n = u64::try_from(n).unwrap_or(0);
        self.used.store(n, Ordering::Relaxed);
        self.counted.store(true, Ordering::SeqCst);
        Ok(n)
    }

    /// Makes `used` the stored bytes before anything is admitted: after start or an alert
    /// delete, it recounts (core.md §9: the budget holds what is already stored). Call it on the
    /// writer, inside the transaction that admits (every admission in this module does).
    pub fn ensure_counted(&self, c: &Connection) -> rusqlite::Result<()> {
        if !self.counted.load(Ordering::SeqCst) {
            self.recount(c)?;
        }
        Ok(())
    }

    /// Evidence was deleted outside this module (an alert deleted with its evidence): recount
    /// before the next admission.
    pub fn forget_count(&self) {
        self.counted.store(false, Ordering::SeqCst);
    }

    /// Charges `bytes` that a caller stores outside [`Capture::copy_in`] (the DNSSEC validator's
    /// DNSKEY and DS answers, the cross-check resolver's answers, `wire_mismatch` examples) to
    /// the shared budget, when it has room for them (core.md §9 `alerts.evidence_total_mib`).
    /// Returns false, charging nothing, when it hasn't: the caller then stores nothing. Call
    /// [`Capture::ensure_counted`] in the same transaction first, so the budget holds what is
    /// stored; [`Capture::release`] gives bytes back when a charged insert doesn't happen.
    pub fn charge(&self, bytes: u64, total_bytes: u64) -> bool {
        let fits = self
            .used
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |u| {
                let after = u.saturating_add(bytes);
                (after <= total_bytes).then_some(after)
            })
            .is_ok();
        if !fits {
            self.refused.fetch_max(bytes, Ordering::Relaxed);
        }
        fits
    }

    /// Gives back `bytes` of the budget (a charged insert that didn't happen, or a delete).
    pub fn release(&self, bytes: u64) {
        self.used
            .update(Ordering::Relaxed, Ordering::Relaxed, |u| u.saturating_sub(bytes));
    }

    /// Stores one copy of an answer in alert `alert_id`'s evidence (`alert_evidence_answers`,
    /// `source` `log`, `validator` or `crosscheck`), charged to the budget. True when the alert
    /// holds it afterwards; false when the budget had no room (nothing stored).
    pub fn add_answer_in(
        &self,
        tx: &Transaction<'_>,
        alert_id: i64,
        answer_id: &str,
        source: &str,
        wire: &[u8],
        total_bytes: u64,
    ) -> rusqlite::Result<bool> {
        self.ensure_counted(tx)?;
        let have = tx
            .prepare_cached(
                "SELECT 1 FROM alert_evidence_answers WHERE alert_id = ?1 AND answer_id = ?2 AND source = ?3",
            )?
            .exists(params![alert_id, answer_id, source])?;
        if have {
            return Ok(true);
        }
        let bytes = wire.len() as u64;
        if !self.charge(bytes, shared(total_bytes)) {
            return Ok(false);
        }
        let n = tx
            .prepare_cached(
                "INSERT OR IGNORE INTO alert_evidence_answers(alert_id, answer_id, source, wire)
                 SELECT ?1, ?2, ?3, ?4 WHERE EXISTS (SELECT 1 FROM alerts WHERE id = ?1)",
            )?
            .execute(params![alert_id, answer_id, source, wire])?;
        if n == 0 {
            self.release(bytes);
        }
        Ok(n > 0)
    }

    /// Charges `bytes` drawing first from transaction-local `credit` (bytes evicted earlier in
    /// the same uncommitted transaction) and only charging the remainder against the shared budget.
    fn charge_with_credit(&self, bytes: u64, total_bytes: u64, credit: &mut u64) -> bool {
        let from_credit = (*credit).min(bytes);
        let extra = bytes.saturating_sub(from_credit);
        if extra == 0 || self.charge(extra, total_bytes) {
            *credit = credit.saturating_sub(from_credit);
            true
        } else {
            false
        }
    }

    /// Counts `r` once for `kind` (`client` or `name`) of alert `alert_id`: an existing row goes
    /// up; a new key gets its own row while the alert has fewer than [`MAX_DISTINCT`] and the
    /// budget has room for the row (charged before it is inserted), else it goes into
    /// `<kind>_other` (core.md §9: counts go on whatever the budget).
    fn count_in(
        &self,
        tx: &Transaction<'_>,
        alert_id: i64,
        kind: &str,
        key: &str,
        total_bytes: u64,
        credit: &mut u64,
    ) -> rusqlite::Result<()> {
        let n = tx
            .prepare_cached(
                "UPDATE alert_evidence_counts SET count = count + 1 WHERE alert_id = ?1 AND kind = ?2 AND key = ?3",
            )?
            .execute(params![alert_id, kind, key])?;
        if n > 0 {
            return Ok(());
        }
        let distinct: i64 = tx
            .prepare_cached("SELECT count(*) FROM alert_evidence_counts WHERE alert_id = ?1 AND kind = ?2")?
            .query_row(params![alert_id, kind], |row| row.get(0))?;
        let own = distinct < MAX_DISTINCT && self.charge_with_credit(COUNT_ROW_BYTES, total_bytes, credit);
        let (k, key) = if own {
            (kind.to_string(), key.to_string())
        } else {
            (format!("{kind}_other"), String::new())
        };
        // The "other" rows (two per alert at most) are the overflow and aren't charged, so a full
        // budget never stops the counts.
        if let Err(e) = tx
            .prepare_cached(
                "INSERT INTO alert_evidence_counts(alert_id, kind, key, count) VALUES (?1, ?2, ?3, 1)
                 ON CONFLICT(alert_id, kind, key) DO UPDATE SET count = count + 1",
            )?
            .execute(params![alert_id, k, key])
        {
            if own {
                self.forget_count();
            }
            return Err(e);
        }
        Ok(())
    }

    /// Copies `r` into alert `alert_id`'s evidence inside `tx` (see the module docs): counts it
    /// once (a record already copied is neither copied nor counted again), then copies it, with
    /// its answer, when the budget has room for both, then keeps half the first and half the
    /// latest copies. `credit` holds the bytes evicted earlier in `tx`: the copy takes from them
    /// first and adds what it evicts, so evictions make room before the commit; the caller gives
    /// back what is left ([`Capture::release`]) after it.
    pub fn copy_in(
        &self,
        tx: &Transaction<'_>,
        alert_id: i64,
        r: &Rec,
        per_alert: u32,
        total_bytes: u64,
        credit: &mut u64,
    ) -> rusqlite::Result<Copied> {
        self.ensure_counted(tx)?;
        let mut out = Copied::default();
        let exists = tx
            .prepare_cached("SELECT 1 FROM alert_evidence WHERE alert_id = ?1 AND edge_id = ?2 AND boot = ?3 AND seq = ?4")?
            .exists(params![alert_id, r.edge, r.boot, r.seq])?;
        if exists {
            return Ok(out);
        }
        // An alert that keeps fewer has its first ones once it holds those.
        let first = FIRST_COPIES.min(i64::from(per_alert));
        let copies: i64 = tx
            .prepare_cached(
                "SELECT count(*) FROM (SELECT 1 FROM alert_evidence WHERE alert_id = ?1 LIMIT ?2)",
            )?
            .query_row(params![alert_id, first], |row| row.get(0))?;
        let total_bytes = if copies < first {
            total_bytes
        } else {
            shared(total_bytes)
        };
        let before = self.used();
        out.counted = true;
        // Counts go on whatever the budget (core.md §9).
        self.count_in(tx, alert_id, "client", &device_of(r), total_bytes, credit)?;
        self.count_in(tx, alert_id, "name", &r.qname, total_bytes, credit)?;
        // The copy and its answer, if the budget has room for both.
        let json = record_json(r);
        let answer = match (&r.answer_id, &r.answer_wire) {
            (Some(aid), Some(w)) => {
                let have = tx
                    .prepare_cached(
                        "SELECT 1 FROM alert_evidence_answers WHERE alert_id = ?1 AND answer_id = ?2 AND source = 'log'",
                    )?
                    .exists(params![alert_id, aid])?;
                (!have).then_some((aid, w))
            }
            _ => None,
        };
        let need = json.len() as u64 + answer.map_or(0, |(_, w)| w.len() as u64);
        if self.charge_with_credit(need, total_bytes, credit) {
            let insert_res: rusqlite::Result<()> = (|| {
                tx.prepare_cached(
                    "INSERT INTO alert_evidence(alert_id, edge_id, boot, seq, ts, record_json) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                )?
                .execute(params![alert_id, r.edge, r.boot, r.seq, r.ts, json])?;
                out.copied = true;
                if let Some((aid, w)) = answer {
                    tx.prepare_cached(
                        "INSERT INTO alert_evidence_answers(alert_id, answer_id, source, wire) VALUES (?1, ?2, 'log', ?3)",
                    )?
                    .execute(params![alert_id, aid, w])?;
                }
                tx.prepare_cached("UPDATE alert_evidence_rules SET copies = copies + 1 WHERE alert_id = ?1")?
                    .execute([alert_id])?;
                // Two at most, so an alert over a lowered limit shrinks with its matches too. Given
                // back by the caller after its commit (a rollback restores the copies).
                out.freed = evict_in(tx, alert_id, per_alert, 2)?.0;
                Ok(())
            })();
            if let Err(e) = insert_res {
                self.forget_count();
                return Err(e);
            }
        }
        let after = self.used();
        out.bytes = i64::try_from(after).unwrap_or(i64::MAX)
            - i64::try_from(before).unwrap_or(i64::MAX)
            - i64::try_from(out.freed).unwrap_or(i64::MAX);
        *credit = credit.saturating_add(out.freed);
        Ok(out)
    }

    /// Copies a one-shot snapshot of `records` into `alert_id`'s evidence inside `tx`, with no
    /// `alert_evidence_rules` row (for bounded post-hoc findings such as transition replay alerts,
    /// #153 §4). Evictions made by earlier records in `records` credit subsequent records in the
    /// same transaction; returns the net uncommitted freed bytes to pass to [`Capture::release`]
    /// after commit.
    pub fn snapshot_in(
        &self,
        tx: &Transaction<'_>,
        alert_id: i64,
        records: &[Rec],
        per_alert: u32,
        total_bytes: u64,
        touched: &mut Touched,
    ) -> rusqlite::Result<u64> {
        let mut credit = 0u64;
        for r in records {
            let c = match self.copy_in(tx, alert_id, r, per_alert, total_bytes, &mut credit) {
                Ok(c) => c,
                Err(e) => {
                    self.forget_count();
                    return Err(e);
                }
            };
            if c.counted {
                touched.add(alert_id);
            }
        }
        Ok(credit)
    }
}

/// Deletes up to `most` of the copies alert `alert_id` holds beyond `per_alert`: half the first and
/// half the latest stay, so the oldest of the latest half go. Then deletes the answers of those
/// that no kept copy references. Returns the bytes freed, to give back once `tx` has committed, and
/// whether more copies are over the limit.
fn evict_in(tx: &Transaction<'_>, alert_id: i64, per_alert: u32, most: i64) -> rusqlite::Result<(u64, bool)> {
    let count: i64 = tx
        .prepare_cached("SELECT count(*) FROM alert_evidence WHERE alert_id = ?1")?
        .query_row([alert_id], |row| row.get(0))?;
    let cap = i64::from(per_alert.max(2));
    let over = count - cap;
    if over <= 0 {
        return Ok((0, false));
    }
    let mut freed = 0i64;
    let mut answers: BTreeSet<String> = BTreeSet::new();
    let mut st = tx.prepare_cached(
        "DELETE FROM alert_evidence WHERE id IN (
             SELECT id FROM alert_evidence WHERE alert_id = ?1 ORDER BY ts, id LIMIT ?3 OFFSET ?2)
         RETURNING octet_length(record_json), json_extract(record_json, '$.answer_id')",
    )?;
    let mut rows = st.query(params![alert_id, cap / 2, over.min(most)])?;
    while let Some(row) = rows.next()? {
        freed += row.get::<_, i64>(0)?;
        answers.extend(row.get::<_, Option<String>>(1)?);
    }
    // One pass over the kept copies for all the answers, only until each is found.
    if !answers.is_empty() {
        let mut st = tx.prepare_cached(
            "SELECT json_extract(record_json, '$.answer_id') FROM alert_evidence WHERE alert_id = ?1",
        )?;
        let mut rows = st.query([alert_id])?;
        while !answers.is_empty()
            && let Some(row) = rows.next()?
        {
            if let Some(aid) = row.get::<_, Option<String>>(0)? {
                answers.remove(&aid);
            }
        }
    }
    let mut drop_answer = tx.prepare_cached(
        "DELETE FROM alert_evidence_answers WHERE alert_id = ?1 AND answer_id = ?2 AND source = 'log'
         RETURNING octet_length(wire)",
    )?;
    for aid in &answers {
        freed += drop_answer
            .query_row(params![alert_id, aid], |row| row.get::<_, i64>(0))
            .optional()?
            .unwrap_or(0);
    }
    Ok((u64::try_from(freed).unwrap_or(0), over > most))
}

/// A rule's backfill (`alert_evidence_rules.backfill_json`): per partition, oldest first, the
/// rowid copied through so far and the last rowid to copy (the partition's `analysis` progress
/// when the rule was made: later records are live capture's).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Backfill {
    pub todo: Vec<(String, i64, i64)>,
}

/// The backfill of a rule made now, in `c`'s transaction: every partition's `analysis` progress
/// (core.db `log_progress`), the newest [`MAX_BACKFILL_HOURS`] of them.
fn backfill_now(c: &Connection) -> rusqlite::Result<Backfill> {
    let mut st = c.prepare_cached(
        "SELECT hour, value FROM log_progress WHERE kind = 'analysis' AND value > 0 ORDER BY hour DESC LIMIT ?1",
    )?;
    let mut todo: Vec<(String, i64, i64)> = st
        .query_map([MAX_BACKFILL_HOURS], |r| {
            Ok((r.get::<_, String>(0)?, 0, r.get::<_, i64>(1)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    todo.reverse();
    Ok(Backfill { todo })
}

/// Stores alert `alert_id`'s rule with its backfill (see the module docs), in `c`'s
/// transaction, when the alert exists and has no rule yet; true when it made one.
pub(crate) fn insert_rule_in(
    c: &Connection,
    alert_id: i64,
    rule: &EvidenceRule,
    now: &str,
) -> rusqlite::Result<bool> {
    let have = c
        .prepare_cached("SELECT 1 FROM alert_evidence_rules WHERE alert_id = ?1")?
        .exists([alert_id])?;
    if have {
        return Ok(false);
    }
    let bf = backfill_now(c)?;
    let bf_json = (!bf.todo.is_empty()).then(|| serde_json::to_string(&bf).unwrap_or_default());
    let j = serde_json::to_string(rule).unwrap_or_else(|_| "{}".into());
    let n = c
        .prepare_cached(
            "INSERT OR IGNORE INTO alert_evidence_rules(alert_id, rule_json, created_at, domain, answers, has_ips, backfill_json)
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7 WHERE EXISTS (SELECT 1 FROM alerts WHERE id = ?1)",
        )?
        .execute(params![
            alert_id,
            j,
            now,
            rule.lookup_domain(),
            rule.answers,
            !rule.ips.is_empty(),
            bf_json
        ])?;
    Ok(n > 0)
}

/// Raises `spec` (a security alert) in `tx` and, when the alert has no evidence rule yet, stores
/// `rule` with its backfill in the same transaction, so a stop right after the commit still
/// copies the window's records (README §2 Restarts) and capture later in `tx` already sees the
/// rule. Returns the alert's id when it made the rule: after the commit, call
/// [`wake_backfills`].
pub fn raise_security_with_rule_in(
    alerts: &Alerts,
    tx: &Transaction<'_>,
    spec: &RaiseSpec,
    rule: &EvidenceRule,
    ch: &mut Changes,
) -> rusqlite::Result<Option<i64>> {
    let Some(a) = alerts.raise_in(tx, spec, ch)? else {
        return Ok(None);
    };
    Ok(insert_rule_in(tx, a.id, rule, &a.last_seen)?.then_some(a.id))
}

/// Starts evidence capture for alert `alert_id` (a security alert just raised, new or reopened
/// with no rule yet): stores the rule with its
/// backfill, then wakes the backfill worker (or, when none runs, backfills here). Idempotent;
/// a rule stored earlier only has its backfill resumed.
pub async fn start(state: &AppState, alert_id: i64, rule: EvidenceRule) -> anyhow::Result<()> {
    let clock = state.clock.clone();
    state
        .db
        .write(move |c| insert_rule_in(c, alert_id, &rule, &clock.now_ts()).map_err(anyhow::Error::from))
        .await?;
    if state.analysis.capture.worker.load(Ordering::SeqCst) {
        wake_backfills(state);
        return Ok(());
    }
    run_backfill(state, alert_id).await
}

/// Runs alert `alert_id`'s backfill to its end here (callers without the worker, and tests).
pub async fn run_backfill(state: &AppState, alert_id: i64) -> anyhow::Result<()> {
    // Bounded: each step finishes a window of one partition; a backfill names at most
    // MAX_BACKFILL_HOURS partitions of bounded size.
    while backfill_step(state, alert_id).await? == Step::More {}
    Ok(())
}

/// What one backfill step did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// There is more to copy.
    More,
    /// The backfill is done (or the rule is gone).
    Done,
}

/// One backfill step of alert `alert_id` (see the module docs): reads one window of the first
/// partition with work left, then copies and counts its matching records and advances the work
/// in one transaction, only while the work is still what this step read.
pub async fn backfill_step(state: &AppState, alert_id: i64) -> anyhow::Result<Step> {
    let row: Option<(String, Option<String>)> = state
        .db
        .read(move |c| {
            Ok::<_, anyhow::Error>(
                c.query_row(
                    "SELECT rule_json, backfill_json FROM alert_evidence_rules WHERE alert_id = ?1",
                    [alert_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?,
            )
        })
        .await?;
    let Some((rule_json, Some(read_json))) = row else {
        return Ok(Step::Done);
    };
    let rule: Option<EvidenceRule> = serde_json::from_str(&rule_json).ok();
    let mut bf: Backfill = serde_json::from_str(&read_json).unwrap_or_default();
    let mut recs: Vec<Rec> = Vec::new();
    match (rule, bf.todo.first().cloned()) {
        (Some(rule), Some((hour_key, done, last))) => {
            let store = state.logs.writer().store().clone();
            let r2 = rule.clone();
            let (found, next) = tokio::task::spawn_blocking(move || -> anyhow::Result<(Vec<Rec>, i64)> {
                let Some(hour) = super::partition::parse_hour_key(&hour_key) else {
                    return Ok((Vec::new(), last));
                };
                // A partition retention deleted holds nothing left to copy.
                let Some(p) = store.open(&hour, false)? else {
                    return Ok((Vec::new(), last));
                };
                if r2.needs_answers() {
                    // Names and addresses in answers aren't indexed: every record of the window
                    // is read and matched here.
                    let to = done.saturating_add(BACKFILL_STEP).min(last);
                    let recs = super::record::load(
                        &p,
                        "WHERE e.rowid > ?1 AND e.rowid <= ?2 ORDER BY e.rowid",
                        &[&done, &to],
                    )?;
                    Ok((recs.into_iter().filter(|r| r2.matches(r)).collect(), to))
                } else {
                    // The name filter first, then the page: every matching record is read.
                    let d = r2.lookup_domain();
                    let (name, like) = if d == "." {
                        // The root's two spellings.
                        (String::new(), d)
                    } else {
                        let under = d.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_");
                        (d, format!("%.{under}"))
                    };
                    let recs = super::record::load(
                        &p,
                        "WHERE e.rowid > ?1 AND e.rowid <= ?2 AND (e.qname = ?3 OR e.qname LIKE ?4 ESCAPE '\\')
                         ORDER BY e.rowid LIMIT ?5",
                        &[&done, &last, &name, &like, &BACKFILL_STEP],
                    )?;
                    let next = if crate::util::sat_i64(recs.len()) >= BACKFILL_STEP {
                        recs.last().map_or(last, |r| r.rowid)
                    } else {
                        last
                    };
                    Ok((recs.into_iter().filter(|r| r2.matches(r)).collect(), next))
                }
            })
            .await??;
            recs = found;
            if next >= last {
                bf.todo.remove(0);
            } else if let Some(first) = bf.todo.first_mut() {
                first.1 = next;
            }
        }
        // A rule that doesn't parse copies nothing; no work left: done.
        _ => bf.todo.clear(),
    }
    let new_json = (!bf.todo.is_empty()).then(|| serde_json::to_string(&bf).unwrap_or_default());
    let more = new_json.is_some();
    let settings = state.settings();
    let per_alert = settings.alerts.evidence_per_alert;
    let total = u64::from(settings.alerts.evidence_total_mib) * 1024 * 1024;
    let an = state.analysis.clone();
    let alerts = state.alerts.clone();
    let outcome = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            an.capture.ensure_counted(&tx)?;
            let cur: Option<Option<String>> = tx
                .query_row(
                    "SELECT backfill_json FROM alert_evidence_rules WHERE alert_id = ?1",
                    [alert_id],
                    |r| r.get(0),
                )
                .optional()?;
            if cur.flatten().as_deref() != Some(read_json.as_str()) {
                // Another step or a delete changed the work since it was read: copy
                // nothing (keeping what ensure_counted did); the next step reads it again.
                tx.commit()?;
                return Ok(Step::More);
            }
            let mut freed = 0u64;
            let mut touched = Touched::default();
            for r in &recs {
                let copied = an
                    .capture
                    .copy_in(&tx, alert_id, r, per_alert, total, &mut freed)?;
                if copied.counted {
                    touched.add(alert_id);
                }
            }
            tx.execute(
                "UPDATE alert_evidence_rules SET backfill_json = ?2 WHERE alert_id = ?1",
                params![alert_id, new_json],
            )?;
            tx.commit()?;
            // What the copies evicted goes back to the budget only now it is gone for good.
            an.capture.release(freed);
            alerts.evidence_changed(c, &touched);
            Ok::<_, anyhow::Error>(if more { Step::More } else { Step::Done })
        })
        .await?;
    Ok(outcome)
}

/// Deletes up to `TRIM_STEP` of the copies alert `alert_id` holds beyond the limit set now, in one
/// transaction; true when more are left.
async fn trim_step(state: &AppState, alert_id: i64) -> anyhow::Result<bool> {
    let per_alert = state.settings().alerts.evidence_per_alert;
    let an = state.analysis.clone();
    let alerts = state.alerts.clone();
    state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let (freed, more) = evict_in(&tx, alert_id, per_alert, TRIM_STEP)?;
            tx.commit()?;
            if freed > 0 {
                an.capture.release(freed);
                let mut touched = Touched::default();
                touched.add(alert_id);
                alerts.evidence_changed(c, &touched);
            }
            Ok::<_, anyhow::Error>(more)
        })
        .await
}

/// One step for each alert in `over`, those that hold more copies than the limit; the ones done
/// leave it. They are listed again only when the limit is below `checked`, the one they were last
/// listed for.
async fn trim_round(state: &AppState, checked: &mut u32, over: &mut Vec<i64>) {
    let per_alert = state.settings().alerts.evidence_per_alert;
    if per_alert < *checked {
        let listed = state
            .db
            .read(move |c| {
                let mut s =
                    c.prepare("SELECT alert_id FROM alert_evidence GROUP BY alert_id HAVING count(*) > ?1")?;
                let v = s
                    .query_map([per_alert], |r| r.get::<_, i64>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok::<_, anyhow::Error>(v)
            })
            .await;
        match listed {
            Ok(v) => *over = v,
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "cannot list the alerts over the evidence limit");
            }
        }
    }
    *checked = per_alert;
    for id in std::mem::take(over) {
        if state.shutdown.is_cancelled() {
            return;
        }
        match trim_step(state, id).await {
            Ok(true) => over.push(id),
            Ok(false) => {}
            // Left as it is until the worker's next look.
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), alert = id, "cannot trim an alert's evidence");
            }
        }
    }
}

/// Drops the first partition of alert `alert_id`'s backfill (a step failing there again and
/// again: README §2, a bad item never stalls the receiver).
async fn skip_backfill_partition(state: &AppState, alert_id: i64) -> anyhow::Result<()> {
    state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let cur: Option<String> = tx
                .query_row(
                    "SELECT backfill_json FROM alert_evidence_rules WHERE alert_id = ?1",
                    [alert_id],
                    |r| r.get(0),
                )
                .optional()?
                .flatten();
            if let Some(j) = cur {
                let mut bf: Backfill = serde_json::from_str(&j).unwrap_or_default();
                if !bf.todo.is_empty() {
                    bf.todo.remove(0);
                }
                let new_json = (!bf.todo.is_empty()).then(|| serde_json::to_string(&bf).unwrap_or_default());
                tx.execute(
                    "UPDATE alert_evidence_rules SET backfill_json = ?2 WHERE alert_id = ?1",
                    params![alert_id, new_json],
                )?;
            }
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
}

/// Wakes the backfill worker (after a commit that made rules with [`raise_security_with_rule_in`]).
pub fn wake_backfills(state: &AppState) {
    state.analysis.capture.wake.notify_one();
}

/// Starts the backfill worker once (later calls only wake it): it recounts the budget before
/// anything is admitted, then works through every rule with a backfill left, one step of each
/// in turn (so one large backfill doesn't hold up the others), each step a light-lane job, and
/// resumes what a restart interrupted. In between it trims the alerts over a lowered limit
/// (`trim_round`). It also hooks alert deletes, so the budget is recounted after one.
pub fn start_backfills(state: &SharedState) {
    let cap = &state.analysis.capture;
    if cap.worker.swap(true, Ordering::SeqCst) {
        cap.wake.notify_one();
        return;
    }
    hook_deletes(state);
    let st = state.clone();
    tokio::spawn(async move {
        let an = st.analysis.clone();
        if let Err(e) = st
            .db
            .write(move |c| Ok::<_, anyhow::Error>(an.capture.ensure_counted(c)?))
            .await
        {
            tracing::warn!(error = %format!("{e:#}"), "cannot count the evidence budget");
        }
        let mut failures: HashMap<i64, u32> = HashMap::new();
        let mut config = st.config.subscribe();
        // At start every alert is looked at: the limit may have been lowered before a restart.
        let mut checked = u32::MAX;
        let mut over: Vec<i64> = Vec::new();
        // A round is one step for each of up to 256 alerts and goes on after the last one's, so that
        // a new alert needn't wait until many older ones have everything.
        let mut after = 0i64;
        loop {
            trim_round(&st, &mut checked, &mut over).await;
            let ids: Vec<i64> = match st
                .db
                .read(move |c| {
                    let mut s = c.prepare(
                        "SELECT alert_id FROM alert_evidence_rules WHERE backfill_json IS NOT NULL
                         ORDER BY alert_id <= ?1, alert_id LIMIT 256",
                    )?;
                    let v = s
                        .query_map([after], |r| r.get::<_, i64>(0))?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                    Ok::<_, anyhow::Error>(v)
                })
                .await
            {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(error = %format!("{e:#}"), "cannot list evidence backfills");
                    Vec::new()
                }
            };
            if ids.is_empty() && over.is_empty() {
                failures.clear();
                tokio::select! {
                    _ = st.shutdown.cancelled() => return,
                    _ = st.analysis.capture.wake.notified() => {}
                    changed = config.changed() => if changed.is_err() { return },
                    // Looks at every alert again: a batch that began before the limit was lowered may
                    // have added copies since, and a step may have failed.
                    _ = tokio::time::sleep(std::time::Duration::from_secs(300)) => checked = u32::MAX,
                }
                continue;
            }
            for id in ids {
                if st.shutdown.is_cancelled() {
                    return;
                }
                let st2 = st.clone();
                let job = st.scheduler.light.spawn(Some("evidence_backfill"), async move {
                    backfill_step(&st2, id).await
                });
                let Some(job) = job else {
                    // The light lane is at its admission cap: try again shortly.
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    break;
                };
                after = id;
                let failed = match job.await {
                    Ok(Ok(_)) => {
                        failures.remove(&id);
                        None
                    }
                    Ok(Err(e)) => Some(format!("{e:#}")),
                    // A step that panics counts as a failure too: retried at once without a
                    // limit, it would spin on one CPU core (README §2: a bad item never stalls
                    // the receiver).
                    Err(e) => Some(format!("the step's task ended: {e}")),
                };
                if let Some(e) = failed {
                    let n = failures.entry(id).or_insert(0);
                    *n += 1;
                    tracing::warn!(error = %e, alert = id, attempt = *n, "evidence backfill step failed");
                    if *n >= 3 {
                        failures.remove(&id);
                        if let Err(e) = skip_backfill_partition(&st, id).await {
                            tracing::warn!(error = %format!("{e:#}"), alert = id, "cannot skip a failing evidence backfill partition");
                        }
                    }
                }
            }
        }
    });
}

/// Hooks alert deletes (both UI endpoints go through [`Alerts::delete`], which deletes the
/// alert's evidence and rule in its own transaction), so the budget is recounted before the next
/// admission.
fn hook_deletes(state: &AppState) {
    let an = state.analysis.clone();
    state
        .alerts
        .on_evidence_deleted(Arc::new(move || an.capture.forget_count()));
}

/// The suffixes of log-text `name` at label boundaries, the name first (lowercase): `.` for the
/// root itself, which no other name lists.
fn suffixes(name: &str) -> Vec<String> {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() {
        return vec![".".into()];
    }
    let mut out = Vec::new();
    let mut s = name.as_str();
    loop {
        if !s.is_empty() {
            out.push(s.to_string());
        }
        match s.find('.') {
            Some(i) => s = &s[i + 1..],
            None => break,
        }
    }
    out
}

/// The evidence rules one analysis transaction captures with (core.md §9 Evidence), read once
/// and used for each of its records ([`Capturing::record`]), so a record's capture can run on its
/// own (a savepoint per record) without reading the rules again.
pub struct Capturing {
    any: bool,
    answer_rules: bool,
    ip_rules: Vec<(i64, EvidenceRule)>,
}

impl Capturing {
    /// Reads what `tx`'s capture needs (after a recount of the budget when one is due).
    pub fn prepare(cap: &Capture, tx: &Transaction<'_>) -> rusqlite::Result<Capturing> {
        let any: bool = tx
            .prepare_cached("SELECT EXISTS (SELECT 1 FROM alert_evidence_rules)")?
            .query_row([], |r| r.get(0))?;
        if !any {
            return Ok(Capturing {
                any,
                answer_rules: false,
                ip_rules: Vec::new(),
            });
        }
        cap.ensure_counted(tx)?;
        let answer_rules: bool = tx
            .prepare_cached("SELECT EXISTS (SELECT 1 FROM alert_evidence_rules WHERE answers <> 0)")?
            .query_row([], |r| r.get(0))?;
        let ip_rules: Vec<(i64, EvidenceRule)> = {
            let mut st = tx.prepare_cached(
                "SELECT alert_id, rule_json FROM alert_evidence_rules WHERE has_ips <> 0 LIMIT 100000",
            )?;
            st.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?
                .into_iter()
                .filter_map(|(id, j)| serde_json::from_str::<EvidenceRule>(&j).ok().map(|r| (id, r)))
                .collect()
        };
        Ok(Capturing {
            any,
            answer_rules,
            ip_rules,
        })
    }

    /// Copies record `r` into the alerts whose rule it matches, inside `tx`, adding to `touched`
    /// each alert whose evidence it changed. `freed` is [`Capture::copy_in`]'s credit: the caller
    /// gives back what is left after its commit. Returns the copies made.
    #[expect(
        clippy::too_many_arguments,
        reason = "one record's capture and the transaction's budget, credit and changes"
    )]
    pub fn record(
        &self,
        cap: &Capture,
        tx: &Transaction<'_>,
        r: &Rec,
        per_alert: u32,
        total_bytes: u64,
        freed: &mut u64,
        touched: &mut Touched,
    ) -> rusqlite::Result<usize> {
        // Domain rules are read by index for each record, so a rule made in `tx` after
        // [`Capturing::prepare`] still takes part. (The analysis prepares once its batch's
        // effects, and so its raises, are in, core.md §9; address rules come from retro-match,
        // never from inside an analysis transaction.)
        if !self.any
            && !tx
                .prepare_cached("SELECT EXISTS (SELECT 1 FROM alert_evidence_rules)")?
                .query_row([], |r| r.get::<_, bool>(0))?
        {
            return Ok(0);
        }
        cap.ensure_counted(tx)?;
        let parse = |id: i64, j: String| serde_json::from_str::<EvidenceRule>(&j).ok().map(|r| (id, r));
        let mut by_domain =
            tx.prepare_cached("SELECT alert_id, rule_json FROM alert_evidence_rules WHERE domain = ?1")?;
        let mut cands: BTreeMap<i64, EvidenceRule> = BTreeMap::new();
        for s in suffixes(&r.qname) {
            for row in by_domain.query_map([&s], |x| Ok((x.get::<_, i64>(0)?, x.get::<_, String>(1)?)))? {
                let (id, j) = row?;
                if let Some((id, rule)) = parse(id, j) {
                    cands.insert(id, rule);
                }
            }
        }
        let av = (self.answer_rules || !self.ip_rules.is_empty()).then(|| r.answer_values());
        if let Some(av) = &av {
            if self.answer_rules {
                for v in av.cname.iter().chain(av.targets.iter()) {
                    for s in suffixes(&v.text()) {
                        for row in by_domain
                            .query_map([&s], |x| Ok((x.get::<_, i64>(0)?, x.get::<_, String>(1)?)))?
                        {
                            let (id, j) = row?;
                            if let Some((id, rule)) = parse(id, j)
                                && rule.answers
                            {
                                cands.insert(id, rule);
                            }
                        }
                    }
                }
            }
            for (id, rule) in &self.ip_rules {
                cands.entry(*id).or_insert_with(|| rule.clone());
            }
        }
        let mut n = 0usize;
        for (id, rule) in cands {
            let hit = rule.filters(r)
                && (under(&r.qname, &rule.domain)
                    || av
                        .as_ref()
                        .is_some_and(|av| rule.needs_answers() && rule.matches_answer(av)));
            if hit {
                let c = cap.copy_in(tx, id, r, per_alert, total_bytes, freed)?;
                n += usize::from(c.copied);
                if c.counted {
                    touched.add(id);
                }
            }
        }
        Ok(n)
    }
}

/// Copies each of `recs` into the evidence of every alert whose rule it matches, in `tx` (live
/// capture: the analysis does it in each batch's transaction, before the batch's `analysis`
/// progress moves). Rules are read by index inside `tx`, so a rule made earlier in `tx` takes
/// part and a deleted alert's never does; each record is copied and counted at most once per
/// alert. Adds each alert whose evidence changed to `touched` (the caller notes them after its
/// commit, [`Alerts::evidence_changed`]). Returns (copies made, bytes their evictions freed and no
/// later copy took: the caller gives them back after its commit, [`Capture::release`]).
pub fn capture_in(
    cap: &Capture,
    tx: &Transaction<'_>,
    recs: &[&Rec],
    per_alert: u32,
    total_bytes: u64,
    touched: &mut Touched,
) -> rusqlite::Result<(usize, u64)> {
    if recs.is_empty() {
        return Ok((0, 0));
    }
    let ctx = Capturing::prepare(cap, tx)?;
    let (mut n, mut freed) = (0usize, 0u64);
    for r in recs {
        n += ctx.record(cap, tx, r, per_alert, total_bytes, &mut freed, touched)?;
    }
    Ok((n, freed))
}

/// The bytes in use from which `alert_evidence_full` is raised: 80 % of `total`.
pub fn raised_at(total: u64) -> u64 {
    total.saturating_mul(4).div_ceil(5)
}

/// Raises or resolves `alert_evidence_full` from the bytes in use, recounted on the writer so the
/// count is exact: a warning from [`raised_at`] on, critical once a charge was refused. A refused
/// charge leaves the use below the limit, and smaller ones may still fit after it, so critical
/// lasts until the use is below [`raised_at`] and the largest refused charge would fit. An open
/// critical alert says the same after a restart, which forgets the refusals.
pub async fn check_budget(state: &AppState, alerts: &Alerts) -> anyhow::Result<u64> {
    hook_deletes(state);
    let an = state.analysis.clone();
    let total = u64::from(state.settings().alerts.evidence_total_mib) * 1024 * 1024;
    let (used, refused) = state
        .db
        .write(move |c| {
            an.capture.ensure_counted(c)?;
            let used = an.capture.recount(c)?;
            // Charges are made on the writer too, so none is refused in between.
            let refused = an.capture.refused.load(Ordering::Relaxed);
            let room = used < raised_at(total) && used.saturating_add(refused) <= shared(total);
            if room {
                an.capture.refused.store(0, Ordering::Relaxed);
            }
            Ok::<_, anyhow::Error>((used, refused > 0 && !room))
        })
        .await?;
    let key = "alert_evidence_full";
    if refused || used >= raised_at(total) {
        let open = alerts
            .get_by_key(key)
            .await?
            .filter(|a| a.state == crate::alerts::AlertState::Open);
        let full =
            refused || used >= total || open.as_ref().is_some_and(|a| a.severity == Severity::Critical);
        let spec = RaiseSpec::new(
            key,
            if full {
                Severity::Critical
            } else {
                Severity::Warning
            },
            key,
            if full {
                "Alert evidence is full: some new records aren't copied".to_string()
            } else {
                "Alert evidence is over 80 % of alerts.evidence_total_mib".to_string()
            },
            serde_json::json!({"used_bytes": used, "total_bytes": total}),
        );
        if open.is_none_or(|a| a.severity != spec.severity) {
            alerts.raise(spec).await?;
        }
    } else {
        alerts
            .resolve(key, Some(serde_json::json!({"used_bytes": used})))
            .await?;
    }
    Ok(used)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_under_a_domain() {
        assert!(under("example.com", "example.com"));
        assert!(under("a.b.Example.com", "example.com"));
        assert!(!under("badexample.com", "example.com"));
        assert!(!under("example.com.evil", "example.com"));
        assert!(!under("x", ""));
        assert!(!under("", ""));
        // The root: both its spellings, and no other name.
        assert!(under("", "."));
        assert!(under(".", "."));
        assert!(!under("example.com", "."));
        assert!(!under("", "example.com"));
        assert_eq!(suffixes("."), vec!["."]);
        assert_eq!(suffixes(""), vec!["."]);
    }

    #[test]
    fn rules_match_device_profile_and_decision() {
        let r = Rec {
            qname: "ads.example.com".into(),
            client_ip: "192.0.2.7".into(),
            profile: Some("kids".into()),
            decision: "block".into(),
            ..Default::default()
        };
        let mut rule = EvidenceRule {
            domain: "example.com".into(),
            device: Some("192.0.2.7".into()),
            ..Default::default()
        };
        assert!(rule.matches(&r), "a device without a name is its address");
        rule.profiles = vec!["adults".into()];
        assert!(!rule.matches(&r));
        rule.profiles.clear();
        rule.decisions = vec!["allow".into()];
        assert!(!rule.matches(&r));
    }

    #[test]
    fn answer_rules_match_names_and_addresses_in_the_answer() {
        let r = Rec {
            qname: "front.example".into(),
            decision: "allow".into(),
            cname: vec!["cdn.bad.example".into()],
            answers: vec!["192.0.2.77".into()],
            ..Default::default()
        };
        let mut rule = EvidenceRule {
            domain: "bad.example".into(),
            ..Default::default()
        };
        assert!(!rule.matches(&r), "the query name alone isn't under bad.example");
        rule.answers = true;
        assert!(rule.matches(&r));
        let by_ip = EvidenceRule {
            domain: "other.example".into(),
            ips: vec!["::ffff:192.0.2.77".into()],
            ..Default::default()
        };
        assert!(by_ip.matches(&r), "addresses compare in canonical form");
        assert_eq!(
            suffixes("A.b.Example."),
            vec!["a.b.example", "b.example", "example"]
        );
    }

    #[test]
    fn snapshot_in_credits_evictions_for_subsequent_records_in_same_tx() {
        // Room for the alert's two copies and one more, before the last tenth and only with it: that is
        // for first copies, which an alert that keeps two has by then.
        assert_eq!(kept_of_four(|need| (need * 10).div_ceil(9)), [1, 4]);
        assert_eq!(kept_of_four(|need| need), [1, 2]);
    }

    /// Which of four records an alert that keeps two copies has, with the budget `budget` makes of the
    /// room two count rows and three copies need.
    fn kept_of_four(budget: impl Fn(u64) -> u64) -> Vec<i64> {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        crate::db::schema::create(&mut conn, &crate::db::schema::CORE).unwrap();
        conn.execute(
            "INSERT INTO alerts(type, severity, kind, dedupe_key, title, details_json, first_seen, last_seen, count, state)
             VALUES ('operational', 'warning', 'transition_false_block', 'k', 't', '{}', '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z', 1, 'open')",
            [],
        )
        .unwrap();
        let alert_id = conn.last_insert_rowid();
        let recs: Vec<Rec> = (1..=4)
            .map(|seq| Rec {
                edge: "e1".into(),
                boot: "b1".into(),
                seq,
                ts: format!("2026-12-02T00:00:0{seq}.000000Z"),
                qname: "same.example".into(),
                qtype: "A".into(),
                rcode: "NXDOMAIN".into(),
                decision: "block".into(),
                client_ip: "192.0.2.1".into(),
                ..Default::default()
            })
            .collect();
        let copy_len = record_json(&recs[0]).len() as u64;
        let budget = budget(2 * COUNT_ROW_BYTES + 3 * copy_len);
        let cap = Capture::default();
        let mut touched = Touched::default();
        let freed = {
            let tx = conn.transaction().unwrap();
            let freed = cap
                .snapshot_in(&tx, alert_id, &recs, 2, budget, &mut touched)
                .unwrap();
            tx.commit().unwrap();
            freed
        };
        cap.release(freed);

        let kept: Vec<i64> = {
            let mut st = conn
                .prepare("SELECT seq FROM alert_evidence WHERE alert_id = ?1 ORDER BY seq")
                .unwrap();
            st.query_map([alert_id], |r| r.get(0))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap()
        };
        let used_before_recount = cap.used();
        let exact = cap.recount(&conn).unwrap();
        assert_eq!(used_before_recount, exact);
        kept
    }
}
