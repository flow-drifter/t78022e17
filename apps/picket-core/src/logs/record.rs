//! A stored `q` record as the analysis and the query-log API read it back from its partition
//! (storage.md §3 `events`, api.md §5), and the values replay checks in it (core.md §6).
//!
//! Partitions are read by the columns they have ([`select_sql_from`]): a column an older
//! partition lacks reads as its default.

use std::collections::HashSet;
use std::net::IpAddr;
use std::time::{Instant, SystemTime};

use hickory_net::proto::dnssec::rdata::DNSSECRData;
use hickory_net::proto::op::Message;
use hickory_net::proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_net::proto::rr::{RData, Record};
use jiff::Timestamp;
use picket_api::logs::{Decision, MatchKind, Reason, Stage};
use picket_wire::AddrSource;
use picket_wire::types::{ede_code, edns_code, rtype};
use rusqlite::Connection;
use serde::Serialize;

use super::partition::Partition;
use super::replay::Value;

/// One stored query record.
#[derive(Clone, Debug, Default)]
pub struct Rec {
    pub rowid: i64,
    pub edge: String,
    pub boot: String,
    pub seq: i64,
    pub ts: String,
    pub versions_json: String,
    pub versions_blake3: String,
    pub listener: String,
    pub proto: String,
    pub client_ip: String,
    pub device: Option<String>,
    pub profile: Option<String>,
    pub qname: String,
    pub qtype: String,
    pub rcode: String,
    pub decision: String,
    pub reason: Option<Reason>,
    pub answers: Vec<String>,
    pub targets: Vec<String>,
    pub cname: Vec<String>,
    pub truncated: bool,
    pub response: Option<Vec<u8>>,
    pub tc: bool,
    pub answer_id: Option<String>,
    pub received_at: Option<String>,
    pub age_s: Option<i64>,
    pub answer_missing: bool,
    pub client_do: bool,
    pub lookups_json: Option<String>,
    pub cold_unchecked: Vec<String>,
    pub upstream_json: Option<String>,
    pub fw_json: Option<String>,
    pub timings_json: Option<String>,
    pub edns_json: Option<String>,
    pub wire_check: Option<String>,
    pub trial_check: Option<String>,
    pub cold_check: Option<String>,
    /// How the edge chose `profile` (UI need A-4); `None` when not recorded.
    pub selected: Option<String>,
    /// The activation attempt whose published snapshot served this query (#153 §4).
    pub attempt_id: Option<String>,
    /// The boot-monotonic snapshot publication id (#153 §4).
    pub publication_id: Option<i64>,
    /// True when a response-stage temporary allow decided an item of this query (#153 §4).
    pub temp_allowed: bool,
    /// The cap on the reply's TTLs from the temporary allow the answer passed on (`None` too in
    /// partitions before log schema 13).
    pub ttl_cap: Option<u32>,
    /// An edge's evidence (#729; `None` in partitions before log schema 8).
    pub mac: Option<String>,
    pub network: Option<String>,
    pub assignment: Option<String>,
    pub refusal: Option<String>,
    pub device_key: Option<String>,
    pub link: Option<u32>,
    /// True when the edge captured this record solely for an active trial under restricted logging.
    pub trial_only: bool,
    /// Trial bundles the edge matched on this query.
    pub trials: Vec<picket_api::logs::TrialMatch>,
    /// The referenced answer's wire, when the partition holds it.
    pub answer_wire: Option<Vec<u8>>,
    /// True when the partition row holds an edge request trace (`trace_json`).
    pub has_trace: bool,
}

/// The `events` columns read, with the default for a partition that lacks one.
const COLUMNS: &[(&str, &str)] = &[
    ("edge_id", "''"),
    ("boot", "''"),
    ("seq", "0"),
    ("ts", "''"),
    ("listener", "''"),
    ("proto", "''"),
    ("client_ip", "''"),
    ("device", "NULL"),
    ("profile", "NULL"),
    ("qname", "''"),
    ("qtype", "''"),
    ("rcode", "''"),
    ("decision", "''"),
    ("reason_json", "NULL"),
    ("step", "NULL"),
    ("bundle", "NULL"),
    ("rule_key", "NULL"),
    ("match_kind", "NULL"),
    ("stage", "NULL"),
    ("block_id", "NULL"),
    ("answers_json", "'[]'"),
    ("targets_json", "'[]'"),
    ("cname_json", "'[]'"),
    ("truncated", "0"),
    ("response", "NULL"),
    ("tc", "0"),
    ("answer_id", "NULL"),
    ("received_at", "NULL"),
    ("age_s", "NULL"),
    ("answer_missing", "0"),
    ("client_do", "0"),
    ("lookups_json", "NULL"),
    ("cold_unchecked_json", "NULL"),
    ("upstream_json", "NULL"),
    ("fw_json", "NULL"),
    ("timings_json", "NULL"),
    ("edns_json", "NULL"),
    ("wire_check", "NULL"),
    ("trial_check", "NULL"),
    ("cold_check", "NULL"),
    ("selected", "NULL"),
    ("attempt_id", "NULL"),
    ("publication_id", "NULL"),
    ("temp_allowed", "0"),
    ("mac", "NULL"),
    ("network", "NULL"),
    ("assignment", "NULL"),
    ("refusal", "NULL"),
    ("device_key", "NULL"),
    ("link", "NULL"),
    ("trial_only", "0"),
    ("trials_json", "NULL"),
    ("ttl_cap", "NULL"),
];

/// The SELECT that reads records from `events e` (with its version set and answer); append a
/// `WHERE`/`ORDER BY` clause.
pub fn select_sql(p: &Partition) -> String {
    select_sql_from(p, "events")
}

/// SQL predicate for whether a log partition row retained a request trace (`trace_json`).
pub(crate) fn trace_present_sql(p: &Partition, table: &str) -> &'static str {
    if p.has_column(table, "trace_json") {
        "(e.trace_json IS NOT NULL AND e.trace_json != '')"
    } else {
        "0"
    }
}

/// [`select_sql`] over `table`: `events`, or the transition replay's
/// [`super::partition::TRANSITION_ONLY`], whose rows carry their answer's wire inline (and fall
/// back to the partition's `answers` when a batch didn't carry it). Every caller but the replay
/// reads `events`, so a record the query log doesn't keep is never seen elsewhere.
pub fn select_sql_from(p: &Partition, table: &str) -> String {
    let cols: Vec<String> = COLUMNS
        .iter()
        .map(|(c, d)| {
            if p.has_column(table, c) {
                format!("e.\"{c}\"")
            } else {
                format!("{d} AS \"{c}\"")
            }
        })
        .collect();
    let vs = if p.has_table("version_sets") && p.has_column(table, "version_set") {
        "LEFT JOIN version_sets v ON v.id = e.version_set"
    } else {
        "LEFT JOIN (SELECT NULL AS id, NULL AS versions_json, NULL AS blake3) v ON 0"
    };
    let ans = if p.has_table("answers") && p.has_column(table, "answer_id") {
        "LEFT JOIN answers a ON a.id = e.answer_id"
    } else {
        "LEFT JOIN (SELECT NULL AS id, NULL AS wire) a ON 0"
    };
    let wire = if p.has_column(table, "answer_wire") {
        "coalesce(e.answer_wire, a.wire)"
    } else {
        "a.wire"
    };
    let has_trace = trace_present_sql(p, table);
    format!(
        "SELECT e.rowid, {}, v.versions_json, v.blake3, {wire}, {has_trace} FROM \"{table}\" e {vs} {ans}",
        cols.join(", ")
    )
}

fn json_list(s: Option<String>) -> Vec<String> {
    s.and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
        .unwrap_or_default()
}

/// Reads one row selected by [`select_sql`].
pub fn from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Rec> {
    let reason_json: Option<String> = r.get(14)?;
    let mut reason: Option<Reason> = reason_json.and_then(|s| serde_json::from_str(&s).ok());
    if reason.is_none() {
        // A partition without `reason_json`: the reason from its columns.
        let step: Option<i64> = r.get(15)?;
        if let Some(step) = step {
            let kind: Option<String> = r.get(18)?;
            let stage: Option<String> = r.get(19)?;
            reason = Some(Reason {
                step: u8::try_from(step).unwrap_or(0),
                bundle: r.get(16)?,
                key: r.get(17)?,
                kind: kind
                    .and_then(|k| serde_json::from_value(serde_json::Value::String(k)).ok())
                    .unwrap_or(MatchKind::Exact),
                stage: stage
                    .and_then(|k| serde_json::from_value(serde_json::Value::String(k)).ok())
                    .unwrap_or(Stage::Query),
                block_id: r.get(20)?,
                ..Default::default()
            });
        }
    }
    Ok(Rec {
        rowid: r.get(0)?,
        edge: r.get(1)?,
        boot: r.get(2)?,
        seq: r.get(3)?,
        ts: r.get(4)?,
        listener: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
        proto: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
        client_ip: r.get::<_, Option<String>>(7)?.unwrap_or_default(),
        device: r.get(8)?,
        profile: r.get(9)?,
        qname: r.get::<_, Option<String>>(10)?.unwrap_or_default(),
        qtype: r.get::<_, Option<String>>(11)?.unwrap_or_default(),
        rcode: r.get::<_, Option<String>>(12)?.unwrap_or_default(),
        decision: r.get::<_, Option<String>>(13)?.unwrap_or_default(),
        reason,
        answers: json_list(r.get(21)?),
        targets: json_list(r.get(22)?),
        cname: json_list(r.get(23)?),
        truncated: r.get::<_, Option<i64>>(24)?.unwrap_or(0) != 0,
        response: r.get(25)?,
        tc: r.get::<_, Option<i64>>(26)?.unwrap_or(0) != 0,
        answer_id: r.get(27)?,
        received_at: r.get(28)?,
        age_s: r.get(29)?,
        answer_missing: r.get::<_, Option<i64>>(30)?.unwrap_or(0) != 0,
        client_do: r.get::<_, Option<i64>>(31)?.unwrap_or(0) != 0,
        lookups_json: r.get(32)?,
        cold_unchecked: json_list(r.get(33)?),
        upstream_json: r.get(34)?,
        fw_json: r.get(35)?,
        timings_json: r.get(36)?,
        edns_json: r.get(37)?,
        wire_check: r.get(38)?,
        trial_check: r.get(39)?,
        cold_check: r.get(40)?,
        selected: r.get(41)?,
        attempt_id: r.get(42)?,
        publication_id: r.get(43)?,
        temp_allowed: r.get::<_, Option<i64>>(44)?.unwrap_or(0) != 0,
        mac: r.get(45)?,
        network: r.get(46)?,
        assignment: r.get(47)?,
        refusal: r.get(48)?,
        device_key: r.get(49)?,
        link: r
            .get::<_, Option<i64>>(50)?
            .and_then(|v| u32::try_from(v).ok())
            .filter(|&l| l != 0),
        trial_only: r.get::<_, Option<i64>>(51)?.unwrap_or(0) != 0,
        trials: r
            .get::<_, Option<String>>(52)?
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default(),
        ttl_cap: r.get(53)?,
        versions_json: r.get::<_, Option<String>>(54)?.unwrap_or_default(),
        versions_blake3: r.get::<_, Option<String>>(55)?.unwrap_or_default(),
        answer_wire: r.get(56)?,
        has_trace: r.get::<_, Option<i64>>(57)?.unwrap_or(0) != 0,
    })
}

/// Reads records with `clause` (`WHERE … ORDER BY … LIMIT …`, parameters `params`).
pub fn load(p: &Partition, clause: &str, params: &[&dyn rusqlite::ToSql]) -> rusqlite::Result<Vec<Rec>> {
    load_conn(&p.conn, &select_sql(p), clause, params)
}

/// [`load`] from `table` ([`select_sql_from`]); empty when the partition lacks it.
pub fn load_from(
    p: &Partition,
    table: &str,
    clause: &str,
    params: &[&dyn rusqlite::ToSql],
) -> rusqlite::Result<Vec<Rec>> {
    if !p.has_table(table) {
        return Ok(Vec::new());
    }
    load_conn(&p.conn, &select_sql_from(p, table), clause, params)
}

/// [`load`] with a prepared SELECT on another connection (the read side).
pub fn load_conn(
    c: &Connection,
    select: &str,
    clause: &str,
    params: &[&dyn rusqlite::ToSql],
) -> rusqlite::Result<Vec<Rec>> {
    let mut st = c.prepare_cached(&format!("{select} {clause}"))?;
    let rows = st.query_map(params, from_row)?;
    rows.collect()
}

/// Where a record's answer values came from (core.md §6 "Values").
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueSource {
    /// The upstream answer `answer_id` names.
    Answer,
    /// The reply the edge made (`response`).
    Response,
    /// The logged preview (`answers`, `targets`, `cname`).
    Preview,
}

/// The names and addresses in a record's complete logged answer.
#[derive(Clone, Debug, Default)]
pub struct AnswerValues {
    pub cname: Vec<Value>,
    pub addrs: Vec<(Value, AddrSource)>,
    pub targets: Vec<Value>,
    pub source: Option<ValueSource>,
}

impl AnswerValues {
    /// Every value with its response-check stage and original answer RR type, matching the edge's
    /// `Ctx::response_checks`: CNAME uses `CNAME`, A uses `A`, AAAA uses `AAAA` (even when the
    /// address is IPv4-mapped IPv6), and HTTPS/SVCB hints and targets use `qtype`.
    pub fn staged_with_qtype(&self, qtype: u16) -> Vec<(Stage, &Value, u16)> {
        let mut v: Vec<(Stage, &Value, u16)> = Vec::new();
        v.extend(self.cname.iter().map(|x| (Stage::Cname, x, rtype::CNAME)));
        v.extend(self.addrs.iter().map(|(x, src)| match src {
            AddrSource::A => (Stage::AnswerIp, x, rtype::A),
            AddrSource::Aaaa => (Stage::AnswerIp, x, rtype::AAAA),
            AddrSource::Ipv4Hint | AddrSource::Ipv6Hint => (Stage::SvcbHint, x, qtype),
        }));
        v.extend(self.targets.iter().map(|x| (Stage::Svcb, x, qtype)));
        v
    }
}

fn facts_of(wire: &[u8]) -> Option<AnswerValues> {
    #[expect(
        clippy::disallowed_methods,
        reason = "CacheValue::from_logged_wire requires a SystemTime wall-clock parameter"
    )]
    let v = picket_wire::cache::CacheValue::from_logged_wire(wire, SystemTime::now(), Instant::now()).ok()?;
    let f = v.facts();
    let mut out = AnswerValues::default();
    for n in &f.chain {
        if let Some(v) = Value::name_from_log(&n.log_text()) {
            out.cname.push(v);
        }
    }
    for a in &f.addrs {
        out.addrs.push((Value::Ip(a.ip), a.source));
    }
    for n in &f.targets {
        if let Some(v) = Value::name_from_log(&n.log_text()) {
            out.targets.push(v);
        }
    }
    Some(out)
}

/// Whether an upstream's answer blocks the name instead of answering for it: it says so with an Extended
/// DNS Error ([`ede_code::is_filtered`]), or its addresses are only `0.0.0.0` or `::`, unsigned. Nothing
/// else unsigned counts: a denial without such a code may be forged.
pub fn upstream_blocked(wire: &[u8]) -> bool {
    let Ok(m) = Message::from_vec(wire) else {
        return false;
    };
    let filtered =
        |d: &[u8]| matches!(d, [hi, lo, ..] if ede_code::is_filtered(u16::from_be_bytes([*hi, *lo])));
    let errors = m
        .edns
        .as_ref()
        .map(|e| e.options().get_all(EdnsCode::from(edns_code::EDE)));
    if errors
        .into_iter()
        .flatten()
        .any(|o| matches!(o, EdnsOption::Unknown(_, d) if filtered(d)))
    {
        return true;
    }
    let mut addrs = m.answers.iter().filter_map(|r| r.data.ip_addr()).peekable();
    let signed = |r: &Record| matches!(&r.data, RData::DNSSEC(DNSSECRData::RRSIG(g)) if g.input().type_covered.is_ip_addr());
    addrs.peek().is_some() && addrs.all(picket_api::is_unspecified) && !m.answers.iter().any(signed)
}

impl Rec {
    pub fn time(&self) -> Option<Timestamp> {
        crate::util::parse_ts(&self.ts)
    }

    pub fn decision(&self) -> Option<Decision> {
        serde_json::from_value(serde_json::Value::String(self.decision.clone())).ok()
    }

    /// The ladder step that decided (6, the default, when no reason was logged).
    pub fn step(&self) -> u8 {
        self.reason.as_ref().map_or(6, |r| r.step)
    }

    /// The query type as a number (0 when unknown).
    pub fn qtype_num(&self) -> u16 {
        picket_wire::types::rtype_from_text(&self.qtype)
            .or_else(|| self.qtype.parse().ok())
            .unwrap_or(0)
    }

    /// The query name as a value.
    pub fn qname_value(&self) -> Option<Value> {
        Value::name_from_log(&self.qname)
    }

    /// Allowed, or rewritten with records (core.md §6 retro-match, §7 `category_answered`): a
    /// `$dnsrewrite` that returns only an rcode counts as a block.
    pub fn answered(&self) -> bool {
        match self.decision() {
            Some(Decision::Allow) => true,
            Some(Decision::Rewrite) => {
                self.rcode == "NOERROR"
                    && (!self.answers.is_empty()
                        || !self.cname.is_empty()
                        || !self.targets.is_empty()
                        || self.response.is_some()
                        || self.answer_id.is_some())
            }
            _ => false,
        }
    }

    /// Only the preview is known: core never got the answer the record names, can't read it, or the edge
    /// left it out for its size. `truncated` alone doesn't say so: it is also set where the preview,
    /// which holds four addresses, was cut and the whole answer came with the record.
    pub fn incomplete(&self) -> bool {
        let whole = || match self.answer_values().source {
            Some(ValueSource::Answer) => true,
            // A block's reply says nothing of the answer it hides.
            Some(ValueSource::Response) => self.edge_made(),
            Some(ValueSource::Preview) | None => false,
        };
        self.answer_missing || (self.truncated && !whole())
    }

    /// A reply the edge made itself (rewrite with records, CNAME rewrite, local name).
    pub fn edge_made(&self) -> bool {
        matches!(self.decision(), Some(Decision::Rewrite))
            || self
                .reason
                .as_ref()
                .is_some_and(|r| matches!(r.kind, MatchKind::Local))
    }

    /// The values of the record's complete logged answer: the answer its `answer_id` names, else
    /// its `response`, else the preview. For a CNAME rewrite that upstream answered, `answer_id`
    /// names the answer about the rewrite's target, which doesn't hold the edge's own alias to it:
    /// the target comes first in the chain, as the edge checks it.
    pub fn answer_values(&self) -> AnswerValues {
        if let Some(w) = &self.answer_wire
            && let Some(mut v) = facts_of(w)
        {
            v.source = Some(ValueSource::Answer);
            if self.decision() == Some(Decision::Rewrite)
                && let Some(target) = self.cname.first().and_then(|n| Value::name_from_log(n))
            {
                v.cname.insert(0, target);
            }
            return v;
        }
        if let Some(w) = &self.response
            && let Some(mut v) = facts_of(w)
        {
            v.source = Some(ValueSource::Response);
            return v;
        }
        let mut v = AnswerValues {
            source: Some(ValueSource::Preview),
            ..Default::default()
        };
        v.cname = self
            .cname
            .iter()
            .filter_map(|n| Value::name_from_log(n))
            .collect();
        v.addrs = self
            .answers
            .iter()
            .filter_map(|a| a.parse::<IpAddr>().ok())
            .map(|ip| (Value::Ip(ip), preview_source(ip, self.qtype_num())))
            .collect();
        v.targets = self
            .targets
            .iter()
            .filter_map(|n| Value::name_from_log(n))
            .collect();
        v
    }

    /// The record's values in the order the edge checks them, each with its stage and the record
    /// type it is checked with: the query name, then, with `answer`, the values of the logged
    /// answer ([`AnswerValues::staged_with_qtype`]). A value the edge checks at several stages (a
    /// CNAME chain name that is also an HTTPS/SVCB target) is there once for each, since a rule's
    /// `$dnstype` can match at one and not the other; a repeat at the same stage and type, whose
    /// check can only give the same result, is left out.
    pub fn checked_values(&self, answer: bool) -> Vec<(Stage, Value, u16)> {
        let qtype = self.qtype_num();
        let mut out: Vec<(Stage, Value, u16)> = Vec::new();
        if let Some(q) = self.qname_value() {
            out.push((Stage::Query, q, qtype));
        }
        if answer {
            let mut seen: HashSet<(Stage, Value, u16)> = HashSet::new();
            for (stage, v, vt) in self.answer_values().staged_with_qtype(qtype) {
                if seen.insert((stage, v.canonical(), vt)) {
                    out.push((stage, v.clone(), vt));
                }
            }
        }
        out
    }

    /// The record's id in the query-log API: its hour, edge, boot and seq.
    pub fn api_id(&self) -> String {
        record_id(&self.ts, &self.edge, &self.boot, self.seq)
    }
}

/// The record an address in a record's preview came from. An upstream answer keeps only address
/// records of the query's type, and the edge logs an IPv4-mapped AAAA address as IPv4: the query
/// type tells A from AAAA and an HTTPS/SVCB hint from either; for any other type, the address
/// family.
fn preview_source(ip: IpAddr, qtype: u16) -> AddrSource {
    match (qtype, ip) {
        (rtype::A, _) => AddrSource::A,
        (rtype::AAAA, _) => AddrSource::Aaaa,
        (rtype::SVCB | rtype::HTTPS, IpAddr::V4(_)) => AddrSource::Ipv4Hint,
        (rtype::SVCB | rtype::HTTPS, IpAddr::V6(_)) => AddrSource::Ipv6Hint,
        (_, IpAddr::V4(_)) => AddrSource::A,
        (_, IpAddr::V6(_)) => AddrSource::Aaaa,
    }
}

/// A record id for the API: base64url of `hour \t edge \t boot \t seq`, so any edge id or boot
/// text survives a URL path.
pub fn record_id(ts: &str, edge: &str, boot: &str, seq: i64) -> String {
    use base64::Engine;
    let hour = ts.get(..13).unwrap_or("");
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!("{hour}\t{edge}\t{boot}\t{seq}"))
}

/// Parses [`record_id`]: (partition hour, edge, boot, seq); `None` for anything else.
pub fn parse_record_id(id: &str) -> Option<(Timestamp, String, String, i64)> {
    use base64::Engine;
    if id.len() > 1024 {
        return None;
    }
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(id).ok()?;
    let s = String::from_utf8(raw).ok()?;
    let mut it = s.split('\t');
    let hour = it.next()?;
    let edge = it.next()?.to_string();
    let boot = it.next()?.to_string();
    let seq: i64 = it.next()?.parse().ok()?;
    if it.next().is_some() || edge.is_empty() || edge.len() > 256 || boot.len() > 256 {
        return None;
    }
    let h = super::partition::parse_partition_name(&format!("{hour}.db"))?;
    Some((h, edge, boot, seq))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_ids_round_trip_and_refuse_junk() {
        let id = record_id("2026-11-13T10:22:01.123456Z", "e-01", "7f3a91", 1042);
        let (h, e, b, s) = parse_record_id(&id).unwrap();
        assert_eq!(crate::util::ts(&h), "2026-11-13T10:00:00.000000Z");
        assert_eq!((e.as_str(), b.as_str(), s), ("e-01", "7f3a91", 1042));
        assert!(parse_record_id("!!").is_none());
        assert!(parse_record_id("").is_none());
        use base64::Engine;
        let junk = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("2026-11-13T10\te\tb\tx");
        assert!(parse_record_id(&junk).is_none());
    }

    /// A preview's address is checked with the type the edge checked it with: the query's type
    /// for A, AAAA (an IPv4-mapped address is logged as IPv4) and HTTPS/SVCB hints.
    #[test]
    fn preview_addresses_take_the_query_type() {
        let typed = |qtype: &str, ip: &str| {
            let r = Rec {
                qtype: qtype.into(),
                answers: vec![ip.into()],
                ..Default::default()
            };
            let av = r.answer_values();
            av.staged_with_qtype(r.qtype_num())
                .into_iter()
                .map(|(s, _, t)| (s, t))
                .collect::<Vec<_>>()
        };
        assert_eq!(typed("A", "198.51.100.7"), [(Stage::AnswerIp, rtype::A)]);
        assert_eq!(typed("AAAA", "198.51.100.7"), [(Stage::AnswerIp, rtype::AAAA)]);
        assert_eq!(typed("AAAA", "2001:db8::7"), [(Stage::AnswerIp, rtype::AAAA)]);
        assert_eq!(typed("HTTPS", "198.51.100.7"), [(Stage::SvcbHint, rtype::HTTPS)]);
        assert_eq!(typed("SVCB", "2001:db8::7"), [(Stage::SvcbHint, rtype::SVCB)]);
    }

    /// A name that is both a CNAME chain name and a service target is checked at both stages, each
    /// with its own type, and the addresses in between keep their place; a repeat within a stage,
    /// an address in its IPv4-mapped form included, is there once.
    #[test]
    fn checked_values_keep_each_stage_and_type_in_order() {
        for (qtype, t) in [("HTTPS", rtype::HTTPS), ("SVCB", rtype::SVCB)] {
            let r = Rec {
                qname: "app.example".into(),
                qtype: qtype.into(),
                cname: vec!["cdn.example".into(), "cdn.example".into()],
                answers: vec![
                    "198.51.100.7".into(),
                    "::ffff:198.51.100.7".into(),
                    "2001:db8::7".into(),
                ],
                targets: vec!["cdn.example".into(), "app.example".into(), "cdn.example".into()],
                ..Default::default()
            };
            let got: Vec<(Stage, String, u16)> = r
                .checked_values(true)
                .into_iter()
                .map(|(s, v, t)| (s, v.text(), t))
                .collect();
            let want = [
                (Stage::Query, "app.example", t),
                (Stage::Cname, "cdn.example", rtype::CNAME),
                (Stage::SvcbHint, "198.51.100.7", t),
                (Stage::SvcbHint, "2001:db8::7", t),
                (Stage::Svcb, "cdn.example", t),
                (Stage::Svcb, "app.example", t),
            ]
            .map(|(s, v, t)| (s, v.to_string(), t));
            assert_eq!(got, want, "{qtype}");
            assert_eq!(r.checked_values(false).len(), 1, "the query name alone");
        }
    }

    /// A cut preview alone doesn't make a record incomplete: the whole answer, or the edge's own reply,
    /// may be there. One that can't be read is as good as none.
    #[test]
    fn a_record_is_incomplete_only_without_its_whole_answer() {
        let wire = || {
            Some(crate::logs::wire::tests::answer(
                "www.example.com",
                &[],
                &[[192, 0, 2, 1]],
            ))
        };
        let (none, unreadable) = (|| None, || Some(vec![1, 2, 3]));
        for (decision, truncated, answer_wire, response, want) in [
            ("allow", false, none(), none(), false),
            ("allow", true, wire(), none(), false),
            ("allow", true, unreadable(), none(), true),
            ("allow", true, none(), none(), true),
            ("rewrite", true, none(), wire(), false),
            ("rewrite", true, none(), none(), true),
            ("block", true, none(), wire(), true),
        ] {
            let mut r = Rec {
                decision: decision.into(),
                truncated,
                answer_wire,
                response,
                ..Default::default()
            };
            assert_eq!(r.incomplete(), want, "{r:?}");
            r.answer_missing = true;
            assert!(r.incomplete());
        }
    }

    /// A CNAME rewrite's `answer_id` names the upstream answer about its target: the target is a
    /// checked value too, before the answer's own chain. An allowed answer's chain is as it is.
    #[test]
    fn a_cname_rewrite_checks_its_target() {
        let mut r = Rec {
            qname: "www.example.com".into(),
            qtype: "A".into(),
            decision: "rewrite".into(),
            cname: vec!["safe.example".into(), "cdn.example".into()],
            answer_wire: Some(crate::logs::wire::tests::answer(
                "safe.example",
                &["cdn.example"],
                &[[198, 51, 100, 7]],
            )),
            ..Default::default()
        };
        let checked = |r: &Rec| {
            r.checked_values(true)
                .into_iter()
                .map(|(s, v, _)| (s, v.text()))
                .collect::<Vec<_>>()
        };
        let want = [
            (Stage::Query, "www.example.com"),
            (Stage::Cname, "safe.example"),
            (Stage::Cname, "cdn.example"),
            (Stage::AnswerIp, "198.51.100.7"),
        ]
        .map(|(s, v)| (s, v.to_string()));
        assert_eq!(checked(&r), want);
        assert_eq!(r.answer_values().source, Some(ValueSource::Answer));

        r.decision = "allow".into();
        r.qname = "safe.example".into();
        r.cname.remove(0);
        assert_eq!(
            checked(&r),
            [
                (Stage::Query, "safe.example".to_string()),
                want[2].clone(),
                want[3].clone()
            ]
        );
    }

    #[test]
    fn rcode_only_rewrites_are_blocks() {
        let mut r = Rec {
            decision: "rewrite".into(),
            rcode: "NXDOMAIN".into(),
            ..Default::default()
        };
        assert!(!r.answered());
        r.rcode = "NOERROR".into();
        r.answers = vec!["192.0.2.1".into()];
        assert!(r.answered());
        r.decision = "allow".into();
        assert!(r.answered());
        r.decision = "block".into();
        assert!(!r.answered());
    }
}
