//! `category_answered` from lookup providers' Blocks (core.md §7, §9).
//!
//! A client got a real answer (allowed, or rewritten with records: a `$dnsrewrite` that returns
//! only an rcode counts as a block) for a name a provider's Block marks bad, from any source: an
//! edge's sync lookup or late answer, or core's async lookup, retry or re-check. It fires when the
//! Block and an answer of that name both exist within the retention window, in either order,
//! checked when either arrives, for answers in profiles whose `traffic_alerts.lookup_providers` include the
//! provider. The partitions hold the answers that `q` records reported; an answer a profile's
//! `query_log` keeps no record of reaches core in a `check` record instead (decision record 0042), held
//! nowhere a scan reads:
//!
//! - **A Block arrives** (a new `lookup_blocks` row): this module's worker claims it
//!   (`answers_checked` 1), scans the hourly partitions in the window for real answers of the name
//!   in those profiles, raises the alert when it finds any not yet counted, and marks the Block
//!   done (2). A restart resumes claimed Blocks. The alert and the mark commit only while the
//!   Block is still the one claimed, of its provider's current generation (providers.md §4 Cache
//!   generation): a flush during the scan deletes the Block,
//!   and Block ids are never reused, so a stale scan raises nothing and marks no other Block. A
//!   pass gives back every claim it didn't finish (an error, a rejected commit), so no Block stays
//!   claimed until a restart.
//! - **An answer arrives** ([`super::ingest`]): it is checked against the Blocks already claimed
//!   or done (`answers_checked` ≠ 0) for its name; a Block still unclaimed finds the answer in its
//!   own scan, since the answer is in its partition before the ingest's check runs.
//! - **Answers without a record** (from `check` records): `lookup_unrecorded` keeps how many
//!   arrived per (name, profile, edge) and when, for profiles alerting on some provider's Blocks
//!   ([`super::unrecorded_alert_providers`]), for the log retention window (by `last_seen`) and
//!   at most [`MAX_UNRECORDED_ROWS`] rows (the rows seen longest ago go first).
//!   [`raise_unrecorded_in`] raises for a name's rows in profiles alerting on a provider when a
//!   Block of that provider for the name is stored (in the transaction of either caller of
//!   `super::store::record`: core's lookup, retry or re-check, or an edge's late answer or sync
//!   lookup), and when such answers arrive while a Block of the name exists
//!   ([`super::ingest`]). So whatever brings the Block raises for them: a sync-only attachment, an
//!   async lookup that found the name clean before a later one found it bad, a provider the
//!   profile only alerts on. A row keeps, per provider, how many of its answers that provider's
//!   alert has counted (`counted_json`): each answer counts once, and the count grows by the rest.
//!
//! **Each answer counts once** (core.md §9 Dedupe; the count means occurrences): the answers a
//! provider's alert has counted for a name are kept in `lookup_answers_counted` (edge, boot,
//! seq), written in the transaction that raises the alert, by the scan and by the ingest alike.
//! Only answers not counted yet raise, and the count goes up by them: a later Block row of the
//! name (another edge's sync lookup, core's next lookup after the Block TTL) scans the same
//! answers and adds nothing; an answer the scan found and whose own ingest check runs after it,
//! or one the ingest counted while the scan that read it was still running, counts once. Per
//! (provider, name) the newest [`MAX_COUNTED`] are kept (README §2 Bounded), newest by
//! [`AnswerKey`] (time, then edge, boot and seq), the order a scan reads in too: a scan reads at
//! most the newest [`MAX_ANSWERS`], so it never meets an identity forgotten before it started. Nor
//! one forgotten while it runs: a running scan holds its answers ([`ScanHolds`]; all of them while
//! it reads, then those from its oldest answer up), and only identities older than every hold of
//! the name are forgotten until it commits, so many newer answers counted meanwhile never make
//! it count its own again. A hold yields only past [`MAX_COUNTED_HELD`]. The rest leave with the
//! log retention window, which respects the holds too ([`forget_counted_in`]): a scan reading
//! answers right at the window's edge keeps their identities until it commits, and a scan's
//! window starts only once its hold is taken, so retention never forgets an identity a scan
//! that started before it may still read.
//!
//! The alert keys on (provider, device, registrable domain)
//! ([`crate::alerts::category_answered_key`]): the device is the answer's edge and its
//! [`crate::logs::evidence::group_of`] there, read from the answer's own record, so distinct
//! devices asking for one name get alerts of their own, each counting only its answers. It names the provider with its reason and detail, the answer that
//! raised it (`answered_at`, the record and its device), and offers the line for a one-click "add
//! to manual block feed"; it keeps that first answer's device context
//! ([`crate::unifi::topology::capture_in`]), so it outlives the logs. Evidence goes through the
//! shared capture ([`crate::logs::evidence`]): a new alert's rule (the registrable domain, the
//! device on its edge, the alerting profiles, real answers) is
//! stored with its backfill in the transaction that raises the alert, so a stop right after the
//! commit still copies the window's matching records; then each new one is copied as it is
//! ingested. Its details
//! say `evidence_retained` true only when the answer's profile has `query_log: all`: one with
//! `query_log: blocked_and_problems` keeps only some of its real answers (rewrites, answers by
//! which the upstream blocked the name, and those whose sync lookup failed or whose on-disk lookup was
//! unchecked), so its rule may copy a few, but most of what the alert counts has no copy.
//!
//! Answers no query record holds name no device: they raise one alert per (provider, name) of
//! their own, never a device's, with `unrecorded_answers` their count, no evidence and no device
//! context; no record, topology or other answer is used to say whose they were. `answers` and
//! `unrecorded_answers` are the latest raise's (a raise replaces the details); the alert's
//! `count` adds up every raise's answers. A `check` record stands for at most one answer per
//! (profile, name, query type) and 10 minutes (decision record 0042), so a profile without
//! `query_log: all` counts far fewer answers than one with it.

use std::time::Duration;

use rusqlite::{OptionalExtension, Transaction, params};
use serde::Serialize;
use serde_json::{Value, json};

use crate::alerts::{AnsweredBy, Changes, RaiseSpec, names};
use crate::config::Model;
use crate::state::{AppState, SharedState};
use std::sync::PoisonError;

/// Blocks checked per pass.
const BATCH: i64 = 64;
/// Answers copied per Block found (README §2 Bounded; evidence keeps at most
/// `alerts.evidence_per_alert` per alert).
pub const MAX_ANSWERS: i64 = 100;
/// Counted answers kept per (provider, name) (module docs): twice what one scan reads, so a scan
/// never meets an answer whose identity was forgotten. Policy choice.
pub const MAX_COUNTED: i64 = 2 * MAX_ANSWERS;
/// Rows `lookup_unrecorded` keeps at most (README §2 Bounded; module docs): past it the rows seen
/// longest ago go. Policy choice: one row per name, profile and edge with answers no record holds
/// in the log retention window, far above what a home network's names make.
pub const MAX_UNRECORDED_ROWS: i64 = 10_000;
/// Counted answers kept per (provider, name) while running scans hold older ones (README §2
/// Bounded; module docs): past it the oldest go even so, and a scan holding them may count them
/// again. A policy choice far above what arrives while a scan runs (each partition it reads
/// waits at most two seconds for a lock).
pub const MAX_COUNTED_HELD: i64 = 50 * MAX_COUNTED;

/// A provider's Block as `lookup_blocks` holds it.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct BlockInfo {
    pub id: i64,
    pub provider: String,
    pub name: String,
    pub obtained_at: String,
    /// `core`, or the edge whose log carried it.
    pub source: String,
    pub score: Option<f32>,
    pub reason: Option<String>,
    pub detail: Option<Value>,
}

impl BlockInfo {
    /// A Block from a row that starts with `id`, `provider_id`, `name`, `obtained_at`, `source`,
    /// `score`, `reason` and `detail_json`.
    fn of_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: r.get(0)?,
            provider: r.get(1)?,
            name: r.get(2)?,
            obtained_at: r.get(3)?,
            source: r.get(4)?,
            score: r
                .get::<_, Option<f64>>(5)?
                .map(f64_to_score)
                .filter(|s| s.is_finite()),
            reason: r.get(6)?,
            detail: r
                .get::<_, Option<String>>(7)?
                .and_then(|s| serde_json::from_str(&s).ok()),
        })
    }
}

/// One answer a client got, as evidence.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct AnswerRef {
    pub edge: String,
    pub boot: String,
    pub seq: i64,
    pub ts: String,
    pub profile: Option<String>,
    pub qname: String,
    pub asker: Asker,
}

/// Who got an answer, exactly as its query record keeps it: the source address, the device's
/// name, and an edge's evidence with the device's edge-scoped key. Nothing is added
/// from the topology or other records.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Asker {
    pub client: Option<String>,
    pub device: Option<String>,
    pub selected: Option<String>,
    pub mac: Option<String>,
    pub network: Option<String>,
    pub assignment: Option<String>,
    pub refusal: Option<String>,
    pub device_key: Option<String>,
}

impl AnswerRef {
    /// The record as alert grouping, evidence and the device context read it.
    pub fn rec(&self) -> crate::logs::record::Rec {
        let a = &self.asker;
        crate::logs::record::Rec {
            edge: self.edge.clone(),
            boot: self.boot.clone(),
            seq: self.seq,
            ts: self.ts.clone(),
            profile: self.profile.clone(),
            qname: self.qname.clone(),
            client_ip: a.client.clone().unwrap_or_default(),
            device: a.device.clone(),
            selected: a.selected.clone(),
            mac: a.mac.clone(),
            network: a.network.clone(),
            assignment: a.assignment.clone(),
            refusal: a.refusal.clone(),
            device_key: a.device_key.clone(),
            ..Default::default()
        }
    }

    /// The device an alert groups it under: its edge and [`crate::logs::evidence::group_of`].
    pub fn group(&self) -> (String, String) {
        (self.edge.clone(), crate::logs::evidence::group_of(&self.rec()))
    }
}

/// Whose answers one raise counts: one device's (the answer shown, the oldest of them newly
/// counted), or answers no query record holds, on the edge that sent the newest.
#[derive(Clone, Copy, Debug)]
pub enum Answered<'a> {
    Device(&'a AnswerRef),
    Unrecorded(Option<&'a str>),
}

/// Groups `answers` by device ([`AnswerRef::group`]), in the order they come.
pub fn by_device<'a>(answers: impl IntoIterator<Item = &'a AnswerRef>) -> Vec<Vec<&'a AnswerRef>> {
    let mut at: std::collections::HashMap<(String, String), usize> = std::collections::HashMap::new();
    let mut out: Vec<Vec<&AnswerRef>> = Vec::new();
    for a in answers {
        let i = *at.entry(a.group()).or_insert_with(|| {
            out.push(Vec::new());
            out.len() - 1
        });
        out[i].push(a);
    }
    out
}

fn spec_named(
    model: &Model,
    b: &BlockInfo,
    answers: usize,
    who: Answered<'_>,
    device_name: Option<&str>,
) -> RaiseSpec {
    let p = model.lookup_providers.get(&b.provider);
    let security = p.is_some_and(|p| p.category == crate::config::model::Category::Security);
    let domain = crate::psl::grouping_key(&b.name);
    let pname = p.map(|p| p.name.clone()).unwrap_or_default();
    let mut details = json!({
        "by": "provider",
        "provider": b.provider,
        "provider_name": pname,
        "name": b.name,
        "domain": domain,
        "score": b.score,
        "reason": b.reason,
        "detail": b.detail,
        "obtained_at": b.obtained_at,
        "block_source": b.source,
        "answers": answers,
        "unrecorded_answers": 0,
        "evidence_retained": false,
        "add_to_manual_block": {"feed": "manual-block", "line": format!("||{domain}^")},
    });
    let (key, title) = match who {
        Answered::Device(a) => {
            let r = a.rec();
            let device = crate::logs::evidence::device_of(&r);
            let title_device = device_name.unwrap_or(&device);
            let group = crate::logs::evidence::group_of(&r);
            details["evidence_retained"] = json!(keeps_answers(model, &b.provider, a.profile.as_deref()));
            details["device"] = json!(device);
            details["source_addr"] = json!(r.client_ip);
            details["profile"] = json!(r.profile);
            details["edge"] = json!(r.edge);
            details["record"] = json!(r.api_id());
            crate::logs::analysis::record_details(&r, &mut details);
            (
                crate::alerts::category_answered_key(
                    AnsweredBy::Provider(&b.provider),
                    Some((&a.edge, &group)),
                    &b.name,
                ),
                format!(
                    "{} got an answer for {} that lookup provider {} blocks",
                    crate::util::sanitize_for_message(title_device, 128),
                    b.name,
                    names::lookup_provider(&b.provider)
                ),
            )
        }
        Answered::Unrecorded(_) => {
            details["unrecorded_answers"] = json!(answers);
            (
                crate::alerts::category_answered_key(AnsweredBy::Provider(&b.provider), None, &b.name),
                format!(
                    "A client got an answer for {} that lookup provider {} blocks",
                    b.name,
                    names::lookup_provider(&b.provider)
                ),
            )
        }
    };
    RaiseSpec::new(
        "category_answered",
        crate::alerts::category_answered_severity(security),
        key,
        title,
        details,
    )
    .occurrences(u32::try_from(answers).unwrap_or(u32::MAX))
}

/// Raises the provider's alert for Block `b` and `answers` newly counted answers of `who`, in
/// `tx`. A device's alert is seen on its answer's edge, keeps the context of the answer that
/// raised it first, and gets its evidence rule (and backfill) when a profile alerts on the
/// provider. Answers no record holds name no device and keep no evidence
/// (module docs). `Some(made_rule)` when raised.
pub fn raise_in(
    me: &crate::alerts::Alerts,
    tx: &Transaction<'_>,
    model: &Model,
    b: &BlockInfo,
    answers: usize,
    who: Answered<'_>,
    ch: &mut Changes,
) -> rusqlite::Result<Option<bool>> {
    let device_name = match who {
        Answered::Device(a) => crate::unifi::topology::device_display_name(tx, &a.rec())?,
        Answered::Unrecorded(_) => None,
    };
    let mut spec = spec_named(model, b, answers, who, device_name.as_deref());
    let a = match who {
        Answered::Device(a) => a,
        Answered::Unrecorded(edge) => {
            if let Some(e) = edge {
                spec = spec.seen_on_edge(e);
            }
            return Ok(me.raise_in(tx, &spec, ch)?.map(|_| false));
        }
    };
    spec = spec
        .quota(crate::logs::evidence::group_of(&a.rec()))
        .seen_on_edge(&a.edge);
    let Some(raised) = me.raise_in(tx, &spec, ch)? else {
        return Ok(None);
    };
    crate::unifi::topology::capture_in(tx, raised.id, &a.rec(), &me.now_ts())?;
    let rule = evidence_rule(model, &b.provider, &b.name, a);
    Ok(Some(crate::logs::evidence::insert_rule_in(
        tx,
        raised.id,
        &rule,
        &raised.last_seen,
    )?))
}

/// Notes a real answer no query record holds (a `check` record's) of `name` in `profile` on
/// `edge` at `ts`, in the caller's transaction (module docs). True when it made a new row (then
/// [`bound_unrecorded_in`] keeps the table within its bound).
pub fn note_unrecorded_in(
    tx: &Transaction<'_>,
    name: &str,
    profile: &str,
    edge: &str,
    ts: &str,
) -> rusqlite::Result<bool> {
    let count: i64 = tx.query_row(
        "INSERT INTO lookup_unrecorded(name, profile, edge_id, first_seen, last_seen, count, counted_json)
         VALUES (?1, ?2, ?3, ?4, ?4, 1, '{}')
         ON CONFLICT(name, profile, edge_id) DO UPDATE SET count = count + 1,
           first_seen = min(first_seen, excluded.first_seen), last_seen = max(last_seen, excluded.last_seen)
         RETURNING count",
        params![name, profile, edge, ts],
        |r| r.get(0),
    )?;
    Ok(count == 1)
}

/// Keeps `lookup_unrecorded` within [`MAX_UNRECORDED_ROWS`]: the rows seen longest ago go.
pub fn bound_unrecorded_in(tx: &Transaction<'_>) -> rusqlite::Result<usize> {
    tx.execute(
        "DELETE FROM lookup_unrecorded WHERE (name, profile, edge_id) IN (
           SELECT name, profile, edge_id FROM lookup_unrecorded ORDER BY last_seen DESC, name, profile, edge_id
           LIMIT -1 OFFSET ?1)",
        [MAX_UNRECORDED_ROWS],
    )
}

/// The answers no query record holds of `name`, seen since `since` (the log retention window's
/// start) in profiles alerting on `provider`, raise the provider's alert for them (one per name,
/// naming no device) for those it hasn't counted yet, on the edge that sent the newest, while a
/// Block of the provider for the name exists (module docs). In the caller's transaction: the one
/// that stored the Block, or the ingest that noted the answers. `Some(made_rule)` when raised.
pub fn raise_unrecorded_in(
    tx: &Transaction<'_>,
    me: &crate::alerts::Alerts,
    model: &Model,
    provider: &str,
    name: &str,
    since: &str,
    ch: &mut Changes,
) -> rusqlite::Result<Option<bool>> {
    let Some(b) = newest_block(tx, provider, name)? else {
        return Ok(None);
    };
    let rows: Vec<(String, String, i64, String)> = {
        let mut st = tx.prepare_cached(
            "SELECT profile, edge_id, count, counted_json FROM lookup_unrecorded
             WHERE name = ?1 AND last_seen >= ?2 ORDER BY last_seen, profile, edge_id",
        )?;
        st.query_map(params![name, since], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?
        .collect::<rusqlite::Result<_>>()?
    };
    let mut new = 0i64;
    let mut edge: Option<String> = None;
    for (profile, edge_id, count, counted_json) in rows {
        let alerting = model.profiles.get(&profile).is_some_and(|p| {
            super::unrecorded_alert_providers(model, p)
                .iter()
                .any(|x| x == provider)
        });
        if !alerting {
            continue;
        }
        let mut counted: std::collections::BTreeMap<String, i64> =
            serde_json::from_str(&counted_json).unwrap_or_default();
        let had = counted.get(provider).copied().unwrap_or(0);
        if count <= had {
            continue;
        }
        new += count - had;
        counted.insert(provider.to_string(), count);
        tx.execute(
            "UPDATE lookup_unrecorded SET counted_json = ?4 WHERE name = ?1 AND profile = ?2 AND edge_id = ?3",
            params![
                name,
                profile,
                edge_id,
                serde_json::to_string(&counted).unwrap_or_else(|_| "{}".into())
            ],
        )?;
        // Read oldest first: the last is the newest.
        edge = Some(edge_id);
    }
    if new == 0 {
        return Ok(None);
    }
    let n = usize::try_from(new).unwrap_or(usize::MAX);
    raise_in(me, tx, model, &b, n, Answered::Unrecorded(edge.as_deref()), ch)
}

/// The newest Block row of (provider, name) under the provider's current generation.
fn newest_block(tx: &Transaction<'_>, provider: &str, name: &str) -> rusqlite::Result<Option<BlockInfo>> {
    tx.query_row(
        "SELECT b.id, b.provider_id, b.name, b.obtained_at, b.source, b.score, b.reason, b.detail_json FROM lookup_blocks b
         JOIN lookup_providers p ON p.id = b.provider_id AND p.cache_generation = b.generation
         WHERE b.provider_id = ?1 AND b.name = ?2 ORDER BY b.id DESC LIMIT 1",
        params![provider, name],
        BlockInfo::of_row,
    )
    .optional()
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "scores are stored as SQLite REAL (f64) and surfaced as f32"
)]
fn f64_to_score(v: f64) -> f32 {
    v as f32
}

/// `profile` alerts on `provider` and keeps its real answers' records (`query_log: all`; module
/// docs).
pub fn keeps_answers(model: &Model, provider: &str, profile: Option<&str>) -> bool {
    profile.and_then(|p| model.profiles.get(p)).is_some_and(|p| {
        p.edge.query_log == picket_api::edge_config::QueryLog::All
            && super::traffic_lookup_providers(model, p)
                .iter()
                .any(|x| x == provider)
    })
}

/// Profiles whose answers alert on `provider`.
pub fn alerting_profiles(model: &Model, provider: &str) -> Vec<String> {
    model
        .profiles
        .values()
        .filter(|p| {
            super::traffic_lookup_providers(model, p)
                .iter()
                .any(|x| x == provider)
        })
        .map(|p| p.id.clone())
        .collect()
}

/// The evidence rule of a provider's `category_answered` alert for the device of answer `a`:
/// that device's records on its edge of names under the registrable domain, in the profiles
/// alerting on the provider, that got real answers.
pub fn evidence_rule(
    model: &Model,
    provider: &str,
    name: &str,
    a: &AnswerRef,
) -> crate::logs::evidence::EvidenceRule {
    let (edge, device) = a.group();
    crate::logs::evidence::EvidenceRule {
        domain: crate::psl::grouping_key(name),
        device: Some(device),
        edge: Some(edge),
        profiles: alerting_profiles(model, provider),
        decisions: vec!["allow".into(), "rewrite".into()],
        ..Default::default()
    }
}

/// At start: Blocks claimed by a check that didn't finish are checked again (README §2
/// Restarts).
pub async fn recover(state: &AppState) -> anyhow::Result<()> {
    state
        .db
        .write(|c| {
            c.execute(
                "UPDATE lookup_blocks SET answers_checked = 0 WHERE answers_checked = 1",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
}

/// The worker: checks new Blocks against the answers in the window.
pub async fn run(state: SharedState) {
    loop {
        let more = match pass(&state).await {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "checking provider Blocks against answers failed");
                false
            }
        };
        if more {
            continue;
        }
        tokio::select! {
            _ = state.shutdown.cancelled() => return,
            _ = state.lookups.blocks_wake.notified() => {}
            _ = tokio::time::sleep(Duration::from_secs(30)) => {}
        }
    }
}

/// One answer as an alert counts it (module docs): its record's identity and time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CountedAnswer<'a> {
    pub edge: &'a str,
    pub boot: &'a str,
    pub seq: i64,
    pub ts: String,
}

/// An answer's place in the order the counted answers are kept and scans read in (module docs):
/// time, then edge, boot and seq, compared as `lookup_answers_counted` sorts them.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct AnswerKey {
    pub ts: String,
    pub edge: String,
    pub boot: String,
    pub seq: i64,
}

impl AnswerKey {
    fn of(a: &AnswerRef) -> Self {
        Self {
            ts: a.ts.clone(),
            edge: a.edge.clone(),
            boot: a.boot.clone(),
            seq: a.seq,
        }
    }
}

/// What running scans of a (provider, name) hold ([`ScanHolds::spared`]).
#[derive(Clone, Debug, PartialEq, Eq)]
enum Spared {
    /// No scan of the name runs.
    Nothing,
    /// The identities from this answer up.
    From(AnswerKey),
    /// Every identity: a scan is still reading.
    All,
}

/// The counted answers running scans hold (module docs), per (provider, name): each scan's
/// oldest answer, or none yet while it reads. Bounded by the scans running (one at a time in the
/// worker).
#[derive(Debug, Default)]
pub struct ScanHolds {
    next: std::sync::atomic::AtomicU64,
    held: std::sync::Mutex<Held>,
}

/// Per (provider, name), each running scan's id and oldest answer (none while it reads).
type Held = std::collections::HashMap<(String, String), Vec<(u64, Option<AnswerKey>)>>;

/// A running scan's hold on its (provider, name) ([`ScanHolds::hold`]); dropping it lets go.
pub struct ScanHold {
    holds: std::sync::Arc<ScanHolds>,
    of: (String, String),
    id: u64,
}

impl ScanHolds {
    /// A scan of `name` for `provider` starts: it holds every identity until it has read.
    pub fn hold(self: &std::sync::Arc<Self>, provider: &str, name: &str) -> ScanHold {
        let id = self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let of = (provider.to_string(), name.to_string());
        self.lock().entry(of.clone()).or_default().push((id, None));
        ScanHold {
            holds: self.clone(),
            of,
            id,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What the running scans of (provider, name) hold.
    fn spared(&self, provider: &str, name: &str) -> Spared {
        let held = self.lock();
        let Some(scans) = held.get(&(provider.to_string(), name.to_string())) else {
            return Spared::Nothing;
        };
        let mut oldest: Option<&AnswerKey> = None;
        for (_, k) in scans {
            match k {
                None => return Spared::All,
                Some(k) => oldest = Some(oldest.map_or(k, |o| o.min(k))),
            }
        }
        oldest.map_or(Spared::Nothing, |k| Spared::From(k.clone()))
    }
}

impl ScanHold {
    /// The scan has read: it holds the identities from `oldest` up (none when it read nothing).
    pub fn read(&self, oldest: Option<AnswerKey>) {
        let mut held = self.holds.lock();
        let Some(scans) = held.get_mut(&self.of) else {
            return;
        };
        match oldest {
            Some(k) => {
                if let Some(s) = scans.iter_mut().find(|(id, _)| *id == self.id) {
                    s.1 = Some(k);
                }
            }
            None => {
                scans.retain(|(id, _)| *id != self.id);
                if scans.is_empty() {
                    held.remove(&self.of);
                }
            }
        }
    }
}

impl Drop for ScanHold {
    fn drop(&mut self) {
        self.read(None);
    }
}

/// Notes `answers` as counted by the provider's alerts for `name`, in the transaction that raises
/// them (module docs): returns the indices of those that weren't counted yet. Past
/// [`MAX_COUNTED`] for the name, the oldest by [`AnswerKey`] are forgotten, except those a
/// running scan holds (`holds`), up to [`MAX_COUNTED_HELD`].
pub fn count_new(
    tx: &Transaction<'_>,
    provider: &str,
    name: &str,
    answers: &[CountedAnswer<'_>],
    holds: &ScanHolds,
) -> rusqlite::Result<Vec<usize>> {
    let mut fresh = Vec::new();
    {
        let mut st = tx.prepare_cached(
            "INSERT OR IGNORE INTO lookup_answers_counted(provider_id, name, edge_id, boot, seq, ts)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        for (i, a) in answers.iter().enumerate() {
            if st.execute(params![provider, name, a.edge, a.boot, a.seq, a.ts])? > 0 {
                fresh.push(i);
            }
        }
    }
    if !fresh.is_empty() {
        // The newest by AnswerKey stay (the order scan_answers reads in).
        const BEYOND: &str = "DELETE FROM lookup_answers_counted WHERE provider_id = ?1 AND name = ?2
               AND (edge_id, boot, seq) IN (SELECT edge_id, boot, seq FROM lookup_answers_counted
                 WHERE provider_id = ?1 AND name = ?2
                 ORDER BY ts DESC, edge_id DESC, boot DESC, seq DESC LIMIT -1 OFFSET ?3)";
        let spared = holds.spared(provider, name);
        match &spared {
            Spared::Nothing => {
                tx.prepare_cached(BEYOND)?
                    .execute(params![provider, name, MAX_COUNTED])?;
            }
            Spared::From(k) => {
                tx.prepare_cached(&format!(
                    "{BEYOND} AND (ts, edge_id, boot, seq) < (?4, ?5, ?6, ?7)"
                ))?
                .execute(params![
                    provider,
                    name,
                    MAX_COUNTED,
                    k.ts,
                    k.edge,
                    k.boot,
                    k.seq
                ])?;
            }
            Spared::All => {}
        }
        if spared != Spared::Nothing {
            let gone = tx
                .prepare_cached(BEYOND)?
                .execute(params![provider, name, MAX_COUNTED_HELD])?;
            if gone > 0 {
                // Not the name: client query data stays out of diagnostics (#369).
                tracing::warn!(
                    provider,
                    gone,
                    "counted answers a running Block scan holds were forgotten (past their bound); it may count them again"
                );
            }
        }
    }
    Ok(fresh)
}

/// Retention of `lookup_answers_counted` (module docs): forgets the identities older than `cut`,
/// except those running scans hold: every identity of a (provider, name) whose scan still reads,
/// and from each scan's oldest answer up. Run in retention's writer transaction, where no
/// `count_new` runs beside it. Returns the rows forgotten.
pub fn forget_counted_in(tx: &Transaction<'_>, cut: &str, holds: &ScanHolds) -> rusqlite::Result<usize> {
    let held: Vec<((String, String), Spared)> = {
        let names: Vec<(String, String)> = holds.lock().keys().cloned().collect();
        names
            .into_iter()
            .map(|(p, n)| {
                let s = holds.spared(&p, &n);
                ((p, n), s)
            })
            .collect()
    };
    if held.is_empty() {
        return tx.execute("DELETE FROM lookup_answers_counted WHERE ts < ?1", [cut]);
    }
    let pairs = serde_json::to_string(
        &held
            .iter()
            .map(|((p, n), _)| [p.as_str(), n.as_str()])
            .collect::<Vec<_>>(),
    )
    .unwrap_or_else(|_| "[]".into());
    // Unheld names first, then each held name above its hold.
    let mut n = tx.execute(
        "DELETE FROM lookup_answers_counted WHERE ts < ?1
           AND NOT EXISTS (SELECT 1 FROM json_each(?2) h
                           WHERE json_extract(h.value, '$[0]') = provider_id AND json_extract(h.value, '$[1]') = name)",
        params![cut, pairs],
    )?;
    for ((p, name), spared) in &held {
        match spared {
            Spared::All => {}
            Spared::Nothing => {
                n += tx.execute(
                    "DELETE FROM lookup_answers_counted WHERE ts < ?1 AND provider_id = ?2 AND name = ?3",
                    params![cut, p, name],
                )?;
            }
            Spared::From(k) => {
                n += tx.execute(
                    "DELETE FROM lookup_answers_counted WHERE ts < ?1 AND provider_id = ?2 AND name = ?3
                       AND (ts, edge_id, boot, seq) < (?4, ?5, ?6, ?7)",
                    params![cut, p, name, k.ts, k.edge, k.boot, k.seq],
                )?;
            }
        }
    }
    Ok(n)
}

/// One pass over unclaimed Blocks; true when more may wait.
pub async fn pass(state: &AppState) -> anyhow::Result<bool> {
    let blocks: Vec<(BlockInfo, String, bool)> = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            // A Block of a generation that is no longer its provider's is claimed and marked done
            // without a scan (providers.md §4: an old generation is never used).
            let rows: Vec<(BlockInfo, String, bool)> = {
                let mut st = tx.prepare(
                    "SELECT b.id, b.provider_id, b.name, b.obtained_at, b.source, b.score, b.reason, b.detail_json,
                            p.cache_generation IS NOT NULL AND p.cache_generation = b.generation, b.generation
                     FROM lookup_blocks b LEFT JOIN lookup_providers p ON p.id = b.provider_id
                     WHERE b.answers_checked = 0 ORDER BY b.id LIMIT ?1",
                )?;
                st.query_map([BATCH], |r| {
                    Ok((
                        BlockInfo::of_row(r)?,
                        r.get::<_, String>(9)?,
                        r.get::<_, bool>(8)?,
                    ))
                })?
                .collect::<rusqlite::Result<_>>()?
            };
            for (b, _, current) in &rows {
                tx.execute(
                    "UPDATE lookup_blocks SET answers_checked = ?2 WHERE id = ?1",
                    params![b.id, if *current { 1 } else { 2 }],
                )?;
            }
            tx.commit()?;
            Ok::<_, anyhow::Error>(rows)
        })
        .await?;
    if blocks.is_empty() {
        return Ok(false);
    }
    let more = crate::util::sat_i64(blocks.len()) >= BATCH;
    let blocks: Vec<(BlockInfo, String)> = blocks
        .into_iter()
        .filter(|(.., c)| *c)
        .map(|(b, g, _)| (b, g))
        .collect();
    // The claims this pass hasn't finished: given back whatever ends it (module docs).
    let mut unfinished: Vec<i64> = blocks.iter().map(|(b, _)| b.id).collect();
    let checked = check_claimed(state, blocks, &mut unfinished).await;
    let released = !unfinished.is_empty();
    if released {
        let ids = std::mem::take(&mut unfinished);
        let r = state
            .db
            .write(move |c| {
                let tx = c.transaction()?;
                for id in &ids {
                    tx.execute(
                        "UPDATE lookup_blocks SET answers_checked = 0 WHERE id = ?1 AND answers_checked = 1",
                        [id],
                    )?;
                }
                tx.commit()?;
                Ok::<_, anyhow::Error>(())
            })
            .await;
        if let Err(e) = r {
            // A restart gives them back (`recover`).
            tracing::warn!(error = %format!("{e:#}"), "giving back unfinished Block claims failed");
        }
    }
    checked?;
    Ok(more || released)
}

/// Checks the claimed Blocks one by one (module docs), removing each from `unfinished` once its
/// result is committed.
async fn check_claimed(
    state: &AppState,
    blocks: Vec<(BlockInfo, String)>,
    unfinished: &mut Vec<i64>,
) -> anyhow::Result<()> {
    let model = state.lookups.model();
    let window = state.settings().retention.short_term.as_duration();
    let store = crate::logs::LogStore::new(&state.data_dir);
    let mut new_rules = false;
    let checked = async {
        for (b, generation) in blocks {
            let profiles = alerting_profiles(&model, &b.provider);
            // Held from before the read until the result commits (module docs): no identity the
            // scan reads is forgotten meanwhile, however many newer answers are counted.
            let hold = state.lookups.scan_holds.hold(&b.provider, &b.name);
            // The window starts once the hold is taken (module docs): a retention that ran
            // before it cut below this window, and one after it spares what the hold covers. Right after a
            // step of the clock it takes in everything, also an answer whose count was forgotten since.
            let since = state.clock.window_start(window);
            let answers = if profiles.is_empty() {
                Vec::new()
            } else {
                let (st, name, since) = (store.clone(), b.name.clone(), since);
                tokio::task::spawn_blocking(move || scan_answers(&st, &name, &profiles, since, MAX_ANSWERS))
                    .await
                    .map_err(|e| anyhow::anyhow!("{e}"))??
            };
            hold.read(answers.iter().map(AnswerKey::of).min());
            let holds = state.lookups.scan_holds.clone();
            let me = state.alerts.clone();
            let m2 = model.clone();
            let id = b.id;
            let (ch, made_rule, done) = state
                .db
                .write(move |c| {
                    let tx = c.transaction()?;
                    let mut ch = Changes::default();
                    // The Block must still be the one claimed, of its provider's current generation
                    // (module docs); otherwise nothing is written.
                    let still: bool = tx
                        .query_row(
                            "SELECT 1 FROM lookup_blocks b JOIN lookup_providers p
                               ON p.id = b.provider_id AND p.cache_generation = b.generation
                             WHERE b.id = ?1 AND b.generation = ?2 AND b.answers_checked = 1",
                            params![id, generation],
                            |_| Ok(()),
                        )
                        .optional()?
                        .is_some();
                    if !still {
                        return Ok::<_, anyhow::Error>((ch, false, false));
                    }
                    // Its answers go into the ledger with this transaction: its hold is done.
                    drop(hold);
                    let mut made_rule = false;
                    // Each device's answers raise its own alert, for those not counted yet
                    // (module docs).
                    for (first, n) in new_by_device(&tx, &holds, &b, &answers)? {
                        made_rule |= raise_in(&me, &tx, &m2, &b, n, Answered::Device(first), &mut ch)?
                            .unwrap_or(false);
                    }
                    tx.execute("UPDATE lookup_blocks SET answers_checked = 2 WHERE id = ?1", [id])?;
                    tx.commit()?;
                    me.committed(&ch);
                    Ok((ch, made_rule, true))
                })
                .await?;
            if done {
                unfinished.retain(|x| *x != id);
            }
            state.alerts.announce(ch);
            new_rules |= made_rule;
        }
        Ok::<_, anyhow::Error>(())
    }
    .await;
    if new_rules {
        // The rules and their backfills are stored: the backfill worker copies the evidence.
        crate::logs::evidence::wake_backfills(state);
    }
    checked
}

/// Count the whole scan before grouping. Pruning after one device could
/// otherwise forget an answer that belongs to a later device in this scan.
pub fn new_by_device<'a>(
    tx: &Transaction<'_>,
    holds: &ScanHolds,
    b: &BlockInfo,
    answers: impl IntoIterator<Item = &'a AnswerRef>,
) -> rusqlite::Result<Vec<(&'a AnswerRef, usize)>> {
    let answers: Vec<_> = answers.into_iter().collect();
    let counted: Vec<CountedAnswer<'_>> = answers
        .iter()
        .map(|a| CountedAnswer {
            edge: &a.edge,
            boot: &a.boot,
            seq: a.seq,
            ts: a.ts.clone(),
        })
        .collect();
    let fresh = count_new(tx, &b.provider, &b.name, &counted, holds)?;
    let groups = by_device(fresh.into_iter().map(|i| answers[i]));
    Ok(groups
        .into_iter()
        .filter_map(|group| {
            let first = group.iter().copied().min_by_key(|a| AnswerKey::of(a))?;
            Some((first, group.len()))
        })
        .collect())
}

/// [`picket_wire::log::leads_nowhere`] for a logged answer.
pub fn leads_nowhere(qtype: &str, answers: &[String], has_target: bool) -> bool {
    let addrs = answers.iter().filter_map(|a| a.parse().ok());
    picket_wire::log::leads_nowhere(
        picket_wire::types::rtype_from_text(qtype).unwrap_or(0),
        addrs,
        has_target,
    )
}

/// The real answers of `name` in `profiles` since `since`, by the rules of
/// [`picket_wire::log::checked_answer`] and [`leads_nowhere`], newest first by [`AnswerKey`] (the order the counted
/// answers are kept in, module docs; partitions hold the hours of their records' times), at most `limit` (read-only; a partition that can't be read is skipped).
pub fn scan_answers(
    store: &crate::logs::LogStore,
    name: &str,
    profiles: &[String],
    since: jiff::Timestamp,
    limit: i64,
) -> anyhow::Result<Vec<AnswerRef>> {
    if picket_wire::QName::from_text(name)
        .is_ok_and(|n| picket_wire::reverse::is_private_reverse(n.as_name()))
    {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let since_hour = crate::logs::partition::hour_start(&since);
    let mut parts = store.list()?;
    parts.reverse();
    let profiles_json = serde_json::to_string(profiles)?;
    let since_s = crate::util::ts(&since);
    for (hour, path) in parts {
        if hour < since_hour || crate::util::sat_i64(out.len()) >= limit {
            break;
        }
        let Ok(c) = rusqlite::Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        ) else {
            continue;
        };
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort SQLite busy timeout on read-only partition"
        )]
        let _ = c.busy_timeout(Duration::from_secs(2));
        let r = (|| -> anyhow::Result<Vec<AnswerRef>> {
            let mut st = c.prepare(
                "SELECT edge_id, boot, seq, ts, profile, client_ip, device, qname,
                        selected, mac, network, assignment, refusal, device_key,
                        coalesce(qtype, ''), coalesce(answers_json, '[]'), coalesce(targets_json, '[]') <> '[]'
                 FROM events
                 WHERE qname = ?1 AND ts >= ?2 AND profile IN (SELECT value FROM json_each(?3))
                   AND rcode = 'NOERROR' AND trial_only = 0
                   AND (coalesce(step, -1) <> 0 OR coalesce(match_kind, '') NOT IN ('local', 'forward'))
                   AND (decision = 'allow' OR (decision = 'rewrite' AND (coalesce(answers_json, '[]') <> '[]'
                        OR coalesce(targets_json, '[]') <> '[]' OR coalesce(cname_json, '[]') <> '[]'
                        OR response IS NOT NULL)))
                 ORDER BY ts DESC, edge_id DESC, boot DESC, seq DESC",
            )?;
            st.query_map(params![name, since_s, profiles_json], |r| {
                let answers: Vec<String> = serde_json::from_str(&r.get::<_, String>(15)?).unwrap_or_default();
                if leads_nowhere(&r.get::<_, String>(14)?, &answers, r.get(16)?) {
                    return Ok(None);
                }
                Ok(Some(AnswerRef {
                    edge: r.get(0)?,
                    boot: r.get(1)?,
                    seq: r.get(2)?,
                    ts: r.get(3)?,
                    profile: r.get(4)?,
                    qname: r.get(7)?,
                    asker: Asker {
                        client: r.get(5)?,
                        device: r.get(6)?,
                        selected: r.get(8)?,
                        mac: r.get(9)?,
                        network: r.get(10)?,
                        assignment: r.get(11)?,
                        refusal: r.get(12)?,
                        device_key: r.get(13)?,
                    },
                }))
            })?
            .filter_map(Result::transpose)
            .take(usize::try_from(limit).unwrap_or(usize::MAX))
            .collect::<rusqlite::Result<_>>()
            .map_err(Into::into)
        })();
        match r {
            Ok(v) => out.extend(v),
            Err(e) => tracing::debug!(partition = %path.display(), error = %e, "skipping a partition"),
        }
    }
    out.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    Ok(out)
}

/// The newest Block of each of the providers `alerting` already claimed or checked for `name` in the
/// window, of the provider's current generation, for an answer that just arrived (module docs).
pub fn blocks_for_answer(
    c: &rusqlite::Connection,
    name: &str,
    alerting: &[String],
    since: &str,
) -> rusqlite::Result<Vec<BlockInfo>> {
    if alerting.is_empty() {
        return Ok(Vec::new());
    }
    let ids = serde_json::to_string(alerting).unwrap_or_else(|_| "[]".into());
    let mut st = c.prepare_cached(
        "SELECT b.id, b.provider_id, b.name, b.obtained_at, b.source, b.score, b.reason, b.detail_json
         FROM lookup_providers p JOIN lookup_blocks b ON b.id =
           (SELECT n.id FROM lookup_blocks n
            WHERE n.provider_id = p.id AND n.name = ?1 AND n.generation = p.cache_generation
              AND n.answers_checked <> 0 AND n.obtained_at >= ?2
            ORDER BY n.obtained_at DESC LIMIT 1)
         WHERE p.id IN (SELECT value FROM json_each(?3))",
    )?;
    st.query_map(params![name, since, ids], BlockInfo::of_row)?
        .collect()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    fn db() -> rusqlite::Connection {
        let mut c = rusqlite::Connection::open_in_memory().unwrap();
        crate::db::schema::create(&mut c, &crate::db::schema::CORE).unwrap();
        c
    }

    /// Answer `seq`'s time: later with every seq, or one time for all.
    fn ts(seq: i64, same: bool) -> String {
        format!("2026-11-24T10:00:00.{:06}Z", if same { 0 } else { seq })
    }

    fn key(seq: i64) -> AnswerKey {
        AnswerKey {
            ts: ts(seq, false),
            edge: "e".into(),
            boot: "b".into(),
            seq,
        }
    }

    /// Counts answers `seqs` of ("p", "n"): how many were new.
    fn count(
        c: &mut rusqlite::Connection,
        holds: &ScanHolds,
        seqs: std::ops::RangeInclusive<i64>,
        same: bool,
    ) -> usize {
        let tss: Vec<(i64, String)> = seqs.map(|s| (s, ts(s, same))).collect();
        let answers: Vec<CountedAnswer<'_>> = tss
            .iter()
            .map(|(seq, ts)| CountedAnswer {
                edge: "e",
                boot: "b",
                seq: *seq,
                ts: ts.clone(),
            })
            .collect();
        let tx = c.transaction().unwrap();
        let n = count_new(&tx, "p", "n", &answers, holds).unwrap().len();
        tx.commit().unwrap();
        n
    }

    /// The seqs kept for ("p", "n"), oldest first.
    fn kept(c: &rusqlite::Connection) -> Vec<i64> {
        let mut st = c
            .prepare(
                "SELECT seq FROM lookup_answers_counted WHERE provider_id = 'p' AND name = 'n' ORDER BY seq",
            )
            .unwrap();
        st.query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    }

    /// README §2 Bounded: with no scan running, the newest MAX_COUNTED stay.
    #[test]
    fn the_newest_are_kept_without_scans() {
        let mut c = db();
        let holds = Arc::new(ScanHolds::default());
        assert_eq!(count(&mut c, &holds, 1..=250, false), 250);
        assert_eq!(kept(&c), (51..=250).collect::<Vec<_>>());
        assert_eq!(count(&mut c, &holds, 200..=251, false), 1, "only 251 is new");
        assert_eq!(kept(&c).first(), Some(&52));
    }

    /// core.md §9 Dedupe: equal times keep the identities a scan reads first (seq, then boot and
    /// edge, descending: scan_answers' order).
    #[test]
    fn equal_times_keep_the_scan_order() {
        let mut c = db();
        let holds = Arc::new(ScanHolds::default());
        assert_eq!(count(&mut c, &holds, 1..=300, true), 300);
        assert_eq!(kept(&c), (101..=300).collect::<Vec<_>>());
    }

    /// Module docs: a scan still reading holds every identity of its name; another name's scan
    /// holds none of it; once the scan lets go the bound applies again.
    #[test]
    fn a_reading_scan_holds_every_identity_of_its_name() {
        let mut c = db();
        let holds = Arc::new(ScanHolds::default());
        let other = holds.hold("p", "other");
        let hold = holds.hold("p", "n");
        assert_eq!(count(&mut c, &holds, 1..=250, false), 250);
        assert_eq!(kept(&c).len(), 250, "nothing forgotten while the scan reads");
        drop(hold);
        assert_eq!(count(&mut c, &holds, 251..=251, false), 1);
        assert_eq!(kept(&c), (52..=251).collect::<Vec<_>>());
        drop(other);
        assert_eq!(holds.spared("p", "n"), Spared::Nothing);
        assert!(holds.lock().is_empty(), "no hold is left behind");
    }

    /// Module docs, at the boundary: a scan that read answers from 31 up holds 31 and later; 30,
    /// just below, is forgotten past the bound; with two scans the older answer holds.
    #[test]
    fn a_scan_holds_from_its_oldest_answer_up() {
        let mut c = db();
        let holds = Arc::new(ScanHolds::default());
        assert_eq!(count(&mut c, &holds, 1..=200, false), 200);
        let hold = holds.hold("p", "n");
        hold.read(Some(key(31)));
        let newer = holds.hold("p", "n");
        newer.read(Some(key(150)));
        assert_eq!(count(&mut c, &holds, 201..=260, false), 60);
        assert_eq!(kept(&c), (31..=260).collect::<Vec<_>>());
        assert_eq!(count(&mut c, &holds, 31..=31, false), 0, "31 still counts once");
        drop(hold);
        assert_eq!(count(&mut c, &holds, 261..=261, false), 1);
        assert_eq!(
            kept(&c),
            (62..=261).collect::<Vec<_>>(),
            "the later scan holds from 150 only"
        );
        drop(newer);
        // A scan that read nothing holds nothing.
        let empty = holds.hold("p", "n");
        empty.read(None);
        assert_eq!(holds.spared("p", "n"), Spared::Nothing);
    }

    /// C11 (module docs): retention's age cut spares what running scans hold: every identity of
    /// a name whose scan still reads, and from a scan's oldest answer up; other names' old
    /// identities go, and so do a name's once its scan lets go.
    #[test]
    fn retention_spares_what_running_scans_hold() {
        let mut c = db();
        let holds = Arc::new(ScanHolds::default());
        assert_eq!(count(&mut c, &holds, 1..=10, false), 10);
        {
            let tx = c.transaction().unwrap();
            for seq in 1..=3 {
                tx.execute(
                    "INSERT INTO lookup_answers_counted(provider_id, name, edge_id, boot, seq, ts)
                     VALUES ('p', 'other', 'e', 'b', ?1, ?2)",
                    params![seq, ts(seq, false)],
                )
                .unwrap();
            }
            tx.commit().unwrap();
        }
        // Everything up to seq 6 is past the window's edge.
        let cut = ts(7, false);
        let forget = |c: &mut rusqlite::Connection, holds: &ScanHolds| {
            let tx = c.transaction().unwrap();
            let n = forget_counted_in(&tx, &cut, holds).unwrap();
            tx.commit().unwrap();
            n
        };
        let reading = holds.hold("p", "n");
        assert_eq!(forget(&mut c, &holds), 3, "only the other name's go");
        assert_eq!(
            kept(&c),
            (1..=10).collect::<Vec<_>>(),
            "a reading scan holds them all"
        );
        reading.read(Some(key(4)));
        assert_eq!(
            forget(&mut c, &holds),
            3,
            "1 to 3, below the scan's oldest answer"
        );
        assert_eq!(kept(&c), (4..=10).collect::<Vec<_>>());
        drop(reading);
        assert_eq!(forget(&mut c, &holds), 3);
        assert_eq!(kept(&c), (7..=10).collect::<Vec<_>>());
    }

    /// README §2 Bounded: a hold yields past MAX_COUNTED_HELD.
    #[test]
    fn a_hold_yields_past_its_bound() {
        let mut c = db();
        let holds = Arc::new(ScanHolds::default());
        let _hold = holds.hold("p", "n");
        let n = MAX_COUNTED_HELD + 10;
        assert_eq!(count(&mut c, &holds, 1..=n, false), n as usize);
        assert_eq!(kept(&c), (11..=n).collect::<Vec<_>>());
    }

    /// Answers no record holds: one row per (name, profile, edge) counting them, its first and
    /// last time; past MAX_UNRECORDED_ROWS the rows seen longest ago go (README §2 Bounded).
    #[test]
    fn unrecorded_answers_are_counted_per_row_and_bounded() {
        let mut c = db();
        let tx = c.transaction().unwrap();
        assert!(note_unrecorded_in(&tx, "a.example", "kids", "e1", &ts(5, false)).unwrap());
        assert!(!note_unrecorded_in(&tx, "a.example", "kids", "e1", &ts(3, false)).unwrap());
        assert!(!note_unrecorded_in(&tx, "a.example", "kids", "e1", &ts(9, false)).unwrap());
        assert!(note_unrecorded_in(&tx, "a.example", "kids", "e2", &ts(1, false)).unwrap());
        let row: (String, String, i64) = tx
            .query_row(
                "SELECT first_seen, last_seen, count FROM lookup_unrecorded WHERE edge_id = 'e1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(row, (ts(3, false), ts(9, false), 3));
        for i in 0..MAX_UNRECORDED_ROWS {
            note_unrecorded_in(&tx, &format!("n{i}.example"), "kids", "e1", &ts(100 + i, false)).unwrap();
        }
        assert_eq!(bound_unrecorded_in(&tx).unwrap(), 2, "the two rows seen first go");
        let n: i64 = tx
            .query_row(
                "SELECT count(*) FROM lookup_unrecorded WHERE name = 'a.example'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 0);
        assert_eq!(bound_unrecorded_in(&tx).unwrap(), 0);
    }

    /// Answers of an upstream that blocks the name aren't found, nor do they take the place of a real
    /// one before them.
    #[test]
    fn scan_answers_passes_over_answers_that_lead_nowhere() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::logs::LogStore::new(dir.path());
        let at = jiff::Timestamp::from_second(1_800_000_123).unwrap();
        let hour = crate::logs::partition::hour_start(&at);
        let part = store.open(&hour, true).unwrap().unwrap();
        for (seq, (qtype, answers)) in (1..).zip([
            ("AAAA", r#"["2001:db8::7"]"#),
            ("A", r#"["0.0.0.0"]"#),
            ("AAAA", r#"["::"]"#),
            ("HTTPS", "[]"),
        ]) {
            part.conn
                .execute(
                    "INSERT INTO events(edge_id, boot, seq, ts, profile, client_ip, qname, qtype, decision, rcode,
                         answers_json)
                     VALUES ('e1', 'b1', ?1, ?2, 'kids', '192.0.2.10', 'bad.example', ?3, 'allow', 'NOERROR', ?4)",
                    params![
                        seq,
                        crate::util::ts(&(at + jiff::SignedDuration::from_secs(seq))),
                        qtype,
                        answers
                    ],
                )
                .unwrap();
        }
        drop(part);
        let found = scan_answers(&store, "bad.example", &["kids".to_string()], at, 1).unwrap();
        assert_eq!(found.iter().map(|a| a.seq).collect::<Vec<_>>(), [1]);
    }

    #[test]
    fn scan_answers_reads_device_columns() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::logs::LogStore::new(dir.path());
        let at = jiff::Timestamp::from_second(1_800_000_123).unwrap();
        let hour = crate::logs::partition::hour_start(&at);
        let part = store.open(&hour, true).unwrap().unwrap();
        let at_s = crate::util::ts(&at);
        part.conn
            .execute(
                "INSERT INTO events(
                     edge_id, boot, seq, ts, profile, client_ip, device, qname, qtype,
                     decision, rcode, selected, mac, network, assignment, refusal, device_key
                 ) VALUES (
                     'e1', 'b1', 7, ?1, 'kids', '192.0.2.10', 'tablet', 'bad.example', 'A',
                     'allow', 'NOERROR', 'group_profile', 'aa:00:00:00:00:01', 'lan',
                     'asgn-1', NULL, 'mac:aa:00:00:00:00:01'
                 )",
                [&at_s],
            )
            .unwrap();
        drop(part);

        let profiles = ["kids".to_string()];
        let since = at - jiff::SignedDuration::from_secs(60);
        let found = scan_answers(&store, "bad.example", &profiles, since, 10).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].edge, "e1");
        assert_eq!(found[0].seq, 7);
        assert_eq!(found[0].asker.selected.as_deref(), Some("group_profile"));
        assert_eq!(found[0].asker.mac.as_deref(), Some("aa:00:00:00:00:01"));
        assert_eq!(found[0].asker.network.as_deref(), Some("lan"));
        assert_eq!(found[0].asker.assignment.as_deref(), Some("asgn-1"));
        assert_eq!(found[0].asker.refusal, None);
        assert_eq!(
            found[0].asker.device_key.as_deref(),
            Some("mac:aa:00:00:00:00:01")
        );
    }
}
