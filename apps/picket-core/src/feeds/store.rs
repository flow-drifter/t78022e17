//! Feed state in `core.db` (storage.md §3): `feed_state`, `feed_provider_state`, `feed_runs`,
//! `feed_provider_checks`, `feed_checks`, `feed_changes`, rate-limit pauses. Plain functions over a
//! connection or a transaction, so the callers decide what commits together.

use jiff::Timestamp;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;

use super::schedule;
use super::types::{IngestParams, ParseSummary, PolicyCounts, RunKind, RunStatus, TypeCounts};
use crate::config::model::Trigger;
use crate::modules::download::{ChangeTime, LastRun, Listing};
use crate::util::{parse_ts, ts};

/// One feed's scheduler state.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FeedState {
    pub last: Option<LastRun>,
    pub next_check_at: Option<Timestamp>,
    pub last_check_at: Option<Timestamp>,
    pub last_ok_at: Option<Timestamp>,
    pub failures: u32,
    pub failing_since: Option<Timestamp>,
    pub held_since: Option<Timestamp>,
    pub expires_s: Option<u64>,
    pub last_download_at: Option<Timestamp>,
    /// The feed model's ask (feed-scheduling.md §5).
    pub next_ask_at: Option<Timestamp>,
    /// The current model epoch's start (feed-scheduling.md §4).
    pub epoch_at: Option<Timestamp>,
    /// The content hash of its last download in the epoch (feed-scheduling.md §3).
    pub seen_blake3: Option<String>,
    /// The staleness reference frozen at its last change (feed-scheduling.md §8).
    pub stale_ref: Option<String>,
    /// When the epoch's warm start was read (feed-scheduling.md §6).
    pub warm_started_at: Option<Timestamp>,
    /// The start of the span that warm start read (its first `bootstrap` check).
    pub warm_span_at: Option<Timestamp>,
    /// Persisted format confirmed for this feed; later downloads incompatible with it are rejected.
    pub confirmed_format: Option<String>,
    /// The successful checks in a row whose run isn't stored yet.
    pub run_owed: u32,
}

/// How often a start takes up a run that a stop interrupted: one that stops core each time (it
/// runs out of memory) must not do so for ever.
const MAX_OWED_STARTS: u32 = 3;

/// How far `last_check` is ahead of `now`: the clock was set back since.
fn ahead(last_check: Option<Timestamp>, now: Timestamp) -> Option<jiff::SignedDuration> {
    last_check
        .map(|t| t.duration_since(now))
        .filter(jiff::SignedDuration::is_positive)
}

impl FeedState {
    /// The state for a schedule reckoned at `now`. Times that a clock dated ahead move back with it, as
    /// the running schedule does ([`super::follow_clock_back`]). A download dated later than now says
    /// nothing about when the next one may come.
    pub fn at(mut self, now: Timestamp) -> Self {
        if let Some(by) = ahead(self.last_check_at, now) {
            let back = |t: Timestamp| picket_api::time::saturating_sub(t, by);
            self.next_ask_at = self.next_ask_at.map(back);
        }
        self.last_check_at = self.last_check_at.map(|t| t.min(now));
        self.last_ok_at = self.last_ok_at.map(|t| t.min(now));
        self.failing_since = self.failing_since.map(|t| t.min(now));
        self.last_download_at = self.last_download_at.filter(|t| *t <= now);
        self
    }

    /// The last check found something, and core stopped before its run was stored: the feed is
    /// checked again at the start.
    pub fn owes_run(&self) -> bool {
        (1..=MAX_OWED_STARTS).contains(&self.run_owed)
    }

    /// When the source is asked again for a run that ended at `at` without being stored: after the
    /// backoff of a failed check, and under `cron` not before the list's `! Expires:` allows.
    pub fn owed_ask(&self, trigger: &Trigger, at: Timestamp) -> Option<Timestamp> {
        if self.run_owed == 0 {
            return None;
        }
        let retry = picket_api::time::saturating_add(at, schedule::backoff(self.run_owed));
        let floor = schedule::expires_floor(self.last_download_at, self.expires_s)
            .filter(|_| matches!(trigger, Trigger::Cron { .. }));
        Some(floor.map_or(retry, |f| f.max(retry)))
    }
}

fn t(s: Option<String>) -> Option<Timestamp> {
    s.as_deref().and_then(parse_ts)
}

pub fn load_state(c: &Connection, feed: &str) -> rusqlite::Result<FeedState> {
    Ok(c.query_row(
        "SELECT last_json, next_check_at, last_check_at, last_ok_at, failures, failing_since, held_since,
                expires_s, last_download_at, next_ask_at, epoch_at, seen_blake3, stale_ref_json, warm_started_at,
                warm_span_at, confirmed_format, run_owed
         FROM feed_state WHERE feed_id = ?1",
        [feed],
        |r| {
            Ok(FeedState {
                last: r
                    .get::<_, Option<String>>(0)?
                    .and_then(|s| serde_json::from_str(&s).ok()),
                next_check_at: t(r.get(1)?),
                last_check_at: t(r.get(2)?),
                last_ok_at: t(r.get(3)?),
                failures: u32::try_from(r.get::<_, i64>(4)?.clamp(0, i64::from(u32::MAX))).unwrap_or(u32::MAX),
                failing_since: t(r.get(5)?),
                held_since: t(r.get(6)?),
                expires_s: r.get::<_, Option<i64>>(7)?.map(crate::util::nonneg),
                last_download_at: t(r.get(8)?),
                next_ask_at: t(r.get(9)?),
                epoch_at: t(r.get(10)?),
                seen_blake3: r.get(11)?,
                stale_ref: r.get(12)?,
                warm_started_at: t(r.get(13)?),
                warm_span_at: t(r.get(14)?),
                confirmed_format: r.get(15)?,
                run_owed: u32::try_from(r.get::<_, i64>(16)?).unwrap_or(u32::MAX),
            })
        },
    )
    .optional()?
    .unwrap_or_default())
}

/// The start of a feed's history the learner uses: the later of 60 days ago and its epoch's
/// start (feed-scheduling.md §4).
pub fn history_since(c: &Connection, feed: &str, now: Timestamp) -> rusqlite::Result<Timestamp> {
    let epoch: Option<String> = c
        .query_row(
            "SELECT epoch_at FROM feed_state WHERE feed_id = ?1",
            [feed],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    let floor = now - jiff::SignedDuration::from_hours(24 * 60);
    Ok(epoch
        .as_deref()
        .and_then(parse_ts)
        .map_or(floor, |e| e.max(floor)))
}

pub fn set_ask(c: &Connection, feed: &str, at: Option<Timestamp>) -> rusqlite::Result<()> {
    set_state_column(c, feed, "next_ask_at", at.as_ref().map(ts))
}

pub fn set_seen_blake3(c: &Connection, feed: &str, b3: &str) -> rusqlite::Result<()> {
    set_state_column(c, feed, "seen_blake3", b3)
}

pub fn set_stale_ref(c: &Connection, feed: &str, r: Option<&str>) -> rusqlite::Result<()> {
    set_state_column(c, feed, "stale_ref_json", r)
}

pub fn set_warm_started(c: &Connection, feed: &str, at: Timestamp) -> rusqlite::Result<()> {
    set_state_column(c, feed, "warm_started_at", ts(&at))
}

/// Records where the epoch's warm start began (feed-scheduling.md §6), so rebuilds and backtests
/// replay its span ([`super::schedule::epoch_observations`]).
pub fn set_warm_span(c: &Connection, feed: &str, at: Option<Timestamp>) -> rusqlite::Result<()> {
    set_state_column(c, feed, "warm_span_at", at.as_ref().map(ts))
}

pub fn set_confirmed_format(c: &Connection, feed: &str, fmt: Option<&str>) -> rusqlite::Result<()> {
    set_state_column(c, feed, "confirmed_format", fmt)
}

/// The `$ctag` value of each profile.
pub fn profile_tags(c: &Connection) -> rusqlite::Result<Vec<String>> {
    c.prepare("SELECT id FROM profiles")?
        .query_map([], |r| {
            Ok(picket_api::unifi::profile_ctag(&r.get::<_, String>(0)?))
        })?
        .collect()
}

pub fn confirmed_format(c: &Connection, feed: &str) -> rusqlite::Result<Option<String>> {
    Ok(c.query_row(
        "SELECT confirmed_format FROM feed_state WHERE feed_id = ?1",
        [feed],
        |r| r.get(0),
    )
    .optional()?
    .flatten())
}

/// Content-based format probe / confirmation state for one file of a feed provider.
#[derive(Clone, Debug, PartialEq, Serialize, schemars::JsonSchema)]
pub struct ProviderFileFormat {
    pub detected_format: Option<String>,
    /// `detected`, `empty`, `ambiguous`, `unrecognized`, `unsupported`, or `unknown`.
    pub outcome: String,
    pub candidates: Vec<String>,
    pub confirmed_format: Option<String>,
    pub probed_at: Option<String>,
    /// The file's lines are addresses and CIDR blocks alone, but for a few.
    pub addresses_only: bool,
    /// Why the file couldn't be read, or what it is if that is unsupported, since when, and whether it
    /// was over the download limit since.
    pub error: Option<String>,
    pub failed_since: Option<String>,
    pub over_limit: bool,
}

pub fn load_provider_file_formats(
    c: &Connection,
    provider_id: &str,
) -> rusqlite::Result<std::collections::HashMap<String, ProviderFileFormat>> {
    let mut st = c.prepare(
        "SELECT file, detected_format, outcome, candidates_json, confirmed_format, probed_at,
                addresses_only, error, failed_since, over_limit
         FROM feed_provider_file_formats WHERE provider_id = ?1",
    )?;
    let rows = st.query_map([provider_id], |r| {
        let file: String = r.get(0)?;
        let candidates_json: String = r.get(3)?;
        let candidates: Vec<String> = serde_json::from_str(&candidates_json).unwrap_or_default();
        Ok((
            file,
            ProviderFileFormat {
                detected_format: r.get(1)?,
                outcome: r.get(2)?,
                candidates,
                confirmed_format: r.get(4)?,
                probed_at: r.get(5)?,
                addresses_only: r.get(6)?,
                error: r.get(7)?,
                failed_since: r.get(8)?,
                over_limit: r.get(9)?,
            },
        ))
    })?;
    let mut out = std::collections::HashMap::new();
    for row in rows {
        let (k, v) = row?;
        out.insert(k, v);
    }
    Ok(out)
}

/// What each candidate format made of `file` when it was probed.
pub fn provider_file_previews(
    c: &Connection,
    provider_id: &str,
    file: &str,
) -> rusqlite::Result<Vec<super::check::FormatPreview>> {
    let json: Option<String> = c
        .query_row(
            "SELECT previews_json FROM feed_provider_file_formats WHERE provider_id = ?1 AND file = ?2",
            [provider_id, file],
            |r| r.get(0),
        )
        .optional()?;
    Ok(json_or_default(json))
}

pub fn upsert_provider_file_probe(
    c: &Connection,
    provider_id: &str,
    probe: &super::check::FileFormatProbe,
    probed_at: &str,
) -> rusqlite::Result<()> {
    let cands_json = serde_json::to_string(&probe.candidates).unwrap_or_else(|_| "[]".into());
    let previews_json = serde_json::to_string(&probe.previews).unwrap_or_else(|_| "[]".into());
    c.execute(
        "INSERT INTO feed_provider_file_formats
             (provider_id, file, detected_format, outcome, candidates_json, probed_at,
              addresses_only, previews_json, error, failed_since, over_limit)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, CASE WHEN ?4 = 'error' THEN ?6 END, ?10)
         ON CONFLICT(provider_id, file) DO UPDATE SET
             detected_format = excluded.detected_format,
             outcome = excluded.outcome,
             candidates_json = excluded.candidates_json,
             probed_at = excluded.probed_at,
             addresses_only = excluded.addresses_only,
             previews_json = excluded.previews_json,
             error = excluded.error,
             failed_since = CASE WHEN excluded.outcome = 'error'
                                 THEN min(coalesce(failed_since, excluded.failed_since), excluded.failed_since) END,
             over_limit = excluded.outcome = 'error' AND (over_limit OR excluded.over_limit)",
        params![
            provider_id,
            probe.file,
            probe.detected_format,
            probe.outcome,
            cands_json,
            probed_at,
            probe.addresses_only,
            previews_json,
            probe.error,
            probe.over_limit
        ],
    )?;
    Ok(())
}

/// Deletes the probe records of files that are not in `listed`, a whole listing of the provider,
/// but for those with a confirmed format and those a feed reads.
pub(super) fn forget_unlisted_probes(
    c: &Connection,
    provider_id: &str,
    listed: &[String],
) -> anyhow::Result<()> {
    c.execute(
        "DELETE FROM feed_provider_file_formats
         WHERE provider_id = ?1 AND confirmed_format IS NULL
           AND file NOT IN (SELECT value FROM json_each(?2))
           AND NOT EXISTS (SELECT 1 FROM feeds f
                           WHERE f.provider_id = ?1 AND f.file = feed_provider_file_formats.file)",
        params![provider_id, serde_json::to_string(listed)?],
    )?;
    Ok(())
}

pub fn set_provider_file_confirmed(
    c: &Connection,
    provider_id: &str,
    file: &str,
    confirmed_format: &str,
) -> rusqlite::Result<()> {
    c.execute(
        "INSERT INTO feed_provider_file_formats
             (provider_id, file, outcome, candidates_json, confirmed_format)
         VALUES (?1, ?2, 'detected', '[]', ?3)
         ON CONFLICT(provider_id, file) DO UPDATE SET
             confirmed_format = excluded.confirmed_format",
        params![provider_id, file, confirmed_format],
    )?;
    Ok(())
}

/// Long-retention daily feed summary row (`feed_daily_summaries`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct FeedDailySummary {
    pub feed_id: String,
    pub day: String,
    pub added: u64,
    pub removed: u64,
    pub active_total: u64,
    pub active_signatures: u64,
    pub applied_runs: u64,
    pub held_runs: u64,
    pub rejected_runs: u64,
    pub parse_errors: u64,
    pub updated_at: String,
}

#[expect(
    clippy::too_many_arguments,
    reason = "flat SQL column upsert for daily summaries"
)]
pub fn upsert_daily_summary(
    c: &Connection,
    feed_id: &str,
    day: &str,
    added: u64,
    removed: u64,
    active_total: u64,
    active_signatures: u64,
    applied_inc: u64,
    held_inc: u64,
    rejected_inc: u64,
    parse_errors: u64,
    updated_at: &str,
) -> rusqlite::Result<()> {
    c.execute(
        "INSERT INTO feed_daily_summaries
             (feed_id, day, added, removed, active_total, active_signatures,
              applied_runs, held_runs, rejected_runs, parse_errors, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
         ON CONFLICT(feed_id, day) DO UPDATE SET
             added = feed_daily_summaries.added + excluded.added,
             removed = feed_daily_summaries.removed + excluded.removed,
             active_total = excluded.active_total,
             active_signatures = excluded.active_signatures,
             applied_runs = feed_daily_summaries.applied_runs + excluded.applied_runs,
             held_runs = feed_daily_summaries.held_runs + excluded.held_runs,
             rejected_runs = feed_daily_summaries.rejected_runs + excluded.rejected_runs,
             parse_errors = feed_daily_summaries.parse_errors + excluded.parse_errors,
             updated_at = excluded.updated_at",
        params![
            feed_id,
            day,
            crate::util::sat_i64(added),
            crate::util::sat_i64(removed),
            crate::util::sat_i64(active_total),
            crate::util::sat_i64(active_signatures),
            crate::util::sat_i64(applied_inc),
            crate::util::sat_i64(held_inc),
            crate::util::sat_i64(rejected_inc),
            crate::util::sat_i64(parse_errors),
            updated_at,
        ],
    )?;
    Ok(())
}

pub fn query_daily_summaries(
    c: &Connection,
    feed_id: Option<&str>,
    from_day: Option<&str>,
    to_day: Option<&str>,
) -> rusqlite::Result<Vec<FeedDailySummary>> {
    let mut st = c.prepare(
        "SELECT feed_id, day, added, removed, active_total, active_signatures,
                applied_runs, held_runs, rejected_runs, parse_errors, updated_at
         FROM feed_daily_summaries
         WHERE (?1 IS NULL OR feed_id = ?1)
           AND (?2 IS NULL OR day >= ?2)
           AND (?3 IS NULL OR day <= ?3)
         ORDER BY day DESC, feed_id ASC
         LIMIT 5000",
    )?;
    let rows = st.query_map(params![feed_id, from_day, to_day], |r| {
        Ok(FeedDailySummary {
            feed_id: r.get(0)?,
            day: r.get(1)?,
            added: crate::util::nonneg(r.get(2)?),
            removed: crate::util::nonneg(r.get(3)?),
            active_total: crate::util::nonneg(r.get(4)?),
            active_signatures: crate::util::nonneg(r.get(5)?),
            applied_runs: crate::util::nonneg(r.get(6)?),
            held_runs: crate::util::nonneg(r.get(7)?),
            rejected_runs: crate::util::nonneg(r.get(8)?),
            parse_errors: crate::util::nonneg(r.get(9)?),
            updated_at: r.get(10)?,
        })
    })?;
    rows.collect()
}

/// One feed provider's durable state (storage.md §3 `feed_provider_state`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProviderState {
    pub state: Option<serde_json::Value>,
    pub listing: Option<Listing>,
    pub next_check_at: Option<Timestamp>,
    pub due_cause: Option<String>,
    pub nudged_at: Option<Timestamp>,
    pub k: Option<f64>,
    /// The last SQS nudge and the id of the message that made it.
    pub last_nudge_at: Option<Timestamp>,
    pub last_nudge_message: Option<String>,
    pub creation_gen: Option<i64>,
    pub proxy_gen: i64,
    pub source_gen: Option<i64>,
    pub last_check_at: Option<Timestamp>,
    pub last_ok_at: Option<Timestamp>,
    pub failing_since: Option<Timestamp>,
    /// Consecutive checks that failed as a whole or in every file.
    pub failures: u32,
    pub check_started_at: Option<Timestamp>,
    /// Consecutive checks before that one which core didn't survive.
    pub cut_offs: u32,
    pub schedule_dirty: bool,
    pub nudge_seq: i64,
    pub sqs_overflow_seq: i64,
    pub sqs_failures: u32,
    pub sqs_retry_at: Option<Timestamp>,
    /// Since when its checks read the preset's backup ([`super::source`]); then why they don't read the first
    /// source, and when that was asked last.
    pub backup_since: Option<Timestamp>,
    pub first_error: Option<String>,
    pub first_tried_at: Option<Timestamp>,
}

impl ProviderState {
    /// The full check that is still to come for a file the last one missed, where the module receives messages.
    pub fn full_check_outstanding(&self) -> Option<super::Cause> {
        let stored = self.due_cause.as_deref().map(super::Cause::parse);
        stored.filter(|c| *c != super::Cause::Sqs)
    }

    /// When a check began to run its module that never ended: core was ended meanwhile, perhaps because of it. It
    /// ends once its feeds are recorded too ([`check_ended`]). An orderly stop leaves none
    /// ([`forget_open_checks`]).
    pub fn cut_off(&self) -> Option<Timestamp> {
        self.check_started_at
    }

    /// As [`FeedState::at`]. The trigger's next time counted from a check dated ahead is unknown.
    pub fn at(mut self, now: Timestamp) -> Self {
        if let Some(by) = ahead(self.last_check_at, now) {
            let back = |t: Timestamp| picket_api::time::saturating_sub(t, by);
            self.next_check_at = None;
            self.sqs_retry_at = self.sqs_retry_at.map(back);
        }
        self.last_check_at = self.last_check_at.map(|t| t.min(now));
        self.check_started_at = self.check_started_at.map(|t| t.min(now));
        self.last_ok_at = self.last_ok_at.map(|t| t.min(now));
        self
    }
}

/// Stores that a check runs its module from now on, and counts the check before if core didn't survive that one.
/// Until it has ended its cause stays too, for the next start to repeat it. But an edit of the selection since `list_gen`
/// has stored its own cause, for the check after this one.
/// `false` when core is stopping: the check is over. That is under the same lock as [`forget_open_checks`], or a
/// start stored after it would stay.
pub async fn check_begins(
    state: &crate::state::SharedState,
    provider: String,
    cause: super::Cause,
    list_gen: Option<i64>,
) -> anyhow::Result<bool> {
    let s = state.clone();
    let begin = move |c: &mut rusqlite::Connection| {
        if s.shutdown.is_cancelled() {
            return Ok(false);
        }
        let cut_off = s.feeds.cut_off_providers().contains(&provider);
        let cause = provider_list_current(c, &provider, list_gen)?.then_some(cause.as_str());
        c.execute(
            "UPDATE feed_provider_state SET check_started_at = ?2, cut_offs = cut_offs + ?3,
                due_cause = coalesce(?4, due_cause)
             WHERE provider_id = ?1",
            params![provider, ts(&s.clock.now()), cut_off, cause],
        )?;
        s.feeds.counted_cut_off(&provider);
        Ok::<_, anyhow::Error>(true)
    };
    state.db.write(begin).await
}

/// The check of `provider` has ended, and all that it found is recorded. Only this ends a row of checks that core
/// didn't survive: recording the feeds can be what ends core, too.
///
/// A cause of the trigger goes, unless the module `receives_messages`: one that stays there asks for a full check
/// ([`ProviderState::full_check_outstanding`]).
pub async fn check_ended(
    state: &crate::state::SharedState,
    provider: String,
    receives_messages: bool,
) -> anyhow::Result<()> {
    let s = state.clone();
    let end = move |c: &mut rusqlite::Connection| {
        // At a stop [`forget_open_checks`] looks after it. And a check that didn't begin leaves what is stored of
        // those before, which core didn't survive.
        if !s.shutdown.is_cancelled() && !s.feeds.cut_off_providers().contains(&provider) {
            c.execute(
                "UPDATE feed_provider_state SET check_started_at = NULL, cut_offs = 0,
                    due_cause = CASE WHEN ?2 THEN due_cause
                                     ELSE nullif(nullif(due_cause, 'trigger'), 'backstop') END
                 WHERE provider_id = ?1 AND check_started_at IS NOT NULL",
                params![provider, receives_messages],
            )?;
        }
        Ok::<_, anyhow::Error>(())
    };
    state.db.write(end).await
}

/// For an orderly stop: the checks that it cuts off didn't fail. Those that an earlier end of core cut off, and that wait for their next try, stay.
pub async fn forget_open_checks(state: &crate::state::SharedState) -> anyhow::Result<usize> {
    let feeds = state.clone();
    let forget = move |c: &mut rusqlite::Connection| {
        let waiting = serde_json::to_string(&feeds.feeds.cut_off_providers())?;
        Ok::<_, anyhow::Error>(c.execute(
            "UPDATE feed_provider_state SET check_started_at = NULL
             WHERE check_started_at IS NOT NULL AND provider_id NOT IN (SELECT value FROM json_each(?1))",
            [waiting],
        )?)
    };
    state.db.write(forget).await
}

/// A stored listing (`feed_provider_state.listing_json`) without any empty or blank path: no file
/// name is either, so none shows, counts or is selected.
pub fn parse_listing(json: &str) -> Option<Listing> {
    let mut l: Listing = serde_json::from_str(json).ok()?;
    l.files.retain(|f| !f.trim().is_empty());
    Some(l)
}

pub fn load_provider_state(c: &Connection, provider: &str) -> rusqlite::Result<ProviderState> {
    Ok(c.query_row(
        "SELECT state_json, listing_json, next_check_at, due_cause, nudged_at, k, last_nudge_at, source_gen,
                last_check_at, last_ok_at, failing_since, check_started_at, schedule_dirty, last_nudge_message,
                nudge_seq, sqs_overflow_seq, sqs_failures, sqs_retry_at, creation_gen, coalesce(proxy_gen, 0), failures, cut_offs,
                backup_since, first_error, first_tried_at
         FROM feed_provider_state WHERE provider_id = ?1",
        [provider],
        |r| {
            Ok(ProviderState {
                state: r
                    .get::<_, Option<String>>(0)?
                    .and_then(|s| serde_json::from_str(&s).ok()),
                listing: r.get::<_, Option<String>>(1)?.and_then(|s| parse_listing(&s)),
                next_check_at: t(r.get(2)?),
                due_cause: r.get(3)?,
                nudged_at: t(r.get(4)?),
                k: r.get(5)?,
                last_nudge_at: t(r.get(6)?),
                last_nudge_message: r.get(13)?,
                creation_gen: r.get(18)?,
                proxy_gen: r.get(19)?,
                source_gen: r.get(7)?,
                last_check_at: t(r.get(8)?),
                last_ok_at: t(r.get(9)?),
                failing_since: t(r.get(10)?),
                failures: u32::try_from(r.get::<_, i64>(20)?.max(0)).unwrap_or(u32::MAX),
                check_started_at: t(r.get(11)?),
                cut_offs: u32::try_from(r.get::<_, i64>(21)?.max(0)).unwrap_or(u32::MAX),
                schedule_dirty: r.get::<_, i64>(12)? != 0,
                nudge_seq: r.get(14)?,
                sqs_overflow_seq: r.get(15)?,
                sqs_failures: u32::try_from(r.get::<_, i64>(16)?.max(0)).unwrap_or(u32::MAX),
                sqs_retry_at: t(r.get(17)?),
                backup_since: t(r.get(22)?),
                first_error: r.get(23)?,
                first_tried_at: t(r.get(24)?),
            })
        },
    )
    .optional()?
    .unwrap_or_default())
}

/// Stores which source a check at `now` read, and why not the first one if it asked that. Gives why that
/// one isn't read, as now stored.
pub fn set_source(
    c: &Connection,
    provider: &str,
    backup: bool,
    first_error: Option<&str>,
    now: Timestamp,
) -> rusqlite::Result<Option<String>> {
    if !backup {
        end_backup(c, provider)?;
        return Ok(None);
    }
    c.query_row(
        "UPDATE feed_provider_state SET backup_since = coalesce(backup_since, ?2),
            first_tried_at = iif(?3 IS NULL, first_tried_at, ?2), first_error = coalesce(?3, first_error)
         WHERE provider_id = ?1 RETURNING first_error",
        params![provider, ts(&now), first_error],
        |r| r.get(0),
    )
}

/// The provider's checks read its own source again.
pub fn end_backup(c: &Connection, provider: &str) -> rusqlite::Result<()> {
    c.execute(
        "UPDATE feed_provider_state SET backup_since = NULL, first_error = NULL, first_tried_at = NULL
         WHERE provider_id = ?1 AND backup_since IS NOT NULL",
        [provider],
    )?;
    Ok(())
}

/// A provider's last weekly `k` choice ([`super::schedule::KChoiceRecord`]).
pub fn load_k_choice(
    c: &Connection,
    provider: &str,
) -> rusqlite::Result<Option<super::schedule::KChoiceRecord>> {
    let j: Option<Option<String>> = c
        .query_row(
            "SELECT k_choice_json FROM feed_provider_state WHERE provider_id = ?1",
            [provider],
            |r| r.get(0),
        )
        .optional()?;
    Ok(j.flatten().and_then(|s| serde_json::from_str(&s).ok()))
}

/// Records a provider's weekly `k` choice: `k` (what its checks use) and the record of how the
/// budget shaped it.
pub fn set_k_choice(
    c: &Connection,
    provider: &str,
    k: f64,
    record: &super::schedule::KChoiceRecord,
) -> rusqlite::Result<()> {
    ensure_provider_state(c, provider)?;
    let j = serde_json::to_string(record).unwrap_or_default();
    c.execute(
        "UPDATE feed_provider_state SET k = ?2, k_choice_json = ?3 WHERE provider_id = ?1",
        params![provider, k, j],
    )?;
    Ok(())
}

/// Every provider's state (start-up).
pub fn load_provider_states(c: &Connection) -> rusqlite::Result<Vec<(String, ProviderState)>> {
    let mut st = c.prepare("SELECT provider_id FROM feed_provider_state")?;
    let ids: Vec<String> = st.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
    ids.into_iter()
        .map(|id| load_provider_state(c, &id).map(|s| (id, s)))
        .collect()
}

pub fn ensure_provider_state(c: &Connection, provider: &str) -> rusqlite::Result<()> {
    c.execute(
        "INSERT INTO feed_provider_state(provider_id) VALUES (?1) ON CONFLICT(provider_id) DO NOTHING",
        [provider],
    )?;
    Ok(())
}

/// Gives a provider a new source generation (its `module` or `config` changed), in the caller's
/// transaction, as [`new_source_gen`] does for a feed.
pub fn new_provider_source_gen(c: &Connection, provider: &str) -> rusqlite::Result<i64> {
    let g = next_generation(c, &format!("provider:{provider}"))?;
    ensure_provider_state(c, provider)?;
    c.execute(
        "UPDATE feed_provider_state SET source_gen = ?2, creation_gen = coalesce(creation_gen, ?2) WHERE provider_id = ?1",
        params![provider, g],
    )?;
    Ok(g)
}

/// Gives a provider a new selection generation (its `module`, `config`, `files` or `exclude`
/// changed), in the caller's transaction: a check that read an older one stores no provider
/// state or listing and adds no feeds (feeds.md §3 "Editing a feed provider", providers.md §2
/// Listing).
pub fn new_provider_list_gen(c: &Connection, provider: &str) -> rusqlite::Result<i64> {
    let g = next_generation(c, &format!("provider-list:{provider}"))?;
    ensure_provider_state(c, provider)?;
    c.execute(
        "UPDATE feed_provider_state SET list_gen = ?2 WHERE provider_id = ?1",
        params![provider, g],
    )?;
    Ok(g)
}

/// True while `list_gen` is the provider's current selection generation.
pub fn provider_list_current(
    c: &Connection,
    provider: &str,
    list_gen: Option<i64>,
) -> rusqlite::Result<bool> {
    c.query_row(
        "SELECT EXISTS (SELECT 1 FROM feed_providers WHERE id = ?1)
            AND (SELECT list_gen FROM feed_provider_state WHERE provider_id = ?1) IS ?2",
        params![provider, list_gen],
        |r| r.get(0),
    )
}

/// True while `source_gen` is the provider's current one and the provider exists.
pub fn provider_source_current(
    c: &Connection,
    provider: &str,
    source_gen: Option<i64>,
) -> rusqlite::Result<bool> {
    c.query_row(
        "SELECT EXISTS (SELECT 1 FROM feed_providers WHERE id = ?1)
            AND (SELECT source_gen FROM feed_provider_state WHERE provider_id = ?1) IS ?2",
        params![provider, source_gen],
        |r| r.get(0),
    )
}

/// The provider's current source generation from SQLite (`None` when unset or absent).
pub fn provider_source_gen(c: &Connection, provider: &str) -> rusqlite::Result<Option<i64>> {
    c.query_row(
        "SELECT source_gen FROM feed_provider_state WHERE provider_id = ?1",
        [provider],
        |r| r.get(0),
    )
    .optional()
    .map(Option::flatten)
}

/// Opaque token identifying a provider's source generation (compare for equality only).
pub fn source_version_of(source_gen: Option<i64>) -> String {
    source_gen.map_or_else(|| "0".to_string(), |g| g.to_string())
}

/// A provider as stored, with its generations, read in one statement so they agree.
#[derive(Clone, Debug, PartialEq)]
pub struct StoredProvider {
    pub proxy: Option<String>,
    pub module: String,
    pub config: serde_json::Value,
    pub files: serde_json::Value,
    pub exclude: serde_json::Value,
    pub source_gen: Option<i64>,
    pub list_gen: Option<i64>,
}

impl StoredProvider {
    /// True when the stored provider is the one `d` describes, as far as what a check reads and
    /// lists goes (`proxy`, `module`, `config`, `files`, `exclude`).
    pub fn is(&self, d: &crate::config::model::FeedProviderDef) -> bool {
        fn json<T: Serialize>(v: &T) -> serde_json::Value {
            serde_json::to_value(v).unwrap_or(serde_json::Value::Null)
        }
        self.proxy == d.proxy
            && self.module == d.module
            && self.config == d.config
            && self.files == json(&d.files)
            && self.exclude == json(&d.exclude)
    }
}

pub fn stored_provider(c: &Connection, provider: &str) -> rusqlite::Result<Option<StoredProvider>> {
    let parse = |s: String| serde_json::from_str(&s).unwrap_or(serde_json::Value::Null);
    c.query_row(
        "SELECT p.module, p.config_json, p.files_json, p.exclude_json, s.source_gen, s.list_gen, p.proxy_id FROM feed_providers p
         LEFT JOIN feed_provider_state s ON s.provider_id = p.id WHERE p.id = ?1",
        [provider],
        |r| {
            Ok(StoredProvider {
                proxy: r.get(6)?,
                module: r.get(0)?,
                config: parse(r.get(1)?),
                files: parse(r.get(2)?),
                exclude: parse(r.get(3)?),
                source_gen: r.get(4)?,
                list_gen: r.get(5)?,
            })
        },
    )
    .optional()
}

pub fn set_provider_next(
    c: &Connection,
    provider: &str,
    next: Option<Timestamp>,
    cause: Option<&str>,
) -> rusqlite::Result<()> {
    ensure_provider_state(c, provider)?;
    c.execute(
        "UPDATE feed_provider_state SET next_check_at = ?2, due_cause = ?3 WHERE provider_id = ?1",
        params![provider, next.as_ref().map(ts), cause],
    )?;
    Ok(())
}

pub fn set_provider_due_cause(c: &Connection, provider: &str, cause: Option<&str>) -> rusqlite::Result<()> {
    ensure_provider_state(c, provider)?;
    c.execute(
        "UPDATE feed_provider_state SET due_cause = ?2 WHERE provider_id = ?1",
        params![provider, cause],
    )?;
    Ok(())
}

/// One check of a feed provider (`feed_provider_checks`); returns its id.
pub fn record_provider_check(
    c: &Connection,
    provider: &str,
    at: Timestamp,
    cause: &str,
    duration_ms: u64,
    ok: bool,
    error: Option<&str>,
) -> rusqlite::Result<i64> {
    c.execute(
        "INSERT INTO feed_provider_checks(provider_id, t, cause, duration_ms, ok, error) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![provider, ts(&at), cause, crate::util::sat_i64(duration_ms), ok, error],
    )?;
    let id = c.last_insert_rowid();
    ensure_provider_state(c, provider)?;
    if ok {
        c.execute(
            "UPDATE feed_provider_state SET last_check_at = ?2, last_ok_at = ?2 WHERE provider_id = ?1",
            params![provider, ts(&at)],
        )?;
    } else {
        c.execute(
            "UPDATE feed_provider_state SET last_check_at = ?2 WHERE provider_id = ?1",
            params![provider, ts(&at)],
        )?;
    }
    Ok(id)
}

/// Every feed's state (start-up).
pub fn load_states(c: &Connection) -> rusqlite::Result<Vec<(String, FeedState)>> {
    let mut st = c.prepare("SELECT feed_id FROM feed_state")?;
    let ids: Vec<String> = st.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
    ids.into_iter()
        .map(|id| load_state(c, &id).map(|s| (id, s)))
        .collect()
}

pub fn ensure_state(c: &Connection, feed: &str) -> rusqlite::Result<()> {
    c.execute("INSERT OR IGNORE INTO feed_state(feed_id) VALUES (?1)", [feed])?;
    Ok(())
}

/// Sets one `feed_state` column of `feed`, creating the feed's row first. `column` is one of this
/// module's literals, never input.
fn set_state_column(
    c: &Connection,
    feed: &str,
    column: &'static str,
    value: impl rusqlite::ToSql,
) -> rusqlite::Result<()> {
    ensure_state(c, feed)?;
    c.execute(
        &format!("UPDATE feed_state SET {column} = ?2 WHERE feed_id = ?1"),
        params![feed, value],
    )?;
    Ok(())
}

/// A new generation id for `key` from `feed_run_ids`, whose AUTOINCREMENT never hands out an id
/// twice; the id row is deleted at once, only the sequence moves ([`new_source_gen`]).
fn next_generation(c: &Connection, key: &str) -> rusqlite::Result<i64> {
    c.execute("INSERT INTO feed_run_ids(feed_id, at) VALUES (?1, '')", [key])?;
    let g = c.last_insert_rowid();
    c.execute("DELETE FROM feed_run_ids WHERE id = ?1", [g])?;
    Ok(g)
}

pub fn set_last(c: &Connection, feed: &str, last: Option<&LastRun>) -> rusqlite::Result<()> {
    let j = last.and_then(|l| serde_json::to_string(l).ok());
    set_state_column(c, feed, "last_json", j)
}

/// A feed's source as stored, with its source generation: a check compares it with the
/// definitions it runs (the feed's provider and file, the provider's module and config).
#[derive(Clone, Debug, PartialEq)]
pub struct StoredSource {
    pub source_gen: Option<i64>,
    pub provider: Option<String>,
    pub file: Option<String>,
}

/// The feed's [`StoredSource`], read in one statement so the source and its generation agree;
/// `None` when the feed doesn't exist.
pub fn stored_source(c: &Connection, feed: &str) -> rusqlite::Result<Option<StoredSource>> {
    c.query_row(
        "SELECT s.source_gen, f.provider_id, f.file
         FROM feeds f LEFT JOIN feed_state s ON s.feed_id = f.id WHERE f.id = ?1",
        [feed],
        |r| {
            Ok(StoredSource {
                source_gen: r.get(0)?,
                provider: r.get(1)?,
                file: r.get(2)?,
            })
        },
    )
    .optional()
}

/// The feed's source generation (`None` for a feed stored before generations, or none yet).
pub fn source_gen(c: &Connection, feed: &str) -> rusqlite::Result<Option<i64>> {
    Ok(c.query_row(
        "SELECT source_gen FROM feed_state WHERE feed_id = ?1",
        [feed],
        |r| r.get(0),
    )
    .optional()?
    .flatten())
}

/// Gives the feed a new source generation (it was created, or its provider's `module` or
/// `config` changed), in the caller's transaction: an id from `feed_run_ids`, whose
/// AUTOINCREMENT never hands out an id twice, so a feed created again with a deleted feed's id
/// never has that feed's generation (its id row is deleted at once; only the sequence moves).
pub fn new_source_gen(c: &Connection, feed: &str) -> rusqlite::Result<i64> {
    let source_gen = next_generation(c, feed)?;
    set_state_column(c, feed, "source_gen", source_gen)?;
    Ok(source_gen)
}

/// True while `source_gen` is the feed's current source generation: the feed exists, no purge
/// of a deleted feed with its id waits, and neither a deletion nor an edit of its provider's
/// `module` or `config` happened since `source_gen` was read. Called inside the writer's
/// transaction by every check and run that stores what it observed of the source (`last`, check
/// history, a download's run), so the answer holds for the whole transaction (feeds.md §3
/// "Editing a feed"; storage.md §4: a feed created again starts clean).
pub fn source_current(c: &Connection, feed: &str, source_gen: Option<i64>) -> rusqlite::Result<bool> {
    c.query_row(
        "SELECT EXISTS (SELECT 1 FROM feeds WHERE id = ?1)
            AND NOT EXISTS (SELECT 1 FROM feed_purges WHERE feed_id = ?1)
            AND (SELECT source_gen FROM feed_state WHERE feed_id = ?1) IS ?2",
        params![feed, source_gen],
        |r| r.get(0),
    )
}

/// True while a purge of a deleted feed with this id waits (a run set up for the feed before the
/// deletion must not store anything).
pub fn purge_pending(c: &Connection, feed: &str) -> rusqlite::Result<bool> {
    c.query_row(
        "SELECT EXISTS (SELECT 1 FROM feed_purges WHERE feed_id = ?1)",
        [feed],
        |r| r.get(0),
    )
}

/// What an import into a provider feed was checked against (feeds.md §4: the same format,
/// `format_options` and MISP list `type`).
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ImportBinding {
    pub format: crate::config::model::FeedFormat,
    pub format_options: crate::config::model::FormatOptions,
    /// The list `type` of the feed's applied run when the import was accepted.
    #[serde(default)]
    pub misp_type: Option<String>,
}

/// An accepted import into a provider feed, not yet stored as a run (`feed_imports`).
#[derive(Clone, Debug, PartialEq)]
pub struct PendingImport {
    pub id: i64,
    pub feed: String,
    pub blob: String,
    pub source_gen: Option<i64>,
    pub binding: ImportBinding,
}

/// Records an accepted import, in the caller's transaction (with its blob's registration).
pub fn add_import(
    c: &Connection,
    feed: &str,
    blob: &str,
    source_gen: Option<i64>,
    binding: &ImportBinding,
    now: &str,
) -> rusqlite::Result<i64> {
    c.execute(
        "INSERT INTO feed_imports(feed_id, blob, source_gen, params_json, at) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            feed,
            blob,
            source_gen,
            serde_json::to_string(binding).unwrap_or_else(|_| "{}".into()),
            now
        ],
    )?;
    Ok(c.last_insert_rowid())
}

fn row_to_import(r: &rusqlite::Row<'_>) -> rusqlite::Result<PendingImport> {
    Ok(PendingImport {
        id: r.get(0)?,
        feed: r.get(1)?,
        blob: r.get(2)?,
        source_gen: r.get(3)?,
        binding: serde_json::from_str(&r.get::<_, String>(4)?).unwrap_or_default(),
    })
}

/// A pending import by id.
pub fn import_by_id(c: &Connection, id: i64) -> rusqlite::Result<Option<PendingImport>> {
    c.query_row(
        "SELECT id, feed_id, blob, source_gen, params_json FROM feed_imports WHERE id = ?1",
        [id],
        row_to_import,
    )
    .optional()
}

/// The feed's oldest pending import (imports run in the order they were accepted).
pub fn oldest_import(c: &Connection, feed: &str) -> rusqlite::Result<Option<PendingImport>> {
    c.query_row(
        "SELECT id, feed_id, blob, source_gen, params_json FROM feed_imports WHERE feed_id = ?1 ORDER BY id LIMIT 1",
        [feed],
        row_to_import,
    )
    .optional()
}

/// The error of the feed's newest check; none when that succeeded.
pub fn last_check_error(c: &Connection, feed: &str) -> rusqlite::Result<Option<String>> {
    c.query_row(
        "SELECT error FROM feed_checks WHERE feed_id = ?1 AND method <> 'bootstrap' ORDER BY id DESC LIMIT 1",
        [feed],
        |r| r.get(0),
    )
    .optional()
    .map(Option::flatten)
}

/// Once the download limit is raised: the files whose format couldn't be detected for it are due
/// to be tried again. Returns their providers and those whose last check failed for the limit, as a
/// whole or for one of their feeds. The error of such a check names the setting
/// ([`OverDownloadLimit`](crate::modules::download::OverDownloadLimit)).
pub fn retry_failing(c: &Connection) -> anyhow::Result<Vec<String>> {
    c.execute(
        "UPDATE feed_provider_file_formats SET probed_at = NULL WHERE over_limit = 1",
        [],
    )?;
    let mut st = c.prepare(
        "SELECT p.provider_id FROM feed_provider_state p WHERE p.failing_since IS NOT NULL
         AND (SELECT c.error FROM feed_provider_checks c WHERE c.provider_id = p.provider_id
              ORDER BY c.id DESC LIMIT 1) LIKE '%feeds.max_download_mib%'
         UNION
         SELECT f.provider_id FROM feeds f JOIN feed_state s ON s.feed_id = f.id
         WHERE s.failures > 0 AND f.provider_id IS NOT NULL
         AND (SELECT c.error FROM feed_checks c WHERE c.feed_id = f.id AND c.method <> 'bootstrap'
              ORDER BY c.id DESC LIMIT 1) LIKE '%feeds.max_download_mib%'
         UNION
         SELECT provider_id FROM feed_provider_file_formats WHERE over_limit = 1",
    )?;
    Ok(st.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?)
}

/// The feeds with pending imports (start-up).
pub fn feeds_with_imports(c: &Connection) -> rusqlite::Result<Vec<String>> {
    let mut st = c.prepare("SELECT DISTINCT feed_id FROM feed_imports ORDER BY feed_id")?;
    st.query_map([], |r| r.get(0))?.collect()
}

/// A pending import's counts: its attempts (runs started and refusals of its run by the heavy
/// lane, together the bound) and the refusals alone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ImportAttempts {
    pub attempts: i64,
    pub refused: i64,
}

impl ImportAttempts {
    /// The runs of it that started (and didn't store their run).
    pub fn started(&self) -> i64 {
        (self.attempts - self.refused).max(0)
    }
}

/// Counts an attempt of the pending import `id` of `feed` at `source_gen` (a run started, or
/// `refused` by the heavy lane); returns its counts with this one, or `None` when no such record
/// is left (it was stored or dropped, or is another feed's).
pub fn import_attempt(
    c: &Connection,
    id: i64,
    feed: &str,
    source_gen: Option<i64>,
    refused: bool,
) -> rusqlite::Result<Option<ImportAttempts>> {
    c.query_row(
        "UPDATE feed_imports SET attempts = attempts + 1, refused = refused + ?4
         WHERE id = ?1 AND feed_id = ?2 AND source_gen IS ?3 RETURNING attempts, refused",
        params![id, feed, source_gen, i64::from(refused)],
        |r| {
            Ok(ImportAttempts {
                attempts: r.get(0)?,
                refused: r.get(1)?,
            })
        },
    )
    .optional()
}

/// Deletes the pending import `id` of `feed` accepted at `source_gen`, and nothing else: a job
/// that outlived its feed never removes another feed's import (ids are never reused either).
pub fn delete_import(c: &Connection, id: i64, feed: &str, source_gen: Option<i64>) -> rusqlite::Result<()> {
    c.execute(
        "DELETE FROM feed_imports WHERE id = ?1 AND feed_id = ?2 AND source_gen IS ?3",
        params![id, feed, source_gen],
    )?;
    Ok(())
}

/// A successful check's run is queued (`owed`), or it needs none.
pub fn set_run_owed(c: &Connection, feed: &str, owed: bool) -> rusqlite::Result<()> {
    ensure_state(c, feed)?;
    c.execute(
        "UPDATE feed_state SET run_owed = CASE WHEN ?2 THEN run_owed + 1 ELSE 0 END WHERE feed_id = ?1",
        params![feed, owed],
    )?;
    Ok(())
}

/// The accept of `run` has ended: a newer one of the feed stays.
pub fn end_accept(c: &Connection, feed: &str, run: i64) -> rusqlite::Result<()> {
    c.execute(
        "UPDATE feed_state SET accept_run = NULL, accept_starts = 0 WHERE feed_id = ?1 AND accept_run = ?2",
        params![feed, run],
    )?;
    Ok(())
}

/// The held run of `feed` an admin accepted, until that is judged.
pub fn set_accept(c: &Connection, feed: &str, run: i64) -> rusqlite::Result<()> {
    ensure_state(c, feed)?;
    c.execute(
        "UPDATE feed_state SET accept_run = ?2, accept_starts = 0 WHERE feed_id = ?1",
        params![feed, run],
    )?;
    Ok(())
}

/// Counts a run of the accept of `run` that starts now. False when [`MAX_OWED_STARTS`] have started
/// and none was stored: the accept is given up.
pub fn claim_accept(c: &Connection, feed: &str, run: i64) -> rusqlite::Result<bool> {
    let n = c.execute(
        "UPDATE feed_state SET accept_starts = accept_starts + 1
         WHERE feed_id = ?1 AND accept_run = ?2 AND accept_starts < ?3",
        params![feed, run, MAX_OWED_STARTS],
    )?;
    Ok(n > 0)
}

/// Start-up: the accepts a stop interrupted, as (feed, run, the content accepted).
pub fn owed_accepts(c: &Connection) -> rusqlite::Result<Vec<(String, i64, String)>> {
    let mut st = c.prepare(
        "SELECT s.feed_id, r.id, r.blob FROM feed_state s JOIN feed_runs r ON r.id = s.accept_run
         WHERE r.feed_id = s.feed_id AND r.status = 'held' AND r.blob IS NOT NULL ORDER BY s.feed_id",
    )?;
    st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect()
}

/// Stores the feed's times as [`FeedState::at`] reads them, where a clock dated its last check ahead: a
/// time stored after this counts from now, and must not be moved back once more.
pub fn correct_times(c: &Connection, feed: &str, now: Timestamp) -> rusqlite::Result<()> {
    let st = load_state(c, feed)?;
    if ahead(st.last_check_at, now).is_none() {
        return Ok(());
    }
    let st = st.at(now);
    c.execute(
        "UPDATE feed_state SET last_check_at = ?2, next_ask_at = ?3 WHERE feed_id = ?1",
        params![
            feed,
            st.last_check_at.as_ref().map(ts),
            st.next_ask_at.as_ref().map(ts)
        ],
    )?;
    Ok(())
}

/// [`correct_times`] for a provider.
pub fn correct_provider_times(c: &Connection, provider: &str, now: Timestamp) -> rusqlite::Result<()> {
    let st = load_provider_state(c, provider)?;
    if ahead(st.last_check_at, now).is_none() {
        return Ok(());
    }
    let st = st.at(now);
    c.execute(
        "UPDATE feed_provider_state SET last_check_at = ?2, next_check_at = NULL, sqs_retry_at = ?3
         WHERE provider_id = ?1",
        params![
            provider,
            st.last_check_at.as_ref().map(ts),
            st.sqs_retry_at.as_ref().map(ts)
        ],
    )?;
    Ok(())
}

pub fn set_held_since(c: &Connection, feed: &str, at: Option<Timestamp>) -> rusqlite::Result<()> {
    set_state_column(c, feed, "held_since", at.as_ref().map(ts))
}

pub fn set_download(
    c: &Connection,
    feed: &str,
    at: Timestamp,
    expires_s: Option<u64>,
) -> rusqlite::Result<()> {
    ensure_state(c, feed)?;
    c.execute(
        "UPDATE feed_state SET last_download_at = ?2, expires_s = ?3 WHERE feed_id = ?1",
        params![feed, ts(&at), expires_s.map(crate::util::sat_i64)],
    )?;
    Ok(())
}

/// The `! Expires:` of the feed's list, once it is applied.
pub fn set_expires(c: &Connection, feed: &str, expires_s: Option<u64>) -> rusqlite::Result<()> {
    set_state_column(c, feed, "expires_s", expires_s.map(crate::util::sat_i64))
}

/// A check's record (`feed_checks`) and what it changes in `feed_state`.
#[derive(Clone, Debug)]
pub struct CheckRecord {
    pub feed: String,
    pub at: Timestamp,
    pub duration_ms: u64,
    pub method: String,
    pub ok: bool,
    pub changed: bool,
    pub bytes: u64,
    pub version: Option<String>,
    pub predicted_rate: Option<f64>,
    pub error: Option<String>,
    /// Change times to record (`feed_changes`), already checked against this check's interval.
    pub changes: Vec<ChangeTime>,
    pub origin: &'static str,
    /// The provider check it was part of (`feed_provider_checks`; none for warm-start rows and
    /// manual feeds' saves).
    pub provider_check_id: Option<i64>,
}

/// Inserts the check (and its changes) and updates the streak and times in `feed_state`.
/// Returns the check's id.
pub fn record_check(c: &Connection, r: &CheckRecord) -> rusqlite::Result<i64> {
    ensure_state(c, &r.feed)?;
    let id = insert_check(c, r)?;
    if r.ok {
        c.execute(
            "UPDATE feed_state SET last_check_at = ?2, last_ok_at = ?2, failures = 0, failing_since = NULL WHERE feed_id = ?1",
            params![r.feed, ts(&r.at)],
        )?;
    } else {
        c.execute(
            "UPDATE feed_state SET last_check_at = ?2, failures = failures + 1, failing_since = min(coalesce(failing_since, ?2), ?2)
             WHERE feed_id = ?1",
            params![r.feed, ts(&r.at)],
        )?;
    }
    Ok(id)
}

/// Inserts the check (and its changes) without touching the feed's health in `feed_state`: for a
/// warm start's synthetic records, which observe the history but are no check of the feed.
/// Returns the check's id.
pub fn insert_check(c: &Connection, r: &CheckRecord) -> rusqlite::Result<i64> {
    c.execute(
        "INSERT INTO feed_checks(feed_id, t, duration_ms, method, ok, changed, bytes, ref, predicted_rate, error, provider_check_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            r.feed,
            ts(&r.at),
            crate::util::sat_i64(r.duration_ms),
            r.method,
            r.ok as i64,
            r.changed as i64,
            crate::util::sat_i64(r.bytes),
            r.version,
            r.predicted_rate,
            r.error,
            r.provider_check_id
        ],
    )?;
    let id = c.last_insert_rowid();
    for ch in &r.changes {
        let (t_change, exact) = match ch {
            ChangeTime::Exact(t) => (Some(ts(t)), 1i64),
            ChangeTime::Interval { .. } => (None, 0i64),
        };
        c.execute(
            "INSERT INTO feed_changes(feed_id, check_id, t_change, exact, t_seen, origin) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![r.feed, id, t_change, exact, ts(&r.at), r.origin],
        )?;
    }
    Ok(id)
}

/// One stored run.
#[derive(Clone, Debug, Default, Serialize, schemars::JsonSchema)]
pub struct RunRow {
    pub id: i64,
    pub feed_id: String,
    pub version: Option<String>,
    pub updated_at: Option<String>,
    pub downloaded_at: Option<String>,
    pub confirmed_at: Option<String>,
    pub blob: Option<String>,
    pub status: Option<RunStatus>,
    pub kind: Option<RunKind>,
    pub added: TypeCounts,
    pub removed: TypeCounts,
    pub total: TypeCounts,
    pub policy_dropped: PolicyCounts,
    pub error: Option<String>,
    pub gate: Option<String>,
    /// The parser version that read all of the feed's entries as of this run; null when several
    /// did.
    pub parser_version: Option<i64>,
    /// A `replay` run: the run that read its file from the source (null when the feed has only
    /// imports).
    pub observed_run: Option<i64>,
    /// A `replay` run: when core read the file again. The other times are the source run's.
    pub replayed_at: Option<String>,
    /// For a run that applied a held or rejected download (a confirmation or a re-gate): the id
    /// that download had while it waited.
    pub source_run: Option<i64>,
    #[serde(skip)]
    pub params: Option<IngestParams>,
    pub parse: Option<ParseSummary>,
    /// What `gate` names: `gate` for an update gate (`parse_errors`, `entries`, `drop`,
    /// `too_large`, `change_ratio`), `outcome` for an end no gate judged (`superseded`, `discarded`,
    /// `import_stale`, `import_dropped`); null without a gate.
    pub gate_kind: Option<String>,
    /// How a waiting run was resolved (#126): on a held or rejected row, how it ended; on a row
    /// a waiting run moved to when applied (`source_run` set), how it came to be applied.
    pub resolution: Option<Resolution>,
    /// Original Suricata signature counts for this run, kept separate from extracted DNS/IP totals.
    #[serde(default)]
    pub sig_added: u64,
    #[serde(default)]
    pub sig_removed: u64,
    #[serde(default)]
    pub sig_total: u64,
}

/// SQL predicate matching source runs (`download`, `save`, `reingest`, and a `replay` of one,
/// excluding imports, expiry sweeps, and rebuilds).
pub(super) const SOURCE_KINDS_SQL: &str = "(coalesce(kind, 'download') IN ('download', 'save', 'reingest') OR (kind = 'replay' AND observed_run IS NOT NULL))";

pub(super) const DOWNLOAD_KINDS_SQL: &str = "coalesce(kind, 'download') IN ('download', 'save')";

impl RunRow {
    /// What the run's review for a new parser judged it by ([`super::review`]).
    pub(super) fn judged_scope(&self) -> Option<&super::types::ReplayScope> {
        Some(&self.parse.as_ref()?.replay.as_ref()?.scope)
    }

    pub(super) fn replay_from(&self) -> Option<u64> {
        self.params.as_ref()?.replay_from
    }
}

/// Parse settings and counts of the accepted entries, without download version or delivery metadata.
pub(super) struct AppliedListing {
    pub params: Option<IngestParams>,
    pub parser_version: Option<i64>,
    pub misp_type: Option<String>,
    total: TypeCounts,
}

impl AppliedListing {
    pub(super) fn retains_other_hostname_policy(&self, strict: bool) -> bool {
        self.total.total() > 0
            && self.params.as_ref().map_or(strict, |p| {
                p.mixed_hostname_policies || p.format_options.strict_hostnames != strict
            })
    }

    /// True when this run left entries from another format or other effective format options.
    /// Rows without `params_json` predate only `strict_hostnames`, so `None` is treated as matching the
    /// current format.
    pub(super) fn retains_other_format_settings(&self, want: &IngestParams) -> bool {
        self.total.total() > 0
            && self
                .params
                .as_ref()
                .is_some_and(|p| p.mixed_format_settings || p.format_or_coverage_changed(want))
    }

    pub(super) fn retains_other_parse_settings(&self, want: &IngestParams) -> bool {
        self.retains_other_hostname_policy(want.format_options.strict_hostnames)
            || self.retains_other_format_settings(want)
    }
}

/// How a held or rejected run was resolved (#126).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct Resolution {
    /// `accepted`, `rejected` (judged again and rejected by another gate), `superseded` or
    /// `discarded`.
    pub how: String,
    /// What judged it: `check` (a check found the same content once `confirm_after` had passed),
    /// `download` (a newer download), `replay` (a newer parser replay, or what it waited for was read and accepted), `admin` (accepted or
    /// discarded) or `settings_changed` (judged again after an edit of the feed's settings).
    pub by: String,
    /// `superseded`: the run that replaced it; otherwise the row's own id.
    pub run: i64,
    /// `rejected`: the gate that rejected it.
    pub gate: Option<String>,
    pub at: String,
}

impl Resolution {
    pub fn new(how: &str, by: &str, run: i64, gate: Option<&str>, at: String) -> Self {
        Self {
            how: how.into(),
            by: by.into(),
            run,
            gate: gate.map(str::to_string),
            at,
        }
    }

    pub fn json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }
}

/// The gates that judge a run's content; any other `gate` value is an outcome.
pub fn gate_kind(gate: &str) -> &'static str {
    match gate {
        "parse_errors"
        | "entries"
        | "drop"
        | "change_ratio"
        | "format_mismatch"
        | "parser_scope"
        | super::gates::TOO_LARGE => "gate",
        _ => "outcome",
    }
}

pub const RUN_COLUMNS: &str =
    "id, feed_id, version, updated_at, downloaded_at, confirmed_at, blob, status, added_json, removed_json,
     total_json, policy_dropped_json, error, kind, params_json, parse_json, gate, source_run, resolution_json,
     sig_added, sig_removed, sig_total, parser_version, observed_run, replayed_at";

pub(super) fn json_or_default<T: serde::de::DeserializeOwned + Default>(s: Option<String>) -> T {
    s.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

pub fn row_to_run(r: &rusqlite::Row<'_>) -> rusqlite::Result<RunRow> {
    let summary: Option<String> = r.get("parse_json")?;
    let parse = summary.and_then(|s| serde_json::from_str(&s).ok());
    Ok(RunRow {
        id: r.get(0)?,
        feed_id: r.get(1)?,
        version: r.get(2)?,
        updated_at: r.get(3)?,
        downloaded_at: r.get(4)?,
        confirmed_at: r.get(5)?,
        blob: r.get(6)?,
        status: r.get::<_, Option<String>>(7)?.map(|s| RunStatus::parse(&s)),
        added: json_or_default(r.get(8)?),
        removed: json_or_default(r.get(9)?),
        total: json_or_default(r.get(10)?),
        policy_dropped: json_or_default(r.get(11)?),
        error: r.get(12)?,
        kind: r.get::<_, Option<String>>(13)?.map(|s| RunKind::parse(&s)),
        params: r
            .get::<_, Option<String>>(14)?
            .and_then(|s| serde_json::from_str(&s).ok()),
        parse,
        gate_kind: r.get::<_, Option<String>>(16)?.map(|g| gate_kind(&g).to_string()),
        gate: r.get(16)?,
        source_run: r.get(17)?,
        resolution: r
            .get::<_, Option<String>>(18)?
            .and_then(|s| serde_json::from_str(&s).ok()),
        sig_added: crate::util::nonneg(r.get(19)?),
        sig_removed: crate::util::nonneg(r.get(20)?),
        sig_total: crate::util::nonneg(r.get(21)?),
        parser_version: r.get(22)?,
        observed_run: r.get(23)?,
        replayed_at: r.get(24)?,
    })
}

fn one_run(c: &Connection, where_: &str, feed: &str) -> rusqlite::Result<Option<RunRow>> {
    c.query_row(
        &format!(
            "SELECT {RUN_COLUMNS} FROM feed_runs WHERE feed_id = ?1 AND {where_} ORDER BY id DESC LIMIT 1"
        ),
        [feed],
        row_to_run,
    )
    .optional()
}

/// The parse of the file the feed reads: its newest accepted one, else the newest one.
pub fn file_parse(c: &Connection, feed: &str) -> rusqlite::Result<Option<ParseSummary>> {
    const READ: &str = "coalesce(kind, 'download') NOT IN ('expire', 'import')
                        AND json_extract(parse_json, '$.lines') > 0";
    // An accepted file without lines was read; another run without lines had no file.
    let accepted = format!("status = 'accepted' AND ({READ} OR {DOWNLOAD_KINDS_SQL})");
    let run = match one_run(c, &accepted, feed)? {
        Some(run) => Some(run),
        None => one_run(c, READ, feed)?,
    };
    Ok(run.and_then(|r| r.parse))
}

/// Whether a block bundle takes the feed's DNS or IP rules.
pub fn blocks_in_dns(c: &Connection, feed: &str) -> rusqlite::Result<bool> {
    c.query_row(
        "SELECT EXISTS (
             SELECT 1 FROM bundle_feeds f JOIN bundles b ON b.id = f.bundle_id
             WHERE f.feed_id = ?1 AND b.purpose = 'block'
               AND (f.rule_types_json IS NULL
                    OR EXISTS (SELECT 1 FROM json_each(f.rule_types_json) WHERE value IN ('dns', 'ip'))))",
        [feed],
        |r| r.get(0),
    )
}

pub fn run_by_id(c: &Connection, id: i64) -> rusqlite::Result<Option<RunRow>> {
    c.query_row(
        &format!("SELECT {RUN_COLUMNS} FROM feed_runs WHERE id = ?1"),
        [id],
        row_to_run,
    )
    .optional()
}

/// The newest downloaded run (never a sweep or a re-ingest): the run a held or rejected state
/// belongs to (feeds.md §3 step 2, §5; a download supersedes a waiting held run).
pub fn newest_download(c: &Connection, feed: &str) -> rusqlite::Result<Option<RunRow>> {
    one_run(c, DOWNLOAD_KINDS_SQL, feed)
}

/// The newest download, when it is held or rejected and was judged with other settings than
/// `want`: the run an edit judges again. So is one held for what a new parser or new settings let through,
/// once entries read with these are accepted: its review was of them. Not:
///
/// - one whose content isn't what the source was last seen to serve (a check, or a save, found an
///   earlier file again, or the feed points elsewhere now and has not been checked);
/// - one an admin discarded, unless `update_gates` changed;
/// - one that is not in the feed's confirmed format, unless the format itself changed: that ends
///   the confirmation, so the file is judged as the new format by the usual gates.
pub(super) fn run_to_regate(c: &Connection, feed: &str, want: &IngestParams) -> anyhow::Result<Option<i64>> {
    let Some(run) = newest_download(c, feed)? else {
        return Ok(None);
    };
    let (true, Some(params)) = (
        matches!(run.status, Some(RunStatus::Held | RunStatus::Rejected)),
        &run.params,
    ) else {
        return Ok(None);
    };
    let served = match want.downloaded {
        true => load_state(c, feed)?.seen_blake3,
        false => manual_file(c, feed)?.map(|(blob, ..)| blob),
    };
    let discarded = run.status == Some(RunStatus::Rejected)
        && run.resolution.as_ref().is_some_and(|r| r.how == "discarded");
    let gates = params.update_gates != want.update_gates;
    let read = params.reads_differently(want) && !discarded;
    let reviewed = run.status == Some(RunStatus::Held)
        && run.gate.as_deref() == Some(super::ingest::PARSER_SCOPE)
        && latest_applied(c, feed)?.is_some_and(|head| !super::replay::outdated(&head))
        && !super::replay::settings_differ(c, feed, want)?;
    let again = match run.gate.as_deref() {
        Some("superseded") => false,
        Some("format_mismatch") => read && params.format != want.format,
        _ => gates || read || reviewed,
    };
    Ok((again && served.is_some() && served == run.blob).then_some(run.id))
}

/// The newest run (a download or a re-ingest, never a sweep) that read what a check observed:
/// the same blob (a full download identical to a stored one) or the same provider version (an
/// `Unchanged` reply against `last`). This is the run an unchanged check confirms. A replay that was not applied confirms nothing.
pub fn newest_matching(
    c: &Connection,
    feed: &str,
    blob: Option<&str>,
    version: Option<&str>,
) -> rusqlite::Result<Option<RunRow>> {
    if blob.is_none() && version.is_none() {
        return Ok(None);
    }
    c.query_row(
        &format!(
            "SELECT {RUN_COLUMNS} FROM feed_runs WHERE feed_id = ?1 AND blob IS NOT NULL
               AND coalesce(kind, 'download') NOT IN ('expire', 'import')
               AND NOT (kind = 'replay' AND status <> 'accepted')
               AND ((?2 IS NOT NULL AND blob = ?2) OR (?3 IS NOT NULL AND version = ?3))
             ORDER BY id DESC LIMIT 1"
        ),
        params![feed, blob, version],
        row_to_run,
    )
    .optional()
}

/// The newest source run that has a blob (a download or a re-ingest of any status; never an
/// import, nor a replay, which reads an older download again).
pub fn newest_with_blob(c: &Connection, feed: &str) -> rusqlite::Result<Option<RunRow>> {
    one_run(
        c,
        "blob IS NOT NULL AND coalesce(kind, 'download') NOT IN ('import', 'replay')",
        feed,
    )
}

/// The feed's newest run that read its accepted file again, whatever its status.
pub(super) fn newest_reread(c: &Connection, feed: &str) -> rusqlite::Result<Option<RunRow>> {
    one_run(c, "kind IN ('reingest', 'replay')", feed)
}

/// The feed's newest parser replay, whatever its status.
pub(super) fn newest_replay(c: &Connection, feed: &str) -> rusqlite::Result<Option<RunRow>> {
    one_run(c, "kind = 'replay'", feed)
}

/// The feed's open entries that may still be what an earlier parser version made
/// (`feed_state.unreprocessed_*`).
pub fn unreprocessed(c: &Connection, feed: &str) -> rusqlite::Result<TypeCounts> {
    Ok(c.query_row(
        "SELECT unreprocessed_dns, unreprocessed_ip, unreprocessed_browser FROM feed_state WHERE feed_id = ?1",
        [feed],
        |r| {
            Ok(TypeCounts {
                dns: crate::util::nonneg(r.get(0)?),
                ip: crate::util::nonneg(r.get(1)?),
                browser: crate::util::nonneg(r.get(2)?),
            })
        },
    )
    .optional()?
    .unwrap_or_default())
}

/// The lines of a few of [`unreprocessed`].
pub(super) fn unreprocessed_samples(c: &Connection, feed: &str) -> rusqlite::Result<Vec<String>> {
    let json: Option<String> = c
        .query_row(
            "SELECT unreprocessed_json FROM feed_state WHERE feed_id = ?1",
            [feed],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    Ok(json_or_default(json))
}

/// Stores [`unreprocessed`], with the lines of a few of them.
pub(super) fn set_unreprocessed(
    c: &Connection,
    feed: &str,
    n: &TypeCounts,
    samples: &[String],
) -> anyhow::Result<()> {
    ensure_state(c, feed)?;
    c.execute(
        "UPDATE feed_state SET unreprocessed_dns = ?2, unreprocessed_ip = ?3, unreprocessed_browser = ?4,
            unreprocessed_json = CASE WHEN ?2 + ?3 + ?4 > 0 THEN ?5 END
         WHERE feed_id = ?1",
        params![
            feed,
            crate::util::sat_i64(n.dns),
            crate::util::sat_i64(n.ip),
            crate::util::sat_i64(n.browser),
            serde_json::to_string(samples)?
        ],
    )?;
    Ok(())
}

/// The latest applied source run with a blob (what a re-ingest reads: a download's or a save's
/// blob, or a re-ingest of either; never an import's, feeds.md §3).
pub fn latest_applied_blob(c: &Connection, feed: &str) -> rusqlite::Result<Option<RunRow>> {
    one_run(
        c,
        "status = 'accepted' AND blob IS NOT NULL AND coalesce(kind, 'download') <> 'import'",
        feed,
    )
}

/// A full source file to re-read after an edit. An import never has other parse settings than the
/// file ([`format_edit_waits`]), so the file's run alone tells.
/// Never falls back to an older source blob when the newest accepted source run's blob is gone.
pub(super) fn blob_to_reingest(
    c: &Connection,
    feed: &str,
    want: &IngestParams,
) -> anyhow::Result<Option<String>> {
    let Some(source) = latest_applied_source(c, feed)? else {
        return Ok(None);
    };
    let changed = source.params.as_ref().is_none_or(|p| p.reads_differently(want));
    Ok(source.blob.filter(|_| changed))
}

/// True when run `run` can be judged again with settings `want` now: its source or settings may
/// have changed since that was asked for.
pub(super) fn can_regate(c: &Connection, feed: &str, run: i64, want: &IngestParams) -> anyhow::Result<bool> {
    Ok(run_to_regate(c, feed, want)? == Some(run) && accepted_file_tried(c, feed, want)?)
}

/// True when the feed's accepted file was read with settings `want`, or a run since that would have
/// done so was refused, waits or failed: a newer file can be judged against what is accepted now.
/// What was refused by other gates is read again first. A failed run was judged by none.
fn accepted_file_tried(c: &Connection, feed: &str, want: &IngestParams) -> anyhow::Result<bool> {
    if blob_to_reingest(c, feed, want)?.is_none() {
        return Ok(true);
    }
    let source = latest_applied_source(c, feed)?.map_or(0, |r| r.id);
    let mut st = c.prepare(&format!(
        "SELECT {RUN_COLUMNS} FROM feed_runs WHERE feed_id = ?1 AND id > ?2 AND kind IN ('reingest', 'replay')"
    ))?;
    for run in st.query_map(params![feed, source], row_to_run)? {
        let run = run?;
        let failed = run.gate.as_deref() == Some("replay_failed");
        if run
            .params
            .is_some_and(|p| !p.reads_differently(want) && (failed || p.update_gates == want.update_gates))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// True when the feed's accepted file was read with another format or other format options than
/// `format` and `options`, the feed's own: an edit of them waits, runs or was rejected. An import
/// read with the new ones would leave entries of both, which the file replaces once the edit is
/// applied or taken back.
pub(crate) fn format_edit_waits(
    c: &Connection,
    feed: &str,
    format: crate::config::model::FeedFormat,
    options: &crate::config::model::FormatOptions,
) -> rusqlite::Result<bool> {
    let sql = format!(
        "SELECT params_json FROM feed_runs WHERE feed_id = ?1 AND status = 'accepted' AND {SOURCE_KINDS_SQL}
         ORDER BY id DESC LIMIT 1"
    );
    let read: Option<String> = c.query_row(&sql, [feed], |r| r.get(0)).optional()?.flatten();
    let read: Option<IngestParams> = read.and_then(|s| serde_json::from_str(&s).ok());
    Ok(read.is_some_and(|p| {
        !crate::config::model::FormatOptions::reads_alike(p.format, &p.format_options, format, options)
    }))
}

/// The latest applied run of what the provider served, whose total the update gates compare the
/// next download with. A replay is none: it also counts what was imported since.
pub(super) fn latest_provider_source(c: &Connection, feed: &str) -> rusqlite::Result<Option<RunRow>> {
    one_run(
        c,
        &format!("status = 'accepted' AND kind IS NOT 'replay' AND {SOURCE_KINDS_SQL}"),
        feed,
    )
}

/// The latest applied source run (never an import's or a sweep's).
pub fn latest_applied_source(c: &Connection, feed: &str) -> rusqlite::Result<Option<RunRow>> {
    one_run(c, &format!("status = 'accepted' AND {SOURCE_KINDS_SQL}"), feed)
}

/// The feed's latest applied run: the one whose parameters its entries were read with.
pub fn latest_applied(c: &Connection, feed: &str) -> rusqlite::Result<Option<RunRow>> {
    one_run(c, "status = 'accepted'", feed)
}

/// The newest run that changed entries (applied or expired).
pub fn latest_change(c: &Connection, feed: &str) -> rusqlite::Result<Option<RunRow>> {
    one_run(c, "status IN ('accepted', 'entries_expired')", feed)
}

/// True when the feed has an applied source run (until then the change-ratio gate is skipped;
/// an import doesn't count, feeds.md §5).
pub fn has_applied(c: &Connection, feed: &str) -> rusqlite::Result<bool> {
    Ok(c.query_row(
        &format!("SELECT 1 FROM feed_runs WHERE feed_id = ?1 AND status = 'accepted' AND {SOURCE_KINDS_SQL} LIMIT 1"),
        [feed],
        |_| Ok(()),
    )
    .optional()?
    .is_some())
}

/// Sets `confirmed_at` on a run (a check found the source unchanged since it).
pub fn confirm_run(c: &Connection, run: i64, at: Timestamp) -> rusqlite::Result<()> {
    c.execute(
        "UPDATE feed_runs SET confirmed_at = ?2 WHERE id = ?1",
        params![run, ts(&at)],
    )?;
    Ok(())
}

/// The type evidence in the applied parse summary. Older counters and unrelated run columns
/// have no bearing on the list type. Malformed evidence must still refuse the import.
pub fn applied_misp_type(c: &Connection, feed: &str) -> rusqlite::Result<Option<String>> {
    let raw: Option<String> = accepted_run_with(c, feed, "parse_json", |r| r.get(0))?.flatten();
    decode_misp_type(raw.as_deref())
}

fn decode_misp_type(raw: Option<&str>) -> rusqlite::Result<Option<String>> {
    #[derive(serde::Deserialize)]
    struct Summary {
        misp_type: Option<String>,
    }
    let Some(raw) = raw else { return Ok(None) };
    let parsed = if raw.trim_start().starts_with('{') {
        serde_json::from_str::<Summary>(raw)
    } else {
        Err(serde::de::Error::custom("expected a MISP parse summary object"))
    };
    parsed.map(|summary| summary.misp_type).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(error))
    })
}

/// Only the persisted columns used to plan a listing against entries that are already open.
pub(super) fn applied_listing(c: &Connection, feed: &str) -> rusqlite::Result<Option<AppliedListing>> {
    accepted_run_with(
        c,
        feed,
        "params_json, total_json, parse_json, parser_version",
        |r| {
            let params: Option<String> = r.get(0)?;
            Ok(AppliedListing {
                params: params.and_then(|s| serde_json::from_str(&s).ok()),
                total: json_or_default(r.get(1)?),
                parser_version: r.get(3)?,
                // Ordinary source runs can repair earlier summaries. Import compatibility has
                // already required readable evidence at admission and job setup.
                misp_type: decode_misp_type(r.get_ref(2)?.as_str().ok()).ok().flatten(),
            })
        },
    )
}

/// The run behind a feed's accepted entries: its newest applied run (never a held, rejected or
/// expiry run), and none while a purge of a deleted feed with the id waits for one of the deleted
/// feed's.
fn accepted_run_with<T>(
    c: &Connection,
    feed: &str,
    columns: &'static str,
    read: impl FnOnce(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
) -> rusqlite::Result<Option<T>> {
    c.query_row(
        &format!(
            "SELECT {columns} FROM feed_runs WHERE feed_id = ?1 AND status = 'accepted'
             AND id > coalesce((SELECT p.run_id FROM feed_purges p WHERE p.feed_id = ?1), 0)
             ORDER BY id DESC LIMIT 1"
        ),
        [feed],
        read,
    )
    .optional()
}

/// The run behind the entries of a view whose newest run is `head`: the run whose settings read
/// those entries, whatever was stored since the view was taken.
pub fn accepted_run_at(c: &Connection, feed: &str, head: u64) -> rusqlite::Result<Option<RunRow>> {
    let sql = format!(
        "SELECT {RUN_COLUMNS} FROM feed_runs WHERE feed_id = ?1 AND status = 'accepted' AND id <= ?2
         ORDER BY id DESC LIMIT 1"
    );
    c.query_row(&sql, params![feed, crate::util::sat_i64(head)], row_to_run)
        .optional()
}

/// Open entries per rule type: what the feed's store row counts (none for a feed without a
/// store, or whose store was closed with a deletion).
pub fn open_totals(c: &Connection, feed: &str) -> anyhow::Result<TypeCounts> {
    let mut out = TypeCounts::default();
    if let Some(row) = crate::store::control::live_store(c, feed)? {
        for t in picket_rules::RuleType::ALL {
            out.add(t, row.open[crate::store::feed::type_index(t)]);
        }
    }
    Ok(out)
}

/// True while `run` is registered and not stored: its job is working, or stopped before its
/// final transaction.
pub fn run_open(c: &Connection, run: i64) -> rusqlite::Result<bool> {
    Ok(c.query_row(
        "SELECT 1 FROM feed_runs_open WHERE run_id = ?1",
        [run],
        |_| Ok(()),
    )
    .optional()?
    .is_some())
}

/// Forgets a run that did not finish (its job failed or was dropped): its registration and its
/// id. It published nothing, so there is nothing else to take back (decision 0003, A feed run).
/// False when the run is not open: it was stored, or forgotten already.
pub async fn forget_run(db: &crate::db::Db, run: i64) -> anyhow::Result<bool> {
    db.write(move |c| {
        let tx = c.transaction()?;
        if !run_open(&tx, run)? {
            return Ok::<_, anyhow::Error>(false);
        }
        // A run id that never got its row: forget the id too. A held or rejected run that was
        // being applied (under this new id) keeps its own row as it was.
        tx.execute("DELETE FROM feed_runs_open WHERE run_id = ?1", [run])?;
        tx.execute("DELETE FROM feed_run_ids WHERE id = ?1", [run])?;
        tx.commit()?;
        Ok(true)
    })
    .await
}

/// Start-up (decision 0003): the runs a stop interrupted are forgotten. Returns how many. Without
/// any it writes nothing, which a full disk would refuse: SQLite writes a page for a `DELETE`
/// without a condition even when the table is empty.
pub async fn forget_open_runs(db: &crate::db::Db) -> anyhow::Result<usize> {
    db.write(|c| {
        if !c.query_row("SELECT EXISTS (SELECT 1 FROM feed_runs_open)", [], |r| r.get(0))? {
            return Ok(0);
        }
        let tx = c.transaction()?;
        tx.execute(
            "DELETE FROM feed_run_ids WHERE id IN (SELECT run_id FROM feed_runs_open)",
            [],
        )?;
        let n = tx.execute("DELETE FROM feed_runs_open", [])?;
        tx.commit()?;
        Ok::<_, anyhow::Error>(n)
    })
    .await
}

/// The pauses after `RateLimited` replies, per pause scope (providers.md §2,
/// [`crate::modules::download::DownloadModule::pause_scope`]).
pub fn load_pauses(c: &Connection) -> rusqlite::Result<Vec<(String, Timestamp)>> {
    let mut st = c.prepare("SELECT scope, until FROM rate_limit_pauses")?;
    let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
    let mut out = Vec::new();
    for row in rows {
        let (p, u) = row?;
        if let Some(u) = parse_ts(&u) {
            out.push((p, u));
        }
    }
    Ok(out)
}

pub fn set_pause(c: &Connection, scope: &str, until: Timestamp) -> rusqlite::Result<()> {
    c.execute(
        "INSERT INTO rate_limit_pauses(scope, until) VALUES (?1, ?2)
         ON CONFLICT(scope) DO UPDATE SET until = max(until, excluded.until)",
        params![scope, ts(&until)],
    )?;
    Ok(())
}

/// The bundles whose builds read a feed: those it is a member of, and the block bundles whose ignore bundle it
/// is in ([`crate::config::Model::ignore_bundle`]).
pub fn bundles_of(c: &Connection, feed: &str) -> rusqlite::Result<Vec<String>> {
    let mut st = c.prepare_cached(
        "SELECT bundle_id FROM bundle_feeds WHERE feed_id = ?1
         UNION
         SELECT b.id FROM bundle_feeds f
           JOIN bundles i ON i.id = f.bundle_id AND i.purpose = 'ignore'
           JOIN bundles b ON b.purpose = 'block'
            AND i.id = CASE b.ignore_set WHEN 0 THEN 'ignore-common' ELSE b.ignore_bundle END
          WHERE f.feed_id = ?1
         ORDER BY 1",
    )?;
    st.query_map([feed], |r| r.get(0))?.collect()
}

/// A manual feed's current file (`manual_files`): blob, version, save time.
pub fn manual_file(c: &Connection, feed: &str) -> rusqlite::Result<Option<(String, String, Timestamp)>> {
    c.query_row(
        "SELECT blob, version, saved_at FROM manual_files WHERE feed_id = ?1",
        [feed],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        },
    )
    .optional()
    .map(|o| o.map(|(b, v, s)| (b, v, parse_ts(&s).unwrap_or_default())))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A streak of failures that began while core's clock ran ahead counts from the first one since: its
    /// alert would else wait for that date, and then for its delay.
    #[test]
    fn a_failing_streak_dated_ahead_begins_anew() {
        let mut c = Connection::open_in_memory().unwrap();
        crate::db::schema::create(&mut c, &crate::db::schema::CORE).unwrap();
        let day = |d: i64| Timestamp::from_second(1_790_000_000 + d * 86_400).unwrap();
        let fail = |at: Timestamp| {
            let check = CheckRecord {
                feed: "f".into(),
                at,
                duration_ms: 1,
                method: "http".into(),
                ok: false,
                changed: false,
                bytes: 0,
                version: None,
                predicted_rate: None,
                error: Some("x".into()),
                changes: vec![],
                origin: "check",
                provider_check_id: None,
            };
            record_check(&c, &check).unwrap();
            let probe = crate::feeds::check::FileFormatProbe {
                file: "a.txt".into(),
                outcome: "error".into(),
                detected_format: None,
                candidates: vec![],
                addresses_only: false,
                previews: vec![],
                error: Some("x".into()),
                over_limit: false,
            };
            upsert_provider_file_probe(&c, "p", &probe, &ts(&at)).unwrap();
            let file = load_provider_file_formats(&c, "p")
                .unwrap()
                .remove("a.txt")
                .unwrap();
            let feed = load_state(&c, "f").unwrap();
            (feed.failing_since, file.failed_since)
        };
        assert_eq!(fail(day(30)), (Some(day(30)), Some(ts(&day(30)))));
        assert_eq!(fail(day(0)), (Some(day(0)), Some(ts(&day(0)))));
        assert_eq!(fail(day(1)), (Some(day(0)), Some(ts(&day(0)))));
    }
}
