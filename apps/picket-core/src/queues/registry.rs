//! Registry shared by the queue endpoints and the queue-depth sampler.
use super::WaitingReason;
use super::report::{Counts, QueueReport};
use crate::scheduler::{BoxFuture, HeavyQueue};
use crate::state::AppState;
use jiff::Timestamp;
use std::collections::BTreeMap;

#[derive(Clone, Copy)]
enum Source {
    Light,
    Heavy(Option<&'static str>),
    Rows(&'static str),
    Feeds,
    Analysis,
    Retro,
}
pub struct Queue {
    id: &'static str,
    name: &'static str,
    source: Source,
}
const fn queue(id: &'static str, name: &'static str, source: Source) -> Queue {
    Queue { id, name, source }
}
const fn heavy(kind: &'static str, name: &'static str) -> Queue {
    queue(kind, name, Source::Heavy(Some(kind)))
}

pub static ALL: &[Queue] = &[
    queue("light", "Light lane", Source::Light),
    queue("heavy", "Heavy lane", Source::Heavy(None)),
    queue("crosscheck", "Cross-check", Source::Rows("crosscheck_queue")),
    queue("dnssec", "DNSSEC validation", Source::Rows("dnssec_queue")),
    queue("lookup", "Async lookups", Source::Rows("lookup_queue")),
    queue("feed_check", "Feed checks", Source::Feeds),
    queue("attribution", "Log analysis", Source::Analysis),
    queue("retro_match", "Retro-match", Source::Retro),
    heavy("bundle_build", "Bundle builds and compaction"),
    heavy("feed_store_maintenance", "Feed store maintenance"),
    heavy("feed_rebuild", "Feed store rebuilds"),
    heavy("retention", "Retention"),
    heavy("feed_ingest", "Feed ingest"),
    heavy("feed_reingest", "Feed re-ingest"),
    heavy("feed_replay", "Feed parser replays"),
    heavy("feed_confirm", "Feed confirmations"),
    heavy("feed_regate", "Feed gate checks"),
    heavy("feed_accept", "Accepted feed runs"),
    heavy("feed_expire", "Feed expiry"),
    heavy("feed_import", "Feed imports"),
    heavy("feed_purge", "Feed purges"),
    heavy("browser_list", "Browser list builds"),
    heavy("tier_dry_run", "Tier dry runs"),
    heavy("cold_share", "Cold share checks"),
    heavy("warnings_recheck", "Warning checks"),
    heavy("warnings_resolve", "Warning resolution"),
    heavy("verdict_base", "Verdict set bases"),
    heavy("verdict_delta", "Verdict set deltas"),
];

/// Waiting heavy jobs a Queues response lists; [`HeavyQueue::waiting_total`] counts the rest. The
/// heavy lane holds up to 4096, which would make a large response refreshed every 30 s.
pub const HEAVY_LISTED: usize = 100;

/// The registry's name for a heavy job kind, when it lists the kind.
pub(crate) fn heavy_name(kind: &str) -> Option<&'static str> {
    ALL.iter().find(|q| q.is_heavy_kind(kind)).map(|q| q.name)
}

impl Queue {
    pub(crate) fn is_heavy_kind(&self, kind: &str) -> bool {
        matches!(self.source, Source::Heavy(Some(k)) if k == kind)
    }

    /// The running job and the first [`HEAVY_LISTED`] waiting jobs of a heavy queue.
    pub fn heavy_jobs(&self, s: &AppState) -> Option<HeavyQueue> {
        match self.source {
            Source::Heavy(kind) => {
                let mut jobs = s.scheduler.heavy.queue_view(kind);
                jobs.waiting.truncate(HEAVY_LISTED);
                Some(jobs)
            }
            _ => None,
        }
    }
}

impl QueueReport for Queue {
    fn id(&self) -> &'static str {
        self.id
    }
    fn name(&self) -> &'static str {
        self.name
    }
    fn lane(&self) -> &'static str {
        if matches!(self.source, Source::Heavy(_)) {
            "heavy"
        } else {
            "light"
        }
    }
    fn counts<'a>(&'a self, s: &'a AppState) -> BoxFuture<'a, anyhow::Result<Counts>> {
        Box::pin(async move {
            let now = s.clock.now();
            Ok(match self.source {
                Source::Light => {
                    let active = s.scheduler.light.running();
                    let times = s.scheduler.light.timings();
                    Counts {
                        ready: as_count(s.scheduler.light.depth().saturating_sub(active)),
                        in_flight: as_count(active),
                        oldest_ready: s
                            .scheduler
                            .light
                            .oldest_wait()
                            .and_then(|d| jiff::SignedDuration::try_from(d).ok())
                            .map(|d| now - d),
                        wait_ms: times.wait_ms,
                        run_ms: times.run_ms,
                        ..Default::default()
                    }
                }
                Source::Heavy(kind) => {
                    let jobs = s.scheduler.heavy.queue_view(kind);
                    let times = s.scheduler.heavy.timings(kind);
                    let max = jobs.waiting.iter().map(|j| j.wait_ms).max();
                    Counts {
                        ready: as_count(jobs.waiting.len()),
                        in_flight: as_count(jobs.running_total),
                        oldest_ready: max.map(|ms| {
                            now - jiff::SignedDuration::from_millis(i64::try_from(ms).unwrap_or(i64::MAX))
                        }),
                        wait_ms: jobs.running.as_ref().map(|j| j.wait_ms).or(times.wait_ms),
                        run_ms: times.run_ms,
                        ..Default::default()
                    }
                }
                Source::Feeds => s.feeds.queue_counts(now),
                Source::Rows(table) => rows(s, table).await?,
                Source::Analysis => s.analysis.scan_counts(false),
                Source::Retro => s.analysis.scan_counts(true),
            })
        })
    }
}

fn as_count(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

fn merge_waiting_reason(current: &mut Option<WaitingReason>, candidate: WaitingReason) {
    let rank = |reason: WaitingReason| match reason {
        WaitingReason::InvalidCredentials => 5,
        WaitingReason::CircuitOpen => 4,
        WaitingReason::UpstreamUnreachable
        | WaitingReason::WaitingForPlugin
        | WaitingReason::WaitingForRoute => 3,
        WaitingReason::RateLimited => 2,
        WaitingReason::ProviderBusy => 1,
        _ => 0,
    };
    if current.is_none_or(|existing| rank(candidate) > rank(existing)) {
        *current = Some(candidate);
    }
}

async fn rows(s: &AppState, table: &'static str) -> anyhow::Result<Counts> {
    let lookup = table == "lookup_queue";
    let now = if lookup { s.lookups.now() } else { s.clock.now() };
    let at = crate::util::ts(&now);
    let group = if lookup { "provider_id" } else { "''" };
    let stamped = if lookup { "1" } else { "stamped" };
    // Rows that wait for the network, due or not. The others can be checked from what is known already.
    let (waits, waits_for) = match table {
        "dnssec_queue" => ("waiting_upstream", WaitingReason::UpstreamUnreachable),
        "crosscheck_queue" => ("waiting_route", WaitingReason::WaitingForRoute),
        _ => ("0", WaitingReason::Scheduled),
    };
    // Exclude exactly the keys which the snapshot reports in flight. A running row
    // may be ready, held by its provider, rescheduled, or already deleted after commit.
    let (activity, keys, pending) = match table {
        "lookup_queue" => {
            let (activity, keys) = s.lookups.queue.claims.running_keys();
            (
                activity,
                serde_json::to_string(&keys)?,
                "(provider_id, name) NOT IN (SELECT value ->> 0, value ->> 1 FROM json_each(?2))",
            )
        }
        "dnssec_queue" => {
            let (activity, keys) = s.dnssec.running_keys();
            (
                activity,
                serde_json::to_string(&keys)?,
                "id NOT IN (SELECT value FROM json_each(?2))",
            )
        }
        _ => {
            let (activity, keys) = s.dnssec.crosscheck.claims.running_keys();
            (
                activity,
                serde_json::to_string(&keys)?,
                "(qname, qtype) NOT IN (SELECT value ->> 0, value ->> 1 FROM json_each(?2))",
            )
        }
    };
    let groups =
        s.db.read(move |c| {
            // All SQL identifiers come from the registry. One pass over the owning table.
            let sql = format!(
                "SELECT {group}, count(*), count(*) FILTER (WHERE {stamped} AND NOT {waits} AND next_at <= ?1),
            min(next_at) FILTER (WHERE {stamped} AND NOT {waits} AND next_at <= ?1), count(*) FILTER (WHERE attempts > 0),
            min(next_at) FILTER (WHERE attempts > 0), max({waits})
            FROM {table} WHERE {pending} GROUP BY 1"
            );
            let mut stmt = c.prepare_cached(&sql)?;
            Ok::<_, anyhow::Error>(
                stmt.query_map([at, keys], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, u64>(1)?,
                        r.get::<_, u64>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, u64>(4)?,
                        r.get::<_, Option<String>>(5)?,
                        r.get::<_, bool>(6)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?,
            )
        })
        .await?;
    let mut out = Counts::default();
    for (provider, total, ready, oldest, retries, retry_at, waiting) in groups {
        let held = if lookup {
            use crate::lookups::Held;
            use picket_lookup::client::Refusal;
            s.lookups.queue_refusal(&provider).map(|held| match held {
                Held::Plugin(_) => WaitingReason::WaitingForPlugin,
                Held::Route { .. } => WaitingReason::WaitingForRoute,
                Held::Client(refusal) => match refusal {
                    Refusal::BreakerOpen { .. } => WaitingReason::CircuitOpen,
                    Refusal::InvalidCredentials { .. } => WaitingReason::InvalidCredentials,
                    Refusal::Paused { .. } | Refusal::Limits { retry_in: Some(_) } => {
                        WaitingReason::RateLimited
                    }
                    Refusal::Limits { retry_in: None } => WaitingReason::ProviderBusy,
                },
            })
        } else {
            None
        };
        if let Some(reason) = held {
            merge_waiting_reason(&mut out.waiting, reason);
            out.delayed += total;
        } else {
            out.ready += ready;
            out.delayed += total - ready;
            if let Some(t) = oldest.as_deref().and_then(crate::util::parse_ts) {
                out.oldest_ready = Some(out.oldest_ready.map_or(t, |old| old.min(t)));
            }
        }
        out.retries += retries;
        if let Some(t) = retry_at
            && out.next_retry.as_ref().is_none_or(|next| t < *next)
        {
            out.next_retry = Some(t);
        }
        if waiting {
            merge_waiting_reason(&mut out.waiting, waits_for);
        }
    }
    if out.waiting.is_none() && out.retries > 0 {
        out.waiting = Some(WaitingReason::RetryBackoff);
    }
    out.in_flight = as_count(activity.running);
    out.wait_ms = activity.wait_ms;
    out.run_ms = activity.run_ms;
    let cfg = s.settings();
    if !s.clock.synced() {
        out.gate(WaitingReason::ClockUnsynchronised);
    } else if (table == "dnssec_queue" && !cfg.dnssec.audit.enabled)
        || (table == "crosscheck_queue" && !cfg.crosscheck.enabled)
    {
        out.gate(WaitingReason::Disabled);
    } else if table == "crosscheck_queue" && cfg.crosscheck.group.is_none() {
        out.gate(WaitingReason::NotConfigured);
    }
    if out.ready > 0 && s.scheduler.light.is_full() {
        out.gate(WaitingReason::LaneFull);
    }
    Ok(out)
}

/// Active jobs (waiting and running) in each lane, matching every other `queue_depth` gauge.
pub fn lane_depths(s: &AppState) -> [(&'static str, usize); 2] {
    [
        ("light", s.scheduler.light.depth()),
        ("heavy", s.scheduler.heavy.active_depth()),
    ]
}

/// `queue_depth` for the lanes and each light-lane queue, not for each heavy kind.
pub async fn gauges(s: &AppState) -> Vec<(String, crate::metrics::Labels, f64)> {
    let mut out = Vec::with_capacity(ALL.len());
    for q in ALL {
        let depth = match q.source {
            Source::Light => as_count(s.scheduler.light.depth()),
            Source::Heavy(None) => as_count(s.scheduler.heavy.active_depth()),
            // A heavy kind's jobs count in the heavy lane's depth. Its own series would add a line
            // of zeros most of the time; the Queues page shows each kind live.
            Source::Heavy(Some(_)) => continue,
            _ => {
                let c = match q.counts(s).await {
                    Ok(counts) => counts,
                    Err(error) => {
                        tracing::warn!(queue = q.id, %error, "sampling queue depth failed");
                        continue;
                    }
                };
                if c.awaiting_sample || c.unavailable {
                    continue;
                }
                c.ready + c.delayed + c.in_flight
            }
        };
        let Ok(depth) = u32::try_from(depth) else {
            tracing::warn!(queue = q.id, depth, "queue depth exceeds gauge range");
            continue;
        };
        out.push((
            "queue_depth".into(),
            crate::metrics::labels("", &[("queue", q.id)]),
            f64::from(depth),
        ));
    }
    out
}

pub async fn drops(
    s: &AppState,
    from: Timestamp,
    to: Timestamp,
) -> anyhow::Result<BTreeMap<String, BTreeMap<String, u64>>> {
    s.metrics_db
        .read(move |c| {
            let mut table = BTreeMap::<String, BTreeMap<String, u64>>::new();
            let mut stmt = c.prepare_cached(
                "SELECT json_extract(labels_json,'$.queue'), json_extract(labels_json,'$.reason'),
            CAST(sum(value) AS INTEGER) FROM series JOIN points ON series.id = points.series_id
            WHERE name = 'queue_dropped' AND ts >= ?1 AND ts < ?2 GROUP BY 1,2",
            )?;
            let mut rows = stmt.query(rusqlite::params![from.as_millisecond(), to.as_millisecond()])?;
            while let Some(row) = rows.next()? {
                table
                    .entry(row.get(0)?)
                    .or_default()
                    .insert(row.get(1)?, row.get(2)?);
            }
            Ok(table)
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_waiting_reason_preserves_higher_severity_across_providers() {
        let mut waiting = None;
        merge_waiting_reason(&mut waiting, WaitingReason::InvalidCredentials);
        merge_waiting_reason(&mut waiting, WaitingReason::RateLimited);
        merge_waiting_reason(&mut waiting, WaitingReason::ProviderBusy);
        merge_waiting_reason(&mut waiting, WaitingReason::CircuitOpen);
        merge_waiting_reason(&mut waiting, WaitingReason::UpstreamUnreachable);
        assert_eq!(waiting, Some(WaitingReason::InvalidCredentials));

        let mut reverse = None;
        merge_waiting_reason(&mut reverse, WaitingReason::ProviderBusy);
        merge_waiting_reason(&mut reverse, WaitingReason::RateLimited);
        assert_eq!(reverse, Some(WaitingReason::RateLimited));
        merge_waiting_reason(&mut reverse, WaitingReason::CircuitOpen);
        assert_eq!(reverse, Some(WaitingReason::CircuitOpen));
        merge_waiting_reason(&mut reverse, WaitingReason::InvalidCredentials);
        assert_eq!(reverse, Some(WaitingReason::InvalidCredentials));
    }
}
