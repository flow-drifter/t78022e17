//! Best-effort listener observations. Log ingestion never waits for this worker.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use jiff::Timestamp;
use picket_api::logs::DeliveryRecord;
use rusqlite::params;
use tokio::sync::mpsc;

use super::partition::Partition;
use super::writer::LogWriter;
use crate::clock::Clock;
use crate::state::AppState;

// Up to four waiting batches plus the one worker's current batch. Each wire batch
// already has a record limit. Bound historical file opens and yield the partition
// writer after each small group, even when the entire batch targets one hour.
const QUEUE: usize = 4;
const MAX_HOURS: usize = 4;
const CHUNK: usize = 128;

type Hours = BTreeMap<Timestamp, Vec<DeliveryRecord>>;

struct Authority {
    core: crate::db::Db,
    edge: String,
    key: String,
}

struct Batch {
    auth: Arc<Authority>,
    hours: Hours,
    metrics: Arc<crate::metrics::Metrics>,
    metrics_db: crate::db::Db,
    clock: Arc<Clock>,
    events: Arc<crate::web::events::Coalesced>,
}

pub(super) struct Deliveries(mpsc::Sender<Batch>);

impl Deliveries {
    pub(super) fn start(writer: LogWriter) -> Self {
        let (tx, mut rx) = mpsc::channel::<Batch>(QUEUE);
        tokio::spawn(async move {
            while let Some(batch) = rx.recv().await {
                batch.store(&writer).await;
            }
        });
        Self(tx)
    }

    /// Returns the number shed at admission. The worker accounts for later failures.
    pub(super) fn enqueue(&self, state: &AppState, edge: &str, key: &str, mut hours: Hours) -> usize {
        if hours.is_empty() {
            return 0;
        }
        let Ok(slot) = self.0.try_reserve() else {
            return hours.values().map(Vec::len).sum();
        };
        let dropped = limit_hours(&mut hours);
        slot.send(Batch {
            auth: Arc::new(Authority {
                core: state.db.clone(),
                edge: edge.to_owned(),
                key: key.to_owned(),
            }),
            hours,
            metrics: state.metrics.clone(),
            metrics_db: state.metrics_db.clone(),
            clock: state.clock.clone(),
            events: state.events.coalesced().clone(),
        });
        dropped
    }
}

fn limit_hours(hours: &mut Hours) -> usize {
    let mut dropped = 0;
    while hours.len() > MAX_HOURS {
        if let Some((_, rows)) = hours.pop_first() {
            dropped += rows.len();
        }
    }
    dropped
}

impl Batch {
    // A query clamped from a future hour keeps its original partition on retries.
    // Read those pins here so optional markers never add database work to the ACK.
    async fn pin_hours(&mut self) -> anyhow::Result<()> {
        let mut wanted = BTreeMap::<String, BTreeSet<i64>>::new();
        for d in self.hours.values().flatten() {
            wanted
                .entry(d.h.boot.clone())
                .or_default()
                .insert(i64::try_from(d.query_seq)?);
        }
        let edge = self.auth.edge.clone();
        let pins = self
            .auth
            .core
            .read(move |db| Ok::<_, anyhow::Error>(super::ingest::read_pins(db, &edge, &wanted)?))
            .await?;
        if !pins.is_empty() {
            for (hour, rows) in std::mem::take(&mut self.hours) {
                for d in rows {
                    let pin = pins
                        .get(&(d.h.boot.clone(), i64::try_from(d.query_seq)?))
                        .and_then(|s| crate::util::parse_ts(s));
                    self.hours
                        .entry(pin.map_or(hour, |h| hour.min(h)))
                        .or_default()
                        .push(d);
                }
            }
        }
        Ok(())
    }

    async fn store(mut self, writer: &LogWriter) {
        let mut dropped = if let Err(error) = self.pin_hours().await {
            tracing::warn!(%error, "could not locate delivery timings");
            std::mem::take(&mut self.hours)
                .into_values()
                .map(|rows| rows.len())
                .sum()
        } else {
            limit_hours(&mut self.hours)
        };
        for (hour, rows) in self.hours {
            let mut rows = rows.into_iter();
            while rows.len() > 0 {
                let chunk: Vec<_> = rows.by_ref().take(CHUNK).collect();
                let count = chunk.len();
                let auth = self.auth.clone();
                let result = writer
                    .with_idle_partition(hour, move |p| attach(p, &auth, &chunk))
                    .await;
                match result {
                    Ok(Some(records)) => self.events.log_delivery(records),
                    Ok(None) => {}
                    Err(error) => {
                        tracing::warn!(%hour, count, %error, "dropping optional delivery timings");
                        dropped += count;
                    }
                }
            }
        }
        if dropped > 0 {
            let labels = crate::metrics::labels(&self.auth.edge, &[("reason", "store_failed")]);
            let items = vec![(
                "log_dropped".to_string(),
                labels,
                self.clock.now().as_millisecond(),
                dropped as f64,
            )];
            self.metrics.count(&self.metrics_db, items).await;
        }
    }
}

fn attach(p: &mut Partition, auth: &Authority, rows: &[DeliveryRecord]) -> anyhow::Result<Vec<String>> {
    if !p.has_column("events", "trace_json") {
        return Ok(Vec::new());
    }
    let tx = p.conn.transaction()?;
    let mut updated = Vec::new();
    {
        let mut update = tx.prepare_cached(
            "UPDATE events SET trace_json = json_set(trace_json, '$.delivery', json(?1))
             WHERE edge_id = ?2 AND boot = ?3 AND seq = ?4
               AND json_valid(trace_json) AND json_valid(timings_json)
               AND json_extract(timings_json, '$.total') <= ?5
               AND json_type(trace_json, '$.delivery') IS NULL
             RETURNING ts",
        )?;
        for d in rows {
            let seq = i64::try_from(d.query_seq)?;
            let mut returned = update.query_map(
                params![
                    serde_json::to_string(&d.delivery)?,
                    auth.edge,
                    d.h.boot,
                    seq,
                    d.delivery.start_us,
                ],
                |r| r.get::<_, String>(0),
            )?;
            if let Some(ts) = returned.next().transpose()? {
                updated.push(super::record::record_id(&ts, &auth.edge, &d.h.boot, seq));
            }
        }
    }
    if updated.is_empty() {
        return Ok(Vec::new());
    }
    // Order matching partition writes with key replacement in core.db. The auxiliary
    // connection makes no Core changes. If its writer is busy, shed this observation.
    let mut core =
        rusqlite::Connection::open_with_flags(auth.core.path(), rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    core.busy_timeout(Duration::from_millis(5))?;
    let authority = core.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if crate::edges::status::key_holds(&authority, &auth.edge, &auth.key)? {
        tx.commit()?;
        return Ok(updated);
    }
    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use picket_api::logs::{DeliveryOutcome, RecordHeader, ReplyDelivery};

    fn make_delivery(boot: &str, query_seq: u64, start_us: u64, end_us: u64) -> DeliveryRecord {
        DeliveryRecord {
            h: RecordHeader {
                ts: jiff::Timestamp::from_second(1_763_947_800).unwrap(),
                boot: boot.to_owned(),
                seq: query_seq + 100,
            },
            query_seq,
            delivery: ReplyDelivery {
                start_us,
                end_us,
                outcome: DeliveryOutcome::Sent,
            },
        }
    }

    async fn open_test_core(dir: &std::path::Path, edge: &str, key: &str) -> crate::db::Db {
        let opts = crate::db::DbOptions::core(dir);
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let db = crate::db::Db::open(opts).unwrap();
        let edge_id = edge.to_owned();
        let key_fp = key.to_owned();
        db.write(move |c| {
            c.execute(
                "INSERT INTO edges(id, name, key_sha256, settings_json, created_at) VALUES (?1, ?2, ?3, '{}', '2026-11-24T01:00:00Z')",
                params![edge_id, "Test edge", key_fp],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
        db
    }

    #[tokio::test]
    async fn attach_returns_committed_record_ids_and_skips_noops_and_revoked_keys() {
        let dir = tempfile::tempdir().unwrap();
        let db = open_test_core(dir.path(), "e-home", "fp-active").await;
        let hour = jiff::Timestamp::from_second(1_763_947_200).unwrap();
        let mut partition = super::super::partition::LogStore::new(dir.path())
            .open(&hour, true)
            .unwrap()
            .unwrap();
        let ts = "2026-11-24T01:30:00.000000Z";
        partition
            .conn
            .execute(
                "INSERT INTO events(edge_id, boot, seq, ts, listener, proto, client_ip, qname, qtype, rcode, decision, timings_json, trace_json)
                 VALUES ('e-home', 'boot1', 1, ?1, 'lan', 'udp', '192.0.2.15', 'a.example', 'A', 'NOERROR', 'allow', '{\"total\":1000,\"filter\":50}', '{\"spans\":[]}'),
                        ('e-home', 'boot1', 2, ?1, 'lan', 'udp', '192.0.2.15', 'b.example', 'A', 'NOERROR', 'allow', '{\"total\":1000,\"filter\":50}', NULL),
                        ('e-home', 'boot1', 3, ?1, 'lan', 'udp', '192.0.2.15', 'c.example', 'A', 'NOERROR', 'allow', '{\"total\":1000,\"filter\":50}', '{\"spans\":[]}')",
                [ts],
            )
            .unwrap();

        // Revoked / mismatched key must not commit or report updated records.
        let bad_auth = Authority {
            core: db.clone(),
            edge: "e-home".into(),
            key: "fp-revoked".into(),
        };
        let revoked_ids = attach(
            &mut partition,
            &bad_auth,
            &[make_delivery("boot1", 1, 1200, 1400)],
        )
        .unwrap();
        assert!(revoked_ids.is_empty());

        // Active key commits only records with valid trace_json and no existing delivery.
        let good_auth = Authority {
            core: db.clone(),
            edge: "e-home".into(),
            key: "fp-active".into(),
        };
        let committed = attach(
            &mut partition,
            &good_auth,
            &[
                make_delivery("boot1", 1, 1200, 1400),
                make_delivery("boot1", 2, 1200, 1400), // trace_json is NULL
                make_delivery("boot1", 3, 500, 700),   // start_us < timings.total
            ],
        )
        .unwrap();
        assert_eq!(
            committed,
            vec![super::super::record::record_id(ts, "e-home", "boot1", 1)]
        );

        // Re-sending delivery for already-populated seq=1 is a no-op and emits nothing.
        let repeat = attach(
            &mut partition,
            &good_auth,
            &[make_delivery("boot1", 1, 1200, 1400)],
        )
        .unwrap();
        assert!(repeat.is_empty());
    }
}
