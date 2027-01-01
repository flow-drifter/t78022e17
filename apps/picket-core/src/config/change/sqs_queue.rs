//! SQS queues (#322): the queues feed providers subscribe to.
//!
//! - **Validation.** A queue is never deleted while a feed provider subscribes to it; the
//!   refusal names them.
//! - **Storage.** The `sqs_queues` row, and its `sqs_queue_state` row with a new `gen` at each
//!   save that changes it, so a poll task started for the old definition writes nothing more
//!   and the next reload starts one for the new. Another queue URL also ends the receive streak
//!   and forgets the recent message ids.

use anyhow::Result;
use rusqlite::Transaction;
use serde_json::Value;

use super::{Cascade, Decode, Handler, SetOff, parse, with_path_id};
use crate::config::model::{EntityKind, Model, SqsQueueDef};
use crate::config::store::write_sqs_queue;
use crate::error::{CoreError, CoreResult};

pub(crate) struct SqsQueue;

impl Handler for SqsQueue {
    const KIND: EntityKind = EntityKind::SqsQueue;
    type Def = SqsQueueDef;

    fn decode(_m: &Model, body: Value, cx: &mut Decode) -> CoreResult<SqsQueueDef> {
        parse(Self::KIND, with_path_id(body, cx.path_id()))
    }

    fn id(def: &mut SqsQueueDef) -> &mut String {
        &mut def.id
    }

    fn store(m: &mut Model, id: &str, q: SqsQueueDef, _cx: &mut Decode) -> CoreResult<()> {
        m.sqs_queues.insert(id.into(), q);
        Ok(())
    }

    fn refuse_delete(before: &Model, id: &str) -> CoreResult<()> {
        let users: Vec<&str> = before
            .feed_providers
            .values()
            .filter(|p| p.sqs_queue() == Some(id))
            .map(|p| p.name.as_str())
            .collect();
        if users.is_empty() {
            Ok(())
        } else {
            Err(CoreError::Conflict(format!(
                "SQS queue {:?} is used by feed providers {}",
                before.sqs_queues.get(id).map_or(id, |q| &q.name),
                users.join(", ")
            )))
        }
    }

    fn remove(m: &mut Model, id: &str, _cascade: &mut Cascade) {
        m.sqs_queues.remove(id);
    }

    fn write(tx: &Transaction<'_>, m: &Model, id: &str) -> Result<()> {
        write_sqs_queue(tx, &m.sqs_queues[id])
    }

    fn persist(
        tx: &Transaction<'_>,
        _now: jiff::Timestamp,
        before: &Model,
        after: &Model,
        id: &str,
        _set_off: &mut Vec<SetOff>,
    ) -> Result<()> {
        let q = &after.sqs_queues[id];
        write_sqs_queue(tx, q)?;
        let old = before.sqs_queues.get(id);
        if old != Some(q) {
            new_gen(tx, id)?;
        }
        if old.is_some_and(|o| o.queue_url != q.queue_url) {
            // Another queue: the old one's receive streak, message ids, and pending payloads say
            // nothing of it.
            crate::feeds::sqs::clear_queue_pending(tx, id)?;
            tx.execute(
                "UPDATE sqs_queue_state SET receive_failing_since = NULL, recent_ids_json = '[]'
                 WHERE queue_id = ?1",
                [id],
            )?;
        }
        Ok(())
    }

    fn delete_rows(tx: &Transaction<'_>, _now: jiff::Timestamp, id: &str) -> Result<()> {
        tx.execute("DELETE FROM sqs_queues WHERE id = ?1", [id])?;
        tx.execute("DELETE FROM sqs_queue_state WHERE queue_id = ?1", [id])?;
        Ok(())
    }
}

/// A new poll generation: the running task stops writing, and the next reload starts another.
pub(super) fn new_gen(tx: &Transaction<'_>, id: &str) -> Result<()> {
    tx.execute(
        "INSERT INTO sqs_queue_state(queue_id, gen) VALUES (?1, random())
         ON CONFLICT(queue_id) DO UPDATE SET gen = random()",
        [id],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A queue saved with another URL delivers nothing it received at its old one; one saved with
    /// another name keeps what waits.
    #[test]
    fn a_retargeted_queues_messages_are_dropped() {
        let mut c = rusqlite::Connection::open_in_memory().unwrap();
        crate::db::schema::create(&mut c, &crate::db::schema::CORE).unwrap();
        for (provider, queue) in [("p1", "q1"), ("p2", "q1"), ("p3", "q2")] {
            c.execute(
                "INSERT INTO feed_provider_sqs_messages(provider_id, seq, queue_id, message_id, body, received_at, byte_len)
                 VALUES (?1, 1, ?2, 'm', '{}', '2026-01-01T00:00:00Z', 2)",
                [provider, queue],
            )
            .unwrap();
        }
        let model = |name: &str, queue: &str| {
            let q: SqsQueueDef = serde_json::from_value(serde_json::json!({
                "id": "q1", "name": name,
                "queue_url": format!("https://sqs.eu-west-1.amazonaws.com/123456789012/{queue}"),
                "access_key_id": "id", "secret_access_key": "${secret:key}",
            }))
            .unwrap();
            let mut m = Model::default();
            m.sqs_queues.insert("q1".into(), q);
            m
        };
        let old = model("Lists", "lists");
        let mut left_after = |new: &Model| -> Vec<String> {
            let tx = c.transaction().unwrap();
            let now = jiff::Timestamp::UNIX_EPOCH;
            SqsQueue::persist(&tx, now, &old, new, "q1", &mut Vec::new()).unwrap();
            tx.prepare("SELECT provider_id FROM feed_provider_sqs_messages ORDER BY provider_id")
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap()
        };
        assert_eq!(left_after(&model("Renamed", "lists")), ["p1", "p2", "p3"]);
        assert_eq!(left_after(&model("Lists", "other")), ["p3"]);
    }
}
