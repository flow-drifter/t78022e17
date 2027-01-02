//! `GET logs/export`: one file with every record the filters match, sent while it is read.

use axum::http::{Method, StatusCode};
use jiff::{SignedDuration, Timestamp};
use picket_core::clock::ManualTime;
use picket_core::logs::ingest::QUERY_EXPORT_SLOTS;
use picket_core::logs::partition::LogStore;
use serde_json::{Value, json};

use crate::common::bundles::{get, ui};
use crate::common::feeds::wait_until;
use crate::common::{self, Core};

/// Records in the newer of the two hours: more pages than a client that stops reading is ahead of.
const MANY: usize = 4_500;

/// A core whose log holds `MANY` records of 10:00 and one of 09:00, at 11:30.
async fn core() -> (Core, [Timestamp; 2]) {
    let (dir, init, ..) = common::init_dir();
    common::set_settings(dir.path(), json!({"web": {"tls": "off"}}));
    let hours = ["2026-11-24T10:00:00Z", "2026-11-24T09:00:00Z"].map(|h| h.parse::<Timestamp>().unwrap());
    let store = LogStore::new(dir.path());
    for (hour, n) in hours.iter().zip([MANY, 1]) {
        let p = store.open(hour, true).unwrap().unwrap();
        let tx = p.conn.unchecked_transaction().unwrap();
        for seq in 0..n {
            let ts = picket_api::time::format_micros(&(*hour + SignedDuration::from_millis(seq as i64)));
            let decision = if seq % 3 == 0 { "block" } else { "allow" };
            tx.execute(
                "INSERT INTO events(edge_id, boot, seq, ts, qname, qtype, decision)
                 VALUES ('home', ?1, ?2, ?3, 'a.example', 'A', ?4)",
                rusqlite::params![hour.to_string(), seq as i64, ts, decision],
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }
    let opts = picket_core::run::StartOptions {
        time: Some(ManualTime::starting_at("2026-11-24T11:30:00Z".parse().unwrap())),
        ..Default::default()
    };
    (common::start_core_in(dir, init, opts).await, hours)
}

/// An export whose client has read only the head of its response.
async fn stalled(c: &Core) -> reqwest::Response {
    common::stalling_client()
        .get(format!("{}/api/ui/v1/logs/export", c.base("http")))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap()
}

/// The file holds what paging through the search gives, whole and in its order.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_export_holds_every_match() {
    let (c, _) = core().await;
    let filter = "from=2026-11-24T09:00:00Z&to=2026-11-24T11:00:00Z&decision=block";
    let (mut pages, mut cursor) = (Vec::new(), String::new());
    loop {
        let (status, page) = get(&c, &format!("/logs?{filter}&limit=500{cursor}")).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        pages.extend(page["items"].as_array().unwrap().iter().cloned());
        let Some(next) = page["next_cursor"].as_str() else {
            break;
        };
        cursor = format!("&cursor={next}");
    }
    assert_eq!(pages.len(), MANY / 3 + 1);

    let r = ui(&c, Method::GET, &format!("/logs/export?{filter}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        r.headers()["content-disposition"],
        "attachment; filename=\"picket-queries.json\""
    );
    let text = r.text().await.unwrap();
    let file: Value = serde_json::from_str(&text).unwrap();
    assert!(text.starts_with("{\n  \"exported_at\""), "{}", &text[..80]);
    assert!(text.ends_with("\n    }\n  ]\n}"), "{}", &text[text.len() - 40..]);
    assert_eq!(file["items"], json!(pages));
    assert_eq!(
        file["filter"],
        json!({"from": "2026-11-24T09:00:00Z", "to": "2026-11-24T11:00:00Z", "decision": "block"})
    );
    assert_eq!(file["totals"]["total"], json!(pages.len()));
    assert_eq!(file["truncated"], json!(false));

    // A filter of blanks only is one left out.
    let query = "from=&to=&edge=%20&qname=other.example";
    let (_, file) = get(&c, &format!("/logs/export?{query}")).await;
    assert_eq!(file["filter"], json!({"qname": "other.example"}));
    // And blanks around one aren't part of it.
    let query = "from=%202026-11-24T09:00:00Z%20&to=2026-11-24T10:00:00Z%20&edge=%20home";
    let (_, file) = get(&c, &format!("/logs/export?{query}")).await;
    assert_eq!(
        file["filter"],
        json!({"from": "2026-11-24T09:00:00Z", "to": "2026-11-24T10:00:00Z", "edge": "home"})
    );
    assert_eq!(file["totals"]["total"], 1);

    let (status, none) = get(&c, "/logs/export?qname=other.example").await;
    assert_eq!((status, &none["items"]), (StatusCode::OK, &json!([])));
    let (status, refused) = get(&c, "/logs/export?decision=maybe").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
}

/// Records that expire before they are read end the download, which the browser then reports as failed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_export_fails_when_records_expire_meanwhile() {
    let (c, [_, older]) = core().await;
    let whole = stalled(&c).await.bytes().await.unwrap();
    assert!(whole.ends_with(b"]\n}"));
    let r = stalled(&c).await;
    assert_eq!(r.status(), StatusCode::OK);
    c.state.logs.writer().store().delete(&older).unwrap();
    assert!(r.bytes().await.is_err(), "the file looks complete");
}

/// Records that come in after the totals were counted are in the file, and its end says how many.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_export_says_how_many_records_came_in_meanwhile() {
    let (c, [_, older]) = core().await;
    let whole: Value = stalled(&c).await.json().await.unwrap();
    assert!(whole.get("late").is_none());
    let r = stalled(&c).await;
    assert_eq!(r.status(), StatusCode::OK);
    // Nothing else writes to this hour.
    let hour = c.state.logs.writer().store().open(&older, true).unwrap().unwrap();
    let ts = picket_api::time::format_micros(&(older + SignedDuration::from_mins(1)));
    let insert = "INSERT INTO events(edge_id, boot, seq, ts, qname, qtype, decision)
                  VALUES ('home', 'late', 1, ?1, 'late.example', 'A', 'allow')";
    hour.conn.execute(insert, [ts]).unwrap();
    let file: Value = r.json().await.unwrap();
    let items = file["items"].as_array().unwrap();
    assert_eq!((items.len(), &file["late"]), (MANY + 2, &json!(1)));
    assert_eq!(file["totals"]["total"], json!(MANY + 1));
    assert_eq!(items[MANY]["qname"], "late.example");
}

/// Only a few run at once, and one whose client goes away makes room for another.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_export_ends_with_its_client() {
    let (c, _) = core().await;
    let mut running = Vec::new();
    for _ in 0..QUERY_EXPORT_SLOTS {
        running.push(stalled(&c).await);
    }
    let (status, busy) = get(&c, "/logs/export").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{busy}");
    running.pop();
    let logs = &c.state.logs;
    let free = std::cell::RefCell::new(None);
    wait_until("the slot of the client that went away", || async {
        *free.borrow_mut() = logs.try_query_export_slot();
        free.borrow().is_some()
    })
    .await;
    // The others still hold theirs: it wasn't the time limit for a client that takes nothing.
    assert!(logs.try_query_export_slot().is_none());
}
