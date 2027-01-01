//! Alert evidence (core.md §9 "Evidence"; build-and-test.md §5 "Block alerts": evidence at its
//! caps): the rule and its backfill made with the alert, the backfill paging every matching
//! record and resuming after a stop, live capture never overlapping it, the shared budget charged
//! at every insert and recounted at start, full record copies, rules about answers, and deletes.
//!
//! The fixture's analysis is paused; these tests stand in for its two seams: they mark records
//! analysed (`log_progress`, kind `analysis`) and call live capture ([`evidence::capture_in`]) as
//! an analysis transaction would, and raise alerts with [`evidence::raise_security_with_rule_in`].

use crate::common;

use common::bundles::get;
use common::logs::{Setup, answer_record, answer_wire};
use jiff::Timestamp;
use picket_core::alerts::{Changes, RaiseSpec, Severity};
use picket_core::logs::evidence::{self, Capture, EvidenceRule};
use picket_core::logs::partition::{LogStore, hour_key, hour_start};
use picket_core::logs::record::{self, Rec};
use serde_json::{Value, json};

/// Start each batch in a complete hour so its later records stay in the partition `records` reads.
fn previous_hour(s: &Setup) -> Timestamp {
    hour_start(&s.c.state.clock.now()) - jiff::SignedDuration::from_hours(1)
}

/// Every record of `at`'s partition, by rowid.
fn records(s: &Setup, at: Timestamp) -> Vec<Rec> {
    let store = LogStore::new(s.c.dir.path());
    let p = store.open(&hour_start(&at), false).unwrap().unwrap();
    record::load(&p, "ORDER BY e.rowid", &[]).unwrap()
}

/// Marks `at`'s partition analysed through `rowid`, as the analysis does after a batch.
async fn analysed(s: &Setup, at: Timestamp, rowid: i64) {
    let h = hour_key(&hour_start(&at));
    s.c.state
        .db
        .write(move |c| {
            c.execute(
                "INSERT INTO log_progress(hour, kind, value) VALUES (?1, 'analysis', ?2)
                 ON CONFLICT(hour, kind) DO UPDATE SET value = excluded.value",
                rusqlite::params![h, rowid],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

/// Raises a security alert with `rule` in one transaction; the alert's id when the rule was made.
async fn raise(s: &Setup, key: &str, rule: EvidenceRule) -> Option<i64> {
    let alerts = s.c.state.alerts.clone();
    let spec = RaiseSpec::new(
        "category_blocked",
        Severity::Warning,
        key.to_string(),
        "test alert",
        json!({}),
    );
    let (ch, id) =
        s.c.state
            .db
            .write(move |c| {
                let tx = c.transaction()?;
                let mut ch = Changes::default();
                let id = evidence::raise_security_with_rule_in(&alerts, &tx, &spec, &rule, &mut ch)?;
                tx.commit()?;
                alerts.committed(&ch);
                Ok::<_, anyhow::Error>((ch, id))
            })
            .await
            .unwrap();
    s.c.state.alerts.announce(ch);
    id
}

/// Live capture of `recs` in one transaction, as an analysis batch makes it.
async fn live(s: &Setup, cap: Option<std::sync::Arc<Capture>>, recs: Vec<Rec>) -> usize {
    let per = s.c.state.settings().alerts.evidence_per_alert;
    live_within(s, cap, recs, per).await
}

/// [`live`] with the limit `per` on an alert's copies.
async fn live_within(s: &Setup, cap: Option<std::sync::Arc<Capture>>, recs: Vec<Rec>, per: u32) -> usize {
    let settings = s.c.state.settings();
    let total = u64::from(settings.alerts.evidence_total_mib) * 1024 * 1024;
    let an = s.c.state.analysis.clone();
    let alerts = s.c.state.alerts.clone();
    s.c.state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let refs: Vec<&Rec> = recs.iter().collect();
            let cap: &Capture = cap.as_deref().unwrap_or(&an.capture);
            let mut touched = evidence::Touched::default();
            let (n, freed) = evidence::capture_in(cap, &tx, &refs, per, total, &mut touched)?;
            tx.commit()?;
            // Evictions give their bytes back once committed, and the alerts are noted for the UI.
            cap.release(freed);
            alerts.evidence_changed(c, &touched);
            Ok::<_, anyhow::Error>(n)
        })
        .await
        .unwrap()
}

async fn backfill(s: &Setup, id: i64) {
    evidence::run_backfill(&s.c.state, id).await.unwrap();
}

/// Each alert gets its turn: one raised after many others gets its records before the first of those has
/// all of theirs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_alert_gets_its_turn_among_many_backfills() {
    const ALERTS: i64 = 260;
    let s = Setup::new(None).await;
    s.c.state
        .db
        .write(move |c| {
            // The steps as they are made. No partition has these hours, so a step only goes on to the next.
            c.execute_batch(
                "CREATE TABLE steps(n INTEGER PRIMARY KEY, alert INTEGER NOT NULL, done INTEGER NOT NULL);
                 CREATE TRIGGER a_step AFTER UPDATE OF backfill_json ON alert_evidence_rules BEGIN
                   INSERT INTO steps(alert, done) VALUES (new.alert_id, new.backfill_json IS NULL);
                 END;",
            )?;
            let todo: Vec<_> = (0..3).map(|h| (format!("2020-01-01T{h:02}"), 0, 1)).collect();
            let work = json!({"todo": todo}).to_string();
            let rule = json!({"domain": "a.example"}).to_string();
            for id in 1..=ALERTS {
                c.execute(
                    "INSERT INTO alert_evidence_rules(alert_id, rule_json, created_at, backfill_json)
                     VALUES (?1, ?2, '2020-01-01T00:00:00Z', ?3)",
                    rusqlite::params![id, rule, work],
                )?;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    evidence::start_backfills(&s.c.state);
    let step = async |q: &'static str| -> i64 {
        let one = move |c: &rusqlite::Connection| Ok::<_, anyhow::Error>(c.query_row(q, [], |r| r.get(0))?);
        s.c.state.db.read(one).await.unwrap()
    };
    common::feeds::wait_until("the backfills", || async {
        step("SELECT count(*) FROM steps WHERE done").await == ALERTS
    })
    .await;
    let last = step("SELECT min(n) FROM steps WHERE alert = 260").await;
    let first = step("SELECT min(n) FROM steps WHERE done").await;
    assert!(
        last < first,
        "alert 260 at step {last}, the first done at {first}"
    );
}

async fn evidence_of(s: &Setup, id: i64) -> Value {
    let (st, ev) = get(&s.c, &format!("/alerts/{id}/evidence")).await;
    assert_eq!(st, 200, "{ev}");
    ev
}

/// The copies' names in event-time order (the evidence view pages newest stored first; the
/// kept copies are the first and the latest by event time, core.md §9).
fn qnames(ev: &Value) -> Vec<String> {
    let mut v: Vec<(String, String)> = ev["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["ts"].as_str().unwrap_or_default().to_string(),
                r["qname"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    v.sort();
    v.into_iter().map(|(_, n)| n).collect()
}

/// The bytes stored, as a recount on the writer finds them.
async fn stored(s: &Setup) -> u64 {
    s.c.state
        .db
        .write(move |c| Ok::<_, anyhow::Error>(Capture::default().recount(c)?))
        .await
        .unwrap()
}

/// A `q` record from `device` at `at` for `qname`, allowed with no reason.
fn allowed(s: &Setup, seq: u64, at: Timestamp, qname: &str, device: &str) -> Value {
    let mut r = s.q("b-ev", seq, at, qname, "allow", Value::Null);
    r["device"] = json!(device);
    r
}

/// N8: the backfill reads every matching record in the window, not a page per hour: exact counts
/// past `evidence_per_alert`, the first and the latest copies, and a device filter applied before
/// any page.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backfill_pages_every_matching_record() {
    let s = Setup::new(Some(json!({"alerts": {"evidence_per_alert": 10}}))).await;
    let t0 = previous_hour(&s);
    let mut lines = Vec::new();
    for i in 0..1040u64 {
        // Only the tablet's 30 records are the alert's: 22 in the first page of 1,024 name matches
        // and 8 in the second.
        let dev = if i % 2 == 0 && !(30..1010).contains(&i) {
            "tablet"
        } else {
            "phone"
        };
        lines.push(allowed(
            &s,
            i + 1,
            t0 + jiff::SignedDuration::from_millis(i as i64 * 10),
            &format!("h{i}.ads.example"),
            dev,
        ));
    }
    lines.push(allowed(&s, 2000, t0, "other.example", "tablet"));
    // One request takes at most 1,000 records.
    for batch in lines.chunks(1000) {
        s.post(batch.to_vec()).await;
    }
    let recs = records(&s, t0);
    analysed(&s, t0, recs.last().unwrap().rowid).await;
    let id = raise(
        &s,
        "category_blocked:tablet:ads.example",
        EvidenceRule {
            domain: "ads.example".into(),
            device: Some("tablet".into()),
            ..Default::default()
        },
    )
    .await
    .expect("the rule is made with the alert");
    let step = evidence::backfill_step(&s.c.state, id).await.unwrap();
    assert_eq!(step, evidence::Step::More, "a second page is left");
    let ev = evidence_of(&s, id).await;
    assert_eq!(ev["counts"]["client"]["tablet"], 22, "{ev}");
    backfill(&s, id).await;
    let ev = evidence_of(&s, id).await;
    assert_eq!(ev["counts"]["client"]["tablet"], 30, "{ev}");
    assert!(ev["counts"]["client"].get("phone").is_none());
    let counts = ev["counts"]["name"].as_object().unwrap();
    assert_eq!(counts.len(), 30);
    assert!(counts.values().all(|n| *n == 1), "{ev}");
    let names = qnames(&ev);
    assert_eq!(names.len(), 10, "{names:?}");
    assert_eq!(names[0], "h0.ads.example");
    assert_eq!(names[4], "h8.ads.example");
    assert_eq!(names[5], "h1030.ads.example", "the latest half: {names:?}");
    assert_eq!(names[9], "h1038.ads.example");
    let left: Option<String> = s
        .scalar_core(&format!(
            "SELECT backfill_json FROM alert_evidence_rules WHERE alert_id = {id}"
        ))
        .await;
    assert!(left.is_none(), "the backfill is done");
}

/// N3 and N9: the rule and its backfill are made in the raising transaction, so a stop before
/// any capture task ran still backfills; a backfill stopped part-way resumes where it stopped
/// and counts each record once; records analysed after the rule are live capture's alone, even
/// when the caps evicted their copies.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_interrupted_backfill_resumes_and_counts_once() {
    let s = Setup::new(Some(json!({"alerts": {"evidence_per_alert": 10}}))).await;
    // Use two complete hours so none of the records can cross a partition boundary.
    let hour = hour_start(&s.c.state.clock.now());
    let older = hour - jiff::SignedDuration::from_hours(2);
    let newer = hour - jiff::SignedDuration::from_hours(1);
    let mut lines = Vec::new();
    for i in 0..8u64 {
        lines.push(allowed(
            &s,
            i + 1,
            older + jiff::SignedDuration::from_secs(i as i64),
            &format!("o{i}.bad.example"),
            "tablet",
        ));
        lines.push(allowed(
            &s,
            i + 101,
            newer + jiff::SignedDuration::from_secs(i as i64),
            &format!("n{i}.bad.example"),
            "tablet",
        ));
    }
    s.post(lines).await;
    analysed(&s, older, records(&s, older).last().unwrap().rowid).await;
    analysed(&s, newer, records(&s, newer).last().unwrap().rowid).await;
    let id = raise(
        &s,
        "category_blocked:tablet:bad.example",
        EvidenceRule {
            domain: "bad.example".into(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    // Nothing has woken the backfill worker yet, so no step ran.
    let todo: String = s
        .scalar_core(&format!(
            "SELECT backfill_json FROM alert_evidence_rules WHERE alert_id = {id}"
        ))
        .await;
    assert!(todo.contains(&hour_key(&hour_start(&older))), "{todo}");
    // One step (the older partition), then a stop.
    let step = evidence::backfill_step(&s.c.state, id).await.unwrap();
    assert_eq!(step, evidence::Step::More);
    let ev = evidence_of(&s, id).await;
    assert_eq!(ev["counts"]["client"]["tablet"], 8, "{ev}");
    // Records ingested and analysed after the rule: live capture's, past the copy cap.
    let mut lines = Vec::new();
    for i in 0..12u64 {
        lines.push(allowed(
            &s,
            i + 201,
            newer + jiff::SignedDuration::from_secs(30 + i as i64),
            &format!("l{i}.bad.example"),
            "tablet",
        ));
    }
    s.post(lines).await;
    let snap = records(&s, newer)
        .iter()
        .filter(|r| r.seq <= 108)
        .map(|r| r.rowid)
        .max()
        .unwrap();
    let later: Vec<Rec> = records(&s, newer)
        .into_iter()
        .filter(|r| r.rowid > snap)
        .collect();
    assert_eq!(later.len(), 12);
    live(&s, None, later).await;
    // The restart: the worker, woken, resumes the backfill with the newer partition and finishes it
    // once.
    evidence::wake_backfills(&s.c.state);
    common::wait::poll("the worker finishes the backfill", || async {
        s.scalar_core::<Option<String>>(&format!(
            "SELECT backfill_json FROM alert_evidence_rules WHERE alert_id = {id}"
        ))
        .await
        .is_none()
    })
    .await;
    backfill(&s, id).await;
    let ev = evidence_of(&s, id).await;
    assert_eq!(ev["counts"]["client"]["tablet"], 8 + 8 + 12, "{ev}");
    assert_eq!(ev["counts"]["name"].as_object().unwrap().len(), 28);
    assert!(
        ev["counts"]["name"]
            .as_object()
            .unwrap()
            .values()
            .all(|n| *n == 1),
        "{ev}"
    );
    assert_eq!(qnames(&ev).len(), 10);
}

/// N7: every insert is charged when it is made, and a start (a fresh budget) recounts what is
/// stored before admitting anything, so copies and count rows never pass the budget.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_budget_holds_copies_and_count_rows_from_the_start() {
    let s = Setup::new(Some(
        json!({"alerts": {"evidence_per_alert": 100000, "evidence_total_mib": 1}}),
    ))
    .await;
    let total: u64 = 1024 * 1024;
    let id = raise(
        &s,
        "category_blocked:tablet:fill.example",
        EvidenceRule {
            domain: "fill.example".into(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    // Most of the budget is already stored (an earlier run of core).
    let filler = "x".repeat(total as usize - 3000);
    s.c.state
        .db
        .write(move |c| {
            c.execute(
                "INSERT INTO alert_evidence(alert_id, edge_id, boot, seq, ts, record_json) VALUES (?1, 'e', 'b', 999999, '2000-01-01T00:00:00.000000Z', ?2)",
                rusqlite::params![id, filler],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    // A start: a fresh budget that has counted nothing yet.
    let fresh = std::sync::Arc::new(Capture::default());
    let t0 = previous_hour(&s);
    let mut lines = Vec::new();
    for i in 0..400u64 {
        lines.push(allowed(
            &s,
            i + 1,
            t0 + jiff::SignedDuration::from_millis(i as i64),
            &format!("n{i}.fill.example"),
            &format!("dev{i}"),
        ));
    }
    s.post(lines).await;
    let recs = records(&s, t0);
    let copied = live(&s, Some(fresh.clone()), recs).await;
    let used = stored(&s).await;
    assert!(used <= total, "stored {used} of {total}");
    assert!((1..10).contains(&copied), "copies stop at the budget: {copied}");
    let ev = evidence_of(&s, id).await;
    // Counts went on: every record counted, new keys into "other" once the budget was full.
    let client: i64 = ev["counts"]["client"]
        .as_object()
        .unwrap()
        .values()
        .map(|v| v.as_i64().unwrap())
        .sum::<i64>()
        + ev["counts"]["client_other"]
            .as_object()
            .map_or(0, |o| o.values().map(|v| v.as_i64().unwrap()).sum());
    assert_eq!(client, 400, "{}", ev["counts"]);
    assert!(ev["incomplete"].as_bool().unwrap());
    assert_eq!(fresh.used(), used, "the budget follows every insert");
}

/// The state and severity of `alert_evidence_full`, and how often it was raised, after a check.
async fn check(s: &Setup) -> Option<(String, String, i64)> {
    evidence::check_budget(&s.c.state, &s.c.state.alerts)
        .await
        .unwrap();
    let a = s.alert("alert_evidence_full").await?;
    let text = |k: &str| a[k].as_str().unwrap().to_string();
    Some((text("state"), text("severity"), a["count"].as_i64().unwrap()))
}

/// A record of `a.fill.example` whose copy takes some 4 KiB.
fn large(s: &Setup, seq: u64, at: Timestamp) -> Value {
    let mut r = allowed(s, seq, at, "a.fill.example", "tablet");
    // A lookup's detail is under 512 bytes.
    let lookup = |n: u8| {
        json!({"provider": format!("q{n}"), "verdict": "clean", "cached": false,
            "obtained_at": common::logs::ts(at), "gen": "b71e4d09a2c63f58", "ms": 12,
            "timed_out": false, "retry": false, "detail": {"server": "x".repeat(450)}})
    };
    r["lookups"] = (0..6).map(lookup).collect();
    r
}

/// Copies one batch evicts make room for its later ones: more bytes pass through an alert's ten
/// copies than the budget holds, none is refused and the latest five are kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_batchs_evictions_make_room_for_its_later_copies() {
    let s = Setup::new(Some(
        json!({"alerts": {"evidence_per_alert": 10, "evidence_total_mib": 1}}),
    ))
    .await;
    let rule = EvidenceRule {
        domain: "fill.example".into(),
        ..Default::default()
    };
    let id = raise(&s, "category_blocked:tablet:fill.example", rule)
        .await
        .unwrap();
    let t0 = previous_hour(&s);
    let lines = (1..=300i64).map(|i| {
        let at = t0 + jiff::SignedDuration::from_millis(i);
        large(&s, i.unsigned_abs(), at)
    });
    s.post(lines.collect()).await;
    assert_eq!(
        live(&s, None, records(&s, t0)).await,
        300,
        "every record was copied"
    );
    let mut seqs: Vec<i64> = evidence_of(&s, id).await["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["seq"].as_i64().unwrap())
        .collect();
    seqs.sort_unstable();
    assert_eq!(seqs, [1, 2, 3, 4, 5, 296, 297, 298, 299, 300]);
    assert_eq!(s.c.state.analysis.capture.used(), stored(&s).await);
    assert_eq!(check(&s).await, None);
}

/// Records copied by the analysis fill the budget: a warning from 80 % on, critical once a copy
/// was refused (which leaves the use below the limit), without a change until there is room.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_copy_raises_the_critical_alert_until_there_is_room() {
    let s = Setup::new(Some(
        json!({"alerts": {"evidence_per_alert": 100000, "evidence_total_mib": 1}}),
    ))
    .await;
    let total: u64 = 1024 * 1024;
    let rule = EvidenceRule {
        domain: "fill.example".into(),
        ..Default::default()
    };
    let id = raise(&s, "category_blocked:tablet:fill.example", rule)
        .await
        .unwrap();
    let t0 = previous_hour(&s);
    let mut seq = 0;
    // Ten more records, analysed; the bytes in use then.
    let mut fill = async || {
        let lines = (0..10).map(|_| {
            seq += 1;
            large(&s, seq, t0)
        });
        s.post(lines.collect()).await;
        s.drain().await;
        s.c.state.analysis.capture.used()
    };
    assert_eq!(check(&s).await, None);
    while fill().await < evidence::raised_at(total) {}
    let warning = ("open".to_string(), "warning".to_string(), 1);
    assert_eq!(check(&s).await, Some(warning));
    assert_eq!(
        s.alert("alert_evidence_full").await.unwrap()["title"],
        "Alert evidence is over 80 % of its space"
    );
    let mut used = 0;
    loop {
        let now = fill().await;
        if now == used {
            break;
        }
        used = now;
    }
    assert!(
        used < total,
        "refused copies leave the use below the limit: {used}"
    );
    let full = check(&s).await.unwrap();
    assert_eq!((full.0.as_str(), full.1.as_str()), ("open", "critical"));
    // Nothing was refused since the last check.
    assert_eq!(check(&s).await, Some(full));
    let deleted = common::bundles::ui(&s.c, reqwest::Method::DELETE, &format!("/alerts/{id}"))
        .send()
        .await
        .unwrap();
    assert!(deleted.status().is_success(), "{}", deleted.status());
    assert_eq!(check(&s).await.unwrap().0, "resolved");
}

/// One busy alert can't fill the storage for the others: a new alert still gets its first records.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_alert_gets_its_first_records_in_a_full_storage() {
    let s = Setup::new(Some(
        json!({"alerts": {"evidence_per_alert": 100000, "evidence_total_mib": 1}}),
    ))
    .await;
    let rule = |domain: &str| EvidenceRule {
        domain: domain.into(),
        ..Default::default()
    };
    let t0 = previous_hour(&s);
    let busy = raise(&s, "category_blocked:tablet:fill.example", rule("fill.example"))
        .await
        .unwrap();
    s.post((1..=300).map(|seq| large(&s, seq, t0)).collect()).await;
    s.drain().await;
    let had = copies(&s, busy).await;
    assert!((21..300).contains(&had), "the storage is full: {had}");

    let new = raise(&s, "category_blocked:tablet:new.example", rule("new.example"))
        .await
        .unwrap();
    let lines = (301..=330).map(|seq| allowed(&s, seq, t0, "a.new.example", "tablet"));
    s.post(lines.chain([large(&s, 331, t0)]).collect()).await;
    s.drain().await;
    assert_eq!(copies(&s, new).await, 20);
    assert_eq!(
        copies(&s, busy).await,
        had,
        "none of the kept room for an alert that has its own"
    );
    let ev = evidence_of(&s, new).await;
    assert_eq!(ev["counts"]["name"]["a.new.example"], 30, "all are counted");
    assert_budget_exact(&s).await;
    let full = check(&s).await.unwrap();
    assert_eq!((full.0.as_str(), full.1.as_str()), ("open", "critical"));
}

/// N10: a copy is the whole logged record: lookups (verdict, reason, detail), versions and EDNS
/// survive in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn copies_are_whole_records() {
    let s = Setup::new(None).await;
    let t0 = Timestamp::now() - jiff::SignedDuration::from_mins(5);
    let mut r = allowed(&s, 1, t0, "x.full.example", "tablet");
    r["lookups"] = json!([{"provider": "q9", "verdict": "clean", "cached": false,
        "obtained_at": common::logs::ts(t0), "gen": "b71e4d09a2c63f58", "ms": 12, "timed_out": false,
        "retry": false, "detail": {"server": "9.9.9.9", "rcode": "NOERROR"}}]);
    r["edns"] = json!({"udp": 1232, "pad": true});
    s.post(vec![r]).await;
    let id = raise(
        &s,
        "category_blocked:tablet:full.example",
        EvidenceRule {
            domain: "full.example".into(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(live(&s, None, records(&s, t0)).await, 1);
    let ev = evidence_of(&s, id).await;
    let item = &ev["items"][0];
    assert_eq!(item["lookups"][0]["provider"], "q9", "{item}");
    assert_eq!(item["lookups"][0]["verdict"], "clean");
    assert_eq!(item["lookups"][0]["detail"]["server"], "9.9.9.9");
    assert_eq!(item["versions"]["config"], json!(common::logs::short(&s.config)));
    assert_eq!(
        item["versions"]["bundles"]["b1"],
        json!(common::logs::short(&s.b1))
    );
    assert_eq!(item["edns"]["udp"], 1232);
    assert_eq!(item["qname"], "x.full.example");
}

/// N11: a rule about a name in answers captures the query whose answer holds it (a CNAME to
/// bad.example in front.example's answer), live and in the backfill, and an address rule the
/// query whose answer holds the address.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn answer_rules_capture_the_queries_in_front() {
    let s = Setup::new(None).await;
    let t0 = previous_hour(&s);
    let wire = answer_wire("front.example", &["cdn.bad.example"], &[[192, 0, 2, 77]]);
    let (aid, ans) = answer_record("b-ev", 1, t0, &wire);
    let mut q = allowed(&s, 2, t0, "front.example", "tablet");
    q["answer_id"] = json!(aid);
    q["received_at"] = json!(common::logs::ts(t0));
    q["age_s"] = json!(0);
    // A record before the rule (the backfill's) and one after (live capture's).
    let mut q2 = q.clone();
    q2["seq"] = json!(3);
    q2["ts"] = json!(common::logs::ts(t0 + jiff::SignedDuration::from_secs(1)));
    s.post(vec![ans, q, allowed(&s, 4, t0, "unrelated.example", "tablet")])
        .await;
    let first = records(&s, t0);
    analysed(&s, t0, first.last().unwrap().rowid).await;
    let by_name = raise(
        &s,
        "category_answered:feed:f-sec:bad.example",
        EvidenceRule {
            domain: "bad.example".into(),
            answers: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let by_ip = raise(
        &s,
        "category_answered:feed:f-sec:front.example",
        EvidenceRule {
            domain: "nothing-under.example".into(),
            ips: vec!["192.0.2.77".into()],
            ..Default::default()
        },
    )
    .await
    .unwrap();
    backfill(&s, by_name).await;
    backfill(&s, by_ip).await;
    s.post(vec![q2]).await;
    let later: Vec<Rec> = records(&s, t0).into_iter().filter(|r| r.seq == 3).collect();
    assert_eq!(live(&s, None, later).await, 2, "both rules take the later record");
    for id in [by_name, by_ip] {
        let ev = evidence_of(&s, id).await;
        assert_eq!(qnames(&ev), vec!["front.example", "front.example"], "{ev}");
        assert_eq!(ev["counts"]["name"]["front.example"], 2);
        assert_eq!(
            ev["answers"].as_array().unwrap().len(),
            1,
            "one answer copy per alert"
        );
    }
}

/// N6: deleting an alert while capture runs stops its capture at once (no copy or count lands
/// under its id), frees its budget, and a new alert for the same key gets a new id.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_an_alert_stops_its_capture() {
    let s = Setup::new(None).await;
    evidence::start_backfills(&s.c.state);
    let t0 = previous_hour(&s);
    s.post(vec![allowed(&s, 1, t0, "ads.example", "tablet")]).await;
    let key = "category_blocked:tablet:ads.example";
    let rule = EvidenceRule {
        domain: "ads.example".into(),
        device: Some("tablet".into()),
        ..Default::default()
    };
    let id = raise(&s, key, rule.clone()).await.unwrap();
    assert_eq!(live(&s, None, records(&s, t0)).await, 1);
    let before = stored(&s).await;
    assert!(before > 0);
    assert_eq!(s.c.state.alerts.delete(vec![id]).await.unwrap(), 1);
    // The budget is given back before the next admission.
    let an = s.c.state.analysis.clone();
    let used =
        s.c.state
            .db
            .write(move |c| {
                an.capture.ensure_counted(c)?;
                Ok::<_, anyhow::Error>(an.capture.used())
            })
            .await
            .unwrap();
    assert_eq!(used, stored(&s).await);
    assert!(used < before, "{used} after, {before} before");
    // More of the same device and domain, captured live.
    s.post(vec![
        allowed(
            &s,
            2,
            t0 + jiff::SignedDuration::from_secs(1),
            "www.ads.example",
            "tablet",
        ),
        allowed(
            &s,
            3,
            t0 + jiff::SignedDuration::from_secs(2),
            "x.ads.example",
            "tablet",
        ),
    ])
    .await;
    let later: Vec<Rec> = records(&s, t0).into_iter().filter(|r| r.seq > 1).collect();
    assert_eq!(live(&s, None, later.clone()).await, 0, "no rule, no copy");
    for t in [
        "alert_evidence",
        "alert_evidence_counts",
        "alert_evidence_answers",
    ] {
        let n: i64 = s
            .scalar_core(&format!("SELECT count(*) FROM {t} WHERE alert_id = {id}"))
            .await;
        assert_eq!(n, 0, "{t} rows under the deleted id");
    }
    // Raised again: a new id, with its own evidence only.
    let id2 = raise(&s, key, rule).await.unwrap();
    assert!(id2 > id, "ids are never reused: {id2} after {id}");
    live(&s, None, later).await;
    let ev = evidence_of(&s, id2).await;
    assert_eq!(qnames(&ev), vec!["www.ads.example", "x.ads.example"]);
    let (st, _) = get(&s.c, &format!("/alerts/{id}/evidence")).await;
    assert_eq!(st, 404);
}

/// The next `alert` UI event listing alert `id` within 60 s (api.md §7: the coalesced event
/// lists each changed alert once), with its item.
async fn listed_in_event(
    rx: &mut tokio::sync::broadcast::Receiver<picket_core::state::UiEvent>,
    id: i64,
) -> Option<Value> {
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        loop {
            match rx.recv().await {
                Ok(ev) if ev.kind == "alert" => {
                    if let Some(a) = ev.data["alerts"]
                        .as_array()
                        .and_then(|a| a.iter().find(|x| x["id"] == json!(id)))
                    {
                        return a.clone();
                    }
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(e) => panic!("events: {e}"),
            }
        }
    })
    .await
    .ok()
}

/// K2 (core.md §9 Evidence; api.md §7): evidence the backfill or live capture copies or counts
/// lists its alert in the coalesced `alert` event (with its state now), so an open alert's view
/// re-reads its evidence then, not only at the alert's next raise.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn evidence_changes_list_the_alert_in_an_alert_event() {
    let s = Setup::new(None).await;
    let t0 = Timestamp::now() - jiff::SignedDuration::from_mins(5);
    s.post(vec![allowed(&s, 1, t0, "a.k2.example", "tablet")]).await;
    let recs = records(&s, t0);
    analysed(&s, t0, recs.last().unwrap().rowid).await;
    let mut rx = s.c.state.events.subscribe();
    let id = raise(
        &s,
        "category_blocked:tablet:k2.example",
        EvidenceRule {
            domain: "k2.example".into(),
            ..Default::default()
        },
    )
    .await
    .expect("the rule is made with the alert");
    let raised = listed_in_event(&mut rx, id).await.expect("the raise's event");
    assert_eq!(raised["count"], 1, "{raised}");
    // The backfill copies the record logged before the raise.
    backfill(&s, id).await;
    assert_eq!(evidence_of(&s, id).await["total"], 1);
    let a = listed_in_event(&mut rx, id)
        .await
        .expect("the backfill's copy lists the alert");
    assert_eq!(
        (a["state"].clone(), a["count"].clone(), a["deleted"].clone()),
        (json!("open"), json!(1), json!(false)),
        "{a}"
    );
    // The analysis's live capture copies a record ingested after the raise.
    let t1 = Timestamp::now() - jiff::SignedDuration::from_mins(1);
    s.post(vec![allowed(&s, 2, t1, "b.k2.example", "phone")]).await;
    picket_core::logs::analysis::drain(&s.c.state).await.unwrap();
    assert_eq!(evidence_of(&s, id).await["total"], 2);
    let a = listed_in_event(&mut rx, id)
        .await
        .expect("live capture's copy lists the alert");
    assert_eq!(
        (a["state"].clone(), a["count"].clone()),
        (json!("open"), json!(1)),
        "{a}"
    );
}

/// Lowers (or raises) `alerts.evidence_per_alert` as the settings page does.
async fn set_limit(s: &Setup, per_alert: u32) {
    let r = common::bundles::ui(&s.c, reqwest::Method::PUT, "/settings")
        .json(&json!({"alerts": {"evidence_per_alert": per_alert}}))
        .send()
        .await
        .unwrap();
    let status = r.status();
    assert!(status.is_success(), "{status} {}", r.text().await.unwrap());
}

async fn copies(s: &Setup, id: i64) -> i64 {
    s.scalar_core(&format!(
        "SELECT count(*) FROM alert_evidence WHERE alert_id = {id}"
    ))
    .await
}

/// Waits until core has trimmed alert `id` to `n` copies.
async fn trimmed(s: &Setup, id: i64, n: i64) {
    common::wait::poll("the alert shrinks to the limit", || async {
        copies(s, id).await == n
    })
    .await;
}

/// The budget holds exactly what is stored. The recount goes through the writer first, so the step
/// a reader already sees has given its bytes back.
async fn assert_budget_exact(s: &Setup) {
    let stored = stored(s).await;
    assert_eq!(s.c.state.analysis.capture.used(), stored);
}

/// Raises an alert for `shrink.example`.
async fn raise_shrink(s: &Setup) -> i64 {
    let rule = EvidenceRule {
        domain: "shrink.example".into(),
        ..Default::default()
    };
    raise(s, "category_blocked:tablet:shrink.example", rule)
        .await
        .unwrap()
}

/// Stores `n` copies in alert `id`, one second apart, each with its own answer (`a1`, `a2`, …).
async fn store_copies(s: &Setup, id: i64, n: i64) {
    let an = s.c.state.analysis.clone();
    s.c.state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            tx.execute(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?2)
                 INSERT INTO alert_evidence(alert_id, edge_id, boot, seq, ts, record_json)
                 SELECT ?1, 'e', 'b', i, printf('2026-01-01T00:%02d:%02d.000000Z', i / 60, i % 60),
                        json_object('answer_id', 'a' || i) FROM n",
                [id, n],
            )?;
            tx.execute(
                "INSERT INTO alert_evidence_answers(alert_id, answer_id, source, wire)
                 SELECT alert_id, 'a' || seq, 'log', zeroblob(100) FROM alert_evidence WHERE alert_id = ?1",
                [id],
            )?;
            tx.commit()?;
            an.capture.recount(c)?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

/// Lowering `alerts.evidence_per_alert` shrinks an alert that holds more, with no new match: the
/// first and the latest halves stay, with the answers they reference and every count, and the
/// alert's view is told.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lowered_limit_shrinks_an_alert_without_a_new_match() {
    let s = Setup::new(None).await;
    let t0 = previous_hour(&s);
    let (mut lines, mut aids) = (Vec::new(), Vec::new());
    for i in 0..30u8 {
        // Record 15, which goes, has the answer of record 0, which stays.
        let n = if i == 15 { 0 } else { i };
        let name = format!("h{n}.shrink.example");
        let at = t0 + jiff::SignedDuration::from_secs(i64::from(i));
        let wire = answer_wire(&name, &[], &[[192, 0, 2, n]]);
        let (aid, answer) = answer_record("b-ev", 100 + u64::from(i), at, &wire);
        if i != 15 {
            lines.push(answer);
        }
        let mut q = allowed(&s, 1 + u64::from(i), at, &name, "tablet");
        q["answer_id"] = json!(aid);
        q["received_at"] = json!(common::logs::ts(at));
        q["age_s"] = json!(0);
        lines.push(q);
        aids.push(aid);
    }
    s.post(lines).await;
    let mut rx = s.c.state.events.subscribe();
    let id = raise_shrink(&s).await;
    listed_in_event(&mut rx, id).await.expect("the raise's event");
    assert_eq!(live(&s, None, records(&s, t0)).await, 30);
    listed_in_event(&mut rx, id).await.expect("the capture's event");
    let answers = format!(
        "SELECT coalesce(group_concat(answer_id, ','), '') FROM
         (SELECT answer_id FROM alert_evidence_answers WHERE alert_id = {id} ORDER BY answer_id)"
    );
    assert_eq!(s.scalar_core::<String>(&answers).await.split(',').count(), 29);

    set_limit(&s, 10).await;
    trimmed(&s, id, 10).await;
    listed_in_event(&mut rx, id)
        .await
        .expect("the trim lists the alert");
    let ev = evidence_of(&s, id).await;
    let kept: Vec<usize> = (0..5).chain(25..30).collect();
    let names: Vec<String> = kept.iter().map(|i| format!("h{i}.shrink.example")).collect();
    assert_eq!(qnames(&ev), names);
    let mut want: Vec<&str> = kept.iter().map(|i| aids[*i].as_str()).collect();
    want.sort_unstable();
    assert_eq!(s.scalar_core::<String>(&answers).await, want.join(","));
    assert_eq!(ev["counts"]["client"]["tablet"], 30, "{ev}");
    assert_eq!(ev["counts"]["name"].as_object().unwrap().len(), 29);
    assert_budget_exact(&s).await;
}

/// With the evidence storage full no copy is admitted, so none evicts another: lowering the limit
/// still frees the room, `alert_evidence_full` clears and copying goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lowered_limit_makes_room_in_a_full_budget() {
    let s = Setup::new(Some(
        json!({"alerts": {"evidence_per_alert": 100000, "evidence_total_mib": 1}}),
    ))
    .await;
    let rule = EvidenceRule {
        domain: "fill.example".into(),
        ..Default::default()
    };
    let id = raise(&s, "category_blocked:tablet:fill.example", rule)
        .await
        .unwrap();
    let t0 = previous_hour(&s);
    let at = |i: i64| t0 + jiff::SignedDuration::from_millis(i);
    s.post((1..=300i64).map(|i| large(&s, i.unsigned_abs(), at(i))).collect())
        .await;
    let copied = live(&s, None, records(&s, t0)).await;
    assert!((11..300).contains(&copied), "the budget is full: {copied}");
    let full = check(&s).await.unwrap();
    assert_eq!((full.0.as_str(), full.1.as_str()), ("open", "critical"));

    set_limit(&s, 10).await;
    trimmed(&s, id, 10).await;
    assert_budget_exact(&s).await;
    assert_eq!(check(&s).await.unwrap().0, "resolved");
    s.post(vec![large(&s, 301, at(301))]).await;
    let next: Vec<Rec> = records(&s, t0).into_iter().filter(|r| r.seq == 301).collect();
    assert_eq!(live(&s, None, next).await, 1, "copied again");
    assert_eq!(copies(&s, id).await, 10);
}

/// An alert with more copies than one step deletes shrinks to the limit all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lowered_limit_takes_as_many_steps_as_the_copies_need() {
    let s = Setup::new(Some(json!({"alerts": {"evidence_per_alert": 100000}}))).await;
    let id = raise_shrink(&s).await;
    store_copies(&s, id, 2500).await;
    set_limit(&s, 10).await;
    trimmed(&s, id, 10).await;
    let kept = "1,2,3,4,5,2496,2497,2498,2499,2500";
    assert_eq!(
        s.scalar_core::<String>(&format!(
            "SELECT group_concat(seq, ',') FROM (SELECT seq FROM alert_evidence WHERE alert_id = {id} ORDER BY seq)"
        ))
        .await,
        kept
    );
    assert_eq!(
        s.scalar_core::<String>(&format!(
            "SELECT group_concat(n, ',') FROM (SELECT CAST(substr(answer_id, 2) AS INTEGER) AS n
             FROM alert_evidence_answers WHERE alert_id = {id} ORDER BY n)"
        ))
        .await,
        kept
    );
    assert_budget_exact(&s).await;
}

/// A limit lowered just before core stops shrinks the alerts after the start.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_limit_lowered_before_a_restart_shrinks_the_alerts_after_it() {
    let s = Setup::new(None).await;
    let id = raise_shrink(&s).await;
    store_copies(&s, id, 30).await;
    s.c.stop.cancel();
    let copy = tempfile::tempdir().unwrap();
    common::snapshot_dir(s.c.dir.path(), copy.path());
    common::set_settings(copy.path(), json!({"alerts": {"evidence_per_alert": 10}}));
    let stop = tokio_util::sync::CancellationToken::new();
    let opts = picket_core::run::StartOptions {
        release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
        any_port: true,
        clock_synced: Some(true),
        disk_watch: false,
        ..Default::default()
    };
    let (state, _info) = picket_core::run::start_with(copy.path(), stop.clone(), opts)
        .await
        .unwrap();
    common::wait::poll("the restarted core trims the alert", || async {
        let n: i64 = state
            .db
            .read(move |c| {
                Ok::<_, anyhow::Error>(c.query_row(
                    "SELECT count(*) FROM alert_evidence WHERE alert_id = ?1",
                    [id],
                    |r| r.get(0),
                )?)
            })
            .await
            .unwrap();
        n == 10
    })
    .await;
    stop.cancel();
}

/// A copy evicts two of an alert over the limit, so one a batch leaves there after the limit was
/// lowered still shrinks with its matches. (The setting itself stays, so core trims nothing here.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_copy_shrinks_an_alert_over_the_limit() {
    let s = Setup::new(None).await;
    let id = raise_shrink(&s).await;
    let t0 = previous_hour(&s);
    let lines = (1..=16u64).map(|i| {
        let at = t0 + jiff::SignedDuration::from_secs(i as i64);
        allowed(&s, i, at, &format!("h{i:02}.shrink.example"), "tablet")
    });
    s.post(lines.collect()).await;
    let mut recs = records(&s, t0);
    let later = recs.split_off(12);
    assert_eq!(live(&s, None, recs).await, 12);
    assert_eq!(live_within(&s, None, later, 10).await, 4);
    let names: Vec<String> = (1..=5)
        .chain(12..=16)
        .map(|i| format!("h{i:02}.shrink.example"))
        .collect();
    assert_eq!(qnames(&evidence_of(&s, id).await), names);
    assert_budget_exact(&s).await;
}
