//! Blocks a feed's own exception would have prevented, compared against the answers that were
//! logged (`docs/decisions/0320-overblocks-seen-in-traffic.md`).
//!
//! Downloaded lists in block bundles, a registered edge and its published config; records go in
//! through `POST /v1/logs` and each test runs the analysis itself.

use base64::Engine;
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::{A, CNAME, NULL};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use jiff::Timestamp;
use picket_core::logs::analysis::{self, FailPoint};
use picket_core::logs::overblock::{Cause, MAX_EXAMPLES, alert_key};
use serde_json::{Value, json};

use crate::common::bundles::{Lists, build, get, manual_feed, open_alerts, put_entity, save, wait};
use crate::common::edge::FakeEdge;
use crate::common::logs::{Setup, short, ts};

/// A's exceptions for `ok`, `dup`, `q`, `same` and the address have a condition, and two are regular
/// expressions, so no block of a shared bundle carries them; the one for `webstatic.nero.com` is
/// carried.
const LIST_A: &str = "||cond.example^\n@@||ok.cond.example^$dnstype=CNAME\n@@||dup.cond.example^$dnstype=CNAME\n\
                      @@||q.cond.example^$dnstype=A\n||nero.com^\n@@||webstatic.nero.com^\n\
                      ||same.example^\n@@||ok.same.example^$dnstype=CNAME\n\
                      @@/^re[0-9]\\.cond\\.example$/\n||198.51.100.9^\n@@||198.51.100.9^$dnstype=A\n\
                      @@/^198\\.51\\.100\\.1[0-9][0-9]$/\n\
                      ||bf.example^\n@@||ok.bf.example^$dnstype=CNAME\n@@||ok.bf.example^$badfilter,dnsrewrite\n\
                      ||end.example^$dnstype=CNAME\n";
/// Blocks written as a `$all` rule, as `*.name` and as a hostname glob, each with an exception no
/// block of a shared bundle carries: two for a condition, one because its block is a pattern.
const GLOB: &str = "ads*.glob.example.net";
const LIST_D: &str = "||all.example^$all\n@@||ok.all.example^$dnstype=CNAME\n\
                      *.star.example^\n@@||ok.star.example^$dnstype=CNAME\n\
                      ads*.glob.example.net\n@@||ads1.glob.example.net^\n";
const LIST_B: &str = "||later.example^\n||198.51.100.7^\n||dup.cond.example^\n||same.example^\n";

struct Fixture {
    s: Setup,
    versions: Value,
    /// The version of `a` before its last build.
    a_before: String,
    now: Timestamp,
    seq: u64,
    _lists: Lists,
}

/// `ab` holds A and B; `a` holds A beside a list that blocks nothing here; `b` holds B alone, and
/// `b-cold` holds it in a cold part.
async fn fixture() -> Fixture {
    let lists = Lists::start().await;
    let c = lists.core().await;
    crate::common::wait::park_analysis(&c).await;
    lists.set(&c, "la", LIST_A).await;
    lists.set(&c, "lb", LIST_B).await;
    lists.set(&c, "lc", "||unrelated.example^\n").await;
    let read_all = json!({"format_options": {"all_as_dns": true}});
    lists.set_as(&c, "ld", LIST_D, read_all).await;
    manual_feed(&c, "f-allow", json!({"category": "privacy"})).await;
    save(&c, "f-allow", "||cdn.later.example^\n||q.cond.example^\n").await;
    manual_feed(&c, "f-rewrite", json!({"category": "privacy"})).await;
    save(&c, "f-rewrite", "||later.example^$dnsrewrite=NXDOMAIN;;\n").await;
    let mut heads = serde_json::Map::new();
    for (id, purpose, feeds) in [
        ("ab", "block", vec!["la", "lb"]),
        ("a", "block", vec!["la", "lc"]),
        ("b", "block", vec!["lb"]),
        ("b-cold", "block", vec!["lb"]),
        ("a-cold", "block", vec!["la"]),
        ("rw", "block", vec!["f-rewrite"]),
        ("d", "block", vec!["ld", "lc"]),
        ("al", "allow", vec!["f-allow"]),
    ] {
        let feeds: Vec<Value> = feeds
            .iter()
            .map(|f| match id.ends_with("-cold") {
                true => json!({"feed": f, "tier": "cold"}),
                false => json!({"feed": f}),
            })
            .collect();
        put_entity(
            &c,
            "bundles",
            id,
            json!({"id": id, "name": id, "purpose": purpose, "feeds": feeds}),
        )
        .await;
        let head = build(&c, id).await.expect("a head");
        heads.insert(id.into(), json!(short(&head)));
    }
    for (id, allow, block) in [
        ("p-ab", json!([]), json!(["ab"])),
        ("p-a", json!([]), json!(["a"])),
        ("p-a2", json!([]), json!(["a"])),
        ("p-a-b", json!([]), json!(["a", "b"])),
        ("p-a-cold", json!([]), json!(["a", "b-cold"])),
        ("p-allow", json!(["al"]), json!(["ab"])),
        ("p-checked", json!(["al"]), json!(["a"])),
        ("p-checked-cold", json!(["al"]), json!(["a-cold"])),
        ("p-rewrite", json!([]), json!(["a", "rw", "b"])),
        ("p-d", json!([]), json!(["d"])),
    ] {
        put_entity(
            &c,
            "profiles",
            id,
            json!({"id": id, "name": id, "allow": allow, "block": block,
                   "response_checks": if id.starts_with("p-checked") { "all" } else { "skip_after_allow" }}),
        )
        .await;
    }
    // A second version of `a`: the same rules of A, another list beside them.
    let a_before = heads["a"].as_str().unwrap().to_string();
    lists
        .set(&c, "lc", "||unrelated.example^\n||second.example^\n")
        .await;
    let head = build(&c, "a").await.expect("a head");
    heads.insert("a".into(), json!(short(&head)));
    assert_ne!(heads["a"], a_before);
    let edge = FakeEdge::registered(&c, "e1").await;
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let mut config = String::new();
    wait("a config with every profile", || {
        let cur = c.state.edges.publisher.current(&edge.id);
        let ok = cur
            .as_ref()
            .is_some_and(|p| p.config.profiles.contains_key("p-d"));
        if let Some(p) = &cur {
            config = p.config_id.clone();
        }
        async move { ok }
    })
    .await;
    let versions = json!({"config": short(&config), "bundles": heads});
    let s = Setup {
        c,
        edge,
        config,
        b1: String::new(),
    };
    Fixture {
        s,
        versions,
        a_before,
        now: Timestamp::now() - jiff::SignedDuration::from_secs(60),
        seq: 0,
        _lists: lists,
    }
}

fn name(n: &str) -> Name {
    Name::from_ascii(format!("{n}.")).unwrap()
}

/// One record of an answer.
#[derive(Clone, Copy)]
enum Rr<'a> {
    Cname(&'a str, &'a str),
    Addr(&'a str, [u8; 4]),
    /// An HTTPS record: owner, target and its IPv4 hint.
    Https(&'a str, &'a str, &'a str),
}

fn answer(qname: &str, qtype: RecordType, rrs: &[Rr<'_>]) -> Vec<u8> {
    let mut msg = Message::new(1, MessageType::Response, OpCode::Query);
    msg.add_query(Query::query(name(qname), qtype));
    for rr in rrs {
        msg.add_answer(match rr {
            Rr::Cname(owner, target) => {
                Record::from_rdata(name(owner), 60, RData::CNAME(CNAME(name(target))))
            }
            Rr::Addr(owner, ip) => {
                Record::from_rdata(name(owner), 60, RData::A(A(std::net::Ipv4Addr::from(*ip))))
            }
            Rr::Https(owner, target, hint) => {
                let params = [("ipv4hint".to_string(), (*hint).to_string())];
                let raw = picket_wire::svcb::rewrite_rdata(1, &format!("{target}."), &params).unwrap();
                Record::from_rdata(
                    name(owner),
                    60,
                    RData::Unknown {
                        code: RecordType::HTTPS,
                        rdata: NULL::with(raw),
                    },
                )
            }
        });
    }
    msg.to_vec().unwrap()
}

/// The reason an edge logs for a block of `value` at `stage` by a block of a parent name.
fn step5(bundle: &str, stage: &str, value: &str, key: &str) -> Value {
    json!({"step": 5, "bundle": bundle, "key": key, "kind": "subs", "stage": stage, "value": value})
}

impl Fixture {
    /// A record of `profile` with `reason`, and the answer it names when it has one. Returns the
    /// record's sequence number.
    fn rec(
        &mut self,
        lines: &mut Vec<Value>,
        profile: &str,
        qname: &str,
        qtype: RecordType,
        reason: Value,
        wire: Option<&[u8]>,
    ) -> u64 {
        self.seq += 2;
        let at = self.now + jiff::SignedDuration::from_millis(i64::try_from(self.seq).unwrap());
        let mut r = self.s.q("b-o", self.seq, at, qname, "block", reason);
        r["profile"] = json!(profile);
        r["versions"] = self.versions.clone();
        r["qtype"] = json!(qtype.to_string());
        r["device_key"] = json!("addr:192.0.2.10");
        if let Some(wire) = wire {
            let id: String = blake3::hash(wire).to_hex().chars().take(16).collect();
            lines.push(
                json!({"t": "answer", "ts": ts(at), "boot": "b-o", "seq": self.seq - 1, "id": id,
                "wire": base64::engine::general_purpose::STANDARD.encode(wire)}),
            );
            r["answer_id"] = json!(id);
        }
        lines.push(r);
        self.seq
    }

    /// A block of the alias `ok.cond.example`, which A's exception covers, in an answer that goes
    /// on with `rest`.
    fn alias(&mut self, lines: &mut Vec<Value>, profile: &str, qname: &str, rest: &[Rr<'_>]) -> u64 {
        let bundle = if profile == "p-ab" || profile == "p-allow" {
            "ab"
        } else {
            "a"
        };
        self.alias_of(
            lines,
            (profile, bundle),
            qname,
            ("ok.cond.example", "cond.example"),
            rest,
        )
    }

    /// A block by `bundle` of the alias `target`, at the key `key`, in an answer that goes on with
    /// `rest`.
    fn alias_of(
        &mut self,
        lines: &mut Vec<Value>,
        (profile, bundle): (&str, &str),
        qname: &str,
        (target, key): (&str, &str),
        rest: &[Rr<'_>],
    ) -> u64 {
        let qtype = if rest.iter().any(|r| matches!(r, Rr::Https(..))) {
            RecordType::HTTPS
        } else {
            RecordType::A
        };
        let mut rrs = vec![Rr::Cname(qname, target)];
        rrs.extend_from_slice(rest);
        let wire = answer(qname, qtype, &rrs);
        let reason = step5(bundle, "cname", target, key);
        self.rec(lines, profile, qname, qtype, reason, Some(&wire))
    }

    /// The comparisons stored for record `seq`, whatever its self-check says.
    fn comparisons_of(&self, seq: u64) -> Vec<Value> {
        let m: String = self.s.part(
            self.now,
            &format!("SELECT matches_json FROM attribution WHERE seq = {seq}"),
        );
        let v: Value = serde_json::from_str(&m).unwrap();
        v["comparisons"].as_array().cloned().unwrap_or_default()
    }

    /// The comparisons stored for record `seq`, whose decision replay reproduced.
    fn comparisons(&self, seq: u64) -> Vec<Value> {
        let check: String = self.s.part(
            self.now,
            &format!("SELECT json_extract(matches_json, '$.self_check') FROM attribution WHERE seq = {seq}"),
        );
        assert_eq!(check, "ok", "record {seq}");
        self.comparisons_of(seq)
    }

    /// The one comparison of record `seq`.
    fn comparison(&self, seq: u64) -> Value {
        let mut all = self.comparisons(seq);
        assert_eq!(all.len(), 1, "record {seq}: {all:?}");
        all.remove(0)
    }

    /// The alert of `exception`, an unsupported one, under the id the build's report gives it.
    async fn alert(&self, cause: Cause, profile: &str, bundle: &str, exception: &str) -> Option<Value> {
        let (_, v) = get(&self.s.c, &format!("/bundles/{bundle}/cancellations")).await;
        let id = v["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["rule"] == exception)
            .and_then(|i| i["id"].as_str())
            .unwrap_or_else(|| panic!("{exception} isn't in the build's report: {v}"))
            .to_string();
        self.s.alert(&alert_key(cause, profile, bundle, "la", &id)).await
    }

    async fn overblock_alerts(&self) -> i64 {
        self.s
            .scalar_core("SELECT count(*) FROM alerts WHERE kind = 'possible_overblock'")
            .await
    }
}

const OK: &str = "@@||ok.cond.example^$dnstype=CNAME";
const LATER: [Rr<'static>; 2] = [
    Rr::Cname("ok.cond.example", "cdn.later.example"),
    Rr::Addr("cdn.later.example", [192, 0, 2, 5]),
];

/// Restoring A's exception lets the first alias pass. While B, in the same bundle or the next,
/// blocks a later alias, address, hint or service target, the explanation is kept and nothing is
/// raised. Without B, and where an allow bundle allows B's target, the whole answer would pass: one
/// alert for the exception, counting each hit, across a batch a restart repeats.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_later_block_keeps_the_explanation_and_a_whole_answer_alerts_once() {
    let mut f = fixture().await;
    let mut lines = Vec::new();
    let alias = f.alias(&mut lines, "p-ab", "www.alias.example", &LATER);
    let addr = f.alias(
        &mut lines,
        "p-ab",
        "www.addr.example",
        &[Rr::Addr("ok.cond.example", [198, 51, 100, 7])],
    );
    let hint = f.alias(
        &mut lines,
        "p-ab",
        "www.hint.example",
        &[Rr::Https("ok.cond.example", "svc.fine.example", "198.51.100.7")],
    );
    let target = f.alias(
        &mut lines,
        "p-ab",
        "www.target.example",
        &[Rr::Https("ok.cond.example", "svc.later.example", "192.0.2.9")],
    );
    let next = f.alias(&mut lines, "p-a-b", "www.next.example", &LATER);
    // The edge couldn't read the next bundle's cold part, which holds B's block.
    let cold = f.alias(&mut lines, "p-a-cold", "www.cold.example", &LATER);
    let at = lines.len() - 1;
    lines[at]["cold_unchecked"] = json!(["b-cold"]);
    f.s.post(lines).await;
    f.s.drain().await;
    for (seq, stage, value, bundle) in [
        (alias, "cname", "cdn.later.example", "ab"),
        (addr, "answer_ip", "198.51.100.7", "ab"),
        (hint, "svcb_hint", "198.51.100.7", "ab"),
        (target, "svcb", "svc.later.example", "ab"),
        (next, "cname", "cdn.later.example", "b"),
        (cold, "cname", "cdn.later.example", "b-cold"),
    ] {
        let c = f.comparison(seq);
        assert_eq!(c["cause"], "unsupported_exception", "{c}");
        assert_eq!(c["result"], "blocked", "{c}");
        assert_eq!(
            (c["feed"].as_str(), c["exception"]["text"].as_str()),
            (Some("la"), Some(OK)),
            "{c}"
        );
        assert_eq!(c["block"]["text"], "||cond.example^", "{c}");
        assert_eq!(c["unsupported"], "conditional", "{c}");
        assert_eq!(
            (c["stage"].as_str(), c["value"].as_str()),
            (Some("cname"), Some("ok.cond.example"))
        );
        let left = &c["remaining"];
        assert_eq!(
            (
                left["stage"].as_str(),
                left["value"].as_str(),
                left["bundle"].as_str(),
                left["feed"].as_str()
            ),
            (Some(stage), Some(value), Some(bundle), Some("lb")),
            "{c}"
        );
    }
    assert_eq!(f.overblock_alerts().await, 0);
    // The record's detail shows the explanation.
    let (_, page) = get(&f.s.c, "/logs?qname=www.alias.example&match=exact").await;
    let id = page["items"][0]["id"].as_str().expect("the record").to_string();
    let (_, detail) = get(&f.s.c, &format!("/logs/{id}")).await;
    let shown = &detail["attribution"]["comparisons"];
    assert_eq!(shown[0]["remaining"]["value"], "cdn.later.example", "{detail}");
    assert_eq!(shown.as_array().map(Vec::len), Some(1), "{detail}");

    // Without B the whole answer would pass. A stop before the effects raises nothing yet, and the
    // repeat counts each record once.
    let mut lines = Vec::new();
    let hits = 7usize;
    let passes: Vec<u64> = (0..hits)
        .map(|i| f.alias(&mut lines, "p-a", &format!("www{i}.pass.example"), &LATER))
        .collect();
    let allowed = f.alias(&mut lines, "p-allow", "www.allowed.example", &LATER);
    let other = f.alias(&mut lines, "p-a2", "www.other.example", &LATER);
    // Its preview was cut, as with more than four addresses. The answer is whole all the same.
    lines.last_mut().unwrap()["truncated"] = json!(true);
    f.s.post(lines).await;
    let an = &f.s.c.state.analysis;
    an.fail_at(FailPoint::AnalysisBeforeEffects);
    assert!(analysis::drain(&f.s.c.state).await.is_err());
    assert_eq!(f.overblock_alerts().await, 0);
    an.fail_at(FailPoint::AnalysisAfterEffects);
    assert!(analysis::drain(&f.s.c.state).await.is_err());
    assert_eq!(analysis::drain(&f.s.c.state).await.unwrap(), 0);
    for seq in passes.iter().chain([&allowed, &other]) {
        let c = f.comparison(*seq);
        assert_eq!(
            (c["result"].as_str(), c.get("remaining")),
            (Some("pass"), None),
            "{c}"
        );
    }
    let a = f
        .alert(Cause::UnsupportedException, "p-a", "a", OK)
        .await
        .expect("an alert");
    assert_eq!(
        (a["count"].as_u64(), a["severity"].as_str()),
        (Some(7), Some("warning")),
        "{a}"
    );
    assert_eq!(
        (a["bundle"].as_str(), a["feed"].as_str()),
        (Some("a"), Some("la")),
        "{a}"
    );
    let d = &a["details"];
    assert_eq!(
        (d["answers"].as_u64(), d["queries"].as_u64()),
        (Some(7), Some(0)),
        "{d}"
    );
    assert_eq!(
        d["hop"],
        json!({"stage": "cname", "value": "ok.cond.example"}),
        "{d}"
    );
    assert_eq!(d["exception"]["text"], OK, "{d}");
    assert_eq!(d["unsupported"], "conditional", "{d}");
    let examples = d["examples"].as_array().unwrap();
    assert_eq!(examples.len(), MAX_EXAMPLES, "{d}");
    assert_eq!(examples[0]["name"], "www0.pass.example", "{d}");
    let last = f.now + jiff::SignedDuration::from_millis(i64::try_from(passes[hits - 1]).unwrap());
    assert_eq!(d["last_hit_at"], ts(last), "{d}");
    // The record of the last hit, which the first ones don't hold.
    let record = d["record"].as_str().expect("a record").to_owned();
    assert!(examples.iter().all(|e| e["record"] != record.as_str()), "{d}");
    // Each profile and bundle has its own.
    for (profile, bundle) in [("p-allow", "ab"), ("p-a2", "a")] {
        let a = f.alert(Cause::UnsupportedException, profile, bundle, OK).await;
        assert_eq!(a.expect("an alert")["count"], 1, "{profile}");
    }
    assert_eq!(f.overblock_alerts().await, 3);

    // An earlier hit that arrives late is counted, and the last hit with its hop and record stays.
    let before = f
        .alert(Cause::UnsupportedException, "p-a2", "a", OK)
        .await
        .expect("an alert");
    let mut lines = Vec::new();
    let late = [
        Rr::Cname("x.ok.cond.example", "cdn.later.example"),
        Rr::Addr("cdn.later.example", [192, 0, 2, 5]),
    ];
    f.alias_of(
        &mut lines,
        ("p-a2", "a"),
        "www.late.example",
        ("x.ok.cond.example", "cond.example"),
        &late,
    );
    let at = lines.len() - 1;
    lines[at]["ts"] = json!(ts(f.now));
    f.s.post(lines).await;
    f.s.drain().await;
    let a = f
        .alert(Cause::UnsupportedException, "p-a2", "a", OK)
        .await
        .expect("an alert");
    let d = &a["details"];
    assert_eq!(
        (a["count"].as_u64(), d["answers"].as_u64()),
        (Some(2), Some(2)),
        "{a}"
    );
    assert_eq!(d["hop"]["value"], "ok.cond.example", "{d}");
    assert_eq!(d["record"], before["details"]["record"], "{d}");
    let last = f.now + jiff::SignedDuration::from_millis(i64::try_from(other).unwrap());
    assert_eq!(d["last_hit_at"], ts(last), "{d}");
}

/// What the answer can't show stays inconclusive or quiet: a value blocked again at another stage,
/// another feed's block of the same target, an answer that is missing or too large, and a version
/// that is gone. A query blocked before it was resolved is a candidate only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stages_evidence_and_history_bound_what_is_reported() {
    let mut f = fixture().await;
    let mut lines = Vec::new();
    // The alias is also the service target: the exception is for CNAME only, so A blocks it there.
    let twice = f.alias(
        &mut lines,
        "p-a",
        "www.twice.example",
        &[Rr::Https("ok.cond.example", "ok.cond.example", "192.0.2.9")],
    );
    // B blocks the very name A's exception covers, with a block of its own or one like A's.
    let mut also = |f: &mut Fixture, qname: &str, target: &str, key: &str| {
        let wire = answer(
            qname,
            RecordType::A,
            &[Rr::Cname(qname, target), Rr::Addr(target, [192, 0, 2, 5])],
        );
        let reason = step5("ab", "cname", target, key);
        f.rec(&mut lines, "p-ab", qname, RecordType::A, reason, Some(&wire))
    };
    let dup = also(&mut f, "www.dup.example", "dup.cond.example", "dup.cond.example");
    let same = also(&mut f, "www.shared.example", "ok.same.example", "same.example");
    // The answer isn't held, or only its preview is.
    let reason = step5("a", "cname", "ok.cond.example", "cond.example");
    let missing = f.rec(
        &mut lines,
        "p-a",
        "www.missing.example",
        RecordType::A,
        reason.clone(),
        None,
    );
    let at = lines.len() - 1;
    lines[at]["answer_id"] = json!("00000000000000aa");
    lines[at]["cname"] = json!(["ok.cond.example"]);
    let preview = f.rec(
        &mut lines,
        "p-a",
        "www.preview.example",
        RecordType::A,
        reason.clone(),
        None,
    );
    let at = lines.len() - 1;
    lines[at]["cname"] = json!(["ok.cond.example"]);
    // Left out for its size.
    let truncated = f.rec(
        &mut lines,
        "p-a",
        "www.truncated.example",
        RecordType::A,
        reason.clone(),
        None,
    );
    let at = lines.len() - 1;
    lines[at]["truncated"] = json!(true);
    lines[at]["cname"] = json!(["ok.cond.example"]);
    // The second bundle's version is gone.
    let gone = f.alias(&mut lines, "p-a-b", "www.gone.example", &LATER);
    let at = lines.len() - 1;
    lines[at]["versions"]["bundles"]["b"] = json!("deadbeefdeadbeef");
    // The edge was between two versions of the bundle.
    let between = f.alias(&mut lines, "p-a", "www.between.example", &LATER);
    let at = lines.len() - 1;
    lines[at]["versions"]["bundles"]["a"] = json!({"head": f.versions["bundles"]["a"],
        "shards": {"0": f.a_before}, "ip_shards": {}, "segments": {}});
    // Logged as a block of the alias, where the feed's block of the query name would have stopped it.
    let unreachable = f.alias(&mut lines, "p-a", "q.cond.example", &LATER);
    // The exception is cancelled by a `$badfilter` rule that also rewrites: the list blocks the name.
    let cancelled = f.alias_of(
        &mut lines,
        ("p-a", "a"),
        "www.cancelled.example",
        ("ok.bf.example", "bf.example"),
        &[Rr::Addr("ok.bf.example", [192, 0, 2, 5])],
    );
    // Blocked at the query: the exception is for type A.
    let reason = json!({"step": 3, "bundle": "a", "key": "cond.example", "kind": "subs", "stage": "query"});
    let query = f.rec(&mut lines, "p-a", "q.cond.example", RecordType::A, reason, None);
    // A temporary allow decided one of the answer's values.
    let temporary = f.alias(&mut lines, "p-a", "www.temporary.example", &LATER);
    let at = lines.len() - 1;
    lines[at]["temp_allowed"] = json!(true);
    // More values that A's rules concern than one record's comparison rebuilds matchers for.
    let many: Vec<Rr<'_>> = (100..140)
        .map(|n| Rr::Addr("ok.cond.example", [198, 51, 100, n]))
        .collect();
    let many = f.alias(&mut lines, "p-a", "www.many.example", &many);
    // A regular expression as the exception, and an address as the block.
    let regex_wire = answer(
        "www.regex.example",
        RecordType::A,
        &[
            Rr::Cname("www.regex.example", "re1.cond.example"),
            Rr::Addr("re1.cond.example", [192, 0, 2, 5]),
        ],
    );
    let reason = step5("a", "cname", "re1.cond.example", "cond.example");
    let regex = f.rec(
        &mut lines,
        "p-a",
        "www.regex.example",
        RecordType::A,
        reason,
        Some(&regex_wire),
    );
    let ip_wire = answer(
        "www.address.example",
        RecordType::A,
        &[Rr::Addr("www.address.example", [198, 51, 100, 9])],
    );
    let reason = json!({"step": 5, "bundle": "a", "key": "198.51.100.9", "kind": "ip", "stage": "answer_ip",
        "value": "198.51.100.9"});
    let address = f.rec(
        &mut lines,
        "p-a",
        "www.address.example",
        RecordType::A,
        reason,
        Some(&ip_wire),
    );
    f.s.post(lines).await;
    f.s.drain().await;

    let c = f.comparison(twice);
    assert_eq!(c["result"], "blocked", "{c}");
    let left = &c["remaining"];
    assert_eq!(
        (
            left["stage"].as_str(),
            left["value"].as_str(),
            left["feed"].as_str()
        ),
        (Some("svcb"), Some("ok.cond.example"), Some("la")),
        "{c}"
    );
    // B's own block decides: there is nothing of A's to compare.
    assert!(f.comparisons(dup).is_empty());
    let c = f.comparison(same);
    assert_eq!(c["result"], "blocked", "{c}");
    let left = &c["remaining"];
    assert_eq!(
        (
            left["stage"].as_str(),
            left["value"].as_str(),
            left["feed"].as_str()
        ),
        (Some("cname"), Some("ok.same.example"), Some("lb")),
        "{c}"
    );
    for (seq, why) in [
        (missing, "evidence"),
        (preview, "evidence"),
        (truncated, "evidence"),
        (temporary, "temporary_allow"),
        (many, "budget"),
        (between, "versions"),
        (unreachable, "not_reproduced"),
    ] {
        let c = f.comparisons_of(seq).remove(0);
        assert_eq!(
            (c["result"].as_str(), c["reason"].as_str()),
            (Some("inconclusive"), Some(why)),
            "{c}"
        );
    }
    assert!(f.comparisons(cancelled).is_empty());
    let c = f.comparison(regex);
    assert_eq!(
        (c["result"].as_str(), c["unsupported"].as_str()),
        (Some("pass"), Some("regex")),
        "{c}"
    );
    assert_eq!(c["exception"]["text"], "@@/^re[0-9]\\.cond\\.example$/", "{c}");
    let c = f.comparison(address);
    assert_eq!(
        (
            c["result"].as_str(),
            c["stage"].as_str(),
            c["block"]["text"].as_str()
        ),
        (Some("pass"), Some("answer_ip"), Some("||198.51.100.9^")),
        "{c}"
    );
    assert_eq!(c["exception"]["text"], "@@||198.51.100.9^$dnstype=A", "{c}");
    let m: String = f.s.part(
        f.now,
        &format!("SELECT matches_json FROM attribution WHERE seq = {gone}"),
    );
    let m: Value = serde_json::from_str(&m).unwrap();
    assert_eq!(
        (m["self_check"].as_str(), m.get("comparisons")),
        (Some("skipped"), None),
        "{m}"
    );
    let status: String = f.s.part(
        f.now,
        &format!("SELECT status FROM attribution WHERE seq = {gone}"),
    );
    assert_eq!(status, "unavailable");
    let warnings = open_alerts(&f.s.c, "bundle_guardrail", "a").await;
    assert!(
        warnings
            .iter()
            .any(|a| a.dedupe_key == picket_core::compiler::guard::unsupported_key("a", "la")),
        "{warnings:?}"
    );
    let c = f.comparison(query);
    assert_eq!(
        (c["result"].as_str(), c["stage"].as_str()),
        (Some("candidate"), Some("query")),
        "{c}"
    );
    let a = f
        .alert(
            Cause::UnsupportedException,
            "p-a",
            "a",
            "@@||q.cond.example^$dnstype=A",
        )
        .await
        .expect("a candidate's alert");
    assert_eq!(
        (a["count"].as_u64(), a["severity"].as_str()),
        (Some(1), Some("info")),
        "{a}"
    );
    assert_eq!(
        (a["details"]["answers"].as_u64(), a["details"]["queries"].as_u64()),
        (Some(0), Some(1))
    );
    // The query's candidate, the regular expression and the address: nothing else raised.
    assert_eq!(f.overblock_alerts().await, 3);
}

/// A's carried exception lets `webstatic.nero.com` through and A's own block of the alias then
/// stops the answer. Leaving A out of the answer's checks alone, the answer would pass: reported
/// as a difference of policy, apart from the unsupported exceptions, and not where B blocks the
/// address.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_feed_that_exempts_the_query_and_blocks_its_answer_is_a_policy_difference() {
    let mut f = fixture().await;
    let mut lines = Vec::new();
    let mut nero = |f: &mut Fixture, profile: &str, bundle: &str, ip: [u8; 4]| {
        let wire = answer(
            "webstatic.nero.com",
            RecordType::A,
            &[
                Rr::Cname("webstatic.nero.com", "cdn.nero.com"),
                Rr::Addr("cdn.nero.com", ip),
            ],
        );
        let reason = step5(bundle, "cname", "cdn.nero.com", "nero.com");
        f.rec(
            &mut lines,
            profile,
            "webstatic.nero.com",
            RecordType::A,
            reason,
            Some(&wire),
        )
    };
    let pass = nero(&mut f, "p-a", "a", [192, 0, 2, 5]);
    let again = nero(&mut f, "p-a", "a", [192, 0, 2, 5]);
    let blocked = nero(&mut f, "p-ab", "ab", [198, 51, 100, 7]);
    // An allow bundle let the query through, not A: A's own block of the name stands, since its
    // exception for it is one the bundle leaves out.
    let wire = answer(
        "q.cond.example",
        RecordType::A,
        &[
            Rr::Cname("q.cond.example", "x.cond.example"),
            Rr::Addr("x.cond.example", [192, 0, 2, 5]),
        ],
    );
    let reason = step5("a", "cname", "x.cond.example", "cond.example");
    let allowed = f.rec(
        &mut lines,
        "p-checked",
        "q.cond.example",
        RecordType::A,
        reason,
        Some(&wire),
    );
    // The same where the edge couldn't read the cold part that holds A's block of the name.
    let cold = f.alias_of(
        &mut lines,
        ("p-checked-cold", "a-cold"),
        "q.cond.example",
        ("end.example", "end.example"),
        &[Rr::Addr("end.example", [192, 0, 2, 5])],
    );
    let at = lines.len() - 1;
    lines[at]["cold_unchecked"] = json!(["a-cold"]);
    lines[at]["reason"]["kind"] = json!("rich");
    // A bundle that rewrites the later alias ends the edge's check of it: the bundle after it,
    // which blocks the alias, is never asked.
    let rewritten = f.alias(&mut lines, "p-rewrite", "www.rewritten.example", &LATER);
    f.s.post(lines).await;
    f.s.drain().await;
    assert!(f.comparisons(allowed).is_empty());
    assert!(f.comparisons(cold).is_empty());
    let c = f.comparison(rewritten);
    assert_eq!(
        (c["cause"].as_str(), c["result"].as_str()),
        (Some("unsupported_exception"), Some("pass")),
        "{c}"
    );
    for seq in [pass, again] {
        let c = f.comparison(seq);
        assert_eq!(
            (c["cause"].as_str(), c["result"].as_str()),
            (Some("answer_policy"), Some("pass")),
            "{c}"
        );
        assert_eq!(c["exception"]["text"], "@@||webstatic.nero.com^", "{c}");
        assert_eq!(c["block"]["text"], "||nero.com^", "{c}");
        assert_eq!(
            (c["stage"].as_str(), c["value"].as_str()),
            (Some("cname"), Some("cdn.nero.com")),
            "{c}"
        );
        assert!(c.get("unsupported").is_none(), "{c}");
    }
    let c = f.comparison(blocked);
    assert_eq!(
        (c["cause"].as_str(), c["result"].as_str()),
        (Some("answer_policy"), Some("blocked")),
        "{c}"
    );
    assert_eq!(c["remaining"]["value"], "198.51.100.7", "{c}");
    let id = f.comparison(pass)["exception"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let a =
        f.s.alert(&alert_key(Cause::AnswerPolicy, "p-a", "a", "la", &id))
            .await
            .expect("the policy difference");
    assert_eq!(
        (a["count"].as_u64(), a["severity"].as_str()),
        (Some(2), Some("info")),
        "{a}"
    );
    assert_eq!(a["details"]["cause"], "answer_policy", "{a}");
    // And the one of the rewritten alias.
    assert_eq!(f.overblock_alerts().await, 2);
}

/// The key a bare line of an Adblock list is stored under.
fn key_of(line: &str) -> String {
    use picket_rules::formats::{DomainsAs, Format, ParseConfig, parse_feed};
    let cfg = ParseConfig::new(Format::Adblock, DomainsAs::Exact, Timestamp::UNIX_EPOCH);
    let mut key = String::new();
    parse_feed(|| Ok(line.as_bytes()), &cfg, |e| key = e.rule.key).unwrap();
    key
}

/// A block written as a `$all` rule the feed reads for DNS, as `*.name` or as a hostname glob is
/// compared like any other: the feed's own exception would let the alias through, and nothing else
/// blocks the answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn all_rules_star_names_and_globs_are_compared_like_any_block() {
    let mut f = fixture().await;
    let mut lines = Vec::new();
    let glob_key = key_of(GLOB);
    let cases = [
        (
            "one.site.example",
            "ok.all.example",
            "all.example",
            "||all.example^$all",
            "conditional",
        ),
        (
            "two.site.example",
            "ok.star.example",
            "star.example",
            "*.star.example^",
            "conditional",
        ),
        (
            "three.site.example",
            "ads1.glob.example.net",
            glob_key.as_str(),
            GLOB,
            "pattern_block",
        ),
    ];
    let mut seqs = Vec::new();
    for (qname, target, key, ..) in cases {
        let rest = [Rr::Addr(target, [192, 0, 2, 5])];
        seqs.push(f.alias_of(&mut lines, ("p-d", "d"), qname, (target, key), &rest));
        if target.starts_with("ads1") {
            let at = lines.len() - 1;
            lines[at]["reason"]["kind"] = json!("pattern");
        }
    }
    f.s.post(lines).await;
    f.s.drain().await;
    for (seq, (_, target, _, block, why)) in seqs.into_iter().zip(cases) {
        let c = f.comparison(seq);
        assert_eq!(
            (c["cause"].as_str(), c["result"].as_str(), c["value"].as_str()),
            (Some("unsupported_exception"), Some("pass"), Some(target)),
            "{c}"
        );
        assert_eq!(
            (c["block"]["text"].as_str(), c["unsupported"].as_str()),
            (Some(block), Some(why)),
            "{c}"
        );
    }
    assert_eq!(f.overblock_alerts().await, 3);
}
