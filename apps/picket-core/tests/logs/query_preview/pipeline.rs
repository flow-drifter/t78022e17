//! One published policy and one answer fixture drive both the HTTP preview and the DNS pipeline.
use std::sync::Arc;

use super::{RULES, body, enforce_lan, load, preview, profile, put_entity, save, setup};
use crate::common::{unifi::bind, zones::name};
use hickory_proto::op::{Edns, Message, Query};
use hickory_proto::rr::{
    Name, RData, Record, RecordType,
    rdata::{A, CNAME},
};
use picket_edge::dns::{filter::ActiveBundles, pipeline, runtime::DnsRuntime};
use picket_edge::edge::ActiveState;
use picket_edge::service;
use picket_lookup::{Answer, Verdict, testkit::ScriptedModule};
use picket_wire::answer::{SentQuery, check_answer};
use serde_json::json;
use tokio::net::UdpSocket;

fn upstream_records(owner: &Name) -> Vec<Record> {
    let target = name("alias-target.preview.demo");
    if *owner == name("provider.preview.demo") {
        return vec![Record::from_rdata(
            owner.clone(),
            60,
            RData::A(A("192.0.2.44".parse().unwrap())),
        )];
    }
    if *owner == name("answer-ip.preview.demo") {
        return vec![Record::from_rdata(
            owner.clone(),
            45,
            RData::A(A("192.0.2.88".parse().unwrap())),
        )];
    }
    // Six hops, the fourth one listed.
    if *owner == name("six.safe.tree.preview.demo") {
        let hops = [
            "h1.example",
            "h2.example",
            "h3.example",
            "alias-target.preview.demo",
            "h5.example",
            "h6.example",
        ];
        let mut from = owner.clone();
        let mut out = vec![];
        for hop in hops.map(name) {
            out.push(Record::from_rdata(from, 60, RData::CNAME(CNAME(hop.clone()))));
            from = hop;
        }
        out.push(Record::from_rdata(
            from,
            60,
            RData::A(A("192.0.2.44".parse().unwrap())),
        ));
        return out;
    }
    // An alias the list excepts, then a clean answer.
    if *owner == name("fine.safe.tree.preview.demo") {
        let alias = name("alias.safe.tree.preview.demo");
        return vec![
            Record::from_rdata(owner.clone(), 60, RData::CNAME(CNAME(alias.clone()))),
            Record::from_rdata(alias, 60, RData::A(A("192.0.2.44".parse().unwrap()))),
        ];
    }
    vec![
        Record::from_rdata(owner.clone(), 40, RData::CNAME(CNAME(target.clone()))),
        Record::from_rdata(target, 60, RData::A(A("192.0.2.44".parse().unwrap()))),
    ]
}

async fn upstream(socket: UdpSocket) {
    let mut bytes = [0; 4096];
    loop {
        let (n, peer) = socket.recv_from(&mut bytes).await.unwrap();
        let q = Message::from_vec(&bytes[..n]).unwrap();
        let question = &q.queries[0];
        let mut reply = Message::response(q.metadata.id, q.metadata.op_code);
        reply.metadata.recursion_desired = true;
        reply.metadata.recursion_available = true;
        reply.add_query(question.clone());
        reply.answers = upstream_records(question.name());
        socket.send_to(&reply.to_vec().unwrap(), peer).await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn published_policy_and_sample_agree_with_wire_replies() {
    let (c, registered) = setup().await;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let fake = tokio::spawn(upstream(socket));
    put_entity(&c, "upstreams","loopback", json!({"id":"loopback","name":"Loopback","protocol":"udp","ip":"127.0.0.1","port":port,"operator":"lan"})).await;
    put_entity(
        &c,
        "upstream-groups",
        "sample",
        json!({"id":"sample","name":"Sample","upstreams":["loopback"]}),
    )
    .await;
    put_entity(&c,"lookup-providers","reputation",json!({"id":"reputation","name":"Reputation","module":"http_json","config":{"url":"https://lookup.example/{domain}","verdict":{"path":"$.risk","block_if":">= 7"}},"recheck":{"enabled":false}})).await;
    save(&c, &format!("{RULES}||192.0.2.88^\n||rewrite.preview.demo^$dnsrewrite=192.0.2.70\n||rewrite.preview.demo^$dnsrewrite=2001:db8::70\n||negative.preview.demo^$dnsrewrite=NXDOMAIN\n")).await;
    const NAMED: [&str; 3] = ["check-everything", "no-filter", "with-provider"];
    for id in ["preview-profile"].into_iter().chain(NAMED) {
        let mut p = profile();
        p["id"] = json!(id);
        p["upstream_group"] = json!("sample");
        p["block_response"] = json!({"type":"nxdomain","ttl":30});
        match id {
            "check-everything" => p["response_checks"] = json!("all"),
            "no-filter" => {
                p["block"] = json!([]);
                p["allow"] = json!([]);
            }
            "with-provider" => {
                p["lookup_providers"] = json!([{"provider":"reputation","timing":"before_answer"}])
            }
            _ => {}
        }
        put_entity(&c, "profiles", id, p).await;
    }
    for p in NAMED {
        let b = json!({"object": "lan", "profile": p, "additional": true});
        bind(&c, &registered, b).await;
    }
    enforce_lan(&c, &registered).await;

    let module = ScriptedModule::new("http_json", |_, _, _| {
        Box::pin(async {
            Ok(Answer {
                verdict: Verdict::Block {
                    score: None,
                    reason: "test verdict".into(),
                },
                detail: None,
            })
        })
    });
    let mut registry = picket_core::modules::lookup::builtin();
    registry.insert(module.clone());
    let dir = tempfile::tempdir().unwrap();
    let mut tuning = service::Tuning {
        clock: Some(picket_edge::clock::Clock::fixed(true)),
        service: Some(false),
        lookup_registry: Some(Arc::new(registry)),
        ..Default::default()
    };
    picket_edge::testkit::simulate(&mut tuning);
    let running = service::start(
        service::Options {
            config: Some(dir.path().join("edge.json")),
            data_dir: Some(dir.path().join("data")),
            runtime_dir: dir.path().join("run"),
        },
        tuning,
        |_| {},
    )
    .await
    .unwrap();
    let edge = &running.edge;
    let serving = c.state.edges.publisher.current(&registered.id).unwrap();
    let mut d = picket_edge::desired::Desired::from_policy(picket_api::edge_config::EdgeConfig::clone(
        &serving.config,
    ));
    d.bundles = serving.manifest.bundles.clone();
    d.verdict_sets = serving.manifest.verdict_sets.clone();
    let cfg = Arc::new(d);
    let mut active = ActiveBundles::default();
    let mut pages = picket_bundle::page::MemPages::default();
    for (id, head) in &cfg.bundles {
        let (bundle, cold, _) = load(&c, head);
        pages.files.extend(cold.files);
        active.bundles.insert(id.as_str().into(), Arc::new(bundle));
    }
    active.pages = Some(Arc::new(pages));
    let rt = DnsRuntime::build(Arc::clone(&cfg.policy)).unwrap();
    edge.dns.pool.configure(&cfg);
    edge.dns.lookups.configure(&cfg);
    edge.dns.resolver.cache.configure(rt.cache);
    // A query reads the lookup clients and upstream groups from the state it loads (#153 §3.6),
    // so the state captures them as an activation's publication does.
    edge.active.store(Arc::new(ActiveState {
        config: Some(cfg),
        config_version: Some("served".into()),
        bundles: Arc::new(active),
        dns: Some(Arc::new(rt)),
        services: Arc::new(picket_edge::dns::services::Services::capture(&edge.dns)),
        ..Default::default()
    }));
    let mut a = picket_edge::testkit::assignment("preview-profile", NAMED.map(Into::into).to_vec());
    a.generation = serving.config.unifi.generation().unwrap().to_owned();
    picket_edge::testkit::hold(edge, a, "served");

    for (id, host, qt, expected_source) in [
        ("preview-profile", "clean.preview.demo", RecordType::A, "block"),
        (
            "preview-profile",
            "answer-ip.preview.demo",
            RecordType::A,
            "block",
        ),
        (
            "preview-profile",
            "allowed.preview.demo",
            RecordType::A,
            "sample_or_upstream",
        ),
        ("check-everything", "allowed.preview.demo", RecordType::A, "block"),
        // A list's exception on the query name leaves the answer checked under either policy.
        (
            "preview-profile",
            "safe.tree.preview.demo",
            RecordType::A,
            "block",
        ),
        (
            "check-everything",
            "safe.tree.preview.demo",
            RecordType::A,
            "block",
        ),
        (
            "preview-profile",
            "six.safe.tree.preview.demo",
            RecordType::A,
            "block",
        ),
        (
            "preview-profile",
            "fine.safe.tree.preview.demo",
            RecordType::A,
            "sample_or_upstream",
        ),
        (
            "no-filter",
            "clean.preview.demo",
            RecordType::A,
            "sample_or_upstream",
        ),
        (
            "preview-profile",
            "rewrite.preview.demo",
            RecordType::A,
            "rewrite",
        ),
        (
            "preview-profile",
            "rewrite.preview.demo",
            RecordType::AAAA,
            "rewrite",
        ),
        (
            "preview-profile",
            "rewrite.preview.demo",
            RecordType::TXT,
            "rewrite",
        ),
        (
            "preview-profile",
            "negative.preview.demo",
            RecordType::A,
            "rewrite",
        ),
        ("preview-profile", "mapped.preview.demo", RecordType::A, "block"),
        (
            "with-provider",
            "allowed.preview.demo",
            RecordType::A,
            "sample_or_upstream",
        ),
        (
            "with-provider",
            "provider.preview.demo",
            RecordType::A,
            "sample_or_upstream",
        ),
    ] {
        let mut b = body(&registered, host);
        b["profile"] = json!(id);
        b["qtype"] = json!(qt.to_string());
        // For the provider case the answer itself must be clean.
        let samples = upstream_records(&name(host));
        b["sample_answer"] = samples.iter().map(|r| json!({"name":r.name.to_string(),"type":r.record_type().to_string(),"data":r.data.to_string(),"ttl":r.ttl})).collect();
        let calls = module.calls();
        let pred = &preview(&c, b).await["before"];
        assert_eq!(
            pred["response"]["source"], expected_source,
            "{id} {host} {qt}: {pred}"
        );
        assert_eq!(module.calls(), calls);
        let mut q = Message::query();
        q.metadata.recursion_desired = true;
        q.add_query(Query::query(name(host), qt));
        q.set_edns(Edns::default());
        // An answer cached for an earlier case would come with less than the sample's TTL once it is
        // a second old.
        edge.dns.resolver.cache.flush();
        let reply = pipeline::serve(
            edge,
            pipeline::Inbound {
                msg: &q.to_vec().unwrap(),
                client: "127.0.0.2:55555".parse().unwrap(),
                ingress: Some(picket_edge::testkit::LINK),
                local: None,
                listener: "lan-dns",
                udp_payload: 1232,
                proto: picket_api::logs::Proto::Udp,
                named_profile: Some(id),
                extension: false,
                internal: false,
                admitted: pipeline::Admitted::Here,
            },
        )
        .await
        .reply
        .unwrap();
        let qn = picket_wire::QName::from_text(host).unwrap();
        let facts = check_answer(
            &reply,
            &SentQuery {
                id: q.metadata.id,
                qname: qn.as_name(),
                qtype: qt.into(),
                qclass: 1,
            },
            &Default::default(),
        )
        .unwrap()
        .facts;
        let consulted = pred["providers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["would_consult"] == true);
        assert_eq!(module.calls() > calls, consulted, "{id} {host}");
        let blocked = facts.ede.iter().any(|ede| ede.code == 15);
        if consulted {
            assert_eq!(pred["outcome"], "unknown", "{pred}");
            assert!(blocked);
            continue;
        }
        assert_eq!(
            blocked,
            pred["outcome"] == "block_response",
            "{id} {host} {qt}: {pred}"
        );
        let rc = if blocked {
            assert_eq!(pred["response"]["type"], "nxdomain");
            3
        } else {
            assert_eq!(pred["outcome"], "answer", "{pred}");
            pred["response"]["rcode"].as_u64().unwrap_or(0)
        };
        assert_eq!(u64::from(facts.rcode), rc);
        let grants: Vec<_> = facts.addrs.iter().map(|a| json!([a.ip, a.ttl])).collect();
        let predicted: Vec<_> = pred["grants"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| json!([g["address"], g["client_ttl"]]))
            .collect();
        assert_eq!(predicted, grants, "{id} {host} {qt}");
        let answer = Message::from_vec(&reply).unwrap().answers;
        if expected_source == "sample_or_upstream" {
            assert_eq!(answer, samples);
        } else if let Some(records) = pred["response"]["records"].as_array() {
            let actual: Vec<_> = answer
                .iter()
                .map(|r| json!([u16::from(r.record_type()),{"ip":r.data.to_string()}]))
                .collect();
            assert_eq!(records, &actual);
        } else {
            assert!(answer.is_empty());
        }
    }
    running.shutdown().await;
    fake.abort();
    c.stop.cancel();
}
