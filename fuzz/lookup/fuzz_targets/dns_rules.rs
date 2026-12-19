//! `dns` rules and detail over arbitrary answers (checked like an upstream answer first): never
//! panic, and the detail always stays under 512 bytes (providers.md §4 "Detail").

#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use picket_lookup_dns::config::Config;
use picket_lookup_dns::{self as dns, detail, rules};
use picket_lookup_fuzz::sent_of;
use picket_wire::answer::SentQuery;
use picket_wire::facts::lookup_answer_facts;
use serde_json::json;

static CONFIGS: LazyLock<Vec<Config>> = LazyLock::new(|| {
    // The presets' configs as they run: their rules with the servers core expands from a group.
    let mut out: Vec<Config> = vec![
        dns::presets::quad9_config(dns::presets::Encrypted::Dot),
        dns::presets::nextdns_config(&dns::presets::NextDnsParams {
            profile: "abc123".into(),
            transport: dns::presets::Encrypted::Doh,
            self_test: None,
        })
        .unwrap(),
        json!({"transport": "udp", "servers": [{"ip": "192.0.2.1", "port": 5353}],
        "rules": [
          {"id": "0000000000000000000000000000000a", "when": {"rcode": ["SERVFAIL"], "ede": "none"}, "verdict": "unknown"},
          {"id": "0000000000000000000000000000000b", "when": {"ede_text": "BlOcK", "soa": false}, "verdict": "block"},
          {"id": "0000000000000000000000000000000c", "when": {"answers_in": ["0.0.0.0/8", "::/128", "192.0.2.0/24"]}, "verdict": "block"},
          {"id": "0000000000000000000000000000000d", "when": {"cname_suffix": ["example", "."]}, "verdict": "clean"},
          {"id": "0000000000000000000000000000000e", "when": {"soa": true, "rcode": ["NXDOMAIN", "NOERROR"]}, "verdict": "clean"}
        ]}),
    ]
    .into_iter()
    .map(|v| serde_json::from_value(v).unwrap())
    .collect();
    out.shrink_to_fit();
    out
});

fuzz_target!(|data: &[u8]| {
    let Some((id, qname, qtype, qclass)) = sent_of(data) else {
        return;
    };
    let sent = SentQuery {
        id,
        qname: qname.as_name(),
        qtype,
        qclass,
    };
    let Ok(facts) = lookup_answer_facts(data, &sent) else {
        return;
    };
    for cfg in CONFIGS.iter() {
        let (_verdict, rule) = rules::decide(cfg, &facts);
        let d = detail::build(&cfg.servers[0], cfg.transport, &facts, rule);
        let text = serde_json::to_string(&d).unwrap();
        assert!(
            picket_provider_sdk::lookup::detail_fits(text.len()),
            "{} bytes",
            text.len()
        );
    }
});
