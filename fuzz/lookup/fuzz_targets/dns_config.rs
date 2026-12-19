//! `dns` configs and preset parameters from arbitrary JSON: never panic; an accepted config keeps
//! the spec's bounds; a preset's config, with the servers core expands from a provider's group
//! (#11: presets leave the servers to the group), is always accepted.

#![no_main]

use libfuzzer_sys::fuzz_target;
use picket_lookup_dns::{self as dns, Config};
use picket_provider_sdk::lookup::LookupModule;

fuzz_target!(|data: &[u8]| {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) else {
        return;
    };
    if let Ok(cfg) = serde_json::from_value::<Config>(value.clone()) {
        assert!((1..=8).contains(&cfg.servers.len()));
        assert!(cfg.rules.len() <= 32);
        for s in &cfg.servers {
            assert_eq!(s.dns.tls_host.is_some(), s.dns.transport.is_encrypted());
            assert_ne!(s.dns.port, 0);
        }
        for r in &cfg.rules {
            assert_eq!(r.id.len(), 32);
            assert!(r.id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        }
        if let Some(t) = &cfg.self_test {
            assert!(picket_provider_sdk::cron::parse_cron(&t.cron).is_ok());
            assert!(picket_provider_sdk::lookup::check_name(&t.name).is_some());
        }
    }
    for p in dns::Module.presets() {
        if let Ok((mut built, _)) = (p.build)(&value) {
            built["transport"] = serde_json::json!("dot");
            built["servers"] = serde_json::json!([{"ip": "192.0.2.1", "tls_host": "dns.example"}]);
            serde_json::from_value::<Config>(built).expect("a preset builds a valid config");
        }
    }
});
