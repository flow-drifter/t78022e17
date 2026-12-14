//! Single-threaded allocation budgets: do not count fixture construction or other tests.
//! Requested bytes exclude allocator metadata/retention; the isolated RSS probe covers those.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test assertions"
)]

use picket_api::edge_config::FwMode;
use picket_api::helper::{ApplyRequest, InterfaceMode, MAX_FRAME, RedirectCheck};
use picket_edge_helper::rules::{Desired, MAX_INTERFACES};
use picket_edge_helper::server::{Request, parse_request};
use serde_json::json;
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};

#[global_allocator]
static GLOBAL: &StatsAlloc<std::alloc::System> = &INSTRUMENTED_SYSTEM;

fn measure(f: &[u8], valid: bool, budget: usize) -> Option<Box<Desired>> {
    assert!(f.len() <= MAX_FRAME);
    let region = Region::new(GLOBAL);
    let parsed = parse_request(f);
    let stats = region.change();
    assert!(
        stats.bytes_allocated <= budget,
        "{} allocated; budget {budget}",
        stats.bytes_allocated
    );
    assert_eq!(parsed.is_ok(), valid, "{parsed:?}");
    match parsed {
        Ok((Some(42), Request::Apply(d))) => Some(d),
        Err((Some(42), e)) => {
            assert_eq!(e.code, "invalid");
            None
        }
        other => panic!("wrong response: {other:?}"),
    }
}

fn frame(data: serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(&json!({"type": "apply", "id": 42, "data": data})).unwrap()
}

#[test]
fn bounded_apply_decode_and_semantic_parity() {
    for field in ["interfaces", "redirect"] {
        let entries = vec![json!({"name": "br0"}); MAX_INTERFACES + 1];
        let f = if field == "interfaces" {
            frame(json!({"interfaces": entries}))
        } else {
            frame(json!({"redirect": [{"interfaces": vec!["br0"; MAX_INTERFACES + 1], "port": 53}]}))
        };
        measure(&f, false, 16 * 1024);
    }
    // Many otherwise valid checks, one interface each: refused at the limit while decoding, not
    // after collecting every one.
    let checks: Vec<_> = (0..20_000)
        .map(|i| json!({"interfaces": [format!("br{}", i % 64)], "port": 53}))
        .collect();
    measure(&frame(json!({"redirect": checks})), false, 16 * 1024);
    let mut escaped = br#"{"type":"apply","id":42,"data":{"interfaces":[{"name":""#.to_vec();
    for _ in 0..170000 {
        escaped.extend_from_slice(br#"\u0061"#);
    }
    escaped.extend_from_slice(br#""}]}}"#);
    // Escaped strings require serde_json scratch space, still at most a wire-sized allocation.
    measure(&escaped, false, MAX_FRAME);

    let mut request = ApplyRequest {
        interfaces: (0..MAX_INTERFACES)
            .map(|i| InterfaceMode {
                name: format!("br{i}"),
                mode: FwMode::Enforce,
            })
            .collect(),
        redirect: vec![RedirectCheck {
            interfaces: (0..MAX_INTERFACES).map(|i| format!("br{i}")).collect(),
            port: 5335,
            addr: None,
            ipv6: true,
            ipv6_listener: None,
        }],
    };
    for mode in [FwMode::Enforce, FwMode::Monitor, FwMode::Off] {
        request.interfaces[0].mode = mode;
        let f = frame(serde_json::to_value(&request).unwrap());
        let d = measure(&f, true, 128 * 1024).unwrap();
        assert_eq!(*d, Desired::from_request(&request).unwrap());
    }
    for data in [
        json!({"interfaces": [{"name": "br0", "mode": "off"}, {"name": "br0", "mode": "enforce"}]}),
        json!({"redirect": [{"interfaces": ["br0"], "port": 0}]}),
        json!({"interfaces": [{}]}),
        json!({"interfaces": [{"name": "a".repeat(MAX_FRAME / 2)}]}),
        json!({"redirect": [{"interfaces": ["-bad"]}]}),
    ] {
        measure(&frame(data), false, 16 * 1024);
    }
    for data in [json!(null), json!({}), json!({"future": {"nested": ["ignored"]}})] {
        assert_eq!(
            *measure(&frame(data), true, 16 * 1024).unwrap(),
            Desired::default()
        );
    }
}
