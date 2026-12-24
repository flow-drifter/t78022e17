//! `iptables-save` / `iptables -S` text (UniFi writes these tables): the lossless text
//! conversion, the parser, jump placement on both platforms, the repair plan and the port-53
//! redirect check. The redirect walk must stay bounded on any table (README "Untrusted input",
//! "Bounded"): an input whose checks take longer than [`LIMIT`] is a crash, long before
//! libFuzzer's own `-timeout` (run with `-- -timeout=10` as well).
#![no_main]

use std::sync::Arc;
use std::time::{Duration, Instant};

use libfuzzer_sys::fuzz_target;
use picket_edge_helper::iptables::exec::{restore_bytes, save_text};
use picket_edge_helper::iptables::layout;
use picket_edge_helper::iptables::model::Table;
use picket_edge_helper::iptables::nat::{IfAddr, redirect_coverage};
use picket_edge_helper::iptables::plan::{Family, Want, plan};
use picket_edge_helper::iptables::portal::{BridgeTable, Marks};
use picket_helper_api::FwMode;

/// Longest the placement, plan and redirect checks may take for one input.
const LIMIT: Duration = Duration::from_secs(2);

fuzz_target!(|data: &[u8]| {
    // Any bytes survive the text model: a rule read back is named again byte for byte.
    let text = save_text(data.to_vec());
    assert_eq!(restore_bytes(&text), data);
    let bridge = BridgeTable::parse(&text, "PREROUTING");
    let Ok(t) = Table::parse(&text) else { return };
    let start = Instant::now();
    let ifs = vec![
        ("br0".to_string(), FwMode::Enforce),
        ("br10".to_string(), FwMode::Monitor),
    ];
    let dns6 = vec!["br0".to_string()];
    // The networks' subnets, and every source set the blocks name read as covering
    // br0's: network-specific placement is walked as well as the chain catch-all.
    let mut scopes = layout::Scopes::default();
    scopes.subnets.insert(
        "br0".into(),
        vec!["192.168.1.0/24".parse().unwrap(), "fd00::/64".parse().unwrap()],
    );
    scopes
        .subnets
        .insert("br10".into(), vec!["10.0.10.0/24".parse().unwrap()]);
    for i in ["br0", "br10"] {
        for n in layout::source_sets(&t, i) {
            let mut members = vec!["192.168.0.0/16".parse().unwrap()];
            if data.len().is_multiple_of(2) {
                members.extend(scopes.subnets.values().flatten().copied());
            }
            scopes.sets.insert(n, Ok(members));
        }
    }
    for (family, d) in [(Family::V4, &[][..]), (Family::V6, &dns6[..])] {
        for disabled in [false, true] {
            let p = plan(
                &t,
                &Want {
                    family,
                    interfaces: &ifs,
                    dns6: d,
                    dns6_block_dot: true,
                    disabled,
                    scopes: &scopes,
                },
            );
            if let Some(r) = &p.restore {
                // The restore text only ever declares, flushes or deletes Picket's own chains.
                for l in r.lines() {
                    if let Some(c) = l
                        .strip_prefix(':')
                        .or_else(|| l.strip_prefix("-F "))
                        .or_else(|| l.strip_prefix("-X "))
                    {
                        let name = c.split(' ').next().unwrap_or_default();
                        assert!(layout::OUR_CHAINS.contains(&name), "{l}");
                    }
                }
            }
        }
    }
    let _ = layout::place(&t, "br0");
    let _ = layout::place_network(&t, "br0", &scopes);
    let addrs = vec![
        IfAddr {
            ifname: "br0".into(),
            addr: "192.168.1.1".parse().unwrap(),
            prefix: 24,
            stacked: false,
        },
        IfAddr {
            ifname: "br0".into(),
            addr: "fd00::1".parse().unwrap(),
            prefix: 64,
            stacked: false,
        },
    ];
    let marks = Ok(Marks {
        bridge: Arc::new(bridge.into_iter().collect()),
        raw: Some(t.clone()),
        mangle: Some(t.clone()),
    });
    for f in [Family::V4, Family::V6] {
        let _ = redirect_coverage(&t, f, &["br0".to_string()], 5335, &addrs, &marks);
    }
    let _ = layout::dnsfilter_active(&t);
    assert!(start.elapsed() < LIMIT, "checks took {:?}", start.elapsed());
});
