//! `snap.json` (read back at start, after a reboot): the streaming restore into fake sets.
#![no_main]

use libfuzzer_sys::fuzz_target;
use picket_edge_helper::backend::{Backend, kernel_set};
use picket_edge_helper::engine::kernel_sets;
use picket_edge_helper::fake::FakeBackend;
use picket_edge_helper::ipset::CreateSpec;
use picket_edge_helper::snapshot::{SNAP_FILE, restore};
use picket_helper_api::helper::{IfName, MAX_TIMEOUT_S};

fuzz_target!(|data: &[u8]| {
    let b = FakeBackend::new();
    let pairs = [IfName::new("br0").unwrap()];
    let targets: Vec<_> = kernel_sets(&pairs)
        .into_iter()
        .filter(|(d, _)| d.timed())
        .map(|(d, i)| (d.name, i))
        .collect();
    for (d, i) in kernel_sets(&pairs) {
        b.ipset_create(&CreateSpec {
            name: kernel_set(d.name, i.as_ref()).into_owned(),
            ..d.spec()
        })
        .unwrap();
    }
    b.st().files.insert(SNAP_FILE.into(), data.to_vec());
    let _ = restore(&b, &targets);
    for (s, i) in &targets {
        for (_, t) in b.members(&kernel_set(s, i.as_ref())) {
            assert!(t.is_some_and(|t| t <= MAX_TIMEOUT_S));
        }
    }
});
