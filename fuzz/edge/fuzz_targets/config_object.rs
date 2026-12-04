//! What core serves an edge (api.md §4, decision record 0131): the manifest and the config it
//! names. The manifest's shape check, verification and lenient request fields, the bound on the
//! lookup flush ids kept, the targets and the secrets reference; then the config's verification
//! against the id a manifest names, parsing and validation. The input is split in two: a
//! manifest, and config bytes that a manifest built here names by their id.
#![no_main]

use libfuzzer_sys::fuzz_target;
use picket_edge::convergence::{
    Fetched, MAX_FLUSH_LOOKUPS, check_shape, prune_flush_lookups, requests_of, validate,
};

fuzz_target!(|data: &[u8]| {
    let (manifest, config) = match data.split_first() {
        Some((&n, rest)) => rest.split_at(usize::from(n) * rest.len() / 256),
        None => return,
    };
    let _ = check_shape(manifest);
    if let Ok(f) = Fetched::from_bytes(manifest, None) {
        assert_eq!(picket_api::ids::object_id(manifest), f.id);
        assert!(picket_api::ids::is_object_id(&f.hash));
        let mut applied = f.requests.flush.lookups.clone();
        prune_flush_lookups(&mut applied, &f.requests);
        assert!(applied.len() <= MAX_FLUSH_LOOKUPS);
        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(manifest) {
            let _ = requests_of(&v);
        }
        let _ = picket_edge::update::decide_install(f.requests.release.as_ref(), None, true, None, "1.0.0");
    }
    // The config, named by a manifest whose other fields are empty.
    let id = picket_api::ids::object_id(config);
    let named = serde_json::to_vec(&serde_json::json!({ "config": id })).unwrap_or_default();
    if let Ok(mut f) = Fetched::from_bytes(&named, None) {
        // A config that isn't the one named is refused; this one is, so only its content can fail.
        if f.with_config(config.to_vec(), None).is_ok() {
            assert_eq!(picket_api::ids::object_id(&f.canonical), f.hash);
            if let Some(Ok(c)) = &f.config {
                let _ = validate(c);
                let _ = c.needs_helper();
            }
        }
        assert!(f.with_config(b"{}".to_vec(), None).is_err() || config == b"{}");
    }
});
