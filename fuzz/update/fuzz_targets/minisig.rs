//! Exercise the same signature check used by core, edge and the updater.
#![no_main]

use libfuzzer_sys::fuzz_target;
use picket_release::Manifest;

const MANIFEST: &[u8] = include_bytes!("../corpus/manifest/complete.json");

/// Synthetic Ed25519 minisign public key whose private half was discarded: no input verifies.
const FUZZ_RELEASE_KEY: &str = "RWQAAAAAAAAAAA5pMKK7EBOb2uv67gn1XqmH3z7rjtF8/4sRaQSD+CLV";

fuzz_target!(|data: &[u8]| {
    let keys = [FUZZ_RELEASE_KEY.to_owned()];
    assert!(Manifest::verify(MANIFEST, data, &keys, "1.2.3", "x86_64").is_err());
});
