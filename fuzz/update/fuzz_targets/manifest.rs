//! Sign the input with an ephemeral test key so mutations reach the decoder
//! behind the signature check, including malformed but authentically signed JSON.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use minisign::KeyPair;
use picket_release::{BINARIES, MAX_BINARY, MAX_MANIFEST, Manifest};

fuzz_target!(|data: &[u8]| {
    if data.len() as u64 > MAX_MANIFEST {
        return;
    }
    static KEY: OnceLock<KeyPair> = OnceLock::new();
    let key =
        KEY.get_or_init(|| KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519).unwrap());
    let sig = minisign::sign(
        None,
        &key.sk,
        data,
        Some("picket-edge-manifest 1.2.3 x86_64"),
        None,
    )
    .unwrap()
    .into_string();
    let keys = [key.pk.to_base64()];
    if let Ok(manifest) = Manifest::verify(data, sig.as_bytes(), &keys, "1.2.3", "x86_64") {
        for ((name, size), expected) in manifest.files().zip(BINARIES) {
            assert_eq!(name, expected);
            assert!((1..=MAX_BINARY).contains(&size));
        }
        assert!(manifest.verify_files(|_| Ok(std::io::empty())).is_err());
    }
});
