use super::*;

use minisign::KeyPair;
use serde_json::{Value, json};

const VERSION: &str = "1.2.3";
const ARCH: &str = "aarch64";
const COMMENT: &str = "picket-edge-manifest 1.2.3 aarch64";

fn payload(name: &str) -> io::Result<VecReader> {
    Ok(io::Cursor::new(
        format!("{name} binary at {VERSION}").into_bytes(),
    ))
}

type VecReader = io::Cursor<Vec<u8>>;

fn sign(keys: &KeyPair, bytes: &[u8], comment: &str) -> String {
    minisign::sign(Some(&keys.pk), &keys.sk, bytes, Some(comment), None)
        .unwrap()
        .into_string()
}

fn signed(keys: &KeyPair, bytes: &[u8]) -> io::Result<Manifest> {
    Manifest::verify(
        bytes,
        sign(keys, bytes, COMMENT).as_bytes(),
        &[keys.pk.to_base64()],
        VERSION,
        ARCH,
    )
}

#[test]
fn exact_bytes_determine_the_offer_across_signing_keys() {
    let keys = KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519).unwrap();
    let other = KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519).unwrap();
    for arch in [ARCH, "x86_64"] {
        let doc = generate(VERSION, arch, payload).unwrap();
        assert_eq!(generate(VERSION, arch, payload).unwrap(), doc);
        let comment = format!("picket-edge-manifest {VERSION} {arch}");
        let sig = sign(&keys, &doc, &comment);
        let manifest = Manifest::verify(
            doc.as_slice(),
            sig.as_bytes(),
            &[other.pk.to_base64(), keys.pk.to_base64()],
            VERSION,
            arch,
        )
        .unwrap();
        assert_eq!(manifest.id(), blake3::hash(&doc));
        assert_eq!(
            manifest.files().collect::<Vec<_>>(),
            BINARIES.map(|name| (name, payload(name).unwrap().get_ref().len() as u64))
        );
        manifest.verify_files(payload).unwrap();
    }
}

#[test]
fn verify_bytes_and_signature_before_parsing_or_trusting_target() {
    let keys = KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519).unwrap();
    let other = KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519).unwrap();
    let doc = generate(VERSION, ARCH, payload).unwrap();
    let sig = sign(&keys, &doc, COMMENT);
    let check = |doc: &[u8], sig: &str, keys: &[String], version: &str, arch: &str| {
        assert!(Manifest::verify(doc, sig.as_bytes(), keys, version, arch).is_err());
    };
    check(&doc, &sig, &[], VERSION, ARCH);
    check(&doc, &sig, &[other.pk.to_base64()], VERSION, ARCH);
    let trusted = [keys.pk.to_base64()];
    let mut modified = doc.clone();
    modified.push(b' ');
    check(&modified, &sig, &trusted, VERSION, ARCH);
    check(&doc, "bad signature", &trusted, VERSION, ARCH);
    check(&doc, &sig, &trusted, "1.2.4", ARCH);
    check(&doc, &sig, &trusted, VERSION, "x86_64");
    for comment in ["picket-edge 1.2.3 aarch64", "picket-edge-manifest 1.2.4 aarch64"] {
        check(&doc, &sign(&keys, &doc, comment), &trusted, VERSION, ARCH);
    }
    let err = Manifest::verify(&b"{"[..], sig.as_bytes(), &trusted, VERSION, ARCH)
        .err()
        .unwrap();
    assert!(err.to_string().contains("signature"));
}

#[test]
fn signed_but_invalid_documents_are_rejected() {
    let keys = KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519).unwrap();
    let doc = generate(VERSION, ARCH, payload).unwrap();
    let original: Value = serde_json::from_slice(&doc).unwrap();
    let reject = |doc: Value| {
        assert!(
            signed(&keys, &serde_json::to_vec(&doc).unwrap()).is_err(),
            "{doc}"
        );
    };
    for (path, bad) in [
        ("/format", json!(2)),
        ("/version", json!("1.2.4")),
        ("/arch", json!("x86_64")),
        ("/binaries/0/name", json!("../picket-edge")),
        ("/binaries/2/name", json!("picket-edge-helper")),
        ("/binaries/2/size", json!(0)),
        ("/binaries/0/size", json!(MAX_BINARY + 1)),
        ("/binaries/1/blake3", json!("z".repeat(64))),
        ("/binaries/0/blake3", json!("00")),
    ] {
        let mut changed = original.clone();
        *changed.pointer_mut(path).unwrap() = bad;
        reject(changed);
    }
    let mut changed = original.clone();
    changed["binaries"][0]["unexpected"] = json!(1);
    reject(changed);
    for count in [2, 4] {
        let mut changed = original.clone();
        changed["binaries"]
            .as_array_mut()
            .unwrap()
            .resize(count, original["binaries"][0].clone());
        reject(changed);
    }
    let duplicate = String::from_utf8(doc)
        .unwrap()
        .replacen('{', r#"{"format":1,"#, 1);
    assert!(signed(&keys, duplicate.as_bytes()).is_err());
}

#[test]
fn files_are_bound_to_their_name_and_release_and_checked_through_eof() {
    let keys = KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519).unwrap();
    let doc = generate(VERSION, ARCH, payload).unwrap();
    let manifest = signed(&keys, &doc).unwrap();
    for target in BINARIES {
        for replacement in [
            format!("{target} binary at 1.2.4"),
            format!("{target} binary at 1.2."),
            format!("{target} binary at 1.2.3!"),
        ] {
            assert!(
                manifest
                    .verify_files(|name| {
                        if name == target {
                            Ok(io::Cursor::new(replacement.clone().into_bytes()))
                        } else {
                            payload(name)
                        }
                    })
                    .is_err()
            );
        }
    }
    let missing = manifest
        .verify_files::<VecReader>(|_| Err(io::ErrorKind::NotFound.into()))
        .unwrap_err();
    assert_eq!(missing.kind(), io::ErrorKind::NotFound);
    let mut endless = io::repeat(0).take(1000);
    let (size, _) = digest(&mut endless, 10).unwrap();
    assert_eq!((size, endless.limit()), (11, 989));
}

#[test]
fn metadata_reads_stop_at_the_limit_and_packaging_refuses_invalid_inputs() {
    for limit in [MAX_SIGNATURE, MAX_MANIFEST] {
        let mut input = io::repeat(1).take(limit * 2);
        assert!(bounded(&mut input, limit).is_err());
        assert_eq!(input.limit(), limit - 1);
    }
    assert!(generate("1.2", ARCH, payload).is_err());
    assert!(generate(VERSION, "arm64", payload).is_err());
    assert!(generate(VERSION, ARCH, |_| Ok(io::empty())).is_err());
}

#[test]
fn guard_manifest_generate_verify_and_reject_tampering() {
    let keys = KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519).unwrap();
    let other = KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519).unwrap();
    let binary = b"ELF guard test payload";
    let doc = generate_guard(VERSION, ARCH, || Ok(io::Cursor::new(binary))).unwrap();
    assert_eq!(
        generate_guard(VERSION, ARCH, || Ok(io::Cursor::new(binary))).unwrap(),
        doc
    );

    let comment = format!("picket-unifi-guard-manifest {VERSION} {ARCH}");
    let sig = sign(&keys, &doc, &comment);
    let trusted = [keys.pk.to_base64()];

    let verified = GuardManifest::verify(doc.as_slice(), sig.as_bytes(), &trusted, VERSION, ARCH).unwrap();
    assert_eq!(verified.id(), blake3::hash(&doc));
    assert_eq!(verified.size(), binary.len() as u64);
    assert_eq!(verified.blake3(), blake3::hash(binary).to_hex().as_str());
    assert!(verified.matches(io::Cursor::new(binary)).unwrap());
    assert!(
        !verified
            .matches(io::Cursor::new(b"ELF guard tampered!!!"))
            .unwrap()
    );

    // Wrong key, wrong version, wrong arch, wrong comment prefix must fail.
    assert!(
        GuardManifest::verify(
            doc.as_slice(),
            sig.as_bytes(),
            &[other.pk.to_base64()],
            VERSION,
            ARCH
        )
        .is_err()
    );
    assert!(GuardManifest::verify(doc.as_slice(), sig.as_bytes(), &trusted, "9.9.9", ARCH).is_err());
    assert!(GuardManifest::verify(doc.as_slice(), sig.as_bytes(), &trusted, VERSION, "x86_64").is_err());
    let wrong_comment = sign(&keys, &doc, &format!("picket-edge-manifest {VERSION} {ARCH}"));
    assert!(
        GuardManifest::verify(doc.as_slice(), wrong_comment.as_bytes(), &trusted, VERSION, ARCH).is_err()
    );
    assert!(generate_guard(VERSION, "arm64", || Ok(io::Cursor::new(binary))).is_err());
}
