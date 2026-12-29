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
    for (version, arch) in [(VERSION, ARCH), (VERSION, "x86_64"), ("1.2.3-build.4", ARCH)] {
        let doc = generate(version, arch, payload).unwrap();
        assert_eq!(generate(version, arch, payload).unwrap(), doc);
        let comment = format!("picket-edge-manifest {version} {arch}");
        let sig = sign(&keys, &doc, &comment);
        let manifest = Manifest::verify(
            doc.as_slice(),
            sig.as_bytes(),
            &[other.pk.to_base64(), keys.pk.to_base64()],
            version,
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

type Verify = fn(&[u8], &[u8], &[String], &str, &str) -> io::Result<blake3::Hash>;

/// One manifest format, so that every check runs against both.
struct Kind {
    doc: Vec<u8>,
    comment: &'static str,
    /// JSON pointer and name of each file entry.
    files: &'static [(&'static str, &'static str)],
    verify: Verify,
}

fn kinds() -> [Kind; 2] {
    [
        Kind {
            doc: generate(VERSION, ARCH, payload).unwrap(),
            comment: COMMENT,
            files: &[
                ("/binaries/0", "picket-edge"),
                ("/binaries/1", "picket-edge-helper"),
                ("/binaries/2", "picket-edge-update"),
                ("/binaries/3", "suricata"),
            ],
            verify: |doc, sig, keys, version, arch| {
                Manifest::verify(doc, sig, keys, version, arch).map(|m| m.id())
            },
        },
        Kind {
            doc: generate_guard(VERSION, ARCH, || payload(GUARD_BINARY)).unwrap(),
            comment: "picket-unifi-guard-manifest 1.2.3 aarch64",
            files: &[("/binary", "picket-unifi-guard")],
            verify: |doc, sig, keys, version, arch| {
                GuardManifest::verify(doc, sig, keys, version, arch).map(|m| m.id())
            },
        },
    ]
}

fn keypair() -> KeyPair {
    KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519).unwrap()
}

#[test]
fn verify_bytes_and_signature_before_parsing_or_trusting_target() {
    let (keys, other) = (keypair(), keypair());
    let trusted = [keys.pk.to_base64()];
    for kind in kinds() {
        let doc = &kind.doc;
        let sig = sign(&keys, doc, kind.comment);
        let verify = |doc: &[u8], sig: &str, keys: &[String], version: &str, arch: &str| {
            (kind.verify)(doc, sig.as_bytes(), keys, version, arch)
        };
        assert_eq!(
            verify(doc, &sig, &trusted, VERSION, ARCH).unwrap(),
            blake3::hash(doc)
        );
        let reject = |doc: &[u8], sig: &str, keys: &[String], version: &str, arch: &str| {
            assert!(verify(doc, sig, keys, version, arch).is_err(), "{}", kind.comment);
        };
        reject(doc, &sig, &[], VERSION, ARCH);
        reject(doc, &sig, &[other.pk.to_base64()], VERSION, ARCH);
        let mut modified = doc.clone();
        modified.push(b' ');
        reject(&modified, &sig, &trusted, VERSION, ARCH);
        reject(doc, "bad signature", &trusted, VERSION, ARCH);
        assert!((kind.verify)(doc, &[0xff], &trusted, VERSION, ARCH).is_err());
        reject(doc, &sig, &trusted, "1.2.4", ARCH);
        reject(doc, &sig, &trusted, VERSION, "x86_64");
        // A malformed target is refused even where the signed document names the same one.
        let long = format!("{}1.2.3", "0".repeat(64));
        for (version, arch) in [
            ("1.2", ARCH),
            ("../1.2.3", ARCH),
            ("1.2.99999999999999999999", ARCH),
            (long.as_str(), ARCH),
            (VERSION, "arm64"),
        ] {
            let mut target: Value = serde_json::from_slice(doc).unwrap();
            target["version"] = json!(version);
            target["arch"] = json!(arch);
            let target = serde_json::to_vec(&target).unwrap();
            let comment = kind.comment.replace(VERSION, version).replace(ARCH, arch);
            reject(&target, &sign(&keys, &target, &comment), &trusted, version, arch);
        }
        // Each format has its own trusted comment, and the archive another.
        for comment in [
            "picket-edge-manifest 1.2.3 aarch64",
            "picket-unifi-guard-manifest 1.2.3 aarch64",
            "picket-edge 1.2.3 aarch64",
            "picket-edge-manifest 1.2.4 aarch64",
            "picket-unifi-guard-manifest 1.2.4 aarch64",
            "picket-edge-manifest 1.2.3 x86_64",
            "picket-unifi-guard-manifest 1.2.3 x86_64",
        ] {
            let result = verify(doc, &sign(&keys, doc, comment), &trusted, VERSION, ARCH);
            assert_eq!(result.is_ok(), comment == kind.comment, "{comment}");
        }
        let err = verify(b"{", &sig, &trusted, VERSION, ARCH).unwrap_err();
        assert!(err.to_string().contains("signature"));

        // Oversized input is refused even when the signature covers it.
        let mut padded = doc.clone();
        padded.resize(usize::try_from(MAX_MANIFEST).unwrap(), b' ');
        verify(
            &padded,
            &sign(&keys, &padded, kind.comment),
            &trusted,
            VERSION,
            ARCH,
        )
        .unwrap();
        padded.push(b' ');
        reject(
            &padded,
            &sign(&keys, &padded, kind.comment),
            &trusted,
            VERSION,
            ARCH,
        );
        let mut long = sig.clone();
        long.push_str(&"\n".repeat(usize::try_from(MAX_SIGNATURE).unwrap()));
        let err = verify(doc, &long, &trusted, VERSION, ARCH).unwrap_err();
        assert!(err.to_string().contains("oversized"), "{err}");
    }
}

/// Valid but not prehashed: minisign's published example, whose key signed `test`.
#[test]
fn a_legacy_signature_is_rejected() {
    const KEY: &str = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";
    const SIGNATURE: &str = "untrusted comment: signature from minisign secret key
RWQf6LRCGA9i59SLOFxz6NxvASXDJeRtuZykwQepbDEGt87ig1BNpWaVWuNrm73YiIiJbq71Wi+dP9eKL8OC351vwIasSSbXxwA=
trusted comment: timestamp:1555779966\tfile:test
QtKMXWyYcwdpZAlPF7tE2ENJkRd1ujvKjlj1m9RtHTBnZPa5WKU5uWRs5GoP5M/VqE81QFuMKI5k/SfNQUaOAA==";
    let sig = Signature::decode(SIGNATURE).unwrap();
    PublicKey::from_base64(KEY)
        .unwrap()
        .verify(b"test", &sig, true)
        .unwrap();
    for kind in kinds() {
        let err = (kind.verify)(b"test", SIGNATURE.as_bytes(), &[KEY.into()], VERSION, ARCH).unwrap_err();
        assert!(err.to_string().contains("no trusted signature"), "{err}");
    }
}

#[test]
fn a_manifest_of_the_other_format_is_rejected_under_either_comment() {
    let keys = keypair();
    let trusted = [keys.pk.to_base64()];
    let [edge, guard] = kinds();
    for (kind, doc) in [(&edge, &guard.doc), (&guard, &edge.doc)] {
        for comment in [edge.comment, guard.comment] {
            let sig = sign(&keys, doc, comment);
            assert!((kind.verify)(doc, sig.as_bytes(), &trusted, VERSION, ARCH).is_err());
        }
    }
}

#[test]
fn signed_but_invalid_documents_are_rejected() {
    let keys = keypair();
    let trusted = [keys.pk.to_base64()];
    for kind in kinds() {
        let accepted = |bytes: &[u8]| {
            let sig = sign(&keys, bytes, kind.comment);
            (kind.verify)(bytes, sig.as_bytes(), &trusted, VERSION, ARCH).is_ok()
        };
        let original: Value = serde_json::from_slice(&kind.doc).unwrap();
        assert!(accepted(&serde_json::to_vec(&original).unwrap()));
        let reject = |path: &str, bad: Value| {
            let mut changed = original.clone();
            *changed.pointer_mut(path).unwrap() = bad;
            assert!(!accepted(&serde_json::to_vec(&changed).unwrap()), "{changed}");
        };
        reject("/format", json!(2));
        reject("/version", json!("1.2.4"));
        reject("/arch", json!("x86_64"));
        for (entry, name) in kind.files {
            assert_eq!(original.pointer(entry).unwrap()["name"], *name);
            for other in [
                "picket-edge",
                "picket-edge-helper",
                "picket-edge-update",
                "suricata",
                "picket-unifi-guard",
            ] {
                if other != *name {
                    reject(&format!("{entry}/name"), json!(other));
                }
            }
            reject(&format!("{entry}/name"), json!(format!("../{name}")));
            for size in [json!(0), json!(MAX_BINARY + 1), json!(-1)] {
                reject(&format!("{entry}/size"), size);
            }
            for hash in ["z".repeat(64), "A".repeat(64), "0".repeat(63), "0".repeat(65)] {
                reject(&format!("{entry}/blake3"), json!(hash));
            }
            let mut extra = original.pointer(entry).unwrap().clone();
            extra["unexpected"] = json!(1);
            reject(entry, extra);
        }
        let mut extra = original.clone();
        extra["unexpected"] = json!(1);
        assert!(!accepted(&serde_json::to_vec(&extra).unwrap()));
        let duplicate = String::from_utf8(kind.doc.clone())
            .unwrap()
            .replacen('{', r#"{"format":1,"#, 1);
        assert!(!accepted(duplicate.as_bytes()));
    }
    let original: Value = serde_json::from_slice(&generate(VERSION, ARCH, payload).unwrap()).unwrap();
    for count in [BINARIES.len() - 1, BINARIES.len() + 1] {
        let mut changed = original.clone();
        changed["binaries"]
            .as_array_mut()
            .unwrap()
            .resize(count, original["binaries"][0].clone());
        assert!(signed(&keys, &serde_json::to_vec(&changed).unwrap()).is_err());
    }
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
fn a_file_whose_digest_matches_but_not_its_signed_size_is_rejected() {
    let keys = keypair();
    let trusted = [keys.pk.to_base64()];
    let [edge, guard] = kinds();
    let one_longer = |kind: &Kind| {
        let mut doc: Value = serde_json::from_slice(&kind.doc).unwrap();
        for (entry, _) in kind.files {
            let size = &mut doc.pointer_mut(entry).unwrap()["size"];
            *size = json!(size.as_u64().unwrap() + 1);
        }
        let doc = serde_json::to_vec(&doc).unwrap();
        let sig = sign(&keys, &doc, kind.comment);
        (doc, sig)
    };
    let (doc, sig) = one_longer(&edge);
    let manifest = Manifest::verify(&doc[..], sig.as_bytes(), &trusted, VERSION, ARCH).unwrap();
    for name in BINARIES {
        assert!(!manifest.matches(name, payload(name).unwrap()).unwrap());
    }
    let (doc, sig) = one_longer(&guard);
    let manifest = GuardManifest::verify(&doc[..], sig.as_bytes(), &trusted, VERSION, ARCH).unwrap();
    assert!(!manifest.matches(payload(GUARD_BINARY).unwrap()).unwrap());
}

#[test]
fn metadata_reads_stop_at_the_limit_and_packaging_refuses_invalid_inputs() {
    for limit in [MAX_SIGNATURE, MAX_MANIFEST] {
        let mut input = io::repeat(1).take(limit * 2);
        assert!(bounded(&mut input, limit).is_err());
        assert_eq!(input.limit(), limit - 1);
    }
    for bad in ["1.2", "1.2.3-", "1.2.3-a/b", "1.2.3+build.3"] {
        assert!(generate(bad, ARCH, payload).is_err(), "{bad}");
        assert!(
            generate_guard(bad, ARCH, || payload(GUARD_BINARY)).is_err(),
            "{bad}"
        );
    }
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
    for other in ["9.9.9", "1.2.3-build.4"] {
        assert!(GuardManifest::verify(doc.as_slice(), sig.as_bytes(), &trusted, other, ARCH).is_err());
    }
    assert!(GuardManifest::verify(doc.as_slice(), sig.as_bytes(), &trusted, VERSION, "x86_64").is_err());
    let wrong_comment = sign(&keys, &doc, &format!("picket-edge-manifest {VERSION} {ARCH}"));
    assert!(
        GuardManifest::verify(doc.as_slice(), wrong_comment.as_bytes(), &trusted, VERSION, ARCH).is_err()
    );
    assert!(generate_guard(VERSION, "arm64", || Ok(io::Cursor::new(binary))).is_err());
}
