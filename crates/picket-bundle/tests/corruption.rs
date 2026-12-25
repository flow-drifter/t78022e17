//! Integrity (build-and-test.md §5 "Bundles", "Verdict caches"; bundles.md §4–§6): checksum
//! mismatches after a delta mean "need base"; a corrupted page is a failed, unchecked cold lookup
//! naming the file to refetch; a cold part that isn't loaded fails open; corrupted blobs are
//! refused when loading.

use std::sync::Arc;

use crate::common::*;
use picket_bundle::ColdCheck;
use picket_bundle::checksum::SetChecksum;
use picket_bundle::compile::load_bundle;
use picket_bundle::head::{Head, Manifest, PartKind};
use picket_bundle::matcher::Cold;
use picket_bundle::page::{MemPages, PAGE_SIZE, PageError, PageReader};
use picket_bundle::patterns::DEFAULT_BUDGET;
use picket_bundle::reader::LoadError;
use picket_bundle::value::Value;
use picket_bundle::writer::{DeltaTarget, KeyChange, key_delta};
use picket_rules::matcher::BundlePurpose;

fn rules(v: &[&str]) -> Vec<picket_rules::Rule> {
    parse_rules(&v.iter().map(ToString::to_string).collect::<Vec<_>>())
}

#[test]
fn delta_checksum_mismatch_needs_base() {
    let l = compile_and_load(
        BundlePurpose::Block,
        &rules(&["||a.example^", "||b.example^"]),
        0,
        Tiering::AllHot,
    );
    let shard = &l.bundle.hot_shards()[0];
    let (h, r) = (shard.head.clone(), shard.rich_arc().clone());
    let s = &l.built.head.shards[0];
    let good = key_delta(
        &DeltaTarget {
            bundle: "test-bundle",
            base: &s.base,
            seq: 1,
            prev: s.checksum,
            created_at: "t",
        },
        PartKind::Hot,
        s.shard,
        &[KeyChange {
            key: b"example.c".to_vec(),
            old: None,
            new: Some(Value(3)),
        }],
    )
    .unwrap();
    let applied = shard.apply_delta(&good.blob.bytes, h.clone(), r.clone()).unwrap();
    assert_eq!(applied.checksum(), good.header.new_checksum);
    // The edge's state diverged from core's: core thinks `a` has another value.
    let bad = key_delta(
        &DeltaTarget {
            bundle: "test-bundle",
            base: &s.base,
            seq: 1,
            prev: s.checksum,
            created_at: "t",
        },
        PartKind::Hot,
        s.shard,
        &[KeyChange {
            key: b"example.a".to_vec(),
            old: Some(Value(1)),
            new: None,
        }],
    )
    .unwrap();
    assert!(matches!(
        shard.apply_delta(&bad.blob.bytes, h.clone(), r.clone()),
        Err(LoadError::NeedBase(_))
    ));
    // A gap in the chain (prev checksum isn't ours) and a replayed delta.
    let gap = key_delta(
        &DeltaTarget {
            bundle: "test-bundle",
            base: &s.base,
            seq: 2,
            prev: SetChecksum(7),
            created_at: "t",
        },
        PartKind::Hot,
        s.shard,
        &[KeyChange {
            key: b"example.d".to_vec(),
            old: None,
            new: Some(Value(1)),
        }],
    )
    .unwrap();
    assert!(matches!(
        applied.apply_delta(&gap.blob.bytes, h.clone(), r.clone()),
        Err(LoadError::NeedBase(_))
    ));
    assert!(matches!(
        applied.apply_delta(&good.blob.bytes, h.clone(), r.clone()),
        Err(LoadError::NeedBase(_))
    ));
    // A delta for another base.
    let other = key_delta(
        &DeltaTarget {
            bundle: "test-bundle",
            base: &"0".repeat(64),
            seq: 1,
            prev: s.checksum,
            created_at: "t",
        },
        PartKind::Hot,
        s.shard,
        &[],
    )
    .unwrap();
    assert!(matches!(
        shard.apply_delta(&other.blob.bytes, h.clone(), r.clone()),
        Err(LoadError::NeedBase(_))
    ));
}

/// A drive that answers every read with an I/O error.
struct FailingDrive;

impl PageReader for FailingDrive {
    fn read_page(&self, _file: &str, _page: u64, _buf: &mut [u8; PAGE_SIZE]) -> std::io::Result<()> {
        Err(std::io::Error::other("input/output error"))
    }
}

/// #2337: a filter that passes a public suffix doesn't leave every name below it unchecked. The
/// suffixes are on the list here, so the filter passes them for certain, as it does others by chance.
#[test]
fn a_filter_that_passes_a_public_suffix_leaves_the_names_below_it_checked() {
    let lines = ["||com^", "||co.uk^", "||lan^", "||listed.org^", "||fastly.net^"];
    let l = compile_and_load(BundlePurpose::Block, &rules(&lines), 0, Tiering::AllCold);
    for (name, unchecked) in [
        ("www.shop.com", false),
        ("shop.co.uk", false),
        ("printer.lan", false),
        ("com", false),
        ("listed.org", true),
        ("www.listed.org", true),
        // Below a public suffix that is longer than the listed name.
        ("x.global.ssl.fastly.net", true),
    ] {
        let d = bundle_decision(&l.bundle, &FailingDrive, &Query::name(name));
        assert_eq!(
            matches!(d.cold, ColdCheck::Unchecked { .. }),
            unchecked,
            "{name}: {d:?}"
        );
        // With the drive the list decides.
        let d = compiled_decision(&l, &Query::name(name));
        assert_eq!(d.outcome, picket_rules::matcher::Outcome::Block, "{name}");
    }
}

#[test]
fn corrupted_page_is_unchecked_and_refetched() {
    let l = compile_and_load(
        BundlePurpose::Block,
        &rules(&["||cold.example^", "||hot.example^$important"]),
        0,
        Tiering::AllCold,
    );
    assert!(!l.built.head.cold_shards.is_empty());
    let q = Query::name("x.cold.example");
    assert_eq!(compiled_decision(&l, &q).cold, ColdCheck::Matched);
    // Flip a byte in every record page.
    let mut bad = MemPages::default();
    let mut file_id = String::new();
    for (id, bytes) in &l.pages.files {
        let mut b = bytes.clone();
        for p in (PAGE_SIZE..b.len()).step_by(PAGE_SIZE) {
            b[p + 3] ^= 0x40;
        }
        bad.files.insert(id.clone(), b);
        file_id = id.clone();
    }
    let d = bundle_decision(&l.bundle, &bad, &q);
    assert_eq!(d.outcome, picket_rules::matcher::Outcome::None, "fails open");
    assert_eq!(
        d.cold,
        ColdCheck::Unchecked {
            refetch: vec![file_id.clone()]
        }
    );
    // A file that is gone is unchecked and fetched again (#120): nothing else brings it back
    // under the same head.
    let d = bundle_decision(&l.bundle, &MemPages::default(), &q);
    assert_eq!(d.outcome, picket_rules::matcher::Outcome::None, "fails open");
    assert_eq!(
        d.cold,
        ColdCheck::Unchecked {
            refetch: vec![file_id.clone()]
        }
    );
    // A read error is unchecked without a refetch: the same read may work later, and
    // fetching the file again wouldn't help.
    let d = bundle_decision(&l.bundle, &FailingDrive, &q);
    assert_eq!(d.outcome, picket_rules::matcher::Outcome::None, "fails open");
    assert_eq!(d.cold, ColdCheck::Unchecked { refetch: vec![] });
    // The hot part still decides without the cold stage.
    let d = bundle_decision(&l.bundle, &bad, &Query::name("hot.example"));
    assert_eq!(d.cold, ColdCheck::NotApplicable);
    assert_eq!(d.outcome, picket_rules::matcher::Outcome::Block);
    // A cold part that isn't loaded (no SSD): every query reaching the cold stage is unchecked.
    let b = l.bundle.with_cold(Cold::NotLoaded);
    assert!(b.cold_not_loaded());
    let d = bundle_decision(&b, &l.pages, &q);
    assert_eq!(d.cold, ColdCheck::Unchecked { refetch: vec![] });
    let nl = load_bundle(&l.built.head_blob.bytes, &l.built.blobs, None, DEFAULT_BUDGET).unwrap();
    assert!(nl.cold_not_loaded());
}

/// Review round 1, B7 (c): a run of a shard's chain applies with one overlay rebuild, giving what
/// applying each delta in turn gives, and a bad delta in the middle still means "need base".
#[test]
fn a_chain_applies_at_once() {
    let l = compile_and_load(
        BundlePurpose::Block,
        &rules(&["||a.example^", "||b.example^"]),
        0,
        Tiering::AllHot,
    );
    let shard = &l.bundle.hot_shards()[0];
    let (h, r) = (shard.head.clone(), shard.rich_arc().clone());
    let s = &l.built.head.shards[0];
    let mut cs = s.checksum;
    let mut chain = Vec::new();
    let steps: [(&[u8], Option<Value>, Option<Value>); 3] = [
        (b"example.c", None, Some(Value(3))),
        (b"example.a", Some(Value(3)), None),
        (b"example.c", Some(Value(3)), Some(Value(1))),
    ];
    for (i, (k, old, new)) in steps.iter().enumerate() {
        let d = key_delta(
            &DeltaTarget {
                bundle: "test-bundle",
                base: &s.base,
                seq: i as u64 + 1,
                prev: cs,
                created_at: "t",
            },
            PartKind::Hot,
            s.shard,
            &[KeyChange {
                key: k.to_vec(),
                old: *old,
                new: *new,
            }],
        )
        .unwrap();
        cs = d.header.new_checksum;
        chain.push(d.blob.bytes);
    }
    let refs: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
    let at_once = shard.apply_deltas(&refs, h.clone(), r.clone()).unwrap();
    let mut one_by_one = (**shard).clone();
    for d in &refs {
        one_by_one = one_by_one.apply_delta(d, h.clone(), r.clone()).unwrap();
    }
    assert_eq!(at_once.checksum(), cs);
    assert_eq!(at_once.checksum(), one_by_one.checksum());
    assert_eq!(at_once.seq(), 3);
    for k in [&b"example.a"[..], b"example.b", b"example.c"] {
        let h = picket_bundle::hash::KeyHash::of(l.built.head.hash_seed, k);
        assert_eq!(
            at_once.get(k, h),
            one_by_one.get(k, h),
            "{}",
            String::from_utf8_lossy(k)
        );
    }
    // The middle delta out of place (applied twice): the chain is refused.
    let broken: Vec<&[u8]> = vec![refs[0], refs[1], refs[1], refs[2]];
    assert!(matches!(
        shard.apply_deltas(&broken, h.clone(), r.clone()),
        Err(LoadError::NeedBase(_))
    ));
}

/// Review round 1, B11: a corrupt cold page hit while applying a cold delta keeps its meaning (a
/// page error the edge answers by deleting and refetching the page file, bundles.md §4 "Reading"),
/// rather than becoming a generic mismatch.
#[test]
fn corrupted_page_while_applying_a_cold_delta_is_a_refetch() {
    let l = compile_and_load(
        BundlePurpose::Block,
        &rules(&["||cold.example^", "||other.example^"]),
        0,
        Tiering::AllCold,
    );
    let Cold::Loaded(part) = l.bundle.cold() else {
        panic!("cold part")
    };
    let shard = &part.shards()[0];
    let cref = &l.built.head.cold_shards[0];
    let d = key_delta(
        &DeltaTarget {
            bundle: &l.built.head.bundle,
            base: &cref.base,
            seq: 1,
            prev: cref.checksum,
            created_at: CREATED,
        },
        PartKind::Cold,
        cref.shard,
        &[
            // An upsert of a key the base holds reads its page (for the checksum) ...
            KeyChange {
                key: b"example.cold".to_vec(),
                old: Some(Value::flags_only(
                    picket_rules::Flags::B_EXACT | picket_rules::Flags::B_SUBS,
                )),
                new: Some(Value::flags_only(picket_rules::Flags::B_EXACT)),
            },
            // ... and so does a delete.
            KeyChange {
                key: b"example.other".to_vec(),
                old: Some(Value::flags_only(
                    picket_rules::Flags::B_EXACT | picket_rules::Flags::B_SUBS,
                )),
                new: None,
            },
        ],
    )
    .unwrap();
    let mut bad = MemPages::default();
    for (id, bytes) in &l.pages.files {
        let mut b = bytes.clone();
        for p in (PAGE_SIZE..b.len()).step_by(PAGE_SIZE) {
            b[p + 3] ^= 0x40;
        }
        bad.files.insert(id.clone(), b);
    }
    for r in [
        shard.apply_upserts(&d.blob.bytes, "h2".into(), &bad).map(|_| ()),
        shard.apply_delta(&d.blob.bytes, &bad).map(|_| ()),
    ] {
        match r {
            Err(LoadError::Page(e)) => assert!(e.needs_refetch(), "{e:?}"),
            other => panic!("expected a page error to refetch: {other:?}"),
        }
    }
    // A file that is gone asks for a refetch too (#120); a read error doesn't.
    match shard.apply_delta(&d.blob.bytes, &MemPages::default()) {
        Err(LoadError::Page(e)) => assert!(e.needs_refetch(), "{e:?}"),
        other => panic!("expected a missing file: {other:?}"),
    }
    match shard.apply_delta(&d.blob.bytes, &FailingDrive) {
        Err(LoadError::Page(e)) => assert!(!e.needs_refetch(), "{e:?}"),
        other => panic!("expected a read error: {other:?}"),
    }
    assert!(PageError::from_read(&std::io::ErrorKind::PermissionDenied.into()).needs_refetch());
    assert!(!PageError::from_read(&std::io::ErrorKind::ResourceBusy.into()).needs_refetch());
    // With the good page file the delta applies.
    let done = shard.apply_delta(&d.blob.bytes, &l.pages).unwrap();
    assert_eq!(done.checksum(), d.header.new_checksum);
}

#[test]
fn corrupted_blobs_are_refused() {
    let l = compile_and_load(
        BundlePurpose::Block,
        &rules(&[
            "||a.example^",
            "||ads*.example^",
            "||1.2.3.4^",
            "||b.example^$dnstype=A",
        ]),
        0,
        Tiering::AllHot,
    );
    let head = &l.built.head;
    let corrupt = |id: &str| {
        let mut store = l.built.blobs.clone();
        let b = store.get_mut(id).unwrap();
        let n = b.len();
        b[n / 2] ^= 0x01;
        load_bundle(&l.built.head_blob.bytes, &store, None, DEFAULT_BUDGET).map(|_| ())
    };
    let m = Manifest::from_bytes(&l.built.blobs[&head.shards[0].base]).unwrap();
    for id in [
        head.shards[0].base.clone(),
        m.file("domains.names").unwrap().blake3.clone(),
        m.file("domains.bf8").unwrap().blake3.clone(),
        head.ip_shards[0].base.clone(),
        head.segment("patterns.bin").unwrap().to_string(),
        head.segment("rich.json").unwrap().to_string(),
    ] {
        assert!(corrupt(&id).is_err(), "{id}");
    }
    // A head whose checksum disagrees with its chain is refused (need base).
    let mut h: Head = head.clone();
    h.shards[0].checksum = SetChecksum(1);
    let r = load_bundle(&h.to_bytes(), &l.built.blobs, None, DEFAULT_BUDGET);
    assert!(matches!(r, Err(LoadError::NeedBase(_))));
    let _ = Arc::new(());
}

/// `patterns.bin` is read an entry at a time and hashed on the way: whatever is wrong with the
/// file, nothing is returned and the allowance gets back all it was charged.
#[test]
fn patterns_are_streamed_and_checked_before_they_are_used() {
    use picket_bundle::alloc::{Allowance, patterns_cost};
    use picket_bundle::head::HeadError;
    use picket_bundle::patterns::PatternsError;
    use picket_bundle::reader::PatternsPart;

    /// Gives one byte at a time, then fails with `error` or ends.
    struct Trickle<'a>(&'a [u8], bool);
    impl std::io::Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            match (self.0.split_first(), buf.first_mut()) {
                (Some((b, rest)), Some(out)) => {
                    *out = *b;
                    self.0 = rest;
                    Ok(1)
                }
                _ if self.1 => Err(std::io::Error::other("the drive went away")),
                _ => Ok(0),
            }
        }
    }

    let l = compile_and_load(
        BundlePurpose::Block,
        // A sparse DFA, a lazy one, a text rule, and one with a condition.
        &rules(&[
            "/^ads[0-9]+\\.example$/",
            "||ads*.example^",
            "/(?:a|b)*a(?:a|b){12}/",
            "||trk*.example^$dnstype=A",
        ]),
        0,
        Tiering::AllHot,
    );
    let id = l.built.head.segment("patterns.bin").unwrap();
    let good = &l.built.blobs[id];
    let rich = l.bundle.patterns().rich.clone();
    let load = |input: Trickle<'_>, len: usize, a: &Allowance| {
        PatternsPart::load_streamed("h".into(), id, input, len, DEFAULT_BUDGET, rich.clone(), a)
    };

    // Within what the head's hint allows, and charged for what it holds.
    let cost = patterns_cost(good, DEFAULT_BUDGET).unwrap();
    let a = Allowance::new(cost.ram + cost.scratch);
    let part = load(Trickle(good, false), good.len(), &a).unwrap();
    assert_eq!(part.patterns.len(), 4);
    assert_eq!(a.used(), cost.ram);
    assert!(
        a.peak() < cost.ram + good.len() as u64,
        "the whole file is never charged: {} of {} + {}",
        a.peak(),
        cost.ram,
        good.len()
    );

    let refused = |input: Trickle<'_>, len: usize, limit: u64| {
        let a = Allowance::new(limit);
        let e = load(input, len, &a).unwrap_err();
        assert_eq!(a.used(), 0, "{e}");
        e
    };
    // Whatever is wrong with its contents, it isn't the file the head names: cut short, longer than
    // its entries, an entry claiming more than the file holds (nothing is allocated for it), or
    // one that still parses (the first byte of a source).
    let wrong = |bytes: &[u8], limit: u64| {
        let e = refused(Trickle(bytes, false), bytes.len(), limit);
        assert!(matches!(e, LoadError::Head(HeadError::Blake3 { .. })), "{e}");
    };
    for cut in 0..good.len() {
        wrong(&good[..cut], u64::MAX);
    }
    let edited = |edit: fn(&mut Vec<u8>)| {
        let mut b = good.clone();
        edit(&mut b);
        b
    };
    wrong(&edited(|b| b.push(0)), u64::MAX);
    let room = cost.ram + cost.scratch;
    wrong(
        &edited(|b| b[16..20].copy_from_slice(&u32::MAX.to_le_bytes())),
        room,
    );
    wrong(&edited(|b| b[34] = b'!'), room);
    // It can't be read: not said to be the wrong file, which would delete a good copy.
    for error in [false, true] {
        let e = refused(Trickle(&good[..good.len() / 2], error), good.len(), u64::MAX);
        assert!(matches!(e, LoadError::Patterns(PatternsError::Read(_))), "{e}");
    }
    // The file the head names, but not a valid one.
    let long = edited(|b| b.push(0));
    let long_id = picket_bundle::bytes::object_id(&long);
    let a = Allowance::unlimited();
    let e = PatternsPart::load_streamed(
        "h".into(),
        &long_id,
        &long[..],
        long.len(),
        DEFAULT_BUDGET,
        rich.clone(),
        &a,
    )
    .unwrap_err();
    assert!(
        matches!(e, LoadError::Patterns(PatternsError::Entry(4, _))),
        "{e}"
    );
    assert_eq!(a.used(), 0);
    // Past the allowance: refused while it is built.
    for limit in [0, 1000, cost.ram - 1] {
        let e = refused(Trickle(good, false), good.len(), limit);
        assert!(matches!(e, LoadError::Allowance(_)), "{limit}: {e}");
    }
}

#[test]
fn verdict_set_page_failing_its_checks_is_a_refetch() {
    use picket_bundle::hash::verdict_hash_seed;
    use picket_bundle::verdict::{VerdictHead, VerdictKind, VerdictRecord, load_verdict_set, write_base};
    let seed = verdict_hash_seed("p", "0123456789abcdef");
    let rec = VerdictRecord {
        verdict: VerdictKind::Block,
        obtained_at: picket_api::time::Timestamp::from_second(1_763_686_921).unwrap(),
        score: None,
        reason: Some("x".into()),
    };
    let base = write_base("p", "0123456789abcdef", &[("a.example".to_string(), rec)]).unwrap();
    let head = VerdictHead {
        provider: "p".into(),
        format: picket_bundle::FORMAT,
        generation: "0123456789abcdef".into(),
        hash_seed: seed,
        base: base.blob.id.clone(),
        manifest: base.manifest(),
        deltas: vec![],
        seq: 0,
        checksum: base.checksum,
        issued_at: String::new(),
    };
    let mut bytes = base.blob.bytes.clone();
    let pages = MemPages {
        files: [(base.blob.id.clone(), bytes.clone())].into_iter().collect(),
    };
    let set = load_verdict_set(
        &head.to_blob().bytes,
        &|id| (id == base.index.id).then(|| base.index.bytes.clone()),
        &pages,
    )
    .unwrap();
    assert!(set.lookup("a.example", &pages).unwrap().is_some());
    bytes[PAGE_SIZE + 20] ^= 1;
    let bad = MemPages {
        files: [(base.blob.id.clone(), bytes)].into_iter().collect(),
    };
    let e = set.lookup("a.example", &bad).unwrap_err();
    assert!(e.needs_refetch(), "{e}");
}

#[test]
fn invalid_directory_is_reported_against_the_index() {
    use picket_bundle::head::COLD_IDX;
    use picket_bundle::writer::Blob;

    let loaded = compile_and_load(
        BundlePurpose::Block,
        &rules(&["||a.example^"]),
        0,
        Tiering::AllCold,
    );
    let mut head = loaded.built.head;
    let mut store = loaded.built.blobs;
    let shard = &mut head.cold_shards[0];
    let mut manifest = Manifest::from_bytes(&store[&shard.base]).unwrap();

    // A verified empty directory cannot describe this nonempty cold base. The original page
    // file and header are intact, so replacing them would not repair the index.
    let empty = Blob::new(Vec::new());
    let index = manifest.files.get_mut(COLD_IDX).unwrap();
    index.size = empty.size();
    index.blake3 = empty.id.clone();
    store.insert(empty.id, empty.bytes);
    let (bytes, id) = manifest.to_blob();
    shard.base = id.clone();
    store.insert(id, bytes);

    let result = load_bundle(&head.to_bytes(), &store, Some(&loaded.pages), DEFAULT_BUDGET);
    assert!(matches!(result, Err(LoadError::Mismatch(reason)) if reason.contains(COLD_IDX)));
}
