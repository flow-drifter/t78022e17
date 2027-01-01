//! What a git server answers to a `fetch`. The first byte says what the rest is, as a random pack would fail at its
//! checksum and go no further.
#![no_main]
use libfuzzer_sys::fuzz_target;
use picket_git::pack::{Asked, MAX_ENTRIES, Oid, Snapshot, blob};
use picket_git::testkit::{answer, entry, pack};

fn read(answer: &[u8], head: Oid) {
    let Ok(snapshot) = Snapshot::read(answer, head) else {
        return;
    };
    for dir in ["", "a"] {
        let reach = |path: &[&str]| path[0] != dir;
        if let Ok(Some(files)) = snapshot.files(None, reach) {
            assert!(files.len() <= MAX_ENTRIES);
            assert!(files.keys().all(|f| picket_git::check_path(f).is_ok()));
        }
    }
    let asked = Asked {
        last: None,
        since: None,
        most: 20,
        first: true,
    };
    let _ = snapshot.changes("a/b", &asked);
}

fuzz_target!(|input: &[u8]| {
    let Some((what, data)) = input.split_first() else {
        return;
    };
    let none = Oid::parse(&"0".repeat(40)).unwrap();
    match what % 4 {
        0 => read(data, none),
        // The entries of a pack.
        1 => read(&answer(&[], &pack(&[data.to_vec()], u32::from(what / 4))), none),
        2 => {
            let of_blob = answer(&[], &pack(&[data.to_vec()], 1));
            let _ = blob(&of_blob[..], none, |_| Ok(()));
        }
        // A commit's text after the folder's id, and a folder.
        _ => {
            let at = data.iter().position(|b| *b == 0xff).unwrap_or(data.len());
            let folder = data.get(at + 1..).unwrap_or_default();
            let tree = picket_git::testkit::id_of(2, folder);
            let mut commit = format!("tree {tree}\n").into_bytes();
            commit.extend(&data[..at]);
            let head = Oid::parse(&picket_git::testkit::id_of(1, &commit)).unwrap();
            let whole = pack(&[entry(2, folder), entry(1, &commit)], 2);
            read(&answer(&[], &whole), head);
        }
    }
});
