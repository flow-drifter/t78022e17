use super::*;
use crate::testkit::{self, Git, answer as framed, entry, pack, plain as files};

/// What git 2.x answers to [`request`] for seven commits of which six are asked for, with deltas.
const ANSWER: &[u8] = include_bytes!("answer.bin");
const HEAD: &str = "246ee74afd4c67eaf661998ff9462ecc0382b8c8";
/// The answer for the newest `lists/deep/a.txt` alone.
const FILE: &[u8] = include_bytes!("file.bin");
const A_TXT: &str = "78c0b4c1049d93a5fa1a64407c63d4f00d114568";

fn oid(hex: &str) -> Oid {
    Oid::parse(hex).unwrap()
}

fn all(asked: Option<&str>) -> Asked {
    Asked {
        last: asked.map(oid),
        since: None,
        most: 20,
        first: true,
    }
}

fn day(n: i64) -> Timestamp {
    Timestamp::from_second(1_700_000_000 + n * 86_400).unwrap()
}

fn snapshot(git: &Git, head: &str, depth: u32) -> Snapshot {
    Snapshot::read(&git.fetch(&request(head, Some(depth))), oid(head)).unwrap()
}

/// The error, without the value, which has no `Debug`.
fn error<T>(r: Result<T, PackError>) -> String {
    r.err().expect("an error").to_string()
}

#[test]
fn what_git_answers() {
    let s = Snapshot::read(ANSWER, oid(HEAD)).unwrap();
    let all_files = s.files(None, |_| true).unwrap().unwrap();
    assert_eq!(all_files.len(), 61, "the symlink isn't a file");
    assert_eq!(all_files["lists/deep/a.txt"], oid(A_TXT));
    let lists = s.files(Some("lists"), |_| true).unwrap().unwrap();
    assert_eq!(lists.keys().collect::<Vec<_>>(), ["deep/a.txt"]);
    assert!(s.files(Some("lists"), |_| false).unwrap().unwrap().is_empty());
    assert!(s.files(Some("lists/no"), |_| true).unwrap().is_none());

    // The first commit, in which the file changed too, isn't there.
    let changes = s.changes("lists/deep/a.txt", &all(None)).unwrap();
    assert_eq!(changes.times, [day(5), day(3)]);
    assert_eq!(changes.cut, Some(day(2)));
    let newest = Asked { most: 1, ..all(None) };
    let changes = s.changes("lists/deep/a.txt", &newest).unwrap();
    assert_eq!((changes.times.as_slice(), changes.cut), (&[day(5)][..], None));

    let mut text = Vec::new();
    blob(FILE, oid(A_TXT), |part| {
        text.extend_from_slice(part);
        Ok(())
    })
    .unwrap();
    assert_eq!(text, b"||n5.example^\n");
}

/// Every answer that ends early or has a byte changed is refused, or read as what it was.
#[test]
fn a_damaged_answer_is_never_read_as_another() {
    let want = Snapshot::read(ANSWER, oid(HEAD)).unwrap();
    let want = want.files(None, |_| true).unwrap();
    for n in 0..ANSWER.len() - 4 {
        assert!(Snapshot::read(&ANSWER[..n], oid(HEAD)).is_err(), "{n}");
        let mut damaged = ANSWER.to_vec();
        damaged[n] ^= 1 << (n % 8);
        if let Ok(s) = Snapshot::read(&damaged, oid(HEAD)) {
            assert_eq!(s.files(None, |_| true).unwrap(), want, "{n}");
        }
    }
    for n in 0..FILE.len() - 4 {
        assert!(blob(&FILE[..n], oid(A_TXT), |_| Ok(())).is_err(), "{n}");
    }
    assert!(error(blob(FILE, oid(HEAD), |_| Ok(()))).contains("another file"));
}

#[test]
fn what_a_server_says_in_the_place_of_a_pack() {
    let read = |a: &[u8]| error(Snapshot::read(a, oid(HEAD)));
    let err = testkit::pkt("ERR upload-pack: not our ref 12\n");
    assert_eq!(
        read(err.as_bytes()),
        "git refused it: upload-pack: not our ref 12"
    );
    let late = [testkit::pkt("packfile\n"), testkit::pkt("\x03out of memory")].concat();
    assert_eq!(read(late.as_bytes()), "git refused it: out of memory");
    for (answer, why) in [
        (&b""[..], "cut short"),
        (b"0000", "no pack"),
        (b"<!DOCTYPE html>", "bad length"),
        (b"000dpackfile\n0000", "cut short"),
        (b"000dpackfile\n0006\x04x", "unknown channel"),
        (b"000dpackfile\n0011\x01PACK\0\0\0\x03\0\0\0\x000000", "version 2"),
    ] {
        let e = read(answer);
        assert!(e.contains(why), "{e}");
    }
}

/// What the format allows and nobody sends, up to a small answer that would unpack to any size.
#[test]
fn hostile_packs() {
    let read =
        |entries: &[Vec<u8>], count| error(Snapshot::read(&framed(&[], &pack(entries, count)), oid(HEAD)));
    let tree = entry(2, b"");
    assert!(read(&[], u32::MAX).contains("300,000"));
    assert!(read(std::slice::from_ref(&tree), 2).contains("git's answer can't be read"));
    assert!(
        read(std::slice::from_ref(&tree), 1).contains("an object is missing"),
        "no commit"
    );
    assert!(read(&[entry(3, b"x")], 1).contains("has files"));
    assert!(read(&[entry(7, b"x")], 1).contains("kind"));
    // An object that says it has 2^40 bytes, and one that has more than it says.
    let huge = [0xa0, 0x80, 0x80, 0x80, 0x80, 0x10];
    assert!(read(&[huge.to_vec()], 1).contains("128 MiB"));
    let mut longer = entry(2, &[0; 9]);
    longer[0] = (2 << 4) | 3;
    assert!(read(&[longer], 1).contains("size"));

    // A delta on the object before it. Its content: the base's size, its own size, then what to do.
    let base = entry(2, &[7; 100]);
    let delta = |back: usize, data: &[u8]| {
        let mut e = entry(6, data);
        e.insert(1, u8::try_from(back).unwrap());
        e
    };
    let read = |back, data: &[u8]| read(&[base.clone(), delta(back, data)], 2);
    let at = base.len();
    assert!(
        read(at, &[100, 100, 0x90, 100]).contains("an object is missing"),
        "a good one"
    );
    assert!(read(at - 1, &[100, 100, 0x90, 100]).contains("no base"));
    for bad in [
        &[99, 100, 0x90, 100][..],
        &[100, 100, 0x90, 101],
        &[100, 99, 0x90, 100],
        &[100, 101, 0x90, 100],
        &[100, 100, 0x91, 1, 100],
        &[100, 1, 0],
        &[100, 2, 2, 1],
        &[100],
        &[],
    ] {
        assert!(read(at, bad).contains("doesn't fit"), "{bad:?}");
    }
    // 2^34 bytes out of a few.
    assert!(read(at, &[100, 0x80, 0x80, 0x80, 0x80, 0x40, 0x90, 100]).contains("128 MiB"));
}

/// One folder in many places: a few small objects can name any number of paths.
#[test]
fn a_folder_that_holds_itself_many_times_over() {
    let mut entries = Vec::new();
    let mut id = testkit::blob_id("x");
    for depth in 0..8 {
        let mode = if depth == 0 { "100644" } else { "40000" };
        let mut tree = Vec::new();
        for name in 0..10 {
            tree.extend(format!("{mode} {name}\0").bytes());
            tree.extend(hex::decode(&id).unwrap());
        }
        id = Oid::of("tree", &tree).to_string();
        entries.push(entry(2, &tree));
    }
    let commit = format!("tree {id}\ncommitter C <c@example.com> 1 +0000\n\n");
    entries.push(entry(1, commit.as_bytes()));
    let head = Oid::of("commit", commit.as_bytes());
    let count = u32::try_from(entries.len()).unwrap();
    let s = Snapshot::read(&framed(&[], &pack(&entries, count)), head).unwrap();
    assert!(error(s.files(None, |_| true)).contains("200,000"));
    let one = s
        .files(None, |dir| dir.iter().all(|d| *d == "3"))
        .unwrap()
        .unwrap();
    assert_eq!(one.len(), 10, "where a pattern reaches, all of it");
}

#[test]
fn paths_that_arent_taken() {
    let mut git = Git::default();
    let mut all = files(&[("a.txt", "a"), ("d/b.txt", "b")]);
    all.insert("link".into(), ("120000", "a.txt".into()));
    all.insert("sub".into(), ("160000", String::new()));
    all.insert("run.sh".into(), ("100755", "r".into()));
    all.insert("bad\u{1}name".into(), ("100644", "c".into()));
    all.insert("x".repeat(1025), ("100644", "l".into()));
    let head = git.commit(&all, &[], 1, "");
    let s = snapshot(&git, &head, 1);
    let found = s.files(None, |_| true).unwrap().unwrap();
    assert_eq!(found.keys().collect::<Vec<_>>(), ["a.txt", "d/b.txt", "run.sh"]);

    // The longest path there may be, with its folder, and one byte more.
    let names = ["n".repeat(1018), "m".repeat(1019)];
    let all: Vec<String> = names.iter().map(|n| format!("lists/{n}")).collect();
    let head = git.commit(&files(&[(&all[0], "a"), (&all[1], "b")]), &[], 1, "");
    let found = snapshot(&git, &head, 1)
        .files(Some("lists"), |_| true)
        .unwrap()
        .unwrap();
    assert_eq!(found.keys().map(String::len).collect::<Vec<_>>(), [1018]);
}

/// The times count that changes came to the branch: along the first parent, whatever a merged branch did meanwhile, and a
/// merge that changes nothing for the file isn't one.
#[test]
fn changes_along_merges_deletions_and_rewrites() {
    let mut git = Git::default();
    let mut commit = |body: &str, parents: &[&String], day_: i64| {
        let list = if body.is_empty() {
            files(&[("other", "x")])
        } else {
            files(&[("d/l.txt", body), ("other", "x")])
        };
        let parents: Vec<String> = parents.iter().map(|p| (*p).clone()).collect();
        git.commit(&list, &parents, day(day_).as_second(), &format!("{day_}"))
    };
    let c1 = commit("one", &[], 1);
    let side = commit("two", &[&c1], 2);
    let c3 = commit("one", &[&c1], 3);
    let merged = commit("two", &[&c3, &side], 4);
    let late = commit("two", &[&merged, &side], 5);
    let gone = commit("", &[&late], 6);
    let back = commit("two", &[&gone], 7);

    let times = |head: &str, depth, asked: &Asked| {
        let c = snapshot(&git, head, depth).changes("d/l.txt", asked).unwrap();
        (c.times, c.cut)
    };
    let (two, one) = (testkit::blob_id("two"), testkit::blob_id("one"));
    assert_eq!(
        times(&back, 9, &all(None)),
        (vec![day(7), day(6), day(4), day(1)], None)
    );
    let not_first = Asked {
        first: false,
        ..all(None)
    };
    assert_eq!(times(&back, 9, &not_first).0, [day(7), day(6), day(4)]);
    // Since the content last taken: nothing if that is the head's.
    assert_eq!(times(&merged, 9, &all(Some(&one))), (vec![day(4)], None));
    assert_eq!(times(&back, 9, &all(Some(&two))), (vec![], None));
    let since = Asked {
        since: Some(day(5)),
        ..all(None)
    };
    assert_eq!(times(&back, 9, &since), (vec![day(7), day(6)], None));
    // Cut: known to be before the oldest commit read, and no more.
    assert_eq!(times(&late, 1, &all(None)), (vec![], Some(day(5))));
    // A server names the only commit as cut too.
    assert_eq!(times(&c1, 1, &all(None)), (vec![day(1)], None));
}
