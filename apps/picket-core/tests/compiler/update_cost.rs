//! What the build after a small update costs doesn't grow with the bundle. The same updates, with few
//! names and with four times as many, from one list and from many, have builds that write the same
//! and read about the same. Nor does the cost of a bundle's address rules grow with the number of lists
//! they come from.
//!
//! The feeds' segments, the key sets and the builds' work files are on [`MemFs`], which counts the
//! bytes of each file: the figures are the same in every run. Not seen here are `core.db`, the blobs of
//! the versions, and what core has in memory: a block of a feed's store is read from its file once.
//! So core starts again before the first update, which shows what a build looks up in the lists.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use picket_core::clock::ManualTime;
use picket_core::compiler::keyset::SpillLimits;
use picket_core::compiler::{BuildCx, BuildEvent, Request};
use picket_core::run::StartOptions;
use picket_core::scheduler::Priority;
use picket_core::store::fs::{Fs, MemFs, Op};
use serde_json::{Value, json};

use super::bundles::key_files;
use crate::common::bundles::{build, manual_feed, put_entity, random_name, save, save_only};
use crate::common::{self, Core};

const ROOT: &str = "/d";
const BUNDLE: &str = "cost";
const OWN: &str = "own";
/// The names of the smaller bundle: enough that the updates here stay below a quarter of its key
/// set, where a new base is due. One update of a list stays below a quarter of its store too, with
/// four times as many names in [`LISTS`] lists.
const NAMES: usize = 1_000;
const LISTS: usize = 40;
/// The files a build sorts its address rules in.
const RULE_FILES: &str = "keyset-scratch-rules";
/// A key set merges its deltas at the ninth and the seventeenth.
const UPDATES: usize = 18;
/// Fewer for the bundle of many lists, which takes longest: past the first merge.
const UPDATES_OF_MANY: usize = 10;
/// Names that go, and names that come, with each update.
const CHANGED: usize = 3;

/// Bytes a build may write more in the larger bundle: numbers of more digits, and names that
/// compress differently. A copy of its key set takes over 80 KiB.
const WRITE_ALLOWANCE: u64 = 64;
/// Bytes a build may read more in the larger bundle, of the key set and of one list's store: a block,
/// about 4 KiB in the file, for each name of the update. In the smaller bundle the names share blocks,
/// or the blocks are in memory. A pass over the key set or the store of the one list takes over 80 KiB.
/// Each of many lists has about one block, so there a lookup and a pass read the same.
const READ_ALLOWANCE: u64 = 2 * CHANGED as u64 * 4096;
/// Address rules of all lists together: more than a sorter holds, which is 64 KiB at least.
const ADDRESSES: usize = 2_000;

/// The most files a key set's names are in: a base and eight deltas, and the merged delta that the
/// next build opens.
const KEY_FILES: usize = 1 + 8 + 1;

/// What a build read and wrote.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Cost {
    /// Files and bytes, by [`kind`] of file.
    written: BTreeMap<String, (usize, u64)>,
    read: BTreeMap<String, (usize, u64)>,
    /// Walks over a whole key set, or over its deltas.
    walks: u64,
}

fn bytes(of: &BTreeMap<String, (usize, u64)>) -> u64 {
    of.values().map(|v| v.1).sum()
}

/// The files and bytes of each directory under `top`.
fn under(of: &BTreeMap<String, (usize, u64)>, top: &str) -> Vec<(usize, u64)> {
    let under = of.iter().filter(|(kind, _)| kind.starts_with(top));
    under.map(|(_, sum)| *sum).collect()
}

/// `feeds/<store>`, `bundles/<key set>`, or a temporary file's tag.
fn kind(path: &Path) -> String {
    let path = path.strip_prefix(ROOT).unwrap();
    let Ok(name) = path.strip_prefix("staging") else {
        return path.parent().unwrap().display().to_string();
    };
    // `<tag>-<process>-<number>.tmp`
    let name = name.display().to_string();
    name.rsplitn(3, '-').last().unwrap().to_owned()
}

/// The text of a list of `n` names after `updates` updates.
fn text(list: &str, n: usize, updates: usize) -> String {
    let changed = updates * CHANGED;
    assert!(changed < n);
    (changed..n)
        .map(|i| format!("||{}^\n", random_name(list, i)))
        .chain((0..changed).map(|i| format!("||{}^\n", random_name(&format!("new-{list}"), i))))
        .collect()
}

fn options(mem: &MemFs) -> StartOptions {
    StartOptions {
        release_dir: PathBuf::from("/nonexistent/picket-core/edge"),
        feed_stores: Some((Arc::new(mem.clone()), PathBuf::from(ROOT))),
        time: Some(ManualTime::starting_at("2030-06-01T12:00:00Z".parse().unwrap())),
        ..Default::default()
    }
}

async fn new_core() -> (Core, MemFs) {
    let mem = MemFs::new();
    mem.create_dir_all(Path::new(ROOT)).unwrap();
    // What is durable has this directory too.
    mem.sync_dir(Path::new("/")).unwrap();
    let (dir, init, _, _) = common::init_dir();
    common::set_settings(dir.path(), json!({"web": {"tls": "off"}}));
    let c = common::start_core_in(dir, init, options(&mem)).await;
    common::wait::park_analysis(&c).await;
    (c, mem)
}

/// A bundle of lists, and a short list of the user's own names.
struct World {
    c: Core,
    mem: MemFs,
    /// The names of each list, and how often it was updated.
    lists: BTreeMap<String, (usize, usize)>,
}

impl World {
    async fn new(names: usize, lists: usize) -> World {
        let (c, mem) = new_core().await;
        let mut w = World {
            c,
            mem,
            lists: (0..lists)
                .map(|l| (format!("list-{l:02}"), (names / lists, 0)))
                .collect(),
        };
        w.lists.insert(OWN.to_owned(), (100, 0));
        w.fill().await;
        w.restarted().await
    }

    /// Core started again: it keeps no block of a feed's store in memory, so what the updates read
    /// is read from the files.
    async fn restarted(self) -> World {
        self.c.stop.cancel();
        let dir = tempfile::tempdir().unwrap();
        common::snapshot_dir(self.c.dir.path(), dir.path());
        let mem = self.mem.crash_image();
        let c = common::start_core_in(dir, self.c.init.clone(), options(&mem)).await;
        common::wait::park_analysis(&c).await;
        // From here a few names are enough for a build to use work files.
        c.state.keys.set_spill_limits(SpillLimits {
            changed_bytes: 128,
            ops_bytes: 128,
            ..SpillLimits::default()
        });
        World { c, mem, ..self }
    }

    async fn fill(&self) {
        let _test_builds_only = self.c.state.feeds.dirty().suppress_dispatch();
        // One after the other: the ids of the rules, whose length counts, follow the order.
        for (id, (n, _)) in &self.lists {
            manual_feed(&self.c, id, json!({})).await;
            save(&self.c, id, &text(id, *n, 0)).await;
        }
        let feeds: Vec<Value> = self
            .lists
            .keys()
            .map(|id| json!({"feed": id, "tier": "auto"}))
            .collect();
        let def = json!({"id": BUNDLE, "name": BUNDLE, "feeds": feeds, "hot_max_mib": 64});
        put_entity(&self.c, "bundles", BUNDLE, def).await;
        build(&self.c, BUNDLE).await.unwrap();
        common::idle(&self.c).await;
    }

    /// Changes a few names of `list`, and gives the cost of the build that follows: the save itself
    /// reads the whole list.
    async fn update(&mut self, list: &str) -> Cost {
        let (n, updates) = self.lists.get_mut(list).unwrap();
        *updates += 1;
        let text = text(list, *n, *updates);
        save_only(&self.c, list, &text, &[BUNDLE]).await;
        self.cost_of(Request::default()).await
    }

    /// Ranks every name again, which moves none: all fit in the hot part.
    async fn rerank(&self) -> Cost {
        let request = Request {
            rerank: true,
            ..Request::default()
        };
        self.cost_of(request).await
    }

    async fn cost_of(&self, request: Request) -> Cost {
        let compiler = &self.c.state.compiler;
        let keys = self.c.state.keys.registry();
        let mut events = compiler.events();
        let walks = keys.passes();
        self.mem.take_traffic();
        compiler.request(&BuildCx::of(&self.c.state), BUNDLE, request, Priority::P0);
        let end = common::wait::next_build(&self.c, &mut events, BUNDLE).await;
        assert!(matches!(end, BuildEvent::Built { .. }), "{end:?}");
        common::idle(&self.c).await;
        let mut cost = Cost {
            walks: keys.passes() - walks,
            ..Cost::default()
        };
        for ((op, path), n) in self.mem.take_traffic() {
            let of = if op == Op::Write {
                &mut cost.written
            } else {
                &mut cost.read
            };
            let sum = of.entry(kind(&path)).or_default();
            sum.0 += 1;
            sum.1 += n;
        }
        cost
    }

    async fn bases(&self) -> BTreeSet<String> {
        let files = key_files(&self.c, BUNDLE).await;
        files
            .into_iter()
            .filter(|f| f.kind == "base")
            .map(|f| f.file)
            .collect()
    }
}

/// The costs of `count` updates.
async fn updates(w: &mut World, lists: usize, count: usize) -> Vec<Cost> {
    let base = w.bases().await;
    assert_eq!(base.len(), 1);
    let mut costs = Vec::new();
    for i in 0..count {
        // Most updates are of the user's own names, every sixth is of a list.
        let list = match i % 6 {
            3 => format!("list-{:02}", i / 6 % lists),
            _ => OWN.to_owned(),
        };
        costs.push(w.update(&list).await);
        assert_eq!(w.bases().await, base, "update {i} wrote a new base");
    }
    costs
}

/// The build after update `i` reads the store of the list that changed and few files of the key set,
/// and uses work files.
fn check_files(i: usize, cost: &Cost, lists: usize, note: &str) {
    // The first build after a start looks its names up in every list.
    let stores = if i == 0 { lists + 1 } else { 1 };
    assert_eq!(under(&cost.read, "feeds/").len(), stores, "{note}");
    let key_sets = under(&cost.read, "bundles/");
    assert!(key_sets.len() == 1 && key_sets[0].0 <= KEY_FILES, "{note}");
    assert!(cost.written.contains_key("keyset-scratch-keys"), "{note}");
}

/// The most bytes read of one list's store, and the bytes read of all other files.
fn read(cost: &Cost) -> (u64, u64) {
    let stores = under(&cost.read, "feeds/");
    let of_stores: u64 = stores.iter().map(|s| s.1).sum();
    let most = stores.iter().map(|s| s.1).max().unwrap_or(0);
    (most, bytes(&cost.read) - of_stores)
}

fn check_growth(small: &[Cost], large: &[Cost], lists: usize) {
    assert_eq!(small.len(), large.len());
    for (i, (s, l)) in small.iter().zip(large).enumerate() {
        let note = format!("update {i}, {lists} lists: {s:?}, then {l:?}");
        check_files(i, s, 1, &note);
        check_files(i, l, lists, &note);
        assert_eq!(l.walks, s.walks, "{note}");
        assert!(bytes(&l.written) <= bytes(&s.written) + WRITE_ALLOWANCE, "{note}");
        let ((s_store, s_rest), (l_store, l_rest)) = (read(s), read(l));
        assert!(l_rest <= s_rest + READ_ALLOWANCE, "{note}");
        assert!(l_store <= s_store + READ_ALLOWANCE, "{note}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_small_update_costs_the_same_in_a_larger_bundle() {
    let with_rerank = async |names| {
        let mut w = World::new(names, 1).await;
        (updates(&mut w, 1, UPDATES).await, w.rerank().await)
    };
    let many_lists = async {
        let mut w = World::new(4 * NAMES, LISTS).await;
        updates(&mut w, LISTS, UPDATES_OF_MANY).await
    };
    let ((small, small_rerank), (large, large_rerank), many) =
        tokio::join!(with_rerank(NAMES), with_rerank(4 * NAMES), many_lists);
    let merges = |c: &[Cost]| c.iter().map(|u| u.walks).collect::<Vec<_>>();
    let mut want = vec![0; UPDATES];
    (want[8], want[16]) = (1, 1);
    assert_eq!(merges(&small), want, "the deltas are walked when they are merged");
    check_growth(&small, &large, 1);
    check_growth(&small[..UPDATES_OF_MANY], &many, LISTS);

    // A re-rank reads every name. One that moves nothing doesn't copy them.
    assert!(small_rerank.walks > 0 && large_rerank.walks > 0);
    assert_eq!(large_rerank.written, small_rerank.written);
}

/// The bytes a build writes and reads to put the address rules of `lists` lists in order: the same
/// rules, spread over the lists.
async fn rules_sorted(lists: usize) -> (u64, u64) {
    let (c, mem) = new_core().await;
    c.state.keys.set_spill_limits(SpillLimits {
        sort_bytes: 1,
        ..SpillLimits::default()
    });
    let _test_builds_only = c.state.feeds.dirty().suppress_dispatch();
    let mut feeds = Vec::new();
    for l in 0..lists {
        let id = format!("list-{l:02}");
        let text: String = (l..ADDRESSES)
            .step_by(lists)
            .map(|i| format!("10.{}.{}.7\n", i / 256, i % 256))
            .collect();
        manual_feed(&c, &id, json!({"format": "plain"})).await;
        save(&c, &id, &text).await;
        feeds.push(json!({"feed": id}));
    }
    mem.take_traffic();
    let def = json!({"id": BUNDLE, "name": BUNDLE, "feeds": feeds});
    put_entity(&c, "bundles", BUNDLE, def).await;
    build(&c, BUNDLE).await.unwrap();
    let files = key_files(&c, BUNDLE).await;
    let runs = files.iter().find(|f| f.kind == "runs").unwrap();
    assert_eq!(runs.records, ADDRESSES as u64, "one run per address");
    let traffic = mem.take_traffic();
    let sum = |of: Op| {
        let files = traffic
            .iter()
            .filter(|((op, path), _)| *op == of && kind(path) == RULE_FILES);
        files.map(|(_, n)| n).sum()
    };
    (sum(Op::Write), sum(Op::Read))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn address_rules_of_many_lists_are_sorted_for_the_cost_of_one() {
    let (one, many) = tokio::join!(rules_sorted(1), rules_sorted(LISTS));
    for (written, read) in [one, many] {
        assert!(written > 0 && read > 0, "the rules are sorted in files");
    }
    // An eighth more: the addresses in a file are further apart, and compress less.
    let note = format!("{one:?} from one list, {many:?} from {LISTS}");
    assert!(many.0 <= one.0 + one.0 / 8, "written: {note}");
    assert!(many.1 <= one.1 + one.1 / 8, "read: {note}");
}
