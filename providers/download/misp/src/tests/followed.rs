//! Feeds stay with their events, whatever the events' titles become.

use std::sync::{Arc, Mutex};

use picket_provider_sdk::download::NewFiles;

use super::*;

const A: &str = "aaaaaaaa-9f80-4e2f-9f2a-1c0d2b3a4f01";
const B: &str = "bbbbbbbb-9f80-4e2f-9f2a-1c0d2b3a4f01";
const C: &str = "cccccccc-9f80-4e2f-9f2a-1c0d2b3a4f01";

/// `(uuid, title, published)`, the lowest id first.
type Events = Vec<(&'static str, String, bool)>;

/// A MISP server whose events change, and a host that keeps what Core keeps: a feed for each listed
/// file that `select` matches and `exclude` doesn't hold, which stays once its file isn't listed.
struct Host {
    srv: TestServer,
    dir: Staging,
    cfg: Value,
    events: Arc<Mutex<Events>>,
    select: Vec<&'static str>,
    exclude: Vec<String>,
    /// The most feeds.
    cap: usize,
    feeds: BTreeMap<String, Option<LastRun>>,
    state: Option<Value>,
    listing: Vec<String>,
}

impl Host {
    async fn new(select: &[&'static str], events: &[(&'static str, &str)]) -> Self {
        let all = Arc::new(Mutex::new(Vec::new()));
        let served = all.clone();
        let srv = TestServer::start(&[HOST], move |s: &Seen| {
            let all = served.lock().unwrap();
            let doc = match s.path.strip_prefix("/events/view/") {
                None => {
                    let index = all.iter().enumerate().map(|(id, (uuid, info, published))| {
                        json!({"id": id, "uuid": uuid, "info": info, "timestamp": 5, "published": published})
                    });
                    Value::Array(index.collect())
                }
                // The one value of each event names it.
                Some(uuid) => json!({"Event": {"uuid": uuid, "timestamp": 5, "Attribute": [
                    {"type": "hostname", "to_ids": true, "value": format!("{}.example", &uuid[..1])}
                ]}}),
            };
            Reply::ok(doc.to_string()).header("date", "Sun, 20 Dec 2026 10:00:00 GMT")
        })
        .await;
        let host = Self {
            srv,
            dir: Staging::new(),
            cfg: cfg(),
            events: all,
            select: select.to_vec(),
            exclude: vec![],
            cap: 100,
            feeds: BTreeMap::new(),
            state: None,
            listing: vec![],
        };
        host.serve(events);
        host
    }

    fn serve(&self, events: &[(&'static str, &str)]) {
        let events = events.iter().map(|(u, t)| (*u, (*t).to_owned(), true));
        *self.events.lock().unwrap() = events.collect();
    }

    /// A check of the feeds `only` names, or of all. Gives the event that each has now, `-` if it is
    /// missing.
    async fn check_of(&mut self, only: Option<&[&str]>) -> Vec<(String, String)> {
        let asked: Vec<FileCheck> = self
            .feeds
            .iter()
            .filter(|(file, _)| only.is_none_or(|o| o.contains(&file.as_str())))
            .map(|(file, last)| FileCheck {
                file: file.clone(),
                last: last.clone(),
            })
            .collect();
        let have: BTreeSet<String> = self.feeds.keys().cloned().collect();
        let most = self.cap - have.len();
        let (select, exclude) = (self.select.clone(), self.exclude.clone());
        let wanted = Arc::new(move |f: &str| {
            let selected = select.iter().any(|p| glob::matches(p, f));
            selected && !have.contains(f) && !exclude.iter().any(|x| x == f)
        });
        let new = NewFiles {
            wanted: wanted.clone(),
            most,
        };
        let pc = Module
            .check(
                &ctx(&self.srv, &self.dir).with_new_files(new),
                &self.cfg,
                self.state.as_ref(),
                &asked,
                &[],
            )
            .await
            .unwrap();
        self.state = Some(pc.state);
        let mut got = Vec::new();
        for ((file, out), FileCheck { last, .. }) in pc.files.into_iter().zip(asked) {
            let has = |last: &LastRun| last.state["uuid"].as_str().unwrap()[..1].to_owned();
            let event = match out {
                Err(CheckError::Missing) => "-".to_owned(),
                Ok(CheckOutcome::Unchanged { .. }) => has(&last.unwrap()),
                out => {
                    let (last, text) = checked(out);
                    let event = has(&last);
                    assert!(text.ends_with(&format!("\n{event}.example\n")), "{text}");
                    self.feeds.insert(file.clone(), Some(last));
                    event
                }
            };
            got.push((file, event));
        }
        self.listing = pc.listing.unwrap().files;
        for file in self.listing.iter().filter(|f| wanted(f)).take(most) {
            self.feeds.insert(file.clone(), None);
        }
        got
    }

    /// As Core does, so that a pattern doesn't add it again.
    fn delete(&mut self, feed: &str) {
        self.feeds.remove(feed).unwrap();
        self.exclude.push(feed.to_owned());
    }

    async fn check(&mut self) -> Vec<(String, String)> {
        self.check_of(None).await
    }

    /// The first two checks: one adds the feeds, the next reads them.
    async fn follow(&mut self) -> Vec<(String, String)> {
        self.check().await;
        self.check().await
    }
}

/// What a check gives: `"title": event`.
macro_rules! have {
    ($($file:expr => $event:expr),* $(,)?) => {
        vec![$(($file.to_string(), $event.to_string())),*]
    };
}

fn suffixed(title: &str, uuid: &str) -> String {
    format!("{title} [{uuid}]")
}

#[tokio::test]
async fn a_feed_stays_with_its_renamed_event() {
    let mut h = Host::new(&["*"], &[(A, "one"), (B, "two")]).await;
    let both = have!["one" => "a", "two" => "b"];
    assert_eq!(h.follow().await, both);
    for titles in [
        ["new", "two"],
        ["newer", "two"],
        ["one", "two"],
        // To a title that another event has, before or after it.
        ["two", "two"],
        ["one", "one"],
        ["two", "one"],
        ["", ""],
    ] {
        h.serve(&[(A, titles[0]), (B, titles[1])]);
        assert_eq!(h.check().await, both, "{titles:?}");
        assert_eq!(h.listing, ["one", "two"], "{titles:?}: no second feed");
    }
    // A new event gets a name of its own, and a feed.
    h.serve(&[(A, "two"), (B, "three"), (C, "one")]);
    assert_eq!(h.check().await, both);
    let c = suffixed("one", C);
    assert_eq!(h.listing, ["one", &c, "two"]);
    assert_eq!(h.check().await, have!["one" => "a", c => "c", "two" => "b"]);
}

#[tokio::test]
async fn a_shared_title_isnt_passed_on_to_a_feed() {
    let (b, c) = (suffixed("test", B), suffixed("test", C));
    let all = [(A, "test"), (B, "test"), (C, "test")];
    for gone in [false, true] {
        let now = if gone {
            vec![(B, "test"), (C, "test")]
        } else {
            vec![(A, "new"), (B, "test"), (C, "test")]
        };
        let a = if gone { "-" } else { "a" };

        // Feeds for all of them.
        let mut h = Host::new(&["*"], &all).await;
        assert_eq!(h.follow().await, have!["test" => "a", b => "b", c => "c"]);
        h.serve(&now);
        assert_eq!(h.check().await, have!["test" => a, b => "b", c => "c"]);
        assert_eq!(h.feeds.len(), 3);

        // For the first alone: no other event gets its name.
        let mut h = Host::new(&["test"], &all).await;
        assert_eq!(h.follow().await, have!["test" => "a"]);
        h.serve(&now);
        assert_eq!(h.check().await, have!["test" => a]);
        let listed: &[&String] = if gone {
            &[&b, &c]
        } else {
            &[&"test".to_owned(), &b, &c]
        };
        assert_eq!(h.listing.iter().collect::<Vec<_>>(), listed);

        // For the second alone: it keeps its name, and the title goes to the third.
        let mut h = Host::new(&[], &all).await;
        h.feeds.insert(b.clone(), None);
        assert_eq!(h.check().await, have![b => "b"]);
        h.serve(&now);
        assert_eq!(h.check().await, have![b => "b"]);
        assert!(h.listing.contains(&"test".to_owned()) && h.listing.contains(&b));
        assert!(!h.listing.contains(&c));
    }
}

#[tokio::test]
async fn a_pattern_selects_by_the_name_a_feed_knows() {
    let mut h = Host::new(&["phish*"], &[(A, "phish 1"), (B, "scan 1")]).await;
    let a = have!["phish 1" => "a"];
    assert_eq!(h.follow().await, a);
    // Its new title doesn't fit the pattern.
    h.serve(&[(A, "scan 2"), (B, "scan 1")]);
    assert_eq!(h.check().await, a);
    // That of an event without a feed does now.
    h.serve(&[(A, "scan 2"), (B, "phish 2")]);
    assert_eq!(h.check().await, a);
    let both = have!["phish 1" => "a", "phish 2" => "b"];
    assert_eq!(h.check().await, both);
    // One that was added by its name has a title that fits the pattern now.
    let mut h = Host::new(&["phish*", "scan 1"], &[(B, "scan 1")]).await;
    assert_eq!(h.follow().await, have!["scan 1" => "b"]);
    h.serve(&[(B, "phish 2")]);
    assert_eq!(h.check().await, have!["scan 1" => "b"]);
    assert_eq!(h.feeds.len(), 1);
}

/// Core leaves out feeds that are disabled, busy or just checked.
#[tokio::test]
async fn a_check_of_some_feeds_keeps_the_names_of_the_others() {
    let mut h = Host::new(&["*"], &[(A, "one"), (B, "two")]).await;
    h.follow().await;
    h.serve(&[(A, "new"), (B, "two"), (C, "one")]);
    let c = suffixed("one", C);
    assert_eq!(h.check_of(Some(&["two"])).await, have!["two" => "b"]);
    assert_eq!(h.listing, ["one", &c, "two"]);
    // The feed that this added is checked alone first.
    assert_eq!(h.check_of(Some(&[&c])).await, have![c => "c"]);
    // Nor is the name given away when its event is gone.
    h.serve(&[(B, "one"), (C, "one")]);
    assert_eq!(h.check_of(Some(&[])).await, []);
    assert_eq!(h.listing, [&c, "two"]);
    assert_eq!(h.check().await, have!["one" => "-", c => "c", "two" => "b"]);
}

/// Core can also read a new feed's file for its format, and then leaves the feed out of the next check.
#[tokio::test]
async fn an_event_renamed_before_its_new_feed_was_checked() {
    let mut h = Host::new(&["*"], &[(A, "one"), (B, "two"), (C, "three")]).await;
    h.cap = 2;
    h.check().await;
    h.serve(&[(A, "new"), (B, "newer"), (C, "newest")]);
    assert_eq!(h.check_of(Some(&[])).await, []);
    assert_eq!(
        h.listing,
        ["newer", "one", "three"],
        "the third had no room for a feed"
    );
    assert_eq!(h.check().await, have!["one" => "a", "three" => "c"]);
}

/// The exclusion of a deleted feed's file is for its event.
#[tokio::test]
async fn the_event_of_a_deleted_feed_keeps_its_name() {
    let mut h = Host::new(&["*"], &[(A, "one"), (B, "two")]).await;
    h.follow().await;
    h.delete("one");
    for title in ["one", "new", "two"] {
        h.serve(&[(A, title), (B, "two")]);
        assert_eq!(h.check().await, have!["two" => "b"]);
        assert_eq!(h.listing, ["one", "two"], "{title}");
    }
}

#[tokio::test]
async fn an_unpublished_event_keeps_its_name() {
    let mut h = Host::new(&["*"], &[(A, "one"), (B, "two")]).await;
    h.cfg["published_only"] = json!(true);
    h.follow().await;
    h.serve(&[(A, "new"), (B, "one")]);
    h.events.lock().unwrap()[0].2 = false;
    assert_eq!(h.check().await, have!["one" => "-", "two" => "b"]);
    assert_eq!(h.listing, ["two"]);
    h.events.lock().unwrap()[0].2 = true;
    assert_eq!(h.check().await, have!["one" => "a", "two" => "b"]);
}

/// A release without this left the UUIDs in the states of the feeds alone, and a second feed for an
/// event that was renamed.
#[tokio::test]
async fn feeds_of_an_earlier_release() {
    let mut h = Host::new(&["*"], &[(A, "one"), (B, "two")]).await;
    h.follow().await;
    let of_a = h.feeds["one"].clone();
    h.state = Some(json!({}));
    h.serve(&[(A, "new"), (B, "two")]);
    assert_eq!(h.check().await, have!["one" => "a", "two" => "b"]);
    assert_eq!(h.feeds.len(), 2);

    h.feeds.insert("new".into(), of_a);
    h.state = Some(json!({}));
    let all = have!["new" => "a", "one" => "a", "two" => "b"];
    assert_eq!(h.check().await, all);
    assert_eq!(h.listing, ["new", "two"], "the event is listed once");
    // Either can be deleted, whatever the event's title is then.
    for deleted in ["new", "one"] {
        let (feeds, state) = (h.feeds.clone(), h.state.clone());
        h.delete(deleted);
        for title in ["new", "one", "newer"] {
            h.serve(&[(A, title), (B, "two")]);
            let left: Vec<_> = all.iter().filter(|(f, _)| f != deleted).cloned().collect();
            assert_eq!(h.check().await, left, "{title}");
        }
        (h.feeds, h.state, h.exclude) = (feeds, state, vec![]);
    }
}

/// Without a state that can be read, a file is the event that has its name now.
#[tokio::test]
async fn a_feed_without_a_usable_state_follows_the_title() {
    let mut h = Host::new(&["*"], &[(A, "one")]).await;
    h.follow().await;
    let last = h.feeds["one"].clone().unwrap();
    h.serve(&[(A, "new"), (B, "one")]);
    for uuid in [None, Some(json!(7)), Some(json!("")), Some(json!("../one"))] {
        let mut last = last.clone();
        match &uuid {
            None => last.state = Value::Null,
            Some(uuid) => last.state["uuid"] = uuid.clone(),
        }
        h.feeds = BTreeMap::from([("one".into(), Some(last))]);
        h.state = Some(json!({"followed": 7}));
        assert_eq!(h.check().await, have!["one" => "b"], "{uuid:?}");
        assert_eq!(h.listing, ["new", "one"]);
    }
}

/// Whatever the titles become and whichever feeds a check has: each event is listed once, under a name
/// that fits, and no feed gets another event.
#[tokio::test]
async fn names_stay_apart() {
    let long = "a".repeat(200);
    let titles = [
        "test".to_owned(),
        long.clone(),
        suffixed("test", A),
        suffixed("test", B),
        suffixed(&long[..89], C),
        A.to_owned(),
        C.to_owned(),
        String::new(),
    ];
    let mut r = Rng(0x9e37_79b9_7f4a_7c15);
    let mut h = Host::new(&["*"], &[]).await;
    let mut has = BTreeMap::new();
    for step in 0..48 {
        if step % 12 == 0 {
            (h.feeds, h.state) = (BTreeMap::new(), None);
            has.clear();
        }
        let mut events = vec![];
        for uuid in [A, B, C] {
            if r.below(5) != 0 {
                events.push((uuid, titles[r.below(titles.len())].as_str()));
            }
        }
        h.serve(&events);
        let some: Vec<String> = h.feeds.keys().filter(|_| r.below(3) != 0).cloned().collect();
        let some: Vec<&str> = some.iter().map(String::as_str).collect();
        for (file, event) in h.check_of(Some(&some)).await {
            if event != "-" {
                assert_eq!(*has.entry(file.clone()).or_insert(event.clone()), event, "{file}");
            }
        }
        assert_eq!(h.listing.len(), events.len(), "{events:?}: {:?}", h.listing);
        assert!(h.listing.iter().all(|n| n.chars().count() <= event::MAX_NAME));
    }
}
