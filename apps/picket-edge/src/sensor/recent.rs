//! What changed lately, as far as it can turn an allowed name into a blocked one. A client may go
//! on using an answer it got before the change, so a block that rests on one isn't reported yet.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use picket_api::logs::Versions;
use picket_api::time::Timestamp;
use picket_api::unifi::Assignment;
use tokio::time::Instant;

use super::table::{MAX_PAIRS, MAX_PER_DEVICE};
use crate::allows::{AllowsFile, StoredAllow};
use crate::neighbours::{Mac, NeighbourMap};

/// What the edge decides by, as [`Recent::observe`] looks at it.
pub struct Now<'a> {
    /// The time of day too: an allow no longer counts once it has expired, but stays in the file
    /// a little.
    pub at: (Instant, Timestamp),
    pub versions: Option<&'a Arc<Versions>>,
    /// The longest hold of the config's profiles.
    pub hold: Duration,
    pub allows: &'a Arc<AllowsFile>,
    pub assignment: Option<&'a Arc<Assignment>>,
    pub neighbours: &'a Arc<NeighbourMap>,
}

/// What a block may rest on that is recent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    Nothing,
    /// Only lists, which can change every few minutes; or the edge started.
    Lists,
    /// The config, the device's groups or temporary allows, or whose address it is.
    Device,
}

/// How long an address that left the neighbour table is remembered as its last owner's.
const ADDRESS_KEEP: Duration = Duration::from_secs(3600);

/// Whose an address is.
struct Owner {
    mac: Mac,
    /// When it became this one's after another's.
    since: Option<Instant>,
    /// When it was last in the neighbour table.
    seen: Instant,
}

/// The last state seen, and when each part of it changed.
pub struct Recent {
    /// Nothing is known of what changed before.
    start: Instant,
    versions: Option<Arc<Versions>>,
    allows: Option<Arc<AllowsFile>>,
    assignment: Option<Arc<Assignment>>,
    neighbours: Option<Arc<NeighbourMap>>,
    hold: Duration,
    /// When the config, or what a network gives its clients, last changed, and until when an answer
    /// given before one of its changes may be in use.
    config: Option<(Instant, Instant)>,
    bundles: HashMap<String, Instant>,
    /// Devices by MAC: a temporary allow that ended, or other groups or tags.
    devices: HashMap<String, Instant>,
    addresses: HashMap<IpAddr, Owner>,
}

impl Recent {
    pub fn new(now: Instant) -> Self {
        Self {
            start: now,
            versions: None,
            allows: None,
            assignment: None,
            neighbours: None,
            hold: Duration::ZERO,
            config: None,
            bundles: HashMap::new(),
            devices: HashMap::new(),
            addresses: HashMap::new(),
        }
    }

    /// Notes what changed since the last call, and forgets changes older than `keep`.
    pub fn observe(&mut self, is: &Now<'_>, keep: Duration) {
        let ((now, wall), allows) = (is.at, is.allows);
        let mut config = false;
        if let Some(new) = is.versions {
            if let Some(old) = self.versions.as_ref().filter(|o| !Arc::ptr_eq(o, new)) {
                if old.config != new.config || old.transitional != new.transitional {
                    config = true;
                }
                let changed = new
                    .bundles
                    .iter()
                    .filter(|(id, v)| old.bundles.get(*id) != Some(*v));
                self.bundles.extend(changed.map(|(id, _)| (id.clone(), now)));
            }
            self.versions = Some(Arc::clone(new));
        }
        if let Some(old) = self.allows.as_ref().filter(|o| !Arc::ptr_eq(o, allows)) {
            // One narrowed to its own name is another allow.
            let key = |a: &StoredAllow| (a.allow_id.clone(), a.subdomains);
            let left: HashSet<_> = allows.allows.iter().map(key).collect();
            let ended = old.allows.iter().filter(|a| !left.contains(&key(a)));
            self.devices.extend(ended.map(|a| (a.device.clone(), now)));
        }
        let expired = allows.allows.iter().filter(|a| a.expires_at <= wall);
        self.devices.extend(expired.map(|a| (a.device.clone(), now)));
        self.allows = Some(Arc::clone(allows));
        if let Some(new) = is.assignment {
            if let Some(old) = self.assignment.as_ref().filter(|o| !Arc::ptr_eq(o, new)) {
                if old.networks != new.networks || old.adoption_known != new.adoption_known {
                    config = true;
                }
                let changed = differing(&old.clients, &new.clients, |c| &c.mac).chain(differing(
                    &old.devices,
                    &new.devices,
                    |d| &d.mac,
                ));
                self.devices.extend(changed.map(|mac| (mac.to_owned(), now)));
            }
            self.assignment = Some(Arc::clone(new));
        }
        if config {
            // Answers given before it live by the holds of before it.
            let until = now + self.hold;
            let until = self.config.map_or(until, |(_, before)| before.max(until));
            self.config = Some((now, until));
        }
        self.hold = is.hold;
        if self
            .neighbours
            .as_ref()
            .is_none_or(|o| !Arc::ptr_eq(o, is.neighbours))
        {
            for (ip, mac) in &is.neighbours.by_ip {
                let new = Owner {
                    mac: *mac,
                    since: None,
                    seen: now,
                };
                let o = self.addresses.entry(*ip).or_insert(new);
                if o.mac != *mac {
                    (o.mac, o.since) = (*mac, Some(now));
                }
            }
            self.neighbours = Some(Arc::clone(is.neighbours));
        }
        for ip in is.neighbours.by_ip.keys() {
            if let Some(o) = self.addresses.get_mut(ip) {
                o.seen = now;
            }
        }
        // An observation is judged within minutes.
        self.addresses
            .retain(|_, o| now.saturating_duration_since(o.seen) < ADDRESS_KEEP);
        let young = |at: &Instant| now.saturating_duration_since(*at) < keep;
        self.config = self.config.filter(|(at, until)| young(at) || now < *until);
        self.bundles.retain(|_, at| young(at));
        self.devices.retain(|_, at| young(at));
    }

    /// How long until the start is older than `hold`: until then nothing is reported.
    pub fn settling(&self, now: Instant, hold: Duration) -> Duration {
        hold.saturating_sub(now.saturating_duration_since(self.start))
    }

    /// What changed within `hold` for the device `mac` at `ip`, or of `lists`.
    pub fn changed<'a>(
        &self,
        now: Instant,
        hold: Duration,
        (mac, ip): (&str, IpAddr),
        mut lists: impl Iterator<Item = &'a str>,
    ) -> Change {
        let within = |at: Instant, d: Duration| now.saturating_duration_since(at) < d;
        let moved = self.addresses.get(&ip).and_then(|o| o.since);
        if self
            .config
            .is_some_and(|(at, until)| within(at, hold) || now < until)
            || self.devices.get(mac).is_some_and(|at| within(*at, hold))
            || moved.is_some_and(|at| within(at, hold))
        {
            Change::Device
        } else if !self.settling(now, hold).is_zero()
            || lists.any(|b| self.bundles.get(b).is_some_and(|at| within(*at, hold)))
        {
            Change::Lists
        } else {
            Change::Nothing
        }
    }
}

/// Names a recent change blocks for a device, and since when it was seen reaching them.
#[derive(Default)]
pub struct Waiting(HashMap<(Mac, String), Instant>);

impl Waiting {
    /// Whether a block of `pair` that `changed` is held back. A device that still reaches the name
    /// after `hold` has no answer from before the block left, so only a change other than of a list
    /// holds it back longer.
    pub fn holds(&mut self, pair: (Mac, String), changed: Change, now: Instant, hold: Duration) -> bool {
        if changed == Change::Nothing {
            return false;
        }
        if changed == Change::Device {
            self.0.remove(&pair);
        }
        if let Some(since) = self.0.get(&pair) {
            return now.saturating_duration_since(*since) < hold;
        }
        let of_device = self.0.keys().filter(|(m, _)| *m == pair.0).count();
        if self.0.len() < MAX_PAIRS && of_device < MAX_PER_DEVICE {
            self.0.insert(pair, now);
        }
        true
    }

    /// `name` is allowed for the device now.
    pub fn allowed(&mut self, mac: Mac, name: &str) {
        self.0.remove(&(mac, name.to_owned()));
    }

    pub fn forget(&mut self, now: Instant, keep: Duration) {
        self.0.retain(|_, at| now.saturating_duration_since(*at) < keep);
    }
}

/// The MACs of the entries only one of `old` and `new` has.
fn differing<'a, T: PartialEq>(
    old: &'a [T],
    new: &'a [T],
    mac: impl Fn(&'a T) -> &'a String + Copy,
) -> impl Iterator<Item = &'a str> {
    let by_mac = |v: &'a [T]| v.iter().map(|x| (mac(x).as_str(), x)).collect::<HashMap<_, _>>();
    let (was, is) = (by_mac(old), by_mac(new));
    let gone: Vec<&str> = was.keys().filter(|m| !is.contains_key(*m)).copied().collect();
    is.into_iter()
        .filter(move |(m, x)| was.get(m) != Some(x))
        .map(|(m, _)| m)
        .chain(gone)
}

#[cfg(test)]
mod tests {
    use super::*;
    use picket_api::logs::BundleVersion;
    use picket_api::unifi::{ClientAssignment, NetworkAssignment};

    const HOLD: Duration = Duration::from_secs(600);

    fn versions(config: &str, bundles: &[(&str, &str)]) -> Arc<Versions> {
        Arc::new(Versions {
            config: config.into(),
            bundles: bundles
                .iter()
                .map(|(b, h)| ((*b).into(), BundleVersion::Plain((*h).into())))
                .collect(),
            ..Default::default()
        })
    }

    fn assignment(home: &str, kids: &[&str]) -> Arc<Assignment> {
        let client = |mac: &&str| ClientAssignment {
            mac: (*mac).into(),
            profiles: vec!["kids".into()],
            ..Default::default()
        };
        Arc::new(Assignment {
            networks: vec![NetworkAssignment {
                profile: Some(home.into()),
                ..Default::default()
            }],
            clients: kids.iter().map(client).collect(),
            ..Default::default()
        })
    }

    /// A state to look at, changed step by step.
    struct World {
        t0: Instant,
        hold: Duration,
        versions: Arc<Versions>,
        allows: Arc<AllowsFile>,
        assignment: Arc<Assignment>,
        neighbours: Arc<NeighbourMap>,
        recent: Recent,
    }

    impl World {
        fn new() -> Self {
            let t0 = Instant::now();
            let mut w = Self {
                t0,
                hold: HOLD,
                versions: versions("c1", &[("a", "1"), ("b", "1")]),
                allows: Arc::default(),
                assignment: assignment("home", &["m1"]),
                neighbours: Arc::default(),
                recent: Recent::new(t0),
            };
            w.look(0);
            w
        }

        fn at(&self, s: u64) -> Instant {
            self.t0 + Duration::from_secs(s)
        }

        fn look(&mut self, s: u64) {
            let day: Timestamp = "2026-12-01T00:00:00Z".parse().unwrap();
            let is = Now {
                at: (self.at(s), day + Duration::from_secs(s)),
                versions: Some(&self.versions),
                hold: self.hold,
                allows: &self.allows,
                assignment: Some(&self.assignment),
                neighbours: &self.neighbours,
            };
            self.recent.observe(&is, 10 * HOLD);
        }

        /// What changed at `s` for `mac` and the list `b`.
        fn changed(&self, s: u64, mac: &str, b: &str) -> Change {
            let from = (mac, IpAddr::from([192, 168, 1, 5]));
            self.recent.changed(self.at(s), HOLD, from, [b].into_iter())
        }
    }

    #[test]
    fn a_list_or_group_change_holds_what_it_touches() {
        let mut w = World::new();
        assert_eq!(w.recent.settling(w.at(60), HOLD), Duration::from_secs(540));
        assert_eq!(w.changed(599, "m1", "a"), Change::Lists, "just started");
        assert_eq!(w.changed(600, "m1", "a"), Change::Nothing);

        w.versions = versions("c1", &[("a", "1"), ("b", "2")]);
        w.look(1000);
        assert_eq!(w.changed(1599, "m1", "b"), Change::Lists);
        assert_eq!(w.changed(1600, "m1", "b"), Change::Nothing);
        assert_eq!(w.changed(1000, "m1", "a"), Change::Nothing);

        // One client's groups: gained, then lost.
        w.assignment = assignment("home", &["m1", "m2"]);
        w.look(2000);
        assert_eq!(w.changed(2000, "m2", "b"), Change::Device);
        assert_eq!(w.changed(2000, "m1", "b"), Change::Nothing);
        w.assignment = assignment("home", &["m1"]);
        w.look(3000);
        assert_eq!(w.changed(3000, "m2", "b"), Change::Device);

        // A network's profile: every device.
        w.assignment = assignment("strict", &["m1"]);
        w.look(4000);
        assert_eq!(w.changed(4000, "m9", "a"), Change::Device);
        assert_eq!(w.changed(4600, "m9", "a"), Change::Nothing);
    }

    #[test]
    fn a_list_that_keeps_changing_holds_a_name_back_only_once() {
        let mut w = Waiting::default();
        let t0 = Instant::now();
        let mut holds = |s: u64, n: u8, changed| {
            let pair = ([2, 0, 0, 0, 0, n], "x.example".to_owned());
            w.holds(pair, changed, t0 + Duration::from_secs(s), HOLD)
        };
        assert!(holds(0, 1, Change::Lists));
        assert!(holds(599, 1, Change::Lists));
        assert!(!holds(600, 1, Change::Lists), "it still reaches the name");
        assert!(!holds(601, 1, Change::Lists), "and is told of from now on");
        assert!(holds(601, 2, Change::Lists), "another device waits for itself");

        // Any other change begins the wait anew.
        assert!(holds(1200, 2, Change::Device));
        assert!(holds(1300, 2, Change::Lists));
        assert!(!holds(1800, 2, Change::Lists));
        assert!(!holds(1801, 3, Change::Nothing));

        // So does a connection while the name was allowed.
        assert!(!holds(2000, 1, Change::Lists), "still told of");
        w.allowed([2, 0, 0, 0, 0, 1], "x.example");
        let pair = ([2, 0, 0, 0, 0, 1], "x.example".to_owned());
        assert!(w.holds(pair, Change::Lists, t0 + Duration::from_secs(2600), HOLD));
    }

    #[test]
    fn one_device_cannot_keep_others_from_waiting() {
        let mut w = Waiting::default();
        let t0 = Instant::now();
        let later = t0 + HOLD;
        let pair = |n: u8, i: usize| ([2, 0, 0, 0, 0, n], format!("n{i}.example"));
        for i in 0..=MAX_PER_DEVICE {
            assert!(w.holds(pair(1, i), Change::Lists, t0, HOLD));
        }
        assert!(w.holds(pair(2, 0), Change::Lists, t0, HOLD));
        assert!(!w.holds(pair(1, 0), Change::Lists, later, HOLD));
        assert!(!w.holds(pair(2, 0), Change::Lists, later, HOLD));
        assert!(
            w.holds(pair(1, MAX_PER_DEVICE), Change::Lists, later, HOLD),
            "no room"
        );

        w.forget(later, HOLD);
        assert!(w.holds(pair(1, 0), Change::Lists, later, HOLD), "forgotten");
    }

    #[test]
    fn a_config_change_holds_as_long_as_the_longest_ttl_before_it() {
        let mut w = World::new();
        w.hold = 3 * HOLD;
        w.look(1000);
        w.hold = HOLD;
        w.versions = versions("c2", &[("a", "1"), ("b", "1")]);
        w.look(2000);
        // Another edit doesn't cut that short.
        w.versions = versions("c3", &[("a", "1"), ("b", "1")]);
        w.look(2100);
        assert_eq!(w.changed(3799, "m9", "a"), Change::Device);
        assert_eq!(w.changed(3800, "m9", "a"), Change::Nothing);
    }

    #[test]
    fn a_temporary_allow_that_ends_holds_its_device() {
        let allowed = |subdomains: bool| {
            let allow = serde_json::json!({
                "allow_id": "a1", "kind": "dns", "device": "m1", "source_addr": "192.168.1.5",
                "target": "x.example", "subdomains": subdomains,
                "created_at": "2026-12-01T00:00:00Z", "expires_at": "2026-12-01T02:00:00Z",
            });
            Arc::new(AllowsFile {
                allows: vec![serde_json::from_value(allow).unwrap()],
                ..Default::default()
            })
        };
        let mut w = World::new();
        w.allows = allowed(true);
        w.look(1000);
        assert_eq!(w.changed(1000, "m1", "a"), Change::Nothing, "an allow made");
        w.allows = allowed(false);
        w.look(2000);
        assert_eq!(
            w.changed(2000, "m1", "a"),
            Change::Device,
            "no subdomains any more"
        );
        assert_eq!(w.changed(2000, "m2", "a"), Change::Nothing);
        w.look(7199);
        assert_eq!(w.changed(7199, "m1", "a"), Change::Nothing);
        w.look(7200);
        assert_eq!(
            w.changed(7200, "m1", "a"),
            Change::Device,
            "expired, still in the file"
        );
        w.allows = Arc::default();
        w.look(9000);
        assert_eq!(w.changed(9000, "m1", "a"), Change::Device, "revoked");
    }

    #[test]
    fn an_address_that_goes_to_another_device_holds_its_connections() {
        let holds = |n: u8| {
            Arc::new(NeighbourMap {
                by_ip: HashMap::from([(IpAddr::from([192, 168, 1, 5]), [2, 0, 0, 0, 0, n])]),
                ..Default::default()
            })
        };
        let mut w = World::new();
        w.neighbours = holds(1);
        w.look(1000);
        // It leaves and comes back: still its own.
        w.neighbours = Arc::default();
        w.look(1100);
        w.neighbours = holds(1);
        w.look(1200);
        assert_eq!(w.changed(1200, "m1", "a"), Change::Nothing);
        w.neighbours = Arc::default();
        w.look(1300);
        w.neighbours = holds(2);
        w.look(1400);
        assert_eq!(w.changed(1400, "m2", "a"), Change::Device);
        assert_eq!(w.changed(2000, "m2", "a"), Change::Nothing);
    }
}
