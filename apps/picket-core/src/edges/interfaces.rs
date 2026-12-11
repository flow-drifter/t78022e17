//! What an edge reports about its network interfaces, and how a listener fits it (#125).
//!
//! An edge reports the interfaces and addresses its kernel lists ([`InterfaceReport`], in
//! `hello`, in a heartbeat when it changes, and again every ten minutes). Core bounds the
//! report, keeps the last one per edge apart from the heartbeat (`EdgeLive::interfaces`,
//! `edge_status.interfaces_json`) and shows it where an interface or an address is chosen, with
//! how far it can be trusted:
//!
//! | state | meaning |
//! |---|---|
//! | `ok` | this core heard from the edge within the last 90 s and its last report is current |
//! | `stale` | it didn't (the edge is offline, or core restarted and the edge hasn't come back): the items are what it last reported |
//! | `unavailable` | the edge is there but can't read its tables: the items are its last read |
//! | `never` | the edge reported none (not connected yet, or its tables not read yet) |
//!
//! The state follows the session, not the report's age: an edge sends a report only when
//! something changed, so an old report from a live edge is current. So an interface missing
//! from an `ok` inventory is absent on the edge; missing from any other state it is unknown.
//!
//! The report names the device's networks. It is shown in the edge's status and used by the
//! listener check, and goes nowhere else: not into the stored heartbeat, exports, events or
//! metric labels. The report is what the edge found, never what a config asks for: no
//! listener changes because of it, and a listener may name an interface that isn't there yet (a
//! planned one). [`check_listener`] only says how a listener's `bind` and `interfaces` relate to
//! what the edge reports and permits, so the UI can explain it before the config is applied.

use std::net::{IpAddr, SocketAddr};

use jiff::Timestamp;
use schemars::JsonSchema;
use serde::Serialize;

use picket_api::session::{
    Interface, InterfaceReport, MAX_INTERFACE_ADDRESSES, MAX_INTERFACES, MAX_REPORT_ADDRESSES,
};

use crate::config::model::ListenerDef;
use crate::edges::hub::EdgeLive;
use crate::edges::messages::{cut, is_label};

/// Bounds a received report (README §2, Untrusted input): names and kinds that could be shown
/// or compared safely, hardware addresses and addresses in their canonical text, at most
/// [`MAX_INTERFACES`] interfaces with [`MAX_INTERFACE_ADDRESSES`] addresses each and
/// [`MAX_REPORT_ADDRESSES`] in all. What doesn't pass is left out and the report marked
/// truncated. `since` is clamped by the caller.
pub fn sanitize(r: &mut InterfaceReport) {
    let InterfaceReport {
        since: _,
        available: _,
        items,
        truncated,
    } = r;
    let before = items.len();
    items.retain(|i| is_label(&i.name) && i.name.len() <= 64);
    if items.len() > MAX_INTERFACES {
        items.truncate(MAX_INTERFACES);
    }
    let mut dropped = items.len() != before;
    let mut left = MAX_REPORT_ADDRESSES;
    for Interface {
        name: _,
        index: _,
        up: _,
        carrier: _,
        kind,
        mac,
        addresses,
    } in items.iter_mut()
    {
        cut(kind, 32);
        if !kind
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
            || kind.is_empty()
        {
            *kind = "other".into();
        }
        if mac.as_deref().is_some_and(|m| !is_mac(m)) {
            *mac = None;
        }
        let n = addresses.len();
        let mut addrs: Vec<String> = std::mem::take(addresses)
            .into_iter()
            .take(4 * MAX_INTERFACE_ADDRESSES)
            .filter_map(|a| a.parse::<ipnet::IpNet>().ok())
            .map(|a| a.to_string())
            .collect();
        addrs.sort();
        addrs.dedup();
        addrs.truncate(MAX_INTERFACE_ADDRESSES.min(left));
        left -= addrs.len();
        dropped |= addrs.len() != n;
        *addresses = addrs;
    }
    // One entry per name: a repeated name would make the picker ambiguous.
    let mut seen = std::collections::BTreeSet::new();
    let n = items.len();
    items.retain(|i| seen.insert(i.name.clone()));
    dropped |= items.len() != n;
    items.sort_by(|a, b| a.name.cmp(&b.name));
    *truncated |= dropped;
}

/// `aa:bb:cc:dd:ee:ff`, lower case.
fn is_mac(s: &str) -> bool {
    s.len() == 17
        && s.bytes().enumerate().all(|(i, b)| {
            if i % 3 == 2 {
                b == b':'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
}

/// How far an edge's interface inventory can be trusted (module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum InventoryState {
    Ok,
    Stale,
    Unavailable,
    Never,
}

/// One reported interface (`EdgeStatusView.interfaces.items`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct InterfaceView {
    pub name: String,
    /// The kernel's interface index on the edge.
    pub index: u32,
    /// Administratively up.
    pub up: bool,
    /// Up with a carrier: traffic can pass.
    pub carrier: bool,
    /// `loopback`, `ethernet`, or the kernel's kind of a virtual link (`bridge`, `vlan`, …);
    /// `other` when unknown.
    pub kind: String,
    pub mac: Option<String>,
    /// Addresses with their prefix length (`192.168.1.1/24`).
    pub addresses: Vec<String>,
}

impl From<&Interface> for InterfaceView {
    fn from(i: &Interface) -> Self {
        Self {
            name: i.name.clone(),
            index: i.index,
            up: i.up,
            carrier: i.carrier,
            kind: i.kind.clone(),
            mac: i.mac.clone(),
            addresses: i.addresses.clone(),
        }
    }
}

/// An edge's discovered interfaces with their freshness (`EdgeStatusView.interfaces`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct InterfacesView {
    pub state: InventoryState,
    /// When core last heard from the edge with this inventory in force (its last hello or
    /// heartbeat); `None` when it never reported one.
    pub reported_at: Option<String>,
    /// Since when the edge has seen its interfaces as listed (its clock, never later than
    /// core's).
    pub since: Option<String>,
    pub items: Vec<InterfaceView>,
    /// The edge has more interfaces or addresses than the report carries.
    pub truncated: bool,
}

impl InterfacesView {
    /// Whether the report establishes that the edge has the named interface.
    pub fn check_name(&self, name: &str) -> FitState {
        if self.state != InventoryState::Ok {
            return FitState::Unknown;
        }
        if self.items.iter().any(|i| i.name == name) {
            FitState::Ok
        } else if self.truncated {
            FitState::Unknown
        } else {
            FitState::Problem
        }
    }
}

/// True when this core heard from the edge within the offline threshold: its session is alive,
/// so its last report is what it sees now. A stored `last_seen` from before a restart doesn't
/// count: the edge may have changed since.
pub fn current(live: &EdgeLive) -> bool {
    live.last_seen_mono
        .is_some_and(|m| m.elapsed() < crate::edges::OFFLINE_AFTER)
}

/// The inventory view of an edge whose live state is `live`; `online` is [`current`].
pub fn view(live: &EdgeLive, online: bool) -> InterfacesView {
    let Some(r) = &live.interfaces else {
        return InterfacesView {
            state: InventoryState::Never,
            reported_at: None,
            since: None,
            items: Vec::new(),
            truncated: false,
        };
    };
    let state = if !online {
        InventoryState::Stale
    } else if !r.available {
        InventoryState::Unavailable
    } else {
        InventoryState::Ok
    };
    InterfacesView {
        state,
        reported_at: live.last_seen.map(|t| crate::util::ts(&t)),
        since: Some(crate::util::ts(&r.since)),
        items: r.items.iter().map(InterfaceView::from).collect(),
        truncated: r.truncated,
    }
}

/// Clamps a report's `since` to core's clock.
pub fn clamp(r: &mut InterfaceReport, now: Timestamp) {
    r.since = picket_api::time::clamp_to_now(r.since, now);
}

/// Most interface names of one listener the check reports on.
const MAX_PROBLEMS: usize = 64;

/// Why a listener doesn't fit an edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProblemCode {
    /// The edge's `allowed_binds` doesn't permit the listener's `bind`: the edge refuses it.
    BindNotPermitted,
    /// An interface the listener names isn't on the edge: the listener accepts nothing from it.
    InterfaceMissing,
    /// The listener binds a specific address the edge doesn't hold: it can't bind.
    AddressMissing,
    /// Another listener on the edge already binds the same port on an overlapping address: the
    /// same one in any spelling, or either is a wildcard that covers the other (`::` covers every
    /// address, `0.0.0.0` every IPv4 one). Saving this one is refused. Only in a draft's check
    /// (`POST /listener-checks`).
    BindConflict,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ListenerProblem {
    pub code: ProblemCode,
    /// What it concerns: the bind, the interface name, the address, or the id of the other
    /// listener (`bind_conflict`).
    pub detail: String,
}

/// How a listener fits one edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FitState {
    /// Everything that can be checked fits.
    Ok,
    /// At least one problem is certain.
    Problem,
    /// No problem is known, but the edge's interfaces and addresses couldn't all be checked:
    /// its inventory isn't current (`inventory` says why), or it is cut short and doesn't list
    /// something the listener needs.
    Unknown,
}

/// A listener checked against one edge (`POST /listener-checks`, `EdgeStatusView.listeners`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ListenerFit {
    pub state: FitState,
    /// The freshness of the inventory the check used.
    pub inventory: InventoryState,
    pub problems: Vec<ListenerProblem>,
}

/// Checks `listener` against what the edge with `live` reports and permits.
///
/// - `bind_not_permitted` is judged from the last hello's `allowed_binds`, online or not: the
///   edge's own file decides it and core can't change it.
/// - `interface_missing` and `address_missing` are judged only against a current inventory
///   ([`InventoryState::Ok`]); with any other the result is `unknown` unless the bind is refused.
///   A wildcard or loopback bind needs no address on an interface.
/// - A report that was cut short (`truncated`) proves nothing missing: a name or address that
///   isn't in it may be among those left out, so it is no problem, and the result is `unknown`.
pub fn check_listener(listener: &ListenerDef, live: &EdgeLive, online: bool) -> ListenerFit {
    let inv = view(live, online);
    let mut problems = Vec::new();
    if live
        .hello
        .as_ref()
        .is_some_and(|h| !h.bind_allowed(&listener.bind))
    {
        problems.push(ListenerProblem {
            code: ProblemCode::BindNotPermitted,
            detail: listener.bind.clone(),
        });
    }
    // Something the listener needs isn't in a report that doesn't list everything.
    let mut unseen = false;
    if inv.state == InventoryState::Ok {
        // Bounded like the config's own check of the list.
        for name in listener.interfaces.iter().take(MAX_PROBLEMS) {
            match inv.check_name(name) {
                FitState::Ok => {}
                FitState::Unknown => unseen = true,
                FitState::Problem => problems.push(ListenerProblem {
                    code: ProblemCode::InterfaceMissing,
                    detail: name.clone(),
                }),
            }
        }
        if let Ok(addr) = listener.bind.parse::<SocketAddr>() {
            let ip = addr.ip().to_canonical();
            let held = |ip: IpAddr| {
                inv.items.iter().flat_map(|i| &i.addresses).any(|a| {
                    a.parse::<ipnet::IpNet>()
                        .is_ok_and(|n| n.addr().to_canonical() == ip)
                })
            };
            if !picket_api::is_unspecified(ip) && !ip.is_loopback() && !held(ip) {
                if inv.truncated {
                    unseen = true;
                } else {
                    problems.push(ListenerProblem {
                        code: ProblemCode::AddressMissing,
                        detail: ip.to_string(),
                    });
                }
            }
        }
    }
    let state = if !problems.is_empty() {
        FitState::Problem
    } else if inv.state == InventoryState::Ok && !unseen {
        FitState::Ok
    } else {
        FitState::Unknown
    };
    ListenerFit {
        state,
        inventory: inv.state,
        problems,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edges::hub::HelloInfo;

    fn iface(name: &str, addrs: &[&str]) -> Interface {
        Interface {
            name: name.into(),
            index: 1,
            up: true,
            carrier: true,
            kind: "bridge".into(),
            mac: Some("02:00:00:00:00:01".into()),
            addresses: addrs.iter().map(|a| (*a).to_owned()).collect(),
        }
    }

    fn live(items: Vec<Interface>, available: bool, binds: &[&str]) -> EdgeLive {
        EdgeLive {
            hello: Some(HelloInfo {
                allowed_binds: binds.iter().map(|b| (*b).to_owned()).collect(),
                ..Default::default()
            }),
            interfaces: Some(std::sync::Arc::new(InterfaceReport {
                since: Timestamp::UNIX_EPOCH,
                available,
                items,
                truncated: false,
            })),
            last_seen: Some(Timestamp::UNIX_EPOCH),
            ..Default::default()
        }
    }

    fn listener(bind: &str, interfaces: &[&str]) -> ListenerDef {
        ListenerDef {
            id: "l".into(),
            bind: bind.into(),
            interfaces: interfaces.iter().map(|i| (*i).to_owned()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn a_report_is_bounded_and_canonical() {
        let mut r = InterfaceReport {
            available: true,
            items: vec![
                iface(
                    "br0",
                    &["fd00::1/64", "192.168.1.1/24", "nonsense", "fd00:0::1/64"],
                ),
                iface("bad name", &[]),
                iface("br0", &[]),
                Interface {
                    kind: "Weird Kind".into(),
                    mac: Some("not-a-mac".into()),
                    ..iface("eth0", &[])
                },
            ],
            ..Default::default()
        };
        sanitize(&mut r);
        assert_eq!(
            r.items.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(),
            ["br0", "eth0"]
        );
        assert_eq!(r.items[0].addresses, ["192.168.1.1/24", "fd00::1/64"]);
        assert_eq!(r.items[1].kind, "other");
        assert_eq!(r.items[1].mac, None);
        assert!(r.truncated, "what was left out is flagged");

        let mut many = InterfaceReport {
            available: true,
            items: (0..400).map(|i| iface(&format!("v{i:03}"), &[])).collect(),
            ..Default::default()
        };
        sanitize(&mut many);
        assert_eq!(many.items.len(), MAX_INTERFACES);
        assert!(many.truncated);

        // The addresses of the whole report are bounded too.
        let addrs: Vec<String> = (0..MAX_INTERFACE_ADDRESSES)
            .map(|i| format!("10.0.0.{i}/32"))
            .collect();
        let addrs: Vec<&str> = addrs.iter().map(String::as_str).collect();
        let mut wide = InterfaceReport {
            available: true,
            items: (0..MAX_INTERFACES)
                .map(|i| iface(&format!("v{i:03}"), &addrs))
                .collect(),
            ..Default::default()
        };
        sanitize(&mut wide);
        assert_eq!(
            wide.items.iter().map(|i| i.addresses.len()).sum::<usize>(),
            MAX_REPORT_ADDRESSES
        );
        assert!(wide.truncated);
        assert!(serde_json::to_vec(&wide).unwrap().len() < 64 << 10);
    }

    #[test]
    fn the_inventory_state_tells_absent_from_unknown() {
        let l = live(vec![iface("br0", &["192.168.1.1/24"])], true, &["*"]);
        assert_eq!(view(&l, true).state, InventoryState::Ok);
        assert_eq!(view(&l, false).state, InventoryState::Stale);
        let un = live(vec![iface("br0", &[])], false, &["*"]);
        assert_eq!(view(&un, true).state, InventoryState::Unavailable);
        assert_eq!(view(&un, true).items.len(), 1, "the last read is still shown");
        assert_eq!(view(&EdgeLive::default(), true).state, InventoryState::Never);
    }

    #[test]
    fn a_listener_is_checked_against_what_the_edge_reports_and_permits() {
        let l = live(
            vec![
                iface("br0", &["192.168.1.1/24", "fd00::1/64"]),
                iface("lo", &["127.0.0.1/8"]),
            ],
            true,
            &["192.168.1.1:53", "[::]:53", "10.0.0.9:53"],
        );
        let ok = check_listener(&listener("192.168.1.1:53", &["br0"]), &l, true);
        assert_eq!((ok.state, ok.problems.len()), (FitState::Ok, 0));
        // A wildcard bind needs no address; an interface that isn't there is named.
        let f = check_listener(&listener("[::]:53", &["br0", "br7"]), &l, true);
        assert_eq!(f.state, FitState::Problem);
        assert_eq!(
            f.problems,
            vec![ListenerProblem {
                code: ProblemCode::InterfaceMissing,
                detail: "br7".into()
            }]
        );
        // An address the edge doesn't hold, and a bind its edge.json doesn't permit.
        let f = check_listener(&listener("10.0.0.9:53", &[]), &l, true);
        assert_eq!(f.problems[0].code, ProblemCode::AddressMissing);
        let f = check_listener(&listener("192.168.1.1:853", &[]), &l, true);
        assert_eq!(f.problems[0].code, ProblemCode::BindNotPermitted);
        // Offline: interfaces and addresses aren't judged, a refused bind still is.
        let f = check_listener(&listener("[::]:53", &["br7"]), &l, false);
        assert_eq!((f.state, f.inventory), (FitState::Unknown, InventoryState::Stale));
        assert!(f.problems.is_empty());
        let f = check_listener(&listener("192.168.1.1:853", &["br7"]), &l, false);
        assert_eq!(f.state, FitState::Problem);
        assert_eq!(f.problems.len(), 1);
        // An edge that never reported: unknown.
        let f = check_listener(&listener("[::]:53", &["br0"]), &EdgeLive::default(), true);
        assert_eq!((f.state, f.inventory), (FitState::Unknown, InventoryState::Never));
    }

    /// A report that was cut short doesn't list everything, so what isn't in it isn't known to
    /// be missing: `unknown`, and no problem. What it does list still counts, and a bind the
    /// edge refuses is a problem whatever the report holds.
    #[test]
    fn a_report_cut_short_proves_nothing_missing() {
        let mut l = live(
            vec![iface("br0", &["192.168.1.1/24"])],
            true,
            &["192.168.1.1:53", "10.0.0.9:53", "[::]:53"],
        );
        let mut report = (**l.interfaces.as_ref().unwrap()).clone();
        report.truncated = true;
        l.interfaces = Some(std::sync::Arc::new(report));

        // Everything the listener needs is in the part that was kept.
        let f = check_listener(&listener("192.168.1.1:53", &["br0"]), &l, true);
        assert_eq!((f.state, f.inventory), (FitState::Ok, InventoryState::Ok));
        // An interface that isn't listed.
        let f = check_listener(&listener("[::]:53", &["br0", "br7"]), &l, true);
        assert_eq!((f.state, f.inventory), (FitState::Unknown, InventoryState::Ok));
        assert!(f.problems.is_empty(), "{:?}", f.problems);
        // An address that isn't listed.
        let f = check_listener(&listener("10.0.0.9:53", &["br0"]), &l, true);
        assert_eq!(f.state, FitState::Unknown);
        assert!(f.problems.is_empty(), "{:?}", f.problems);
        // The edge's own file still decides the bind.
        let f = check_listener(&listener("192.168.1.1:853", &["br7"]), &l, true);
        assert_eq!(f.state, FitState::Problem);
        assert_eq!(
            f.problems,
            vec![ListenerProblem {
                code: ProblemCode::BindNotPermitted,
                detail: "192.168.1.1:853".into()
            }]
        );
    }
}
