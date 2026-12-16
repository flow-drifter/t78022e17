//! What an edge reports about its network interfaces (#125).
//!
//! An edge reports the interfaces and addresses its kernel lists ([`InterfaceReport`], in
//! `hello`, in a heartbeat when it changes, and again every ten minutes). Core bounds the
//! report, keeps the last one per edge apart from the heartbeat (`EdgeLive::interfaces`,
//! `edge_status.interfaces_json`) and shows it with how far it can be trusted:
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
//! The report names the device's networks. It is shown in the edge's status, and goes nowhere
//! else: not into the stored heartbeat, exports, events or metric labels.

use jiff::Timestamp;
use schemars::JsonSchema;
use serde::Serialize;

use picket_api::session::{
    Interface, InterfaceReport, MAX_INTERFACE_ADDRESSES, MAX_INTERFACES, MAX_REPORT_ADDRESSES,
};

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

#[cfg(test)]
mod tests {
    use super::*;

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

    fn live(items: Vec<Interface>, available: bool) -> EdgeLive {
        EdgeLive {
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
        let l = live(vec![iface("br0", &["192.168.1.1/24"])], true);
        assert_eq!(view(&l, true).state, InventoryState::Ok);
        assert_eq!(view(&l, false).state, InventoryState::Stale);
        let un = live(vec![iface("br0", &[])], false);
        assert_eq!(view(&un, true).state, InventoryState::Unavailable);
        assert_eq!(view(&un, true).items.len(), 1, "the last read is still shown");
        assert_eq!(view(&EdgeLive::default(), true).state, InventoryState::Never);
    }
}
