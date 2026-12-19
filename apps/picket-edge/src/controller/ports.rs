//! The site's wired port timeline (#729): where clients and UniFi devices were plugged in, from
//! the Network v2 `ports/history/timeline` list, read in the controller worker's serialised pass.
//!
//! Network 11.1.61 returned wired attachment changes from a site-wide read
//! of `v2/api/site/<site>/ports/history/timeline?start=<ms>&end=<ms>`, also in narrow
//! overlapping windows; its topology lagged those moves by minutes
//! (`docs/benchmarks/unifi-network-api.md`). The timeline mixes cable moves with
//! device health and internet status. Use the parent side of each infrastructure
//! link, ignoring the reciprocal observation. Malformed moves leave a gap.
//!
//! **Bounds.** A read covers `[since, now]` oldest first, starting with one request for the
//! whole interval. Split the window if the reply has fewer entries than reported, contains
//! at least [`SPLIT_AT`] entries or exceeds [`MAX_TIMELINE_BYTES`]. If the reply is still cut
//! short at [`MIN_WINDOW_MS`], keep the available moves and record a `truncated` gap.
//! At most [`MAX_REQUESTS`] requests per site and read: the rest waits for the next read, which
//! resumes where this one stopped.
//!
//! **Outcomes.** A missing endpoint (404, 400, 405, 501) is `ports_unsupported`, a refused one
//! (401, 403) `ports_forbidden`; either makes `[since, now]` a gap. A transient failure
//! (unreachable, a timeout, another status) stops the read: what it read in full so far
//! counts, and the rest is read next time.

use std::collections::BTreeMap;

use serde_json::Value;
use tokio::time::{Instant, timeout_at};

use picket_api::unifi::{
    CLOCK_TOLERANCE_MS, ControllerError, MAX_TEXT, TopologyEvent, TopologyGap, TopologyKind, TopologySource,
    Uplink,
};

use picket_unifi::api::timeline_path;

use super::client::{ControllerClient, code};
use super::read::mac;

/// A reply with this many entries may be cut short: its window is read again in halves.
pub const SPLIT_AT: usize = 500;
/// The narrowest window split to.
pub const MIN_WINDOW_MS: i64 = 60_000;
/// Most timeline requests per site and read.
pub const MAX_REQUESTS: usize = 16;
/// Most bytes of one timeline reply.
pub const MAX_TIMELINE_BYTES: u64 = 8 << 20;

/// Whether the timeline could be read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Status {
    /// Nothing answered yet (a transient failure on the first request).
    #[default]
    Unknown,
    Readable,
    /// The gap's reason: `ports_unsupported`, `ports_forbidden` or `ports_unrecognised`.
    Unavailable(&'static str),
}

/// What one site's timeline read found.
#[derive(Debug, Default)]
pub struct Ports {
    pub events: Vec<TopologyEvent>,
    /// Read in full (or reported as a gap) from `since` to here.
    pub reached: i64,
    pub gaps: Vec<TopologyGap>,
    pub status: Status,
}

/// One parsed reply: its events within the window, and how many entries it had.
#[derive(Debug)]
pub struct Reply {
    pub events: Vec<TopologyEvent>,
    pub entries: usize,
    pub partial: bool,
    pub truncated: bool,
}

fn field<'a>(o: &'a serde_json::Map<String, Value>, names: &[&str]) -> Option<&'a Value> {
    names.iter().find_map(|n| o.get(*n).filter(|v| !v.is_null()))
}

fn text<'a>(o: &'a serde_json::Map<String, Value>, names: &[&str]) -> Option<&'a str> {
    field(o, names)?.as_str()
}

/// Unix milliseconds, and nothing that looks like seconds (before 2001) or past 5138.
fn millis(v: &Value) -> Option<i64> {
    let t = v.as_i64()?;
    (1_000_000_000_000..100_000_000_000_000).contains(&t).then_some(t)
}

fn port(v: &Value) -> Option<u16> {
    match v {
        Value::Number(n) => n.as_u64().and_then(|n| u16::try_from(n).ok()),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
    .filter(|p| *p > 0)
}

fn kind(s: &str) -> Option<TopologyKind> {
    match s.to_ascii_lowercase().as_str() {
        "connected" | "connect" | "client_connected" | "device_connected" => Some(TopologyKind::Connected),
        "disconnected" | "disconnect" | "client_disconnected" | "device_disconnected" => {
            Some(TopologyKind::Disconnected)
        }
        _ => None,
    }
}

/// One entry's event (module docs); `None`: not one this release can read.
fn entry(v: &Value, now_ms: i64, devices: &BTreeMap<String, Option<String>>) -> Option<TopologyEvent> {
    let o = v.as_object()?;
    let at_ms = millis(field(o, &["timestamp", "time"])?)?;
    let m = mac(text(o, &["client_mac", "mac"])?)?;
    let sw = mac(text(o, &["source_mac", "device_mac", "switch_mac", "sw_mac"])?)?;
    let p = port(field(o, &["port_idx", "port"])?)?;
    let kind = kind(text(o, &["event", "type", "action"])?)?;
    let id = text(o, &["external_id", "_id", "id"])
        .filter(|i| !i.is_empty() && i.len() <= 64 && !i.chars().any(char::is_control));
    let key = match id {
        Some(i) => format!("p:{i}"),
        None => format!("p:{at_ms}:{m}:{sw}:{p}:{}", kind.as_str()),
    };
    debug_assert!(key.len() <= 2 * MAX_TEXT);
    let device = devices.contains_key(&m);
    let uplink = if kind == TopologyKind::Disconnected {
        Uplink::default()
    } else {
        Uplink {
            switch_mac: Some(sw),
            port: Some(p),
            ..Default::default()
        }
    };
    Some(TopologyEvent {
        key,
        at_ms,
        mac: m,
        kind,
        source: TopologySource::History,
        device,
        name: None,
        network: None,
        wired: (!device).then_some(true),
        uplink,
        ips: vec![],
        clock_ahead: at_ms > now_ms + CLOCK_TOLERANCE_MS,
    })
}

/// A short page with a larger total can be recovered by narrowing the window.
/// A smaller total contradicts the reply, so it cannot establish coverage.
fn page(v: &Value) -> Option<(&[Value], bool)> {
    if let Some(rows) = v.as_array() {
        return Some((rows, false));
    }
    let rows = v.get("data")?.as_array()?;
    let Some(meta) = v.get("meta") else {
        return Some((rows, false));
    };
    let meta = meta.as_object()?;
    if meta.get("rc").is_some_and(|rc| rc != "ok") {
        return None;
    }
    let Some(count) = meta.get("count") else {
        return Some((rows, false));
    };
    let count = count.as_u64().or_else(|| count.as_str()?.parse().ok())?;
    let returned = rows.len() as u64;
    (count >= returned).then_some((rows, count > returned))
}

/// Parses one reply for the window `[from_ms, to_ms]`; `None`: a format this release can't read
/// (module docs). `devices`: the site's UniFi device MACs.
pub fn parse(
    v: &Value,
    from_ms: i64,
    to_ms: i64,
    now_ms: i64,
    devices: &BTreeMap<String, Option<String>>,
) -> Option<Reply> {
    let (list, truncated) = page(v)?;
    let mut events = Vec::new();
    let mut partial = false;
    for e in list {
        let Some(o) = e.as_object() else {
            partial = true;
            continue;
        };
        let ty = text(o, &["event", "type", "action"]).unwrap_or_default();
        // Health and link status share this endpoint with cable moves.
        if ty.starts_with("INTERNET_")
            || ty.starts_with("NETWORK_")
            || matches!(ty, "DEVICE_ONLINE" | "DEVICE_OFFLINE")
        {
            continue;
        }
        // Keep independent observations, but do not claim continuous coverage
        // when an unfamiliar event or a malformed move may hide a departure.
        let Some(ev) = entry(e, now_ms, devices) else {
            partial = true;
            continue;
        };
        if !(from_ms..=to_ms).contains(&ev.at_ms) {
            continue;
        }
        if ev.device || ty.starts_with("DEVICE_") {
            // A switch reports its parent on its own uplink as well. Only
            // the parent sees the port to which the child is attached.
            let parent = devices.get(&ev.mac).and_then(Option::as_deref);
            let source = text(o, &["source_mac", "device_mac", "switch_mac", "sw_mac"]).and_then(mac);
            if parent.is_none() || parent != source.as_deref() {
                // Reported by neither its parent now nor a child of it: a port it was on before
                // it moved, dropped with the window marked partial.
                let child = source
                    .as_deref()
                    .is_some_and(|s| devices.get(s).and_then(Option::as_deref) == Some(ev.mac.as_str()));
                partial |= !child;
                continue;
            }
        }
        events.push(ev);
    }
    Some(Reply {
        events,
        entries: list.len(),
        truncated,
        partial,
    })
}

fn gap(from_ms: i64, to_ms: i64, reason: &str) -> TopologyGap {
    TopologyGap {
        from_ms,
        to_ms,
        reason: reason.into(),
    }
}

/// What a failed request means (module docs): the gap reason when the timeline can't be read
/// here at all, else `None` (transient).
fn unavailable(e: &ControllerError) -> Option<&'static str> {
    match e.code.as_str() {
        code::NOT_FOUND | "http_400" | "http_405" | "http_501" => Some("ports_unsupported"),
        code::FORBIDDEN | code::UNAUTHORIZED => Some("ports_forbidden"),
        code::INCOMPATIBLE => Some("ports_unrecognised"),
        _ => None,
    }
}

/// Reads `site`'s timeline from `since_ms` to `now_ms` (module docs).
pub async fn read_ports(
    client: &ControllerClient,
    site: &str,
    since_ms: i64,
    now_ms: i64,
    devices: &BTreeMap<String, Option<String>>,
    deadline: Instant,
) -> Ports {
    let mut out = Ports {
        reached: since_ms,
        ..Default::default()
    };
    // Windows still to read, the oldest last.
    let mut todo = vec![(since_ms, now_ms.max(since_ms))];
    let mut requests = 0;
    while let Some((a, b)) = todo.pop() {
        if requests == MAX_REQUESTS || Instant::now() >= deadline {
            break;
        }
        requests += 1;
        let path = timeline_path(site, a, b);
        let Ok(response) = timeout_at(deadline, client.get::<Value>(&path, MAX_TIMELINE_BYTES)).await else {
            break;
        };
        let reply = match response {
            Ok(v) => match parse(&v, a, b, now_ms, devices) {
                Some(r) => Ok(r),
                None => Err(Some("ports_unrecognised")),
            },
            Err(e) if e.code == code::TRUNCATED => Ok(Reply {
                events: vec![],
                entries: 0,
                truncated: true,
                partial: false,
            }),
            Err(e) => {
                tracing::debug!(code = %e.code, "reading the port timeline");
                Err(unavailable(&e))
            }
        };
        match reply {
            // What was read in full stands; the rest is a gap.
            Err(Some(reason)) => {
                out.reached = now_ms.max(since_ms);
                out.gaps.push(gap(a, out.reached, reason));
                out.status = Status::Unavailable(reason);
                break;
            }
            // Transient: what was read in full stands; the rest is read next time.
            Err(None) => break,
            Ok(r) => {
                out.status = Status::Readable;
                if r.truncated || r.entries >= SPLIT_AT {
                    if b - a > MIN_WINDOW_MS {
                        let m = a + (b - a) / 2;
                        todo.push((m, b));
                        todo.push((a, m));
                        continue;
                    }
                    out.gaps.push(gap(a, b, "truncated"));
                } else if r.partial {
                    out.gaps.push(gap(a, b, "ports_unrecognised"));
                }
                out.events.extend(r.events);
                out.reached = b;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const T0: i64 = 1_800_000_000_000;

    fn devices() -> BTreeMap<String, Option<String>> {
        BTreeMap::from([("f0:00:00:00:00:02".to_string(), Some("f0:00:00:00:00:01".into()))])
    }

    #[test]
    fn a_mixed_timeline_keeps_the_parent_side_and_client_moves() {
        let v = json!([
            {"timestamp":T0,"type":"DEVICE_ONLINE"},
            {"timestamp":T0,"type":"NETWORK_OFFLINE"},
            {"timestamp":T0,"type":"INTERNET_DISCONNECTED"},
            {"timestamp":T0,"type":"DEVICE_CONNECTED","mac":"f0:00:00:00:00:01",
                "source_mac":"f0:00:00:00:00:02","port_idx":1},
            {"timestamp":T0,"type":"DEVICE_CONNECTED","mac":"f0:00:00:00:00:02",
                "source_mac":"f0:00:00:00:00:01","port_idx":7,"external_id":"device1"},
            {"timestamp":T0,"type":"CLIENT_CONNECTED","mac":"02:00:00:00:00:08",
                "source_mac":"f0:00:00:00:00:02","port_idx":9,"external_id":"client1"}
        ]);
        let r = parse(&v, T0, T0, T0, &devices()).unwrap();
        assert_eq!(r.entries, 6);
        assert!(!r.partial, "the child's side of its own uplink is no gap");
        assert_eq!(r.events.len(), 2);
        assert_eq!(r.events[0].key, "p:device1");
        assert_eq!(r.events[0].uplink.port, Some(7));
        assert_eq!(r.events[1].key, "p:client1");
        assert_eq!(r.events[1].uplink.port, Some(9));
    }

    /// A device reported on a port by a switch that is neither its parent now nor its child: a
    /// port it was on before it moved. Dropped, with the window marked partial.
    #[test]
    fn a_devices_past_port_marks_the_window_partial() {
        let v = json!([
            {"timestamp":T0,"type":"DEVICE_CONNECTED","mac":"f0:00:00:00:00:02",
                "source_mac":"f0:00:00:00:00:03","port_idx":5,"external_id":"before"},
            {"timestamp":T0,"type":"CLIENT_CONNECTED","mac":"02:00:00:00:00:08",
                "source_mac":"f0:00:00:00:00:02","port_idx":9,"external_id":"client1"}
        ]);
        let r = parse(&v, T0, T0, T0, &devices()).unwrap();
        assert!(r.partial);
        let keys: Vec<_> = r.events.iter().map(|e| e.key.as_str()).collect();
        assert_eq!(keys, ["p:client1"]);
        assert!(
            !parse(&v, T0 + 1, T0 + 2, T0, &devices()).unwrap().partial,
            "outside the window it says nothing of it"
        );
    }

    #[test]
    fn entries_become_wired_moves_with_stable_keys() {
        let v = json!({"data": [
            {"timestamp": T0 + 10, "client_mac": "AA:BB:CC:00:00:01", "device_mac": "f0:00:00:00:00:01",
             "port_idx": 7, "event": "CONNECTED"},
            {"time": T0 + 20, "mac": "f0:00:00:00:00:02", "sw_mac": "f0:00:00:00:00:01", "port": "4",
             "type": "client_disconnected", "_id": "abc"},
            {"time": T0 - 5, "mac": "aa:bb:cc:00:00:09", "sw_mac": "f0:00:00:00:00:01", "port": 2,
             "action": "connect"},
        ]});
        let r = parse(&v, T0, T0 + 100, T0, &devices()).unwrap();
        assert_eq!(r.entries, 3);
        assert_eq!(r.events.len(), 2, "outside the window: dropped");
        let c = &r.events[0];
        assert_eq!(
            c.key,
            format!("p:{}:aa:bb:cc:00:00:01:f0:00:00:00:00:01:7:connected", T0 + 10)
        );
        assert_eq!(c.kind, TopologyKind::Connected);
        assert_eq!(c.wired, Some(true));
        assert!(!c.device);
        assert_eq!(c.uplink.switch_mac.as_deref(), Some("f0:00:00:00:00:01"));
        assert_eq!(c.uplink.port, Some(7));
        assert!(!c.clock_ahead);
        assert!(
            parse(&v, T0, T0 + 100, T0 - 60_000, &devices()).unwrap().events[0].clock_ahead,
            "ahead of the edge's time by more than the tolerance"
        );
        let d = &r.events[1];
        assert_eq!(d.key, "p:abc");
        assert_eq!(d.kind, TopologyKind::Disconnected);
        assert!(d.device, "an access point moved");
        assert_eq!(d.wired, None);
        assert_eq!(d.uplink, Uplink::default());
        assert_eq!(
            parse(&v, T0, T0 + 100, T0, &devices()).unwrap().events,
            r.events,
            "the same reply gives the same keys"
        );
    }

    #[test]
    fn a_bad_row_marks_a_gap_without_discarding_other_moves() {
        let good = json!({"timestamp": T0, "client_mac": "aa:bb:cc:00:00:01", "device_mac": "f0:00:00:00:00:01",
                          "port_idx": 1, "event": "connected"});
        let mut bad = Vec::new();
        for (k, v) in [
            ("timestamp", json!(T0 / 1000)),
            ("timestamp", json!("yesterday")),
            ("client_mac", json!("not-a-mac")),
            ("device_mac", Value::Null),
            ("port_idx", json!(0)),
            ("event", json!("port_poe_changed")),
        ] {
            let mut e = good.clone();
            e[k] = v;
            bad.push(e);
        }
        assert!(parse(&json!([good.clone()]), T0, T0, T0, &devices()).is_some());
        for e in bad {
            let reply = parse(&json!([good.clone(), e.clone()]), T0, T0, T0, &devices()).unwrap();
            assert!(reply.partial, "{e}");
            assert_eq!(reply.events.len(), 1, "{e}");
        }
        let cut = json!({"meta":{"rc":"ok","count":"1"},"data":[]});
        assert!(parse(&cut, T0, T0, T0, &devices()).unwrap().truncated);
        for shape in [
            json!({"items": [good.clone()]}),
            json!({"meta":{"rc":"error"},"data":[]}),
            json!({"meta":{"rc":"ok","count":"0"},"data":[good.clone()]}),
            json!({"meta":{"count":null},"data":[]}),
            json!("x"),
            json!({"data": {"a": 1}}),
            json!(null),
        ] {
            assert!(parse(&shape, T0, T0, T0, &devices()).is_none(), "{shape}");
        }
        assert_eq!(
            parse(&json!({"data": []}), T0, T0, T0, &devices())
                .unwrap()
                .entries,
            0
        );
    }

    #[test]
    fn failures_map_to_gaps_or_retries() {
        let e = |c: &str| ControllerError::new(c, "");
        assert_eq!(unavailable(&e(code::NOT_FOUND)), Some("ports_unsupported"));
        assert_eq!(unavailable(&e("http_400")), Some("ports_unsupported"));
        assert_eq!(unavailable(&e(code::FORBIDDEN)), Some("ports_forbidden"));
        assert_eq!(unavailable(&e(code::INCOMPATIBLE)), Some("ports_unrecognised"));
        for c in [code::UNREACHABLE, code::TIMEOUT, "http_500", "http_502"] {
            assert_eq!(unavailable(&e(c)), None, "{c}");
        }
        for r in ["ports_unsupported", "ports_forbidden", "ports_unrecognised"] {
            assert!(picket_api::unifi::is_object_id(r));
        }
    }
}
