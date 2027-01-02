//! One fake UniFi Network controller for every program's tests, so a quirk found by one holds in
//! the others' tests too. [`State`] answers requests as Network 11.1.61 did when it was checked
//! against a real gateway; [`Server`] serves one over HTTPS on loopback.
//!
//! What it holds callers to, all seen on the controller:
//!
//! - The API key on every request: else 401. An unknown site is 401 on the legacy API and 404 on
//!   v2.
//! - A NAT rule: SNAT and DNAT need a translated address and MASQUERADE may have none, an `exclude`
//!   rule too; a `FIREWALL_GROUPS` filter may carry neither address, port nor network, not even
//!   empty ones, and names groups that exist; an `ADDRESS_AND_PORT` filter without an address
//!   leaves it out (an empty one is refused); `rule_index` is unique on the site. The stored rule
//!   has fields the request left out.
//! - A firewall group's name is unique and at most 64 characters. Deleting one a NAT rule still
//!   names *succeeds*, and from then on that rule can't be updated.
//! - Creations of NAT rules and WAN SLAs answer 201; deletions of them have no body.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation,
    clippy::disallowed_methods,
    reason = "a test fixture: a broken one should panic"
)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, Response};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use tokio::net::TcpListener;

use crate::api::{INTEGRATION_V1, NETWORK};

/// The API key it accepts.
pub const KEY: &str = "fixture-api-key";
/// The version it reports.
pub const VERSION: &str = "11.1.65";

/// A site's objects, as the controller holds them.
#[derive(Clone, Debug, Default)]
pub struct Site {
    pub id: String,
    /// Its id before [`Site::to_network_11`].
    pub legacy_id: Option<String>,
    pub name: String,
    pub role: String,
    pub networks: Vec<Value>,
    pub sta: Vec<Value>,
    pub users: Vec<Value>,
    pub devices: Vec<Value>,
    pub groups: Vec<Value>,
    /// `None`: no `device-tags` (404).
    pub tags: Option<Vec<Value>>,
    /// The event list (`system-log/all`), newest first; `None`: none (404).
    pub events: Option<Vec<Value>>,
    /// The wired port timeline (`v2 ports/history/timeline`), each entry with its `timestamp`;
    /// a read gets those within its `start` and `end`. `None`: none (404). The reply format is
    /// synthetic: no raw controller reply was kept.
    pub timeline: Option<Vec<Value>>,
    /// `None`: no v2 `models` (404).
    pub models: Option<Vec<Value>>,
    /// `None`: no v2 `nat` (404).
    pub nat: Option<Vec<Value>>,
    pub firewall_groups: Vec<Value>,
    pub wan_slas: Vec<Value>,
    /// `rest/setting`, each with its `key`.
    pub settings: Vec<Value>,
    /// Integration API v1 site UUID (defaults to `self.id` when `firewall_zones` is `Some`).
    pub integration_id: Option<String>,
    /// `None`: no Integration API v1 firewall endpoints (404).
    pub firewall_zones: Option<Vec<Value>>,
    /// Integration API v1 firewall policies on this site.
    pub firewall_policies: Vec<Value>,
    /// Integration API v1 policy ordering per `(src_zone_id, dst_zone_id)` pair:
    /// `(beforeSystemDefined, afterSystemDefined)`.
    pub firewall_policy_ordering: BTreeMap<(String, String), (Vec<String>, Vec<String>)>,
    /// A `PUT` without this field of a policy, or of a NAT rule's source filter, keeps it.
    pub kept_by_put: Option<&'static str>,
    /// A policy field Picket doesn't know, which is `true` where a write leaves it out.
    pub policy_default: Option<&'static str>,
}

/// Copies the field `kept` of `before` that `after` leaves out.
fn keep_field(kept: Option<&str>, before: &Value, after: &mut Value) {
    if let Some(k) = kept
        && let Some(v) = before.get(k)
        && after.get(k).is_none()
    {
        after[k] = v.clone();
    }
}

/// Sets the fields to `true` that UniFi adds to a policy where a write leaves them out.
fn add_policy_defaults(more: Option<&str>, policy: &mut Value) {
    for field in ["reportFlowEnabled"].into_iter().chain(more) {
        if policy.get(field).is_none() {
            policy[field] = true.into();
        }
    }
}

/// The id UniFi Network 11 gives the object that had `old` before, here made of its last 16 digits. The first
/// 8 have to be zeros for the way back.
pub fn new_id(old: &str) -> String {
    let h: String = old[8..].bytes().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

fn old_id(new: &str) -> String {
    let hex: Vec<char> = new.chars().filter(|c| *c != '-').collect();
    let digits = hex.chunks(2).filter_map(|p| {
        let byte = p.iter().collect::<String>();
        u8::from_str_radix(&byte, 16).ok().map(char::from)
    });
    format!("00000000{}", digits.collect::<String>())
}

fn rename(object: &mut Value, field: &str, ids: &BTreeMap<String, String>) {
    if let Some(new) = object[field].as_str().and_then(|id| ids.get(id)) {
        object[field] = new.as_str().into();
    }
}

/// Standard system-defined UniFi Zone-Based Firewall zones for tests.
pub fn standard_firewall_zones() -> Vec<Value> {
    [
        ("zone-internal", "Internal"),
        ("zone-external", "External"),
        ("zone-gateway", "Gateway"),
        ("zone-vpn", "Vpn"),
        ("zone-dmz", "Dmz"),
        ("zone-hotspot", "Hotspot"),
    ]
    .into_iter()
    .map(|(id, name)| {
        json!({
            "id": id,
            "name": name,
            "networkIds": [],
            "metadata": {"origin": "SYSTEM_DEFINED"},
        })
    })
    .collect()
}

/// Standard UniFi DPI DNS application entries for tests.
pub fn standard_dpi_applications() -> Vec<Value> {
    vec![
        json!({"id": 589_885, "name": "DNS"}),
        json!({"id": 1_310_917, "name": "DNS over TLS"}),
        json!({"id": 1_310_919, "name": "DNS over HTTPS (DoH)"}),
    ]
}

/// The controller: its sites, the requests it got, and the faults a test asks for.
#[derive(Debug, Default)]
pub struct State {
    pub sites: Vec<Site>,
    /// The device pictures, by file name; the `ETag` is the name in quotes.
    pub pictures: BTreeMap<String, Vec<u8>>,
    /// Every `If-None-Match` that came with a request for a picture.
    pub picture_checks: Vec<Option<String>>,
    /// Path suffix → status answered instead.
    pub fail: BTreeMap<String, u16>,
    /// Every request: method and path.
    pub requests: Vec<(Method, String)>,
    /// Every request's path and query string.
    pub queries: Vec<(String, String)>,
    /// Requests without the right API key.
    pub unauthorised: usize,
    /// `x-api-key` header seen on each request, in order.
    pub api_keys: Vec<Option<String>>,
    next_id: u32,
    /// Creations answer without the new object's id.
    pub anonymous_creates: bool,
    pub oversized_create: bool,
    /// Changes of a group's or tag's members are answered 200 and not made.
    pub ignore_member_changes: bool,
    /// A UniFi device's rename is made and answered 200 without a body.
    pub silent_device_rename: bool,
    /// The next NAT create is refused (500), and nothing is made.
    pub refuse_nat_create: bool,
    /// The next NAT create is made but answered 502 (an answer lost on the way).
    pub lose_nat_create: bool,
    /// NAT rules are stored with their destination filter rewritten to any port.
    pub nat_rewrite: bool,
    /// A NAT create is answered with the new rule's id, but what is listed is a copy of it
    /// under another id (an administrator copied it and deleted the original).
    pub copy_nat_create: bool,
    /// The next list read after a create fails (500).
    pub fail_read_after_create: bool,
    /// The next write (not a GET) is made, and its connection closed without a reply (the
    /// answer lost on the way).
    pub lose_write_reply: bool,
    /// The next write (not a GET) is made, and its 2xx reply carries nonempty malformed JSON.
    pub malformed_write_reply: bool,
    /// Every NAT list read is answered with this, 200.
    pub nat_list_reply: Option<Value>,
    /// One response per window, with a missing response simulating a stalled request.
    pub timeline_replies: VecDeque<Option<Value>>,
    /// The event list never answers for this page and those after it.
    pub stall_events_from: Option<u64>,
    /// The next NAT write of this method also takes Picket's prefix off the rule with this id
    /// (an administrator's edit landing during a pass).
    pub strip_on_nat: Option<(Method, String)>,
    /// Integration API v1 DPI applications (`None` falls back to [`standard_dpi_applications`]
    /// whenever at least one site has `firewall_zones.is_some()`).
    pub dpi_applications: Option<Vec<Value>>,
    /// The next firewall policy create is stored on the controller but answered 502 (lost reply).
    pub lose_firewall_policy_create: bool,
    /// Optional server-side page cap for Integration API v1 list endpoints (for pagination tests).
    pub integration_page_cap: Option<usize>,
    /// Refuse firewall policy `POST`s targeting this source zone ID with HTTP 400 (for fault
    /// isolation tests).
    pub refuse_firewall_policy_zone: Option<String>,
    /// Firewall policy writes are answered without the policy's source zone.
    pub policy_replies_without_zone: bool,
    /// One list lacks the firewall policy or NAT rule with this id, after as many lists that show it.
    pub unlisted_after: BTreeMap<String, usize>,
    /// A DELETE of the object with this id is answered 200 and not made.
    pub keep_deleted: BTreeSet<String>,
}

/// An answer: the status, and the body unless it has none.
pub type Answer = (u16, Option<Value>);

fn ok(v: Value) -> Answer {
    (200, Some(v))
}

fn status(code: u16) -> Answer {
    (code, Some(json!({})))
}

/// Whether `s` is an IPv4 network without host bits.
fn is_network(s: &str) -> bool {
    let parsed = s.split_once('/').and_then(|(addr, len)| {
        let addr: std::net::Ipv4Addr = addr.parse().ok()?;
        Some((addr.to_bits(), len.parse::<u32>().ok().filter(|len| *len <= 32)?))
    });
    parsed.is_some_and(|(addr, len)| addr.checked_shl(len).unwrap_or(0) == 0)
}

fn refused(message: &str) -> Answer {
    (400, Some(json!({"errorCode": 400, "message": message})))
}

fn legacy(data: &[Value]) -> Answer {
    ok(json!({"meta": {"rc": "ok"}, "data": data}))
}

fn legacy_error(code: u16, msg: &str) -> Answer {
    (
        code,
        Some(json!({"meta": {"rc": "error", "msg": msg}, "data": []})),
    )
}

/// Takes out of `list`, if the reply is one, what [`State::unlisted_after`] leaves out of it.
fn leave_out(list: Option<&mut Vec<Value>>, id: &str, unlisted_after: &mut BTreeMap<String, usize>) {
    let Some(list) = list else { return };
    list.retain(|x| {
        let id = x[id].as_str().unwrap_or_default();
        match unlisted_after.get_mut(id) {
            None => true,
            Some(0) => {
                unlisted_after.remove(id);
                false
            }
            Some(shown) => {
                *shown -= 1;
                true
            }
        }
    });
}

fn by_id<'a>(list: &'a mut [Value], id: &str) -> Option<&'a mut Value> {
    list.iter_mut().find(|x| x["_id"] == id)
}

fn merge(into: &mut Value, from: &Value) {
    for (k, v) in from.as_object().into_iter().flatten() {
        into[k] = v.clone();
    }
}

impl Site {
    /// Enables Integration API v1 zone-based firewall endpoints with standard zones and DPI
    /// enabled in `rest/setting`.
    pub fn enable_zone_firewall(&mut self) {
        if self.firewall_zones.is_none() {
            // A network starts in `Internal`, a VPN in `Vpn` and the gateway's WireGuard client in `External`, each
            // under its Integration API id.
            let mut zones = standard_firewall_zones();
            for n in &mut self.networks {
                if n["external_id"].is_null() {
                    n["external_id"] = format!("ext-{}", n["_id"].as_str().unwrap_or_default()).into();
                }
                let name = match n["vpn_type"].as_str() {
                    Some("wireguard-client") => "External",
                    Some(_) => "Vpn",
                    None => "Internal",
                };
                let zone = zones.iter_mut().find(|z| z["name"] == name);
                if let Some(ids) = zone.and_then(|z| z["networkIds"].as_array_mut()) {
                    ids.push(n["external_id"].clone());
                }
            }
            self.firewall_zones = Some(zones);
        }
        if !self.settings.iter().any(|s| s["key"] == "dpi") {
            self.settings.push(json!({"key": "dpi", "enabled": true}));
        }
    }

    /// What the update from UniFi Network 10 does to the ids: the site, networks, NAT rules, client groups,
    /// firewall groups and WAN SLAs get new ones, and the site and networks name their old one. The Integration API's stay.
    pub fn to_network_11(&mut self) {
        let old = std::mem::take(&mut self.id);
        self.id = new_id(&old);
        self.legacy_id = Some(old);
        for n in &mut self.networks {
            n["legacy_id"] = n["_id"].clone();
        }
        self.renumber(new_id);
    }

    /// The way back: Network 10 with a backup from before.
    pub fn to_network_10(&mut self) {
        self.renumber(old_id);
        for n in &mut self.networks {
            n.as_object_mut().map(|n| n.remove("legacy_id"));
        }
        self.id = self.legacy_id.take().unwrap_or_default();
    }

    fn renumber(&mut self, new: impl Fn(&str) -> String) {
        let mut ids = BTreeMap::new();
        let own_id = self
            .networks
            .iter_mut()
            .chain(self.nat.iter_mut().flatten())
            .chain(&mut self.firewall_groups)
            .chain(&mut self.wan_slas);
        for o in own_id {
            let id = o["_id"].as_str().unwrap_or_default().to_owned();
            o["_id"] = new(&id).into();
            ids.insert(id.clone(), new(&id));
        }
        for g in &mut self.groups {
            let id = g["id"].as_str().unwrap_or_default().to_owned();
            g["id"] = new(&id).into();
            ids.insert(id.clone(), new(&id));
        }
        for c in self.sta.iter_mut().chain(&mut self.users) {
            rename(c, "network_id", &ids);
            rename(c, "last_connection_network_id", &ids);
            for g in c["network_members_group_ids"]
                .as_array_mut()
                .into_iter()
                .flatten()
            {
                if let Some(new) = g.as_str().and_then(|id| ids.get(id)) {
                    *g = new.as_str().into();
                }
            }
        }
        for n in &mut self.networks {
            rename(n, "wan_sla", &ids);
        }
        for rule in self.nat.iter_mut().flatten() {
            rename(rule, "in_interface", &ids);
            rename(rule, "out_interface", &ids);
            for filter in ["source_filter", "destination_filter"] {
                let groups = rule[filter]["firewall_group_ids"].as_array_mut();
                for id in groups.into_iter().flatten() {
                    if let Some(new) = id.as_str().and_then(|id| ids.get(id)) {
                        *id = new.as_str().into();
                    }
                }
            }
        }
    }

    /// Moves a network to a firewall zone, by its `_id`.
    pub fn move_to_zone(&mut self, network: &str, zone: &str) {
        let id = self
            .networks
            .iter()
            .find(|n| n["_id"] == network)
            .map(|n| n["external_id"].clone())
            .unwrap_or_default();
        for z in self.firewall_zones.iter_mut().flatten() {
            let here = z["id"] == zone;
            if let Some(ids) = z["networkIds"].as_array_mut() {
                ids.retain(|n| *n != id);
                if here {
                    ids.push(id.clone());
                }
            }
        }
    }

    fn integration_site_id(&self) -> &str {
        self.integration_id.as_deref().unwrap_or(self.id.as_str())
    }

    fn policy_zone_pair(p: &Value) -> Option<(String, String)> {
        let src = p["source"]["zoneId"].as_str()?;
        let dst = p["destination"]["zoneId"].as_str()?;
        Some((src.to_owned(), dst.to_owned()))
    }

    fn is_user_defined_policy(p: &Value) -> bool {
        !p["metadata"]["origin"]
            .as_str()
            .is_some_and(|o| o.eq_ignore_ascii_case("SYSTEM_DEFINED"))
    }

    /// Ensures the `(src, dst)` ordering entry contains every current user-defined policy ID for
    /// that zone pair (appending newly seeded ones to `beforeSystemDefined` and pruning deleted
    /// ones), returning `(before, after)`.
    fn effective_policy_ordering(&mut self, src: &str, dst: &str) -> (Vec<String>, Vec<String>) {
        let pair = (src.to_owned(), dst.to_owned());
        let live_ids: Vec<String> = self
            .firewall_policies
            .iter()
            .filter(|p| Self::is_user_defined_policy(p) && Self::policy_zone_pair(p).as_ref() == Some(&pair))
            .filter_map(|p| p["id"].as_str().map(str::to_owned))
            .collect();
        let live_set: BTreeSet<&str> = live_ids.iter().map(String::as_str).collect();
        let entry = self.firewall_policy_ordering.entry(pair).or_default();
        entry.0.retain(|id| live_set.contains(id.as_str()));
        entry.1.retain(|id| live_set.contains(id.as_str()));
        let seen: BTreeSet<String> = entry.0.iter().chain(entry.1.iter()).cloned().collect();
        for id in live_ids {
            if !seen.contains(&id) {
                entry.0.push(id);
            }
        }
        entry.clone()
    }

    fn firewall_policy_refusal(&self, body: &Value) -> Option<&'static str> {
        let obj = body.as_object()?;
        for forbidden in ["id", "index", "metadata"] {
            if obj.contains_key(forbidden) {
                return Some("api.request.unknown-property");
            }
        }
        if obj.get("name").and_then(Value::as_str).is_none_or(str::is_empty) {
            return Some("missing name");
        }
        if obj["action"]["type"].as_str().is_none_or(str::is_empty) {
            return Some("missing action.type");
        }
        if obj["source"]["zoneId"].as_str().is_none_or(str::is_empty)
            || obj["destination"]["zoneId"].as_str().is_none_or(str::is_empty)
        {
            return Some("missing zoneId");
        }
        if obj["ipProtocolScope"]["ipVersion"]
            .as_str()
            .is_none_or(str::is_empty)
        {
            return Some("missing ipProtocolScope.ipVersion");
        }
        if obj["action"]["type"] == "ALLOW" {
            match obj["action"]["allowReturnTraffic"].as_bool() {
                None => return Some("missing action.allowReturnTraffic"),
                Some(true) if obj["destination"]["zoneId"] == "zone-gateway" => {
                    return Some("api.err.FirewallPolicyCreateRespondTrafficPolicyNotAllowed");
                }
                Some(_) => {}
            }
        }
        self.source_refusal(&obj["source"]["trafficFilter"])
    }

    /// Each kind of source filter takes only its own kind of network, by its Integration API id (as Network
    /// 11.1.65 does): a `NETWORK` filter no VPN.
    fn source_refusal(&self, filter: &Value) -> Option<&'static str> {
        let known = |id: &Value, vpn: Option<&str>| {
            let mut networks = self.networks.iter();
            let is = |n: &Value| match vpn {
                Some(kind) => n["vpn_type"] == kind,
                None => !n["purpose"].as_str().unwrap_or_default().contains("vpn"),
            };
            networks.any(|n| n["external_id"] == *id && is(n))
        };
        let all = |ids: &Value, vpn| {
            ids.as_array()
                .is_some_and(|ids| ids.iter().all(|id| known(id, vpn)))
        };
        let tunnel = &filter["siteToSiteVpnTunnelFilter"];
        let taken = match filter["type"].as_str() {
            Some("NETWORK") => all(&filter["networkFilter"]["networkIds"], None),
            Some("VPN_SERVER") => all(
                &filter["vpnServerFilter"]["vpnServerIds"],
                Some("wireguard-server"),
            ),
            Some("SITE_TO_SITE_VPN_TUNNEL") => {
                tunnel.get("matchOpposite").is_none()
                    && known(&tunnel["siteToSiteVpnTunnelId"], Some("ipsec-vpn"))
            }
            Some("IP_ADDRESS") => {
                let network =
                    |i: &Value| i["type"] != "SUBNET" || i["value"].as_str().is_some_and(is_network);
                let items = filter["ipAddressFilter"]["items"].as_array();
                let fine = items.is_some_and(|items| !items.is_empty() && items.iter().all(network));
                return (!fine).then_some("api.request.error");
            }
            _ => true,
        };
        (!taken).then_some("api.request.invalid-reference")
    }

    fn next_policy_index(&self) -> i64 {
        self.firewall_policies
            .iter()
            .filter_map(|p| p["index"].as_i64())
            .filter(|i| *i >= 10_000 && *i < 30_000)
            .max()
            .map_or(10_000, |m| m + 1)
    }

    fn firewall_policy_write(
        &mut self,
        method: &Method,
        id: Option<&str>,
        new_id: &str,
        body: &Value,
        lose_create: bool,
    ) -> Answer {
        match (method.as_str(), id) {
            ("POST", None) => {
                if let Some(why) = self.firewall_policy_refusal(body) {
                    return refused(why);
                }
                let mut stored = body.clone();
                stored["id"] = new_id.into();
                stored["index"] = self.next_policy_index().into();
                stored["metadata"] = json!({"origin": "USER_DEFINED"});
                add_policy_defaults(self.policy_default, &mut stored);
                if let Some(pair) = Self::policy_zone_pair(&stored) {
                    let (mut before, after) = self.effective_policy_ordering(&pair.0, &pair.1);
                    before.push(new_id.to_owned());
                    self.firewall_policy_ordering.insert(pair, (before, after));
                }
                self.firewall_policies.push(stored.clone());
                if lose_create {
                    status(502)
                } else {
                    (201, Some(stored))
                }
            }
            ("PUT", Some(id)) => {
                if let Some(why) = self.firewall_policy_refusal(body) {
                    return refused(why);
                }
                let Some(existing) = self.firewall_policies.iter_mut().find(|p| p["id"] == id) else {
                    return status(404);
                };
                let index = existing["index"].clone();
                let metadata = existing["metadata"].clone();
                let mut updated = body.clone();
                updated["id"] = id.into();
                updated["index"] = index;
                updated["metadata"] = metadata;
                keep_field(self.kept_by_put, existing, &mut updated);
                add_policy_defaults(self.policy_default, &mut updated);
                *existing = updated.clone();
                ok(updated)
            }
            ("DELETE", Some(id)) => {
                let before_len = self.firewall_policies.len();
                self.firewall_policies.retain(|p| p["id"] != id);
                if self.firewall_policies.len() == before_len {
                    return status(404);
                }
                for (before, after) in self.firewall_policy_ordering.values_mut() {
                    before.retain(|x| x != id);
                    after.retain(|x| x != id);
                }
                (200, Some(json!({})))
            }
            _ => status(404),
        }
    }

    fn firewall_policy_ordering_call(&mut self, method: &Method, query: &str, body: &Value) -> Answer {
        let arg = |k: &str| {
            query
                .split('&')
                .find_map(|p| p.strip_prefix(k)?.strip_prefix('='))
        };
        let (Some(src), Some(dst)) = (arg("sourceFirewallZoneId"), arg("destinationFirewallZoneId")) else {
            return refused("missing zone query parameters");
        };
        let (cur_before, cur_after) = self.effective_policy_ordering(src, dst);
        match method.as_str() {
            "GET" => ok(json!({
                "orderedFirewallPolicyIds": {
                    "beforeSystemDefined": cur_before,
                    "afterSystemDefined": cur_after,
                }
            })),
            "PUT" => {
                let ids_obj = &body["orderedFirewallPolicyIds"];
                let (Some(before_arr), Some(after_arr)) = (
                    ids_obj["beforeSystemDefined"].as_array(),
                    ids_obj["afterSystemDefined"].as_array(),
                ) else {
                    return refused("missing orderedFirewallPolicyIds arrays");
                };
                let before: Vec<String> = before_arr
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect();
                let after: Vec<String> = after_arr
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect();
                if before.len() != before_arr.len() || after.len() != after_arr.len() {
                    return refused("non-string policy id in ordering");
                }
                let expected: BTreeSet<&str> = cur_before
                    .iter()
                    .chain(cur_after.iter())
                    .map(String::as_str)
                    .collect();
                let mut given = BTreeSet::new();
                for id in before.iter().chain(after.iter()) {
                    if !given.insert(id.as_str()) {
                        return refused("duplicate policy id in ordering");
                    }
                }
                if given != expected {
                    return refused("ordering policy ids do not match user-defined policies for zone pair");
                }
                self.firewall_policy_ordering
                    .insert((src.to_owned(), dst.to_owned()), (before.clone(), after.clone()));
                ok(json!({
                    "orderedFirewallPolicyIds": {
                        "beforeSystemDefined": before,
                        "afterSystemDefined": after,
                    }
                }))
            }
            _ => status(404),
        }
    }

    /// Each client record's `network_members_group_ids` as the groups list it, as the controller
    /// keeps them after a membership change.
    fn sync_memberships(&mut self) {
        let groups = self.groups.clone();
        for c in self.users.iter_mut().chain(self.sta.iter_mut()) {
            let mac = c["mac"].as_str().unwrap_or("").to_ascii_lowercase();
            let ids: Vec<Value> = groups
                .iter()
                .filter(|g| {
                    g["members"].as_array().is_some_and(|m| {
                        m.iter()
                            .any(|x| x.as_str().is_some_and(|x| x.eq_ignore_ascii_case(&mac)))
                    })
                })
                .map(|g| g["id"].clone())
                .collect();
            c["network_members_group_ids"] = Value::Array(ids);
        }
    }

    /// Why the controller refuses a firewall group's name, new or changed.
    fn group_refusal(&self, name: &Value, id: Option<&str>) -> Option<&'static str> {
        let name = name.as_str().unwrap_or("");
        if name.is_empty() || name.chars().count() > 64 {
            return Some("api.err.InvalidPayload");
        }
        self.firewall_groups
            .iter()
            .any(|g| g["name"] == name && g["_id"].as_str() != id)
            .then_some("api.err.FirewallGroupExisted")
    }

    /// One object of `rest/networkconf`, `rest/setting` or `rest/firewallgroup`.
    fn rest(&mut self, method: &Method, path: &str, new_id: &str, body: &Value) -> Answer {
        let (kind, id) = path.split_once('/').map_or((path, None), |(k, id)| (k, Some(id)));
        let invalid = || legacy_error(400, "api.err.IdInvalid");
        match (method.as_str(), kind, id) {
            ("GET", "networkconf", None) => legacy(&self.networks),
            ("GET", "setting", None) => legacy(&self.settings),
            ("GET", "firewallgroup", None) => legacy(&self.firewall_groups),
            ("PUT", "networkconf", Some(id)) => by_id(&mut self.networks, id).map_or_else(invalid, |n| {
                merge(n, body);
                legacy(std::slice::from_ref(n))
            }),
            // The rules that name it are in the reply, shortened here.
            ("DELETE", "networkconf", Some(id)) => {
                if by_id(&mut self.networks, id).is_none() {
                    return invalid();
                }
                let used = |r: &&Value| r["in_interface"] == id || r["out_interface"] == id;
                if let Some(rule) = self.nat.iter().flatten().find(used) {
                    let resource = json!({"_id": rule["_id"], "description": rule["description"]});
                    let reference =
                        json!({"reference_type": "NETWORK_IS_USED_IN_NAT_RULES", "resource": resource});
                    let meta = json!({"rc": "error", "referred_resource_id": id, "reference_resources": [reference]});
                    return (400, Some(json!({"meta": meta, "data": []})));
                }
                self.networks.retain(|n| n["_id"] != id);
                legacy(&[])
            }
            ("PUT", "setting", Some(key)) => {
                let Some(s) = self.settings.iter_mut().find(|s| s["key"] == key) else {
                    return invalid();
                };
                merge(s, body);
                legacy(std::slice::from_ref(s))
            }
            ("POST", "firewallgroup", None) => {
                if let Some(code) = self.group_refusal(&body["name"], None) {
                    return legacy_error(400, code);
                }
                let mut g = body.clone();
                g["_id"] = new_id.into();
                self.firewall_groups.push(g.clone());
                legacy(&[g])
            }
            ("PUT", "firewallgroup", Some(id)) => {
                if let Some(code) = body.get("name").and_then(|n| self.group_refusal(n, Some(id))) {
                    return legacy_error(400, code);
                }
                by_id(&mut self.firewall_groups, id).map_or_else(invalid, |g| {
                    merge(g, body);
                    legacy(std::slice::from_ref(g))
                })
            }
            ("DELETE", "firewallgroup", Some(id)) => {
                if by_id(&mut self.firewall_groups, id).is_none() {
                    return invalid();
                }
                self.firewall_groups.retain(|g| g["_id"] != id);
                legacy(&[])
            }
            _ => status(404),
        }
    }

    fn sla(&mut self, method: &Method, id: Option<&str>, new_id: &str, body: &Value) -> Answer {
        // As stored: each monitor gets a number.
        let stored = |id: &str| {
            let mut o = body.clone();
            o["_id"] = id.into();
            for (i, m) in o["monitors"].as_array_mut().into_iter().flatten().enumerate() {
                m["monitor_id"] = (i + 1).into();
            }
            o
        };
        match (method.as_str(), id) {
            ("GET", None) => ok(json!(self.wan_slas)),
            ("POST", None) => {
                let o = stored(new_id);
                self.wan_slas.push(o.clone());
                (201, Some(o))
            }
            ("PUT", Some(id)) => by_id(&mut self.wan_slas, id).map_or_else(
                || status(404),
                |s| {
                    *s = stored(id);
                    ok(s.clone())
                },
            ),
            ("DELETE", Some(id)) if by_id(&mut self.wan_slas, id).is_some() => {
                self.wan_slas.retain(|s| s["_id"] != id);
                (204, None)
            }
            _ => status(404),
        }
    }

    /// Why the controller refuses `rule`, `id` being its own when it exists.
    fn nat_refusal(&self, rule: &Value, id: Option<&str>) -> Option<&'static str> {
        let address = rule.get("ip_address").and_then(Value::as_str);
        match (rule["type"].as_str(), address) {
            (Some("SNAT" | "DNAT"), None) => return Some("SNAT/DNAT must have an address/port translation"),
            (Some("MASQUERADE"), Some(_)) => {
                return Some("MASQUERADE may not have an IP address translation");
            }
            (_, Some("")) => return Some("Invalid IP Address, Subnet or Range"),
            _ => {}
        }
        for f in [&rule["source_filter"], &rule["destination_filter"]] {
            match f["filter_type"].as_str() {
                Some("FIREWALL_GROUPS") => {
                    if ["address", "port", "network_conf_id"]
                        .iter()
                        .any(|k| f.get(k).is_some())
                    {
                        return Some(
                            "Firewall Group filter may not have Address and Port or Network Configuration set",
                        );
                    }
                    let known = |id: &Value| self.firewall_groups.iter().any(|g| g["_id"] == *id);
                    if !f["firewall_group_ids"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .all(known)
                    {
                        return Some("Invalid address group");
                    }
                }
                // One address goes without a prefix; every other subnet is taken.
                Some("ADDRESS_AND_PORT")
                    if f["address"]
                        .as_str()
                        .is_some_and(|a| a.is_empty() || a.ends_with("/32")) =>
                {
                    return Some("Invalid IP Address, Subnet or Range");
                }
                _ => {}
            }
        }
        // The check of a real controller isn't known: this one finds an id from before the update.
        let ingress = rule["in_interface"].as_str().unwrap_or_default();
        if self.legacy_id.is_some()
            && !ingress.is_empty()
            && !self.networks.iter().any(|n| n["_id"] == ingress)
        {
            return Some("Invalid interface");
        }
        // Two rules without an index collide too.
        let index = |r: &Value| r["rule_index"].as_i64();
        self.nat
            .iter()
            .flatten()
            .any(|r| index(r) == index(rule) && Some(r["_id"].as_str().unwrap_or("")) != id)
            .then_some("duplicate rule_index")
    }

    fn nat(
        &mut self,
        method: &Method,
        id: Option<&str>,
        mut body: Value,
        ids: (String, Option<String>),
        rewrite: bool,
        lose: bool,
    ) -> Answer {
        if self.nat.is_none() {
            return status(404);
        }
        if matches!(method.as_str(), "POST" | "PUT")
            && let Some(why) = self.nat_refusal(&body, id)
        {
            return refused(&format!("Invalid parameters: {why}"));
        }
        let rules = self.nat.as_mut().unwrap();
        match (method.as_str(), id) {
            ("GET", None) => ok(json!(rules)),
            ("POST", None) => {
                for side in ["source_filter", "destination_filter"] {
                    if let Some(f) = body[side].as_object_mut() {
                        f.entry("firewall_group_ids").or_insert(json!([]));
                        f.entry("invert_address").or_insert(json!(false));
                        f.entry("invert_port").or_insert(json!(false));
                    }
                }
                if rewrite {
                    body["destination_filter"]["filter_type"] = "NONE".into();
                }
                let (id, copy) = ids;
                let mut stored = body.clone();
                stored["_id"] = copy.as_deref().unwrap_or(&id).into();
                rules.push(stored);
                body["_id"] = id.into();
                if lose { status(502) } else { (201, Some(body)) }
            }
            ("PUT", Some(id)) => by_id(rules, id).map_or_else(
                || status(404),
                |r| {
                    keep_field(self.kept_by_put, &r["source_filter"], &mut body["source_filter"]);
                    *r = body.clone();
                    ok(body)
                },
            ),
            ("DELETE", Some(id)) if by_id(rules, id).is_some() => {
                rules.retain(|r| r["_id"] != id);
                (200, None)
            }
            _ => status(404),
        }
    }

    fn events(&self, body: &Value) -> Answer {
        let Some(e) = &self.events else {
            return status(404);
        };
        let (Some(from), Some(to)) = (body["timestampFrom"].as_i64(), body["timestampTo"].as_i64()) else {
            return status(400);
        };
        if from > to {
            return status(400);
        }
        let filtered: Vec<&Value> = e
            .iter()
            .filter(|ev| ev["timestamp"].as_i64().is_some_and(|t| (from..=to).contains(&t)))
            .collect();
        let size = body["pageSize"].as_u64().unwrap() as usize;
        let start = (size * body["pageNumber"].as_u64().unwrap() as usize).min(filtered.len());
        let end = (start + size).min(filtered.len());
        ok(json!({"data": &filtered[start..end]}))
    }

    fn timeline(&self, query: &str) -> Answer {
        let Some(t) = &self.timeline else {
            return status(404);
        };
        let arg = |k: &str| {
            query
                .split('&')
                .find_map(|p| p.strip_prefix(k)?.strip_prefix('='))
                .and_then(|v| v.parse::<i64>().ok())
        };
        let (Some(from), Some(to)) = (arg("start"), arg("end")) else {
            return status(400);
        };
        let data: Vec<&Value> = t
            .iter()
            .filter(|e| e["timestamp"].as_i64().is_some_and(|x| (from..=to).contains(&x)))
            .collect();
        ok(json!({"data": data}))
    }

    /// The reply has the name as sent; the list then shows a cleared one as the model's.
    fn rename_device(&mut self, id: &str, body: &Value) -> Answer {
        let Some(d) = by_id(&mut self.devices, id) else {
            return status(404);
        };
        d["name"] = body["name"].clone();
        let reply = legacy(std::slice::from_ref(d));
        if d["name"] == "" {
            d["name"] = d["model"].clone();
        }
        reply
    }

    fn rename_client(&mut self, id: &str, body: &Value) -> Answer {
        let Some(u) = by_id(&mut self.users, id) else {
            return status(404);
        };
        u["name"] = body["name"].clone();
        let mac = u["mac"].as_str().unwrap_or("").to_owned();
        for c in self
            .sta
            .iter_mut()
            .filter(|c| c["mac"].as_str().is_some_and(|m| m.eq_ignore_ascii_case(&mac)))
        {
            c["name"] = body["name"].clone();
        }
        legacy(std::slice::from_ref(u))
    }

    fn update_tag(&mut self, id: &str, body: &Value) -> Answer {
        let Some(t) = by_id(self.tags.as_deref_mut().unwrap_or_default(), id) else {
            return status(404);
        };
        let (Some(add), Some(remove)) = (
            body["device_mac_additions"].as_array(),
            body["device_mac_removals"].as_array(),
        ) else {
            return status(400);
        };
        if body["name"] != t["name"] || body.get("member_device_macs").is_some() {
            return status(400);
        }
        let members = t["member_device_macs"].as_array_mut().unwrap();
        members.retain(|m| !remove.contains(m));
        members.extend(add.iter().cloned());
        ok(t.clone())
    }
}

impl State {
    pub fn new(sites: Vec<Site>) -> Self {
        Self {
            sites,
            ..Self::default()
        }
    }

    /// Answers one request with the right key, for a test without a connection. `path` may carry
    /// a query string.
    pub fn call(&mut self, method: &Method, path: &str, body: Option<&Value>) -> Answer {
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        self.log(method, path, query);
        self.answer(method, path, query, true, body.cloned().unwrap_or_default())
    }

    fn log(&mut self, method: &Method, path: &str, query: &str) {
        self.requests.push((method.clone(), path.to_owned()));
        self.queries.push((path.to_owned(), query.to_owned()));
    }

    /// What a fault, or an endpoint of no site, answers.
    fn picture(
        &mut self,
        method: &Method,
        path: &str,
        authorised: bool,
        file: &str,
        known: Option<&http::HeaderValue>,
    ) -> Response<Full<Bytes>> {
        self.picture_checks
            .push(known.map(|k| k.to_str().unwrap().to_owned()));
        let etag = format!("\"{file}\"");
        let (status, png) = match (
            self.before_sites(method, path, authorised),
            self.pictures.get(file),
        ) {
            (Some((status, _)), _) => (status, Vec::new()),
            (None, None) => (404, Vec::new()),
            (None, Some(_)) if known.is_some_and(|k| k == etag.as_str()) => (304, Vec::new()),
            (None, Some(png)) => (200, png.clone()),
        };
        Response::builder()
            .status(status)
            .header("etag", etag)
            .body(Full::new(Bytes::from(png)))
            .unwrap()
    }

    fn before_sites(&mut self, method: &Method, path: &str, authorised: bool) -> Option<Answer> {
        if !authorised {
            self.unauthorised += 1;
            return Some(status(401));
        }
        if let Some((_, code)) = self.fail.iter().find(|(k, _)| path.ends_with(k.as_str())) {
            return Some(status(*code));
        }
        let id = path.rsplit('/').next().unwrap_or_default();
        if *method == Method::DELETE && self.keep_deleted.contains(id) {
            return Some(status(200));
        }
        if path.ends_with("/nat") {
            if *method == Method::GET
                && let Some(v) = &self.nat_list_reply
            {
                return Some(ok(v.clone()));
            }
            if *method == Method::POST && std::mem::take(&mut self.refuse_nat_create) {
                return Some(status(500));
            }
        }
        if path.contains("/nat")
            && let Some((_, id)) = self.strip_on_nat.take_if(|(m, _)| m == method)
        {
            for site in &mut self.sites {
                if let Some(r) = by_id(site.nat.as_deref_mut().unwrap_or_default(), &id) {
                    r["description"] = "edited by an administrator".into();
                }
            }
        }
        let after_create = self
            .requests
            .iter()
            .rev()
            .nth(1)
            .is_some_and(|(m, _)| *m == Method::POST);
        if *method == Method::GET && after_create && std::mem::take(&mut self.fail_read_after_create) {
            return Some(status(500));
        }
        if let Some(a) = self.delete_device_tag(method, path) {
            return Some(a);
        }
        (path.strip_prefix(NETWORK) == Some("/api/self/sites")).then(|| {
            let data: Vec<Value> = self
                .sites
                .iter()
                .map(|x| {
                    let mut site = json!({"_id": x.id, "name": x.name, "desc": format!("Site {}", x.name), "role": x.role});
                    if let Some(id) = &x.legacy_id {
                        site["legacy_id"] = id.as_str().into();
                    }
                    site
                })
                .collect();
            legacy(&data)
        })
    }

    fn delete_device_tag(&mut self, method: &Method, path: &str) -> Option<Answer> {
        if *method != Method::DELETE {
            return None;
        }
        let id = path
            .strip_prefix(NETWORK)
            .and_then(|p| p.strip_prefix("/v2/api/device-tags/"))?;
        if id.is_empty() || id.contains('/') {
            return None;
        }
        let gone = self
            .sites
            .iter_mut()
            .filter_map(|site| site.tags.as_mut())
            .any(|tags| {
                let n = tags.len();
                tags.retain(|x| x["_id"] != id);
                tags.len() < n
            });
        Some(if gone { (200, None) } else { status(404) })
    }

    fn integration_page(items: &[Value], query: &str, cap: Option<usize>) -> Answer {
        let arg = |k: &str| {
            query
                .split('&')
                .find_map(|p| p.strip_prefix(k)?.strip_prefix('='))
                .and_then(|v| v.parse::<usize>().ok())
        };
        let offset = arg("offset").unwrap_or(0);
        let mut limit = arg("limit").unwrap_or(25);
        if let Some(c) = cap {
            limit = limit.min(c);
        }
        let start = offset.min(items.len());
        let end = start.saturating_add(limit).min(items.len());
        let slice = &items[start..end];
        ok(json!({
            "offset": offset,
            "limit": limit,
            "count": slice.len(),
            "totalCount": items.len(),
            "data": slice,
        }))
    }

    fn integration_v1(&mut self, method: &Method, rest: &str, query: &str, body: &Value) -> Answer {
        let enabled = self.sites.iter().any(|s| s.firewall_zones.is_some());
        if !enabled {
            return status(404);
        }
        let cap = self.integration_page_cap;
        if rest == "sites" && *method == Method::GET {
            let items: Vec<Value> = self
                .sites
                .iter()
                .filter(|s| s.firewall_zones.is_some())
                .map(|s| {
                    json!({
                        "id": s.integration_site_id(),
                        "internalReference": s.name,
                        "name": format!("Site {}", s.name),
                    })
                })
                .collect();
            return Self::integration_page(&items, query, cap);
        }
        if rest == "dpi/applications" && *method == Method::GET {
            let items = self
                .dpi_applications
                .clone()
                .unwrap_or_else(standard_dpi_applications);
            return Self::integration_page(&items, query, cap);
        }
        let Some(after_sites) = rest.strip_prefix("sites/") else {
            return status(404);
        };
        let (site_id, sub) = after_sites.split_once('/').unwrap_or((after_sites, ""));
        self.next_id += 1;
        let new_id = format!("fp-{:08x}", self.next_id);
        let lose_create = *method == Method::POST
            && sub == "firewall/policies"
            && std::mem::take(&mut self.lose_firewall_policy_create);
        if *method == Method::POST
            && sub == "firewall/policies"
            && let Some(ref bad_zone) = self.refuse_firewall_policy_zone
            && body["source"]["zoneId"].as_str() == Some(bad_zone.as_str())
        {
            return refused("zone rejected by test fault");
        }
        let hide_zone = self.policy_replies_without_zone;
        let without_zone = |(status, mut body): Answer| {
            if hide_zone && let Some(source) = body.as_mut().and_then(|b| b["source"].as_object_mut()) {
                source.remove("zoneId");
            }
            (status, body)
        };
        let Some(site) = self
            .sites
            .iter_mut()
            .find(|s| s.firewall_zones.is_some() && s.integration_site_id() == site_id)
        else {
            return status(404);
        };
        match (method.as_str(), sub) {
            ("GET", "firewall/zones") => {
                let zones = site.firewall_zones.as_deref().unwrap_or_default();
                Self::integration_page(zones, query, cap)
            }
            ("GET", "firewall/policies") => {
                // The addresses of a filter come in another order than they were sent.
                let mut policies = site.firewall_policies.clone();
                leave_out(Some(&mut policies), "id", &mut self.unlisted_after);
                for p in &mut policies {
                    let items = p.pointer_mut("/source/trafficFilter/ipAddressFilter/items");
                    items
                        .and_then(Value::as_array_mut)
                        .into_iter()
                        .for_each(|i| i.reverse());
                }
                Self::integration_page(&policies, query, cap)
            }
            ("POST", "firewall/policies") => {
                without_zone(site.firewall_policy_write(method, None, &new_id, body, lose_create))
            }
            ("GET" | "PUT", "firewall/policies/ordering") => {
                site.firewall_policy_ordering_call(method, query, body)
            }
            (_, s) if s.starts_with("firewall/policies/") => {
                let id = &s["firewall/policies/".len()..];
                if id.is_empty() || id.contains('/') {
                    return status(404);
                }
                without_zone(site.firewall_policy_write(method, Some(id), &new_id, body, false))
            }
            _ => status(404),
        }
    }

    fn answer(&mut self, method: &Method, path: &str, query: &str, authorised: bool, body: Value) -> Answer {
        if let Some(a) = self.before_sites(method, path, authorised) {
            return a;
        }
        if let Some(rest) = path
            .strip_prefix(INTEGRATION_V1)
            .and_then(|p| p.strip_prefix('/'))
        {
            return self.integration_v1(method, rest, query, &body);
        }
        self.next_id += 1;
        let new_form = self.sites.iter().any(|s| s.legacy_id.is_some());
        let mut id = format!("{:024x}", 0xa000 + self.next_id);
        if new_form {
            id = new_id(&id);
        }
        let new_id = id;
        let copy_id = self
            .copy_nat_create
            .then(|| format!("{:024x}", 0xb000 + self.next_id));
        let path = path.strip_prefix(NETWORK).unwrap_or("");
        let (path, v2) = match (path.strip_prefix("/api/s/"), path.strip_prefix("/v2/api/site/")) {
            (Some(p), _) => (p, false),
            (_, Some(p)) => (p, true),
            _ => return status(404),
        };
        let (name, rest) = path.split_once('/').unwrap_or((path, ""));
        let Some(site) = self.sites.iter_mut().find(|x| x.name == name) else {
            return if v2 {
                status(404)
            } else {
                legacy_error(401, "api.err.NoSiteContext")
            };
        };
        if !v2 {
            return match (method.as_str(), rest) {
                ("GET", "stat/sysinfo") => legacy(&[json!({"version": VERSION})]),
                ("GET", "stat/sta") => legacy(&site.sta),
                ("GET", "stat/device") => legacy(&site.devices),
                ("GET", "rest/user") => legacy(&site.users),
                ("GET", "rest/tag") => legacy_error(400, "api.err.InvalidObject"),
                (m, r) => match (m, r.strip_prefix("rest/user/"), r.strip_prefix("rest/")) {
                    ("PUT", Some(id), _) => site.rename_client(id, &body),
                    ("PUT", _, Some(d)) if d.starts_with("device/") => {
                        let reply = site.rename_device(&d[7..], &body);
                        if self.silent_device_rename {
                            (200, None)
                        } else {
                            reply
                        }
                    }
                    (_, _, Some(r)) => site.rest(method, r, &new_id, &body),
                    _ => status(404),
                },
            };
        }
        let (kind, id) = rest.split_once('/').map_or((rest, None), |(k, id)| (k, Some(id)));
        match (method.as_str(), kind, id) {
            (_, "nat", _) => {
                let lose = *method == Method::POST && std::mem::take(&mut self.lose_nat_create);
                let mut reply = site.nat(method, id, body, (new_id, copy_id), self.nat_rewrite, lose);
                let list = reply.1.as_mut().and_then(Value::as_array_mut);
                leave_out(list, "_id", &mut self.unlisted_after);
                reply
            }
            (_, "wan-slas", _) => site.sla(method, id, &new_id, &body),
            ("POST", "system-log", Some("all")) => site.events(&body),
            ("GET", "ports", Some("history/timeline")) => site.timeline(query),
            ("GET", "models", None) => site
                .models
                .as_ref()
                .map_or_else(|| status(404), |m| ok(json!({"model_list": m}))),
            ("GET", "device-tags", None) => site.tags.as_ref().map_or_else(|| status(404), |t| ok(json!(t))),
            ("POST", "device-tags", None) => match &mut site.tags {
                Some(t) if body["member_device_macs"] == json!([]) => {
                    let mut o = body;
                    o["_id"] = new_id.into();
                    t.push(o.clone());
                    ok(o)
                }
                _ => status(404),
            },
            ("PUT", "device-tags" | "network-members-group", Some(_)) if self.ignore_member_changes => {
                ok(body)
            }
            ("PUT", "device-tags", Some(id)) => site.update_tag(id, &body),
            // Network 11.1.61 serves device-tag deletion at `/v2/api/device-tags/<id>` and
            // rejects the site-prefixed DELETE route with 405.
            ("DELETE", "device-tags", Some(_)) => status(405),
            ("DELETE", "network-members-group", Some(id)) => {
                let n = site.groups.len();
                site.groups.retain(|g| g["id"] != id);
                site.sync_memberships();
                if site.groups.len() < n {
                    (204, None)
                } else {
                    status(404)
                }
            }
            ("GET", "network-members-groups", None) => ok(json!(site.groups)),
            ("POST", "network-members-group", None) => {
                let mut o = body;
                o["id"] = new_id.into();
                site.groups.push(o.clone());
                if self.oversized_create {
                    (201, Some(json!({"extra": "x".repeat(1 << 20)})))
                } else if self.anonymous_creates {
                    status(200)
                } else {
                    ok(o)
                }
            }
            ("PUT", "network-members-group", Some(id)) => {
                let Some(g) = site.groups.iter_mut().find(|g| g["id"] == id) else {
                    return status(404);
                };
                *g = body.clone();
                site.sync_memberships();
                ok(body)
            }
            _ => status(404),
        }
    }
}

/// A [`State`] served over HTTPS on loopback, until dropped.
pub struct Server {
    pub addr: SocketAddr,
    /// The CA that signed its certificate (PEM), and the leaf's SHA-256.
    pub ca_pem: String,
    pub leaf_sha256: [u8; 32],
    state: Arc<Mutex<State>>,
    pub inflight: Arc<AtomicUsize>,
    pub max_inflight: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Server {
    /// Serves `sites`, each answer `delay` late.
    pub async fn start(sites: Vec<Site>, delay: Duration) -> Self {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_cert = ca.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::new(ca, ca_key);
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let mut leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
        leaf.subject_alt_names = vec![rcgen::SanType::IpAddress("127.0.0.1".parse().unwrap())];
        let leaf_cert = leaf.signed_by(&leaf_key, &issuer).unwrap();
        let leaf_der = leaf_cert.der().to_vec();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(leaf_der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
            )
            .unwrap();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(State::new(sites)));
        let inflight = Arc::new(AtomicUsize::new(0));
        let max_inflight = Arc::new(AtomicUsize::new(0));
        let (st, inf, max) = (
            Arc::clone(&state),
            Arc::clone(&inflight),
            Arc::clone(&max_inflight),
        );
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                let (st, inf, max) = (Arc::clone(&st), Arc::clone(&inf), Arc::clone(&max));
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let svc = service_fn(move |req| {
                        let (st, inf, max) = (Arc::clone(&st), Arc::clone(&inf), Arc::clone(&max));
                        async move {
                            let n = inf.fetch_add(1, SeqCst) + 1;
                            max.fetch_max(n, SeqCst);
                            tokio::time::sleep(delay).await;
                            let r = handle(req, &st).await;
                            inf.fetch_sub(1, SeqCst);
                            r.ok_or("the reply is lost")
                        }
                    });
                    #[expect(clippy::let_underscore_must_use, reason = "the client may hang up")]
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), svc)
                        .await;
                });
            }
        });
        Self {
            addr,
            ca_pem: ca_cert.pem(),
            leaf_sha256: crate::client::sha256(&leaf_der),
            state,
            inflight,
            max_inflight,
            task,
        }
    }

    pub fn url(&self) -> String {
        format!("https://{}", self.addr)
    }

    pub fn with<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        f(&mut self.state.lock().unwrap())
    }
}

/// `None`: the connection closes without a reply ([`State::lose_write_reply`], or a request whose
/// body breaks off, which isn't logged either).
async fn handle(req: Request<Incoming>, st: &Mutex<State>) -> Option<Response<Full<Bytes>>> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().unwrap_or("").to_owned();
    let api_key = req
        .headers()
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let authorised = api_key.as_deref() == Some(KEY);
    let known = req.headers().get("if-none-match").cloned();
    let body = req.into_body().collect().await.ok()?.to_bytes();
    let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let mut lost = false;
    let mut malformed = false;
    let answer = {
        let mut s = st.lock().unwrap();
        s.api_keys.push(api_key);
        s.log(&method, &path, &query);
        if let Some(file) = path.strip_prefix(&crate::api::model_picture_path("")) {
            return Some(s.picture(&method, &path, authorised, file, known.as_ref()));
        }
        if method != Method::GET && s.lose_write_reply {
            s.lose_write_reply = false;
            lost = true;
        }
        if method != Method::GET && s.malformed_write_reply {
            s.malformed_write_reply = false;
            malformed = true;
        }
        if authorised
            && method == Method::GET
            && path.ends_with("/ports/history/timeline")
            && let Some(next) = s.timeline_replies.pop_front()
        {
            next.map(ok)
        } else if path.ends_with("/system-log/all")
            && s.stall_events_from
                .is_some_and(|p| body["pageNumber"].as_u64() >= Some(p))
        {
            None
        } else {
            Some(s.answer(&method, &path, &query, authorised, body))
        }
    };
    // A scripted stall must leave the controller free to answer the retry.
    let Some((status, body)) = answer else {
        return std::future::pending().await;
    };
    if lost {
        return None;
    }
    let body = if malformed && (200..300).contains(&status) {
        b"{malformed".to_vec()
    } else {
        body.map_or_else(Vec::new, |v| serde_json::to_vec(&v).unwrap())
    };
    Some(
        Response::builder()
            .status(status)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body)))
            .unwrap(),
    )
}
