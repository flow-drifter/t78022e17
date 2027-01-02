//! The edge's port-53 NAT rules on its controller (#729): what core's intents
//! (`requests.controller_nat`) ask of the controller, one pass at a time on the worker's one
//! connection, never from the DNS path.
//!
//! Endpoint (UniFi Network 11.1.61): `GET`/`POST /proxy/network/v2/api/site/<site>/nat`,
//! `PUT`/`DELETE …/nat/<id>`. An intent gets one network-scoped DNAT rule:
//! ingress the network's id, any source, any destination address, TCP and UDP to port 53,
//! translated to the edge's proven listener. The body Picket sends is its best
//! reading of the controller's own rules ([`desired_body`]); nothing is taken as done until a
//! read-back shows a rule with the wanted meaning ([`Rule::is_wanted`]), and a controller that
//! normalises it into anything else is reported `accepted` (with `mismatch`), never `verified`.
//!
//! - **Authority.** Only intents of the controller generation the config is in are acted on (the
//!   manifest can run ahead of the config, or behind it). Writes need core's grant for the
//!   controller the config names ([`super::may_write`]), checked again right before each write
//!   request: a pass that loses its grant stops before its next one. Core not answering to
//!   confirm the grant fails the write unsent, and the pass is retried soon.
//! - **Ownership** is proven on every pass, never assumed: a rule is Picket's only while it is
//!   listed under the id Picket recorded in the generation in force, *and* still has the
//!   `PicketEdge:DNS:` prefix in its description and the recorded network and family ([`NatRule`]).
//!   A rule is never adopted by its prefix alone. Only a create whose id Picket never learnt (its
//!   reply lost, or without one) is found by what it asked for: the one enabled rule under no id
//!   recorded in this generation that has the prefix and redirects the same network and family to
//!   the same target. If several do, none is taken (`unproven`). The id a create's reply gives is
//!   recorded at once, and from then on is the only way to the rule: a copy of it is an
//!   administrator's. A recorded rule listed with another prefix, network or family was changed
//!   outside Picket: it is released, and left to the administrator. One not listed is gone. One
//!   recorded under another generation may be on another controller: its id proves nothing here,
//!   and it stays for a person to resolve (`unproven`).
//! - **Where ownership lives.** Core keeps every rule Picket created and lists each to the edge
//!   whose controller it is on (`requests.controller_nat_rules`), so a lost `state.json` orphans
//!   none. `state.json` (`unifi_nat`) keeps only what core hasn't acknowledged yet. Both know a
//!   rule by its marker, a random key that is never written to the controller: a create waits for
//!   Core to return the marker in the manifest before sending the POST.
//! - **Administrators' rules** are never changed. One that also redirects, or excludes, the
//!   network's port-53 traffic is a `conflict`: Picket then writes nothing for that intent, and
//!   says which of them carry Picket's label without being proven Picket's.
//! - **Update in place:** a rule Picket owns that differs from what is wanted (a new listener,
//!   a drift) is put back with `PUT` under the same id, every other field as read.
//! - **Removal** happens only when core asks for it by marker ([`NatRule::remove`]), or for a
//!   second rule of an intent whose kept rule is verified: a missing intent removes nothing, so a
//!   manifest cut short or out of date can't. The rule must still be the recorded redirect, filters
//!   and target included, or it is released. The deletion counts once a read-back no longer lists
//!   the rule. An intent without a target (no proven listener) leaves an owned rule as it is, so
//!   the edge's outage keeps the redirect and its queries fail closed.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use http::Method;
use serde_json::{Value, json};

use picket_api::unifi::ControllerError;
use picket_api::unifi_nat::{
    DNS_PORT, Family, MAX_NAT_RULES, NAT_DESCRIPTION_PREFIX_COLON, NatIntent, NatResult, NatRule, NatState,
    RuleState, nat_description,
};

use picket_unifi::api::{LiveId, Meta, is_new_id, is_old_id, nat_path};
use picket_unifi::ledger::{
    LiveResource, ManagedOwner, ResourceKind, TrackedResource, UntrackedResource, find_untracked_resources,
};

use super::client::{ControllerClient, MAX_SMALL, code, decode, error};
use super::dns_firewall::added_field;
use super::ids::Ids;
use super::read::MAX_META_BYTES;

/// Where the rules core hasn't acknowledged are kept between passes and restarts. A save must
/// succeed before a create goes out.
#[async_trait]
pub trait Store: Send + Sync {
    /// Whether Core has recorded this marker for the current intent.
    fn reserved(&self, rule: &NatRule) -> bool;
    async fn save(&self, local: &BTreeMap<String, NatRule>) -> Result<(), String>;
    /// Whether the edge may still write to the controller, asked right before each write
    /// request ([`super::may_write`]).
    async fn may_write(&self) -> Result<(), ControllerError>;
    /// Whether nothing this edge knows has taken that back since, asked last right before the request
    /// goes out: waiting for a connection can take seconds.
    fn still_open(&self) -> Result<(), ControllerError>;
}

/// What a pass may do.
#[derive(Clone, Debug)]
pub struct Context {
    /// The name the controller's site's API paths use, from the last complete read.
    pub site: Option<String>,
    /// The controller generation of the config in force.
    pub generation: String,
    /// Unix seconds, for results.
    pub now: i64,
    /// Seconds on the boot clock, which `absent` is measured on: a wall clock stepped meanwhile
    /// doesn't cut the wait short.
    pub boot: i64,
    /// The creates without an id that earlier passes found no rule for, by marker, and since
    /// when (`boot`): [`Outcome::absent`] of the pass before.
    pub absent: BTreeMap<String, i64>,
    /// The rules this edge last read back as gone under this generation, by marker: core may not know yet.
    pub removed: BTreeSet<String>,
    /// [`Outcome::stuck`] of the last pass that read the rules.
    pub stuck: Stuck,
    /// The ids of the last complete read.
    pub ids: Arc<Ids>,
}

/// The rules whose filters kept a field Picket doesn't set through its last write, by `_id`: each as
/// it was read back, and the body wanted. While both stay the same, the write isn't repeated.
pub type Stuck = BTreeMap<String, (Value, Value)>;

/// How long a create without an id, whose answer was lost, stays `creating` while no rule
/// matches it: a controller may make it late, and only a rule found can be removed. A rule without an intent
/// stays recorded as long while the controller doesn't list it.
pub const LOST_CREATE_S: i64 = 10 * 60;

/// How long a recorded rule that an intent wants may be missing from the controller's lists before it is made
/// again. If only the lists lacked it, there would be two; if it is gone, the network has no DNS meanwhile.
pub const UNLISTED_S: i64 = 60;

fn family_text(f: Family) -> &'static str {
    match f {
        Family::Ipv4 => "IPV4",
        Family::Ipv6 => "IPV6",
    }
}

/// True when `desc` carries Edge's reserved DNS redirect prefix (`PicketEdge:DNS:`), leaving
/// `PicketGuard:` and administrator rules untouched.
pub fn is_edge_nat_description(desc: &str) -> bool {
    desc.starts_with(NAT_DESCRIPTION_PREFIX_COLON)
}

/// The filters of Picket's rules: any source, and port 53 of any destination.
fn filters() -> [(&'static str, Value); 2] {
    [
        (
            "source_filter",
            json!({
                "filter_type": "NONE", "address": "", "port": "", "firewall_group_ids": [],
                "invert_address": false, "invert_port": false,
            }),
        ),
        (
            "destination_filter",
            json!({
                "filter_type": "ADDRESS_AND_PORT", "port": DNS_PORT.to_string(),
                "firewall_group_ids": [], "invert_address": false, "invert_port": false,
            }),
        ),
    ]
}

/// The body of the rule Picket keeps for `intent` at `target`.
pub fn desired_body(intent: &NatIntent, target: SocketAddr) -> Value {
    let [(_, source), (_, destination)] = filters();
    json!({
        "type": "DNAT",
        "description": nat_description(intent.network_name.as_deref(), intent.family),
        "enabled": true,
        "exclude": false,
        "logging": false,
        "in_interface": intent.network,
        "ip_version": family_text(intent.family),
        "protocol": "tcp_udp",
        "ip_address": target.ip().to_canonical().to_string(),
        "port": target.port().to_string(),
        "source_filter": source,
        "destination_filter": destination,
        "setting_preference": "manual",
        "pppoe_use_base_interface": false,
    })
}

/// One NAT rule as read, by what it means for port-53 traffic.
#[derive(Clone, Debug)]
pub struct Rule {
    pub id: String,
    raw: Value,
}

fn s<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str)
}

fn flag(v: &Value, k: &str) -> bool {
    v.get(k).and_then(Value::as_bool).unwrap_or(false)
}

/// Whether a port list includes DNS. An unrecognised filter cannot rule out a conflict.
fn holds_53(ports: &str) -> Option<bool> {
    if ports.trim().is_empty() {
        return Some(true);
    }
    let mut found = false;
    for part in ports.split(',') {
        let (lo, hi) = part.split_once('-').unwrap_or((part, part));
        let lo = lo.trim().parse::<u16>().ok()?;
        let hi = hi.trim().parse::<u16>().ok()?;
        if lo == 0 || lo > hi {
            return None;
        }
        found |= (lo..=hi).contains(&DNS_PORT);
    }
    Some(found)
}

/// The translated port, as a number or text.
fn port_of(v: &Value) -> Option<u16> {
    match v.get("port")? {
        Value::Number(n) => n.as_u64().and_then(|n| u16::try_from(n).ok()),
        Value::String(t) => t.trim().parse().ok(),
        _ => None,
    }
}

impl Rule {
    /// The rule `raw`, with its network's kept id.
    fn of(mut raw: Value, ids: &Ids) -> Option<Self> {
        if let Some(Value::String(network)) = raw.get_mut("in_interface") {
            *network = ids.kept(&LiveId(std::mem::take(network)));
        }
        let id = s(&raw, "_id").or_else(|| s(&raw, "id"))?.to_string();
        picket_api::unifi::is_object_id(&id).then_some(Self { id, raw })
    }

    fn enabled(&self) -> bool {
        self.raw.get("enabled").and_then(Value::as_bool).unwrap_or(true)
    }

    pub fn description(&self) -> &str {
        s(&self.raw, "description").unwrap_or("")
    }

    fn is_dnat(&self) -> bool {
        s(&self.raw, "type").is_some_and(|t| t.eq_ignore_ascii_case("DNAT"))
    }

    /// Whether the rule can act on port-53 traffic arriving from `network` in `family`: its
    /// ingress, family, protocol and destination port don't rule that out.
    fn touches(&self, network: &str, family: Family) -> bool {
        if !self.enabled() || flag(&self.raw, "is_predefined") {
            return false;
        }
        let t = s(&self.raw, "type").unwrap_or("");
        if t.eq_ignore_ascii_case("SNAT") || t.eq_ignore_ascii_case("MASQUERADE") {
            return false;
        }
        let ingress = s(&self.raw, "in_interface").unwrap_or("");
        let ingress_ok = ingress.is_empty() || ingress == network || ingress.eq_ignore_ascii_case("all");
        let fam = s(&self.raw, "ip_version").unwrap_or("");
        let fam_ok = fam.is_empty()
            || fam.eq_ignore_ascii_case(family_text(family))
            || fam.eq_ignore_ascii_case("BOTH");
        let proto = s(&self.raw, "protocol").unwrap_or("all").to_ascii_lowercase();
        let proto_ok = proto.contains("tcp") || proto.contains("udp") || proto == "all";
        let dst = self.raw.get("destination_filter").cloned().unwrap_or(Value::Null);
        // Missing or group-based filters give no proof that port 53 is excluded.
        let port_ok = s(&dst, "port")
            .and_then(holds_53)
            .is_none_or(|includes| includes != flag(&dst, "invert_port"));
        ingress_ok && fam_ok && proto_ok && port_ok
    }

    /// The first field in use in the rule's filters that Picket's don't have ([`added_field`]).
    fn added_field(&self) -> Option<String> {
        filters()
            .iter()
            .find_map(|(k, want)| added_field(self.raw.get(k)?, want))
    }

    /// Whether the rule matches Picket's DNAT filter/protocol/port-53/target shape for
    /// `(network, family, target)`, independent of its `enabled` flag or description prefix.
    fn matches_redirect_shape(&self, network: &str, family: Family, target: SocketAddr) -> bool {
        let r = &self.raw;
        let src = r.get("source_filter").cloned().unwrap_or(Value::Null);
        let dst = r.get("destination_filter").cloned().unwrap_or(Value::Null);
        let empty = |v: &Value, k: &str| s(v, k).is_none_or(|x| x.trim().is_empty());
        let no_groups = |v: &Value| {
            v.get("firewall_group_ids")
                .and_then(Value::as_array)
                .is_none_or(Vec::is_empty)
        };
        let src_any = (s(&src, "filter_type").is_none_or(|t| t.eq_ignore_ascii_case("NONE"))
            || (s(&src, "filter_type").is_some_and(|t| t.eq_ignore_ascii_case("ADDRESS_AND_PORT"))
                && empty(&src, "address")
                && empty(&src, "port")))
            && no_groups(&src)
            && !flag(&src, "invert_address")
            && !flag(&src, "invert_port");
        let dst_53 = s(&dst, "filter_type").is_none_or(|t| !t.eq_ignore_ascii_case("NONE"))
            && s(&dst, "port").is_some_and(|p| p.trim() == DNS_PORT.to_string())
            && empty(&dst, "address")
            && no_groups(&dst)
            && !flag(&dst, "invert_address")
            && !flag(&dst, "invert_port");
        let target_ok =
            self.target_addr() == Some(SocketAddr::new(target.ip().to_canonical(), target.port()));
        self.is_dnat()
            && !flag(r, "exclude")
            && s(r, "in_interface") == Some(network)
            && s(r, "ip_version").is_some_and(|f| f.eq_ignore_ascii_case(family_text(family)))
            && s(r, "protocol").is_some_and(|p| p.eq_ignore_ascii_case("tcp_udp"))
            && src_any
            && dst_53
            && self.added_field().is_none()
            && target_ok
    }

    /// Whether the rule is exactly the redirect `intent` wants to `target`.
    pub fn is_wanted(&self, intent: &NatIntent, target: SocketAddr) -> bool {
        self.enabled() && self.matches_redirect_shape(&intent.network, intent.family, target)
    }

    /// The translation target (`ip:port`) configured on this DNAT rule, if valid.
    pub(super) fn target_addr(&self) -> Option<SocketAddr> {
        let ip = s(&self.raw, "ip_address")?
            .trim()
            .parse::<std::net::IpAddr>()
            .ok()?
            .to_canonical();
        let port = port_of(&self.raw)?;
        Some(SocketAddr::new(ip, port))
    }

    /// Whether this rule matches a tracked Edge NAT record's identity (reserved `PicketEdge:DNS:`
    /// prefix, UniFi network ID and address family), even across a network rename.
    pub(super) fn matches_identity(&self, network: &str, family: Family) -> bool {
        is_edge_nat_description(self.description())
            && s(&self.raw, "in_interface") == Some(network)
            && s(&self.raw, "ip_version").is_some_and(|f| f.eq_ignore_ascii_case(family_text(family)))
    }

    /// Whether this rule matches a tracked Edge NAT record for safe cleanup: reserved
    /// `PicketEdge:DNS:` prefix, UniFi network ID, address family, DNAT/TCP+UDP/port-53/filter
    /// invariants, and exact recorded translation target.
    pub(super) fn matches_cleanup(&self, network: &str, family: Family, target: SocketAddr) -> bool {
        is_edge_nat_description(self.description()) && self.matches_redirect_shape(network, family, target)
    }

    /// Whether this rule is a valid lost-create recovery candidate for `intent` at `target`:
    /// carries the reserved `PicketEdge:DNS:` prefix, matches network ID, family, TCP/UDP port 53,
    /// enabled DNAT state, and exact translation target.
    fn matches_lost_create(&self, intent: &NatIntent, target: SocketAddr) -> bool {
        is_edge_nat_description(self.description()) && self.is_wanted(intent, target)
    }

    /// The rule as read with the wanted fields in place: what a `PUT` sends back.
    fn updated(&self, intent: &NatIntent, target: SocketAddr) -> Value {
        let want = desired_body(intent, target);
        let mut out = self.raw.clone();
        if let (Some(o), Some(w)) = (out.as_object_mut(), want.as_object()) {
            for (k, v) in w {
                o.insert(k.clone(), v.clone());
            }
        }
        out
    }
}

/// Reads a site's NAT rules. `None`: the controller has no NAT endpoint (404).
async fn list(
    client: &ControllerClient,
    site: &str,
    ids: &Ids,
) -> Result<Option<Vec<Rule>>, ControllerError> {
    let p = nat_path(site, None);
    let r = client.call(Method::GET, &p, None, MAX_META_BYTES).await?;
    if r.status == http::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    parse_list(&p, decode(&p, &r)?, ids).map(Some)
}

/// The rules in a NAT list reply: a bare array, or an object wrapping one in `data` whose
/// `meta`, when there, says `ok` and counts every entry. The list is whole or nothing: an entry
/// without an id the API could have issued, or an id listed twice, fails it. Leaving a rule out
/// could hide an administrator's conflicting rule, or Picket's own one that a create would
/// then duplicate.
pub(super) fn parse_list(p: &str, v: Value, ids: &Ids) -> Result<Vec<Rule>, ControllerError> {
    let incompatible = |what: String| {
        ControllerError::new(
            code::INCOMPATIBLE,
            format!("{}: {what}", super::client::endpoint(p)),
        )
    };
    let not_a_list = || incompatible("the NAT list isn't a list".into());
    let arr = match v {
        Value::Array(a) => a,
        Value::Object(mut o) => {
            if let Some(m) = o.remove("meta") {
                let meta: Meta = serde_json::from_value(m).map_err(|_| not_a_list())?;
                if !meta.rc.is_empty() {
                    meta.check(p).map_err(error)?;
                }
                let Some(Value::Array(a)) = o.remove("data") else {
                    return Err(not_a_list());
                };
                meta.holds(p, a.len()).map_err(error)?;
                a
            } else {
                match o.remove("data") {
                    Some(Value::Array(a)) => a,
                    _ => return Err(not_a_list()),
                }
            }
        }
        _ => return Err(not_a_list()),
    };
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(arr.len());
    for (i, raw) in arr.into_iter().enumerate() {
        let r = Rule::of(raw, ids).ok_or_else(|| incompatible(format!("NAT rule {i} has no valid id")))?;
        if !seen.insert(r.id.clone()) {
            return Err(incompatible(format!(
                "NAT rule {} is listed twice",
                crate::diag::cap(&r.id)
            )));
        }
        out.push(r);
    }
    Ok(out)
}

/// Sends one write, once the store allows it ([`Store::may_write`]) and while it does
/// ([`Store::still_open`]); any 2xx is acceptance. UniFi gets the id its network has now.
async fn send(
    client: &ControllerClient,
    store: &dyn Store,
    method: Method,
    path: &str,
    mut body: Option<Value>,
    ids: &Ids,
) -> Result<Value, ControllerError> {
    if let Some(Value::String(network)) = body.as_mut().and_then(|b| b.get_mut("in_interface")) {
        *network = ids.live(network).0;
    }
    store.may_write().await?;
    let still = || store.still_open();
    let r = client
        .call_while(method, path, body.as_ref(), MAX_SMALL, &still)
        .await?;
    // A successful response head is acceptance. If the body was cut, empty or malformed,
    // require independent read-back and never infer the new object's id.
    if !r.status.is_success() {
        return decode(path, &r);
    }
    Ok(decode(path, &r).unwrap_or(Value::Null))
}

enum LostCreateMatch<'a> {
    One(&'a Rule),
    None,
    Ambiguous(Vec<String>),
}

/// Finds the unique unclaimed rule matching a lost create for `r`: reserved `PicketEdge:DNS:`
/// prefix, verified network ID, family, TCP/UDP port 53, enabled state, and exact translation
/// target (required: never adopt a rule without verified port and target). More than one matching
/// candidate is reported as `Ambiguous` so Picket never adopts or deletes a foreign/duplicate rule.
fn recover_lost_create<'a>(
    rules: &'a [Rule],
    r: &NatRule,
    intents: &[&NatIntent],
    claimed: &BTreeSet<String>,
) -> LostCreateMatch<'a> {
    let intent = intents
        .iter()
        .copied()
        .find(|i| i.key == r.key && i.network == r.network && i.family == r.family);
    // Prefer the persisted target written at reservation time so a listener target change between
    // a lost create and recovery still finds the rule (which `one()` then updates to the new target).
    let Some(target) = r.target.or_else(|| intent.and_then(|i| i.target)) else {
        return LostCreateMatch::None;
    };
    let mut matches: Vec<&Rule> = rules
        .iter()
        .filter(|x| !claimed.contains(&x.id))
        .filter(|x| x.enabled() && x.matches_cleanup(&r.network, r.family, target))
        .collect();
    matches.sort_by(|a, b| a.id.cmp(&b.id));
    match matches.len() {
        0 => LostCreateMatch::None,
        1 => LostCreateMatch::One(matches[0]),
        _ => LostCreateMatch::Ambiguous(matches.into_iter().take(4).map(|x| x.id.clone()).collect()),
    }
}

struct PassCtx<'a> {
    client: &'a ControllerClient,
    ctx: &'a Context,
    site: &'a str,
    intents: &'a [&'a NatIntent],
    store: &'a dyn Store,
}

struct WrittenRule {
    marker: String,
    id: Option<String>,
    target: SocketAddr,
}

/// The outcome of one pass.
#[derive(Clone, Debug, Default)]
pub struct Outcome {
    /// Per intent key of the generation in force.
    pub results: BTreeMap<String, NatResult>,
    /// Every rule Picket created that the pass knew of, by marker, as it found it.
    pub rules: BTreeMap<String, NatRule>,
    /// What `state.json` keeps after the pass: the rules core hasn't acknowledged as they are.
    pub local: BTreeMap<String, NatRule>,
    /// Live descriptions of rules observed on the controller at the end of the pass, keyed by `_id`.
    pub live_descriptions: BTreeMap<String, String>,
    /// Untracked NAT rules matching [`ManagedOwner::Edge`] (`PicketEdge:`) that are not owned by
    /// this edge. Never auto-deleted (Pass 2 alert-only detection).
    pub untracked: Vec<UntrackedResource>,
    /// Whether this pass successfully read the controller's live NAT rule list.
    pub read_ok: bool,
    /// The rules this pass took over under another id, by the one they had before.
    pub new_ids: BTreeMap<String, String>,
    /// [`Context::absent`] after this pass.
    pub absent: BTreeMap<String, i64>,
    /// [`Context::stuck`] of the next pass.
    pub stuck: Stuck,
    /// Something failed and should be retried soon.
    pub retry: bool,
}

/// Pass 2: finds live NAT rules carrying [`ManagedOwner::Edge`]'s prefix (`PicketEdge:`) whose
/// `_id` is not currently tracked or released in `tracked`.
pub fn find_untracked(
    rules: &[Rule],
    tracked: &BTreeMap<String, NatRule>,
    site: Option<&str>,
) -> Vec<UntrackedResource> {
    let live: Vec<LiveResource> = rules
        .iter()
        .map(|r| LiveResource {
            kind: ResourceKind::NatRule,
            unifi_id: r.id.clone(),
            name: r.description().to_owned(),
            site: site.map(str::to_owned),
        })
        .collect();
    // Account for every non-Removed rule with an assigned id (Owned, Unproven, Unknown, Creating,
    // and Released). A Released rule was handed over to the administrator, so it must never be
    // flagged as an untracked orphan even if its description still starts with `PicketEdge:`.
    let known: Vec<TrackedResource> = tracked
        .values()
        .filter(|r| r.state != RuleState::Removed)
        .filter_map(|r| {
            let id = r.rule_id.as_ref()?;
            Some(TrackedResource {
                logical_key: format!("nat:{}:{}", r.network, r.family.as_str()),
                kind: ResourceKind::NatRule,
                unifi_id: id.clone(),
                name: None,
                site: site.map(str::to_owned),
                marker: Some(r.marker.clone()),
                released: r.state == RuleState::Released,
                networks: BTreeMap::new(),
                extra: BTreeMap::new(),
            })
        })
        .collect();
    find_untracked_resources(ManagedOwner::Edge, &[], &live, &known)
}

/// The rules the pass works from: core's, with what this edge learnt since (a create's id, a
/// proof under the generation in force) over them. Only core asks for a removal.
fn candidates(
    ctx: &Context,
    known: &[NatRule],
    local: &BTreeMap<String, NatRule>,
) -> BTreeMap<String, NatRule> {
    let generation = ctx.generation.as_str();
    let mut out: BTreeMap<String, NatRule> = BTreeMap::new();
    for k in known.iter().take(MAX_NAT_RULES) {
        if picket_api::unifi_nat::is_marker(&k.marker) && k.state != RuleState::Removed {
            out.insert(
                k.marker.clone(),
                NatRule {
                    error: None,
                    ..k.clone()
                },
            );
        }
    }
    for (m, l) in local {
        match out.get_mut(m) {
            Some(k) => {
                if k.rule_id.is_none() {
                    k.rule_id.clone_from(&l.rule_id);
                }
                // Core may not have the id yet that UniFi gave the rule since, nor what was written to it there.
                if l.generation == generation
                    && let (Some(theirs), Some(ours)) = (&k.rule_id, &l.rule_id)
                    && other_form(theirs, ours)
                {
                    k.rule_id.clone_from(&l.rule_id);
                    k.target = l.target;
                }
                // A target that disagrees with core's is settled by the live rule
                // ([`follow_live_targets`]). A create without an id takes the local one: the edge
                // saves a create's target before sending it, so it is the last one this edge sent,
                // which a create whose reply was lost is found at ([`prove`]).
                if k.target.is_none() || (k.rule_id.is_none() && l.target.is_some()) {
                    k.target = l.target;
                }
                if l.generation == generation {
                    k.generation.clone_from(&l.generation);
                }
            }
            None => {
                out.insert(
                    m.clone(),
                    NatRule {
                        remove: false,
                        ..l.clone()
                    },
                );
            }
        }
    }
    for (_, r) in out.iter_mut().filter(|(m, _)| ctx.removed.contains(*m)) {
        r.state = RuleState::Removed;
    }
    out
}

/// Takes a target this edge recorded since core's acknowledgement (`local`) over core's when the
/// live rule under the same id and generation is Picket's rule at that target. When the two
/// stored targets disagree, neither is fresher by where it is stored: core's may lag a write this
/// edge made, and a local one may be left over by a save that failed after core moved on. Picket
/// wrote both to this rule, so the one the rule carries now is its latest write. A rule carrying
/// neither keeps core's: it was changed outside Picket, and its removal is declined. Only rules of
/// the controller this pass reads (`generation`) are settled.
fn follow_live_targets(
    generation: &str,
    local: &BTreeMap<String, NatRule>,
    rules: &[Rule],
    recorded: &mut BTreeMap<String, NatRule>,
) {
    for (m, r) in recorded.iter_mut() {
        let (Some(l), Some(id)) = (local.get(m), r.rule_id.as_deref()) else {
            continue;
        };
        let Some(target) = l.target else {
            continue;
        };
        if r.target == Some(target)
            || r.generation != generation
            || l.rule_id.as_deref() != Some(id)
            || l.generation != r.generation
        {
            continue;
        }
        if rules
            .iter()
            .any(|x| x.id == id && x.matches_cleanup(&r.network, r.family, target))
        {
            r.target = Some(target);
        }
    }
}

/// Whether a rule still waits to be found ([`unlisted`]) and is looked for again soon. Forgets the others' waits.
fn still_waits(rules: &BTreeMap<String, NatRule>, absent: &mut BTreeMap<String, i64>) -> bool {
    absent.retain(|m, _| {
        let state = rules.get(m).map(|r| r.state);
        matches!(state, Some(RuleState::Creating | RuleState::Owned))
    });
    !absent.is_empty() || rules.values().any(|r| r.state == RuleState::Creating)
}

/// One pass over `intents` and every rule Picket created (`known`: core's list; `local`: what
/// `state.json` holds that core hasn't acknowledged).
pub async fn reconcile(
    client: &ControllerClient,
    ctx: &Context,
    intents: &[NatIntent],
    known: &[NatRule],
    local: &BTreeMap<String, NatRule>,
    store: &dyn Store,
) -> Outcome {
    let intents: Vec<&NatIntent> = intents
        .iter()
        .filter(|i| i.generation == ctx.generation)
        .collect();
    let mut out = Outcome {
        rules: candidates(ctx, known, local),
        local: local.clone(),
        absent: ctx.absent.clone(),
        ..Default::default()
    };
    let wanted: BTreeSet<&str> = intents.iter().map(|i| i.key.as_str()).collect();
    'site: {
        if intents.is_empty() && out.rules.is_empty() {
            break 'site;
        }
        let fail_all = |out: &mut Outcome, state: NatState, e: ControllerError| {
            for i in &intents {
                out.results.insert(
                    i.key.clone(),
                    NatResult {
                        target: i.target,
                        state,
                        key: i.key.clone(),
                        generation: ctx.generation.clone(),
                        family: i.family,
                        error: Some(e.clone()),
                        at: ctx.now,
                        ..Default::default()
                    },
                );
            }
            // One read back as gone before stays so.
            for r in out.rules.values_mut().filter(|r| r.state != RuleState::Removed) {
                r.state = RuleState::Unknown;
                r.error = Some(e.clone());
                r.at = ctx.now;
            }
        };
        let Some(name) = ctx.site.clone() else {
            fail_all(
                &mut out,
                NatState::Failed,
                ControllerError::new(code::NOT_FOUND, "no complete read of the controller's site yet"),
            );
            out.retry |= !intents.is_empty();
            break 'site;
        };
        let mut rules = match list_known(client, ctx, &name, &out.rules).await {
            Ok(Some(r)) => {
                out.read_ok = true;
                r
            }
            Ok(None) => {
                fail_all(
                    &mut out,
                    NatState::Unsupported,
                    ControllerError::new(code::UNSUPPORTED, "this controller has no NAT rule endpoint"),
                );
                break 'site;
            }
            Err(e) => {
                fail_all(&mut out, NatState::Failed, e);
                out.retry = true;
                break 'site;
            }
        };
        follow_live_targets(&ctx.generation, local, &rules, &mut out.rules);
        out.new_ids = prove(ctx, &intents, &rules, &mut out.rules, &mut out.absent);
        let pass = PassCtx {
            client,
            ctx,
            site: &name,
            intents: &intents,
            store,
        };
        for intent in &intents {
            let r = one(&pass, intent, &mut rules, &mut out).await;
            out.retry |= r.state == NatState::Failed || r.state == NatState::Accepted;
            out.results.insert(intent.key.clone(), r);
        }
        // Removals core asked for, and duplicates of an intent's rule.
        // The rule kept, once it is read back as wanted: until then another may be the one that works.
        let mut primary: BTreeMap<String, String> = BTreeMap::new();
        for i in &intents {
            if let Some(r) = out.results.get(&i.key)
                && r.state == NatState::Verified
                && let Some(id) = r.rule_id.clone()
            {
                primary.insert(i.key.clone(), id);
            }
        }
        let gone: Vec<String> = out
            .rules
            .iter()
            .filter(|(_, r)| r.state == RuleState::Owned)
            .filter(|(_, r)| {
                if wanted.contains(r.key.as_str()) {
                    // An intent still wants the key: only a second rule for it goes.
                    primary
                        .get(&r.key)
                        .is_some_and(|id| Some(id) != r.rule_id.as_ref())
                } else {
                    r.remove
                }
            })
            .map(|(m, _)| m.clone())
            .collect();
        for m in gone {
            // A duplicate goes only while the rule kept for its intent is still listed as
            // wanted: one changed meanwhile may leave the duplicate the one that works.
            let dup_of = out
                .rules
                .get(&m)
                .and_then(|r| intents.iter().find(|i| i.key == r.key))
                .copied();
            if let Some(intent) = dup_of
                && !still_kept(client, ctx, &name, intent, &intents, &mut rules, &mut out).await
            {
                out.retry = true;
                continue;
            }
            remove(&pass, &m, &mut rules, &mut out).await;
        }
        out.retry |= still_waits(&out.rules, &mut out.absent);
        out.untracked = find_untracked(&rules, &out.rules, Some(&name));
        out.live_descriptions = rules
            .iter()
            .map(|r| (r.id.clone(), r.description().to_owned()))
            .collect();
    }
    // What core hasn't acknowledged stays on disk; a rule read back as gone or released goes.
    // A pass that read no rules learnt nothing: a target only `local` holds waits there for a
    // read ([`follow_live_targets`]).
    let acked: BTreeMap<&str, &NatRule> = known.iter().map(|k| (k.marker.as_str(), k)).collect();
    let local_after: BTreeMap<String, NatRule> = if out.read_ok {
        out.rules
            .iter()
            .filter(|(_, r)| {
                matches!(
                    r.state,
                    RuleState::Owned | RuleState::Creating | RuleState::Unknown
                )
            })
            // What only `local` holds of a rule that isn't listed waits for it too.
            .map(|(m, r)| (m, out.absent.get(m).and(local.get(m)).unwrap_or(r)))
            .filter(|(m, r)| {
                acked.get(m.as_str()).is_none_or(|k| {
                    k.rule_id != r.rule_id || k.generation != r.generation || k.target != r.target
                })
            })
            .map(|(m, r)| {
                (
                    m.clone(),
                    NatRule {
                        remove: false,
                        error: None,
                        ..r.clone()
                    },
                )
            })
            .collect()
    } else {
        unread_targets(&mut out.rules, &acked);
        local.clone()
    };
    if local_after != out.local {
        match store.save(&local_after).await {
            Ok(()) => out.local = local_after,
            Err(e) => tracing::warn!("saving the NAT rules core hasn't acknowledged: {e}"),
        }
    }
    out
}

/// What a pass that couldn't read the rules reports of their targets. It doesn't know which target
/// a rule core acknowledged carries: it reports only one core hasn't acknowledged (`acked`), and
/// core keeps the one it recorded, which may be newer than the one it last sent this edge.
fn unread_targets(recorded: &mut BTreeMap<String, NatRule>, acked: &BTreeMap<&str, &NatRule>) {
    for (m, r) in recorded.iter_mut() {
        if acked.get(m.as_str()).is_some_and(|k| k.target == r.target) {
            r.target = None;
        }
    }
}

/// [`list`], unless UniFi gave its rules new ids since they were `recorded` and no complete read has shown the
/// networks' yet: every rule would count as gone, and be made a second time.
async fn list_known(
    client: &ControllerClient,
    ctx: &Context,
    site: &str,
    recorded: &BTreeMap<String, NatRule>,
) -> Result<Option<Vec<Rule>>, ControllerError> {
    let rules = list(client, site, &ctx.ids).await?;
    let unread = |r: &Vec<Rule>| !ctx.ids.renumbered() && new_ids_unread(&ctx.generation, recorded, r);
    if rules.as_ref().is_some_and(unread) {
        return Err(ControllerError::new(
            code::INCONSISTENT,
            "UniFi gave its rules new ids, and no complete read has shown the networks' yet",
        ));
    }
    Ok(rules)
}

/// Whether UniFi gave its rules new ids since they were `recorded` under `generation`.
fn new_ids_unread(generation: &str, recorded: &BTreeMap<String, NatRule>, rules: &[Rule]) -> bool {
    let unlisted = |id: &&str| is_old_id(id) && !rules.iter().any(|x| x.id == **id);
    recorded
        .values()
        .filter(|r| r.generation == generation)
        .filter_map(|r| r.rule_id.as_deref())
        .any(|id| unlisted(&id))
        && rules.iter().any(|x| is_new_id(&x.id))
}

/// Whether one is an id from before UniFi Network 11, and the other one of its own.
fn other_form(a: &str, b: &str) -> bool {
    is_old_id(a) && is_new_id(b) || is_new_id(a) && is_old_id(b)
}

/// The rule that `id`, which UniFi no longer lists, is now, after the update to Network 11 or back from it: the
/// only one with an id of the other form, not in `known`, that has Picket's prefix and redirects the same network and family to the same target.
pub(super) fn renumbered<'a>(
    rules: &'a [Rule],
    id: &str,
    known: &BTreeSet<String>,
    network: &str,
    family: Family,
    target: SocketAddr,
) -> Option<&'a Rule> {
    let mut same =
        maybe_renumbered(rules, id, network, family, Some(target)).filter(|x| !known.contains(&x.id));
    same.next().filter(|_| same.next().is_none())
}

/// The rules of which each can be what `id` is now ([`renumbered`]): more than one if somebody copied it. Without a
/// `target`, those for the network and family, whatever they redirect to.
pub(super) fn maybe_renumbered<'a>(
    rules: &'a [Rule],
    id: &str,
    network: &str,
    family: Family,
    target: Option<SocketAddr>,
) -> impl Iterator<Item = &'a Rule> {
    let forms = rules.iter().filter(move |x| other_form(id, &x.id));
    forms.filter(move |x| match target {
        Some(target) => x.matches_cleanup(network, family, target),
        None => x.matches_identity(network, family),
    })
}

/// The state of the recorded rule `r`, which the controller doesn't list. One such list says nothing yet of a
/// lost create, or of a rule without an intent: Core may still hold it, for a network that UniFi leaves out, or
/// want it deleted once it is listed. One that an intent wants is made again sooner.
fn unlisted(
    ctx: &Context,
    intents: &[&NatIntent],
    absent: &mut BTreeMap<String, i64>,
    marker: &str,
    r: &NatRule,
) -> RuleState {
    let (waiting, wait_s) = match r.rule_id {
        _ if r.state == RuleState::Removed => return RuleState::Removed,
        None => (RuleState::Creating, LOST_CREATE_S),
        Some(_) if intents.iter().all(|i| i.key != r.key) => (RuleState::Owned, LOST_CREATE_S),
        Some(_) => (RuleState::Owned, UNLISTED_S),
    };
    let since = *absent.entry(marker.to_owned()).or_insert(ctx.boot);
    if ctx.boot.saturating_sub(since) < wait_s {
        waiting
    } else {
        RuleState::Removed
    }
}

/// Proves each rule Picket recorded against the rules listed now. Ownership requires matching
/// controller generation, controller ID, reserved `PicketEdge:DNS:` prefix, network ID, and
/// family so replacement controllers reusing IDs can never have foreign rules mutated or deleted.
///
/// Returns the rules it took over under another id ([`renumbered`]), by the one they had before.
fn prove(
    ctx: &Context,
    intents: &[&NatIntent],
    rules: &[Rule],
    recorded: &mut BTreeMap<String, NatRule>,
    absent: &mut BTreeMap<String, i64>,
) -> BTreeMap<String, String> {
    let mut new_ids = BTreeMap::new();
    let mut claimed: BTreeSet<String> = BTreeSet::new();
    let known: BTreeSet<String> = recorded.values().filter_map(|r| r.rule_id.clone()).collect();
    // Pass 1: prove entries that already have a controller rule ID under the current generation.
    for (m, r) in recorded.iter_mut() {
        let Some(id) = r.rule_id.as_deref() else {
            continue;
        };
        r.at = ctx.now;
        r.error = None;
        if r.generation != ctx.generation {
            r.state = RuleState::Unproven;
            r.error = Some(ControllerError::new(
                "unproven",
                format!(
                    "rule {id} was created under another controller connection and cannot be proven on this one; verify and remove it in UniFi, then dismiss it"
                ),
            ));
            continue;
        }
        match rules.iter().find(|x| x.id == id) {
            Some(x) if x.matches_identity(&r.network, r.family) => {
                absent.remove(m);
                claimed.insert(x.id.clone());
                if r.target.is_none()
                    && let Some(target) = x.target_addr()
                {
                    r.target = Some(target);
                }
                r.state = RuleState::Owned;
            }
            Some(x) => {
                absent.remove(m);
                claimed.insert(x.id.clone());
                r.state = RuleState::Released;
                r.error = Some(ControllerError::new(
                    "released",
                    format!(
                        "rule {} was changed outside Picket (prefix, network or family changed); Picket leaves it to the administrator",
                        x.id
                    ),
                ));
            }
            None => {
                let new = r
                    .target
                    .and_then(|t| renumbered(rules, id, &known, &r.network, r.family, t))
                    .filter(|x| !claimed.contains(&x.id));
                if let Some(x) = new {
                    absent.remove(m);
                    claimed.insert(x.id.clone());
                    new_ids.insert(id.to_owned(), x.id.clone());
                    r.rule_id = Some(x.id.clone());
                    r.state = RuleState::Owned;
                } else {
                    r.state = unlisted(ctx, intents, absent, m, r);
                }
            }
        }
    }
    // Pass 2: recover lost creates (rule_id == None) only under the current controller generation.
    for (m, r) in recorded.iter_mut() {
        if r.rule_id.is_some() {
            continue;
        }
        r.at = ctx.now;
        r.error = None;
        if r.generation != ctx.generation {
            r.state = RuleState::Unproven;
            r.error = Some(ControllerError::new(
                "unproven",
                "rule (id never known) was created under another controller connection and isn't on this one; remove it on the controller that connection reached, then dismiss it",
            ));
            continue;
        }
        match recover_lost_create(rules, r, intents, &claimed) {
            LostCreateMatch::One(x) => {
                absent.remove(m);
                claimed.insert(x.id.clone());
                r.rule_id = Some(x.id.clone());
                if let Some(target) = x.target_addr() {
                    r.target = Some(target);
                }
                r.state = RuleState::Owned;
            }
            LostCreateMatch::Ambiguous(ids) => {
                absent.remove(m);
                r.state = RuleState::Unproven;
                r.error = Some(ControllerError::new(
                    "ambiguous",
                    format!(
                        "multiple matching PicketEdge:DNS rules ({}) found for lost create; remove duplicates in UniFi then dismiss",
                        ids.join(", ")
                    ),
                ));
            }
            LostCreateMatch::None => {
                r.state = unlisted(ctx, intents, absent, m, r);
            }
        }
    }
    new_ids
}

/// [`prove`] against a read-back, for every rule but `written` (the one just written, which
/// the read-back itself decides): one whose prefix went meanwhile is never written to again.
fn reprove(
    ctx: &Context,
    intents: &[&NatIntent],
    rules: &[Rule],
    recorded: &mut BTreeMap<String, NatRule>,
    absent: &mut BTreeMap<String, i64>,
    written: &str,
) {
    // A read-back for another mutation must not cancel a pending reservation.
    let mut kept = BTreeMap::new();
    recorded.retain(|marker, rule| {
        if marker == written || rule.state == RuleState::Creating {
            kept.insert(marker.clone(), rule.clone());
            return false;
        }
        true
    });
    prove(ctx, intents, rules, recorded, absent);
    recorded.extend(kept);
}

/// Reads the NAT list again before a duplicate of `intent`'s rule goes: whether the rule the
/// pass verified for it is still listed as Picket's and as wanted.
async fn still_kept(
    client: &ControllerClient,
    ctx: &Context,
    name: &str,
    intent: &NatIntent,
    intents: &[&NatIntent],
    rules: &mut Vec<Rule>,
    out: &mut Outcome,
) -> bool {
    let Ok(Some(now)) = list(client, name, &ctx.ids).await else {
        return false;
    };
    reprove(ctx, intents, &now, &mut out.rules, &mut out.absent, "");
    *rules = now;
    let Some(res) = out.results.get(&intent.key) else {
        return false;
    };
    let (Some(target), Some(id)) = (intent.target, &res.rule_id) else {
        return false;
    };
    rules
        .iter()
        .any(|r| r.id == *id && is_edge_nat_description(r.description()) && r.is_wanted(intent, target))
}

/// Removes the owned rule `marker` and reads the removal back.
async fn remove(pass: &PassCtx<'_>, marker: &str, rules: &mut Vec<Rule>, out: &mut Outcome) {
    // Proven again since the pass chose it: an earlier removal's read-back may have found that an
    // administrator changed the rule.
    let Some((id, network, family, recorded_target)) = out
        .rules
        .get(marker)
        .filter(|r| r.state == RuleState::Owned && r.generation == pass.ctx.generation)
        // One that isn't listed waits ([`unlisted`]).
        .filter(|_| !out.absent.contains_key(marker))
        .and_then(|r| {
            r.rule_id
                .clone()
                .map(|id| (id, r.network.clone(), r.family, r.target))
        })
    else {
        return;
    };
    let set = |out: &mut Outcome, state: RuleState, e: Option<ControllerError>| {
        if let Some(r) = out.rules.get_mut(marker) {
            r.state = state;
            r.error = e;
        }
    };
    let Some(recorded_target) = recorded_target else {
        set(
            out,
            RuleState::Unproven,
            Some(ControllerError::new(
                "unproven",
                format!(
                    "rule {id} has no recorded Picket target and cannot be proven safe to delete; verify and remove it in UniFi, then dismiss it"
                ),
            )),
        );
        return;
    };
    if let Some(live) = rules.iter().find(|r| r.id == id)
        && !live.matches_cleanup(&network, family, recorded_target)
    {
        set(
            out,
            RuleState::Released,
            Some(ControllerError::new(
                "released",
                format!(
                    "rule {id} was changed outside Picket (filter, protocol, port or target changed); Picket leaves it to the administrator"
                ),
            )),
        );
        return;
    }
    // Core shows a removal's error as something to look for in UniFi, which one it called off isn't.
    let failure = |e: ControllerError| {
        let called_off = matches!(e.code.as_str(), code::NOT_GRANTED | code::UNCONFIRMED);
        (!called_off).then_some(e)
    };
    if let Err(e) = pass.store.may_write().await {
        set(out, RuleState::Owned, failure(e));
        out.retry = true;
        return;
    }
    match send(
        pass.client,
        pass.store,
        Method::DELETE,
        &nat_path(pass.site, Some(&id)),
        None,
        &pass.ctx.ids,
    )
    .await
    {
        Ok(_) => {}
        Err(e) if e.code == code::NOT_FOUND => {}
        Err(e) => {
            set(out, RuleState::Owned, failure(e));
            out.retry = true;
            return;
        }
    }
    // Read back: the deletion counts only once the rule is no longer listed.
    match list(pass.client, pass.site, &pass.ctx.ids).await {
        Ok(Some(after)) if !after.iter().any(|r| r.id == id) => {
            reprove(
                pass.ctx,
                pass.intents,
                &after,
                &mut out.rules,
                &mut out.absent,
                marker,
            );
            *rules = after;
            set(out, RuleState::Removed, None);
        }
        Ok(after) => {
            set(
                out,
                RuleState::Owned,
                Some(ControllerError::new(
                    code::MISMATCH,
                    "the rule is still listed after its deletion",
                )),
            );
            if let Some(after) = after {
                reprove(
                    pass.ctx,
                    pass.intents,
                    &after,
                    &mut out.rules,
                    &mut out.absent,
                    marker,
                );
                *rules = after;
            }
            out.retry = true;
        }
        Err(e) => {
            set(out, RuleState::Owned, Some(e));
            out.retry = true;
        }
    }
}

/// Text naming the conflicting rules that carry Picket's label without being proven Picket's.
fn labelled(others: &[&Rule]) -> Option<ControllerError> {
    let ids: Vec<&str> = others
        .iter()
        .filter(|r| ManagedOwner::Edge.matches_name(r.description()))
        .map(|r| r.id.as_str())
        .take(4)
        .collect();
    (!ids.is_empty()).then(|| {
        ControllerError::new(
            "conflict",
            format!(
                "rule {} carries Picket's label but isn't proven Picket's (made under another controller connection, changed or copied): remove it in UniFi",
                ids.join(", ")
            ),
        )
    })
}

fn next_rule_index(rules: &[Rule]) -> Option<u64> {
    // Network assigns zero when the index is absent. IPv4 and IPv6
    // share the site's numbering. Use the complete list read this pass.
    rules
        .iter()
        .try_fold(0_u64, |highest, rule| {
            let i = match rule.raw.get("rule_index") {
                None => 0,
                Some(value) => value.as_u64()?,
            };
            Some(highest.max(i))
        })
        .and_then(|i| i.checked_add(1))
}

fn reservation(out: &Outcome, intent: &NatIntent, now: i64) -> NatRule {
    // After a complete list shows no matching rule, resume the same
    // id-less reservation. Never reuse a marker with a known id.
    let marker = out
        .rules
        .values()
        .find(|r| {
            r.key == intent.key
                && r.edge == intent.edge
                && r.network == intent.network
                && r.family == intent.family
                && r.generation == intent.generation
                && !r.remove
                && r.rule_id.is_none()
                && matches!(r.state, RuleState::Removed | RuleState::Creating)
        })
        .map_or_else(picket_api::ids::new_id64, |r| r.marker.clone());
    NatRule {
        marker,
        key: intent.key.clone(),
        generation: intent.generation.clone(),
        edge: intent.edge.clone(),
        network: intent.network.clone(),
        family: intent.family,
        rule_id: None,
        target: intent.target,
        remove: false,
        state: RuleState::Creating,
        error: None,
        at: now,
    }
}

async fn write_nat_rule(
    pass: &PassCtx<'_>,
    intent: &NatIntent,
    target: SocketAddr,
    own: Option<&(String, Rule)>,
    rules: &[Rule],
    out: &mut Outcome,
    res: &mut NatResult,
) -> Option<WrittenRule> {
    if let Err(e) = pass.store.may_write().await {
        res.error = Some(e);
        return None;
    }
    let (marker, written) = match own {
        Some((m, r)) => {
            let id = r.id.clone();
            let w = send(
                pass.client,
                pass.store,
                Method::PUT,
                &nat_path(pass.site, Some(&id)),
                Some(r.updated(intent, target)),
                &pass.ctx.ids,
            )
            .await
            .map(|_| id);
            (m.clone(), w)
        }
        None => {
            let Some(index) = next_rule_index(rules) else {
                res.state = NatState::Failed;
                res.error = Some(ControllerError::new(code::INCOMPATIBLE, "invalid NAT rule index"));
                return None;
            };
            let rec = reservation(out, intent, pass.ctx.now);
            let marker = rec.marker.clone();
            let mut local = out.local.clone();
            local.insert(marker.clone(), rec.clone());
            if let Err(e) = pass.store.save(&local).await {
                res.state = NatState::Failed;
                res.error = Some(ControllerError::new("state", crate::diag::truncate(&e, 128)));
                return None;
            }
            out.local = local;
            let reserved = pass.store.reserved(&rec);
            out.rules.insert(marker.clone(), rec);
            res.marker = Some(marker.clone());
            if !reserved {
                res.state = NatState::Missing;
                out.retry = true;
                return None;
            }
            let mut body = desired_body(intent, target);
            body["rule_index"] = json!(index);
            out.absent.remove(&marker);
            let w = send(
                pass.client,
                pass.store,
                Method::POST,
                &nat_path(pass.site, None),
                Some(body),
                &pass.ctx.ids,
            )
            .await
            .map(|v| {
                let v = match v {
                    Value::Array(mut a) if !a.is_empty() => a.swap_remove(0),
                    v => v.get("data").and_then(|d| d.get(0)).cloned().unwrap_or(v),
                };
                s(&v, "_id").or_else(|| s(&v, "id")).unwrap_or("").to_string()
            });
            (marker, w)
        }
    };
    let id = match written {
        Ok(id) => Some(id).filter(|i| picket_api::unifi::is_object_id(i)),
        Err(e) => {
            res.state = NatState::Failed;
            res.error = Some(e);
            return None;
        }
    };
    // An accepted write is Picket's latest to the rule, an update's as much as a create's: its
    // target is recorded and saved at once, whatever core acknowledged, so that a read-back that
    // fails or lags leaves no older target recorded for the rule.
    if let Some(i) = &id
        && let Some(rec) = out.rules.get_mut(&marker)
    {
        rec.rule_id = Some(i.clone());
        rec.target = Some(target);
        let mut local = out.local.clone();
        local.insert(
            marker.clone(),
            NatRule {
                remove: false,
                error: None,
                ..rec.clone()
            },
        );
        match pass.store.save(&local).await {
            Ok(()) => out.local = local,
            Err(e) => tracing::warn!("saving a NAT rule's id and target: {e}"),
        }
    }
    Some(WrittenRule { marker, id, target })
}

async fn verify_written_nat_rule(
    pass: &PassCtx<'_>,
    intent: &NatIntent,
    written: &WrittenRule,
    rules: &mut Vec<Rule>,
    out: &mut Outcome,
    res: &mut NatResult,
) {
    let after = match list(pass.client, pass.site, &pass.ctx.ids).await {
        Ok(Some(a)) => a,
        Ok(None) => {
            res.state = NatState::Accepted;
            res.error = Some(ControllerError::new(
                code::NOT_FOUND,
                "the NAT list is gone after the write",
            ));
            return;
        }
        Err(e) => {
            res.state = NatState::Accepted;
            res.error = Some(e);
            return;
        }
    };
    let claimed_other: BTreeSet<String> = out
        .rules
        .iter()
        .filter(|(m, r)| m.as_str() != written.marker && r.state != RuleState::Removed)
        .filter_map(|(_, r)| r.rule_id.clone())
        .collect();
    let made = match written.id.as_deref() {
        Some(id) => after
            .iter()
            .find(|r| r.id == id && is_edge_nat_description(r.description()))
            .cloned(),
        None => {
            // A reply without an ID must match exactly one unclaimed rule carrying our prefix,
            // network, family, port 53, enabled DNAT state, and exact translation target.
            let mut candidates: Vec<&Rule> = after
                .iter()
                .filter(|r| !claimed_other.contains(&r.id) && r.matches_lost_create(intent, written.target))
                .collect();
            candidates.sort_by(|a, b| a.id.cmp(&b.id));
            match candidates.len() {
                1 => Some(candidates[0].clone()),
                0 => None,
                _ => {
                    let ids: Vec<String> = candidates.into_iter().take(4).map(|r| r.id.clone()).collect();
                    let err = ControllerError::new(
                        "ambiguous",
                        format!(
                            "multiple matching PicketEdge:DNS rules ({}) found after create without id; remove duplicates in UniFi then dismiss",
                            ids.join(", ")
                        ),
                    );
                    reprove(
                        pass.ctx,
                        pass.intents,
                        &after,
                        &mut out.rules,
                        &mut out.absent,
                        &written.marker,
                    );
                    if let Some(rec) = out.rules.get_mut(&written.marker) {
                        rec.state = RuleState::Unproven;
                        rec.error = Some(err.clone());
                    }
                    *rules = after;
                    res.state = NatState::Failed;
                    res.error = Some(err);
                    return;
                }
            }
        }
    };
    reprove(
        pass.ctx,
        pass.intents,
        &after,
        &mut out.rules,
        &mut out.absent,
        &written.marker,
    );
    if let Some(m) = &made
        && let Some(rec) = out.rules.get_mut(&written.marker)
    {
        rec.rule_id = Some(m.id.clone());
        if m.is_wanted(intent, written.target) {
            rec.target = Some(written.target);
        } else if rec.target.is_none() {
            rec.target = m.target_addr();
        }
        rec.state = RuleState::Owned;
        rec.generation.clone_from(&pass.ctx.generation);
        res.rule_id = Some(m.id.clone());
        res.rule_description = Some(m.description().to_owned());
    }
    *rules = after;
    match made {
        Some(m) if m.is_wanted(intent, written.target) => res.state = NatState::Verified,
        _ => {
            res.state = NatState::Accepted;
            res.error = Some(ControllerError::new(
                code::MISMATCH,
                "the read-back doesn't show the wanted rule",
            ));
            if let Some(m) = made {
                keep_stuck(&m, desired_body(intent, written.target), out, res);
            }
        }
    }
}

/// Reports a rule whose filters still have a field Picket's write should have removed.
fn keep_stuck(rule: &Rule, sent: Value, out: &mut Outcome, res: &mut NatResult) {
    if let Some(field) = rule.added_field() {
        res.error = Some(ControllerError::new(
            code::MISMATCH,
            format!(
                "the rule may be narrowed by its field {:?}, which Picket's write didn't remove",
                crate::diag::truncate(&field, 64)
            ),
        ));
        out.stuck.insert(rule.id.clone(), (rule.raw.clone(), sent));
    }
}

/// One intent against its site's rules. `rules` is refreshed by a write's read-back.
async fn one(pass: &PassCtx<'_>, intent: &NatIntent, rules: &mut Vec<Rule>, out: &mut Outcome) -> NatResult {
    let mut res = NatResult {
        target: intent.target,
        key: intent.key.clone(),
        generation: pass.ctx.generation.clone(),
        family: intent.family,
        network: Some(intent.network.clone()),
        rule_description: Some(nat_description(intent.network_name.as_deref(), intent.family)),
        at: pass.ctx.now,
        ..Default::default()
    };
    let ours: BTreeSet<String> = out
        .rules
        .values()
        .filter(|r| r.state == RuleState::Owned)
        .filter_map(|r| r.rule_id.clone())
        .collect();
    let mut mine: Vec<(String, Rule)> = out
        .rules
        .iter()
        .filter(|(_, r)| r.key == intent.key && r.state == RuleState::Owned)
        .filter_map(|(m, r)| {
            let id = r.rule_id.as_deref()?;
            rules.iter().find(|x| x.id == id).map(|x| (m.clone(), x.clone()))
        })
        .collect();
    mine.sort_by_key(|(_, r)| {
        (
            !intent.target.is_some_and(|t| r.is_wanted(intent, t)),
            r.id.clone(),
        )
    });
    let own = mine.first().cloned();
    if let Some((m, r)) = &own {
        // The rule keeps its description when its network is renamed.
        res.rule_description = Some(r.description().to_owned());
        res.rule_id = Some(r.id.clone());
        res.marker = Some(m.clone());
    }
    let mut others: Vec<&Rule> = rules
        .iter()
        .filter(|r| !ours.contains(&r.id) && r.touches(&intent.network, intent.family))
        .collect();
    others.sort_by(|a, b| a.id.cmp(&b.id));
    res.conflicts = others
        .iter()
        .take(picket_api::unifi_nat::MAX_NAT_CONFLICTS)
        .map(|r| r.id.clone())
        .collect();
    if !res.conflicts.is_empty() {
        res.error = labelled(&others);
        res.state = NatState::Conflict;
        return res;
    }
    let Some(target) = intent.target else {
        res.state = NatState::NoTarget;
        return res;
    };
    if let Some((m, r)) = &own
        && r.is_wanted(intent, target)
    {
        // Picket's rule is at this target, whatever an update whose reply or save was lost left
        // recorded.
        if let Some(rec) = out.rules.get_mut(m) {
            rec.target = Some(target);
        }
        res.state = NatState::Verified;
        return res;
    }
    res.drift = own.is_some();
    let waits = |(m, r): (&String, &NatRule)| {
        r.key == intent.key && r.state == RuleState::Owned && out.absent.contains_key(m)
    };
    if own.is_none() && out.rules.iter().any(waits) {
        res.state = NatState::Accepted;
        return res;
    }
    if let Some((m, r)) = &own
        && let Some((kept, sent)) = pass.ctx.stuck.get(&r.id)
        && *kept == r.raw
        && *sent == desired_body(intent, target)
    {
        if let Some(rec) = out.rules.get_mut(m) {
            rec.target = Some(target);
        }
        res.state = NatState::Accepted;
        keep_stuck(r, sent.clone(), out, &mut res);
        return res;
    }
    if let Some(written) = write_nat_rule(pass, intent, target, own.as_ref(), rules, out, &mut res).await {
        verify_written_nat_rule(pass, intent, &written, rules, out, &mut res).await;
    }
    res
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;
    use std::time::Duration;

    use picket_unifi::Trust;
    use picket_unifi::testkit::{KEY, Server, Site, State};

    use super::*;

    fn intent(target: Option<&str>) -> NatIntent {
        NatIntent {
            key: "k".into(),
            generation: "g1".into(),
            edge: "e1".into(),
            network: "aaaaaaaaaaaaaaaaaaaaaaaa".into(),
            network_name: Some("LAN".into()),
            family: Family::Ipv4,
            target: target.map(|t| t.parse().unwrap()),
        }
    }

    fn rule(v: Value) -> Rule {
        Rule::of(v, &Ids::default()).unwrap()
    }

    /// A NAT list is taken whole or not at all: an entry without a valid id, an id listed twice,
    /// a count that isn't the entries' or a failed `rc` fails it.
    #[test]
    fn a_list_with_anything_it_cant_account_for_fails() {
        let p = nat_path("default", None);
        let a = json!({"_id": "a1", "type": "DNAT"});
        let b = json!({"_id": "b2", "type": "DNAT"});
        let ids = |v: Value| -> Result<Vec<String>, String> {
            parse_list(&p, v, &Ids::default())
                .map(|r| r.into_iter().map(|r| r.id).collect())
                .map_err(|e| e.code)
        };
        assert_eq!(ids(json!([a, b])), Ok(vec!["a1".into(), "b2".into()]));
        assert_eq!(ids(json!({"data": [a]})), Ok(vec!["a1".into()]));
        assert_eq!(
            ids(json!({"meta": {"rc": "ok", "count": 2}, "data": [a, b]})),
            Ok(vec!["a1".into(), "b2".into()])
        );
        assert_eq!(
            ids(json!({"meta": {"count": "1"}, "data": [a]})),
            Ok(vec!["a1".into()])
        );
        let incompatible = Err(code::INCOMPATIBLE.to_owned());
        for bad in [
            json!([a, {"type": "DNAT"}]),
            json!([a, {"_id": "", "type": "DNAT"}]),
            json!([a, {"_id": "bad id!", "type": "DNAT"}]),
            json!([a, "a1"]),
            json!([a, b, a]),
            json!({"data": {"_id": "a1"}}),
            json!({"meta": {"rc": "ok"}}),
            json!("nat"),
        ] {
            assert_eq!(ids(bad.clone()), incompatible, "{bad}");
        }
        assert_eq!(
            ids(json!({"meta": {"rc": "ok", "count": 3}, "data": [a, b]})),
            Err(code::TRUNCATED.to_owned())
        );
        assert!(ids(json!({"meta": {"rc": "error", "msg": "api.err.NoPermission"}, "data": [a]})).is_err());
    }

    #[test]
    fn the_body_it_sends_is_what_it_wants() {
        let i = intent(Some("192.168.10.1:53"));
        let t = i.target.unwrap();
        let mut b = desired_body(&i, t);
        b["_id"] = json!("bbbbbbbbbbbbbbbbbbbbbbbb");
        let r = rule(b.clone());
        assert!(r.is_wanted(&i, t));
        assert!(!r.is_wanted(&i, "192.168.10.1:5353".parse().unwrap()));
        assert!(r.touches(&i.network, Family::Ipv4));
        assert!(!r.touches(&i.network, Family::Ipv6));
        assert!(!r.touches("other", Family::Ipv4));
        // The port as a number reads the same.
        b["port"] = json!(53);
        assert!(rule(b.clone()).is_wanted(&i, t));
        // Any narrowing or widening breaks it.
        for (k, v) in [
            ("protocol", json!("udp")),
            ("enabled", json!(false)),
            ("exclude", json!(true)),
            ("in_interface", json!("")),
            ("ip_address", json!("192.168.10.2")),
        ] {
            let mut x = b.clone();
            x[k] = v;
            assert!(!rule(x).is_wanted(&i, t), "{k}");
        }
        let mut x = b.clone();
        x["source_filter"]["address"] = json!("192.168.10.0/25");
        x["source_filter"]["filter_type"] = json!("ADDRESS_AND_PORT");
        assert!(!rule(x).is_wanted(&i, t));
        let mut x = b.clone();
        x["destination_filter"]["filter_type"] = json!("NONE");
        assert!(!rule(x).is_wanted(&i, t));
    }

    #[test]
    fn port_filters_and_ingress_decide_what_a_rule_touches() {
        assert_eq!(holds_53(""), Some(true));
        assert_eq!(holds_53("53"), Some(true));
        assert_eq!(holds_53("853,53"), Some(true));
        assert_eq!(holds_53("1-1024"), Some(true));
        assert_eq!(holds_53("853"), Some(false));
        assert_eq!(holds_53("54-100"), Some(false));
        let r = |mut v: Value| {
            v["_id"] = json!("cccccccccccccccccccccccc");
            rule(v)
        };
        // No ingress, family, protocol or port: everything, port 53 included.
        assert!(r(json!({"type": "DNAT"})).touches("n", Family::Ipv6));
        assert!(!r(json!({"type": "DNAT", "enabled": false})).touches("n", Family::Ipv4));
        assert!(!r(json!({"type": "MASQUERADE"})).touches("n", Family::Ipv4));
        assert!(
            !r(json!({"type": "DNAT", "destination_filter": {"port": "443"}})).touches("n", Family::Ipv4)
        );
        assert!(
            r(json!({"type": "DNAT", "destination_filter": {"port": "443", "invert_port": true}}))
                .touches("n", Family::Ipv4)
        );
        for invert in [true, false] {
            assert!(
                r(json!({"type": "DNAT", "destination_filter": {"port": "unknown", "invert_port": invert}}))
                    .touches("n", Family::Ipv4)
            );
        }
        for ports in ["", "53", "20-80", "80,53"] {
            assert!(
                !r(json!({"type": "DNAT", "destination_filter": {"port": ports, "invert_port": true}}))
                    .touches("n", Family::Ipv4)
            );
        }
        assert!(!r(json!({"type": "DNAT", "in_interface": "m"})).touches("n", Family::Ipv4));
        assert!(!r(json!({"type": "DNAT", "is_predefined": true})).touches("n", Family::Ipv4));
    }

    #[test]
    fn an_update_keeps_every_other_field_and_the_description() {
        let mut i = intent(Some("192.168.10.1:5353"));
        i.network_name = Some("LAN".into());
        let r = rule(json!({
            "_id": "dddddddddddddddddddddddd", "description": "PicketEdge:DNS:OldName:IPv4",
            "rule_index": 7, "future_field": {"x": 1}, "port": "53", "type": "DNAT",
        }));
        let u = r.updated(&i, i.target.unwrap());
        assert_eq!(u["rule_index"], 7);
        assert_eq!(u["future_field"]["x"], 1);
        assert_eq!(u["description"], "PicketEdge:DNS:LAN:IPv4");
        assert_eq!(u["port"], "5353");
        assert_eq!(u["_id"], "dddddddddddddddddddddddd");
    }

    #[test]
    fn managed_owner_prefixes_match_api_constants_and_fit_unifi_ui_limit() {
        use picket_api::unifi::ObjectRole;
        use picket_unifi::ledger::MAX_UNIFI_UI_NAME_LEN;

        assert!(NAT_DESCRIPTION_PREFIX_COLON.starts_with(ManagedOwner::Edge.prefix()));
        let mut i = intent(Some("192.168.10.1:53"));
        i.network_name = Some("Guest Network With Very Long Name".into());
        let body = desired_body(&i, i.target.unwrap());
        let desc = body["description"].as_str().unwrap();
        assert!(desc.starts_with("PicketEdge:DNS:"), "{desc}");
        assert!(desc.ends_with(":IPv4"), "{desc}");
        assert!(desc.chars().count() <= MAX_UNIFI_UI_NAME_LEN, "{desc}");
        assert!(ManagedOwner::Edge.matches_name(desc));
        assert_eq!(ManagedOwner::owner_of(desc), Some(ManagedOwner::Edge));

        let profile_name = ObjectRole::Profile.object_name("kids");
        assert!(profile_name.starts_with(ManagedOwner::Profile.prefix()));
        assert_eq!(ManagedOwner::owner_of(&profile_name), Some(ManagedOwner::Profile));

        let allow_name = ObjectRole::Allow.object_name("kids");
        assert!(allow_name.starts_with(ManagedOwner::Allow.prefix()));
        assert_eq!(ManagedOwner::owner_of(&allow_name), Some(ManagedOwner::Allow));
    }

    #[test]
    fn find_untracked_flags_only_unowned_picket_edge_rules() {
        let rules = vec![
            rule(json!({"_id": "owned1", "description": "PicketEdge:DNS:LAN:IPv4"})),
            rule(json!({"_id": "unproven1", "description": "PicketEdge:DNS:IoT:IPv4"})),
            rule(json!({"_id": "released1", "description": "PicketEdge: admin custom"})),
            rule(json!({"_id": "orphan1", "description": "PicketEdge:DNS:Guest:IPv4"})),
            rule(json!({"_id": "orphan2", "description": "picketedge:stale"})),
            rule(json!({"_id": "guard1", "description": "PicketGuard:Block GW"})),
            rule(json!({"_id": "admin1", "description": "Corporate DNS"})),
        ];
        let mut tracked = BTreeMap::new();
        tracked.insert(
            "0123456789abcdef".into(),
            NatRule {
                marker: "0123456789abcdef".into(),
                key: "k".into(),
                generation: "g1".into(),
                edge: "e1".into(),
                network: "n1".into(),
                family: Family::Ipv4,
                rule_id: Some("owned1".into()),
                target: None,
                remove: false,
                state: RuleState::Owned,
                error: None,
                at: 0,
            },
        );
        tracked.insert(
            "1111111111111111".into(),
            NatRule {
                marker: "1111111111111111".into(),
                key: "k2".into(),
                generation: "g1".into(),
                edge: "e1".into(),
                network: "n2".into(),
                family: Family::Ipv4,
                rule_id: Some("unproven1".into()),
                target: None,
                remove: true,
                state: RuleState::Unproven,
                error: None,
                at: 0,
            },
        );
        tracked.insert(
            "2222222222222222".into(),
            NatRule {
                marker: "2222222222222222".into(),
                key: "k3".into(),
                generation: "g1".into(),
                edge: "e1".into(),
                network: "n3".into(),
                family: Family::Ipv4,
                rule_id: Some("released1".into()),
                target: None,
                remove: false,
                state: RuleState::Released,
                error: None,
                at: 0,
            },
        );
        let untracked = find_untracked(&rules, &tracked, Some("default"));
        let ids: Vec<&str> = untracked.iter().map(|u| u.unifi_id.as_str()).collect();
        assert_eq!(ids, vec!["orphan1", "orphan2"]);
    }

    #[tokio::test]
    async fn conflicts_are_capped_at_max_nat_conflicts() {
        struct NoopStore;
        #[async_trait]
        impl Store for NoopStore {
            fn reserved(&self, _rule: &NatRule) -> bool {
                false
            }
            async fn save(&self, _local: &BTreeMap<String, NatRule>) -> Result<(), String> {
                Ok(())
            }
            async fn may_write(&self) -> Result<(), ControllerError> {
                Ok(())
            }
            fn still_open(&self) -> Result<(), ControllerError> {
                Ok(())
            }
        }
        let client = ControllerClient::new(
            &picket_api::unifi::ControllerConfig {
                generation: "g1".into(),
                url: "https://127.0.0.1:1".into(),
                api_key: "secret".into(),
                api_key_revision: "r1".into(),
                mozilla_roots: true,
                ..Default::default()
            },
            "secret",
        )
        .unwrap();
        let i = intent(Some("192.0.2.1:53"));
        // Seed 25 conflicting admin rules in reverse order to verify both sorting and capping at 16.
        let mut rules: Vec<Rule> = (0..25)
            .rev()
            .map(|idx| {
                rule(json!({
                    "_id": format!("adminrule{:02}", idx),
                    "type": "DNAT",
                    "description": format!("Admin rule {idx}"),
                }))
            })
            .collect();
        let ctx = Context {
            site: Some("default".into()),
            generation: "g1".into(),
            now: 1_700_000_000,
            boot: 100,
            absent: BTreeMap::new(),
            removed: BTreeSet::new(),
            stuck: BTreeMap::new(),
            ids: Arc::default(),
        };
        let mut out = Outcome::default();
        let intents = [&i];
        let pass = PassCtx {
            client: &client,
            ctx: &ctx,
            site: "default",
            intents: &intents,
            store: &NoopStore,
        };
        let res = one(&pass, &i, &mut rules, &mut out).await;
        assert_eq!(res.state, NatState::Conflict);
        assert_eq!(res.conflicts.len(), picket_api::unifi_nat::MAX_NAT_CONFLICTS);
        let expected: Vec<String> = (0..picket_api::unifi_nat::MAX_NAT_CONFLICTS)
            .map(|idx| format!("adminrule{:02}", idx))
            .collect();
        assert_eq!(res.conflicts, expected);
    }

    #[test]
    fn nat_description_uses_predictable_prefix_family_and_length_cap() {
        let v4 = nat_description(Some("Guest Wi-Fi"), Family::Ipv4);
        assert_eq!(v4, "PicketEdge:DNS:Guest Wi-Fi:IPv4");
        assert!(v4.len() <= 32);
        let long = nat_description(Some("Very Long Corporate Guest Network Name"), Family::Ipv6);
        assert!(long.starts_with("PicketEdge:DNS:"));
        assert!(long.ends_with(":IPv6"));
        assert!(long.len() <= 32, "got len {} ({long})", long.len());
        assert_eq!(nat_description(None, Family::Ipv4), "PicketEdge:DNS:Network:IPv4");
    }

    #[test]
    fn prove_recovers_lost_create_and_releases_externally_changed_rule() {
        let mut i = intent(Some("192.168.1.1:5335"));
        i.network_name = Some("LAN".into());
        let intents = [&i];
        let body = desired_body(&i, "192.168.1.1:5335".parse().unwrap());
        let mut created = body.clone();
        created["_id"] = json!("r-recovered");
        let rules = vec![rule(created)];

        // Lost create (rule_id: None) recovers the unclaimed matching PicketEdge:DNS rule.
        let mut recorded = BTreeMap::from([(
            "m1".to_owned(),
            NatRule {
                marker: "m1".into(),
                key: i.key.clone(),
                generation: "g1".into(),
                edge: "e1".into(),
                network: i.network.clone(),
                family: Family::Ipv4,
                rule_id: None,
                target: i.target,
                remove: false,
                state: RuleState::Creating,
                error: None,
                at: 100,
            },
        )]);
        let ctx = Context {
            site: Some("default".into()),
            generation: "g1".into(),
            now: 200,
            boot: 200,
            absent: BTreeMap::new(),
            removed: BTreeSet::new(),
            stuck: BTreeMap::new(),
            ids: Arc::default(),
        };
        let mut absent = BTreeMap::new();
        prove(&ctx, &intents, &rules, &mut recorded, &mut absent);
        assert_eq!(recorded["m1"].state, RuleState::Owned);
        assert_eq!(recorded["m1"].rule_id.as_deref(), Some("r-recovered"));
        assert_eq!(recorded["m1"].target, i.target);

        // Under a different controller generation, even a matching rule ID + prefix + network +
        // family MUST stay Unproven and never overwrite generation (replacement controller safety).
        let other_ctx = Context {
            generation: "g2".into(),
            ..ctx.clone()
        };
        let mut cross_gen = recorded.clone();
        prove(&other_ctx, &intents, &rules, &mut cross_gen, &mut absent);
        assert_eq!(cross_gen["m1"].state, RuleState::Unproven);
        assert_eq!(cross_gen["m1"].generation, "g1");

        // If an administrator removes the PicketEdge:DNS: prefix from the rule, Picket releases
        // it rather than modifying or deleting it.
        let mut edited = body.clone();
        edited["_id"] = json!("r-recovered");
        edited["description"] = json!("Admin custom DNS");
        prove(&ctx, &intents, &[rule(edited)], &mut recorded, &mut absent);
        assert_eq!(recorded["m1"].state, RuleState::Released);

        // Multiple unclaimed matching candidates during lost-create recovery must be marked
        // Unproven (ambiguous) so Picket never silently adopts or deletes a foreign/duplicate rule.
        let mut dup1 = body.clone();
        dup1["_id"] = json!("r-dup-1");
        let mut dup2 = body;
        dup2["_id"] = json!("r-dup-2");
        let mut ambiguous_rec = BTreeMap::from([(
            "m2".to_owned(),
            NatRule {
                marker: "m2".into(),
                key: i.key.clone(),
                generation: "g1".into(),
                edge: "e1".into(),
                network: i.network.clone(),
                family: Family::Ipv4,
                rule_id: None,
                target: i.target,
                remove: false,
                state: RuleState::Creating,
                error: None,
                at: 100,
            },
        )]);
        prove(
            &ctx,
            &intents,
            &[rule(dup1), rule(dup2)],
            &mut ambiguous_rec,
            &mut absent,
        );
        assert_eq!(ambiguous_rec["m2"].state, RuleState::Unproven);
        assert_eq!(
            ambiguous_rec["m2"].error.as_ref().map(|e| e.code.as_str()),
            Some("ambiguous")
        );
    }

    const M: &str = "0123456789abcdef";
    const R1: &str = "000000000000000000000001";
    const T1: &str = "192.168.1.1:53";
    const T2: &str = "192.168.1.1:5353";

    fn at(t: &str) -> Option<SocketAddr> {
        Some(t.parse().unwrap())
    }

    fn pass_ctx() -> Context {
        Context {
            site: Some("default".into()),
            generation: "g1".into(),
            now: 1_700_000_000,
            boot: 100,
            absent: BTreeMap::new(),
            removed: BTreeSet::new(),
            stuck: BTreeMap::new(),
            ids: Arc::default(),
        }
    }

    /// The rule `M` for [`intent`], as core or `state.json` holds it.
    fn mine(rule_id: Option<&str>, target: &str) -> NatRule {
        let i = intent(None);
        NatRule {
            marker: M.into(),
            key: i.key,
            generation: i.generation,
            edge: i.edge,
            network: i.network,
            family: i.family,
            rule_id: rule_id.map(str::to_owned),
            target: at(target),
            remove: false,
            state: RuleState::Owned,
            error: None,
            at: 100,
        }
    }

    fn removal(rule: NatRule) -> NatRule {
        NatRule { remove: true, ..rule }
    }

    /// `state.json` for one test's passes, on a fake controller that can take a fault right
    /// before the next write goes out.
    struct Disk {
        controller: Server,
        local: Mutex<BTreeMap<String, NatRule>>,
        /// Whether each next save fails, in turn (then they succeed).
        failing_saves: Mutex<VecDeque<bool>>,
        before_write: Mutex<Option<fn(&mut State)>>,
        /// Whether writing is taken back between the check and each request.
        closed: std::sync::atomic::AtomicBool,
    }

    impl Disk {
        /// A controller listing Picket's rule `R1` for [`intent`] at `live`.
        async fn with_rule_at(live: &str, local: BTreeMap<String, NatRule>) -> Self {
            let mut rule = desired_body(&intent(Some(live)), live.parse().unwrap());
            rule["_id"] = json!(R1);
            rule["rule_index"] = json!(1);
            Self::with_rules(vec![rule], local).await
        }

        async fn with_rules(nat: Vec<Value>, local: BTreeMap<String, NatRule>) -> Self {
            let site = Site {
                id: "s1".into(),
                name: "default".into(),
                role: "admin".into(),
                nat: Some(nat),
                ..Site::default()
            };
            Self {
                controller: Server::start(vec![site], Duration::ZERO).await,
                local: Mutex::new(local),
                failing_saves: Mutex::default(),
                before_write: Mutex::new(None),
                closed: Default::default(),
            }
        }

        /// One pass with core's acknowledged `known` and what `state.json` holds.
        async fn pass(&self, intents: &[NatIntent], known: &[NatRule]) -> Outcome {
            let url = self.controller.url();
            let client = ControllerClient::with_trust(&url, KEY, Trust::Loopback).unwrap();
            let local = self.saved();
            reconcile(&client, &pass_ctx(), intents, known, &local, self).await
        }

        fn saved(&self) -> BTreeMap<String, NatRule> {
            self.local.lock().unwrap().clone()
        }

        fn live(&self) -> Vec<Value> {
            self.controller.with(|s| s.sites[0].nat.clone().unwrap())
        }

        fn sent(&self, m: Method) -> usize {
            let requests = self.controller.with(|s| s.requests.clone());
            requests.iter().filter(|(x, _)| *x == m).count()
        }
    }

    #[async_trait]
    impl Store for Disk {
        fn reserved(&self, _rule: &NatRule) -> bool {
            true
        }

        async fn save(&self, local: &BTreeMap<String, NatRule>) -> Result<(), String> {
            if self.failing_saves.lock().unwrap().pop_front() == Some(true) {
                return Err("disk full".into());
            }
            *self.local.lock().unwrap() = local.clone();
            Ok(())
        }

        async fn may_write(&self) -> Result<(), ControllerError> {
            let fault = self.before_write.lock().unwrap().take();
            if let Some(fault) = fault {
                self.controller.with(fault);
            }
            Ok(())
        }

        fn still_open(&self) -> Result<(), ControllerError> {
            if self.closed.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(ControllerError::new(code::NOT_GRANTED, "revoked"));
            }
            Ok(())
        }
    }

    /// Core still acknowledges the rule at its old target while `state.json` holds the new one,
    /// which the live rule carries: the new one stays recorded, through a pass that can't read
    /// the rules too, and the rule is deleted when core asks for its removal.
    #[tokio::test]
    async fn a_target_core_hasnt_acknowledged_follows_the_live_rule() {
        let local = BTreeMap::from([(M.to_owned(), mine(Some(R1), T2))]);
        let disk = Disk::with_rule_at(T2, local).await;
        let known = [mine(Some(R1), T1)];
        let out = disk.pass(&[intent(Some(T2))], &known).await;
        assert_eq!(out.results["k"].state, NatState::Verified);
        assert_eq!(out.rules[M].target, at(T2));
        assert_eq!(disk.saved()[M].target, at(T2));

        disk.controller.with(|s| s.fail.insert("/nat".into(), 500));
        let out = disk.pass(&[intent(Some(T2))], &known).await;
        assert_eq!(out.rules[M].state, RuleState::Unknown);
        assert_eq!(disk.saved()[M].target, at(T2), "kept without a read");
        disk.controller.with(|s| s.fail.clear());

        // One list without the rule, and the profile gone: the new target stays recorded.
        let listed = disk
            .controller
            .with(|s| std::mem::take(s.sites[0].nat.as_mut().unwrap()));
        disk.pass(&[], &[removal(mine(Some(R1), T1))]).await;
        assert_eq!(disk.saved()[M].target, at(T2));
        disk.controller.with(|s| s.sites[0].nat = Some(listed));

        let out = disk.pass(&[], &[removal(mine(Some(R1), T1))]).await;
        assert_eq!(out.rules[M].state, RuleState::Removed);
        assert_eq!(disk.sent(Method::DELETE), 1);
        assert!(disk.live().is_empty());
        assert_eq!(disk.sent(Method::PUT) + disk.sent(Method::POST), 0);
    }

    /// Core holds the rule of a network that UniFi leaves out, without an intent. One list without the rule changes
    /// nothing in it, a rule read back as gone stays gone, and one not listed for long is gone too.
    #[tokio::test]
    async fn a_rule_without_an_intent_outlasts_a_list_without_it() {
        let disk = Disk::with_rule_at(T1, BTreeMap::new()).await;
        let known = [mine(Some(R1), T1)];
        let listed = disk
            .controller
            .with(|s| std::mem::take(s.sites[0].nat.as_mut().unwrap()));
        let out = disk.pass(&[], &known).await;
        assert_eq!(out.rules[M].state, RuleState::Owned);
        assert!(out.retry);

        let pass = async |ctx: Context, known: &[NatRule]| {
            let client = ControllerClient::with_trust(&disk.controller.url(), KEY, Trust::Loopback).unwrap();
            reconcile(&client, &ctx, &[], known, &disk.saved(), &disk).await
        };
        let late = Context {
            boot: 100 + LOST_CREATE_S,
            absent: out.absent,
            ..pass_ctx()
        };
        let out = pass(late, &known).await;
        assert_eq!(out.rules[M].state, RuleState::Removed);
        assert!(!out.retry && out.absent.is_empty());

        // Core asks for its removal again, as it hasn't the last report yet.
        let gone = Context {
            removed: BTreeSet::from([M.to_owned()]),
            ..pass_ctx()
        };
        let out = pass(gone.clone(), &[removal(mine(Some(R1), T1))]).await;
        assert_eq!(out.rules[M].state, RuleState::Removed);
        assert_eq!(disk.sent(Method::DELETE), 0);

        // Nor does a list that can't be read bring it back.
        disk.controller.with(|s| s.fail.insert("/nat".into(), 500));
        let out = pass(gone.clone(), &[removal(mine(Some(R1), T1))]).await;
        assert_eq!(out.rules[M].state, RuleState::Removed);
        disk.controller.with(|s| s.fail.clear());

        // Listed after all.
        disk.controller.with(|s| s.sites[0].nat = Some(listed));
        let out = pass(gone, &[removal(mine(Some(R1), T1))]).await;
        assert_eq!(out.rules[M].state, RuleState::Removed);
        assert_eq!(disk.sent(Method::DELETE), 1);
        assert!(disk.live().is_empty());
    }

    /// An update whose read-back fails, and whose own save fails, still leaves its target
    /// recorded and saved: a retry while core still acknowledges the old one verifies the rule,
    /// and the rule is deleted when core asks for its removal.
    #[tokio::test]
    async fn an_update_whose_read_back_fails_keeps_its_target() {
        let disk = Disk::with_rule_at(T1, BTreeMap::new()).await;
        *disk.before_write.lock().unwrap() = Some(|s| {
            s.fail.insert("/nat".into(), 500);
        });
        disk.failing_saves.lock().unwrap().push_back(true);
        let known = [mine(Some(R1), T1)];
        let out = disk.pass(&[intent(Some(T2))], &known).await;
        assert_eq!(out.results["k"].state, NatState::Accepted);
        assert_eq!(disk.live()[0]["port"], "5353");
        assert_eq!(out.rules[M].target, at(T2));
        assert_eq!(disk.saved()[M].target, at(T2), "saved at the end of the pass");

        disk.controller.with(|s| s.fail.clear());
        let out = disk.pass(&[intent(Some(T2))], &known).await;
        assert_eq!(out.results["k"].state, NatState::Verified);
        assert_eq!(out.rules[M].target, at(T2));
        assert_eq!(disk.sent(Method::PUT), 1);

        let out = disk.pass(&[], &[removal(mine(Some(R1), T1))]).await;
        assert_eq!(out.rules[M].state, RuleState::Removed);
        assert!(disk.live().is_empty());
    }

    /// A write called off right before its request isn't sent, and a later pass makes it: a create under
    /// the marker it reserved, an update and a removal of the same rule.
    #[tokio::test]
    async fn a_write_called_off_at_its_request_is_made_by_a_later_pass() {
        use std::sync::atomic::Ordering::SeqCst;
        let writes = |d: &Disk| [Method::POST, Method::PUT, Method::DELETE].map(|m| d.sent(m));
        let update = Disk::with_rule_at(T1, BTreeMap::new()).await;
        let delete = Disk::with_rule_at(T1, BTreeMap::new()).await;
        for (disk, wanted, known, sent) in [
            (
                Disk::with_rules(vec![], BTreeMap::new()).await,
                vec![intent(Some(T2))],
                vec![],
                [1, 0, 0],
            ),
            (
                update,
                vec![intent(Some(T2))],
                vec![mine(Some(R1), T1)],
                [0, 1, 0],
            ),
            (delete, vec![], vec![removal(mine(Some(R1), T1))], [0, 0, 1]),
        ] {
            let before = disk.live();
            disk.closed.store(true, SeqCst);
            let out = disk.pass(&wanted, &known).await;
            assert_eq!(writes(&disk), [0, 0, 0], "{sent:?}");
            assert_eq!(disk.live(), before);
            assert!(out.retry, "{sent:?}");
            let marker = out.rules.keys().next().cloned().unwrap();
            // Core reports a removal's error as something to look for in UniFi.
            assert_eq!(out.rules[&marker].error, None);

            disk.closed.store(false, SeqCst);
            let out = disk.pass(&wanted, &known).await;
            assert_eq!(writes(&disk), sent);
            assert_eq!(out.rules.keys().collect::<Vec<_>>(), [&marker]);
            assert!(!out.retry, "{sent:?}: {out:?}");
            assert_eq!(disk.live().len(), wanted.len());
            if !wanted.is_empty() {
                assert_eq!(out.results["k"].state, NatState::Verified);
            }
        }
    }

    /// An update applied whose reply was lost, so nothing recorded its target: the next pass,
    /// while core still acknowledges the old one, finds the rule at the new target and records
    /// that, and the rule is deleted when core asks for its removal.
    #[tokio::test]
    async fn an_update_whose_reply_was_lost_records_the_live_target() {
        let disk = Disk::with_rule_at(T2, BTreeMap::new()).await;
        let known = [mine(Some(R1), T1)];
        let out = disk.pass(&[intent(Some(T2))], &known).await;
        assert_eq!(out.results["k"].state, NatState::Verified);
        assert_eq!(out.rules[M].target, at(T2));
        assert_eq!(disk.saved()[M].target, at(T2));

        let out = disk.pass(&[], &[removal(mine(Some(R1), T1))]).await;
        assert_eq!(out.rules[M].state, RuleState::Removed);
        assert!(disk.live().is_empty());
        assert_eq!(disk.sent(Method::PUT) + disk.sent(Method::POST), 0);
    }

    /// The rule keeps its description when its network is renamed, and the status reports that one
    /// until Picket rewrites the rule for another reason.
    #[tokio::test]
    async fn the_status_reports_the_description_the_rule_has() {
        let disk = Disk::with_rule_at(T1, BTreeMap::new()).await;
        let known = [mine(Some(R1), T1)];
        let renamed = |target| NatIntent {
            network_name: Some("Home".into()),
            ..intent(Some(target))
        };
        let reported = |out: &Outcome| out.results["k"].rule_description.clone().unwrap();
        let out = disk.pass(&[renamed(T1)], &known).await;
        assert_eq!(out.results["k"].state, NatState::Verified);
        assert_eq!(reported(&out), "PicketEdge:DNS:LAN:IPv4");
        assert_eq!(disk.sent(Method::PUT), 0, "a name alone is no reason to write");

        disk.controller.with(|s| s.fail.insert(format!("/nat/{R1}"), 500));
        let out = disk.pass(&[renamed(T2)], &known).await;
        assert_eq!(out.results["k"].state, NatState::Failed);
        assert_eq!(reported(&out), "PicketEdge:DNS:LAN:IPv4");
        disk.controller.with(|s| s.fail.clear());

        let out = disk.pass(&[renamed(T2)], &known).await;
        assert_eq!(out.results["k"].state, NatState::Verified);
        assert_eq!(reported(&out), "PicketEdge:DNS:Home:IPv4");
        assert_eq!(disk.live()[0]["description"], "PicketEdge:DNS:Home:IPv4");
    }

    /// A filter that limits the redirect to some sources or destinations is put back (#2479).
    #[tokio::test]
    async fn a_narrowed_redirect_is_put_back() {
        for (filter, field, value) in [
            (
                "source_filter",
                "network_conf_id",
                json!("bbbbbbbbbbbbbbbbbbbbbbbb"),
            ),
            ("source_filter", "later_filter", json!(["x"])),
            ("source_filter", "filter_type", json!("LATER")),
            (
                "destination_filter",
                "network_conf_id",
                json!("bbbbbbbbbbbbbbbbbbbbbbbb"),
            ),
        ] {
            let disk = Disk::with_rule_at(T1, BTreeMap::new()).await;
            let wanted = disk.live();
            disk.controller.with(|s| {
                let rule = &mut s.sites[0].nat.as_mut().unwrap()[0];
                rule[filter]["filter_type"] = json!("ADDRESS_AND_PORT");
                rule[filter][field] = value;
            });
            let out = disk.pass(&[intent(Some(T1))], &[mine(Some(R1), T1)]).await;
            assert_eq!(out.results["k"].state, NatState::Verified);
            assert_eq!(disk.live(), wanted, "{filter} {field}");
            assert_eq!(disk.sent(Method::PUT), 1);
        }
    }

    /// A filter field that UniFi keeps through the write is reported while it is there, and the
    /// write isn't repeated (#2479).
    #[tokio::test]
    async fn a_filter_field_a_write_doesnt_remove_is_written_once() {
        let disk = Disk::with_rule_at(T1, BTreeMap::new()).await;
        disk.controller.with(|s| {
            s.sites[0].kept_by_put = Some("network_conf_id");
            let rule = &mut s.sites[0].nat.as_mut().unwrap()[0];
            rule["source_filter"]["network_conf_id"] = json!("bbbbbbbbbbbbbbbbbbbbbbbb");
        });
        let client = ControllerClient::with_trust(&disk.controller.url(), KEY, Trust::Loopback).unwrap();
        let mut ctx = pass_ctx();
        for (target, puts) in [(T1, 1), (T1, 1), (T2, 2), (T2, 2)] {
            let intents = [intent(Some(target))];
            let known = [mine(Some(R1), T1)];
            let out = reconcile(&client, &ctx, &intents, &known, &disk.saved(), &disk).await;
            let res = &out.results["k"];
            assert_eq!(res.state, NatState::Accepted);
            assert!(res.error.as_ref().unwrap().detail.contains("network_conf_id"));
            assert_eq!(disk.sent(Method::PUT), puts);
            // Core still acknowledges the old target.
            assert_eq!(out.rules[M].target, at(target));
            assert_eq!(
                disk.saved().get(M).and_then(|r| r.target),
                at(target).filter(|_| target == T2)
            );
            ctx.stuck = out.stuck;
        }

        let known = [removal(mine(Some(R1), T2))];
        let out = reconcile(&client, &ctx, &[], &known, &disk.saved(), &disk).await;
        assert_eq!(
            out.rules[M].state,
            RuleState::Released,
            "changed, so not Picket's to delete"
        );
        assert_eq!(disk.sent(Method::DELETE), 0);
    }

    /// An update read back stale, still at the old target, keeps the new target recorded: the
    /// next pass verifies the rule without writing it again.
    #[tokio::test]
    async fn an_update_read_back_stale_keeps_its_target() {
        let disk = Disk::with_rule_at(T1, BTreeMap::new()).await;
        *disk.before_write.lock().unwrap() = Some(|s| {
            let listed = s.sites[0].nat.clone().unwrap();
            s.nat_list_reply = Some(json!(listed));
        });
        let known = [mine(Some(R1), T1)];
        let out = disk.pass(&[intent(Some(T2))], &known).await;
        assert_eq!(out.results["k"].state, NatState::Accepted);
        assert_eq!(out.rules[M].target, at(T2));
        assert_eq!(disk.saved()[M].target, at(T2));

        disk.controller.with(|s| s.nat_list_reply = None);
        let out = disk.pass(&[intent(Some(T2))], &known).await;
        assert_eq!(out.results["k"].state, NatState::Verified);
        assert_eq!(out.rules[M].target, at(T2));
        assert_eq!(disk.sent(Method::PUT), 1);
    }

    /// A reservation core acknowledged at the old target, resumed for a new one, records the new
    /// one: a pass before core acknowledges it verifies the rule and creates no other, and the
    /// rule is deleted when core asks for its removal.
    #[tokio::test]
    async fn a_reservation_resumed_for_a_new_target_records_it() {
        let disk = Disk::with_rules(Vec::new(), BTreeMap::new()).await;
        let reserved = NatRule {
            state: RuleState::Creating,
            ..mine(None, T1)
        };
        let known = [reserved.clone()];
        let out = disk.pass(&[intent(Some(T2))], &known).await;
        assert_eq!(out.results["k"].state, NatState::Verified);
        assert_eq!(out.results["k"].marker.as_deref(), Some(M));
        assert!(out.rules[M].rule_id.is_some());
        assert_eq!(out.rules[M].target, at(T2));

        let out = disk.pass(&[intent(Some(T2))], &known).await;
        assert_eq!(out.results["k"].state, NatState::Verified);
        assert_eq!(out.rules[M].target, at(T2));
        assert_eq!(disk.sent(Method::POST), 1);

        let out = disk.pass(&[], &[removal(reserved)]).await;
        assert_eq!(out.rules[M].state, RuleState::Removed);
        assert!(disk.live().is_empty());
    }

    /// `state.json` still holds an older target a failed save left behind, after core
    /// acknowledged the newer one the live rule carries: core's stands, and the rule is deleted
    /// when core asks for its removal.
    #[tokio::test]
    async fn an_older_target_left_by_a_failed_save_yields_to_the_live_rule() {
        let local = BTreeMap::from([(M.to_owned(), mine(Some(R1), T1))]);
        let disk = Disk::with_rule_at(T2, local).await;
        let out = disk.pass(&[intent(Some(T2))], &[mine(Some(R1), T2)]).await;
        assert_eq!(out.results["k"].state, NatState::Verified);
        assert_eq!(out.rules[M].target, at(T2));
        assert!(disk.saved().is_empty(), "core acknowledged the live target");

        let out = disk.pass(&[], &[removal(mine(Some(R1), T2))]).await;
        assert_eq!(out.rules[M].state, RuleState::Removed);
        assert!(disk.live().is_empty());
    }

    /// An administrator moved the rule to a target Picket never wrote: neither stored target
    /// matches it, so core's request for its removal releases it and deletes nothing.
    #[tokio::test]
    async fn a_rule_moved_outside_picket_is_released_not_deleted() {
        let local = BTreeMap::from([(M.to_owned(), mine(Some(R1), T2))]);
        let disk = Disk::with_rule_at("192.168.1.1:5300", local).await;
        let out = disk.pass(&[], &[removal(mine(Some(R1), T1))]).await;
        assert_eq!(out.rules[M].state, RuleState::Released);
        assert_eq!(disk.sent(Method::DELETE), 0);
        assert_eq!(disk.live().len(), 1);
    }

    /// A reservation core acknowledged at the old target, resumed for a new one, whose create is
    /// made but answered with no usable id and whose read-back fails: the next pass, before core
    /// acknowledges the new target, finds the rule at the target this edge sent, creates no other,
    /// and the rule is deleted when core asks for its removal.
    #[tokio::test]
    async fn a_resumed_create_whose_reply_was_lost_is_found_at_its_new_target() {
        let disk = Disk::with_rules(Vec::new(), BTreeMap::new()).await;
        disk.controller.with(|s| {
            s.malformed_write_reply = true;
            s.fail_read_after_create = true;
        });
        let reserved = NatRule {
            state: RuleState::Creating,
            ..mine(None, T1)
        };
        let known = [reserved.clone()];
        let out = disk.pass(&[intent(Some(T2))], &known).await;
        assert_eq!(out.results["k"].state, NatState::Accepted);
        assert_eq!(disk.live()[0]["port"], "5353");
        assert_eq!(disk.saved()[M].rule_id, None);
        assert_eq!(disk.saved()[M].target, at(T2));

        let out = disk.pass(&[intent(Some(T2))], &known).await;
        assert_eq!(out.results["k"].state, NatState::Verified);
        assert_eq!(out.results["k"].marker.as_deref(), Some(M));
        assert_eq!(out.rules[M].state, RuleState::Owned);
        assert!(out.rules[M].rule_id.is_some());
        assert_eq!(out.rules[M].target, at(T2));
        assert_eq!(disk.saved()[M].rule_id, out.rules[M].rule_id);
        assert_eq!(disk.sent(Method::POST), 1);

        let out = disk.pass(&[], &[removal(reserved)]).await;
        assert_eq!(out.rules[M].state, RuleState::Removed);
        assert!(disk.live().is_empty());
    }

    /// A resumed create not listed yet, on a pass that writes nothing for it: the target this
    /// edge sent stays recorded and saved, a rule at another target is never adopted, and the
    /// create is found once the controller lists it.
    #[tokio::test]
    async fn a_resumed_create_listed_late_is_found_at_its_new_target() {
        let local = BTreeMap::from([(
            M.to_owned(),
            NatRule {
                state: RuleState::Creating,
                ..mine(None, T2)
            },
        )]);
        let disk = Disk::with_rule_at("192.168.1.1:5300", local).await;
        let reserved = NatRule {
            state: RuleState::Creating,
            ..mine(None, T1)
        };
        let known = [reserved];
        let out = disk.pass(&[], &known).await;
        assert_eq!(out.rules[M].state, RuleState::Creating);
        assert_eq!(out.rules[M].rule_id, None);
        assert_eq!(out.rules[M].target, at(T2));
        assert_eq!(disk.saved()[M].target, at(T2));

        let mut late = desired_body(&intent(Some(T2)), T2.parse().unwrap());
        late["_id"] = json!("000000000000000000000002");
        late["rule_index"] = json!(2);
        disk.controller
            .with(|s| s.sites[0].nat.as_mut().unwrap().push(late));
        let out = disk.pass(&[], &known).await;
        assert_eq!(out.rules[M].state, RuleState::Owned);
        assert_eq!(out.rules[M].rule_id.as_deref(), Some("000000000000000000000002"));
        assert_eq!(out.rules[M].target, at(T2));
        assert_eq!(disk.live().len(), 2);
        assert_eq!(
            disk.sent(Method::PUT) + disk.sent(Method::POST) + disk.sent(Method::DELETE),
            0
        );
    }

    /// Two unclaimed Picket rules carry the target this edge sent for a resumed create: neither
    /// is adopted.
    #[tokio::test]
    async fn a_resumed_create_found_twice_at_its_new_target_is_unproven() {
        let local = BTreeMap::from([(
            M.to_owned(),
            NatRule {
                state: RuleState::Creating,
                ..mine(None, T2)
            },
        )]);
        let copies = ["000000000000000000000001", "000000000000000000000002"].map(|id| {
            let mut rule = desired_body(&intent(Some(T2)), T2.parse().unwrap());
            rule["_id"] = json!(id);
            rule["rule_index"] = json!(1);
            rule
        });
        let disk = Disk::with_rules(copies.to_vec(), local).await;
        let reserved = NatRule {
            state: RuleState::Creating,
            ..mine(None, T1)
        };
        let out = disk.pass(&[intent(Some(T2))], &[reserved]).await;
        assert_eq!(out.rules[M].state, RuleState::Unproven);
        assert_eq!(out.rules[M].rule_id, None);
        assert_eq!(out.results["k"].state, NatState::Conflict);
        assert_eq!(disk.live().len(), 2);
        assert_eq!(
            disk.sent(Method::PUT) + disk.sent(Method::POST) + disk.sent(Method::DELETE),
            0
        );
    }

    /// A pass that can't read the rules reports no target core acknowledged, whether
    /// `state.json` disagrees with it either way or holds none, so core keeps the one it recorded;
    /// a resumed create's target core hasn't acknowledged is still reported.
    #[tokio::test]
    async fn an_unreadable_pass_reports_only_targets_core_hasnt_acknowledged() {
        for (core, kept) in [(T1, Some(T2)), (T2, Some(T1)), (T2, None)] {
            let local: BTreeMap<String, NatRule> = kept
                .map(|t| (M.to_owned(), mine(Some(R1), t)))
                .into_iter()
                .collect();
            let disk = Disk::with_rule_at(T2, local.clone()).await;
            disk.controller.with(|s| s.fail.insert("/nat".into(), 500));
            let out = disk.pass(&[intent(Some(T2))], &[mine(Some(R1), core)]).await;
            assert!(!out.read_ok);
            assert_eq!(out.rules[M].state, RuleState::Unknown);
            assert_eq!(
                out.rules[M].target, None,
                "core at {core}, state.json at {kept:?}"
            );
            assert_eq!(disk.saved(), local, "state.json kept without a read");
        }

        let creating = |t| NatRule {
            state: RuleState::Creating,
            ..mine(None, t)
        };
        let local = BTreeMap::from([(M.to_owned(), creating(T2))]);
        let disk = Disk::with_rules(Vec::new(), local).await;
        disk.controller.with(|s| s.fail.insert("/nat".into(), 500));
        let out = disk.pass(&[intent(Some(T2))], &[creating(T1)]).await;
        assert_eq!(out.rules[M].target, at(T2));
    }
}
