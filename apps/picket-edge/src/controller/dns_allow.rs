//! Which redirected networks need a UniFi policy that lets their DNS reach Picket, and whether
//! another policy gets in its way.
//!
//! A redirect rewrites port 53 to the edge's DNS port before the zone firewall sees the query. A
//! zone that doesn't allow everything to the gateway (`Hotspot` and `Dmz` by default, or any zone
//! with an administrator's `Block All`) then drops it, though it allows port 53. The edge keeps
//! one IPv4 `ALLOW` policy ([`super::dns_firewall::PolicyKind::RedirectDns`]) in each zone that holds
//! a redirected network, limited to those networks and to the ports redirects go to. UniFi takes no VPN in a
//! policy's list of networks, so where one is redirected the policy names all of them by their addresses.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use picket_api::unifi::parse_subnet;
use picket_api::unifi_nat::{NatIntent, NatRule, RuleState};
use picket_unifi::api::{FirewallPolicy, FirewallZone, WNetwork};
use serde_json::{Value, json};

use super::ids::Ids;
use super::read;

/// The networks Picket redirects and the ports their DNS arrives on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Redirects {
    /// By the network's kept id: its name, when known.
    pub networks: BTreeMap<String, Option<String>>,
    pub ports: BTreeSet<u16>,
    /// The ids of the read these are matched with.
    pub ids: Arc<Ids>,
}

impl Redirects {
    /// Core's intents, and the rules Picket still has in UniFi: of a suspended network, whose intents core
    /// withholds, and those to remove, whose DNS needs its way until they are gone. `held` are the ports
    /// the edge keeps open until every redirect has left them.
    pub fn new<'a>(
        generation: &str,
        intents: &[NatIntent],
        rules: impl Iterator<Item = &'a NatRule>,
        held: impl Iterator<Item = u16>,
    ) -> Self {
        let mut out = Self::default();
        for i in intents.iter().filter(|i| i.generation == generation) {
            let name = out.networks.entry(i.network.clone()).or_default();
            *name = name.take().or_else(|| i.network_name.clone());
            out.ports.extend(i.target.map(|t| t.port()));
        }
        for r in rules.filter(|r| {
            r.generation == generation
                && matches!(
                    r.state,
                    RuleState::Owned | RuleState::Creating | RuleState::Unknown
                )
        }) {
            out.networks.entry(r.network.clone()).or_default();
            out.ports.extend(r.target.map(|t| t.port()));
        }
        if !out.networks.is_empty() {
            out.ports.extend(held);
        }
        out
    }

    fn name_of(&self, id: &str) -> String {
        self.networks
            .get(id)
            .and_then(Clone::clone)
            .unwrap_or_else(|| id.to_owned())
    }

    /// All of them as blocked, or not known to be let through, because of `why`.
    pub fn all_blocked(&self, why: &str) -> Vec<Blocked> {
        if self.networks.is_empty() {
            return Vec::new();
        }
        vec![Blocked {
            zone: None,
            networks: self.networks.keys().map(|id| self.name_of(id)).collect(),
            ports: self.ports.clone(),
            why: why.to_owned(),
        }]
    }
}

/// Networks whose redirected DNS the zone firewall may drop, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Blocked {
    /// The zone's name, when known.
    pub zone: Option<String>,
    /// The networks' names.
    pub networks: Vec<String>,
    pub ports: BTreeSet<u16>,
    pub why: String,
}

/// An IPv4 range: its first address and the length of its prefix.
pub type Range = (Ipv4Addr, u8);

fn network(addr: Ipv4Addr, len: u8) -> Range {
    let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
    (Ipv4Addr::from_bits(addr.to_bits() & mask), len)
}

/// The range that an address with its prefix (`192.168.3.1/24`), or alone, stands for.
fn range(s: &str) -> Option<Range> {
    match parse_subnet(s).or_else(|| Some((s.parse().ok()?, 32)))? {
        (IpAddr::V4(addr), len) => Some(network(addr, len)),
        _ => None,
    }
}

/// Whether `s` is an address or a range of IPv6, which says nothing about IPv4.
fn is_ipv6(s: &str) -> bool {
    parse_subnet(s)
        .map_or_else(|| s.parse().ok(), |(a, _)| Some(a))
        .is_some_and(|a: IpAddr| a.is_ipv6())
}

fn inside(r: &Range, outer: &Range) -> bool {
    outer.1 <= r.1 && network(r.0, outer.1) == *outer
}

/// The IPv4 ranges of `n`'s devices that a policy can name: never all addresses there are. And whether they
/// are all it has. `None`: UniFi doesn't say.
fn ranges(n: &WNetwork) -> Option<(BTreeSet<Range>, bool)> {
    let said: Vec<String> = if n.purpose == "site-vpn" {
        read::remote(n)?
    } else {
        n.ip_subnet.iter().map(|s| s.trim().to_owned()).collect()
    };
    let usable = |s: &str| range(s).filter(|(_, len)| *len > 0);
    let whole = said.iter().all(|s| usable(s).is_some() || is_ipv6(s));
    (!said.is_empty()).then(|| (said.iter().filter_map(|s| usable(s)).collect(), whole))
}

/// Whose traffic Picket's policy lets through.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// By their Integration API ids.
    Networks(BTreeSet<String>),
    Ranges(BTreeSet<Range>),
}

impl Source {
    /// What a policy's source filter names. `None` for one of another kind.
    pub fn of(filter: &Value) -> Option<Self> {
        if is(&filter["type"], "NETWORK") {
            let f = Some(&filter["networkFilter"]).filter(|f| !opposite(f))?;
            let ids = f["networkIds"].as_array()?.iter();
            return Some(Self::Networks(
                ids.map(|i| Some(i.as_str()?.to_owned())).collect::<Option<_>>()?,
            ));
        }
        let f =
            Some(&filter["ipAddressFilter"]).filter(|f| is(&filter["type"], "IP_ADDRESS") && !opposite(f))?;
        listed_ranges(f).collect::<Option<_>>().map(Self::Ranges)
    }

    pub fn filter(&self) -> Value {
        match self {
            Self::Networks(ids) => json!({
                "type": "NETWORK",
                "networkFilter": {"networkIds": ids, "matchOpposite": false},
            }),
            Self::Ranges(ranges) => {
                let item = |(addr, len): &Range| json!({"type": "SUBNET", "value": format!("{addr}/{len}")});
                let items: Vec<Value> = ranges.iter().map(item).collect();
                json!({
                    "type": "IP_ADDRESS",
                    "ipAddressFilter": {"type": "IP_ADDRESSES", "matchOpposite": false, "items": items},
                })
            }
        }
    }
}

/// The items of an address filter. `None` for one that isn't an IPv4 range.
fn listed_ranges(filter: &Value) -> impl Iterator<Item = Option<Range>> {
    let items = filter["items"].as_array().into_iter().flatten();
    items.map(|i| range(i["value"].as_str()?))
}

/// The IPv4 ranges that the inverted address filter `f` leaves out. `None` unless they are all known: not for a
/// list that UniFi keeps elsewhere, one with an item that can't be read, or one without any of IPv4.
fn left_out(f: &Value) -> Option<BTreeSet<Range>> {
    if !f["type"].is_null() && !is(&f["type"], "IP_ADDRESSES") {
        return None;
    }
    let mut out = BTreeSet::new();
    for item in f["items"].as_array()? {
        let value = item["value"].as_str()?;
        if !is_ipv6(value) {
            out.insert(range(value)?);
        }
    }
    (!out.is_empty()).then_some(out)
}

/// The redirected networks of one zone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZoneRedirects {
    pub zone: FirewallZone,
    /// The networks' Integration API ids by their `_id`.
    pub ids: BTreeMap<String, String>,
    /// The networks' names by their Integration API id.
    pub networks: BTreeMap<String, String>,
    /// Their devices' addresses, by the same id, where UniFi says them.
    pub ranges: BTreeMap<String, BTreeSet<Range>>,
    /// Those with addresses besides their `ranges`, which a policy can't name.
    pub partly_named: BTreeSet<String>,
    /// One of them is a VPN.
    pub vpn: bool,
    pub ports: BTreeSet<u16>,
}

impl ZoneRedirects {
    /// The source of Picket's policy, whose present one is `own`. While UniFi doesn't say all of the
    /// addresses, what `own` lets through stays so.
    pub fn source(&self, own: Option<Source>) -> Source {
        let complete = self.networks.keys().all(|n| self.ranges.contains_key(n));
        let own = match own {
            // UniFi left out what the policy has too: nothing may be changed now.
            Some(Source::Ranges(ranges)) if ranges.is_empty() && !complete => return Source::Ranges(ranges),
            Some(Source::Ranges(ranges)) => Some(ranges),
            Some(Source::Networks(mut ids)) => {
                ids.retain(|n| self.networks.contains_key(n));
                if self.vpn && ids.iter().any(|n| !self.ranges.contains_key(n)) {
                    return Source::Networks(ids);
                }
                None
            }
            None => None,
        };
        if !self.vpn && (complete || own.is_none()) {
            return Source::Networks(self.networks.keys().cloned().collect());
        }
        let mut all: BTreeSet<Range> = self.ranges.values().flatten().copied().collect();
        if !complete {
            all.extend(own.unwrap_or_default());
        }
        Source::Ranges(all)
    }

    /// Whether `source` has the network with this Integration API id, as far as UniFi says.
    pub fn in_source(&self, source: &Source, api_id: &str) -> bool {
        match source {
            Source::Networks(ids) => ids.is_empty() || ids.contains(api_id),
            Source::Ranges(all) => self.ranges.get(api_id).is_none_or(|own| covered(own, all)),
        }
    }

    /// Whether the network with this Integration API id is known to have no address in `ranges`.
    fn is_clear_of(&self, api_id: &str, ranges: &BTreeSet<Range>) -> bool {
        let apart = |own: &Range| !ranges.iter().any(|r| inside(own, r) || inside(r, own));
        let own = self.ranges.get(api_id).filter(|own| !own.is_empty());
        !self.partly_named.contains(api_id) && own.is_some_and(|own| own.iter().all(apart))
    }

    pub fn blocked(&self, why: &str) -> Blocked {
        Blocked {
            zone: Some(self.zone.name.clone()),
            networks: self.networks.values().cloned().collect(),
            ports: self.ports.clone(),
            why: why.to_owned(),
        }
    }
}

/// Whether each of `ranges` lies in one of `all`.
fn covered(ranges: &BTreeSet<Range>, all: &BTreeSet<Range>) -> bool {
    ranges.iter().all(|r| all.iter().any(|o| inside(r, o)))
}

/// Finds each redirected network's zone. Picket's intents name a network by its kept id, the zones and
/// policies by its Integration API id, which `rest/networkconf` gives as `external_id`, and `own`,
/// the networks Picket's policy names in each zone (by its id), once it did. The second value names the
/// networks that no zone names.
///
/// A zone that names no network at all doesn't show that one has left it: the redirected networks that
/// Picket's policy there names stay in it, and are in the second value too.
pub fn by_zone(
    redirects: &Redirects,
    listed: &[WNetwork],
    zones: &[FirewallZone],
    own: &BTreeMap<String, BTreeMap<String, String>>,
) -> (Vec<ZoneRedirects>, Vec<Blocked>) {
    let mut found: BTreeMap<&str, ZoneRedirects> = BTreeMap::new();
    let mut lost = redirects.clone();
    let mut unnamed = Vec::new();
    for id in redirects.networks.keys() {
        let current = redirects.ids.live(id);
        let live = listed.iter().find(|n| n.id == current);
        // An id that UniFi gives to several networks, or that is recorded for another, isn't this one's.
        let others = |x: &str| {
            let listed = listed.iter().filter(|n| n.id != current);
            let recorded = own.values().flatten().filter(|(n, _)| *n != id);
            listed.filter_map(|n| n.external_id.as_deref()).any(|n| n == x)
                || recorded.map(|(_, n)| n).any(|n| n == x)
        };
        let recorded = || own.values().find_map(|n| n.get(id)).map(String::as_str);
        let listed_id = live
            .and_then(|n| n.external_id.as_deref())
            .filter(|x| !x.is_empty() && !others(x));
        let ids = [Some(current.as_live()), listed_id.or_else(recorded)];
        let named = zones.iter().find_map(|z| {
            let hit = z.network_ids.iter().find(|n| ids.contains(&Some(n.as_str())))?;
            Some((z, hit))
        });
        let kept = || {
            let mut silent = zones.iter().filter(|z| z.network_ids.is_empty());
            silent.find_map(|z| Some((z, own.get(&z.id)?.get(id)?)))
        };
        let Some((zone, api_id)) = named.or_else(kept) else {
            continue;
        };
        lost.networks.remove(id);
        let name = live
            .map(|n| n.name.clone())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| redirects.name_of(id));
        if named.is_none() {
            unnamed.push(Blocked {
                zone: Some(zone.name.clone()),
                networks: vec![name.clone()],
                ports: redirects.ports.clone(),
                why:
                    "UniFi doesn't say which networks this zone has, so Picket keeps its policy there as it \
                      was"
                    .to_owned(),
            });
        }
        let vpn = live.is_some_and(|n| n.vpn_type.is_some() || n.purpose.contains("vpn"));
        let ranges = live.and_then(ranges);
        if vpn && ranges.as_ref().is_some_and(|(r, _)| r.is_empty()) {
            unnamed.push(Blocked {
                zone: Some(zone.name.clone()),
                networks: vec![name],
                ports: redirects.ports.clone(),
                why:
                    "it has no IPv4 addresses that a policy can name (0.0.0.0/0 would let in the whole zone)"
                        .to_owned(),
            });
            continue;
        }
        let entry = found.entry(zone.id.as_str()).or_insert_with(|| ZoneRedirects {
            zone: zone.clone(),
            ids: BTreeMap::new(),
            networks: BTreeMap::new(),
            ranges: BTreeMap::new(),
            partly_named: BTreeSet::new(),
            vpn: false,
            ports: redirects.ports.clone(),
        });
        entry.vpn |= vpn;
        if let Some((ranges, whole)) = ranges {
            if !whole {
                entry.partly_named.insert(api_id.clone());
            }
            entry.ranges.insert(api_id.clone(), ranges);
        }
        entry.ids.insert(id.clone(), api_id.clone());
        entry.networks.insert(api_id.clone(), name);
    }
    for z in found.values().filter(|z| z.vpn) {
        let unsaid = z.networks.iter().filter(|(id, _)| !z.ranges.contains_key(*id));
        let networks: Vec<_> = unsaid.map(|(_, name)| name.clone()).collect();
        if !networks.is_empty() {
            unnamed.push(Blocked {
                networks,
                ..z.blocked("UniFi doesn't say which addresses it has, and Picket's policy there needs them")
            });
        }
    }
    unnamed.extend(lost.all_blocked("UniFi lists them in no firewall zone Picket manages"));
    (found.into_values().collect(), unnamed)
}

fn present(v: Option<&Value>) -> Option<&Value> {
    v.filter(|v| !v.is_null())
}

fn is(v: &Value, want: &str) -> bool {
    v.as_str().is_some_and(|s| s.eq_ignore_ascii_case(want))
}

fn opposite(v: &Value) -> bool {
    v["matchOpposite"].as_bool().unwrap_or(false)
}

/// The networks of `z` whose traffic `p`'s source matches, all of it. A filter by device or port, or by
/// addresses that are only part of a network, matches some of its devices at most, and counts as none. So does
/// one of all addresses but some where that can't be told.
fn matched_networks<'a>(p: &FirewallPolicy, z: &'a ZoneRedirects) -> Vec<&'a str> {
    let Some(tf) = present(p.source.traffic_filter.as_ref()) else {
        return z.networks.keys().map(String::as_str).collect();
    };
    if present(tf.get("portFilter")).is_some() || present(tf.get("macAddressFilter")).is_some() {
        return Vec::new();
    }
    let networks = z.networks.keys().map(String::as_str);
    if is(&tf["type"], "IP_ADDRESS") {
        let f = &tf["ipAddressFilter"];
        if opposite(f) {
            let Some(left_out) = left_out(f) else {
                return Vec::new();
            };
            return networks.filter(|n| z.is_clear_of(n, &left_out)).collect();
        }
        let listed = listed_ranges(f).flatten().collect();
        let own = |n: &str| z.ranges.get(n).is_some_and(|own| covered(own, &listed));
        return networks.filter(|n| own(n)).collect();
    }
    let ids = [
        ("NETWORK", "networkFilter", "networkIds"),
        ("VPN_SERVER", "vpnServerFilter", "vpnServerIds"),
        (
            "SITE_TO_SITE_VPN_TUNNEL",
            "siteToSiteVpnTunnelFilter",
            "siteToSiteVpnTunnelId",
        ),
    ];
    let Some((_, f, ids)) = ids.into_iter().find(|(kind, ..)| is(&tf["type"], kind)) else {
        return Vec::new();
    };
    let (f, ids) = (&tf[f], &tf[f][ids]);
    if ids.is_null() {
        return Vec::new();
    }
    let named = |n: &str| ids.as_array().map_or(ids == n, |ids| ids.iter().any(|i| i == n));
    networks.filter(|n| named(n) != opposite(f)).collect()
}

/// The ports of `z` that `p`'s destination matches. A filter by anything but ports counts as none.
fn matched_ports(p: &FirewallPolicy, z: &ZoneRedirects) -> BTreeSet<u16> {
    let Some(tf) = present(p.destination.traffic_filter.as_ref()) else {
        return z.ports.clone();
    };
    let pf = &tf["portFilter"];
    let (true, Some(items)) = (is(&tf["type"], "PORT"), pf["items"].as_array()) else {
        return BTreeSet::new();
    };
    let holds = |port: u16| {
        let port = u64::from(port);
        items.iter().any(|i| {
            i["value"].as_u64() == Some(port)
                || matches!((i["start"].as_u64(), i["stop"].as_u64()), (Some(a), Some(b)) if (a..=b).contains(&port))
        })
    };
    z.ports
        .iter()
        .copied()
        .filter(|port| holds(*port) != opposite(pf))
        .collect()
}

/// Whether `p` matches TCP and UDP, and new connections at any time.
fn matched_protocols(p: &FirewallPolicy) -> (bool, bool) {
    let new = present(p.connection_state_filter.as_ref())
        .and_then(Value::as_array)
        .is_none_or(|s| s.is_empty() || s.iter().any(|s| is(s, "NEW")));
    let always = present(p.schedule.as_ref()).is_none_or(|s| is(&s["mode"], "ALWAYS"));
    if !new || !always {
        return (false, false);
    }
    let Some(f) = present(p.ip_protocol_scope.protocol_filter.as_ref()) else {
        return (true, true);
    };
    if is(&f["type"], "PRESET") {
        let both = is(&f["preset"]["name"], "TCP_UDP");
        return (both, both);
    }
    if !is(&f["type"], "NAMED_PROTOCOL") {
        return (false, false);
    }
    let named = |name| is(&f["protocol"]["name"], name) != opposite(f);
    (named("TCP"), named("UDP"))
}

/// Whether `p`'s source and IP version match any of `z`'s traffic.
pub fn touches(p: &FirewallPolicy, z: &ZoneRedirects) -> bool {
    matches_ipv4(p) && !matched_networks(p, z).is_empty()
}

fn matches_ipv4(p: &FirewallPolicy) -> bool {
    let scope = p.ip_protocol_scope.ip_version.as_str();
    scope.eq_ignore_ascii_case("IPV4_AND_IPV6") || scope.eq_ignore_ascii_case("IPV4")
}

/// The redirected DNS of `z` that the administrators' policies ordered above Picket's (`own`)
/// drop, going by the first of them that matches each network, port and protocol. Without `own`,
/// because an administrator took it over, what none of them allows counts as dropped too.
pub fn blocked_above(
    z: &ZoneRedirects,
    order: &[String],
    policies: &BTreeMap<&str, &FirewallPolicy>,
    own: Option<&str>,
) -> Vec<Blocked> {
    let mut open: Vec<(&str, u16, bool)> = Vec::new();
    for n in z.networks.keys() {
        for port in &z.ports {
            open.extend([true, false].map(|tcp| (n.as_str(), *port, tcp)));
        }
    }
    let blocked = |dropped: &[(&str, u16, bool)], why: String| {
        let networks: BTreeSet<&str> = dropped.iter().map(|d| d.0).collect();
        Blocked {
            networks: networks.iter().map(|n| z.networks[*n].clone()).collect(),
            ports: dropped.iter().map(|d| d.1).collect(),
            ..z.blocked(&why)
        }
    };
    let mut out = Vec::new();
    for p in order
        .iter()
        .take_while(|id| Some(id.as_str()) != own)
        .filter_map(|id| policies.get(id.as_str()))
        .filter(|p| p.enabled && matches_ipv4(p))
    {
        let networks = matched_networks(p, z);
        let ports = matched_ports(p, z);
        let (tcp, udp) = matched_protocols(p);
        let (matched, rest): (Vec<_>, Vec<_>) = open.into_iter().partition(|(n, port, is_tcp)| {
            networks.contains(n) && ports.contains(port) && if *is_tcp { tcp } else { udp }
        });
        open = rest;
        if !matched.is_empty() && !p.action.kind.eq_ignore_ascii_case("ALLOW") {
            let name = crate::diag::truncate(&p.name, 64);
            out.push(blocked(&matched, format!("UniFi's policy {name:?} blocks it")));
        }
    }
    if own.is_none() && !open.is_empty() {
        let why = "an administrator took over Picket's policy for it, and no other allows it";
        out.push(blocked(&open, why.to_owned()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Which traffic an administrator's policy above Picket's drops: the first policy that matches
    /// a network, port and protocol decides, and one that matches only some of it counts for that
    /// alone.
    #[test]
    fn an_administrators_policy_blocks_what_it_matches() {
        let z = ZoneRedirects {
            zone: FirewallZone {
                name: "Dmz".into(),
                ..FirewallZone::default()
            },
            ids: BTreeMap::new(),
            networks: BTreeMap::from([("n1".into(), "Lab".into()), ("n2".into(), "Guests".into())]),
            ranges: BTreeMap::new(),
            partly_named: BTreeSet::new(),
            vpn: false,
            ports: BTreeSet::from([5353, 5454]),
        };
        let policy = |change: Value| -> FirewallPolicy {
            let mut p = json!({
                "id": "admin", "name": "Ours", "enabled": true, "action": {"type": "BLOCK"},
                "ipProtocolScope": {"ipVersion": "IPV4_AND_IPV6"},
            });
            for (k, v) in change.as_object().unwrap() {
                p[k] = v.clone();
            }
            serde_json::from_value(p).unwrap()
        };
        let order = ["admin".to_owned(), "picket".to_owned()];
        let blocks = |change: Value| {
            let p = policy(change);
            blocked_above(&z, &order, &BTreeMap::from([("admin", &p)]), Some("picket"))
                .into_iter()
                .map(|b| {
                    assert_eq!(b.zone.as_deref(), Some("Dmz"));
                    assert!(b.why.contains("Ours"), "{}", b.why);
                    (b.networks.join(","), b.ports.into_iter().collect::<Vec<_>>())
                })
                .next()
        };
        let all = Some(("Lab,Guests".to_owned(), vec![5353, 5454]));
        let scope =
            |filter: Value| json!({"ipProtocolScope": {"ipVersion": "IPV4", "protocolFilter": filter}});
        let source = |filter: Value| json!({"source": {"trafficFilter": filter}});
        let destination = |filter: Value| json!({"destination": {"trafficFilter": filter}});
        let named = |name: &str, opposite: bool| {
            scope(json!({"type": "NAMED_PROTOCOL", "protocol": {"name": name}, "matchOpposite": opposite}))
        };
        for blocking in [
            json!({}),
            json!({"action": {"type": "REJECT"}}),
            json!({"connectionStateFilter": []}),
            json!({"connectionStateFilter": ["ESTABLISHED", "NEW"]}),
            json!({"schedule": {"mode": "ALWAYS"}}),
            scope(json!({"type": "PRESET", "preset": {"name": "TCP_UDP"}})),
            named("UDP", false),
            named("ICMP", true),
        ] {
            assert_eq!(blocks(blocking.clone()), all, "{blocking}");
        }
        for harmless in [
            json!({"enabled": false}),
            json!({"action": {"type": "ALLOW"}}),
            json!({"ipProtocolScope": {"ipVersion": "IPV6"}}),
            json!({"connectionStateFilter": ["ESTABLISHED"]}),
            json!({"schedule": {"mode": "EVERY_DAY"}}),
            scope(json!({"type": "PRESET", "preset": {"name": "ICMP"}})),
            named("ICMP", false),
            source(json!({"type": "IP_ADDRESS"})),
            source(json!({"type": "NETWORK", "networkFilter": {"networkIds": ["n1"]}, "portFilter": {}})),
            source(
                json!({"type": "NETWORK", "networkFilter": {"networkIds": ["n1"]}, "macAddressFilter": {}}),
            ),
            destination(json!({"type": "IP_ADDRESS"})),
            destination(json!({"type": "PORT", "portFilter": {"items": [{"value": 53}]}})),
        ] {
            assert_eq!(blocks(harmless.clone()), None, "{harmless}");
        }
        for (part, networks, ports) in [
            (
                source(json!({"type": "NETWORK", "networkFilter": {"networkIds": ["n1"]}})),
                "Lab",
                vec![5353, 5454],
            ),
            (
                source(
                    json!({"type": "NETWORK", "networkFilter": {"networkIds": ["n1"], "matchOpposite": true}}),
                ),
                "Guests",
                vec![5353, 5454],
            ),
            (
                destination(
                    json!({"type": "PORT", "portFilter": {"items": [{"start": 5400, "stop": 5454}]}}),
                ),
                "Lab,Guests",
                vec![5454],
            ),
            (
                destination(
                    json!({"type": "PORT", "portFilter": {"items": [{"value": 5454}], "matchOpposite": true}}),
                ),
                "Lab,Guests",
                vec![5353],
            ),
        ] {
            assert_eq!(blocks(part.clone()), Some((networks.to_owned(), ports)), "{part}");
        }
        // An allow above a block lets through what it matches, and only that.
        let allow = |filter: Value| {
            policy(json!({
                "action": {"type": "ALLOW"},
                "ipProtocolScope": {"ipVersion": "IPV4", "protocolFilter": filter},
                "source": {"trafficFilter": {"type": "NETWORK", "networkFilter": {"networkIds": ["n1"]}}},
            }))
        };
        let lab = allow(Value::Null);
        let lab_udp = allow(json!({"type": "NAMED_PROTOCOL", "protocol": {"name": "UDP"}}));
        let all_networks = policy(json!({"action": {"type": "ALLOW"}}));
        let block = policy(json!({}));
        for (first, networks) in [
            (&lab, vec!["Guests"]),
            (&lab_udp, vec!["Lab", "Guests"]), // the Lab's TCP is still dropped
            (&all_networks, vec![]),
        ] {
            let order = ["first".to_owned(), "admin".to_owned(), "picket".to_owned()];
            let policies = BTreeMap::from([("first", first), ("admin", &block)]);
            let out = blocked_above(&z, &order, &policies, Some("picket"));
            let blocked: Vec<_> = out.iter().flat_map(|b| &b.networks).collect();
            assert_eq!(blocked, networks);
        }
        // Picket's own policy comes first: what is below it doesn't matter.
        let p = policy(json!({}));
        let below = ["picket".to_owned(), "admin".to_owned()];
        let policies = BTreeMap::from([("admin", &p)]);
        assert!(blocked_above(&z, &below, &policies, Some("picket")).is_empty());
        // Without a policy of Picket's, what no policy allows is dropped too.
        let out = blocked_above(&z, &below, &BTreeMap::from([("admin", &lab)]), None);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].networks, ["Guests"]);
    }

    /// An administrator's block by addresses counts for a network only if it matches all of its addresses, also
    /// one of all addresses but some.
    #[test]
    fn a_block_by_addresses_counts_for_networks_it_covers() {
        let own = |r: &str| BTreeSet::from([range(r).unwrap()]);
        let networks = [
            ("n1", "Phones", Some(own("192.168.1.1/24"))),
            ("n2", "Branch", Some(own("10.0.0.0/16"))),
            // UniFi doesn't say its addresses, says none of IPv4, or also some that no policy can name.
            ("n3", "Unsaid", None),
            ("n4", "Six", Some(BTreeSet::new())),
            ("n5", "Partly", Some(own("172.16.0.0/24"))),
        ];
        let z = ZoneRedirects {
            zone: FirewallZone::default(),
            ids: BTreeMap::new(),
            networks: networks
                .iter()
                .map(|(id, name, _)| ((*id).into(), (*name).into()))
                .collect(),
            ranges: networks
                .iter()
                .filter_map(|(id, _, r)| Some(((*id).into(), r.clone()?)))
                .collect(),
            partly_named: BTreeSet::from(["n5".into()]),
            vpn: true,
            ports: BTreeSet::from([5335]),
        };
        let blocked = |filter: Value| {
            let p: FirewallPolicy = serde_json::from_value(json!({
                "id": "admin", "name": "Ours", "enabled": true, "action": {"type": "BLOCK"},
                "ipProtocolScope": {"ipVersion": "IPV4_AND_IPV6"},
                "source": {"trafficFilter": {"type": "IP_ADDRESS", "ipAddressFilter": filter}},
            }))
            .unwrap();
            let order = ["admin".to_owned(), "picket".to_owned()];
            let out = blocked_above(&z, &order, &BTreeMap::from([("admin", &p)]), Some("picket"));
            let mut names: Vec<_> = out.into_iter().flat_map(|b| b.networks).collect();
            names.sort();
            assert_eq!(touches(&p, &z), !names.is_empty());
            names
        };
        let list = |items: &[&str]| -> Vec<Value> {
            items
                .iter()
                .map(|v| json!({"type": "SUBNET", "value": v}))
                .collect()
        };
        for (items, networks) in [
            (vec!["192.168.1.0/24"], vec!["Phones"]),
            (vec!["192.168.0.0/16", "10.0.0.0/8"], vec!["Branch", "Phones"]),
            // Only a part of a network, at its start and elsewhere, and of none.
            (vec!["10.0.0.0/24"], vec![]),
            (vec!["192.168.1.128/25"], vec![]),
            (vec!["192.168.2.0/24"], vec![]),
        ] {
            let filter = json!({"items": list(&items), "matchOpposite": false});
            assert!(Source::of(&json!({"type": "IP_ADDRESS", "ipAddressFilter": &filter})).is_some());
            // Without an address of IPv4 a network counts here whatever is listed.
            let found: Vec<_> = blocked(filter).into_iter().filter(|n| n != "Six").collect();
            assert_eq!(found, networks, "{items:?}");
        }
        for (items, networks) in [
            (vec!["192.168.1.0/24"], vec!["Branch"]),
            (vec!["192.0.2.0/24"], vec!["Branch", "Phones"]),
            // A part of a network, one device of it, and more than a network.
            (vec!["10.0.7.0/24"], vec!["Phones"]),
            (vec!["192.168.1.9"], vec!["Branch"]),
            (vec!["10.0.0.0/8"], vec!["Phones"]),
            (vec!["0.0.0.0/0"], vec![]),
            (vec!["192.168.1.0/24", "10.0.7.0/24"], vec![]),
            // IPv6 leaves out nothing of these, but the list has to say something about IPv4.
            (vec!["fd00::/64", "fd01::1", "192.168.1.0/24"], vec!["Branch"]),
            (vec!["fd00::/64"], vec![]),
            // What can't be read may be any of them.
            (vec!["192.0.2.0/24", "phones"], vec![]),
            (vec!["192.0.2.0/24", "10.0.0.1-10.0.0.9"], vec![]),
            (vec![], vec![]),
        ] {
            let filter = json!({"type": "IP_ADDRESSES", "items": list(&items), "matchOpposite": true});
            assert_eq!(
                Source::of(&json!({"type": "IP_ADDRESS", "ipAddressFilter": &filter})),
                None
            );
            assert_eq!(blocked(filter), networks, "all but {items:?}");
        }
        for unknown in [
            json!({"matchOpposite": true}),
            json!({"matchOpposite": true, "items": [{"type": "SUBNET", "value": "192.0.2.0/24"},
                {"type": "IP_ADDRESS_RANGE", "start": "10.0.0.1", "stop": "10.0.0.9"}]}),
            json!({"matchOpposite": true, "type": "TRAFFIC_MATCHING_LIST", "items": list(&["192.0.2.0/24"])}),
        ] {
            assert_eq!(blocked(unknown.clone()), Vec::<String>::new(), "{unknown}");
        }
    }

    /// A network's addresses are only known as a whole if a policy can name each of IPv4.
    #[test]
    fn the_ranges_of_a_network_say_whether_they_are_all() {
        let site = |remote: Value| {
            let n =
                json!({"_id": "a", "name": "Branch", "purpose": "site-vpn", "remote_vpn_subnets": remote});
            ranges(&serde_json::from_value(n).unwrap())
        };
        let branch = BTreeSet::from([range("10.0.0.0/16").unwrap()]);
        assert_eq!(site(json!(["10.0.0.0/16"])), Some((branch.clone(), true)));
        assert_eq!(
            site(json!(["10.0.0.0/16", "fd00::/64"])),
            Some((branch.clone(), true))
        );
        assert_eq!(site(json!(["10.0.0.0/16", "0.0.0.0/0"])), Some((branch, false)));
        let lan = |subnet: &str| {
            let n = json!({"_id": "a", "name": "LAN", "purpose": "corporate", "ip_subnet": subnet});
            ranges(&serde_json::from_value(n).unwrap())
        };
        assert_eq!(
            lan("192.168.1.1/24"),
            Some((BTreeSet::from([range("192.168.1.0/24").unwrap()]), true))
        );
        assert_eq!(lan("somewhere"), Some((BTreeSet::new(), false)));
    }
}
