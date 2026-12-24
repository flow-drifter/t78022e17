//! Which redirected networks need a UniFi policy that lets their DNS reach Picket, and whether
//! another policy gets in its way.
//!
//! A redirect rewrites port 53 to the edge's DNS port before the zone firewall sees the query. A
//! zone that doesn't allow everything to the gateway (`Hotspot` and `Dmz` by default, or any zone
//! with an administrator's `Block All`) then drops it, though it allows port 53. The edge keeps
//! one `ALLOW` policy ([`super::dns_firewall::PolicyKind::RedirectDns`]) per address family in each
//! zone that holds a redirected network, limited to those networks and to the ports redirects go to.

use std::collections::{BTreeMap, BTreeSet};

use picket_api::unifi_nat::{Family, NatIntent, NatRule, RuleState};
use picket_unifi::api::{FirewallPolicy, FirewallZone, WNetwork};
use serde_json::Value;

/// The networks Picket redirects and the ports their DNS arrives on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Redirects {
    /// By the network's `_id`.
    pub networks: BTreeMap<String, RedirectedNetwork>,
    pub ports: BTreeSet<u16>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedirectedNetwork {
    pub name: Option<String>,
    pub families: BTreeSet<Family>,
}

impl Redirects {
    /// Core's intents, and the rules Picket still has in UniFi that core doesn't want removed (it
    /// withholds the intents of a suspended network but keeps the redirect). `held` are the ports
    /// the edge keeps open until every redirect has left them.
    pub fn new<'a>(
        generation: &str,
        intents: &[NatIntent],
        rules: impl Iterator<Item = &'a NatRule>,
        held: impl Iterator<Item = u16>,
    ) -> Self {
        let mut out = Self::default();
        for i in intents.iter().filter(|i| i.generation == generation) {
            let n = out.networks.entry(i.network.clone()).or_default();
            n.name = n.name.take().or_else(|| i.network_name.clone());
            n.families.insert(i.family);
            out.ports.extend(i.target.map(|t| t.port()));
        }
        for r in rules.filter(|r| {
            r.generation == generation
                && !r.remove
                && matches!(
                    r.state,
                    RuleState::Owned | RuleState::Creating | RuleState::Unknown
                )
        }) {
            let n = out.networks.entry(r.network.clone()).or_default();
            n.families.insert(r.family);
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
            .and_then(|n| n.name.clone())
            .unwrap_or_else(|| id.to_owned())
    }

    /// All of them as blocked, or not known to be let through, because of `why`.
    pub fn all_blocked(&self, why: &str) -> Vec<Blocked> {
        if self.networks.is_empty() {
            return Vec::new();
        }
        vec![Blocked {
            zone: None,
            family: None,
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
    pub family: Option<Family>,
    /// The networks' names.
    pub networks: Vec<String>,
    pub ports: BTreeSet<u16>,
    pub why: String,
}

/// The networks of one zone redirected in one address family: a network that rejects IPv6 DNS gets
/// no way to the port over IPv6 from another that redirects it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZoneRedirects {
    pub zone: FirewallZone,
    pub family: Family,
    /// The networks' `_id`s.
    pub ids: BTreeSet<String>,
    /// The networks' names by their Integration API id.
    pub networks: BTreeMap<String, String>,
    pub ports: BTreeSet<u16>,
}

impl ZoneRedirects {
    pub fn blocked(&self, why: &str) -> Blocked {
        Blocked {
            zone: Some(self.zone.name.clone()),
            family: Some(self.family),
            networks: self.networks.values().cloned().collect(),
            ports: self.ports.clone(),
            why: why.to_owned(),
        }
    }

    pub fn ip_version(&self) -> &'static str {
        match self.family {
            Family::Ipv4 => "IPV4",
            Family::Ipv6 => "IPV6",
        }
    }
}

/// Finds each redirected network's zone. The NAT rules name a network by its `_id`, the zones and
/// policies by its Integration API id, which `rest/networkconf` gives as `external_id`. The second
/// value names the networks found in no zone.
pub fn by_zone(
    redirects: &Redirects,
    listed: &[WNetwork],
    zones: &[FirewallZone],
) -> (Vec<ZoneRedirects>, Vec<Blocked>) {
    let mut found: BTreeMap<(&str, Family), ZoneRedirects> = BTreeMap::new();
    let mut lost = redirects.clone();
    for (id, r) in &redirects.networks {
        let live = listed.iter().find(|n| n.id == *id);
        let ids = [Some(id.as_str()), live.and_then(|n| n.external_id.as_deref())];
        let Some((zone, api_id)) = zones.iter().find_map(|z| {
            let hit = z.network_ids.iter().find(|n| ids.contains(&Some(n.as_str())))?;
            Some((z, hit))
        }) else {
            continue;
        };
        lost.networks.remove(id);
        let name = live
            .map(|n| n.name.clone())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| redirects.name_of(id));
        for family in &r.families {
            let entry = found
                .entry((zone.id.as_str(), *family))
                .or_insert_with(|| ZoneRedirects {
                    zone: zone.clone(),
                    family: *family,
                    ids: BTreeSet::new(),
                    networks: BTreeMap::new(),
                    ports: redirects.ports.clone(),
                });
            entry.ids.insert(id.clone());
            entry.networks.insert(api_id.clone(), name.clone());
        }
    }
    let lost = lost.all_blocked("UniFi lists them in no firewall zone Picket manages");
    (found.into_values().collect(), lost)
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

/// The networks of `z` whose traffic `p`'s source matches. A filter by address, device or port
/// matches some devices of a network at most, and counts as none.
fn matched_networks<'a>(p: &FirewallPolicy, z: &'a ZoneRedirects) -> Vec<&'a str> {
    let Some(tf) = present(p.source.traffic_filter.as_ref()) else {
        return z.networks.keys().map(String::as_str).collect();
    };
    let nf = &tf["networkFilter"];
    let Some(ids) = nf["networkIds"].as_array() else {
        return Vec::new();
    };
    if !is(&tf["type"], "NETWORK")
        || present(tf.get("portFilter")).is_some()
        || present(tf.get("macAddressFilter")).is_some()
    {
        return Vec::new();
    }
    z.networks
        .keys()
        .map(String::as_str)
        .filter(|n| ids.iter().any(|i| i.as_str() == Some(*n)) != opposite(nf))
        .collect()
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
    matches_family(p, z) && !matched_networks(p, z).is_empty()
}

fn matches_family(p: &FirewallPolicy, z: &ZoneRedirects) -> bool {
    let scope = p.ip_protocol_scope.ip_version.as_str();
    scope.eq_ignore_ascii_case("IPV4_AND_IPV6") || scope.eq_ignore_ascii_case(z.ip_version())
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
        .filter(|p| p.enabled && matches_family(p, z))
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
