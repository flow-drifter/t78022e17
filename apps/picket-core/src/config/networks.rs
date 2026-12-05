//! Networks (decision record 0220, "Networks"): named sets of address ranges and MAC addresses
//! that a profile's admitted sources, an edge's firewall lists and the web port's allow lists
//! refer to, instead of typing addresses where they are used.
//!
//! - **Built-in networks** come from code ([`builtins`]): `everyone`, `private` (what
//!   [`crate::net`] counts as LAN or link-local, and carrier-grade NAT's shared space) and
//!   `this-machine` (loopback). They are listed with the admin's networks but never stored, and
//!   can't be edited or deleted. Their ids are reserved.
//! - **References stay references** in the model. Core expands them where they are used, with
//!   the pure functions here: an edge's config gets a profile's admitted sources and its firewall
//!   lists as the strings it always read (ranges, MACs and client names), and the web port's
//!   allow lists are resolved with the shared references after every commit
//!   (`shared::Refs::allow`). An edit to a network is therefore an edit to everything that names
//!   it: the edges' configs change and the allow lists apply at once.
//! - **What applies where.** A profile's admitted sources take a network's ranges and MAC
//!   addresses, and client entries (their names, which the edge reads as the entry's MACs and
//!   ranges). The edge's firewall and the web port see addresses only: they take a network's
//!   ranges, and a warning names a network whose MAC addresses they leave out. The firewall's
//!   lists take no client entries: the edge reads only ranges there.
//! - **Limits.** An expansion stays within what its consumer takes
//!   ([`edge_limits::PROFILE_SOURCES`], [`edge_limits::FIREWALL_NETS`], [`ALLOW_LIST_NETS`]). One
//!   past it is refused against the consumer, naming the networks it expands.

use std::collections::{BTreeSet, HashSet};
use std::sync::LazyLock;

use ipnet::IpNet;
use picket_api::edge_limits;

use super::model::{Model, NetworkDef, NetworkRef, ProfileDef, SourceRef};
use super::validate::{Issue, MAX_LIST, Severity, is_display_name, is_slug};

/// Every address, IPv4 and IPv6.
pub const EVERYONE: &str = "everyone";
/// LAN, link-local and carrier-grade NAT addresses.
pub const PRIVATE: &str = "private";
/// Loopback: core itself, and an edge itself.
pub const THIS_MACHINE: &str = "this-machine";

/// The most entries one network holds.
pub const MAX_ENTRIES: usize = 256;
/// The most address ranges one of the web port's allow lists expands to.
pub const ALLOW_LIST_NETS: usize = 1024;

static BUILTINS: LazyLock<Vec<NetworkDef>> = LazyLock::new(|| {
    let def = |id: &str, name: &str, entries: Vec<&str>| NetworkDef {
        id: id.into(),
        name: name.into(),
        entries: entries.into_iter().map(str::to_string).collect(),
        system: true,
    };
    // IPv4 first: RFC 1918, carrier-grade NAT, link-local; then ULA and IPv6 link-local.
    let (lan, link) = (crate::net::LAN_RANGES, crate::net::LINK_LOCAL_RANGES);
    let family = |v6: bool| move |s: &&str| s.contains(':') == v6;
    let private: Vec<&str> = lan
        .into_iter()
        .filter(family(false))
        .chain([crate::net::CGNAT_RANGE])
        .chain(link.into_iter().filter(family(false)))
        .chain(lan.into_iter().filter(family(true)))
        .chain(link.into_iter().filter(family(true)))
        .collect();
    vec![
        def(EVERYONE, "Everyone", vec!["0.0.0.0/0", "::/0"]),
        def(PRIVATE, "Private networks", private),
        def(THIS_MACHINE, "This machine", vec!["127.0.0.0/8", "::1/128"]),
    ]
});

/// The built-in networks, in the order pickers list them.
pub fn builtins() -> &'static [NetworkDef] {
    &BUILTINS
}

/// True for a built-in network's id.
pub fn is_builtin(id: &str) -> bool {
    BUILTINS.iter().any(|n| n.id == id)
}

/// The network `id`: a built-in one or one of the model's.
pub fn get<'a>(m: &'a Model, id: &str) -> Option<&'a NetworkDef> {
    BUILTINS
        .iter()
        .find(|n| n.id == id)
        .or_else(|| m.networks.get(id))
}

/// Every network, the built-in ones first.
pub fn all(m: &Model) -> impl Iterator<Item = &NetworkDef> {
    BUILTINS.iter().chain(m.networks.values())
}

/// One entry of a network.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Entry {
    /// An address range; a single address is a host route.
    Net(IpNet),
    /// A MAC address in canonical form.
    Mac(String),
}

/// An entry as written: an address range (CIDR), a single address or a MAC address.
pub fn parse_entry(s: &str) -> Option<Entry> {
    crate::net::parse_net(s)
        .map(Entry::Net)
        .or_else(|| crate::net::normalize_mac(s).map(Entry::Mac))
}

/// An entry as a network stores it: a MAC address in canonical lowercase form, anything else as
/// written without surrounding whitespace.
pub fn normalize_entry(s: &str) -> String {
    match parse_entry(s) {
        Some(Entry::Mac(m)) => m,
        _ => s.trim().to_string(),
    }
}

/// Pushes `s` unless it is already there.
fn push_once(out: &mut Vec<String>, seen: &mut HashSet<String>, s: &str) {
    if seen.insert(s.to_string()) {
        out.push(s.to_string());
    }
}

/// A list of networks and client entries as an edge reads it: each network's entries and each
/// client entry's name, in order, each string once. A reference to nothing adds nothing
/// (validation reports it).
pub fn expand_sources(m: &Model, refs: &[SourceRef]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for r in refs {
        match r {
            SourceRef::Network(id) => {
                for e in get(m, id).map(|n| n.entries.as_slice()).unwrap_or_default() {
                    push_once(&mut out, &mut seen, e);
                }
            }
            SourceRef::Client(name) => {
                if m.clients.iter().any(|c| &c.name == name) {
                    push_once(&mut out, &mut seen, name);
                }
            }
        }
    }
    out
}

/// A profile's admitted sources as its edge config holds them ([`expand_sources`]).
pub fn admitted_sources(m: &Model, p: &ProfileDef) -> Vec<String> {
    expand_sources(m, &p.admitted_sources)
}

/// A list of networks for a consumer that sees addresses only (the edge's firewall, the web
/// port): the networks' address ranges, in order, each once. MAC addresses are left out.
pub fn expand_addresses(m: &Model, refs: &[NetworkRef]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for r in refs {
        for e in get(m, &r.network)
            .map(|n| n.entries.as_slice())
            .unwrap_or_default()
        {
            if matches!(parse_entry(e), Some(Entry::Net(_))) {
                push_once(&mut out, &mut seen, e);
            }
        }
    }
    out
}

/// [`expand_addresses`], parsed.
pub fn address_nets(m: &Model, refs: &[NetworkRef]) -> Vec<IpNet> {
    let mut out: Vec<IpNet> = Vec::new();
    for e in expand_addresses(m, refs) {
        if let Some(n) = crate::net::parse_net(&e)
            && !out.contains(&n)
        {
            out.push(n);
        }
    }
    out
}

/// The web port's allow lists as it enforces them: `web.allow_networks`,
/// `lists.allow_networks` and `metrics.allow_networks`, expanded.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AllowLists {
    pub web: Vec<IpNet>,
    pub lists: Vec<IpNet>,
    pub metrics: Vec<IpNet>,
}

/// The allow lists of `m`'s settings ([`AllowLists`]). A list past [`ALLOW_LIST_NETS`] (which
/// validation refuses) keeps its first ranges.
pub fn allow_lists(m: &Model) -> AllowLists {
    let nets = |refs: &[NetworkRef]| {
        let mut v = address_nets(m, refs);
        v.truncate(ALLOW_LIST_NETS);
        v
    };
    let s = &m.settings;
    AllowLists {
        web: nets(&s.web.allow_networks),
        lists: nets(&s.lists.allow_networks),
        metrics: nets(&s.metrics.allow_networks),
    }
}

/// Why a network can't be deleted: it is built in (`403`), or something still names it (`409`,
/// naming what does, as "Used by" lists it).
pub fn refuse_delete(m: &Model, id: &str) -> crate::error::CoreResult<()> {
    use crate::error::CoreError;
    if is_builtin(id) {
        return Err(CoreError::Forbidden(format!(
            "network {id:?} is built in: it can't be edited or deleted"
        )));
    }
    let users: Vec<String> = super::refs::of(m, super::model::EntityKind::Network, id)
        .used_by
        .into_iter()
        .map(|u| match u.kind {
            super::model::EntityKind::Settings => format!("setting {}", u.field),
            k => format!("{} {:?} ({})", k.as_str().replace('_', " "), u.id, u.field),
        })
        .collect();
    if users.is_empty() {
        Ok(())
    } else {
        Err(CoreError::Conflict(format!(
            "network {id:?} is still used by {}; remove it there first",
            users.join(", ")
        )))
    }
}

// ---------------------------------------------------------------------------------------------
// Validation

struct Out(Vec<Issue>);

impl Out {
    fn push(
        &mut self,
        severity: Severity,
        entity: &str,
        id: &str,
        field: Option<&str>,
        code: &str,
        message: String,
    ) {
        self.0.push(Issue {
            severity,
            entity: entity.into(),
            id: id.into(),
            field: field.map(str::to_string),
            code: code.into(),
            message,
        });
    }
    fn err(&mut self, entity: &str, id: &str, field: Option<&str>, code: &str, message: String) {
        self.push(Severity::Error, entity, id, field, code, message);
    }
    fn warn(&mut self, entity: &str, id: &str, field: Option<&str>, code: &str, message: String) {
        self.push(Severity::Warning, entity, id, field, code, message);
    }
}

/// Where a list of references sits, for its issues: a field of an entity, or a setting (whose
/// issues name the key as the id).
struct At<'a> {
    entity: &'a str,
    id: &'a str,
    field: Option<&'a str>,
    /// How messages name the list.
    what: &'a str,
}

/// Every network rule (module docs): the admin's networks, and every list that names networks.
pub fn issues(m: &Model) -> Vec<Issue> {
    let mut o = Out(Vec::new());
    for (id, n) in &m.networks {
        network_rules(&mut o, id, n);
    }
    for (id, p) in &m.profiles {
        let at = At {
            entity: "profile",
            id,
            field: Some("admitted_sources"),
            what: "admitted_sources",
        };
        source_list(m, &mut o, &at, &p.admitted_sources);
        let n = admitted_sources(m, p).len();
        if n > edge_limits::PROFILE_SOURCES {
            o.err(
                at.entity,
                id,
                at.field,
                "too_many",
                format!(
                    "admitted_sources expands to {n} entries, more than the {} an edge takes ({})",
                    edge_limits::PROFILE_SOURCES,
                    sizes(
                        m,
                        p.admitted_sources.iter().filter_map(|r| match r {
                            SourceRef::Network(id) => Some(id.as_str()),
                            SourceRef::Client(_) => None,
                        })
                    )
                ),
            );
        }
    }
    for (id, e) in &m.edges {
        let fw = &e.settings.firewall;
        for (field, list, what) in [
            (
                "firewall.always_reachable",
                &fw.always_reachable,
                "the firewall's always-reachable destinations",
            ),
            (
                "firewall.exempt_sources",
                &fw.exempt_sources,
                "the devices the firewall doesn't check",
            ),
        ] {
            let at = At {
                entity: "edge",
                id,
                field: Some(field),
                what,
            };
            address_list(m, &mut o, &at, list, edge_limits::FIREWALL_NETS);
        }
    }
    let s = &m.settings;
    for (key, list, what) in [
        (
            "web.allow_networks",
            &s.web.allow_networks,
            "who may open the page",
        ),
        (
            "lists.allow_networks",
            &s.lists.allow_networks,
            "who may download lists",
        ),
        (
            "metrics.allow_networks",
            &s.metrics.allow_networks,
            "who may read the metrics export",
        ),
    ] {
        let at = At {
            entity: "settings",
            id: key,
            field: None,
            what,
        };
        address_list(m, &mut o, &at, list, ALLOW_LIST_NETS);
    }
    // The page that changes these settings must stay reachable: a web allow list that admits no
    // address (none named, or MAC addresses only) would lock every admin out, loopback included.
    if expand_addresses(m, &s.web.allow_networks).is_empty() {
        o.err(
            "settings",
            "web.allow_networks",
            None,
            "nobody_admitted",
            "who may open the page must admit at least one address range (MAC addresses don't apply here), or nobody could change this setting again".into(),
        );
    }
    o.0
}

fn network_rules(o: &mut Out, id: &str, n: &NetworkDef) {
    let e = "network";
    if is_builtin(id) {
        o.err(
            e,
            id,
            Some("id"),
            "reserved_id",
            format!("{id:?} is a built-in network's id"),
        );
    } else if !is_slug(id) {
        o.err(
            e,
            id,
            Some("id"),
            "bad_id",
            format!("{id:?} is not a valid id (1–64 of a-z, 0-9, - and _)"),
        );
    }
    if !is_display_name(&n.name) {
        o.err(
            e,
            id,
            Some("name"),
            "bad_name",
            "the name must be 1–128 characters without control characters".into(),
        );
    }
    if n.entries.is_empty() {
        o.err(
            e,
            id,
            Some("entries"),
            "no_entries",
            "a network needs at least one address range, address or MAC address".into(),
        );
    }
    if n.entries.len() > MAX_ENTRIES {
        o.err(
            e,
            id,
            Some("entries"),
            "too_many",
            format!("a network holds at most {MAX_ENTRIES} entries"),
        );
    }
    let mut seen: HashSet<Entry> = HashSet::new();
    for s in &n.entries {
        match parse_entry(s) {
            None => o.err(
                e,
                id,
                Some("entries"),
                "bad_entry",
                format!("{s:?} is neither an address range, an address nor a MAC address"),
            ),
            Some(entry) => {
                if !seen.insert(entry) {
                    o.err(
                        e,
                        id,
                        Some("entries"),
                        "duplicate_entry",
                        format!("{s:?} is listed twice"),
                    );
                }
            }
        }
    }
}

/// A list of networks and client entries: bounded, each once, each naming something.
fn source_list(m: &Model, o: &mut Out, at: &At<'_>, refs: &[SourceRef]) {
    if refs.len() > MAX_LIST {
        o.err(
            at.entity,
            at.id,
            at.field,
            "too_many",
            format!(
                "{} names more than {MAX_LIST} networks and client entries",
                at.what
            ),
        );
    }
    let mut seen = HashSet::new();
    for r in refs {
        if !seen.insert(r) {
            let (kind, name) = match r {
                SourceRef::Network(id) => ("network", id),
                SourceRef::Client(n) => ("client entry", n),
            };
            o.err(
                at.entity,
                at.id,
                at.field,
                "duplicate",
                format!("{} names {kind} {name:?} twice", at.what),
            );
        }
        match r {
            SourceRef::Network(id) => unknown_network(m, o, at, id),
            SourceRef::Client(name) => {
                if !m.clients.iter().any(|c| &c.name == name) {
                    o.err(
                        at.entity,
                        at.id,
                        at.field,
                        "unknown_client",
                        format!("no client entry {name:?}"),
                    );
                }
            }
        }
    }
}

fn unknown_network(m: &Model, o: &mut Out, at: &At<'_>, id: &str) {
    if get(m, id).is_none() {
        o.err(
            at.entity,
            at.id,
            at.field,
            "unknown_network",
            format!("no network {id:?}"),
        );
    }
}

/// A list of networks for a consumer that sees addresses only: bounded, each once, each naming
/// a network, its ranges within `max`; a network's MAC addresses don't apply (a warning).
fn address_list(m: &Model, o: &mut Out, at: &At<'_>, refs: &[NetworkRef], max: usize) {
    if refs.len() > MAX_LIST {
        o.err(
            at.entity,
            at.id,
            at.field,
            "too_many",
            format!("{} names more than {MAX_LIST} networks", at.what),
        );
    }
    let mut seen = BTreeSet::new();
    for r in refs {
        if !seen.insert(&r.network) {
            o.err(
                at.entity,
                at.id,
                at.field,
                "duplicate",
                format!("{} names network {:?} twice", at.what, r.network),
            );
        }
        unknown_network(m, o, at, &r.network);
        if let Some(n) = get(m, &r.network)
            && n.entries
                .iter()
                .any(|e| matches!(parse_entry(e), Some(Entry::Mac(_))))
        {
            o.warn(
                at.entity,
                at.id,
                at.field,
                "macs_ignored",
                format!(
                    "network {:?} holds MAC addresses, which don't apply to {}: only its address ranges do",
                    n.name, at.what
                ),
            );
        }
    }
    let n = expand_addresses(m, refs).len();
    if n > max {
        o.err(
            at.entity,
            at.id,
            at.field,
            "too_many",
            format!(
                "{} expands to {n} address ranges, more than the {max} it takes ({})",
                at.what,
                sizes(m, refs.iter().map(|r| r.network.as_str()))
            ),
        );
    }
}

/// `"Home LAN": 200, "Guest Wi-Fi": 100` for the networks named.
fn sizes<'a>(m: &Model, ids: impl Iterator<Item = &'a str>) -> String {
    ids.filter_map(|id| get(m, id))
        .map(|n| format!("{:?}: {}", n.name, n.entries.len()))
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;
    use crate::config::model::ClientDef;

    fn net(id: &str, entries: &[&str]) -> NetworkDef {
        NetworkDef {
            id: id.into(),
            name: id.into(),
            entries: entries.iter().map(|s| s.to_string()).collect(),
            system: false,
        }
    }

    #[test]
    fn private_covers_every_lan_and_link_local_address() {
        let private: Vec<IpNet> = get(&Model::default(), PRIVATE)
            .unwrap()
            .entries
            .iter()
            .map(|e| crate::net::parse_net(e).unwrap())
            .collect();
        for r in crate::net::lan_ranges()
            .into_iter()
            .chain(crate::net::LINK_LOCAL_RANGES.iter().map(|s| s.parse().unwrap()))
        {
            assert!(private.contains(&r), "{r}");
        }
        for ip in [
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "fd00::1",
            "169.254.1.1",
            "fe80::1",
            "100.64.0.1",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(crate::net::nets_contain(&private, ip), "{ip}");
            assert_eq!(
                crate::net::is_lan_ip(&ip) || crate::net::is_link_local(&ip),
                ip != "100.64.0.1".parse::<IpAddr>().unwrap(),
                "{ip}"
            );
        }
        assert!(!crate::net::nets_contain(&private, "8.8.8.8".parse().unwrap()));
        assert!(builtins().iter().all(|n| n.system && is_builtin(&n.id)));
    }

    #[test]
    fn expansion_keeps_order_and_drops_repeats() {
        let mut m = Model::default();
        m.networks.insert(
            "home".into(),
            net("home", &["192.168.1.0/24", "aa:bb:cc:dd:ee:ff"]),
        );
        m.networks
            .insert("nas".into(), net("nas", &["192.168.1.0/24", "192.168.1.5"]));
        m.clients.push(ClientDef {
            name: "tablet".into(),
            ..Default::default()
        });
        let refs = vec![
            SourceRef::Network("home".into()),
            SourceRef::Client("tablet".into()),
            SourceRef::Network("nas".into()),
            SourceRef::Network("gone".into()),
            SourceRef::Client("gone".into()),
        ];
        assert_eq!(
            expand_sources(&m, &refs),
            vec!["192.168.1.0/24", "aa:bb:cc:dd:ee:ff", "tablet", "192.168.1.5"]
        );
        let refs = vec![NetworkRef::new("home"), NetworkRef::new("nas")];
        assert_eq!(expand_addresses(&m, &refs), vec!["192.168.1.0/24", "192.168.1.5"]);
        assert_eq!(address_nets(&m, &[NetworkRef::everyone()]).len(), 2);
    }

    #[test]
    fn entries_parse_and_normalise() {
        assert_eq!(normalize_entry(" AA-BB-CC-DD-EE-01 "), "aa:bb:cc:dd:ee:01");
        assert_eq!(normalize_entry(" 10.0.0.0/8 "), "10.0.0.0/8");
        assert!(parse_entry("fd00::/8").is_some());
        assert!(parse_entry("192.168.1.7").is_some());
        assert!(parse_entry("emma-tablet").is_none());
        let mut m = Model::default();
        m.networks
            .insert("x".into(), net("x", &["10.0.0.1", "10.0.0.1/32", "nope"]));
        m.networks
            .insert("everyone".into(), net("everyone", &["10.0.0.0/8"]));
        m.networks.insert("empty".into(), net("empty", &[]));
        let codes: Vec<(String, String)> = issues(&m).into_iter().map(|i| (i.id, i.code)).collect();
        for want in [
            ("x", "duplicate_entry"),
            ("x", "bad_entry"),
            ("everyone", "reserved_id"),
            ("empty", "no_entries"),
        ] {
            assert!(
                codes.contains(&(want.0.into(), want.1.into())),
                "{want:?} in {codes:?}"
            );
        }
    }
}
