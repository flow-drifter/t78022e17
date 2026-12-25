//! Whether Picket would let a client have a name it was seen connecting to
//! (`docs/decisions/0330-names-seen-by-a-sensor.md`).
//!
//! [`reached`] runs the steps of a DNS query that decide by the name alone, in the pipeline's order
//! and with its functions: the client's profile, the names the edge answers or forwards itself,
//! then temporary allows, allow bundles and block bundles. It asks nobody, counts and logs no
//! query, and raises no condition: the caller must drop a name that isn't blocked.
//!
//! The answer leans towards silence. A client that could have got the name some other way (another
//! query type, another of its addresses, a profile it may name over DoH or DoT) isn't said to have
//! passed a block.

use std::net::IpAddr;
use std::sync::Arc;

use picket_api::edge_config::BlockResponseType;
use picket_api::logs::Refusal;
use picket_rules::matcher::host_mapping_rewrites;
use picket_wire::QName;
use picket_wire::types::{class, rtype};

use super::assigned::{MacText, Resolved, resolve_arrived_in};
use super::cold::ColdBudget;
use super::filter::{self, BundleHit, Target, Verdict, Who};
use super::profiles::Choice;
use super::runtime::{DnsRuntime, NameRoute, ProfileRt};
use crate::edge::{ActiveState, Edge};
use crate::neighbours::Mac;

/// The query types a client learns a server's address by.
const ADDRESS_TYPES: [u16; 3] = [rtype::A, rtype::AAAA, rtype::HTTPS];

/// What [`reached`] says of one connection.
#[derive(Clone, Debug)]
pub enum Reached {
    /// An address query for the name isn't blocked for this client (its MAC). A block that needs the answer (an alias, an
    /// address) or a lookup provider isn't seen here.
    NotBlocked(Mac),
    /// Every query for the name's address would be blocked, from every address the client has and
    /// under every profile it may use: its MAC, its ordinary profile, the rule that blocks there,
    /// and every profile asked.
    Blocked {
        mac: Mac,
        profile: Arc<str>,
        hit: Box<BundleHit>,
        asked: Vec<Arc<ProfileRt>>,
    },
    /// The rules don't tell whether the client was allowed the name.
    Uncertain(Uncertain),
}

/// Why a connection can't be judged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Uncertain {
    /// No config is active yet, or the network interfaces couldn't be read.
    NotReady,
    /// The client isn't a device verified on its network (a routed or VPN client, one behind
    /// another router), or it gets no profile.
    Client,
    /// The server's address is private: a local service, whatever its name.
    PrivateServer,
    /// The edge answers the name itself, or forwards it to a zone's resolver.
    LocalName,
    /// The server is where the client's profile sends blocked names.
    BlockPage,
    /// A rule gives the name other addresses instead of blocking it.
    Rewrite,
    /// The first query types asked are blocked, a later one isn't.
    QueryType,
    /// Blocked under the client's ordinary profile, but not under another it may name, or not from
    /// another of its addresses (a rule for one address, or the profile of another network).
    OtherWay,
    /// Part of a block bundle couldn't be read, and no other blocks the name.
    Unread,
}

impl Uncertain {
    pub fn as_str(self) -> &'static str {
        match self {
            Uncertain::NotReady => "not_ready",
            Uncertain::Client => "client",
            Uncertain::PrivateServer => "private_server",
            Uncertain::LocalName => "local_name",
            Uncertain::BlockPage => "block_page",
            Uncertain::Rewrite => "rewrite",
            Uncertain::QueryType => "query_type",
            Uncertain::OtherWay => "other_way",
            Uncertain::Unread => "unread",
        }
    }
}

/// Whether `client` (on link `ingress`, when known) would get `name` now, having been seen
/// connecting to `server` for it (`None`: any public server).
pub async fn reached(
    edge: &Edge,
    client: IpAddr,
    ingress: Option<u32>,
    server: Option<IpAddr>,
    name: &QName,
) -> Reached {
    let active = edge.active();
    let Some(rt) = active.dns.as_deref() else {
        return Reached::Uncertain(Uncertain::NotReady);
    };
    // Without a current read of the interfaces a query is refused, whatever its name.
    if edge.dns.interfaces.snapshot().fresh_table().is_none() {
        return Reached::Uncertain(Uncertain::NotReady);
    }
    if server.is_some_and(picket_wire::reverse::is_private) {
        return Reached::Uncertain(Uncertain::PrivateServer);
    }
    let client = client.to_canonical();
    // Without an origin verdict: nothing is asked, nudged or raised for this client.
    let resolve = |ip: IpAddr, ingress: Option<u32>, named: Option<&str>| {
        let config = active.config_version.as_deref();
        resolve_arrived_in(edge, &active, rt, config, ip, ingress, named, None)
    };
    let ask = Ask {
        edge,
        active: &active,
        rt,
        server,
        name,
        cold: ColdBudget::new(&edge.dns.cold),
    };
    let who = resolve(client, ingress, None);
    let (Some(mac), Choice::Profile(ordinary)) = (who.device.mac, &who.choice) else {
        return Reached::Uncertain(Uncertain::Client);
    };
    let Some(ordinary) = rt.profile(ordinary) else {
        return Reached::Uncertain(Uncertain::Client);
    };
    let hit = match ask.under(&who, mac, ordinary).await {
        Under::Blocked(hit) => hit,
        Under::NotBlocked => return Reached::NotBlocked(mac),
        Under::Uncertain(why) => return Reached::Uncertain(why),
    };
    let mut asked = vec![Arc::clone(ordinary)];
    // Every other way it could have asked. A connection over IPv6 may follow a query over IPv4.
    let from = crate::bypass::policy_addrs(&edge.neighbours.snapshot(), &who.key, Some((client, ingress)));
    for (ip, link) in from {
        // A long list of addresses and profiles must not hold up the queries this thread serves.
        tokio::task::yield_now().await;
        let names = rt.profiles.values().map(|p| Some(&*p.dns_name));
        for named in std::iter::once(None).chain(names) {
            let r = resolve(ip, link, named);
            let profile = match &r.choice {
                Choice::Profile(p) if r.device.mac == Some(mac) => rt.profile(p),
                // The client's place on the network changed while it was judged.
                _ if ip == client && r.refusal != Some(Refusal::NamedNotPermitted) => {
                    return Reached::Uncertain(Uncertain::Client);
                }
                // Such a query would be refused.
                _ => continue,
            };
            let Some(p) = profile.filter(|p| !(ip == client && p.id == ordinary.id)) else {
                continue;
            };
            if !matches!(ask.under(&r, mac, p).await, Under::Blocked(_)) {
                return Reached::Uncertain(Uncertain::OtherWay);
            }
            if !asked.iter().any(|a| a.id == p.id) {
                asked.push(Arc::clone(p));
            }
        }
    }
    Reached::Blocked {
        mac,
        profile: Arc::clone(&ordinary.id),
        hit,
        asked,
    }
}

/// [`Reached`] for one way of asking.
enum Under {
    NotBlocked,
    Blocked(Box<BundleHit>),
    Uncertain(Uncertain),
}

/// One connection, as each way the client could have asked is judged.
struct Ask<'a> {
    edge: &'a Edge,
    active: &'a ActiveState,
    rt: &'a DnsRuntime,
    server: Option<IpAddr>,
    name: &'a QName,
    /// One wait on cold reads for all the passes, as a query has.
    cold: ColdBudget<'a>,
}

impl Ask<'_> {
    async fn under(&self, from: &Resolved, mac: Mac, profile: &ProfileRt) -> Under {
        let name = self.name.as_name();
        if !matches!(self.rt.route(profile, name, class::IN), NameRoute::Default) {
            return Under::Uncertain(Uncertain::LocalName);
        }
        let page = &profile.cfg.block_response;
        if page.kind == BlockResponseType::CustomIp
            && let Some(server) = self.server.map(|s| s.to_canonical())
            && [page.ipv4.map(IpAddr::V4), page.ipv6.map(IpAddr::V6)]
                .into_iter()
                .flatten()
                .any(|p| p.to_canonical() == server)
        {
            return Under::Uncertain(Uncertain::BlockPage);
        }
        let text = MacText::new(&mac);
        let names = [text.as_str()];
        let tags: [&str; 1] = [&profile.ctag];
        let who = Who {
            ip: from.device.ip,
            names: &names,
            tags: &tags,
        };
        let allows = self.edge.dns.temp_allows(self.edge);
        let null_ip = page.kind == BlockResponseType::NullIp;
        let mut first = None;
        for qtype in ADDRESS_TYPES {
            let out = filter::ladder(
                &self.active.bundles,
                profile,
                &who,
                &from.key,
                &*allows,
                Target::Name(self.name),
                qtype,
                &self.cold,
            )
            .await;
            let why = match out.verdict {
                Verdict::Block(hit) => {
                    first.get_or_insert(hit);
                    continue;
                }
                // Any other answer than the mapping's addresses is a block, as in the pipeline.
                Verdict::HostMapping(hit, ips) if !host_mapping_rewrites(qtype, &ips, null_ip) => {
                    first.get_or_insert(hit);
                    continue;
                }
                Verdict::Rewrite(..) | Verdict::HostMapping(..) => Uncertain::Rewrite,
                // DNS refuses it now, but nothing says that a list has it.
                Verdict::Unchecked => Uncertain::Unread,
                _ if first.is_some() => Uncertain::QueryType,
                // One type that isn't blocked is enough to have got an address.
                _ => return Under::NotBlocked,
            };
            return Under::Uncertain(why);
        }
        match first {
            Some(hit) => Under::Blocked(Box::new(hit)),
            None => Under::NotBlocked,
        }
    }
}
