//! A simulated UniFi LAN, so the whole edge runs on any host (`picket-test-edge`): one network on
//! the loopback link, whose clients are the loopback addresses, and a controller that lists it.
//! Only the kernel's interface and neighbour tables are stood in for; profiles still come from a
//! UniFi assignment.

use std::net::IpAddr;

use picket_api::edge_config::{DNS_LISTENER, DOH_LISTENER, DOT_LISTENER};
use picket_api::unifi::{Assignment, NetworkAssignment};
use picket_unifi::testkit::{KEY, Server, Site};
use serde_json::{Value, json};

use crate::assignment::{Held, Paired};
use crate::dns::interfaces::{Interfaces, Table};
use crate::edge::Edge;
use crate::neighbours::{Mac, Neighbours};
use crate::service::Tuning;

/// The loopback link: the index a datagram's ingress names.
pub const LINK: u32 = 1;
/// The controller generation a simulated config names.
pub const GENERATION: &str = "lan";
/// The network's controller id.
pub const NETWORK: &str = "lan";
/// Its gateway addresses and prefixes: every other loopback address is a client.
pub const SUBNETS: [&str; 2] = ["127.255.255.254/8", "::3/126"];
/// The MAC client `ip` has: `02:00:00:MM:00:NN` for `127.0.M.N`, another for `::1`.
pub fn mac(ip: IpAddr) -> Mac {
    match ip {
        IpAddr::V4(v4) => [0x02, 0, 0, v4.octets()[2], 0, v4.octets()[3]],
        IpAddr::V6(v6) => [0x02, 0, 0, 6, 0, v6.octets()[15]],
    }
}

/// An interface table placing [`SUBNETS`] on [`LINK`] named `name`.
pub fn link_table(name: &str) -> Table {
    let mut table = Table::default();
    table.names.insert(LINK, name.into());
    for net in SUBNETS.iter().filter_map(|s| s.parse::<ipnet::IpNet>().ok()) {
        table.addrs.insert(net.addr(), LINK);
        table.nets.push((net, LINK));
    }
    table
}

/// Puts the edge on the simulated LAN, its clients `127.0.0.1` to `127.0.1.255` and `::1`, and its
/// listeners on free ports of 127.0.0.1. Storage is the data directory alone.
pub fn simulate(t: &mut Tuning) {
    t.interfaces = Some(Interfaces::simulated(link_table("lo")));
    let neighbours = Neighbours::new();
    let clients = (1..512u16).map(|n| {
        let [m, n] = n.to_be_bytes();
        IpAddr::from([127, 0, m, n])
    });
    let entries: Vec<_> = clients
        .chain([IpAddr::from(std::net::Ipv6Addr::LOCALHOST)])
        .map(|ip| (ip, mac(ip), LINK))
        .collect();
    neighbours.replace_on(&entries);
    t.neighbours = Some(neighbours);
    t.storage.verdicts_in_data_dir = true;
    // The test host's disk isn't a gateway's flash.
    t.storage.place.reserve = 0;
    t.storage.place.per_day = u64::MAX;
    t.dns.binds = [DNS_LISTENER, DOT_LISTENER, DOH_LISTENER]
        .map(|id| (id, (std::net::Ipv4Addr::LOCALHOST, 0).into()))
        .into();
}

/// A controller with one site, whose one network has `subnets`: an IPv4 one, then any IPv6 one,
/// each the gateway's address and prefix ([`SUBNETS`] for the simulated LAN). The
/// simulated LAN is listed as a VPN network of no known type: such a one is never redirected, and a test
/// edge has no firewall helper to check a redirect.
pub async fn controller(subnets: &[&str]) -> Server {
    controller_named(subnets, "site", NETWORK).await
}

/// [`controller`] with these ids of its site and network.
pub async fn controller_named(subnets: &[&str], site: &str, network: &str) -> Server {
    let purpose = if subnets == SUBNETS {
        "remote-user-vpn"
    } else {
        "corporate"
    };
    let mut lan = json!({"_id": network, "name": "LAN", "purpose": purpose, "enabled": true,
        "ip_subnet": subnets.first()});
    if let Some(v6) = subnets.get(1) {
        lan["ipv6_interface_type"] = "static".into();
        lan["ipv6_subnet"] = (*v6).into();
    }
    let site = Site {
        id: site.into(),
        name: "default".into(),
        role: "admin".into(),
        networks: vec![lan],
        // Tells the console at another address.
        devices: vec![
            json!({"_id": "gateway", "mac": "f0:00:00:00:00:01", "name": "Gateway", "model": "TEST-GW",
            "type": "udm", "adopted": true, "state": 1}),
        ],
        ..Default::default()
    };
    Server::start(vec![site], std::time::Duration::ZERO).await
}

/// What core needs to connect an edge to `controller` and to assign its network a profile.
pub fn connection(controller: &Server) -> Value {
    let network = controller.with(|s| s.sites[0].networks[0]["_id"].clone());
    json!({"url": controller.url(), "api_key": KEY, "network": network,
        "pin_sha256": controller.leaf_sha256.map(|b| format!("{b:02x}")).concat()})
}

/// The LAN's assignment: every client gets `profile`, and may name `additional` ones.
pub fn assignment(profile: &str, additional: Vec<String>) -> Assignment {
    Assignment {
        site: "default".into(),
        generation: GENERATION.into(),
        adoption_known: true,
        networks: vec![NetworkAssignment {
            id: NETWORK.into(),
            subnets: SUBNETS.map(Into::into).to_vec(),
            profile: Some(profile.into()),
            additional,
            ..Default::default()
        }],
        ..Default::default()
    }
}

fn held(a: Assignment, paired: Paired) -> Held {
    let now = picket_api::time::Timestamp::now().as_second();
    Held {
        lease: picket_api::unifi::AssignmentLease {
            id: "simulated".into(),
            observed_at: now,
            expires_at: now.saturating_add(86_400),
            read_id: None,
        },
        assignment: std::sync::Arc::new(a),
        paired,
        boot_expires: None,
    }
}

/// Applies `a` for a day beside config `config`, as if core had leased it: for an edge without
/// core.
pub fn hold(edge: &Edge, a: Assignment, config: &str) {
    edge.assignment.store(Some(held(a, Paired::with(config))));
}

/// An [`crate::assignment::Assignments`] holding `a` (for standalone firewall tests).
pub fn assignments(a: Assignment) -> crate::assignment::Assignments {
    let all = crate::assignment::Assignments::default();
    all.store(Some(held(a, Paired::default())));
    all
}
