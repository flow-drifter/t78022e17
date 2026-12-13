//! The gateway's rules (#729) as `iptables-restore --noflush` text: Picket's chain [`GW`] and
//! a plain jump to it directly above each verified block ([`super::layout`]).
//!
//! - **Enforce:** established traffic, the protected destinations and the destinations granted
//!   from the gateway's own DNS answers (`picket-gw4`/`picket-gw6`) are accepted; a new
//!   connection to anything else is counted and returns to the block below.
//! - **Monitor:** nothing is accepted. A new connection to a destination no answer granted is
//!   counted, then returns to the block.
//! - **Off:** no jump and no chain.
//!
//! The jump matches nothing itself: it inherits the way to the block (the uplink, External), so
//! the grants follow whichever uplink the gateway's traffic leaves by, as long as a verified
//! block covers it.

use ipnet::IpNet;
use picket_api::gateway::{GatewayMode, Protected};
use picket_api::helper::sets;

use super::layout::{GW, Place, is_gw_jump};
use crate::iptables::Family;
use crate::iptables::model::{Table, norm_text};

/// The comment on the rule whose counter is the misses.
pub const MISS: &str = "picket gateway miss";

fn set_of(f: Family) -> &'static str {
    match f {
        Family::V4 => sets::PICKET_GW4,
        Family::V6 => sets::PICKET_GW6,
    }
}

/// `p` as rule matches in family `f`: none when it is another family's or doesn't parse.
fn protected_matches(p: &Protected, f: Family) -> Result<Option<Vec<String>>, String> {
    let net: IpNet = p
        .net
        .trim()
        .parse()
        .or_else(|_| p.net.trim().parse::<std::net::IpAddr>().map(IpNet::from))
        .map_err(|_| format!("protected destination {:?} isn't an address or CIDR", p.net))?;
    let net = net.trunc();
    if net.addr().is_ipv4() != (f == Family::V4) {
        return Ok(None);
    }
    let dst = if net.prefix_len() == 0 {
        String::new()
    } else {
        format!("-d {net} ")
    };
    let protos: Vec<&str> = match (p.proto.as_deref(), p.port) {
        (None, None) => vec![],
        (None, Some(_)) => vec!["tcp", "udp"],
        (Some(x @ ("tcp" | "udp")), _) => vec![x],
        (Some(x), _) => return Err(format!("protected destination {:?}: protocol {x:?}", p.net)),
    };
    // Only fixed text goes into restore input. Labels belong to the operator UI.
    let comment = r#"-m comment --comment "picket protected""#;
    if protos.is_empty() {
        return Ok(Some(vec![format!("{dst}{comment}")]));
    }
    Ok(Some(
        protos
            .into_iter()
            .map(|pr| match p.port {
                Some(port) => format!("{dst}-p {pr} -m {pr} --dport {port} {comment}"),
                None => format!("{dst}-p {pr} {comment}"),
            })
            .collect(),
    ))
}

/// The rules of [`GW`] for `mode` in family `f`, as `iptables-save` prints their arguments.
/// `Err` names a protected destination that doesn't parse.
pub fn chain_rules(mode: GatewayMode, f: Family, protect: &[Protected]) -> Result<Vec<String>, String> {
    let set = set_of(f);
    let mut out = Vec::new();
    let pass = match mode {
        GatewayMode::Off => return Ok(out),
        GatewayMode::Monitor => "RETURN",
        GatewayMode::Enforce => "ACCEPT",
    };
    if mode == GatewayMode::Enforce {
        out.push(
            "-m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment \"picket gateway established\" -j ACCEPT"
                .to_owned(),
        );
    }
    for p in protect {
        for m in protected_matches(p, f)?.unwrap_or_default() {
            out.push(format!("{m} -j {pass}"));
        }
    }
    out.push(format!(
        "-m set --match-set {set} dst -m comment --comment \"picket gateway granted\" -j {pass}"
    ));
    out.push(format!(
        "-m conntrack --ctstate NEW -m comment --comment \"{MISS}\" -j RETURN"
    ));
    Ok(out)
}

/// Where Picket's jumps are now: (chain, position) in table order.
fn jumps(t: &Table) -> Vec<(String, usize)> {
    t.chains
        .iter()
        .flat_map(|c| {
            c.rules
                .iter()
                .enumerate()
                .filter(|(_, r)| is_gw_jump(r))
                .map(|(i, _)| (c.name.clone(), i))
        })
        .collect()
}

/// Where the jumps belong for `places`: (chain, position) once in place.
fn wanted(places: &[Place]) -> Vec<(String, usize)> {
    let mut w: Vec<(String, usize)> = Vec::new();
    let mut sorted: Vec<&Place> = places.iter().collect();
    sorted.sort_by(|a, b| a.chain.cmp(&b.chain).then(a.index.cmp(&b.index)));
    let mut before = 0;
    let mut chain = "";
    for p in sorted {
        if p.chain != chain {
            chain = &p.chain;
            before = 0;
        }
        w.push((p.chain.clone(), p.index + before));
        before += 1;
    }
    w
}

/// Whether the jump rules are plain (`-j PICKET-GW`, nothing else).
fn plain_jumps(t: &Table) -> bool {
    t.chains
        .iter()
        .flat_map(|c| &c.rules)
        .filter(|r| is_gw_jump(r))
        .all(|r| {
            r.args_text()
                .is_some_and(|a| norm_text(&a) == norm_text(&format!("-j {GW}")))
        })
}

/// The restore text bringing family table `t` to `rules` in [`GW`] with a jump at each of
/// `places`; `None` when it is so already. With no places (or mode off: no rules) the jumps
/// and the chain go.
pub fn render(t: &Table, rules: &[String], places: &[Place]) -> Option<String> {
    let off = rules.is_empty() || places.is_empty();
    let have_rules: Option<Vec<String>> = t.chain(GW).map(|c| {
        c.rules
            .iter()
            .map(|r| r.args_text().map(|a| norm_text(&a)).unwrap_or_default())
            .collect()
    });
    let want_rules: Vec<String> = rules.iter().map(|r| norm_text(r)).collect();
    let mut want = if off { Vec::new() } else { wanted(places) };
    let mut have = jumps(t);
    want.sort();
    have.sort();
    let chain_ok = if off {
        have_rules.is_none()
    } else {
        have_rules.as_ref() == Some(&want_rules)
    };
    if chain_ok && want == have && plain_jumps(t) {
        return None;
    }
    let mut s = String::from("*filter\n");
    if !off || have_rules.is_some() {
        s.push_str(&format!(":{GW} - [0:0]\n-F {GW}\n"));
    }
    for c in &t.chains {
        for r in c.rules.iter().filter(|r| is_gw_jump(r)) {
            s.push_str(&format!("-D {} {}\n", c.name, r.args_text().unwrap_or_default()));
        }
    }
    if off {
        s.push_str(&format!("-X {GW}\n"));
    } else {
        for r in rules {
            s.push_str(&format!("-A {GW} {r}\n"));
        }
        let mut ins: Vec<&Place> = places.iter().collect();
        // Lowest last: an insert never shifts one made after it in the same chain.
        ins.sort_by(|a, b| a.chain.cmp(&b.chain).then(b.index.cmp(&a.index)));
        for p in ins {
            s.push_str(&format!("-I {} {} -j {GW}\n", p.chain, p.index + 1));
        }
    }
    s.push_str("COMMIT\n");
    Some(s)
}

/// The misses counted in `t`: the packets of [`GW`]'s miss rule.
pub fn misses(t: &Table) -> u64 {
    t.chain(GW)
        .into_iter()
        .flat_map(|c| &c.rules)
        .filter(|r| r.spec().and_then(|s| s.comment()) == Some(MISS))
        .filter_map(|r| r.counters.map(|(p, _)| p))
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prot(net: &str, proto: Option<&str>, port: Option<u16>, why: &str) -> Protected {
        Protected {
            net: net.into(),
            proto: proto.map(Into::into),
            port,
            why: why.into(),
        }
    }

    #[test]
    fn operator_labels_never_reach_the_restore_script() {
        let destination = |label| prot("192.0.2.10/32", Some("tcp"), Some(443), label);
        let render = |why| protected_matches(&destination(why), Family::V4).unwrap();
        assert_eq!(render("normal"), render("line one\nline two\\"));
    }

    #[test]
    fn enforce_accepts_only_what_is_protected_or_granted() {
        let p = [
            prot("192.0.2.10", Some("tcp"), Some(8443), "core"),
            prot("0.0.0.0/0", Some("udp"), Some(123), "time"),
            prot("2001:db8::53", None, Some(853), "upstream"),
        ];
        let v4 = chain_rules(GatewayMode::Enforce, Family::V4, &p).unwrap();
        assert_eq!(
            v4,
            vec![
                "-m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment \"picket gateway established\" -j ACCEPT",
                "-d 192.0.2.10/32 -p tcp -m tcp --dport 8443 -m comment --comment \"picket protected\" -j ACCEPT",
                "-p udp -m udp --dport 123 -m comment --comment \"picket protected\" -j ACCEPT",
                "-m set --match-set picket-gw4 dst -m comment --comment \"picket gateway granted\" -j ACCEPT",
                "-m conntrack --ctstate NEW -m comment --comment \"picket gateway miss\" -j RETURN",
            ]
        );
        let v6 = chain_rules(GatewayMode::Enforce, Family::V6, &p).unwrap();
        assert!(v6.iter().any(|r| r.starts_with("-d 2001:db8::53/128 -p tcp")));
        assert!(v6.iter().any(|r| r.starts_with("-d 2001:db8::53/128 -p udp")));
        assert!(v6.iter().any(|r| r.contains("picket-gw6")));
        assert!(!v6.iter().any(|r| r.contains("192.0.2.10")));
        // Monitor accepts nothing.
        let mon = chain_rules(GatewayMode::Monitor, Family::V4, &p).unwrap();
        assert!(mon.iter().all(|r| !r.ends_with("ACCEPT")), "{mon:?}");
        assert!(chain_rules(GatewayMode::Off, Family::V4, &p).unwrap().is_empty());
        assert!(chain_rules(GatewayMode::Enforce, Family::V4, &[prot("nope", None, None, "")]).is_err());
        assert!(
            chain_rules(
                GatewayMode::Enforce,
                Family::V4,
                &[prot("10.0.0.1", Some("icmp"), None, "")]
            )
            .is_err()
        );
    }

    fn table(extra_out: &str, gw: Option<&str>) -> Table {
        let mut s = String::from("*filter\n:OUTPUT ACCEPT [0:0]\n:LOCAL_WAN - [0:0]\n");
        if gw.is_some() {
            s.push_str(":PICKET-GW - [0:0]\n");
        }
        s.push_str("-A OUTPUT -o eth4 -j LOCAL_WAN\n");
        s.push_str("-A LOCAL_WAN -p udp -j ACCEPT\n");
        s.push_str(extra_out);
        s.push_str("-A LOCAL_WAN -m comment --comment \"FIREWALL_POLICY 1 Block All\" -j REJECT\n");
        if let Some(g) = gw {
            s.push_str(g);
        }
        s.push_str("COMMIT\n");
        Table::parse(&s).unwrap()
    }

    fn place(index: usize) -> Place {
        Place {
            chain: "LOCAL_WAN".into(),
            index,
            block: "b".into(),
            out_ifs: None,
        }
    }

    #[test]
    fn the_jump_goes_above_the_block_once_and_stays() {
        let rules = chain_rules(GatewayMode::Enforce, Family::V4, &[]).unwrap();
        let fresh = render(&table("", None), &rules, &[place(1)]).unwrap();
        assert!(fresh.contains(":PICKET-GW - [0:0]\n-F PICKET-GW\n"));
        assert!(fresh.contains("-I LOCAL_WAN 2 -j PICKET-GW\n"));
        // In place: nothing to do.
        let body: String = rules.iter().map(|r| format!("-A PICKET-GW {r}\n")).collect();
        let placed = table("-A LOCAL_WAN -j PICKET-GW\n", Some(&body));
        assert_eq!(render(&placed, &rules, &[place(1)]), None);
        // A jump that moved (a policy added above the block) goes back above the block.
        let moved = table(
            "-A LOCAL_WAN -j PICKET-GW\n-A LOCAL_WAN -d 1.2.3.4 -j REJECT\n",
            Some(&body),
        );
        let r = render(&moved, &rules, &[place(2)]).unwrap();
        assert!(r.contains("-D LOCAL_WAN -j PICKET-GW\n"));
        assert!(r.contains("-I LOCAL_WAN 3 -j PICKET-GW\n"));
        // Off: the jump and the chain go.
        let off = render(&placed, &[], &[]).unwrap();
        assert!(off.contains("-D LOCAL_WAN -j PICKET-GW\n") && off.contains("-X PICKET-GW\n"));
        assert_eq!(render(&table("", None), &[], &[]), None);
    }
}
