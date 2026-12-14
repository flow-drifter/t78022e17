//! Where the gateway's own rules go (#729): directly above a UniFi-managed block of the
//! gateway's traffic to External, found by walking the filter table from `OUTPUT`.
//!
//! A block counts when all of these hold, or nothing is placed:
//!
//! - It is a `REJECT` or `DROP` that UniFi manages (a Firewall Policy: its `FIREWALL_POLICY`
//!   tag, or UniFi's numeric comment in the user policy range) and matches every packet that
//!   reaches it. A block of only some traffic would let a permission above it skip a deny below
//!   it.
//! - Each jump is restricted to the verified uplink even when another interface shares its chain.
//! - Its chain carries only the gateway's own traffic: no chain reached from `FORWARD` or
//!   `INPUT` reaches it, Picket's gateway chain or the gateway sets. Forwarded clients can then
//!   never match a gateway grant.
//! - The blocks found cover every uplink (each interface with a default route): an uplink
//!   without one would carry the gateway's traffic past Picket's rules unverified.
//!
//! Anything this can't read (an over-long rule on the way, a negated interface, a chain loop)
//! leaves the family unavailable. Every step fails closed.

use std::collections::HashSet;

use picket_api::helper::sets;

use crate::iptables::layout::{is_log, is_tagged_policy, is_unifi_user_policy_comment, log_for};
use crate::iptables::model::{Rule, Spec, Table};

/// Picket's chain for the gateway's own traffic.
pub const GW: &str = "PICKET-GW";
/// How deep the walk from `OUTPUT` goes.
const MAX_DEPTH: usize = 8;
/// Most rules one walk reads, counting a chain again each time it is reached: chains reached
/// many times over (shared dispatch chains) can't hold the gateway thread, and its watchdog, for
/// long. Far above a gateway's own path.
const MAX_WORK: usize = 50_000;
const TERMINAL: [&str; 4] = ["ACCEPT", "DROP", "REJECT", "RETURN"];

/// Is `r` Picket's jump to [`GW`]?
pub fn is_gw_jump(r: &Rule) -> bool {
    r.target_name() == Some(GW)
}

/// One place for the jump: directly above the block at `block` (and its log rules) in `chain`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    pub chain: String,
    /// Index (0-based) in the chain without Picket's gateway jumps where the jump goes.
    pub index: usize,
    /// The block: its comment, or its rule text.
    pub block: String,
    /// Match only this verified uplink, even in a shared WAN chain.
    pub uplink: String,
}

/// What a family's table shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Layout {
    Blocks(Vec<Place>),
    /// No UniFi-managed block of the gateway's traffic to External: UniFi decides.
    NoBlock,
    Unavailable(String),
}

/// The way from `OUTPUT` to a chain: its interface limit and whether it leads to External.
#[derive(Clone, Debug, Default)]
struct Way {
    uplink: Option<String>,
    partial: bool,
}

impl Way {
    fn dispatch(&self, name: &str, s: &Spec, uplinks: &[String]) -> Result<Option<Self>, String> {
        let mut next = self.clone();
        // Only a literal output interface can narrow the path without
        // losing coverage of some traffic on that interface.
        let mut dispatch = s.clone();
        dispatch.out_if = None;
        next.partial |= !dispatch.matches_everything();
        if let Some(o) = &s.out_if {
            if o.neg {
                return Err(format!("{name} dispatches by a negated interface"));
            }
            if let Some(prefix) = o.val.strip_suffix('+') {
                if !uplinks.iter().any(|u| u.starts_with(prefix)) {
                    return Ok(None);
                }
                return Err(format!("{name} dispatches by an interface pattern {}", o.val));
            }
            if !uplinks.contains(&o.val) || self.uplink.as_ref().is_some_and(|i| i != &o.val) {
                return Ok(None);
            }
            next.uplink = Some(o.val.clone());
        }
        Ok(Some(next))
    }
}

/// Does the block match every packet: only comments besides its target?
fn unconditional(s: &Spec) -> bool {
    s.matches_everything()
}

fn is_managed_block(specs: &[&Spec], i: usize) -> bool {
    let s = specs[i];
    matches!(s.target_name(), Some("REJECT" | "DROP"))
        && unconditional(s)
        && (is_tagged_policy(specs, i) || is_unifi_user_policy_comment(s))
}

/// The chains reached (by jump or goto) from `start`, `start` included.
fn reached(t: &Table, start: &str) -> HashSet<String> {
    let mut seen = HashSet::new();
    let mut todo = vec![start.to_owned()];
    while let Some(c) = todo.pop() {
        if !seen.insert(c.clone()) {
            continue;
        }
        let Some(ch) = t.chain(&c) else { continue };
        for r in &ch.rules {
            if let Some(n) = r.target_name()
                && t.has_chain(n)
            {
                todo.push(n.to_owned());
            }
        }
    }
    seen
}

fn uses_gw_set(r: &Rule) -> bool {
    r.spec().is_some_and(|s| {
        s.modules.iter().any(|m| {
            m.name == "set"
                && m.opt("--match-set")
                    .and_then(|o| o.args.first())
                    .is_some_and(|n| n == sets::PICKET_GW4 || n == sets::PICKET_GW6)
        })
    })
}

struct Walk<'a> {
    t: &'a Table,
    uplinks: &'a [String],
    found: Vec<Place>,
    other_paths: HashSet<String>,
    stack: Vec<String>,
    /// Rules still to be read ([`MAX_WORK`]).
    work: usize,
}

impl Walk<'_> {
    fn chain(&mut self, name: &str, way: &Way) -> Result<(), String> {
        if self.stack.len() >= MAX_DEPTH {
            return Err(format!("the way to {name} is deeper than {MAX_DEPTH} chains"));
        }
        if self.stack.iter().any(|c| c == name) {
            return Err(format!("{name} jumps back into itself"));
        }
        let Some(ch) = self.t.chain(name) else {
            return Ok(());
        };
        self.work = self
            .work
            .checked_sub(ch.rules.len() + 1)
            .ok_or_else(|| format!("the gateway's path reaches more than {MAX_WORK} rules"))?;
        self.stack.push(name.to_owned());
        let rules: Vec<&Rule> = ch.rules.iter().filter(|r| !is_gw_jump(r)).collect();
        let mut specs = Vec::with_capacity(rules.len());
        for r in &rules {
            match r.spec() {
                Some(s) => specs.push(s),
                None => return Err(format!("{name} holds a rule too long to read")),
            }
        }
        for (i, s) in specs.iter().enumerate() {
            let target = s.target_name().unwrap_or("");
            if is_managed_block(&specs, i) {
                let Some(uplink) = &way.uplink else {
                    self.other_paths.insert(name.to_owned());
                    break;
                };
                if way.partial {
                    return Err(format!("{name} is reached through a conditional dispatch"));
                }
                self.found.push(Place {
                    chain: name.to_owned(),
                    index: log_for(&specs, i).start,
                    block: s
                        .comment()
                        .map_or_else(|| rules[i].args_text().unwrap_or_default(), str::to_owned),
                    uplink: uplink.clone(),
                });
                break;
            }
            if self.t.has_chain(target) && target != GW {
                let Some(next) = way.dispatch(name, s, self.uplinks)? else {
                    continue;
                };
                self.chain(target, &next)?;
                if s.target.as_ref().is_some_and(|t| t.goto) && s.matches_everything() {
                    break;
                }
                continue;
            }
            if TERMINAL.contains(&target) && unconditional(s) && !is_log(s) {
                break;
            }
        }
        self.stack.pop();
        Ok(())
    }
}

/// Where the gateway's jumps go in this family's filter table, with `uplinks` the interfaces
/// carrying its default routes.
pub fn find(t: &Table, uplinks: &[String]) -> Layout {
    if uplinks.is_empty() {
        return Layout::Unavailable("no default route: the gateway's uplinks are unknown".into());
    }
    if uplinks.iter().any(|u| !crate::rules::valid_ifname(u)) {
        return Layout::Unavailable("invalid default route interface".into());
    }
    let mut w = Walk {
        t,
        uplinks,
        found: Vec::new(),
        other_paths: HashSet::new(),
        stack: Vec::new(),
        work: MAX_WORK,
    };
    if let Err(e) = w.chain("OUTPUT", &Way::default()) {
        return Layout::Unavailable(e);
    }
    if w.found.is_empty() {
        return Layout::NoBlock;
    }
    // Only the gateway's own traffic may reach the blocks' chains, Picket's chain and sets.
    let mut others = reached(t, "FORWARD");
    others.extend(reached(t, "INPUT"));
    for p in &w.found {
        if w.other_paths.contains(&p.chain) {
            return Layout::Unavailable(format!("{} is reachable without a verified uplink", p.chain));
        }
        if others.contains(&p.chain) {
            return Layout::Unavailable(format!("{} also carries forwarded or inbound traffic", p.chain));
        }
    }
    if others.contains(GW) {
        return Layout::Unavailable(format!("forwarded or inbound traffic reaches {GW}"));
    }
    for c in &others {
        if t.chain(c).is_some_and(|ch| ch.rules.iter().any(uses_gw_set)) {
            return Layout::Unavailable(format!(
                "{c} matches the gateway's grants on forwarded or inbound traffic"
            ));
        }
    }
    // Every uplink behind a block.
    for u in uplinks {
        let covered = w.found.iter().any(|p| &p.uplink == u);
        if !covered {
            return Layout::Unavailable(format!("uplink {u} has no verified block"));
        }
    }
    // Several uplinks can share the very same block. Place one scoped jump per uplink.
    let mut placed = HashSet::new();
    w.found
        .retain(|p| placed.insert((p.chain.clone(), p.uplink.clone())));
    Layout::Blocks(w.found)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(text: &str) -> Table {
        Table::parse(text).unwrap()
    }

    fn up(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| (*s).to_owned()).collect()
    }

    /// A synthetic gateway path (written for these tests, not recorded from a gateway):
    /// `OUTPUT` → `UBIOS_OUTPUT_JUMP` → by uplink → the Gateway→External chain ending in a
    /// Block All.
    pub(crate) const BASIC: &str =
        include_str!("../../../../fixtures/unifi/filter-gateway-output-block-all.rules");

    /// Chains that each dispatch many times to the next one: the walk stops at its work budget
    /// instead of reading the last chain millions of times.
    #[test]
    fn repeated_dispatch_to_shared_chains_is_bounded() {
        let mut text =
            String::from("*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n");
        for i in 0..7 {
            text.push_str(&format!(":C{i} - [0:0]\n"));
        }
        text.push_str("-A OUTPUT -j C0\n");
        for i in 0..6 {
            for p in 0..12 {
                text.push_str(&format!("-A C{i} -p tcp --dport {} -j C{}\n", 1000 + p, i + 1));
            }
        }
        text.push_str("-A C6 -p udp -j ACCEPT\nCOMMIT\n");
        let started = std::time::Instant::now();
        match find(&t(&text), &up(&["eth4"])) {
            Layout::Unavailable(why) => assert!(why.contains("more than"), "{why}"),
            other => panic!("{other:?}"),
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn the_block_of_the_gateways_external_traffic_is_found() {
        let l = find(&t(BASIC), &up(&["eth4"]));
        assert_eq!(
            l,
            Layout::Blocks(vec![Place {
                chain: "UBIOS_LOCAL_WAN_USER".into(),
                index: 3,
                block: "FIREWALL_POLICY 30000 Block All".into(),
                uplink: "eth4".into(),
            }])
        );
    }

    #[test]
    fn a_partial_dispatch_cannot_prove_coverage_of_an_uplink() {
        for narrow in [
            "-p tcp",
            "-s 192.0.2.0/24",
            "-m conntrack --ctstate NEW",
            "-o other",
        ] {
            let partial = BASIC.replace("-A OUTPUT -j", &format!("-A OUTPUT {narrow} -j"));
            assert_ne!(partial, BASIC);
            assert!(
                !matches!(find(&t(&partial), &up(&["eth4"])), Layout::Blocks(_)),
                "{narrow}"
            );
        }
    }

    #[test]
    fn a_label_cannot_prove_egress_or_exclude_a_second_path() {
        let label = BASIC.replace("-o eth4 ", "");
        assert_eq!(find(&t(&label), &up(&["eth4"])), Layout::NoBlock);
        let shared = BASIC.replace(
            "-A UBIOS_OUTPUT_USER -o eth4",
            "-A UBIOS_OUTPUT_USER -o br0 -j UBIOS_LOCAL_WAN_USER\n-A UBIOS_OUTPUT_USER -o eth4",
        );
        assert!(
            matches!(find(&t(&shared), &up(&["eth4"])), Layout::Blocks(p) if p.len() == 1 && p[0].uplink == "eth4")
        );
        assert!(matches!(find(&t(&shared), &up(&["eth4", "br0"])), Layout::Blocks(p) if p.len() == 2));
        let unscoped = shared.replace("-o br0 ", "");
        assert!(matches!(
            find(&t(&unscoped), &up(&["eth4"])),
            Layout::Unavailable(_)
        ));
    }

    #[test]
    fn unrelated_vpn_and_idle_wan_do_not_mask_a_missing_block() {
        let shared = BASIC.replace("-A UBIOS_OUTPUT_USER -o eth4",
            "-A UBIOS_OUTPUT_USER -o vpn+ -j UBIOS_LAN_WAN_USER\n-A UBIOS_OUTPUT_USER -o wan2 -j UBIOS_LOCAL_WAN_USER\n-A UBIOS_OUTPUT_USER -o eth4");
        let Layout::Blocks(p) = find(&t(&shared), &up(&["eth4"])) else {
            panic!("block missing")
        };
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].uplink, "eth4");
        let no_block = shared.replace("-j REJECT", "-j ACCEPT");
        assert_eq!(find(&t(&no_block), &up(&["eth4"])), Layout::NoBlock);
    }

    #[test]
    fn every_uplink_needs_a_block() {
        assert_eq!(
            find(&t(BASIC), &up(&["eth4", "ppp0"])),
            Layout::Unavailable("uplink ppp0 has no verified block".into())
        );
        assert!(matches!(find(&t(BASIC), &[]), Layout::Unavailable(_)));
        // A second uplink with its own chain and block: two places.
        let two = BASIC
            .replace(
                ":UBIOS_LAN_WAN_USER - [0:0]\n",
                ":UBIOS_LAN_WAN_USER - [0:0]\n:UBIOS_LOCAL_WAN2_USER - [0:0]\n",
            )
            .replace(
                "-A UBIOS_LAN_WAN_USER -m comment",
                "-A UBIOS_OUTPUT_USER -o ppp0 -m comment --comment \"UBIOS zone External\" -j UBIOS_LOCAL_WAN2_USER\n-A UBIOS_LOCAL_WAN2_USER -m comment --comment \"FIREWALL_POLICY 30002 Block All\" -j DROP\n-A UBIOS_LAN_WAN_USER -m comment",
            );
        match find(&t(&two), &up(&["eth4", "ppp0"])) {
            Layout::Blocks(p) => {
                assert_eq!(p.len(), 2);
                assert_eq!(p[1].chain, "UBIOS_LOCAL_WAN2_USER");
                assert_eq!(p[1].index, 0);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn without_a_managed_unconditional_block_nothing_is_placed() {
        let none = BASIC
            .replace("FIREWALL_POLICY 30000 Block All", "my own block")
            .replace("[FIREWALL_POLICY-R-30000]", "mine");
        assert_eq!(find(&t(&none), &up(&["eth4"])), Layout::NoBlock);
        // A block of only some traffic is no block.
        let partial = BASIC.replace(
            "-A UBIOS_LOCAL_WAN_USER -m comment --comment \"FIREWALL_POLICY 30000 Block All\" -j REJECT",
            "-A UBIOS_LOCAL_WAN_USER -p tcp -m comment --comment \"FIREWALL_POLICY 30000 Block All\" -j REJECT",
        );
        assert_eq!(find(&t(&partial), &up(&["eth4"])), Layout::NoBlock);
        // A block on the way to internal networks isn't one of External.
        let internal = BASIC.replace(
            "-o eth4 -m comment --comment \"UBIOS zone External\"",
            "-o br0 -m comment --comment \"UBIOS zone Internal\"",
        );
        assert_eq!(find(&t(&internal), &up(&["eth4"])), Layout::NoBlock);
    }

    #[test]
    fn a_chain_shared_with_forwarded_traffic_is_refused() {
        let shared = BASIC.replace(
            "-A FORWARD -j UBIOS_LAN_WAN_USER",
            "-A FORWARD -j UBIOS_LAN_WAN_USER\n-A FORWARD -o eth4 -j UBIOS_LOCAL_WAN_USER",
        );
        assert_eq!(
            find(&t(&shared), &up(&["eth4"])),
            Layout::Unavailable("UBIOS_LOCAL_WAN_USER also carries forwarded or inbound traffic".into())
        );
        let set = BASIC.replace(
            "-A UBIOS_LAN_WAN_USER -m comment",
            "-A UBIOS_LAN_WAN_USER -m set --match-set picket-gw4 dst -j ACCEPT\n-A UBIOS_LAN_WAN_USER -m comment",
        );
        assert!(
            matches!(find(&t(&set), &up(&["eth4"])), Layout::Unavailable(r) if r.contains("gateway's grants"))
        );
    }

    #[test]
    fn what_cant_be_read_fails_closed() {
        let neg = BASIC.replace("-o eth4 -m comment", "! -o br0 -m comment");
        assert!(matches!(find(&t(&neg), &up(&["eth4"])), Layout::Unavailable(r) if r.contains("negated")));
        let wild = BASIC.replace("-o eth4 -m comment", "-o eth+ -m comment");
        assert!(matches!(find(&t(&wild), &up(&["eth4"])), Layout::Unavailable(r) if r.contains("pattern")));
        let looped = BASIC.replace(
            "-A UBIOS_LOCAL_WAN_USER -m conntrack --ctstate RELATED",
            "-A UBIOS_LOCAL_WAN_USER -j UBIOS_OUTPUT_USER\n-A UBIOS_LOCAL_WAN_USER -m conntrack --ctstate RELATED",
        );
        assert!(matches!(find(&t(&looped), &up(&["eth4"])), Layout::Unavailable(r) if r.contains("itself")));
    }

    #[test]
    fn picket_own_jump_doesnt_move_the_place() {
        let placed = BASIC
            .replace(
                "-A UBIOS_LOCAL_WAN_USER -m conntrack --ctstate NEW",
                "-A UBIOS_LOCAL_WAN_USER -j PICKET-GW\n-A UBIOS_LOCAL_WAN_USER -m conntrack --ctstate NEW",
            )
            .replace(
                ":UBIOS_LAN_WAN_USER - [0:0]\n",
                ":UBIOS_LAN_WAN_USER - [0:0]\n:PICKET-GW - [0:0]\n",
            );
        match find(&t(&placed), &up(&["eth4"])) {
            Layout::Blocks(p) => assert_eq!(p[0].index, 3),
            other => panic!("{other:?}"),
        }
    }
}
