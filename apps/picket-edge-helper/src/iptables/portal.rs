//! Which packets can carry the mark UniFi gives guests who haven't signed in at its hotspot
//! portal ([`PORTAL_MARK`]).
//!
//! With a guest network, UniFi puts `-m mark --mark 0x80000000/0x80000000 -j UBIOS_REDIRECTOR`
//! ahead of its NAT rules: marked port-53 queries go to UniFi's own resolver. It sets the mark in
//! `ebtables`, in a chain entered with `--logical-in` for the guest bridge. The redirect check
//! may ignore that rule for an interface only when nothing can have set the bit on its packets, so
//! this module looks for every rule ahead of the nat table that could:
//!
//! - `ebtables`: `broute`, `nat` and `filter`, the chains a frame for the gateway passes;
//! - iptables: `raw`, `mangle` and `nat`, from `PREROUTING`.
//!
//! Whatever isn't understood (a target, an option, a line) counts as setting the bit, and a table
//! that can't be read leaves the question open. So does a mark no `ebtables` rule is seen to set:
//! whatever sets it then is out of the check's sight. Like the redirect walk itself, this sees
//! only `ebtables` and iptables rules: `tc`, BPF and nftables programs are not looked at.

use std::collections::{HashMap, HashSet};

use super::model::{MAX_CHAINS, MAX_LINE, MAX_RULES, Module, Table, Target, join_toks, tokenize};

/// The mark of a guest who hasn't signed in: this one bit, matched with this mask.
pub const PORTAL_MARK: u32 = 0x8000_0000;

/// The `ebtables` tables that see a frame before the gateway routes it, with the chain it enters.
pub const BRIDGE_TABLES: [(&str, &str); 3] =
    [("broute", "BROUTING"), ("nat", "PREROUTING"), ("filter", "INPUT")];

/// The tables read beside the nat table, for one family.
#[derive(Clone, Debug, Default)]
pub struct Marks {
    pub bridge: std::sync::Arc<Vec<BridgeTable>>,
    /// iptables' `raw`, unless the kernel has none.
    pub raw: Option<Table>,
    pub mangle: Option<Table>,
}

/// Whose packets carry the mark on one interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carried {
    Never,
    /// The hotspot portal's `ebtables` rule for this very bridge sets it.
    BeforeSignIn,
}

/// A rule for a message, cut to a bounded length.
pub(super) fn shown(rule: &str) -> String {
    rule.chars().take(120).collect()
}

fn number(s: &str) -> Option<u32> {
    match s.strip_prefix("0x") {
        Some(h) => u32::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    }
}

/// Whether `value[/mask]` may have the bit in its value (one that can't be read may).
fn has_bit(s: Option<&String>) -> bool {
    s.and_then(|s| number(s.split('/').next()?))
        .is_none_or(|v| v & PORTAL_MARK != 0)
}

/// If `m` matches exactly the portal's mark and mask: whether the match is negated.
pub fn portal_match(m: &Module) -> Option<bool> {
    let [o] = m.opts.as_slice() else { return None };
    let [arg] = o.args.as_slice() else { return None };
    let (v, mask) = arg.split_once('/')?;
    (m.name == "mark"
        && o.name == "--mark"
        && number(v) == Some(PORTAL_MARK)
        && number(mask) == Some(PORTAL_MARK))
    .then_some(o.neg)
}

/// Does any rule of `t` match the portal's mark?
pub fn uses_portal_mark(t: &Table) -> bool {
    t.chains
        .iter()
        .flat_map(|c| &c.rules)
        .filter_map(|r| r.spec())
        .any(|s| s.modules.iter().any(|m| portal_match(m).is_some()))
}

/// Does any rule of `t` copy a local socket's mark to the packet (`-m socket --restore-skmark`)?
pub(super) fn copies_socket_mark(t: &Table) -> bool {
    t.chains
        .iter()
        .flat_map(|c| &c.rules)
        .filter_map(|r| r.spec())
        .flat_map(|s| &s.modules)
        .any(|m| m.name == "socket" && m.opt("--restore-skmark").is_some())
}

/// Could this `MARK` or `CONNMARK` target set or clear the bit? Either needs it in the value or
/// the mask.
pub(super) fn target_may_change(t: &Target) -> bool {
    let mask = match t.name.as_str() {
        "MARK" => "--set-xmark",
        "CONNMARK" if t.opt("--restore-mark").is_some() => "--nfmask",
        _ => return target_may_set(t),
    };
    let mask = t.opt(mask).and_then(|o| o.args.first()?.split('/').next_back());
    target_may_set(t) || mask.and_then(number).is_none_or(|m| m & PORTAL_MARK != 0)
}

/// Could this iptables target (no chain of its table) set the bit on a packet?
pub(super) fn target_may_set(t: &Target) -> bool {
    let arg = |n: &str| t.opt(n).and_then(|o| o.args.first());
    match t.name.as_str() {
        "ACCEPT" | "DROP" | "REJECT" | "RETURN" | "LOG" | "NFLOG" | "TRACE" | "AUDIT" | "DNAT"
        | "REDIRECT" | "NETMAP" | "CT" | "NOTRACK" | "TCPMSS" | "TCPOPTSTRIP" | "DSCP" | "TOS" | "TTL"
        | "HL" | "CLASSIFY" | "TEE" => false,
        // `--map-set` can copy a mark from the set.
        "SET" => t.opt("--map-set").is_some(),
        // mark = (mark & !mask) ^ value: a value without the bit never sets it.
        "MARK" => t.opts.len() != 1 || has_bit(arg("--set-xmark")),
        "CONNMARK" => match t.opts.first().map(|o| o.name.as_str()) {
            // These change the connection's mark, not the packet's.
            Some("--save-mark" | "--set-xmark") => false,
            // mark = (mark & !nfmask) ^ (connection mark & ctmask).
            Some("--restore-mark") => {
                t.opts
                    .iter()
                    .any(|o| !matches!(o.name.as_str(), "--restore-mark" | "--nfmask" | "--ctmask"))
                    || has_bit(arg("--ctmask"))
            }
            _ => true,
        },
        _ => true,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BridgeRule {
    /// The one bridge (or `name+`) the rule is limited to. `None`: any bridge, as far as read.
    logical_in: Option<String>,
    target: String,
    /// The rule as printed, if it may set the bit.
    sets: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BridgeChain {
    name: String,
    rules: Vec<BridgeRule>,
}

/// One `ebtables` table: only what decides which bridges' frames may get the bit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeTable {
    /// The built-in chain frames for the gateway enter.
    entry: &'static str,
    chains: Vec<BridgeChain>,
    index: HashMap<String, usize>,
}

impl BridgeTable {
    /// Parses `ebtables -t <table> -L`. The number of rules must be the one each chain's
    /// header names, so a line taken for something else fails the read rather than hiding a rule.
    pub fn parse(text: &str, entry: &'static str) -> Result<Self, &'static str> {
        let mut chains: Vec<BridgeChain> = Vec::new();
        let mut expected = 0usize;
        let mut total = 0usize;
        for line in text.lines().map(str::trim) {
            if line.is_empty() || (chains.is_empty() && line.starts_with("Bridge table: ")) {
                continue;
            }
            if let Some(head) = line.strip_prefix("Bridge chain: ") {
                if chains.last().is_some_and(|c| c.rules.len() != expected) {
                    return Err("a chain lists another number of rules than it has");
                }
                let mut it = head.split(", ");
                let name = it.next().unwrap_or_default().to_string();
                expected = it
                    .next()
                    .and_then(|e| e.strip_prefix("entries: "))
                    .and_then(|n| n.parse().ok())
                    .ok_or("a chain without its number of rules")?;
                if chains.len() >= MAX_CHAINS {
                    return Err("too many chains");
                }
                chains.push(BridgeChain {
                    name,
                    rules: Vec::new(),
                });
                continue;
            }
            total += 1;
            if total > MAX_RULES || line.len() > MAX_LINE {
                return Err("too many or too long rules");
            }
            let c = chains.last_mut().ok_or("a rule outside a chain")?;
            c.rules.push(bridge_rule(line));
        }
        if chains.last().is_some_and(|c| c.rules.len() != expected) {
            return Err("a chain lists another number of rules than it has");
        }
        if !chains.iter().any(|c| c.name == entry) {
            return Err("its built-in chain is missing");
        }
        let index: HashMap<String, usize> = chains
            .iter()
            .enumerate()
            .map(|(i, c)| (c.name.clone(), i))
            .collect();
        for r in chains.iter_mut().flat_map(|c| &mut c.rules) {
            if index.contains_key(&r.target) {
                r.sets = None;
            }
        }
        Ok(Self { entry, chains, index })
    }

    fn any_setter(&self) -> bool {
        self.chains
            .iter()
            .flat_map(|c| &c.rules)
            .any(|r| r.sets.is_some() && r.target == "mark")
    }

    /// Whether the bit may be set on frames of bridge `iface`: `Ok(true)` only by rules reached
    /// through a `--logical-in` naming it, `Err` (the rule) by one that isn't so limited.
    fn sets_for(&self, iface: &str) -> Result<bool, String> {
        let mut portal = false;
        let mut seen = HashSet::from([(self.entry, false)]);
        let mut todo = vec![(self.entry, false)];
        while let Some((name, limited)) = todo.pop() {
            let Some(c) = self.index.get(name).map(|&i| &self.chains[i]) else {
                continue;
            };
            for r in &c.rules {
                let limited = match &r.logical_in {
                    Some(b) if b == iface => true,
                    Some(b) if !b.strip_suffix('+').is_some_and(|p| iface.starts_with(p)) => continue,
                    _ => limited,
                };
                match &r.sets {
                    // A target not known here is no evidence of the portal.
                    Some(_) if limited && r.target == "mark" => portal = true,
                    Some(rule) => return Err(format!("ebtables {rule}")),
                    None if seen.insert((r.target.as_str(), limited)) => {
                        todo.push((r.target.as_str(), limited));
                    }
                    None => {}
                }
            }
        }
        Ok(portal)
    }
}

fn bridge_rule(line: &str) -> BridgeRule {
    let toks = tokenize(line);
    // A log prefix is printed in quotes without escapes, so what follows one can't be trusted to
    // be an option. ebtables prints the interfaces first.
    let plain = toks.iter().position(|t| t.quoted).unwrap_or(toks.len());
    let head = &toks[..plain];
    let named: Vec<usize> = (0..head.len())
        .filter(|&i| head[i].text == "--logical-in")
        .collect();
    let logical_in = match named.as_slice() {
        // Negated (before or after the option, by version): not limited to one bridge.
        &[i] if i == 0 || head[i - 1].text != "!" => {
            head.get(i + 1).filter(|t| t.text != "!").map(|t| t.text.clone())
        }
        _ => None,
    };
    let jump = toks.iter().rposition(|t| !t.quoted && t.text == "-j");
    let target = jump
        .and_then(|j| toks.get(j + 1))
        .map(|t| t.text.clone())
        .unwrap_or_default();
    let opts: Vec<&str> = jump
        .and_then(|j| toks.get(j + 2..))
        .unwrap_or_default()
        .iter()
        .map(|t| t.text.as_str())
        .collect();
    let may_set = match target.as_str() {
        "ACCEPT" | "DROP" | "CONTINUE" | "RETURN" | "snat" | "dnat" | "redirect" | "arpreply" => false,
        "mark" => match opts.as_slice() {
            ["--mark-and", _] | ["--mark-and", _, "--mark-target", _] => false,
            ["--mark-set" | "--mark-or" | "--mark-xor", v]
            | ["--mark-set" | "--mark-or" | "--mark-xor", v, "--mark-target", _] => {
                number(v).is_none_or(|v| v & PORTAL_MARK != 0)
            }
            _ => true,
        },
        // A chain of the table (settled once all are known), or a target not known here.
        _ => true,
    };
    BridgeRule {
        logical_in,
        sets: may_set.then(|| shown(&join_toks(&toks))),
        target,
    }
}

/// Whether frames that arrive on `iface` may get the bit in `ebtables`. `Err`: it can't be told.
pub(super) fn bridge_carried(tables: &[BridgeTable], iface: &str) -> Result<Carried, String> {
    if !tables.iter().any(BridgeTable::any_setter) {
        return Err("no ebtables rule was found that sets it".into());
    }
    let mut out = Carried::Never;
    for t in tables {
        if t.sets_for(iface)? {
            out = Carried::BeforeSignIn;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `ebtables -t nat -L` as version 1.8.11 prints it, with the guest bridge `br20`.
    fn listing(first: &str, guest: &str) -> String {
        let n = |s: &str| s.lines().count();
        format!(
            "Bridge table: nat\n\nBridge chain: PREROUTING, entries: {}, policy: ACCEPT\n{first}\n\
Bridge chain: OUTPUT, entries: 0, policy: ACCEPT\n\nBridge chain: GUEST, entries: {}, policy: RETURN\n{guest}\n",
            n(first),
            n(guest)
        )
    }

    fn carried(first: &str, guest: &str, iface: &str) -> Result<Carried, String> {
        let t = BridgeTable::parse(&listing(first, guest), "PREROUTING").unwrap();
        bridge_carried(&[t], iface)
    }

    const JUMP: &str = "--logical-in br20 -j GUEST\n";
    const SET: &str = "-s 02:00:00:00:00:01 -j RETURN\n-j mark --mark-or 0x80000000 --mark-target ACCEPT\n";

    #[test]
    fn only_the_guest_bridge_gets_the_mark() {
        assert_eq!(carried(JUMP, SET, "br0"), Ok(Carried::Never));
        assert_eq!(carried(JUMP, SET, "br2"), Ok(Carried::Never));
        assert_eq!(carried(JUMP, SET, "br20"), Ok(Carried::BeforeSignIn));
        // The limit may also be on the rule itself, behind a common chain.
        let inner = "--logical-in br20 -j mark --mark-set 0x80000000 --mark-target CONTINUE\n";
        assert_eq!(carried("-j GUEST\n", inner, "br0"), Ok(Carried::Never));
        assert_eq!(carried("-j GUEST\n", inner, "br20"), Ok(Carried::BeforeSignIn));
    }

    #[test]
    fn a_setter_not_limited_to_one_other_bridge_leaves_it_open() {
        for first in [
            "-j GUEST\n",
            "! --logical-in br20 -j GUEST\n",
            "--logical-in ! br20 -j GUEST\n",
            "--logical-in br+ -j GUEST\n",
            // A physical port says nothing about the bridge.
            "-i eth1 -j GUEST\n",
            "--log-prefix \"a \"x --logical-in br20\" -j GUEST\n",
            "--logical-in br20 -j GUEST\n-j mark --mark-set 0xc0000000 --mark-target ACCEPT\n",
            "--logical-in br20 -j GUEST\n-j somemodule --opt 1\n",
        ] {
            assert!(carried(first, SET, "br0").is_err(), "{first}");
        }
        // Rules that can't set the bit change nothing.
        let harmless = format!(
            "{JUMP}-j mark --mark-and 0x7fffffff --mark-target CONTINUE\n-j mark --mark-or 0x1 --mark-target CONTINUE\n-j ACCEPT\n"
        );
        assert_eq!(carried(&harmless, SET, "br0"), Ok(Carried::Never));
    }

    #[test]
    fn a_mark_nothing_is_seen_to_set_leaves_it_open() {
        assert!(carried(JUMP, "-j RETURN\n", "br0").is_err());
        assert!(bridge_carried(&[], "br0").is_err());
        // Nor does a target not known here show the portal's rule.
        assert!(carried(JUMP, "-j somemodule --opt 1\n", "br0").is_err());
        assert!(carried(JUMP, "-j somemodule --opt 1\n", "br20").is_err());
    }

    #[test]
    fn a_listing_that_does_not_add_up_is_refused() {
        let ok = listing(JUMP, SET);
        for bad in [
            ok.replace("GUEST, entries: 2", "GUEST, entries: 3"),
            ok.replace("PREROUTING, entries: 1", "PREROUTING, entries: 0"),
            ok.replace(", entries: 2", ""),
            ok.replace("PREROUTING", "OTHER"),
            format!("-j ACCEPT\n{ok}"),
            String::new(),
        ] {
            assert!(BridgeTable::parse(&bad, "PREROUTING").is_err(), "{bad}");
        }
    }

    #[test]
    fn iptables_targets_that_may_set_the_bit() {
        let may = |t: &str| {
            let table = Table::parse(&format!("-A PREROUTING -j {t}\n")).unwrap();
            let s = table.chains[0].rules[0].spec().unwrap();
            target_may_set(s.target.as_ref().unwrap())
        };
        for t in [
            "MARK --set-xmark 0x80000000/0x80000000",
            "MARK --set-xmark 0x80000000/0x0",
            "MARK --set-xmark 0xffffffff/0xffffffff",
            "MARK --set-xmark junk",
            "MARK",
            "CONNMARK --restore-mark",
            "CONNMARK --restore-mark --nfmask 0xffffffff --ctmask 0xffffffff",
            "CONNMARK --restore-mark --nfmask 0x1 --ctmask 0x1 --left-shift-mark 31",
            "SET --map-set s src --map-mark",
            "NFQUEUE --queue-num 0",
        ] {
            assert!(may(t), "{t}");
        }
        for t in [
            "MARK --set-xmark 0x1a0000/0x7e0000",
            "MARK --set-xmark 0x0/0xffffffff",
            "CONNMARK --restore-mark --nfmask 0x7e0000 --ctmask 0x7e0000",
            "CONNMARK --save-mark --nfmask 0xffffffff --ctmask 0xffffffff",
            "CONNMARK --set-xmark 0x80000000/0x80000000",
            "SET --add-set s src",
            "ACCEPT",
        ] {
            assert!(!may(t), "{t}");
        }
    }
}
