//! Where Picket's jumps go, and what the catch-all below them is (edge-unifi.md §4,
//! edge-firewall.md §4 "Jump placement").
//!
//! `UBIOS_FORWARD_IN_USER` → `-i <if> -j UBIOS_<ZONE>_IN_USER` → the rule with
//! `! --match-set UBIOS_local_zoned_subnets dst` → the zone→External chain. Its catch-all is
//! the last Firewall Policy (log tag `FIREWALL_POLICY`) when that is a REJECT or DROP with no
//! match but a comment (the Block All), else UniFi's default, the chain's last rule. The jumps go
//! directly above the catch-all and its NFLOG rule.
//!
//! Fail closed: whatever this module can't prove gets no jump ([`CatchAll::Unknown`]). In
//! particular a chain ending in `RETURN` is never an allow catch-all — the packet goes back to
//! UniFi's earlier chains, and an `ACCEPT` in `PICKET-FWD` would then override whatever UniFi
//! decides after the return.

use std::collections::HashMap;

use ipnet::IpNet;

use super::model::{Chain, Neg, Rule, Spec, Table};

pub const FWD: &str = "PICKET-FWD";
pub const MON: &str = "PICKET-MON";
pub const DNS6: &str = "PICKET-DNS6";
/// Picket's chains: every rule jumping to one of them is Picket's own.
pub const OUR_CHAINS: [&str; 3] = [FWD, MON, DNS6];
/// Most administrator denies below one network's block that `PICKET-FWD` re-checks
/// ([`NetPlace::guards`]); more leave the network without an accepting jump.
pub const MAX_GUARDS: usize = 256;
/// UniFi's log tag on Firewall Policies.
pub const POLICY_TAG: &str = "FIREWALL_POLICY";
/// UniFi's log tag on predefined rules (UCG-Fiber 6.0.19).
pub const PREDEF_TAG: &str = "PREDEF_FW_RULE";
/// UniFi's Object rules (edge-unifi.md §4).
pub const OBJECT_TAGS: [&str; 2] = ["GEN_BLK_FP", "GEN_ALW_FP"];
/// Accepts guests who have signed in at UniFi's portal and drops all others. UniFi jumps to it from a
/// guest zone's External chain, below the administrator's policies.
const PORTAL_CHAIN: &str = "UBIOS_AUTHORIZED_GUESTS_USER";
pub const UNIFI_FORWARD_IN: &str = "UBIOS_FORWARD_IN_USER";
pub const LOCAL_ZONED_SUFFIX: &str = "local_zoned_subnets";

/// What an `enforce` interface's catch-all is when it isn't a Block All with action Reject
/// (`fw_catch_all.found`). Ordered worst first, for when IPv4 and IPv6 differ.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Found {
    /// No Block All: UniFi's default (or the chain policy) accepts, nothing is refused.
    Allow,
    /// The last policy denies only some connection states: no jump in that chain.
    Partial,
    /// A complete Block All above other policies: everything is refused, and Picket opens nothing.
    Early,
    /// Action Block: refusals are silent.
    Drop,
}

impl Found {
    pub fn as_str(self) -> &'static str {
        match self {
            Found::Allow => "allow",
            Found::Partial => "partial",
            Found::Early => "early",
            Found::Drop => "drop",
        }
    }
}

/// The result of looking for an interface's place.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CatchAll {
    /// The jumps go into `chain` at `index` of its base rules (the rules without Picket's
    /// own), i.e. directly above the catch-all's log rules and the catch-all.
    At {
        chain: String,
        index: usize,
        found: Option<Found>,
    },
    /// A state-limited last policy: no jump.
    Partial { chain: String },
    /// No recognisable place (`fw_layout_unknown`).
    Unknown(String),
}

/// Is this one of Picket's own rules (a jump to a `PICKET-*` chain)?
pub fn is_ours(r: &Rule) -> bool {
    r.target_name().is_some_and(|t| OUR_CHAINS.contains(&t))
}

fn is_log(s: &Spec) -> bool {
    matches!(s.target_name(), Some("NFLOG" | "LOG"))
}

fn is_deny(s: &Spec) -> bool {
    matches!(s.target_name(), Some("REJECT" | "DROP"))
}

fn nflog_prefix(s: &Spec) -> Option<&str> {
    let t = s.target.as_ref()?;
    t.opt("--nflog-prefix")
        .or_else(|| t.opt("--log-prefix"))
        .and_then(|o| o.args.first())
        .map(String::as_str)
}

fn has_tag(s: &Spec, tag: &str) -> bool {
    s.comment().is_some_and(|c| c.contains(tag)) || nflog_prefix(s).is_some_and(|p| p.contains(tag))
}

fn tagged(s: &Spec) -> bool {
    has_tag(s, POLICY_TAG)
}

/// UniFi 6.0.19+ (`ubios-udapi-server`) emits a 20-digit zero-padded decimal u64 comment
/// encoding `(prefix << 32) | index` on every managed rule in `UBIOS_*` chains.
fn unifi_numeric_comment(s: &Spec) -> Option<u64> {
    let c = s.comment()?;
    if c.len() == 20 && c.bytes().all(|b| b.is_ascii_digit()) {
        c.parse::<u64>().ok()
    } else {
        None
    }
}

/// UniFi 6.0.19+ user Firewall Policy comment range: `(0xFF << 32) | index` with `index` in
/// `10_000..30_000`. Predefined rules use `30_000+` (e.g. `INVALID` at `30_001`) and `0x7FFF_FFFF`
/// for defaults, so they never match here.
fn is_unifi_user_policy_comment(s: &Spec) -> bool {
    unifi_numeric_comment(s)
        .is_some_and(|num| (num >> 32) == 0xFF && (10_000..30_000).contains(&(num & 0xFFFF_FFFF)))
}

/// Kind of commentless UniFi 6.0.19 `NFLOG` rule matching `action`:
/// - `Flow`: `<id>;FIREWALL_POLICY;<TARGET>` or `<id>;PREDEF_FW_RULE;<TARGET>`
/// - `Descr`: `[<TAG>-<CODE>-<INDEX>]...` where `<INDEX>` matches `action_num & 0xFFFF_FFFF` and
///   `<CODE>` matches `action`'s target (`A`/`ACCEPT`, `D`/`DROP`, `R`/`REJECT`).
///
/// Unrelated commentless audit logs (e.g. `--nflog-prefix audit_all`) return `None` so they stay
/// above Picket's jumps.
#[derive(Clone, Copy, PartialEq, Eq)]
enum UnifiLogKind {
    Flow,
    Descr,
}

fn unifi_commentless_log_kind(log: &Spec, action: &Spec, action_num: u64) -> Option<UnifiLogKind> {
    let prefix = nflog_prefix(log)?;
    let target = action.target_name()?;
    let mut semi = prefix.split(';');
    if let (Some(id), Some(kind), Some(act), None) = (semi.next(), semi.next(), semi.next(), semi.next())
        && !id.is_empty()
        && matches!(kind, POLICY_TAG | PREDEF_TAG)
        && act.eq_ignore_ascii_case(target)
    {
        return Some(UnifiLogKind::Flow);
    }
    if let Some(bracket) = prefix
        .strip_prefix('[')
        .and_then(|rest| rest.split_once(']'))
        .map(|(b, _)| b)
    {
        let mut rev = bracket.rsplitn(3, '-');
        if let (Some(idx_s), Some(code), Some(tag)) = (rev.next(), rev.next(), rev.next())
            && !tag.is_empty()
            && idx_s.parse::<u32>().ok() == u32::try_from(action_num & 0xFFFF_FFFF).ok()
        {
            let code_ok = match target {
                "REJECT" => code == "R" || code.eq_ignore_ascii_case("REJECT"),
                "DROP" => code == "D" || code.eq_ignore_ascii_case("DROP"),
                "ACCEPT" => code == "A" || code.eq_ignore_ascii_case("ACCEPT"),
                _ => false,
            };
            if code_ok {
                return Some(UnifiLogKind::Descr);
            }
        }
    }
    None
}

/// Contiguous log rules directly above `specs[i]` owned by `specs[i]`:
/// - when `specs[i]` has no comment, every contiguous preceding log rule (commentless);
/// - when `specs[i]` has a comment and `specs[i - 1]` carries the same one, the run with that
///   comment (synthetic/older UniFi);
/// - when `specs[i]` has a 20-digit UniFi numeric comment and `specs[i - 1]` has no comment, only
///   UniFi's own `DESCR` and/or flow-report (`FIREWALL_POLICY` / `PREDEF_FW_RULE`) `NFLOG` rules
///   matching `specs[i]`'s target and rule index (live UCG-Fiber 6.0.19). Unrelated commentless
///   audit logs never match and stay above Picket's jumps.
fn log_for(specs: &[&Spec], i: usize) -> std::ops::Range<usize> {
    if i == 0 || !is_log(specs[i - 1]) {
        return i..i;
    }
    match specs[i].comment() {
        None => {
            let mut start = i;
            while start > 0 && is_log(specs[start - 1]) {
                start -= 1;
            }
            start..i
        }
        Some(c) if specs[i - 1].comment() == Some(c) => {
            let mut start = i;
            while start > 0 && is_log(specs[start - 1]) && specs[start - 1].comment() == Some(c) {
                start -= 1;
            }
            start..i
        }
        Some(_) if specs[i - 1].comment().is_none() => {
            let Some(num) = unifi_numeric_comment(specs[i]) else {
                return i..i;
            };
            let mut start = i;
            let (mut seen_flow, mut seen_descr) = (false, false);
            while start > 0 && is_log(specs[start - 1]) && specs[start - 1].comment().is_none() {
                match unifi_commentless_log_kind(specs[start - 1], specs[i], num) {
                    Some(UnifiLogKind::Flow) if !seen_flow && !seen_descr => {
                        seen_flow = true;
                        start -= 1;
                    }
                    Some(UnifiLogKind::Descr) if !seen_descr => {
                        seen_descr = true;
                        start -= 1;
                    }
                    _ => break,
                }
            }
            start..i
        }
        Some(_) => i..i,
    }
}

/// Is `specs[i]` explicitly tagged as a Firewall Policy (either on the rule itself or on its
/// preceding `NFLOG` run)? The action rule must carry a comment so a commentless admin rule
/// directly below a commentless `FIREWALL_POLICY` `NFLOG` never inherits the policy tag.
fn is_tagged_policy(specs: &[&Spec], i: usize) -> bool {
    if tagged(specs[i]) {
        return true;
    }
    !is_log(specs[i]) && specs[i].comment().is_some() && log_for(specs, i).any(|j| tagged(specs[j]))
}

/// UniFi's predefined `Block Invalid Traffic` rule (`-m conntrack --ctstate INVALID -j DROP`).
fn is_invalid_drop(s: &Spec) -> bool {
    s.target_name() == Some("DROP")
        && state_only(s).is_some_and(|(neg, st)| {
            !neg && !st.is_empty() && st.iter().all(|x| x.eq_ignore_ascii_case("INVALID"))
        })
}

/// UniFi's predefined `Allow Return Traffic` rule (`-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT`).
fn is_return_accept(s: &Spec) -> bool {
    s.target_name() == Some("ACCEPT")
        && state_only(s).is_some_and(|(neg, st)| {
            !neg && !st.is_empty()
                && st
                    .iter()
                    .all(|x| x.eq_ignore_ascii_case("RELATED") || x.eq_ignore_ascii_case("ESTABLISHED"))
        })
}

/// A predefined UniFi rule rather than a user Firewall Policy: explicitly tagged `PREDEF_FW_RULE`
/// or `UBIOS*`, or an untagged predefined `INVALID -> DROP` / `RELATED,ESTABLISHED -> ACCEPT`.
fn is_predef(specs: &[&Spec], i: usize) -> bool {
    if has_tag(specs[i], PREDEF_TAG) || specs[i].comment().is_some_and(|c| c.starts_with("UBIOS")) {
        return true;
    }
    if !is_log(specs[i])
        && specs[i].comment().is_some()
        && log_for(specs, i).any(|j| has_tag(specs[j], PREDEF_TAG))
    {
        return true;
    }
    !is_tagged_policy(specs, i) && (is_invalid_drop(specs[i]) || is_return_accept(specs[i]))
}

fn is_object(r: &Rule) -> bool {
    r.toks()
        .is_some_and(|ts| ts.iter().any(|t| OBJECT_TAGS.iter().any(|o| t.text.contains(o))))
}

/// The state match of a rule whose only matches are comments and one conntrack/state match:
/// whether it is negated, and the states it lists.
fn state_only(s: &Spec) -> Option<(bool, Vec<String>)> {
    if s.in_if.is_some()
        || s.out_if.is_some()
        || s.proto.is_some()
        || s.src.is_some()
        || s.dst.is_some()
        || s.fragment.is_some()
        || s.unknown > 0
    {
        return None;
    }
    let mut states = None;
    for m in &s.modules {
        match m.name.as_str() {
            "comment" => {}
            "conntrack" | "state" if states.is_none() && m.opts.len() == 1 => {
                let o = &m.opts[0];
                if o.name != "--ctstate" && o.name != "--state" {
                    return None;
                }
                let listed: Vec<String> = o
                    .args
                    .first()
                    .map(|a| a.split(',').map(str::to_string).collect())
                    .unwrap_or_default();
                states = Some((o.neg, listed));
            }
            _ => return None,
        }
    }
    states
}

/// A deny that leaves Picket nothing to accept below it: no match but a comment, or only a
/// state match that every NEW connection matches ([`matches_every_new`]).
fn broad_deny(s: &Spec) -> bool {
    is_deny(s)
        && (s.matches_everything() || state_only(s).is_some_and(|(neg, st)| matches_every_new(neg, &st)))
}

/// Does `[!] --ctstate <listed>` match every NEW connection? A positive list naming NEW does. A
/// negated list does only when it names no state a NEW connection can be in: not NEW, and none of
/// the virtual `SNAT` and `DNAT` (a NEW connection can be in them too, so `! --ctstate DNAT`
/// lets DNAT'd new connections through) nor anything unknown, the same rule [`excludes_new`]
/// follows.
fn matches_every_new(neg: bool, listed: &[String]) -> bool {
    if neg {
        !listed.is_empty()
            && listed
                .iter()
                .all(|x| NEVER_NEW.iter().any(|n| x.eq_ignore_ascii_case(n)))
    } else {
        listed.iter().any(|x| x.eq_ignore_ascii_case("NEW"))
    }
}

/// Start of the catch-all's own log rules directly above it (`specs[idx]`): log rules with no
/// interface, protocol, address, fragment or other narrowing match (rate limits and state matches
/// are fine) whose comment matches the catch-all's or is absent (as on UCG-Fiber 6.0.19, where
/// UniFi emits 1 or 2 commentless `NFLOG` rules before a numeric-commented action rule). Another
/// rule's log rule above them stays above Picket's jumps, so it keeps logging what it did.
fn log_run_start(specs: &[&Spec], idx: usize) -> usize {
    let own = |s: &Spec| {
        is_log(s)
            && s.in_if.is_none()
            && s.out_if.is_none()
            && s.proto.is_none()
            && s.src.is_none()
            && s.dst.is_none()
            && s.fragment.is_none()
            && s.unknown == 0
            && s.modules.iter().all(|m| match m.name.as_str() {
                "comment" | "limit" | "hashlimit" => true,
                "conntrack" | "state" => m
                    .opts
                    .iter()
                    .all(|o| o.name == "--ctstate" || o.name == "--state"),
                _ => false,
            })
    };
    let range = log_for(specs, idx);
    let mut i = idx;
    while i > range.start && own(specs[i - 1]) {
        i -= 1;
    }
    i
}

/// Stand-in for an over-long (opaque) rule: unknown match, no target, never a policy or a log
/// rule, so it keeps its position without being interpreted.
static OPAQUE: Spec = Spec {
    in_if: None,
    out_if: None,
    proto: None,
    src: None,
    dst: None,
    fragment: None,
    modules: Vec::new(),
    target: None,
    unknown: 1,
};

/// The chain's base rules (without Picket's own), each with its spec (the stand-in for an opaque
/// rule) and whether it is opaque.
struct Base<'a> {
    rules: Vec<&'a Rule>,
    specs: Vec<&'a Spec>,
    opaque: Vec<bool>,
}

impl<'a> Base<'a> {
    fn of(c: &'a Chain) -> Self {
        let rules: Vec<&Rule> = c.rules.iter().filter(|r| !is_ours(r)).collect();
        let specs = rules.iter().map(|r| r.spec().unwrap_or(&OPAQUE)).collect();
        let opaque = rules.iter().map(|r| r.spec().is_none()).collect();
        Self { rules, specs, opaque }
    }
    fn opaque_from(&self, start: usize) -> bool {
        self.opaque.iter().skip(start).any(|o| *o)
    }
}

/// The connection states a NEW connection is never also in. `SNAT` and `DNAT` are virtual
/// states a NEW connection can be in too, so a list naming them (or anything unknown) can match
/// NEW connections.
const NEVER_NEW: [&str; 4] = ["INVALID", "ESTABLISHED", "RELATED", "UNTRACKED"];

/// Does a state match on this rule leave NEW connections out (`--ctstate RELATED,ESTABLISHED`,
/// `! --ctstate NEW`)? Such a rule can't let a new connection skip Picket.
fn excludes_new(s: &Spec) -> bool {
    s.modules
        .iter()
        .filter(|m| m.name == "conntrack" || m.name == "state")
        .flat_map(|m| m.opts.iter())
        .filter(|o| o.name == "--ctstate" || o.name == "--state")
        .any(|o| {
            let states: Vec<&str> = o.args.first().map(|a| a.split(',').collect()).unwrap_or_default();
            if o.neg {
                // A negated list naming NEW never matches a NEW connection.
                states.iter().any(|x| x.eq_ignore_ascii_case("NEW"))
            } else {
                // A positive list only of states a NEW connection can't be in.
                !states.is_empty()
                    && states
                        .iter()
                        .all(|x| NEVER_NEW.iter().any(|n| x.eq_ignore_ascii_case(n)))
            }
        })
}

/// A rule that ends the dispatch for (some of) the packets it matches without sending them to a
/// zone chain: `ACCEPT` decides them at once, `RETURN` sends them back to UniFi's earlier chains.
/// Either way they never reach Picket's jump, so above the dispatch it fails open unless it can
/// only match connections that aren't NEW.
fn skips_dispatch(s: &Spec) -> bool {
    matches!(s.target_name(), Some("ACCEPT" | "RETURN")) && !excludes_new(s)
}

/// No match but `-i` (and comments).
fn only_in_if(s: &Spec) -> bool {
    s.out_if.is_none()
        && s.proto.is_none()
        && s.src.is_none()
        && s.dst.is_none()
        && s.fragment.is_none()
        && s.unknown == 0
        && s.modules.iter().all(|m| m.name == "comment")
}

/// Can a rule with this `-i` (or none) see `iface`'s packets? A negated match sees them unless
/// it names `iface`.
pub(super) fn may_see(n: Option<&Neg>, iface: &str) -> bool {
    n.is_none_or(|n| {
        let hit = match n.val.strip_suffix('+') {
            Some(prefix) => iface.starts_with(prefix),
            None => n.val == iface,
        };
        hit != n.neg
    })
}

/// `! --match-set <…local_zoned_subnets> dst`: destinations outside UniFi's own networks.
fn non_local_dst(s: &Spec) -> bool {
    s.modules.iter().filter(|m| m.name == "set").any(|m| {
        m.opts.iter().any(|o| {
            o.name == "--match-set"
                && o.neg
                && o.args.len() == 2
                && o.args[0].ends_with(LOCAL_ZONED_SUFFIX)
                && o.args[1] == "dst"
        })
    })
}

fn is_external_zone(z: &str) -> bool {
    let b = z.as_bytes();
    z.eq_ignore_ascii_case("External")
        || z.eq_ignore_ascii_case("EXT")
        || z.eq_ignore_ascii_case("INTERNET")
        || z.eq_ignore_ascii_case("WAN")
        || (b.len() > 3 && b[..3].eq_ignore_ascii_case(b"WAN") && b[3..].iter().all(u8::is_ascii_digit))
}

const RESERVED_SET_STEMS: [&str; 6] = ["GRP", "policy", "ADDRv4", "ADDRv6", "NETv4", "NETv6"];

/// True for UniFi's non-zone object/policy/address namespaces, whether `z` is the exact stem
/// (e.g. `GRP`) or has a `_<name>` suffix (`GRP_iot`).
fn is_reserved_set_stem(z: &str) -> bool {
    let zb = z.as_bytes();
    RESERVED_SET_STEMS.iter().any(|stem| {
        let sb = stem.as_bytes();
        z.eq_ignore_ascii_case(stem)
            || (zb.len() > sb.len() && zb[..sb.len()].eq_ignore_ascii_case(sb) && zb[sb.len()] == b'_')
    })
}

/// Allowlist for uppercase UniFi zone identifiers (`[A-Z][A-Z0-9]*`) excluding External/WAN and
/// reserved object/policy/address namespaces.
fn is_unifi_zone_name(z: &str) -> bool {
    let mut bytes = z.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_uppercase()
        && bytes.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        && !is_external_zone(z)
        && !is_reserved_set_stem(z)
}

/// A positive `--match-set <set> dst` on one of UniFi's own networks: the rule sees no external
/// destination. Those sets are `…local_zoned_subnets` and the zones' address sets
/// (`UBIOS_ADDRv4_<zone>`, `UBIOS_ADDRv6_<zone>`) other than the External zone's. Only a set
/// module with that one option counts (no `--return-nomatch` or the like).
fn local_dst_only(s: &Spec) -> bool {
    s.modules.iter().filter(|m| m.name == "set").any(|m| {
        let [o] = &m.opts[..] else { return false };
        let local = |set: &str| {
            set.ends_with(LOCAL_ZONED_SUFFIX)
                || ["UBIOS_ADDRv4_", "UBIOS_ADDRv6_"].iter().any(|p| {
                    set.strip_prefix(p).is_some_and(|z| {
                        !z.is_empty()
                            && !z.eq_ignore_ascii_case("subnets")
                            && !is_external_zone(z)
                            && !is_reserved_set_stem(z)
                    })
                })
        };
        o.name == "--match-set" && !o.neg && o.args.len() == 2 && o.args[1] == "dst" && local(&o.args[0])
    })
}

/// Live UniFi 6.0.19 zone-to-zone dispatch in `UBIOS_<SRC>_IN_USER`:
/// `-m set --match-set UBIOS_<Z>_subnets dst -j UBIOS_<SRC>_<Z>_USER`
/// where `<SRC>` and `<Z>` match `[A-Z][A-Z0-9]*` and `<Z>` is not WAN/External/reserved.
/// Granted only for jumps to the matching zone-pair chain — never for `ACCEPT` or `RETURN`.
fn is_local_zone_dispatch(zone_chain: &str, s: &Spec) -> bool {
    let Some(src) = zone_chain
        .strip_prefix("UBIOS_")
        .and_then(|rest| rest.strip_suffix("_IN_USER"))
        .filter(|src| is_unifi_zone_name(src))
    else {
        return false;
    };
    let Some(dst) = s
        .target_name()
        .and_then(|t| t.strip_prefix("UBIOS_"))
        .and_then(|rest| rest.strip_prefix(src))
        .and_then(|rest| rest.strip_prefix('_'))
        .and_then(|rest| rest.strip_suffix("_USER"))
        .filter(|dst| is_unifi_zone_name(dst))
    else {
        return false;
    };
    let want_set = format!("UBIOS_{dst}_subnets");
    s.modules.iter().filter(|m| m.name == "set").any(|m| {
        let [o] = &m.opts[..] else { return false };
        o.name == "--match-set" && !o.neg && o.args.len() == 2 && o.args[0] == want_set && o.args[1] == "dst"
    })
}

/// The one user chain that `candidates` jump to, if every one of them jumps to the same chain
/// and at least one does so for all of the traffic (`whole`).
fn one_chain<'a>(t: &Table, candidates: impl Iterator<Item = (&'a Spec, bool)>) -> Result<String, usize> {
    let mut chains: Vec<&str> = Vec::new();
    let mut whole = false;
    for (s, all) in candidates {
        let Some(tg) = &s.target else { continue };
        if !t.has_chain(&tg.name) || OUR_CHAINS.contains(&tg.name.as_str()) {
            continue;
        }
        if !chains.contains(&tg.name.as_str()) {
            chains.push(&tg.name);
        }
        whole |= all;
    }
    match chains.as_slice() {
        [one] if whole => Ok((*one).to_string()),
        other => Err(other.len()),
    }
}

fn is_wan_in_chain(chain: &str) -> bool {
    chain
        .strip_prefix("UBIOS_")
        .and_then(|s| s.strip_suffix("_IN_USER"))
        .is_some_and(is_external_zone)
}

/// Non-WAN client ingress interfaces, WAN ingress interfaces, and non-WAN zone→External chains
/// discovered from UniFi's `UBIOS_FORWARD_IN_USER` dispatch table for scoped `dns-bypass` filter
/// recovery (never matches WAN ingress and never touches inter-VLAN chains).
#[derive(Clone, Debug, Default)]
pub struct FilterBypassTargets {
    pub input_ifaces: std::collections::BTreeSet<String>,
    pub wan_ifaces: std::collections::BTreeSet<String>,
    pub ext_chains: std::collections::BTreeSet<String>,
}

/// Discovers trusted non-WAN ingress interfaces and zone→External chains from `t`.
pub fn non_wan_dns_bypass_targets(t: &Table) -> FilterBypassTargets {
    let mut out = FilterBypassTargets::default();
    let Some(fwd) = t.chain(UNIFI_FORWARD_IN) else {
        return out;
    };
    for r in &fwd.rules {
        let Some(spec) = r.spec() else { continue };
        let Some(in_if) = spec.in_if.as_ref().filter(|n| !n.neg) else {
            continue;
        };
        let Some(zone_chain) = spec.target_name() else {
            continue;
        };
        if !t.has_chain(zone_chain) || OUR_CHAINS.contains(&zone_chain) {
            continue;
        }
        let is_wan = is_wan_in_chain(zone_chain)
            || spec
                .comment()
                .is_some_and(|c| c.contains("zone External") || c.contains("zone WAN"));
        if is_wan {
            out.wan_ifaces.insert(in_if.val.clone());
            continue;
        }
        out.input_ifaces.insert(in_if.val.clone());
        if let Some(zc) = t.chain(zone_chain) {
            for zr in &zc.rules {
                let Some(zs) = zr.spec() else { continue };
                if !non_local_dst(zs) {
                    continue;
                }
                if let Some(ext) = zs.target_name()
                    && t.has_chain(ext)
                    && !OUR_CHAINS.contains(&ext)
                {
                    out.ext_chains.insert(ext.to_owned());
                }
            }
        }
    }
    for w in &out.wan_ifaces {
        out.input_ifaces.remove(w);
    }
    out
}

/// UniFi: the chain of the zone that `UBIOS_FORWARD_IN_USER` sends all of `iface`'s traffic to.
pub fn zone_chain(t: &Table, iface: &str) -> Option<String> {
    let rules = t.chain(UNIFI_FORWARD_IN)?.rules.iter().filter_map(Rule::spec);
    let seen = rules.filter(|s| may_see(s.in_if.as_ref(), iface));
    one_chain(t, seen.map(|s| (s, only_in_if(s)))).ok()
}

/// UniFi: the zone→External chain of `iface`. Fails closed: `UBIOS_FORWARD_IN_USER` must send
/// all of the interface's traffic to one zone chain (a jump on `-i <if>` alone, and no jump
/// for some of it to another), and that zone chain must send what leaves UniFi's networks to
/// one zone→External chain; otherwise part of the traffic would pass a chain without the jump
/// (edge-unifi.md §4 "Unrecognised layout"). Every dispatch rule that can see the interface's
/// packets counts, not only those naming it: one without `-i`, or with a negated `-i` that
/// doesn't exclude it, may send some of them to another zone. Likewise in the zone chain every
/// jump that can see external destinations counts, not only those matching
/// `! --match-set …local_zoned_subnets dst`: `-s <host> -j <chain>` takes that host's external
/// traffic too. Exempt are rules only on UniFi's own networks ([`local_dst_only`]) and rules
/// below the jump that takes all external traffic: none of it comes back (the zone→External
/// chain's catch-all decides every packet, or [`unifi_catch_all`] finds no place).
pub fn unifi_external_chain(t: &Table, iface: &str) -> Result<String, String> {
    let fwd = t
        .chain(UNIFI_FORWARD_IN)
        .ok_or_else(|| format!("no {UNIFI_FORWARD_IN} chain"))?;
    if fwd.rules.iter().any(|r| r.spec().is_none()) {
        return Err(format!("unparseable rule in {UNIFI_FORWARD_IN}"));
    }
    // Fail closed (edge-unifi.md §4 "Unrecognised layout"): a plain `ACCEPT` or `RETURN` that can
    // see the interface's new connections above its dispatch lets them skip the zone chains, and
    // with them Picket's jump. Rules below the first jump that takes all of its traffic never
    // see it.
    let fwd_specs: Vec<&Spec> = fwd.rules.iter().filter_map(Rule::spec).collect();
    let dispatch_at = fwd_specs
        .iter()
        .position(|s| {
            may_see(s.in_if.as_ref(), iface)
                && only_in_if(s)
                && s.target_name()
                    .is_some_and(|n| t.has_chain(n) && !OUR_CHAINS.contains(&n))
        })
        .unwrap_or(fwd_specs.len());
    if fwd_specs[..dispatch_at]
        .iter()
        .any(|s| may_see(s.in_if.as_ref(), iface) && skips_dispatch(s))
    {
        return Err(format!(
            "an ACCEPT or RETURN rule above {iface}'s zone dispatch in {UNIFI_FORWARD_IN}"
        ));
    }
    let zone = one_chain(
        t,
        fwd.rules
            .iter()
            .filter_map(Rule::spec)
            .filter(|s| may_see(s.in_if.as_ref(), iface))
            .map(|s| (s, only_in_if(s))),
    )
    .map_err(|n| match n {
        0 => format!("no jump for {iface} in {UNIFI_FORWARD_IN}"),
        1 => format!("{UNIFI_FORWARD_IN} sends only some of {iface}'s traffic to its zone"),
        _ => format!("{UNIFI_FORWARD_IN} sends {iface} to {n} zone chains"),
    })?;
    let zc = t.chain(&zone).ok_or_else(|| format!("no chain {zone}"))?;
    if zc.rules.iter().any(|r| r.spec().is_none()) {
        return Err(format!("unparseable rule in {zone}"));
    }
    // All of the external traffic: `! --match-set …local_zoned_subnets dst` alone (and
    // comments).
    let whole = |s: &Spec| {
        non_local_dst(s)
            && s.in_if.is_none()
            && s.out_if.is_none()
            && s.proto.is_none()
            && s.src.is_none()
            && s.dst.is_none()
            && s.fragment.is_none()
            && s.unknown == 0
            && s.modules.iter().filter(|m| m.name == "set").count() == 1
            && s.modules
                .iter()
                .all(|m| m.name == "comment" || (m.name == "set" && m.opts.len() == 1))
    };
    // Rules after the first jump for all of it to a user chain never see external traffic.
    let specs: Vec<&Spec> = zc.rules.iter().filter_map(Rule::spec).collect();
    let ext_pos = specs.iter().position(|s| {
        whole(s)
            && s.target_name()
                .is_some_and(|n| t.has_chain(n) && !OUR_CHAINS.contains(&n))
    });
    let seen = if let Some(ext_at) = ext_pos {
        // The second stage likewise: an `ACCEPT` or `RETURN` that can see external destinations
        // above the zone→External dispatch takes those connections past Picket's jump.
        if specs[..ext_at]
            .iter()
            .any(|s| !local_dst_only(s) && skips_dispatch(s))
        {
            return Err(format!(
                "an ACCEPT or RETURN rule above the zone→External dispatch in {zone}"
            ));
        }
        ext_at + 1
    } else {
        specs.len()
    };
    one_chain(
        t,
        specs[..seen]
            .iter()
            .filter(|s| !local_dst_only(s) && !is_local_zone_dispatch(&zone, s))
            .map(|s| (*s, whole(s))),
    )
    .map_err(|n| match n {
        0 => format!("no zone→External jump in {zone}"),
        1 => format!("{zone} sends only some external traffic to its zone→External chain"),
        _ => format!("{zone} sends external traffic to {n} chains"),
    })
}

/// The set of a `! --match-set <set> dst` match on a `…local_zoned_subnets` set, when it is the
/// rule's only such match and its set module has no other option (`--return-nomatch` and the
/// like change what a member means).
fn local_zoned_guard(s: &Spec) -> Option<&str> {
    let mut found = None;
    for m in s.modules.iter().filter(|m| m.name == "set") {
        for o in m.opts.iter().filter(|o| o.name == "--match-set") {
            if !o.args.first().is_some_and(|a| a.ends_with(LOCAL_ZONED_SUFFIX)) {
                continue;
            }
            let exact = o.neg && o.args.len() == 2 && o.args[1] == "dst" && m.opts.len() == 1;
            if !exact || found.is_some() {
                return None;
            }
            found = Some(o.args[0].as_str());
        }
    }
    found
}

/// UniFi: the `…local_zoned_subnets` set whose members `iface`'s traffic can never take to
/// Picket's jump in `external`, its zone→External chain. Proven over the whole table, not only the dispatch path: every rule anywhere
/// that jumps (or goes) to `external` must carry `! --match-set <set> dst` with the same set, so
/// no packet to a member enters the chain however it got there; and no `PICKET-FWD` jump that
/// can see `iface`'s packets may sit in another chain. Fails closed on anything else (an
/// unparseable rule, a second set, an unguarded jump): the caller then reports the interface's
/// local destinations as unavailable and every destination stays blockable.
pub fn unifi_local_set(t: &Table, iface: &str, external: &str) -> Result<String, String> {
    let mut set: Option<&str> = None;
    for c in &t.chains {
        for r in &c.rules {
            let Some(s) = r.spec() else {
                return Err(format!("unparseable rule in {}", c.name));
            };
            match s.target_name() {
                Some(n) if n == external => {
                    let Some(guard) = local_zoned_guard(s) else {
                        return Err(format!(
                            "{} jumps to {external} without a local-network guard",
                            c.name
                        ));
                    };
                    if set.is_some_and(|x| x != guard) {
                        return Err(format!(
                            "{external} is guarded by more than one local-network set"
                        ));
                    }
                    set = Some(guard);
                }
                Some(FWD) if c.name != external && may_see(s.in_if.as_ref(), iface) => {
                    return Err(format!("a {FWD} jump for {iface} in {}", c.name));
                }
                _ => {}
            }
        }
    }
    set.map(str::to_string)
        .ok_or_else(|| format!("no local-network guard on the way into {external}"))
}

/// Catch-all of a UniFi zone→External chain, and whether it shadows rules
/// (`unifi_conflict: shadowed_rules`).
pub fn unifi_catch_all(c: &Chain) -> (CatchAll, bool) {
    let (ca, shadowed, _) = unifi_catch_all_with_index(c);
    (ca, shadowed)
}

/// [`unifi_catch_all`] plus the base-rule index of the final policy (including `Partial`), used
/// by [`place_network`] to scan strictly above the final zone policy for a network's own block.
fn unifi_catch_all_with_index(c: &Chain) -> (CatchAll, bool, Option<usize>) {
    let base = Base::of(c);
    let specs = &base.specs;
    // An unparseable rule below the catch-all could be a later policy: no place can be proven.
    let unknown_below = || {
        (
            CatchAll::Unknown(format!(
                "unparseable rule at or below the catch-all of {}",
                c.name
            )),
            false,
            None,
        )
    };
    let d_last = specs.len().saturating_sub(1);
    let numeric_chain = specs.last().is_some_and(|s| unifi_numeric_comment(s).is_some());
    let policy: Vec<bool> = (0..specs.len())
        .map(|i| {
            if base.opaque[i] {
                return false;
            }
            if is_tagged_policy(specs, i) {
                return true;
            }
            // Live UniFi 6.0.19 policies with `logging=false, report_flow=false` emit no NFLOG
            // rule and carry only UniFi's 20-digit numeric comment in the user-policy range
            // `(0xFF << 32) | (10_000..30_000)`. Predefined rules (`30_000+`, `0x7FFF_FFFF`) and
            // arbitrary admin rules never match.
            numeric_chain
                && is_unifi_user_policy_comment(specs[i])
                && matches!(specs[i].target_name(), Some("ACCEPT" | "DROP" | "REJECT"))
                && !is_object(base.rules[i])
                && i != d_last
                && !is_predef(specs, i)
        })
        .collect();
    let broad_above = |end: usize| (0..end).any(|i| policy[i] && !is_log(specs[i]) && broad_deny(specs[i]));

    if let Some(p) = (0..specs.len()).rev().find(|&i| policy[i] && !is_log(specs[i])) {
        let s = specs[p];
        if is_deny(s) && s.matches_everything() {
            if base.opaque_from(p + 1) {
                return unknown_below();
            }
            // The Block All. Policies or Object rules below it never run.
            let below = (p + 1..specs.len()).any(|i| policy[i] || is_object(base.rules[i]));
            let found = (s.target_name() == Some("DROP")).then_some(Found::Drop);
            let index = log_run_start(specs, p);
            return (
                CatchAll::At {
                    chain: c.name.clone(),
                    index,
                    found,
                },
                below || broad_above(p),
                Some(index),
            );
        }
        if is_deny(s) && state_only(s).is_some() {
            if base.opaque_from(p + 1) {
                return unknown_below();
            }
            let index = log_run_start(specs, p);
            return (
                CatchAll::Partial {
                    chain: c.name.clone(),
                },
                broad_above(p),
                Some(index),
            );
        }
    }
    // UniFi's default: the chain's last rule, which must decide every packet. An unparseable
    // rule anywhere could be the real last policy (a Block All we can't see).
    if base.opaque_from(0) {
        return (
            CatchAll::Unknown(format!("unparseable rule in {}", c.name)),
            false,
            None,
        );
    }
    let Some(&last) = specs.last() else {
        return (CatchAll::Unknown(format!("{} is empty", c.name)), false, None);
    };
    let d = specs.len() - 1;
    if !last.matches_everything() {
        return (
            CatchAll::Unknown(format!(
                "{} does not end in a rule that matches everything",
                c.name
            )),
            false,
            None,
        );
    }
    let found = match last.target_name() {
        Some("ACCEPT") => Some(Found::Allow),
        Some("DROP") => Some(Found::Drop),
        Some("REJECT") => None,
        other => {
            return (
                CatchAll::Unknown(format!(
                    "{} ends in {} instead of ACCEPT, DROP or REJECT",
                    c.name,
                    other.unwrap_or("no target")
                )),
                false,
                None,
            );
        }
    };
    let index = log_run_start(specs, d);
    (
        CatchAll::At {
            chain: c.name.clone(),
            index,
            found,
        },
        broad_above(d),
        Some(index),
    )
}

/// Where `iface`'s jump goes, and whether its chain shadows rules.
pub fn place(t: &Table, iface: &str) -> (CatchAll, bool) {
    let (ca, shadowed, _) = place_with_index(t, iface);
    (ca, shadowed)
}

fn place_with_index(t: &Table, iface: &str) -> (CatchAll, bool, Option<usize>) {
    match unifi_external_chain(t, iface) {
        Ok(name) => match t.chain(&name) {
            Some(c) => unifi_catch_all_with_index(c),
            None => (CatchAll::Unknown(format!("no chain {name}")), false, None),
        },
        Err(e) => (CatchAll::Unknown(e), false, None),
    }
}

/// What network placement knows about the networks of one family, read by the engine.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Scopes {
    /// Per interface: its on-link subnets, link-local excluded (a link-local source is never
    /// forwarded, so it never meets a block on the way out).
    pub subnets: HashMap<String, Vec<IpNet>>,
    /// Source sets of deny rules ([`source_sets`]): the networks they hold (none for a set of MAC
    /// addresses), or why they can't be used.
    pub sets: HashMap<String, Result<Vec<IpNet>, String>>,
    /// Why the interfaces' subnets aren't known now (the gateway's addresses can't be read, or
    /// the last read is too old): a rule scoped by source can't be placed against them.
    pub unverified: Option<String>,
}

/// One network's place in one family (`place_network`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetPlace {
    /// Where the jump goes: directly above the network's block and its log rules.
    pub catch_all: CatchAll,
    pub shadowed: bool,
    /// The block the jump sits above: its comment, or its rule text. `None` above a chain
    /// policy or without a place.
    pub block: Option<String>,
    /// The jump's matches: `-i <iface>` and, above the network's own block, the block's source
    /// matches, so Picket sees only traffic the block would refuse (a routed client outside a
    /// subnet-scoped block never meets it). In the order iptables-save prints them.
    pub matches: String,
    /// The match text of every administrator deny below the block that may see the network's
    /// traffic. An accept in `PICKET-FWD` would skip them, so each is re-checked as a `RETURN`
    /// first (back to the block, which refuses).
    pub guards: Vec<String>,
    /// UniFi's default accepts, but a policy above it is sure to refuse all the network's traffic.
    pub early_block: bool,
    /// Why an accepting jump can't be made safe here: an `enforce` network then gets none.
    pub unsafe_reason: Option<String>,
}

impl NetPlace {
    pub fn plain(catch_all: CatchAll, shadowed: bool, iface: &str) -> Self {
        NetPlace {
            catch_all,
            shadowed,
            block: None,
            matches: format!("-i {iface}"),
            guards: Vec::new(),
            early_block: false,
            unsafe_reason: None,
        }
    }
}

/// How much of a network's own traffic a rule's source matches cover.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Cover {
    Full,
    Partial,
    Unverified(String),
}

/// The name of a `--match-set <name> src` match when it is the set module's only option.
fn src_set(m: &super::model::Module) -> Option<&str> {
    let [o] = &m.opts[..] else { return None };
    (o.name == "--match-set" && !o.neg && o.args.len() == 2 && o.args[1] == "src").then(|| o.args[0].as_str())
}

/// A deny on every destination for whatever its source matches select: no protocol, port,
/// destination or output match, at most a state match that every NEW connection meets, and
/// source matches only by `-i`, `-s` or one `--match-set <set> src`.
fn blanket_deny(s: &Spec) -> bool {
    if !is_deny(s)
        || s.out_if.is_some()
        || s.proto.is_some()
        || s.dst.is_some()
        || s.fragment.is_some()
        || s.unknown > 0
    {
        return false;
    }
    let mut sets = 0;
    s.modules.iter().all(|m| match m.name.as_str() {
        "comment" => true,
        "conntrack" | "state" => m.opts.iter().all(|o| {
            let listed: Vec<String> = o
                .args
                .first()
                .map(|a| a.split(',').map(str::to_string).collect())
                .unwrap_or_default();
            (o.name == "--ctstate" || o.name == "--state") && matches_every_new(o.neg, &listed)
        }),
        "set" => {
            sets += 1;
            sets == 1 && src_set(m).is_some()
        }
        _ => false,
    })
}

/// How much of `iface`'s forwarded traffic a rule's source matches cover (its `-i` already seen
/// to match the interface).
fn cover(s: &Spec, iface: &str, scopes: &Scopes) -> Cover {
    if let Some(why) = &scopes.unverified
        && (s.src.is_some() || s.modules.iter().any(|m| m.name == "set" && src_set(m).is_some()))
    {
        return Cover::Unverified(why.clone());
    }
    let subnets = scopes.subnets.get(iface).map_or(&[][..], Vec::as_slice);
    let mut c = Cover::Full;
    if let Some(src) = &s.src {
        let net = src
            .val
            .parse::<IpNet>()
            .ok()
            .or_else(|| src.val.parse::<std::net::IpAddr>().ok().map(IpNet::from));
        let full =
            !src.neg && !subnets.is_empty() && net.is_some_and(|n| subnets.iter().all(|x| n.contains(x)));
        if !full {
            c = Cover::Partial;
        }
    }
    for name in s.modules.iter().filter(|m| m.name == "set").filter_map(src_set) {
        match scopes.sets.get(name) {
            Some(Ok(members)) => {
                // Members together may cover a subnet none covers alone (its two halves).
                let union = IpNet::aggregate(members);
                let full = !subnets.is_empty() && subnets.iter().all(|x| union.iter().any(|m| m.contains(x)));
                if !full && c == Cover::Full {
                    c = Cover::Partial;
                }
            }
            Some(Err(e)) => return Cover::Unverified(format!("source set {name}: {e}")),
            None => return Cover::Unverified(format!("source set {name} not read")),
        }
    }
    c
}

/// The set names of `--match-set <set> src` matches on blanket denies in `iface`'s chain: the
/// engine reads their members ([`Scopes::sets`]) before placing the network's jump.
pub fn source_sets(t: &Table, iface: &str) -> Vec<String> {
    let (CatchAll::At { chain, .. } | CatchAll::Partial { chain }, _) = place(t, iface) else {
        return Vec::new();
    };
    let Some(c) = t.chain(&chain) else {
        return Vec::new();
    };
    let mut out: Vec<String> = c
        .rules
        .iter()
        .filter_map(Rule::spec)
        .filter(|s| is_deny(s) && may_see(s.in_if.as_ref(), iface))
        .flat_map(|s| s.modules.iter().filter(|m| m.name == "set").filter_map(src_set))
        .map(str::to_string)
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Start of the block's own log rules directly above it (`specs[i]`): log rules with the same
/// interface, address and set matches as the block, and otherwise only comments, rate limits and
/// state matches (UniFi logs a policy with its own matches).
fn block_log_start(specs: &[&Spec], i: usize) -> usize {
    let b = specs[i];
    let sets = |s: &Spec| -> Vec<super::model::Module> {
        s.modules.iter().filter(|m| m.name == "set").cloned().collect()
    };
    let same = |s: &Spec| {
        is_log(s)
            && s.in_if == b.in_if
            && s.out_if == b.out_if
            && s.proto == b.proto
            && s.src == b.src
            && s.dst == b.dst
            && s.fragment == b.fragment
            && s.unknown == 0
            && sets(s) == sets(b)
            && s.modules.iter().all(|m| {
                matches!(
                    m.name.as_str(),
                    "comment" | "limit" | "hashlimit" | "conntrack" | "state" | "set"
                )
            })
    };
    let mut k = i;
    while k > 0 && same(specs[k - 1]) {
        k -= 1;
    }
    k
}

/// The block's source matches, as rule text for the jump.
/// The block's source matches with `-i <iface>`, as rule text for the jump. iptables-save prints
/// `-s` before `-i` and matches after both; the jump is found again by its text.
fn scope_text(s: &Spec, iface: &str) -> String {
    let mut parts = Vec::new();
    if let Some(src) = &s.src {
        parts.push(format!("{}-s {}", if src.neg { "! " } else { "" }, src.val));
    }
    parts.push(format!("-i {iface}"));
    for name in s.modules.iter().filter(|m| m.name == "set").filter_map(src_set) {
        parts.push(format!("-m set --match-set {name} src"));
    }
    parts.join(" ")
}

/// A deny's matches as a guard for `iface` in `PICKET-FWD`: its interface match replaced by
/// `-i <iface>` (the deny already seen to match it), its comments and target dropped. Every
/// network's guards share `PICKET-FWD`, so each one names its own interface.
fn guard_text(r: &Rule, iface: &str) -> Option<String> {
    let toks = r.toks()?;
    let end = toks
        .iter()
        .position(|t| !t.quoted && (t.text == "-j" || t.text == "-g"))
        .unwrap_or(toks.len());
    let opt = |i: usize, name: &str| i < end && !toks[i].quoted && toks[i].text == name;
    let mut kept = Vec::with_capacity(end);
    let mut i = 0;
    while i < end {
        if opt(i, "!") && (opt(i + 1, "-i") || opt(i + 1, "--in-interface")) {
            i += 3;
        } else if opt(i, "-i") || opt(i, "--in-interface") {
            i += 2;
        } else if opt(i, "-m") && i + 3 < end && toks[i + 1].text == "comment" && opt(i + 2, "--comment") {
            i += 4;
        } else {
            kept.push(toks[i].clone());
            i += 1;
        }
    }
    // `-i` goes after any `-s` and `-d`, where iptables-save prints it.
    let mut at = 0;
    loop {
        let k = if at < kept.len() && !kept[at].quoted && kept[at].text == "!" {
            at + 1
        } else {
            at
        };
        if k + 1 < kept.len() && !kept[k].quoted && matches!(kept[k].text.as_str(), "-s" | "-d") {
            at = k + 2;
        } else {
            break;
        }
    }
    let iface_toks = [
        super::model::Tok {
            text: "-i".into(),
            quoted: false,
        },
        super::model::Tok {
            text: iface.into(),
            quoted: false,
        },
    ];
    kept.splice(at..at, iface_toks);
    Some(super::model::join_toks(&kept))
}

/// Targets that only record a packet and let it go on to the next rule.
const LOG_TARGETS: [&str; 4] = ["LOG", "NFLOG", "AUDIT", "TRACE"];

/// Match modules whose result depends only on the packet, its connection and the sets' members
/// when it is checked, so a copy in `PICKET-FWD` matches exactly what the original would.
/// Anything else (`limit`, `hashlimit`, `statistic`, `recent`, `quota`, `connlimit`, an unknown
/// module) keeps state of its own per rule or changes it: a copy can't stand in for it.
const PURE_MODULES: [&str; 23] = [
    "comment",
    "conntrack",
    "state",
    "tcp",
    "udp",
    "icmp",
    "icmp6",
    "sctp",
    "multiport",
    "iprange",
    "set",
    "mark",
    "connmark",
    "mac",
    "addrtype",
    "pkttype",
    "length",
    "dscp",
    "tos",
    "ttl",
    "hl",
    "time",
    "policy",
];

/// A rule only for connection states `PICKET-FWD` never accepts (it returns every packet that is
/// neither NEW nor established or related).
fn never_accepted(s: &Spec) -> bool {
    s.modules
        .iter()
        .filter(|m| m.name == "conntrack" || m.name == "state")
        .flat_map(|m| m.opts.iter())
        .filter(|o| o.name == "--ctstate" || o.name == "--state")
        .any(|o| {
            !o.neg
                && o.args.first().is_some_and(|a| {
                    a.split(',')
                        .all(|x| x.eq_ignore_ascii_case("INVALID") || x.eq_ignore_ascii_case("UNTRACKED"))
                })
        })
}

/// Why a copy of this deny's matches can't re-check it, if it can't.
fn uncopyable(s: &Spec) -> Option<String> {
    if s.unknown > 0 {
        return Some("matches Picket can't read".into());
    }
    s.modules.iter().find_map(|m| {
        let pure = PURE_MODULES.contains(&m.name.as_str())
            && (m.name != "set"
                || m.opts
                    .iter()
                    .all(|o| o.name == "--match-set" || o.name == "--return-nomatch"));
        (!pure).then(|| format!("the {} match", m.name))
    })
}

fn label_of(r: &Rule, s: &Spec) -> String {
    s.comment()
        .map(str::to_string)
        .or_else(|| r.args_text())
        .map(|l| l.chars().take(120).collect())
        .unwrap_or_default()
}

/// The administrator denies below `specs[block]` in `c` that may see `iface`'s traffic, as guard
/// match text, or why an accept above the block can't be made safe. Every such deny is copied,
/// those below the Block All and those limited to established or related connections too
/// (`PICKET-FWD` accepts those first); only denies of states `PICKET-FWD` never accepts
/// (`INVALID`, `UNTRACKED`) and further blocks for the whole network need none. Accepts need none
/// either: without Picket the block refuses that traffic before it gets there. Withheld, because
/// no copy can re-check them in `PICKET-FWD`: a deny with a rate limit, counter or other stateful
/// match; a rule that changes what later rules match (`MARK`, `CONNMARK`, …); a deny of
/// all of the network's traffic that is no policy; a `RETURN` or a jump.
fn guards_below(
    t: &Table,
    c: &Chain,
    base: &Base<'_>,
    block: usize,
    iface: &str,
    scopes: &Scopes,
) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for j in block + 1..base.specs.len() {
        if base.opaque[j] {
            return Err(format!("an unparseable rule below the block in {}", c.name));
        }
        let s = base.specs[j];
        if is_log(s) || !may_see(s.in_if.as_ref(), iface) || never_accepted(s) {
            continue;
        }
        let label = label_of(base.rules[j], s);
        match s.target_name() {
            Some("ACCEPT") => {}
            Some("DROP" | "REJECT") => {
                if broad_deny(s) || (blanket_deny(s) && cover(s, iface, scopes) == Cover::Full) {
                    // Another block for the whole network (the Block All, or UniFi's default
                    // deny, below a network's own block): Picket stands in for it as for the
                    // block, with nothing to re-check. A deny scoped to the network by
                    // interface or source must prove itself a policy: any other might be meant
                    // to hold against every grant.
                    if !broad_deny(s) && !proven_block(base, j) {
                        return Err(format!(
                            "a deny for all of {iface}'s traffic below its block in {} is not a UniFi policy ({label})",
                            c.name
                        ));
                    }
                    continue;
                }
                if let Some(why) = uncopyable(s) {
                    return Err(format!(
                        "a deny below the block in {} uses {why}, which Picket can't re-check ({label})",
                        c.name
                    ));
                }
                let Some(m) = guard_text(base.rules[j], iface) else {
                    return Err(format!("an unparseable rule below the block in {}", c.name));
                };
                if !out.contains(&m) {
                    out.push(m);
                }
                if out.len() > MAX_GUARDS {
                    return Err(format!(
                        "more than {MAX_GUARDS} denies below the block in {}",
                        c.name
                    ));
                }
            }
            Some(n) if LOG_TARGETS.contains(&n) => {}
            Some("RETURN") => return Err(format!("a RETURN rule below the block in {}", c.name)),
            Some(n) if t.has_chain(n) => return Err(format!("a jump to {n} below the block in {}", c.name)),
            other => {
                return Err(format!(
                    "a rule with target {} below the block in {} ({label})",
                    other.unwrap_or("none"),
                    c.name
                ));
            }
        }
    }
    Ok(out)
}

/// UniFi: does `specs[i]` prove itself an administrator's network block? A user Firewall Policy
/// (tagged, or with UniFi's numeric user-policy comment) or an Object Manager block
/// (`GEN_BLK_FP`), not a predefined rule. A deny without such proof may be anything (a script's
/// rule, a quarantine): Picket never takes it for the network's block.
fn proven_block(base: &Base<'_>, i: usize) -> bool {
    let specs = &base.specs;
    !base.opaque[i]
        && !is_predef(specs, i)
        && (is_tagged_policy(specs, i)
            || is_unifi_user_policy_comment(specs[i])
            || specs[i].comment().is_some_and(|c| c.contains("GEN_BLK_FP")))
}

/// Where `iface`'s jump goes in this family, per network: directly above the first deny on
/// every destination that covers the network's whole source scope (a network-specific Object
/// Manager block, verified against the interface's subnets and the members of its source set;
/// only a deny proven to be a policy, [`proven_block`]), else above the chain's
/// catch-all ([`place`]). A UniFi deny for the whole network without that proof leaves the
/// network without a place. Several networks sharing a zone chain each get
/// their own insertion point. Administrator rules above the block run first, as without Picket;
/// administrator denies below it are listed as guards. A block whose source set can't be read
/// leaves the network without a place: which rule is its block would be a guess.
///
/// A chain with UniFi's jump to its guest portal is unsafe wherever the jump is and whatever the block
/// is: with none yet, or one for some connection states, completing it is no help either.
pub fn place_network(t: &Table, iface: &str, scopes: &Scopes) -> NetPlace {
    let (ca, shadowed, scan_end) = place_with_index(t, iface);
    let (chain, end) = match (&ca, scan_end) {
        (CatchAll::At { chain, .. } | CatchAll::Partial { chain }, Some(end)) => (chain, end),
        _ => return NetPlace::plain(ca, shadowed, iface),
    };
    let Some(c) = t.chain(chain) else {
        return NetPlace::plain(CatchAll::Unknown(format!("no chain {chain}")), shadowed, iface);
    };
    let mut p = place_in_chain(t, c, (&ca, end, shadowed), iface, scopes);
    let portal = |s: &&Spec| s.target_name() == Some(PORTAL_CHAIN) && may_see(s.in_if.as_ref(), iface);
    if Base::of(c).specs.iter().any(portal) {
        p.unsafe_reason = Some(picket_helper_api::helper::GUEST_PORTAL.into());
    }
    p
}

/// [`place_network`] in the interface's zone→External chain `c`, whose own catch-all is `ca`.
fn place_in_chain(
    t: &Table,
    c: &Chain,
    (ca, end, shadowed): (&CatchAll, usize, bool),
    iface: &str,
    scopes: &Scopes,
) -> NetPlace {
    let chain = &c.name;
    let base = Base::of(c);
    let specs = &base.specs;
    // The network's own block above the chain's catch-all (or final state-limited policy), if any.
    let mut own = None;
    let mut early_block = false;
    for i in 0..end.min(specs.len()) {
        let s = specs[i];
        if base.opaque[i] || is_log(s) || !may_see(s.in_if.as_ref(), iface) {
            continue;
        }
        if broad_deny(s) {
            // Everything stops here: the chain-level catch-all decides (and reports it shadowed).
            // The block is complete only if no rule above it may let the network's traffic pass.
            early_block = shadowed
                && s.matches_everything()
                && proven_block(&base, i)
                && specs[..i]
                    .iter()
                    .all(|r| is_log(r) || is_deny(r) || !may_see(r.in_if.as_ref(), iface));
            break;
        }
        if !blanket_deny(s) {
            continue;
        }
        match cover(s, iface, scopes) {
            Cover::Full if !proven_block(&base, i) => {
                return NetPlace::plain(
                    CatchAll::Unknown(format!(
                        "a deny for all of {iface}'s traffic in {chain} is not a UniFi policy, so it can't be taken for the network's block ({})",
                        label_of(base.rules[i], s)
                    )),
                    shadowed,
                    iface,
                );
            }
            Cover::Full => {
                own = Some(i);
                break;
            }
            Cover::Partial => {}
            Cover::Unverified(why) => {
                return NetPlace::plain(
                    CatchAll::Unknown(format!("cannot verify the block for {iface} in {chain}: {why}")),
                    shadowed,
                    iface,
                );
            }
        }
    }
    let (catch_all, block) = match own {
        Some(i) => {
            let s = specs[i];
            (
                CatchAll::At {
                    chain: chain.clone(),
                    index: block_log_start(specs, i),
                    found: (s.target_name() == Some("DROP")).then_some(Found::Drop),
                },
                Some(i),
            )
        }
        None => match ca {
            CatchAll::At { index, .. } => (
                ca.clone(),
                (*index..specs.len()).find(|&i| !base.opaque[i] && !is_log(specs[i])),
            ),
            _ => return NetPlace::plain(ca.clone(), shadowed, iface),
        },
    };
    let mut p = NetPlace::plain(catch_all, shadowed, iface);
    p.early_block = early_block;
    if let Some(b) = block {
        p.block = Some(label_of(base.rules[b], specs[b]));
        if own.is_some() {
            p.matches = scope_text(specs[b], iface);
        }
        match guards_below(t, c, &base, b, iface, scopes) {
            Ok(g) => p.guards = g,
            Err(e) => p.unsafe_reason = Some(e),
        }
    }
    p
}

/// UniFi's hook chains, which `PICKET-DNS6` jumps go first in: input and forward.
pub const DNS6_HOOKS: (&str, &str) = ("UBIOS_INPUT_USER_HOOK", "UBIOS_FORWARD_USER_HOOK");

/// Is there a non-empty `DNSFILTER` chain (UniFi's Ad Blocking / Content Filtering,
/// edge-unifi.md §7)?
pub fn dnsfilter_active(t: &Table) -> bool {
    t.chains
        .iter()
        .any(|c| c.name.contains("DNSFILTER") && !c.rules.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain(text: &str) -> Table {
        Table::parse(text).unwrap()
    }

    /// A source set whose members only together hold the network (its two halves) covers it;
    /// one half alone doesn't, and a set that can't be read verifies nothing.
    #[test]
    fn source_set_members_cover_a_subnet_together() {
        let t = chain("-N C\n-A C -m set --match-set NETS src -j DROP\n");
        let spec = t.chain("C").unwrap().rules[0].spec().unwrap();
        let mut sc = Scopes::default();
        sc.subnets
            .insert("br0".into(), vec!["192.0.2.0/24".parse().unwrap()]);
        let halves = vec!["192.0.2.0/25".parse().unwrap(), "192.0.2.128/25".parse().unwrap()];
        sc.sets.insert("NETS".into(), Ok(halves.clone()));
        assert_eq!(cover(spec, "br0", &sc), Cover::Full);
        sc.sets.insert("NETS".into(), Ok(halves[..1].to_vec()));
        assert_eq!(cover(spec, "br0", &sc), Cover::Partial);
        sc.sets.insert("NETS".into(), Err("unreadable".into()));
        assert!(matches!(cover(spec, "br0", &sc), Cover::Unverified(_)));
    }

    #[test]
    fn chain_ending_in_return_is_never_an_allow_catch_all() {
        let t = chain(
            "-N C\n-A C -m conntrack --ctstate INVALID -j DROP\n-A C -m comment --comment \"x\" -j RETURN\n",
        );
        let (ca, _) = unifi_catch_all(t.chain("C").unwrap());
        assert!(matches!(ca, CatchAll::Unknown(_)), "{ca:?}");
    }

    #[test]
    fn conditional_last_rule_is_unknown() {
        let t = chain("-N C\n-A C -s 10.0.0.0/8 -j ACCEPT\n");
        assert!(matches!(
            unifi_catch_all(t.chain("C").unwrap()).0,
            CatchAll::Unknown(_)
        ));
    }

    #[test]
    fn opaque_rules_keep_positions_but_never_hide_a_catch_all() {
        let long = format!("-A C -m comment --comment \"{}\" -j ACCEPT", "x".repeat(20_000));
        // Above a Block All: tolerated, and counted for the position.
        let block_all = "-A C -m comment --comment \"FIREWALL_POLICY 1 Block All\" -j REJECT";
        let t = chain(&format!(
            "-N C\n-A C -j LOG\n{long}\n{block_all}\n-A C -j ACCEPT\n"
        ));
        assert_eq!(
            unifi_catch_all(t.chain("C").unwrap()).0,
            CatchAll::At {
                chain: "C".into(),
                index: 2,
                found: None
            }
        );
        // Below the Block All, or with only UniFi's default to go by: unknown.
        let t = chain(&format!("-N C\n{block_all}\n{long}\n-A C -j ACCEPT\n"));
        assert!(matches!(
            unifi_catch_all(t.chain("C").unwrap()).0,
            CatchAll::Unknown(_)
        ));
        let t = chain(&format!("-N C\n{long}\n-A C -j ACCEPT\n"));
        assert!(matches!(
            unifi_catch_all(t.chain("C").unwrap()).0,
            CatchAll::Unknown(_)
        ));
    }

    #[test]
    fn only_states_a_new_connection_cant_be_in_leave_new_out() {
        let ex = |m: &str| {
            let t = chain(&format!("-N C\n-A C {m} -j ACCEPT\n"));
            excludes_new(t.chain("C").unwrap().rules[0].spec().unwrap())
        };
        for m in [
            "-m conntrack --ctstate RELATED,ESTABLISHED",
            "-m conntrack --ctstate INVALID",
            "-m conntrack --ctstate UNTRACKED",
            "-m state --state ESTABLISHED",
            "-m conntrack ! --ctstate NEW",
            "-m conntrack ! --ctstate NEW,DNAT",
        ] {
            assert!(ex(m), "{m}");
        }
        for m in [
            "-m conntrack --ctstate DNAT",
            "-m conntrack --ctstate SNAT",
            "-m conntrack --ctstate ESTABLISHED,DNAT",
            "-m conntrack --ctstate NEW",
            "-m conntrack ! --ctstate DNAT",
            "-m conntrack --ctstate SOMETHING",
            "",
        ] {
            assert!(!ex(m), "{m}");
        }
    }

    #[test]
    fn only_state_denies_every_new_connection_meets_are_broad() {
        let broad = |m: &str| {
            let t = chain(&format!("-N C\n-A C {m} -j REJECT\n"));
            broad_deny(t.chain("C").unwrap().rules[0].spec().unwrap())
        };
        for m in [
            "",
            "-m conntrack --ctstate NEW",
            "-m conntrack --ctstate NEW,DNAT",
            "-m conntrack ! --ctstate RELATED,ESTABLISHED",
            "-m conntrack ! --ctstate INVALID",
        ] {
            assert!(broad(m), "{m}");
        }
        // DNAT'd (or SNAT'd) new connections don't match a negated list naming those states.
        for m in [
            "-m conntrack ! --ctstate DNAT",
            "-m conntrack ! --ctstate SNAT",
            "-m conntrack ! --ctstate ESTABLISHED,DNAT",
            "-m conntrack ! --ctstate NEW",
            "-m conntrack ! --ctstate SOMETHING",
            "-m conntrack --ctstate DNAT",
            "-m conntrack --ctstate ESTABLISHED",
        ] {
            assert!(!broad(m), "{m}");
        }
    }

    /// The one rule of `-A C <m> -j <target>`.
    fn rule_of(m: &str, target: &str) -> Rule {
        let t = chain(&format!("-N C\n-A C {m} -j {target}\n"));
        t.chain("C").unwrap().rules[0].clone()
    }

    /// Only a deny for every destination and all that is new counts as a block of its source: Picket's
    /// grants go above such a block, and a narrower deny taken for one would no longer be re-checked.
    #[test]
    fn a_narrower_deny_is_no_blanket_deny() {
        let blanket = |m: &str| blanket_deny(rule_of(m, "DROP").spec().unwrap());
        for m in [
            "",
            "-i br0",
            "-s 192.0.2.0/24",
            "-m set --match-set NETS src",
            "-m comment --comment x",
            "-m conntrack --ctstate NEW",
            "-m state --state NEW,ESTABLISHED",
        ] {
            assert!(blanket(m), "{m}");
        }
        for m in [
            "-o eth4",
            "-p tcp",
            "-d 198.51.100.0/24",
            "-f",
            "--dport 443",
            "-m conntrack --ctstate ESTABLISHED",
            "-m conntrack --ctdir ORIGINAL",
            "-m state --state INVALID",
            "-m set --match-set NETS dst",
            "-m set ! --match-set NETS src",
            "-m set --match-set NETS src -m set --match-set MORE src",
            "-m limit --limit 5/sec",
        ] {
            assert!(!blanket(m), "{m}");
        }
    }

    /// A deny that Picket re-checks matches in `PICKET-FWD` what the original matches, for the
    /// network's own interface.
    #[test]
    fn a_guard_keeps_all_matches_but_interface_and_comment() {
        for (m, want) in [
            ("-i br0 -d 198.51.100.0/24", "-d 198.51.100.0/24 -i br0"),
            (
                "! -i eth4 -p tcp -m tcp --dport 443",
                "-i br0 -p tcp -m tcp --dport 443",
            ),
            ("--in-interface br+ -p udp", "-i br0 -p udp"),
            (
                "-s 192.0.2.0/24 ! -d 198.51.100.0/24 -i br0 -p tcp",
                "-s 192.0.2.0/24 ! -d 198.51.100.0/24 -i br0 -p tcp",
            ),
            (
                "! -s 192.0.2.7/32 -m comment --comment \"no -i br9 here\" -m set --match-set K dst",
                "! -s 192.0.2.7/32 -i br0 -m set --match-set K dst",
            ),
            ("-p tcp -m comment --comment last", "-i br0 -p tcp"),
        ] {
            let r = rule_of(m, "DROP");
            assert_eq!(guard_text(&r, "br0").as_deref(), Some(want), "{m}");
        }
    }

    /// A deny with matches Picket can't read, or that a copy would count anew, is never copied.
    #[test]
    fn a_deny_with_unknown_or_counting_matches_cannot_be_copied() {
        let why = |m: &str| uncopyable(rule_of(m, "DROP").spec().unwrap());
        assert_eq!(why("-p tcp -m tcp --dport 443"), None);
        assert_eq!(why("-m set --match-set K dst"), None);
        for m in [
            "-p tcp --dport 443",
            "-m set --match-set K dst --packets-gt 5",
            "-m limit --limit 5/sec",
        ] {
            assert!(why(m).is_some(), "{m}");
        }
    }

    /// UniFi's own rules for invalid and returning packets are never an administrator's policy.
    #[test]
    fn predefined_state_rules_are_told_from_policies() {
        let predef = |m: &str, target: &str| {
            let r = rule_of(m, target);
            is_predef(&[r.spec().unwrap()], 0)
        };
        assert!(predef("-m conntrack --ctstate INVALID", "DROP"));
        assert!(predef("-m state --state invalid", "DROP"));
        assert!(predef("-m conntrack --ctstate RELATED,ESTABLISHED", "ACCEPT"));
        assert!(predef("-m comment --comment \"UBIOS x\"", "DROP"));
        for (m, target) in [
            ("-m conntrack --ctstate INVALID,NEW", "DROP"),
            ("-m conntrack ! --ctstate INVALID", "DROP"),
            ("-m conntrack --ctstate INVALID", "ACCEPT"),
            ("-m conntrack --ctstate RELATED,ESTABLISHED", "DROP"),
            ("-m conntrack ! --ctstate RELATED,ESTABLISHED", "ACCEPT"),
            ("-m conntrack --ctstate NEW,ESTABLISHED", "ACCEPT"),
            ("-p tcp -m conntrack --ctstate INVALID", "DROP"),
            ("-s 192.0.2.0/24 -m conntrack --ctstate INVALID", "DROP"),
            ("-i br0 -m conntrack --ctstate INVALID", "DROP"),
            ("-d 192.0.2.0/24 -m conntrack --ctstate INVALID", "DROP"),
            ("-o eth4 -m conntrack --ctstate INVALID", "DROP"),
            (
                "-m conntrack --ctstate INVALID -m comment --comment \"FIREWALL_POLICY 7 x\"",
                "DROP",
            ),
        ] {
            assert!(!predef(m, target), "{m} {target}");
        }
    }

    /// An interface that UniFi sends to an External or WAN zone never gets the local DNS bypass, and
    /// no chain of Picket's own is one to bypass.
    #[test]
    fn the_dns_bypass_leaves_wan_interfaces_out() {
        let t = chain(
            "-N UBIOS_FORWARD_IN_USER\n-N Z\n-N X\n-N Y\n-N ZW\n-N PICKET-FWD\n\
-A UBIOS_FORWARD_IN_USER -i br0 -j Z\n\
-A UBIOS_FORWARD_IN_USER -i eth4 -m comment --comment \"zone External\" -j X\n\
-A UBIOS_FORWARD_IN_USER -i eth5 -m comment --comment \"zone WAN\" -j Y\n\
-A UBIOS_FORWARD_IN_USER -i br7 -j PICKET-FWD\n\
-A UBIOS_FORWARD_IN_USER -i br8 -j ACCEPT\n\
-A UBIOS_FORWARD_IN_USER ! -i br9 -j Z\n\
-A Z -m set ! --match-set UBIOS_local_zoned_subnets dst -j ZW\n\
-A Z -m set ! --match-set UBIOS_local_zoned_subnets dst -j PICKET-FWD\n\
-A X -m set ! --match-set UBIOS_local_zoned_subnets dst -j Y\n",
        );
        let b = non_wan_dns_bypass_targets(&t);
        let names = |s: &std::collections::BTreeSet<String>| s.iter().cloned().collect::<Vec<_>>();
        assert_eq!(names(&b.input_ifaces), ["br0"]);
        assert_eq!(names(&b.wan_ifaces), ["eth4", "eth5"]);
        assert_eq!(names(&b.ext_chains), ["ZW"]);
    }

    /// A zone's only jump to its External chain must take all external traffic: any further match
    /// leaves some that never meets Picket's jump.
    #[test]
    fn a_conditional_external_dispatch_is_no_place() {
        for extra in [
            "-i br0",
            "-o eth4",
            "-p tcp",
            "-s 192.0.2.0/24",
            "-d 198.51.100.0/24",
            "-f",
            "--dport 443",
            "-m set --match-set K src",
            "-m conntrack --ctstate NEW",
        ] {
            let t = chain(&DISPATCH.replace("-A Z -m set", &format!("-A Z {extra} -m set")));
            let err = unifi_external_chain(&t, "br0").unwrap_err();
            assert!(err.contains("only some external traffic"), "{extra}: {err}");
        }
    }

    /// Numbered WAN zones and UniFi's object sets are never taken for one of its own networks.
    #[test]
    fn wan_zones_and_object_sets_are_no_local_networks() {
        for z in ["WAN", "wan2", "WAN10", "External", "ext", "Internet"] {
            assert!(is_external_zone(z), "{z}");
        }
        for z in ["LAN", "WANDA", "WAN2x", "WA", "DMZ"] {
            assert!(!is_external_zone(z), "{z}");
        }
        for z in ["GRP", "grp_iot", "policy_1", "NETv4", "ADDRv6_x"] {
            assert!(is_reserved_set_stem(z), "{z}");
        }
        for z in ["GRPx", "Internal", "NET", "x_GRP"] {
            assert!(!is_reserved_set_stem(z), "{z}");
        }
    }

    #[test]
    fn negated_state_partial() {
        let t = chain(
            "-N C\n-A C -m comment --comment \"FIREWALL_POLICY 1\" -m conntrack ! --ctstate RELATED,ESTABLISHED -j REJECT\n-A C -j ACCEPT\n",
        );
        assert_eq!(
            unifi_catch_all(t.chain("C").unwrap()).0,
            CatchAll::Partial { chain: "C".into() }
        );
    }

    const DISPATCH: &str = "-N UBIOS_FORWARD_IN_USER\n-N Z\n-N G\n-N ZW\n-N GW\n\
-A UBIOS_FORWARD_IN_USER -i br0 -m comment --comment zone -j Z\n\
-A UBIOS_FORWARD_IN_USER -i br20 -j G\n\
-A Z -m set ! --match-set UBIOS_local_zoned_subnets dst -m comment --comment ext -j ZW\n\
-A G -m set ! --match-set UBIOS_local_zoned_subnets dst -j GW\n-A ZW -j ACCEPT\n-A GW -j ACCEPT\n";

    #[test]
    fn zone_dispatch_must_be_unambiguous() {
        assert_eq!(unifi_external_chain(&chain(DISPATCH), "br0"), Ok("ZW".into()));
        // An extra jump for the same zone changes nothing; a wildcard on `-i` alone is whole.
        let t = chain(&format!(
            "{DISPATCH}-A UBIOS_FORWARD_IN_USER -i br0 -o eth4 -j Z\n"
        ));
        assert_eq!(unifi_external_chain(&t, "br0"), Ok("ZW".into()));
        let t = chain(&DISPATCH.replace("-i br20 -j G", "-i br2+ -j G"));
        assert_eq!(unifi_external_chain(&t, "br20"), Ok("GW".into()));
        // Some of br0's traffic to another zone, by a condition or a wildcard.
        let t = chain(&DISPATCH.replace(
            "-i br0 -m",
            "-i br0 -s 10.0.0.0/8 -j G\n-A UBIOS_FORWARD_IN_USER -i br0 -m",
        ));
        assert!(unifi_external_chain(&t, "br0").is_err());
        let t = chain(&format!("{DISPATCH}-A UBIOS_FORWARD_IN_USER -i br+ -j G\n"));
        assert!(unifi_external_chain(&t, "br0").is_err());
        // Only a conditional jump: the rest of br0's traffic never reaches the zone.
        let t = chain(&DISPATCH.replace("-i br0 -m", "-i br0 -p tcp -m"));
        assert!(unifi_external_chain(&t, "br0").is_err());
        // A zone chain with a second zone→External jump for some of its traffic.
        let t = chain(&DISPATCH.replace(
            "-A Z -m set",
            "-A Z -m set ! --match-set UBIOS_local_zoned_subnets dst -m set --match-set K src -j GW\n-A Z -m set",
        ));
        assert!(unifi_external_chain(&t, "br0").is_err());
        assert_eq!(unifi_external_chain(&t, "br20"), Ok("GW".into()));
        // An unparseable dispatch rule could send br0 anywhere.
        let long = format!(
            "-A UBIOS_FORWARD_IN_USER -m comment --comment \"{}\" -j G\n",
            "x".repeat(20_000)
        );
        assert!(unifi_external_chain(&chain(&format!("{DISPATCH}{long}")), "br0").is_err());
    }

    #[test]
    fn dispatch_without_a_positive_interface_match_counts() {
        // A jump to another zone with no `-i`, or with a negated one that doesn't exclude br0,
        // sends some of br0's traffic past its zone chain: no place can be proven.
        for extra in [
            "-A UBIOS_FORWARD_IN_USER -m set --match-set UBIOS_GRP_iot src -j G\n",
            "-A UBIOS_FORWARD_IN_USER ! -i eth4 -m conntrack --ctstate NEW -j G\n",
            "-A UBIOS_FORWARD_IN_USER ! -i eth+ -j G\n",
            "-A UBIOS_FORWARD_IN_USER -j G\n",
        ] {
            let t = chain(&format!("{DISPATCH}{extra}"));
            assert!(unifi_external_chain(&t, "br0").is_err(), "{extra}");
        }
        // A negated match that excludes br0 doesn't concern it.
        for extra in [
            "-A UBIOS_FORWARD_IN_USER ! -i br0 -m set --match-set K src -j G\n",
            "-A UBIOS_FORWARD_IN_USER ! -i br+ -j G\n",
        ] {
            let t = chain(&format!("{DISPATCH}{extra}"));
            assert_eq!(unifi_external_chain(&t, "br0"), Ok("ZW".into()), "{extra}");
        }
        // A jump with no `-i` to br0's own zone, for all of the traffic, is its dispatch.
        let t = chain(&DISPATCH.replace("-i br0 -m comment --comment zone -j Z", "-j Z"));
        assert_eq!(unifi_external_chain(&t, "br0"), Ok("ZW".into()));
    }

    #[test]
    fn zone_chain_rules_that_could_take_external_traffic_count() {
        // edge-unifi.md §4 "Unrecognised layout": any jump in the zone chain that could see some
        // of the external traffic before its zone→External dispatch may send it elsewhere.
        let above = |rule: &str| {
            chain(&DISPATCH.replace(
                "-A Z -m set ! --match-set",
                &format!("-A Z {rule}\n-A Z -m set ! --match-set"),
            ))
        };
        for rule in [
            "-s 192.0.2.7/32 -j G",
            "-p tcp -m tcp --dport 443 -j G",
            "-d 10.0.0.0/8 -j G",
            "-m set --match-set UBIOS_GRP_telemetry dst -j G",
            "-m set --match-set UBIOS_GRP_foo_subnets dst -j G",
            "-m set --match-set UBIOS_GRP_subnets dst -j G",
            "-m set --match-set UBIOS_GRP_subnets dst -j ACCEPT",
            "-m set --match-set UBIOS_policy_dst_subnets dst -j G",
            "-m set --match-set UBIOS_policy_subnets dst -j ACCEPT",
            "-m set --match-set UBIOS_ADDRv4_subnets dst -j ACCEPT",
            "-m set --match-set UBIOS_ADDRv6_subnets dst -j ACCEPT",
            "-m set --match-set UBIOS_NETv4_subnets dst -j ACCEPT",
            "-m set --match-set UBIOS_NETv6_subnets dst -j ACCEPT",
            "-m set --match-set UBIOS4GRP_subnets dst -j ACCEPT",
            "-m set --match-set UBIOS6_policy_subnets dst -j ACCEPT",
            "-m set --match-set UBIOS_WAN_subnets dst -j G",
            "-m set --match-set UBIOS_WAN2_subnets dst -j G",
            "-m set --match-set UBIOS_External_subnets dst -j G",
            "-m set --match-set UBIOS__subnets dst -j G",
            "-m set ! --match-set UBIOS_ADDRv4_Internal dst -j G",
            "-m set --match-set UBIOS_ADDRv4_External dst -j G",
            "-m set --match-set UBIOS_local_zoned_subnets src -j G",
            "-j G",
            "-s 192.0.2.7/32 -g G",
        ] {
            assert!(unifi_external_chain(&above(rule), "br0").is_err(), "{rule}");
        }
        // Rules that only see UniFi's own networks, jumps to the same chain, and targets that
        // aren't user chains don't concern it.
        for rule in [
            "-m set --match-set UBIOS_ADDRv4_Internal dst -m comment --comment \"UBIOS Internal-Internal\" -j G",
            "-m set --match-set UBIOS_ADDRv6_Internal dst -j G",
            "-m set --match-set UBIOS_local_zoned_subnets dst -j G",
            "-s 192.0.2.7/32 -j ZW",
            "-m conntrack --ctstate INVALID -j DROP",
            "-j PICKET-FWD",
        ] {
            assert_eq!(
                unifi_external_chain(&above(rule), "br0"),
                Ok("ZW".into()),
                "{rule}"
            );
        }
        // Live UniFi 6.0.19 zone-to-zone dispatch (`UBIOS_<SRC>_IN_USER` jumping to
        // `UBIOS_<SRC>_<Z>_USER` on `UBIOS_<Z>_subnets`) is exempted ONLY for matching zone-pair
        // jumps — never for ACCEPT/RETURN, unexpected set names, UBIOS4*/UBIOS6*, or mismatched
        // target chains.
        let unifi_zone = |extra: &str| {
            chain(&format!(
                "-N UBIOS_FORWARD_IN_USER\n-N UBIOS_LAN_IN_USER\n-N UBIOS_LAN_DMZ_USER\n\
-N UBIOS_LAN_GUEST_USER\n-N UBIOS_LAN_LAN_USER\n-N UBIOS_LAN_VPN_USER\n\
-N UBIOS_LAN_WAN_USER\n-N UBIOS_LAN_OTHER_USER\n-N UBIOS_LAN_EXT_USER\n-N UBIOS_LAN_INTERNET_USER\n\
-A UBIOS_FORWARD_IN_USER -i br0 -j UBIOS_LAN_IN_USER\n{extra}\
-A UBIOS_LAN_IN_USER -m set ! --match-set UBIOS_local_zoned_subnets dst -j UBIOS_LAN_WAN_USER\n\
-A UBIOS_LAN_WAN_USER -j ACCEPT\n"
            ))
        };
        assert_eq!(
            unifi_external_chain(
                &unifi_zone(
                    "-A UBIOS_LAN_IN_USER -m set --match-set UBIOS_DMZ_subnets dst -m comment --comment 00000001095216690480 -j UBIOS_LAN_DMZ_USER\n\
-A UBIOS_LAN_IN_USER -m set --match-set UBIOS_GUEST_subnets dst -j UBIOS_LAN_GUEST_USER\n\
-A UBIOS_LAN_IN_USER -m set --match-set UBIOS_LAN_subnets dst -j UBIOS_LAN_LAN_USER\n\
-A UBIOS_LAN_IN_USER -m set --match-set UBIOS_VPN_subnets dst -j UBIOS_LAN_VPN_USER\n"
                ),
                "br0"
            ),
            Ok("UBIOS_LAN_WAN_USER".into())
        );
        for bad_set in [
            "UBIOS_WAN_1_subnets",
            "UBIOS_WAN-2_subnets",
            "UBIOS_WANv6_subnets",
            "UBIOS_External_v6_subnets",
            "UBIOS_EXT_subnets",
            "UBIOS_INTERNET_subnets",
            "UBIOS_GRPx_subnets",
            "UBIOS_country_cn_subnets",
            "UBIOS_LAN_subnets",
            "UBIOS4LAN_subnets",
            "UBIOS6DMZ_subnets",
            "UBIOS4_LAN_subnets",
            "UBIOS6_DMZ_subnets",
        ] {
            for target in ["ACCEPT", "RETURN"] {
                let extra = format!("-A UBIOS_LAN_IN_USER -m set --match-set {bad_set} dst -j {target}\n");
                let err = unifi_external_chain(&unifi_zone(&extra), "br0").unwrap_err();
                assert!(err.contains("ACCEPT or RETURN"), "{bad_set} -> {target}: {err}");
            }
        }
        for bad_jump in [
            "-A UBIOS_LAN_IN_USER -m set --match-set UBIOS_EXT_subnets dst -j UBIOS_LAN_EXT_USER\n",
            "-A UBIOS_LAN_IN_USER -m set --match-set UBIOS_INTERNET_subnets dst -j UBIOS_LAN_INTERNET_USER\n",
            "-A UBIOS_LAN_IN_USER -m set --match-set UBIOS_LAN_subnets dst -j UBIOS_LAN_OTHER_USER\n",
            "-A UBIOS_LAN_IN_USER -m set --match-set UBIOS4LAN_subnets dst -j UBIOS_LAN_LAN_USER\n",
            "-A UBIOS_LAN_IN_USER -m set --match-set UBIOS6DMZ_subnets dst -j UBIOS_LAN_DMZ_USER\n",
        ] {
            assert!(
                unifi_external_chain(&unifi_zone(bad_jump), "br0").is_err(),
                "{bad_jump}"
            );
        }
        // Below the dispatch for all external traffic, a rule never sees any of it.
        let t = chain(&format!("{DISPATCH}-A Z -j G\n"));
        assert_eq!(unifi_external_chain(&t, "br0"), Ok("ZW".into()));
    }

    #[test]
    fn legacy_non_zbf_zone_chain_reports_no_external_jump() {
        // Legacy (pre-ZBF) UniFi firewall: UBIOS_LAN_IN_USER has RETURN rules and no zone->External
        // jump at all. Must report "no zone→External jump", not "ACCEPT or RETURN above dispatch".
        let legacy = chain(
            "-N UBIOS_FORWARD_IN_USER\n\
-A UBIOS_FORWARD_IN_USER -i br0 -j UBIOS_LAN_IN_USER\n\
-N UBIOS_LAN_IN_USER\n\
-A UBIOS_LAN_IN_USER -s 192.0.2.0/24 -m comment --comment 00000001095216720481 -j RETURN\n\
-A UBIOS_LAN_IN_USER -m comment --comment 00000001097364144127 -j RETURN\n",
        );
        let err = unifi_external_chain(&legacy, "br0").unwrap_err();
        assert_eq!(err, "no zone→External jump in UBIOS_LAN_IN_USER");
    }

    #[test]
    fn only_the_catch_alls_own_log_rules_sit_below_the_jump() {
        // UniFi: a log rule with another comment directly above the Block All's own.
        let t = chain(
            "-N C\n-A C -m comment --comment \"FIREWALL_POLICY 5 Log\" -j NFLOG --nflog-prefix \"[FIREWALL_POLICY-A-5]\"\n\
-A C -m conntrack --ctstate NEW -m comment --comment \"FIREWALL_POLICY 9 Block All\" -j NFLOG --nflog-prefix \"[FIREWALL_POLICY-R-9]\"\n\
-A C -m comment --comment \"FIREWALL_POLICY 9 Block All\" -j REJECT\n-A C -j ACCEPT\n",
        );
        assert_eq!(
            unifi_catch_all(t.chain("C").unwrap()).0,
            CatchAll::At {
                chain: "C".into(),
                index: 1,
                found: None
            }
        );
        // Commentless log rule with a narrowing `-m set` match stays above the jump.
        let t = chain(
            "-N C\n-A C -m set --match-set UBIOS_GRP_iot src -j NFLOG --nflog-prefix \"[LAN_WAN-A-1]\"\n\
-A C -m state --state NEW -m limit --limit 50/sec --limit-burst 100 -j NFLOG --nflog-prefix \"u;FIREWALL_POLICY;REJECT\" --nflog-group 1\n\
-A C -m comment --comment 00000001095216670480 -j REJECT\n\
-A C -m conntrack --ctstate INVALID -m comment --comment 00000001095216690481 -j DROP\n\
-A C -m comment --comment 00000001097364144127 -j ACCEPT\n",
        );
        assert_eq!(
            unifi_catch_all(t.chain("C").unwrap()).0,
            CatchAll::At {
                chain: "C".into(),
                index: 1,
                found: None
            }
        );
        // Unrelated commentless audit log directly above a silent numeric REJECT stays above the jump.
        let t = chain(
            "-N C\n-A C -j NFLOG --nflog-prefix audit_all\n\
-A C -m comment --comment 00000001095216670481 -j REJECT\n\
-A C -m conntrack --ctstate INVALID -m comment --comment 00000001095216690481 -j DROP\n\
-A C -m comment --comment 00000001097364144127 -j ACCEPT\n",
        );
        assert_eq!(
            unifi_catch_all(t.chain("C").unwrap()).0,
            CatchAll::At {
                chain: "C".into(),
                index: 1,
                found: None
            }
        );
        // Unrelated commentless audit log above Mode 1 (DESCR + flow NFLOGs) stays above the jump,
        // while both of the policy's own UniFi NFLOGs remain below it.
        let t = chain(
            "-N C\n-A C -j NFLOG --nflog-prefix audit_all\n\
-A C -m state --state NEW -m limit --limit 50/sec --limit-burst 100 -j NFLOG --nflog-prefix  \"[DMZ_WAN-R-10000] DESCR=\\\"Block\\\"\" --nflog-threshold 16\n\
-A C -m state --state NEW -m limit --limit 50/sec --limit-burst 100 -j NFLOG --nflog-prefix  \"00000000-0000-4000-8000-000000000001;FIREWALL_POLICY;REJECT\" --nflog-group 1 --nflog-threshold 16\n\
-A C -m comment --comment 00000001095216670480 -j REJECT\n\
-A C -m comment --comment 00000001097364144127 -j ACCEPT\n",
        );
        assert_eq!(
            unifi_catch_all(t.chain("C").unwrap()).0,
            CatchAll::At {
                chain: "C".into(),
                index: 1,
                found: None
            }
        );
        // Mismatched UniFi log prefixes (wrong action or wrong rule index) stay above the jump.
        for mismatched in [
            "-A C -j NFLOG --nflog-prefix \"00000000-0000-4000-8000-000000000001;FIREWALL_POLICY;ACCEPT\"",
            "-A C -j NFLOG --nflog-prefix \"[DMZ_WAN-A-10000] DESCR=\\\"Wrong action\\\"\"",
            "-A C -j NFLOG --nflog-prefix \"[DMZ_WAN-R-9999] DESCR=\\\"Wrong index\\\"\"",
        ] {
            let t = chain(&format!(
                "-N C\n{mismatched}\n\
-A C -m comment --comment 00000001095216670480 -j REJECT\n\
-A C -m comment --comment 00000001097364144127 -j ACCEPT\n"
            ));
            assert_eq!(
                unifi_catch_all(t.chain("C").unwrap()).0,
                CatchAll::At {
                    chain: "C".into(),
                    index: 1,
                    found: None
                },
                "{mismatched}"
            );
        }
        // Mode 4 (logging=true, report_flow=false): DESCR-only commentless NFLOG with matching
        // action and rule index IS grouped below the jump.
        let t = chain(
            "-N C\n-A C -m state --state NEW -m limit --limit 50/sec --limit-burst 100 -j NFLOG --nflog-prefix  \"[DMZ_WAN-R-10000] DESCR=\\\"Log only\\\"\" --nflog-threshold 16\n\
-A C -m comment --comment 00000001095216670480 -j REJECT\n\
-A C -m comment --comment 00000001097364144127 -j ACCEPT\n",
        );
        assert_eq!(
            unifi_catch_all(t.chain("C").unwrap()).0,
            CatchAll::At {
                chain: "C".into(),
                index: 0,
                found: None
            }
        );
        // A log rule using a narrowing conntrack option (e.g. `--ctorigdst`) is NOT grouped below
        // the jump: only `--ctstate`/`--state` options are allowed in `log_run_start`.
        let t = chain(
            "-N C\n-A C -m conntrack --ctorigdst 192.0.2.1 -j NFLOG --nflog-prefix \"00000000-0000-4000-8000-000000000001;FIREWALL_POLICY;REJECT\" --nflog-group 1\n\
-A C -m comment --comment 00000001095216670480 -j REJECT\n\
-A C -m comment --comment 00000001097364144127 -j ACCEPT\n",
        );
        assert_eq!(
            unifi_catch_all(t.chain("C").unwrap()).0,
            CatchAll::At {
                chain: "C".into(),
                index: 1,
                found: None
            }
        );
    }

    #[test]
    fn non_unifi_admin_denies_are_never_overridden_as_silent_policies() {
        // Non-numeric chain: an administrator's manual emergency DROP above UBIOS_DEFAULT must
        // stay above Picket's jump (never treated as a silent Firewall Policy).
        let t = chain(
            "-N C\n-A C -m comment --comment ADMIN_EMERGENCY_BLOCK -j DROP\n\
-A C -m comment --comment UBIOS_DEFAULT -j ACCEPT\n",
        );
        assert_eq!(
            unifi_catch_all(t.chain("C").unwrap()),
            (
                CatchAll::At {
                    chain: "C".into(),
                    index: 1,
                    found: Some(Found::Allow)
                },
                false
            )
        );
        // Numeric 6.0.19 chain: manual admin DROP (named comment or commentless) also stays above
        // Picket's jump rather than being misclassified as a UniFi Firewall Policy.
        for admin in [
            "-A C -m comment --comment ADMIN_EMERGENCY_BLOCK -j DROP",
            "-A C -j DROP",
        ] {
            let t = chain(&format!(
                "-N C\n{admin}\n\
-A C -m conntrack --ctstate INVALID -m comment --comment 00000001095216690481 -j DROP\n\
-A C -m state --state NEW -m limit --limit 50/sec --limit-burst 100 -j NFLOG --nflog-prefix  \"00000000-0000-4000-8000-00000000ffff;PREDEF_FW_RULE;ACCEPT\" --nflog-group 1 --nflog-threshold 16\n\
-A C -m comment --comment 00000001097364144127 -j ACCEPT\n"
            ));
            assert_eq!(
                unifi_catch_all(t.chain("C").unwrap()),
                (
                    CatchAll::At {
                        chain: "C".into(),
                        index: 2,
                        found: Some(Found::Allow)
                    },
                    false
                ),
                "{admin}"
            );
        }
        // Probe A: predefined-range untagged DROP (index 30002 = 0xFF<<32 | 30002) is NOT a user
        // policy, so Picket's jump lands below it on the default ACCEPT (`index: 2`).
        let probe_a = chain(
            "-N C\n-A C -m comment --comment 00000001095216690482 -j DROP\n\
-A C -m conntrack --ctstate INVALID -m comment --comment 00000001095216690481 -j DROP\n\
-A C -m comment --comment 00000001097364144127 -j ACCEPT\n",
        );
        assert_eq!(
            unifi_catch_all(probe_a.chain("C").unwrap()),
            (
                CatchAll::At {
                    chain: "C".into(),
                    index: 2,
                    found: Some(Found::Allow)
                },
                false
            )
        );
        // Probe B: a predefined-range ACCEPT (index 30005) below a silent user Block All
        // (index 10001) does NOT become the "last policy" or trigger shadowed_rules.
        let probe_b = chain(
            "-N C\n-A C -m comment --comment 00000001095216670481 -j REJECT\n\
-A C -m comment --comment 00000001095216690485 -j ACCEPT\n\
-A C -m comment --comment 00000001097364144127 -j ACCEPT\n",
        );
        assert_eq!(
            unifi_catch_all(probe_b.chain("C").unwrap()),
            (
                CatchAll::At {
                    chain: "C".into(),
                    index: 0,
                    found: None
                },
                false
            )
        );
        // Probe C: a commentless admin `-j DROP` directly under a commentless `FIREWALL_POLICY`
        // NFLOG does NOT inherit the policy tag (requires a comment on the action rule).
        let probe_c = chain(
            "-N C\n-A C -j NFLOG --nflog-prefix \"00000000-0000-4000-8000-000000000001;FIREWALL_POLICY;DROP\" --nflog-group 1\n\
-A C -j DROP\n\
-A C -m comment --comment 00000001097364144127 -j ACCEPT\n",
        );
        assert_eq!(
            unifi_catch_all(probe_c.chain("C").unwrap()),
            (
                CatchAll::At {
                    chain: "C".into(),
                    index: 2,
                    found: Some(Found::Allow)
                },
                false
            )
        );
        // A numeric-commented non-verdict rule (e.g. MARK) below a silent Block All does not mask
        // the Block All catch-all.
        let t = chain(
            "-N C\n-A C -m comment --comment 00000001095216670481 -j REJECT\n\
-A C -m comment --comment 00000001095216670482 -j MARK --set-xmark 0x1/0x1\n\
-A C -m comment --comment 00000001097364144127 -j ACCEPT\n",
        );
        assert_eq!(
            unifi_catch_all(t.chain("C").unwrap()),
            (
                CatchAll::At {
                    chain: "C".into(),
                    index: 0,
                    found: None
                },
                false
            )
        );
    }

    #[test]
    fn ucgf_6019_block_all_modes_and_silent_state_limited() {
        let predef = "-A C -m conntrack --ctstate INVALID -m comment --comment 00000001095216690481 -j DROP\n\
-A C -m state --state NEW -m limit --limit 50/sec --limit-burst 100 -j NFLOG --nflog-prefix  \"00000000-0000-4000-8000-00000000ffff;PREDEF_FW_RULE;ACCEPT\" --nflog-group 1 --nflog-threshold 16\n\
-A C -m comment --comment 00000001097364144127 -j ACCEPT\n";
        // Mode 1: logging=true, report_flow=true (2 commentless NFLOGs above numeric REJECT).
        let m1 = format!(
            "-N C\n-A C -p udp -m set --match-set UBIOS_policy_dst_port_1 dst -m comment --comment 00000000008589944592 -j ACCEPT\n\
-A C -m state --state NEW -m limit --limit 50/sec --limit-burst 100 -j NFLOG --nflog-prefix  \"[DMZ_WAN-R-10000] DESCR=\\\"Picket Test Block All Reject\\\"\" --nflog-threshold 16\n\
-A C -m state --state NEW -m limit --limit 50/sec --limit-burst 100 -j NFLOG --nflog-prefix  \"00000000-0000-4000-8000-000000000001;FIREWALL_POLICY;REJECT\" --nflog-group 1 --nflog-threshold 16\n\
-A C -m comment --comment 00000001095216670480 -j REJECT --reject-with icmp-port-unreachable\n{predef}"
        );
        assert_eq!(
            unifi_catch_all(chain(&m1).chain("C").unwrap()),
            (
                CatchAll::At {
                    chain: "C".into(),
                    index: 1,
                    found: None
                },
                false
            )
        );
        // Mode 2: logging=false, report_flow=true (1 commentless NFLOG).
        let m2 = format!(
            "-N C\n-A C -m state --state NEW -m limit --limit 50/sec --limit-burst 100 -j NFLOG --nflog-prefix  \"00000000-0000-4000-8000-000000000001;FIREWALL_POLICY;REJECT\" --nflog-group 1 --nflog-threshold 16\n\
-A C -m comment --comment 00000001095216670480 -j REJECT --reject-with icmp-port-unreachable\n{predef}"
        );
        assert_eq!(
            unifi_catch_all(chain(&m2).chain("C").unwrap()),
            (
                CatchAll::At {
                    chain: "C".into(),
                    index: 0,
                    found: None
                },
                false
            )
        );
        // Mode 3: logging=false, report_flow=false (no NFLOG, no FIREWALL_POLICY tag).
        let m3 = format!(
            "-N C\n-A C -p udp -m set --match-set UBIOS_policy_dst_port_1 dst -m comment --comment 00000000008589944592 -j ACCEPT\n\
-A C -m comment --comment 00000001095216670481 -j REJECT --reject-with icmp-port-unreachable\n{predef}"
        );
        assert_eq!(
            unifi_catch_all(chain(&m3).chain("C").unwrap()),
            (
                CatchAll::At {
                    chain: "C".into(),
                    index: 1,
                    found: None
                },
                false
            )
        );
        // Mode 3 state-limited Block All (not INVALID DROP) is Partial.
        let partial = format!(
            "-N C\n-A C -m conntrack --ctstate NEW -m comment --comment 00000001095216670481 -j REJECT\n{predef}"
        );
        assert_eq!(
            unifi_catch_all(chain(&partial).chain("C").unwrap()),
            (CatchAll::Partial { chain: "C".into() }, false)
        );
        // Default Allow only (no user Block All): predefined INVALID DROP is NOT mistaken for Partial,
        // and jumps land above the commentless PREDEF_FW_RULE NFLOG rule.
        let def = format!("-N C\n{predef}");
        assert_eq!(
            unifi_catch_all(chain(&def).chain("C").unwrap()),
            (
                CatchAll::At {
                    chain: "C".into(),
                    index: 1,
                    found: Some(Found::Allow)
                },
                false
            )
        );
    }

    #[test]
    fn dnsfilter_detected_only_when_non_empty() {
        assert!(!dnsfilter_active(&chain("-N DNSFILTER\n")));
        assert!(dnsfilter_active(&chain(
            "-N DNSFILTER\n-A DNSFILTER -p udp -m udp --dport 53 -j DNAT --to-destination 127.0.0.1:1053\n"
        )));
    }

    const BLOCK_ALL: &str = include_str!("../../../../fixtures/unifi/filter-block-all-reject.rules");
    const LAN_WAN: &str = "UBIOS_LAN_WAN_USER";

    fn with(extra: &str) -> Table {
        chain(&format!("{BLOCK_ALL}{extra}"))
    }

    #[test]
    fn the_local_zoned_set_guarding_the_external_chain_is_found() {
        let t = with("-A UBIOS_LAN_WAN_USER -i br0 -j PICKET-FWD\n");
        assert_eq!(unifi_external_chain(&t, "br0").unwrap(), LAN_WAN);
        assert_eq!(
            unifi_local_set(&t, "br0", LAN_WAN).as_deref(),
            Ok("UBIOS_local_zoned_subnets")
        );
        // Another interface's jump elsewhere can't see br0's packets.
        let t = with("-A UBIOS_WAN_WAN_USER -i eth4 -j PICKET-FWD\n");
        assert!(unifi_local_set(&t, "br0", LAN_WAN).is_ok());
    }

    #[test]
    fn any_unguarded_way_into_the_external_chain_fails_closed() {
        for extra in [
            // A jump for local destinations, below the dispatch (never part of the place check).
            "-A UBIOS_LAN_IN_USER -m set --match-set UBIOS_ADDRv4_Internal dst -j UBIOS_LAN_WAN_USER\n",
            // From another chain altogether.
            "-A UBIOS_FORWARD_USER_HOOK -s 192.0.2.7/32 -g UBIOS_LAN_WAN_USER\n",
            // A guard whose set module changes what a member means.
            "-A UBIOS_LAN_LAN_USER -m set ! --match-set UBIOS_local_zoned_subnets dst --return-nomatch -j UBIOS_LAN_WAN_USER\n",
            // A second set.
            "-A UBIOS_LAN_LAN_USER -m set ! --match-set UBIOS_other_local_zoned_subnets dst -j UBIOS_LAN_WAN_USER\n",
            // Picket's jump for br0 outside the External chain.
            "-A UBIOS_LAN_LAN_USER -i br0 -j PICKET-FWD\n",
            "-A UBIOS_FORWARD_USER_HOOK -j PICKET-FWD\n",
        ] {
            let t = with(extra);
            assert!(unifi_local_set(&t, "br0", LAN_WAN).is_err(), "{extra}");
        }
        assert!(unifi_local_set(&chain(BLOCK_ALL), "br0", "UBIOS_LAN_LAN_USER").is_err());
    }

    #[test]
    fn network_block_above_partial_zone_policy_is_found_and_guarded() {
        let base_partial = include_str!("../../../../fixtures/unifi/filter-block-all-state-limited.rules");
        let needle = "-A UBIOS_LAN_WAN_USER -m conntrack --ctstate NEW -m comment --comment \"FIREWALL_POLICY 30000 Block All new\" -j REJECT --reject-with icmp-port-unreachable";
        assert!(base_partial.contains(needle));
        // Insert a proven per-network block for br0 (CIDR) above a final state-limited policy
        // (ESTABLISHED DROP) so place_network finds br0's block and guards the later state-limited deny.
        let with_est = base_partial.replace(
            needle,
            "-A UBIOS_LAN_WAN_USER -s 192.168.1.0/24 -m comment --comment GEN_BLK_FP_br0 -j REJECT --reject-with icmp-port-unreachable\n-A UBIOS_LAN_WAN_USER -m conntrack --ctstate ESTABLISHED -m comment --comment \"FIREWALL_POLICY 30000 Block All est\" -j DROP",
        );
        let t = chain(&with_est);
        let mut scopes = Scopes::default();
        scopes
            .subnets
            .insert("br0".into(), vec!["192.168.1.0/24".parse().unwrap()]);
        scopes
            .subnets
            .insert("br10".into(), vec!["192.168.10.0/24".parse().unwrap()]);
        let p_br0 = place_network(&t, "br0", &scopes);
        assert!(matches!(p_br0.catch_all, CatchAll::At { .. }), "{p_br0:?}");
        assert!(p_br0.unsafe_reason.is_none(), "{p_br0:?}");
        assert!(
            p_br0
                .guards
                .iter()
                .any(|g| g.contains("-i br0") && g.contains("ESTABLISHED")),
            "later state-limited policy must be preserved as a guard: {:?}",
            p_br0.guards
        );
        // br10 has no own block in this chain: remains Partial.
        let p_br10 = place_network(&t, "br10", &scopes);
        assert!(matches!(p_br10.catch_all, CatchAll::Partial { .. }), "{p_br10:?}");

        // Set-scoped network block above a Partial policy: source_sets must also collect it.
        let with_set = base_partial.replace(
            needle,
            "-A UBIOS_LAN_WAN_USER -m set --match-set UBIOS_GRP_br0 src -m comment --comment GEN_BLK_FP_br0 -j REJECT --reject-with icmp-port-unreachable\n-A UBIOS_LAN_WAN_USER -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment \"FIREWALL_POLICY 30000 Block All est\" -j DROP",
        );
        let t_set = chain(&with_set);
        assert_eq!(
            source_sets(&t_set, "br0"),
            vec!["UBIOS_GRP_br0".to_string(), "UBIOS_GRP_iot".to_string()]
        );
        scopes.sets.insert(
            "UBIOS_GRP_br0".into(),
            Ok(vec!["192.168.1.0/24".parse().unwrap()]),
        );
        let p_set = place_network(&t_set, "br0", &scopes);
        assert!(matches!(p_set.catch_all, CatchAll::At { .. }), "{p_set:?}");
        assert!(
            p_set
                .guards
                .iter()
                .any(|g| g.contains("-i br0") && g.contains("RELATED,ESTABLISHED")),
            "{:?}",
            p_set.guards
        );

        // An unproven deny for br0 above Partial still fails closed as Unknown.
        let with_unproven = base_partial.replace(
            needle,
            "-A UBIOS_LAN_WAN_USER -s 192.168.1.0/24 -j REJECT\n-A UBIOS_LAN_WAN_USER -m conntrack --ctstate ESTABLISHED -m comment --comment \"FIREWALL_POLICY 30000 Block All est\" -j DROP",
        );
        let p_unproven = place_network(&chain(&with_unproven), "br0", &scopes);
        assert!(
            matches!(p_unproven.catch_all, CatchAll::Unknown(_)),
            "{p_unproven:?}"
        );
    }
}
