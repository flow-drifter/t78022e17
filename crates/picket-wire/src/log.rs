//! What a `q` log record carries about an answer (api.md §5): the `answer` wire (at most 4 KiB),
//! the `response` the edge made (at most 2 KiB), and the preview: at most 4 IPs and 4 target
//! names, the deciding value first on a response-phase block, with `truncated` when the answer
//! didn't fit; and the `answer` record's id, which edge and core both compute here.

use std::net::IpAddr;

use picket_api::logs::{Decision, MatchKind};

use crate::answer::AnswerFacts;
use crate::name::WireName;
use crate::types::rtype;

/// The most entries in `answers` and in `targets`.
pub const PREVIEW_MAX: usize = 4;

/// The `id` of an `answer` log record as a number: the first 8 bytes of the BLAKE3 of its decoded
/// `wire`, big-endian (api.md §5), so [`answer_id_text`] is the hash's first 16 hex characters.
pub fn answer_id(wire: &[u8]) -> u64 {
    let hash = picket_api::ids::object_id(wire);
    u64::from_str_radix(picket_api::ids::short_id(&hash), 16).unwrap_or(0)
}

/// An `answer` record id as the log writes it: 16 lowercase hex characters.
pub fn answer_id_text(id: u64) -> String {
    format!("{id:016x}")
}

/// An IP as log text, as Go's `net.IP.String()` writes it (AdGuard Home's form, rules.md §1):
/// an IPv4-mapped IPv6 address prints as dotted IPv4.
pub fn ip_text(ip: IpAddr) -> String {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => v6.to_string(),
        },
        IpAddr::V4(v4) => v4.to_string(),
    }
}

/// The preview of an answer for a log record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Preview {
    /// A/AAAA addresses, then HTTPS/SVCB hints; at most [`PREVIEW_MAX`].
    pub answers: Vec<IpAddr>,
    /// HTTPS/SVCB target names; at most [`PREVIEW_MAX`].
    pub targets: Vec<WireName>,
    /// Some address or target didn't fit the preview.
    pub cut: bool,
}

impl Preview {
    /// The preview of `facts`, with `deciding_ip` or `deciding_target` (a response-phase
    /// block's deciding value) first.
    pub fn of(facts: &AnswerFacts, deciding_ip: Option<IpAddr>, deciding_target: Option<&WireName>) -> Self {
        let mut answers: Vec<IpAddr> = Vec::with_capacity(PREVIEW_MAX);
        let mut cut = false;
        let ips = deciding_ip.into_iter().chain(facts.addrs.iter().map(|a| a.ip));
        for ip in ips {
            if answers.contains(&ip) {
                continue;
            }
            if answers.len() == PREVIEW_MAX {
                cut = true;
                break;
            }
            answers.push(ip);
        }
        let mut targets: Vec<WireName> = Vec::with_capacity(PREVIEW_MAX);
        for t in deciding_target.into_iter().chain(facts.targets.iter()) {
            if targets.contains(t) {
                continue;
            }
            if targets.len() == PREVIEW_MAX {
                cut = true;
                break;
            }
            targets.push(t.clone());
        }
        Self {
            answers,
            targets,
            cut,
        }
    }
}

/// Whether an answer without an error, to a query of type `qtype`, led the client nowhere, as when its
/// upstream blocks the name: `0.0.0.0` or `::` and no other address (`addrs`, HTTPS/SVCB hints included)
/// or target. An HTTPS or SVCB answer without any counts as well: the A and AAAA answers beside it tell.
/// The one rule for what raises `category_answered`, on the edge and core; where Core reads the whole
/// answer, one that says it blocks the name ([`ede_code::is_filtered`](crate::types::ede_code::is_filtered))
/// raises none either.
pub fn leads_nowhere(qtype: u16, addrs: impl IntoIterator<Item = IpAddr>, has_target: bool) -> bool {
    let mut addrs = addrs.into_iter().peekable();
    if has_target {
        return false;
    }
    if addrs.peek().is_none() {
        return matches!(qtype, rtype::HTTPS | rtype::SVCB);
    }
    addrs.all(picket_api::is_unspecified)
}

/// Whether an upstream's answer blocks the name instead of answering for it: it says so with an Extended
/// DNS Error (`filtered`: one that [`ede_code::is_filtered`](crate::types::ede_code::is_filtered)), or its A
/// and AAAA records (`addrs`) hold only `0.0.0.0`, `::` or a `block_page` address, unsigned. Nothing else
/// unsigned counts: a denial without such a code may be forged. The one rule for the edge and core.
pub fn upstream_blocks(
    filtered: bool,
    addrs: impl IntoIterator<Item = IpAddr>,
    signed: bool,
    block_page: &[IpAddr],
) -> bool {
    let mut addrs = addrs.into_iter().peekable();
    let blocks = |ip: IpAddr| picket_api::is_unspecified(ip) || block_page.contains(&ip.to_canonical());
    filtered || (!signed && addrs.peek().is_some() && addrs.all(blocks))
}

/// A real answer whose name a lookup provider's Block could concern: what the edge sends
/// `check` records for (a profile's `checks.answers`, decision record 0042) and what core checks
/// against Blocks (core.md §7 `category_answered`), the one rule for both.
/// [`picket_api::logs::real_answer`] (`reason` the record's `(step, kind)`), for a name that
/// isn't a private-range reverse name ([`crate::reverse::is_private_reverse`]): their PTR
/// answers come from the LAN, never from a name a provider blocks. An answer that
/// [`leads_nowhere`] is none; the caller, which has its values, leaves it out.
pub fn checked_answer(
    decision: Decision,
    reason: Option<(u8, MatchKind)>,
    noerror: bool,
    has_records: bool,
    name: crate::name::NameRef<'_>,
) -> bool {
    picket_api::logs::real_answer(decision, reason, noerror, has_records)
        && !crate::reverse::is_private_reverse(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::answer::{AddrSource, AnswerAddr};

    /// An answer leads nowhere with only `0.0.0.0` and `::`, mapped or not, or for HTTPS and SVCB with
    /// nothing at all. One address or target is enough.
    #[test]
    fn answers_of_a_blocking_upstream_lead_nowhere() {
        let nowhere = |qtype, addrs: &[&str], target| {
            leads_nowhere(qtype, addrs.iter().map(|a| a.parse().unwrap()), target)
        };
        assert!(nowhere(rtype::A, &["0.0.0.0"], false));
        assert!(nowhere(rtype::AAAA, &["::", "::ffff:0.0.0.0"], false));
        assert!(nowhere(rtype::HTTPS, &[], false) && nowhere(rtype::SVCB, &[], false));
        assert!(!nowhere(rtype::A, &["0.0.0.0", "192.0.2.1"], false));
        assert!(!nowhere(rtype::A, &["127.0.0.1"], false));
        assert!(!nowhere(rtype::A, &[], false) && !nowhere(rtype::TXT, &[], false));
        assert!(!nowhere(rtype::HTTPS, &["192.0.2.1"], false) && !nowhere(rtype::HTTPS, &[], true));
    }

    /// Only unsigned null or block page addresses, all of them, or a code mark an upstream's block.
    #[test]
    fn an_upstream_blocks_with_a_code_or_an_address_of_its_own() {
        let page: [IpAddr; 1] = ["203.0.113.5".parse().unwrap()];
        let blocks = |filtered, addrs: &[&str], signed| {
            upstream_blocks(filtered, addrs.iter().map(|a| a.parse().unwrap()), signed, &page)
        };
        assert!(blocks(true, &[], false) && blocks(true, &["192.0.2.1"], true));
        for only in [
            &["0.0.0.0"][..],
            &["::"],
            &["203.0.113.5"],
            &["::ffff:203.0.113.5", "0.0.0.0"],
        ] {
            assert!(blocks(false, only, false), "{only:?}");
            assert!(!blocks(false, only, true), "{only:?} signed");
        }
        assert!(!blocks(false, &[], false));
        assert!(!blocks(false, &["0.0.0.0", "192.0.2.1"], false) && !blocks(false, &["127.0.0.1"], false));
    }

    /// The checked-answer rule: a managed name the edge answered, a forward zone's name and a
    /// private-range reverse name are left out; a public reverse name is checked.
    #[test]
    fn answers_no_provider_blocks_are_not_checked() {
        let n = |s: &str| crate::name::QName::from_text(s).unwrap();
        let allow =
            |reason, name: &str| checked_answer(Decision::Allow, reason, true, true, n(name).as_name());
        assert!(allow(None, "x.example"));
        assert!(!allow(Some((0, MatchKind::Local)), "dns.home.arpa"));
        assert!(!allow(Some((0, MatchKind::Forward)), "corp.example"));
        assert!(!allow(None, "1.1.168.192.in-addr.arpa"));
        assert!(!allow(Some((0, MatchKind::Forward)), "1.1.168.192.in-addr.arpa"));
        assert!(allow(None, "8.8.8.8.in-addr.arpa"));
    }

    fn facts(n: u8) -> AnswerFacts {
        AnswerFacts {
            rcode: 0,
            tc: false,
            aa: false,
            chain: vec![],
            addrs: (1..=n)
                .map(|i| AnswerAddr {
                    ip: IpAddr::from([192, 0, 2, i]),
                    source: AddrSource::A,
                    ttl: 300,
                })
                .collect(),
            targets: vec![],
            ede: vec![],
            stale: false,
            blocked: false,
            negative: None,
            soa: false,
            negative_ttl: None,
            cache_ttl: None,
        }
    }

    #[test]
    fn preview_caps_and_orders() {
        let p = Preview::of(&facts(3), None, None);
        assert_eq!(p.answers.len(), 3);
        assert!(!p.cut);
        let p = Preview::of(&facts(6), Some(IpAddr::from([192, 0, 2, 6])), None);
        assert_eq!(p.answers[0], IpAddr::from([192, 0, 2, 6]));
        assert_eq!(p.answers.len(), 4);
        assert!(p.cut);
        // Target names likewise.
        let t = |i: u8| WireName::from_text(&format!("t{i}.example")).unwrap();
        let mut f = facts(1);
        f.targets = (1..=6).map(t).collect();
        let p = Preview::of(&f, None, Some(&t(6)));
        assert_eq!(p.targets, [t(6), t(1), t(2), t(3)]);
        assert!(p.cut);
        f.targets.truncate(4);
        let p = Preview::of(&f, None, None);
        assert_eq!((p.targets, p.cut), (f.targets, false));
    }

    #[test]
    fn ip_text_like_go() {
        assert_eq!(ip_text("::ffff:192.0.2.1".parse().unwrap()), "192.0.2.1");
        assert_eq!(ip_text("2001:db8::1".parse().unwrap()), "2001:db8::1");
        assert_eq!(ip_text("0.0.0.0".parse().unwrap()), "0.0.0.0");
        assert_eq!(ip_text("::".parse().unwrap()), "::");
    }

    #[test]
    fn answer_ids() {
        let wire = b"\x12\x34\x81\x80";
        let id = answer_id(wire);
        let text = answer_id_text(id);
        assert_eq!(text.len(), 16);
        assert_eq!(text, picket_api::ids::short_id(&picket_api::ids::object_id(wire)));
        assert_ne!(answer_id(b"other"), id);
        assert_eq!(answer_id_text(1), "0000000000000001");
    }
}
