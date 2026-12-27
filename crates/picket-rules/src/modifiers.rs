//! DNS modifiers that restrict a rule (rules.md §2, §4): `$dnstype`, `$client`, `$ctag`,
//! `$denyallow`, parsed and evaluated as urlfilter v0.23 does.

use std::collections::HashSet;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::adguard::split_escaped;
use crate::entity::EntityExpansion;
use crate::ip::{IpRange, canonical_ip, is_go_ip_string, parse_go_ip};
use crate::name::{RuleName, is_adguard_host_name, labels_within, text_within};
use crate::rrtype::{ALL_TYPES, TypeSet, parse_rr_type, type_set};

/// The query a rule is evaluated for: its type and the client (rules.md §4, core.md §6 step 2).
#[derive(Clone, Copy, Debug, Default)]
pub struct QueryCtx<'a> {
    /// The query type, or for a response-phase check the record's type (rules.md §6).
    pub qtype: u16,
    /// The client's address, if known. IPv4-mapped IPv6 is treated as IPv4.
    pub client_ip: Option<IpAddr>,
    /// Names `$client` may match: the device's MAC, as the edge logs it.
    pub client_names: &'a [&'a str],
    /// The policy tags the assignment gives the device, for `$ctag`.
    pub client_tags: &'a [&'a str],
}

/// `$dnstype=A|~AAAA` (urlfilter `parseDNSTypes`): sorted and deduplicated.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DnsTypeCond {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permitted: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub restricted: Vec<u16>,
}

impl DnsTypeCond {
    /// Parses the option value. `None` for an empty part or an unknown type (the rule is refused).
    pub fn parse(value: &str) -> Option<DnsTypeCond> {
        if value.is_empty() {
            return None;
        }
        let mut c = DnsTypeCond::default();
        for part in value.split('|') {
            let (neg, name) = match part.strip_prefix('~') {
                Some(n) => (true, n),
                None => (false, part),
            };
            if name.is_empty() {
                return None;
            }
            let t = parse_rr_type(name)?;
            if neg {
                c.restricted.push(t)
            } else {
                c.permitted.push(t)
            }
        }
        c.permitted.sort_unstable();
        c.permitted.dedup();
        c.restricted.sort_unstable();
        c.restricted.dedup();
        Some(c)
    }

    /// urlfilter `matchDNSType`.
    pub fn matches(&self, qtype: u16) -> bool {
        if self.restricted.contains(&qtype) {
            return false;
        }
        self.permitted.is_empty() || self.permitted.contains(&qtype)
    }

    /// The query types that meet the condition.
    pub(crate) fn types(&self) -> TypeSet {
        let permitted = if self.permitted.is_empty() {
            ALL_TYPES
        } else {
            type_set(&self.permitted)
        };
        permitted & !type_set(&self.restricted)
    }
}

/// One side of `$client`: client names and address ranges (urlfilter `clients`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ClientSet {
    /// Names, sorted; a MAC in the edge's spelling (lower case, colons).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<String>,
    /// Ranges as masked CIDR text (`192.168.1.0/24`, `::1/128`), sorted as urlfilter sorts them
    /// (IPv4 first, then by prefix length, then address).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nets: Vec<String>,
}

impl ClientSet {
    fn is_empty(&self) -> bool {
        self.names.is_empty() && self.nets.is_empty()
    }

    fn add(&mut self, client: String) {
        let net = if client.contains('/') {
            IpRange::parse(&client).filter(|_| !client.contains('%'))
        } else {
            parse_go_ip(&client).map(IpRange::single)
        };
        match net {
            Some(r) => {
                // An IPv4-mapped IPv6 address or prefix stays IPv6, as Go's `netip.Prefix` keeps it:
                // it never contains the (IPv4) address of an IPv4 client.
                let text = if client.contains(':') && r.v4 {
                    let len = r.prefix_len().unwrap_or(32);
                    format!(
                        "{V4_MAPPED_PREFIX}{}/{}",
                        crate::ip::go_ip_string(r.first_ip()),
                        u16::from(len).saturating_add(96)
                    )
                } else {
                    cidr_text(&r)
                };
                self.nets.push(text);
            }
            None => {
                self.names.push(mac_text(&client).unwrap_or(client));
            }
        }
    }

    fn finish(&mut self) {
        self.names.sort();
        self.names.dedup();
        // Two different texts can have the same sort key.
        let mut seen = HashSet::new();
        self.nets.retain(|n| seen.insert(n.clone()));
        self.nets.sort_by_key(|n| net_sort_key(n));
    }

    fn names_match(&self, ctx: &QueryCtx<'_>) -> bool {
        self.names.iter().any(|n| ctx.client_names.contains(&n.as_str()))
    }

    /// True with a range some address can be in (an IPv4-mapped entry never matches).
    fn has_matchable_nets(&self) -> bool {
        self.nets.iter().any(|n| !n.starts_with(V4_MAPPED_PREFIX))
    }

    /// True with a value that no client has: neither a MAC nor an address one can be seen with.
    fn names_no_client(&self) -> bool {
        self.names.iter().any(|n| mac_text(n).is_none_or(|mac| mac != *n))
            || self.nets.iter().any(|n| n.starts_with(V4_MAPPED_PREFIX))
    }

    fn matches(&self, ctx: &QueryCtx<'_>) -> bool {
        if self.names_match(ctx) {
            return true;
        }
        match ctx.client_ip {
            Some(ip) => {
                let canon = canonical_ip(ip);
                self.nets.iter().any(|n| client_net_matches(n, canon))
            }
            None => false,
        }
    }
}

/// A MAC in any usual spelling (`AA:BB:…`, `aa-bb-…`, `aabb.ccdd.eeff`, `aabbccddeeff`) as the edge
/// names a client: lower case with colons.
fn mac_text(text: &str) -> Option<String> {
    let grouped = |separator: char, count: usize, len: usize| {
        text.split(separator).count() == count && text.split(separator).all(|g| g.len() == len)
    };
    if !(grouped(':', 6, 2) || grouped('-', 6, 2) || grouped('.', 3, 4) || text.len() == 12) {
        return None;
    }
    let digits: String = text
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | '.'))
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if digits.len() != 12 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let pairs = (0..12_usize)
        .step_by(2)
        .filter_map(|i| digits.get(i..i.saturating_add(2)));
    Some(pairs.collect::<Vec<_>>().join(":"))
}

/// True when `net` (a CIDR entry as stored in [`ClientSet::nets`]) is matchable and contains
/// `canonical` (from [`crate::ip::canonical_ip`]). IPv4-mapped IPv6 entries never match.
pub fn client_net_matches(net: &str, canonical: IpAddr) -> bool {
    !net.starts_with(V4_MAPPED_PREFIX) && IpRange::parse(net).is_some_and(|r| r.contains(canonical))
}

/// How an IPv4-mapped `$client` address is written (`::ffff:10.0.0.1/128`); such entries never match.
const V4_MAPPED_PREFIX: &str = "::ffff:";

fn cidr_text(r: &IpRange) -> String {
    let len = r.prefix_len().unwrap_or(if r.v4 { 32 } else { 128 });
    format!("{}/{}", crate::ip::go_ip_string(r.first_ip()), len)
}

fn net_sort_key(n: &str) -> (u8, u8, u128) {
    match IpRange::parse(n) {
        Some(r) if n.starts_with(V4_MAPPED_PREFIX) => {
            (1, r.prefix_len().unwrap_or(0).saturating_add(96), r.first)
        }
        Some(r) => (u8::from(!r.v4), r.prefix_len().unwrap_or(0), r.first),
        None => (2, 0, 0),
    }
}

/// One client, as a rule names it. A device has one name, its MAC, and a query one address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum OnlyClient<'a> {
    Name(&'a str),
    Address(&'a str),
}

/// `$client=…` (urlfilter `parseClients`): permitted and restricted (`~`) clients.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ClientCond {
    #[serde(default, skip_serializing_if = "ClientSet::is_empty")]
    pub permitted: ClientSet,
    #[serde(default, skip_serializing_if = "ClientSet::is_empty")]
    pub restricted: ClientSet,
}

impl ClientCond {
    /// Parses the option value: `|`-separated (`\|` escapes it), each an IP, a CIDR or a client
    /// name, optionally `~`-prefixed, a name optionally in `'…'` or `"…"` with `\'`/`\"` and `\,`
    /// escapes. `None` for an empty value or an empty client.
    pub fn parse(value: &str) -> Option<ClientCond> {
        if value.is_empty() {
            return None;
        }
        let mut c = ClientCond::default();
        for raw in split_escaped(value, '|', '\\') {
            let (neg, mut client) = match raw.strip_prefix('~') {
                Some(r) => (true, r.to_string()),
                None => (false, raw.clone()),
            };
            let quote = {
                let b = client.as_bytes();
                match (b.first(), b.last()) {
                    (Some(&q), Some(&l)) if b.len() >= 2 && (q == b'\'' || q == b'"') && q == l => {
                        Some(q as char)
                    }
                    _ => None,
                }
            };
            if quote.is_some() {
                client = client
                    .get(1..client.len().saturating_sub(1))
                    .unwrap_or("")
                    .to_string();
            }
            client = client.replace("\\,", ",");
            if let Some(q) = quote {
                client = client.replace(&format!("\\{q}"), &q.to_string());
            }
            if client.is_empty() {
                return None;
            }
            if neg {
                c.restricted.add(client)
            } else {
                c.permitted.add(client)
            }
        }
        c.permitted.finish();
        c.restricted.finish();
        Some(c)
    }

    /// True with a value, permitted or restricted, that no client can match: a client is known only by
    /// its address and its MAC, never by a name.
    pub fn names_no_client(&self) -> bool {
        self.permitted.names_no_client() || self.restricted.names_no_client()
    }

    /// The one client the condition permits, where it names just one and restricts none.
    pub(crate) fn only_client(&self) -> Option<OnlyClient<'_>> {
        if !self.restricted.is_empty() {
            return None;
        }
        match (self.permitted.names.as_slice(), self.permitted.nets.as_slice()) {
            ([name], []) => Some(OnlyClient::Name(name)),
            ([], [net]) => {
                let single = if net.contains(':') { "/128" } else { "/32" };
                net.ends_with(single).then_some(OnlyClient::Address(net))
            }
            _ => None,
        }
    }

    /// urlfilter `matchClient`.
    pub fn matches(&self, ctx: &QueryCtx<'_>) -> bool {
        if self.restricted.matches(ctx) {
            return false;
        }
        self.permitted.is_empty() || self.permitted.matches(ctx)
    }

    /// True when the query's address is unknown (`client_ip` is `None`) and some address could
    /// change whether the condition holds: a permitted range the client's names don't already
    /// satisfy, or a restricted (`~`) range, unless a restricted name already excludes the client.
    /// Conservative: overlapping ranges can still leave the answer the same at every address.
    pub fn depends_on_unknown_address(&self, ctx: &QueryCtx<'_>) -> bool {
        if ctx.client_ip.is_some() || self.restricted.names_match(ctx) {
            return false;
        }
        if self.permitted.is_empty() || self.permitted.names_match(ctx) {
            self.restricted.has_matchable_nets()
        } else {
            self.permitted.has_matchable_nets()
        }
    }
}

/// `$ctag=…` (urlfilter `parseCTags`): sorted tag sets.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TagCond {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permitted: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub restricted: Vec<String>,
}

impl TagCond {
    /// Parses the option value: `|`-separated tags of `a-z0-9_`, optionally `~`-prefixed. `None`
    /// for an empty value or an invalid tag (the rule is refused).
    pub fn parse(value: &str) -> Option<TagCond> {
        if value.is_empty() {
            return None;
        }
        let mut c = TagCond::default();
        for part in value.split('|') {
            let (neg, tag) = match part.strip_prefix('~') {
                Some(t) => (true, t),
                None => (false, part),
            };
            if !tag
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            {
                return None;
            }
            if neg {
                c.restricted.push(tag.to_string())
            } else {
                c.permitted.push(tag.to_string())
            }
        }
        c.permitted.sort();
        c.permitted.dedup();
        c.restricted.sort();
        c.restricted.dedup();
        Some(c)
    }

    /// urlfilter `matchClientTags`.
    pub fn matches(&self, tags: &[&str]) -> bool {
        if self.restricted.iter().any(|t| tags.contains(&t.as_str())) {
            return false;
        }
        self.permitted.is_empty() || self.permitted.iter().any(|t| tags.contains(&t.as_str()))
    }
}

/// Why a `$denyallow` value is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DenyallowError {
    BadName,
    /// Empty, a `~` entry or not a domain: AdGuard refuses the rule.
    Invalid,
}

/// Parses `$denyallow=a.com|b.org|tracker.*` (urlfilter `parseDomains` +
/// `setDenyAllowOptionHandler`): each entry passes AdGuard's domain check or ends with `.*` (an
/// entity), none is negated. Names are normalised (rules.md §1), and so are entity prefixes that
/// are names (`Tracker.*` → `tracker`); other prefixes are kept, ASCII-lowercased (urlfilter
/// accepts any text before `.*`). Returns the names and the entity prefixes, each sorted.
pub(crate) fn parse_denyallow_with(
    value: &str,
    strict: bool,
) -> Result<(Vec<RuleName>, Vec<String>), DenyallowError> {
    if value.is_empty() {
        return Err(DenyallowError::Invalid);
    }
    let mut out = Vec::new();
    let mut entities: Vec<String> = Vec::new();
    let mut invalid = false;
    for part in value.split('|') {
        if let Some(neg) = part.strip_prefix('~') {
            let target = neg.strip_suffix(".*").unwrap_or(neg);
            if crate::name::literal_shape(target)
                && RuleName::parse_with(target, strict)
                    .is_err_and(|e| crate::name::hostname_error(target, &e))
            {
                return Err(DenyallowError::BadName);
            }
            invalid = true;
            continue;
        }
        if let Some(prefix) = part.strip_suffix(".*") {
            let p = match RuleName::parse_with(prefix, strict) {
                Ok(n) => String::from(n),
                Err(e) if crate::name::literal_shape(prefix) && crate::name::hostname_error(prefix, &e) => {
                    return Err(DenyallowError::BadName);
                }
                Err(_) => prefix.to_ascii_lowercase(),
            };
            entities.push(p);
            continue;
        }
        let name = match RuleName::parse_with(part, strict) {
            Ok(n) => n,
            Err(e) if crate::name::hostname_error(part, &e) => return Err(DenyallowError::BadName),
            Err(_) => {
                invalid = true;
                continue;
            }
        };
        if part.ends_with('.') || !is_adguard_host_name(name.as_str()) {
            invalid = true;
            continue;
        }
        out.push(name);
    }
    if invalid {
        return Err(DenyallowError::Invalid);
    }
    out.sort();
    out.dedup();
    entities.sort();
    entities.dedup();
    Ok((out, entities))
}

/// How a rule meets names: by whole wire labels (keyed rules and their `$denyallow`, rules.md §3)
/// or by AdGuard's text form (patterns).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameSemantics {
    /// Whole labels.
    Labels,
    /// AdGuard text form.
    Text,
}

/// urlfilter `matchRequestDomain`: true when the rule may match `name` given its `$denyallow`
/// names and entities ([`crate::entity`]). A name whose text is an IP address never matches a
/// `$denyallow` rule (urlfilter skips IP text, AdGuardHome#3175).
pub fn denyallow_permits(
    list: &[RuleName],
    entities: &[EntityExpansion],
    labels: &[&[u8]],
    text: &str,
    sem: NameSemantics,
) -> bool {
    if list.is_empty() && entities.is_empty() {
        return true;
    }
    if is_go_ip_string(text) {
        return false;
    }
    let by_name = match sem {
        NameSemantics::Labels => list.iter().any(|d| labels_within(labels, d)),
        NameSemantics::Text => list.iter().any(|d| text_within(text, d.as_str())),
    };
    !by_name && !entities.iter().any(|e| e.covers(labels, text, sem))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sets_of_types_overlap_as_their_conditions() {
        let conditions = [
            "A", "~A", "A|AAAA", "~A|~AAAA", "A|~A", "AAAA|MX", "~MX", "A|MX|~MX", "HTTPS", "TA|DLV",
        ];
        let conditions = conditions.map(|c| DnsTypeCond::parse(c).unwrap());
        for a in &conditions {
            for b in &conditions {
                let meet = (0..=u16::MAX).any(|t| a.matches(t) && b.matches(t));
                assert_eq!(a.types() & b.types() != 0, meet, "{a:?} {b:?}");
            }
        }
        assert_eq!(DnsTypeCond::default().types(), ALL_TYPES);
        const { assert!(ALL_TYPES < TypeSet::MAX) };
    }

    #[test]
    fn dnstype() {
        let c = DnsTypeCond::parse("A|~AAAA|a").unwrap();
        assert_eq!(c.permitted, vec![1]);
        assert_eq!(c.restricted, vec![28]);
        assert!(c.matches(1));
        assert!(!c.matches(28));
        assert!(!c.matches(65));
        let c = DnsTypeCond::parse("~AAAA").unwrap();
        assert!(c.matches(65));
        assert!(!c.matches(28));
        assert!(DnsTypeCond::parse("").is_none());
        assert!(DnsTypeCond::parse("A|").is_none());
        assert!(DnsTypeCond::parse("BOGUS").is_none());
        assert!(DnsTypeCond::parse("none").is_none());
    }

    #[test]
    fn clients() {
        let c = ClientCond::parse("'Frank\\'s laptop'|192.168.1.0/24|~10.0.0.1|\"a,b\"").unwrap();
        assert_eq!(
            c.permitted.names,
            vec!["Frank's laptop".to_string(), "a,b".to_string()]
        );
        assert_eq!(c.permitted.nets, vec!["192.168.1.0/24".to_string()]);
        assert_eq!(c.restricted.nets, vec!["10.0.0.1/32".to_string()]);
        let names = ["Frank's laptop"];
        let ctx = QueryCtx {
            client_names: &names,
            ..QueryCtx::default()
        };
        assert!(c.matches(&ctx));
        let ip: IpAddr = "192.168.1.7".parse().unwrap();
        assert!(c.matches(&QueryCtx {
            client_ip: Some(ip),
            ..QueryCtx::default()
        }));
        let ip: IpAddr = "::ffff:192.168.1.7".parse().unwrap();
        assert!(c.matches(&QueryCtx {
            client_ip: Some(ip),
            ..QueryCtx::default()
        }));
        assert!(!c.matches(&QueryCtx::default()));
        let r = ClientCond::parse("~kid").unwrap();
        assert!(r.matches(&QueryCtx::default()));
        let names = ["kid"];
        assert!(!r.matches(&QueryCtx {
            client_names: &names,
            ..QueryCtx::default()
        }));
        assert!(ClientCond::parse("").is_none());
        assert!(ClientCond::parse("~").is_none());
        let a = ClientCond::parse("b|a|10.0.0.0/8|1.2.3.4").unwrap();
        let b = ClientCond::parse("1.2.3.4|a|10.1.0.0/8|b").unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn a_mac_in_any_spelling_is_the_edges() {
        let mac = "aa:bb:cc:0d:ee:ff";
        let names = [mac];
        let ctx = QueryCtx {
            client_names: &names,
            ..QueryCtx::default()
        };
        for text in [
            "aa:bb:cc:0d:ee:ff",
            "AA:BB:CC:0D:EE:FF",
            "Aa-Bb-Cc-0d-Ee-Ff",
            "AABBCC0DEEFF",
            "aabb.cc0d.eeff",
            "'AA:BB:CC:0D:EE:FF'",
        ] {
            let c = ClientCond::parse(text).unwrap();
            assert_eq!(c.permitted.names, [mac], "{text}");
            assert!(c.matches(&ctx), "{text}");
            assert!(
                !ClientCond::parse(&format!("~{text}")).unwrap().matches(&ctx),
                "{text}"
            );
            assert!(!c.names_no_client(), "{text}");
        }
        for text in [
            "Kids iPad",
            "aa:bb:cc:0d:ee",
            "aa:bb:cc:0d:ee:f",
            "aabbcc0deef",
            "aabb-cc0d-eeff",
            "a:abbcc:0d:ee:ff",
            "aa:bb-cc:0d-ee:ff",
            "::ffff:192.0.2.1",
            "192.0.2.300",
        ] {
            for text in [text.to_string(), format!("~{text}"), format!("192.0.2.1|{text}")] {
                assert!(ClientCond::parse(&text).unwrap().names_no_client(), "{text}");
            }
        }
        for text in ["192.0.2.1", "192.0.2.0/24|~2001:db8::1"] {
            assert!(!ClientCond::parse(text).unwrap().names_no_client(), "{text}");
        }
    }

    #[test]
    fn ctags() {
        let c = TagCond::parse("device_phone|~user_admin").unwrap();
        assert!(c.matches(&["device_phone"]));
        assert!(!c.matches(&["device_phone", "user_admin"]));
        assert!(!c.matches(&[]));
        assert!(TagCond::parse("Bad").is_none());
        assert!(TagCond::parse("").is_none());
    }

    fn parse_denyallow(value: &str) -> Result<(Vec<RuleName>, Vec<String>), DenyallowError> {
        parse_denyallow_with(value, false)
    }

    #[test]
    fn a_repeated_client_counts_once() {
        let of = |value: &str| ClientCond::parse(value).unwrap();
        assert_eq!(
            of("pc|10.0.0.1|AA-BB-CC-DD-EE-FF|10.0.0.1/32|tv|pc|aa:bb:cc:dd:ee:ff"),
            of("aa:bb:cc:dd:ee:ff|tv|pc|10.0.0.1")
        );
        // An IPv4-mapped address and an IPv6 one of the same bits are two.
        let mapped = of("::ffff:10.0.0.1|::a00:1|::ffff:10.0.0.1");
        assert_eq!(mapped.permitted.nets, ["::ffff:10.0.0.1/128", "::a00:1/128"]);
    }

    #[test]
    fn denyallow() {
        let (l, e) = parse_denyallow("Example.COM|b.org").unwrap();
        assert_eq!((l.len(), e.len()), (2, 0));
        assert_eq!(parse_denyallow("~a.com"), Err(DenyallowError::Invalid));
        assert_eq!(
            parse_denyallow("Tracker.*|a.com|*.*"),
            Ok((
                vec![RuleName::parse("a.com").unwrap()],
                vec!["*".to_string(), "tracker".to_string()]
            ))
        );
        // Each once, wherever it is repeated.
        assert_eq!(
            parse_denyallow("b.org|x.*|a.com|B.org|a.*|X.*|b.org"),
            parse_denyallow("a.com|b.org|a.*|x.*")
        );
        assert_eq!(parse_denyallow("1.2.3.4"), Err(DenyallowError::Invalid));
        assert!(parse_denyallow("com").is_ok());
        let (l, _) = parse_denyallow("example.com").unwrap();
        let lab: Vec<&[u8]> = vec![b"a", b"example", b"com"];
        assert!(!denyallow_permits(
            &l,
            &[],
            &lab,
            "a.example.com",
            NameSemantics::Labels
        ));
        assert!(!denyallow_permits(
            &l,
            &[],
            &lab,
            "a.example.com",
            NameSemantics::Text
        ));
        let lab: Vec<&[u8]> = vec![b"a.example", b"com"];
        assert!(denyallow_permits(
            &l,
            &[],
            &lab,
            "a\\.example.com",
            NameSemantics::Labels
        ));
        assert!(!denyallow_permits(
            &l,
            &[],
            &[b"1", b"2", b"3", b"4"],
            "1.2.3.4",
            NameSemantics::Labels
        ));
    }
}
