//! Query contexts and deterministic inputs shared by bundle parity and edge publication tests.

use std::net::IpAddr;

use picket_bundle::matcher::{Bundle, ColdCheck, Decision};
use picket_bundle::page::PageReader;
use picket_rules::QueryCtx;
use picket_rules::ip::netip_string;
use picket_rules::matcher::{BundleMatcher, MatchResult, Outcome};
use picket_rules::rewrite::RewriteAnswer;

/// A query: name labels or an address, with its context.
#[derive(Clone, Debug)]
pub enum Target {
    Name(Vec<Vec<u8>>),
    Ip(IpAddr),
}

#[derive(Clone, Debug)]
pub struct Query {
    pub target: Target,
    pub qtype: u16,
    pub client_ip: Option<IpAddr>,
    pub client_name: Option<String>,
    pub tags: Vec<String>,
}

impl Query {
    pub fn name(n: &str) -> Query {
        Query {
            target: Target::Name(dotted(n)),
            qtype: 1,
            client_ip: None,
            client_name: None,
            tags: vec![],
        }
    }

    pub fn ip(ip: IpAddr) -> Query {
        Query {
            target: Target::Ip(ip),
            qtype: 1,
            client_ip: None,
            client_name: None,
            tags: vec![],
        }
    }
}

pub fn dotted(n: &str) -> Vec<Vec<u8>> {
    if n.is_empty() {
        return vec![];
    }
    n.split('.').map(|l| l.as_bytes().to_vec()).collect()
}

/// The decision in the parity tables' syntax (picket-rules' tests use the same), exact for every
/// purpose: an allow bundle's match is `allowed` and a scope bundle's `in-scope`, never `none`, so
/// allow and scope parity can fail.
pub fn decision(o: &Outcome) -> String {
    match o {
        Outcome::None => "none".into(),
        Outcome::Allow => "allowed".into(),
        Outcome::InScope => "in-scope".into(),
        Outcome::Exception => "allow".into(),
        Outcome::Block => "block".into(),
        Outcome::HostMapping(ips) => {
            let mut v: Vec<String> = ips.iter().map(|ip| netip_string(*ip)).collect();
            v.sort();
            format!("hosts {}", v.join(","))
        }
        Outcome::Rewrite(RewriteAnswer::Cname(c)) => format!("rewrite cname {c}"),
        Outcome::Rewrite(RewriteAnswer::Rcode(r)) => format!("rewrite rcode {r}"),
        Outcome::Rewrite(RewriteAnswer::Records(recs)) => {
            let mut v: Vec<String> = recs
                .iter()
                .map(|(t, val)| format!("{t}={}", val.to_text()))
                .collect();
            v.sort();
            v.dedup();
            format!("rewrite records {}", v.join("|")).trim().to_string()
        }
    }
}

fn with_ctx<R>(q: &Query, f: impl FnOnce(&QueryCtx<'_>) -> R) -> R {
    let names: Vec<&str> = q.client_name.iter().map(String::as_str).collect();
    let tags: Vec<&str> = q.tags.iter().map(String::as_str).collect();
    let ctx = QueryCtx {
        qtype: q.qtype,
        client_ip: q.client_ip,
        client_names: &names,
        client_tags: &tags,
    };
    f(&ctx)
}

/// The reference matcher's outcome.
pub fn reference_outcome(m: &BundleMatcher, q: &Query) -> Outcome {
    reference_result(m, q).outcome
}

pub fn reference_result(m: &BundleMatcher, q: &Query) -> MatchResult {
    with_ctx(q, |ctx| match &q.target {
        Target::Name(l) => {
            let labels: Vec<&[u8]> = l.iter().map(Vec::as_slice).collect();
            m.match_name(&labels, ctx)
        }
        Target::Ip(ip) => m.match_ip(*ip, ctx),
    })
}

/// A bundle's decision, cold stage included.
pub fn bundle_decision(b: &Bundle, pages: &dyn PageReader, q: &Query) -> Decision {
    with_ctx(q, |ctx| match &q.target {
        Target::Name(n) => {
            let labels: Vec<&[u8]> = n.iter().map(Vec::as_slice).collect();
            b.lookup_labels_full(&labels, ctx, pages)
        }
        Target::Ip(ip) => {
            let d = b.lookup_ip(*ip, ctx);
            if d.cold == ColdCheck::Needed {
                let c = b.lookup_ip_cold(*ip, pages);
                d.with_cold(c)
            } else {
                d
            }
        }
    })
}

/// Tiny deterministic PRNG (splitmix64) for randomized cases.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    pub fn pick<'a, T>(&mut self, v: &'a [T]) -> &'a T {
        &v[self.below(v.len())]
    }
}
