//! Synthetic, deterministic inputs: feed contents and the names queries ask for.
//!
//! Everything comes from one seed through [`Rng`] (splitmix64), so a seed and the generator
//! version ([`GENERATOR`]) name the exact bytes; the run records each feed's SHA-256 as well, so
//! a change here shows up as a different input hash rather than as a performance change.
//!
//! Names look like list entries rather than counters: a registrable label of 1–4 syllables
//! (with an occasional digit run or hyphen) under a TLD drawn from a weighted list, with 0–2
//! extra labels in front. The query sets are built so each query's expected outcome is known:
//! a hot-block name no exception covers, a cold-block name no hot rule covers (so blocking it
//! takes a cold read), a popular or cache-miss name nothing covers.

use std::collections::HashSet;

/// Bumped whenever the bytes a seed produces change.
pub const GENERATOR: &str = "picket-workload-feedgen/1";

/// splitmix64: small, fast, and stable across platforms and releases (no `rand` version drift).
#[derive(Clone)]
pub struct Rng(u64);

impl Rng {
    /// An independent stream for `label`, so adding a stream never shifts another's values.
    pub fn stream(seed: u64, label: &str) -> Self {
        let mut h = seed ^ 0x9e37_79b9_7f4a_7c15;
        for b in label.bytes() {
            h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
        }
        Self(h)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Uniform in `0..n` (`n > 0`).
    pub fn below(&mut self, n: usize) -> usize {
        let n = u64::try_from(n.max(1)).unwrap_or(u64::MAX);
        usize::try_from(self.next_u64() % n).unwrap_or(0)
    }

    /// Uniform in `[0, 1)`.
    pub fn unit(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }
}

const SYLLABLES: &[&str] = &[
    "ad", "al", "an", "ar", "ba", "be", "bo", "ca", "ce", "co", "da", "de", "di", "do", "el", "en", "er",
    "fa", "fi", "fo", "ga", "ge", "go", "ha", "he", "hi", "in", "is", "ka", "ke", "ki", "la", "le", "li",
    "lo", "ma", "me", "mi", "mo", "na", "ne", "ni", "no", "on", "or", "pa", "pe", "pi", "po", "ra", "re",
    "ri", "ro", "sa", "se", "si", "so", "ta", "te", "ti", "to", "tra", "tri", "un", "va", "ve", "vi", "wa",
    "we", "xa", "ya", "yo", "za", "zo", "cdn", "ads", "trk", "pix", "stat", "net", "web", "app", "api",
    "img", "my", "top", "best", "free", "click",
];

/// TLDs with rough weights from blocklist contents (per mille).
const TLDS: &[(&str, u32)] = &[
    ("com", 430),
    ("net", 90),
    ("org", 40),
    ("info", 30),
    ("io", 30),
    ("xyz", 40),
    ("top", 40),
    ("ru", 40),
    ("de", 30),
    ("cn", 25),
    ("online", 25),
    ("site", 25),
    ("co", 20),
    ("me", 15),
    ("biz", 15),
    ("club", 15),
    ("app", 15),
    ("uk", 10),
    ("fr", 10),
    ("br", 10),
    ("in", 10),
    ("pl", 10),
    ("nl", 10),
    ("live", 10),
    ("shop", 10),
];

const SUB_LABELS: &[&str] = &[
    "www",
    "ads",
    "ad",
    "cdn",
    "static",
    "track",
    "tracking",
    "metrics",
    "stats",
    "api",
    "pixel",
    "img",
    "m",
    "t",
    "s",
    "data",
    "log",
    "events",
    "collect",
    "beacon",
    "sync",
    "telemetry",
];

fn label(rng: &mut Rng) -> String {
    let n = 1 + rng.below(4);
    let mut s = String::new();
    for i in 0..n {
        if i > 0 && rng.below(12) == 0 {
            s.push('-');
        }
        s.push_str(SYLLABLES[rng.below(SYLLABLES.len())]);
    }
    if rng.below(6) == 0 {
        s.push_str(&rng.below(1000).to_string());
    }
    s
}

fn tld(rng: &mut Rng) -> &'static str {
    let total: u32 = TLDS.iter().map(|(_, w)| w).sum();
    let mut x = u32::try_from(rng.below(total as usize)).unwrap_or(0);
    for (t, w) in TLDS {
        if x < *w {
            return t;
        }
        x -= w;
    }
    "com"
}

/// One list-like name.
pub fn name(rng: &mut Rng) -> String {
    let mut n = format!("{}.{}", label(rng), tld(rng));
    let depth = match rng.below(10) {
        0..=5 => 0,
        6..=8 => 1,
        _ => 2,
    };
    for _ in 0..depth {
        let sub = if rng.below(2) == 0 {
            SUB_LABELS[rng.below(SUB_LABELS.len())].to_string()
        } else {
            label(rng)
        };
        n = format!("{sub}.{n}");
    }
    n
}

/// True when `name` or a parent of it (at a label boundary) is in `set`: what a `||name^` rule,
/// or a `plain` name read as subdomains, covers.
pub fn covered(name: &str, set: &HashSet<String>) -> bool {
    set.contains(name) || name.match_indices('.').any(|(i, _)| set.contains(&name[i + 1..]))
}

/// `name` and every parent of it.
fn suffixes(name: &str) -> impl Iterator<Item = &str> {
    std::iter::once(name).chain(name.match_indices('.').map(move |(i, _)| &name[i + 1..]))
}

/// `count` distinct names that no name in `avoid` covers and that are not in `shadow` (every
/// suffix of the names a new rule must not cover).
pub fn distinct_names(
    rng: &mut Rng,
    count: usize,
    avoid: &[&HashSet<String>],
    shadow: Option<&HashSet<String>>,
) -> Vec<String> {
    let mut seen = HashSet::with_capacity(count);
    let mut out = Vec::with_capacity(count);
    while out.len() < count {
        let n = name(rng);
        if avoid.iter().any(|a| covered(&n, a))
            || shadow.is_some_and(|s| s.contains(&n))
            || !seen.insert(n.clone())
        {
            continue;
        }
        out.push(n);
    }
    out
}

/// A feed's content.
pub struct Feed {
    pub id: &'static str,
    /// `adblock` or `plain`.
    pub format: &'static str,
    /// An allow feed: its rules are exceptions.
    pub allow: bool,
    pub names: Vec<String>,
}

impl Feed {
    /// The file as core stores it: one rule per line (`||name^`, `@@||name^`, or a bare name).
    pub fn render(&self) -> String {
        render(self.format, self.allow, &self.names)
    }
}

/// One rule per line for `names`.
pub fn render(format: &str, allow: bool, names: &[String]) -> String {
    let mut s = String::with_capacity(names.len() * 24);
    for n in names {
        match (format, allow) {
            ("plain", _) => s.push_str(n),
            (_, true) => {
                s.push_str("@@||");
                s.push_str(n);
                s.push('^');
            }
            _ => {
                s.push_str("||");
                s.push_str(n);
                s.push('^');
            }
        }
        s.push('\n');
    }
    s
}

/// The inputs of one run, and the name sets queries draw from.
pub struct Inputs {
    /// Block, hot tier (`||name^`).
    pub hot: Feed,
    /// Block, cold tier (bare names read as subdomains, `plain`).
    pub cold: Feed,
    /// Allow (`@@||name^`): exceptions on hot-block names.
    pub allow: Feed,
    /// Hot names no exception covers: blocked from the hot tier.
    pub hot_blocked: Vec<String>,
    /// Cold names no hot rule or exception covers: blocked only after a cold read.
    pub cold_blocked: Vec<String>,
    /// Names queries repeat (cache hits after the first); nothing covers them.
    pub popular: Vec<String>,
    /// Names the churn phase adds to the hot feed, in order; they cover no popular name.
    pub churn_pool: Vec<String>,
    /// Hot names the churn phase removes, in order (the hot feed's last ones).
    pub churn_remove: Vec<String>,
    /// Every rule name, so a generated cache-miss name can be checked to stay unblocked.
    pub rule_names: HashSet<String>,
}

pub fn generate(seed: u64, hot: usize, cold: usize, allow: usize, popular: usize, churn: usize) -> Inputs {
    let mut r = Rng::stream(seed, "hot");
    let hot_names = distinct_names(&mut r, hot, &[], None);
    let hot_set: HashSet<String> = hot_names.iter().cloned().collect();
    // Exceptions on blocked names: every `step`-th hot name.
    let step = (hot / allow.max(1)).max(1);
    let allow_names: Vec<String> = hot_names.iter().step_by(step).take(allow).cloned().collect();
    let allow_set: HashSet<String> = allow_names.iter().cloned().collect();
    let mut r = Rng::stream(seed, "cold");
    let cold_names = distinct_names(&mut r, cold, &[&hot_set], None);
    let cold_set: HashSet<String> = cold_names.iter().cloned().collect();
    let mut r = Rng::stream(seed, "popular");
    let popular: Vec<String> = distinct_names(&mut r, popular, &[&hot_set, &cold_set], None)
        .into_iter()
        .map(|n| format!("www.{n}"))
        // `www.<n>` itself may be a rule even though `<n>` isn't covered.
        .filter(|p| !hot_set.contains(p) && !cold_set.contains(p))
        .collect();
    let shadow: HashSet<String> = popular
        .iter()
        .flat_map(|p| suffixes(p).map(str::to_string).collect::<Vec<_>>())
        .collect();
    let mut r = Rng::stream(seed, "churn");
    let churn_pool = distinct_names(&mut r, churn, &[&hot_set, &cold_set], Some(&shadow));
    // The churn phase removes the hot feed's last names; queries never ask for them.
    let churn_remove: Vec<String> = hot_names[hot_names.len().saturating_sub(churn)..].to_vec();
    let removable: HashSet<&String> = churn_remove.iter().collect();
    let hot_blocked = hot_names
        .iter()
        .filter(|n| !covered(n, &allow_set) && !removable.contains(n))
        .cloned()
        .collect();
    let cold_blocked = cold_names
        .iter()
        .filter(|n| !covered(n, &allow_set))
        .cloned()
        .collect();
    let mut rule_names = hot_set;
    rule_names.extend(cold_set);
    rule_names.extend(churn_pool.iter().cloned());
    Inputs {
        hot: Feed {
            id: "bench-hot",
            format: "adblock",
            allow: false,
            names: hot_names,
        },
        cold: Feed {
            id: "bench-cold",
            format: "plain",
            allow: false,
            names: cold_names,
        },
        allow: Feed {
            id: "bench-allow",
            format: "adblock",
            allow: true,
            names: allow_names,
        },
        hot_blocked,
        cold_blocked,
        popular,
        churn_pool,
        churn_remove,
        rule_names,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_seed_names_the_same_bytes() {
        let a = generate(7, 500, 300, 20, 50, 40);
        let b = generate(7, 500, 300, 20, 50, 40);
        assert_eq!(a.hot.render(), b.hot.render());
        assert_eq!(a.cold.render(), b.cold.render());
        assert_eq!(a.allow.render(), b.allow.render());
        let c = generate(8, 500, 300, 20, 50, 40);
        assert_ne!(a.hot.render(), c.hot.render());
    }

    #[test]
    fn query_sets_get_the_outcome_they_are_drawn_for() {
        let i = generate(1, 4000, 2000, 50, 300, 400);
        let hot: HashSet<String> = i.hot.names.iter().cloned().collect();
        let cold: HashSet<String> = i.cold.names.iter().cloned().collect();
        let churn: HashSet<String> = i.churn_pool.iter().cloned().collect();
        let allow: HashSet<String> = i.allow.names.iter().cloned().collect();
        assert!(
            i.cold_blocked.iter().all(|n| !covered(n, &hot)),
            "cold names need a cold read"
        );
        assert!(i.hot_blocked.iter().all(|n| !covered(n, &allow)));
        assert!(i.allow.names.iter().all(|n| hot.contains(n)));
        for p in &i.popular {
            assert!(
                !covered(p, &hot) && !covered(p, &cold) && !covered(p, &churn),
                "{p}"
            );
        }
        assert_eq!(i.allow.names.len(), 50);
    }
}
