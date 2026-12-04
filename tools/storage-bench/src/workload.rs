//! The workloads: the pinned HaGeZi lists, and a deterministic generator of many feeds of very
//! different sizes with overlapping names, mixed syntaxes and successive revisions.

use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::model::{BundleSpec, FeedFormat, FeedSpec};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WFeed {
    #[serde(flatten)]
    pub spec: FeedSpec,
    /// The source of each revision (relative to the workload directory); `None` where the feed
    /// did not change (no run happens).
    pub revs: Vec<Option<String>>,
    /// Lines of revision 0 (for the record).
    pub lines: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Workload {
    pub name: String,
    pub description: String,
    pub feeds: Vec<WFeed>,
    pub bundles: Vec<BundleSpec>,
    /// What each revision after the first is (`small edit`, `10 % churn in every fifth feed`, …).
    pub revisions: Vec<String>,
    pub source_bytes: u64,
}

impl Workload {
    pub fn load(dir: &Path) -> Result<Workload> {
        let p = dir.join("workload.json");
        Ok(serde_json::from_slice(
            &std::fs::read(&p).with_context(|| format!("read {}", p.display()))?,
        )?)
    }

    pub fn save(&self, dir: &Path) -> Result<()> {
        std::fs::write(dir.join("workload.json"), serde_json::to_vec_pretty(self)?)?;
        Ok(())
    }
}

// --- deterministic pseudo-randomness -------------------------------------------------------------

fn mix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn h(seed: u64, a: u64, b: u64, c: u64) -> u64 {
    mix(mix(mix(seed ^ a.wrapping_mul(0x0010_0000_01b3)) ^ b.wrapping_mul(0xff51_afd7_ed55_8ccd)) ^ c)
}

/// A uniform value in [0, 1).
fn unit(x: u64) -> f64 {
    (x >> 11) as f64 / (1u64 << 53) as f64
}

const TLDS: [&str; 24] = [
    "com", "net", "org", "info", "xyz", "top", "ru", "de", "cn", "io", "co.uk", "com.br", "online", "site",
    "shop", "club", "biz", "fr", "pl", "in", "app", "dev", "cc", "me",
];
const WORDS: [&str; 40] = [
    "track", "ads", "cdn", "click", "metric", "pixel", "stat", "promo", "login", "secure", "update", "mail",
    "cloud", "data", "api", "img", "media", "push", "beacon", "tag", "sync", "event", "log", "serve",
    "content", "static", "portal", "bank", "pay", "wallet", "crypto", "game", "video", "news", "shop",
    "free", "win", "bonus", "app", "edge",
];
const SUBS: [&str; 12] = [
    "www", "cdn", "api", "m", "static", "img", "ads", "track", "mail", "app", "login", "s3",
];

/// The registrable name number `idx` of the universe.
fn base_name(seed: u64, idx: u64) -> String {
    let x = h(seed, idx, 1, 0);
    let w1 = WORDS[(x % 40) as usize];
    let w2 = WORDS[((x >> 8) % 40) as usize];
    let tld = TLDS[((x >> 16) % 24) as usize];
    let n = (x >> 24) % 100_000;
    match (x >> 44) % 4 {
        0 => format!("{w1}{n}.{tld}"),
        1 => format!("{w1}-{w2}{}.{tld}", n % 1000),
        2 => format!("{w1}{w2}{n:x}.{tld}"),
        _ => format!("{}{n}{w2}.{tld}", &w1[..1]),
    }
}

/// What a slot of a feed lists at a generation: a name, and how it is written.
fn slot_line(
    seed: u64,
    feed: usize,
    slot: u64,
    generation: u64,
    format: &FeedFormat,
    shared: u64,
    ip_feed: bool,
) -> String {
    let x = h(seed, feed as u64, slot, generation);
    if ip_feed {
        let a = (x >> 8) % 223 + 1;
        let b = (x >> 16) % 256;
        let c = (x >> 24) % 256;
        let d = (x >> 32) % 256;
        return match x % 10 {
            0..=5 => format!("{a}.{b}.{c}.{d}"),
            6..=7 => format!("{a}.{b}.{c}.0/24"),
            8 => format!("{a}.{b}.0.0/16"),
            _ => format!("2001:db8:{:x}:{:x}::/64", (x >> 40) % 65_536, (x >> 20) % 65_536),
        };
    }
    // Half of every feed comes from a shared universe, skewed so popular names are in many
    // feeds; the rest is the feed's own.
    let pick = unit(h(seed, feed as u64, slot, generation ^ 0x55));
    let idx = if pick < 0.5 {
        let r = unit(h(seed, feed as u64, slot, generation ^ 0x77));
        (r * r * shared as f64) as u64
    } else {
        (1u64 << 40) + ((feed as u64) << 28) + slot + (generation << 24)
    };
    let mut name = base_name(seed, idx);
    // Some entries are hosts under a registrable name (subsumed where the parent is listed).
    let sub = (x >> 12) % 100;
    if sub < 18 {
        name = format!("{}.{name}", SUBS[((x >> 20) % 12) as usize]);
        if sub < 4 {
            name = format!("{}{}.{name}", SUBS[((x >> 28) % 12) as usize], (x >> 36) % 50);
        }
    }
    let style = (x >> 48) % 1000;
    match format {
        FeedFormat::Adblock => match style {
            0..=939 => format!("||{name}^"),
            940..=954 => format!("@@||{name}^"),
            955..=969 => format!("||{name}^$important"),
            970..=976 => format!("||{name}^$dnstype=AAAA"),
            977..=982 => format!("||{name}^$dnsrewrite=NXDOMAIN"),
            983..=986 => format!("||{name}^$client=192.168.{}.0/24", (x >> 4) % 250),
            987..=989 => format!("||ad*.{name}^"),
            990..=991 => format!("/^ad[0-9]+\\.{}\\./", name.split('.').next().unwrap_or("x")),
            992..=996 => format!("{name}##.ad-banner"),
            997..=998 => format!("||{name}^$badfilter"),
            _ => format!("||{}^", name.to_ascii_uppercase()),
        },
        FeedFormat::Hosts => match style {
            0..=899 => format!("0.0.0.0 {name}"),
            900..=989 => format!("127.0.0.1 {name}"),
            990..=994 => format!("0.0.0.0  {name}  # listed"),
            _ => format!(":: {name}"),
        },
        FeedFormat::Plain => match style {
            0..=989 => name,
            990..=994 => format!("{name} # note"),
            _ => format!(
                "{}.{}.{}.{}",
                (x >> 8) % 223 + 1,
                (x >> 16) % 256,
                (x >> 24) % 256,
                (x >> 32) % 256
            ),
        },
    }
}

/// The share of a feed's slots a revision replaces.
fn churn(rev: usize, feed: usize) -> f64 {
    match rev {
        1 => 0.005,
        2 => {
            if feed % 5 == 4 {
                0.10
            } else {
                0.0
            }
        }
        3 if feed.is_multiple_of(2) => 0.002,
        _ => 0.0,
    }
}

pub const GEN_REVISIONS: [&str; 3] = [
    "small edit: 0.5 % of every feed replaced",
    "large churn: 10 % of every fifth feed replaced, the others unchanged",
    "small edit: 0.2 % of every second feed replaced",
];

/// The largest feed of the matrix's workloads.
pub const LARGEST: u64 = 2_000_000;

/// Entries of feed `i` of `n`: 1 000 for the smallest to `largest` for the largest, most feeds
/// small (`1000 × (largest / 1000)^(u⁴)`, `u = i / (n − 1)`).
pub fn feed_size(i: usize, n: usize, largest: u64) -> u64 {
    let u = if n <= 1 { 1.0 } else { i as f64 / (n - 1) as f64 };
    (1000.0 * (largest as f64 / 1000.0).powf(u.powi(4))).round() as u64
}

/// Writes the workload under `out`: every feed's revisions and `workload.json`. `largest` is the
/// largest feed's entries ([`LARGEST`] in the matrix; more for the one-large-feed experiment).
pub fn generate(out: &Path, feeds: usize, seed: u64, largest: u64) -> Result<Workload> {
    if feeds < 4 {
        bail!("at least four feeds");
    }
    if largest < 1000 {
        bail!("the largest feed has at least 1000 entries");
    }
    std::fs::create_dir_all(out)?;
    let feed_size = |i: usize, n: usize| feed_size(i, n, largest);
    let total: u64 = (0..feeds).map(|i| feed_size(i, feeds)).sum();
    let shared = total / 3;
    let mut wfeeds = Vec::new();
    let mut source_bytes = 0u64;
    for i in 0..feeds {
        let size = feed_size(i, feeds);
        // Formats rotate; every seventh small or middling feed is an IP list.
        let ip_feed = i % 7 == 3 && size < 200_000;
        let format = if ip_feed {
            FeedFormat::Plain
        } else {
            match i % 4 {
                0 | 2 => FeedFormat::Adblock,
                1 => FeedFormat::Hosts,
                _ => FeedFormat::Plain,
            }
        };
        let id = format!("f{i:03}");
        let mut generations = vec![0u8; size as usize];
        let mut revs = Vec::new();
        for rev in 0..=GEN_REVISIONS.len() {
            let rate = churn(rev, i);
            if rev > 0 {
                if rate == 0.0 {
                    revs.push(None);
                    continue;
                }
                for (slot, g) in generations.iter_mut().enumerate() {
                    if unit(h(seed, i as u64, slot as u64, 1000 + rev as u64)) < rate {
                        *g += 1;
                    }
                }
            }
            let file = format!("{id}-r{rev}.txt");
            let mut w = BufWriter::with_capacity(1 << 20, std::fs::File::create(out.join(&file))?);
            match format {
                FeedFormat::Adblock => writeln!(
                    w,
                    "[Adblock Plus]\n! Title: generated feed {id}\n! Revision: {rev}\n! Entries: {size}"
                )?,
                FeedFormat::Hosts => {
                    writeln!(w, "# generated feed {id}\n# revision {rev}\n127.0.0.1 localhost")?
                }
                FeedFormat::Plain => writeln!(w, "# generated feed {id}\n# revision {rev}")?,
            }
            for (slot, g) in generations.iter().enumerate() {
                let line = slot_line(seed, i, slot as u64, u64::from(*g), &format, shared, ip_feed);
                w.write_all(line.as_bytes())?;
                w.write_all(b"\n")?;
            }
            w.flush()?;
            if rev == 0 {
                source_bytes += std::fs::metadata(out.join(&file))?.len();
            }
            revs.push(Some(file));
        }
        wfeeds.push(WFeed {
            spec: FeedSpec {
                id,
                format,
                aggregate: i % 10 == 7,
            },
            revs,
            lines: size,
        });
    }
    let ids: Vec<String> = wfeeds.iter().map(|f| f.spec.id.clone()).collect();
    let bundle = |id: &str, feeds: Vec<String>| BundleSpec {
        id: id.to_string(),
        feeds,
        max_shard_keys: 1_000_000,
    };
    let bundles = vec![
        bundle("all", ids.clone()),
        bundle("core", ids.iter().step_by(2).cloned().collect()),
        bundle("big", ids.iter().rev().take(3).cloned().collect()),
        bundle("small", ids.iter().take(feeds * 6 / 10).cloned().collect()),
    ];
    let (name, span) = if largest == LARGEST {
        (format!("scale-{feeds}"), "1 000 to 2 000 000".to_string())
    } else {
        (
            format!("scale-{feeds}-largest-{largest}"),
            format!("1 000 to {largest}"),
        )
    };
    let w = Workload {
        name,
        description: format!(
            "{feeds} generated feeds, {total} lines in revision 0 ({span} per feed), adblock, hosts and \
             plain syntaxes, IP lists, one aggregate-mode feed in ten, four bundles over overlapping subsets"
        ),
        feeds: wfeeds,
        bundles,
        revisions: GEN_REVISIONS.iter().map(|s| s.to_string()).collect(),
        source_bytes,
    };
    w.save(out)?;
    Ok(w)
}

/// The HaGeZi workload from the cache `fetch-hagezi.sh` filled: the two pinned revisions of
/// `tif` and `ultimate`, and a third revision derived from the second by a small edit (500 lines
/// removed and 500 added per list) for the incremental cost of a small change.
pub fn hagezi(cache: &Path, out: &Path) -> Result<Workload> {
    const OLD: &str = "ab2e0f4933f66031db77ca88ff9b4b622ff518b0";
    const NEW: &str = "fa79f66d98f842d2d688d8b24ed1914299915068";
    std::fs::create_dir_all(out)?;
    let mut feeds = Vec::new();
    let mut source_bytes = 0u64;
    for list in ["ultimate", "tif"] {
        let old = cache.join("hagezi").join(OLD).join(format!("{list}.txt"));
        let new = cache.join("hagezi").join(NEW).join(format!("{list}.txt"));
        if !old.exists() || !new.exists() {
            bail!("{} is missing: run fetch-hagezi.sh first", old.display());
        }
        let r0 = format!("{list}-r0.txt");
        let r1 = format!("{list}-r1.txt");
        let r2 = format!("{list}-r2.txt");
        std::fs::copy(&old, out.join(&r0))?;
        std::fs::copy(&new, out.join(&r1))?;
        // The small edit: every (lines / 500)-th rule line goes, 500 new names are appended.
        let total = BufReader::new(std::fs::File::open(&new)?).lines().count() as u64;
        let step = (total / 500).max(1);
        let mut w = BufWriter::new(std::fs::File::create(out.join(&r2))?);
        let mut lines = 0u64;
        for (i, line) in BufReader::new(std::fs::File::open(&new)?).lines().enumerate() {
            let line = line?;
            if line.starts_with("||") && (i as u64) % step == step / 2 {
                continue;
            }
            writeln!(w, "{line}")?;
            lines += 1;
        }
        for k in 0..500u64 {
            writeln!(
                w,
                "||small-edit-{k}.{}^",
                base_name(0x4861, k + if list == "tif" { 10_000 } else { 0 })
            )?;
            lines += 1;
        }
        w.flush()?;
        let _ = lines;
        source_bytes += std::fs::metadata(&old)?.len();
        feeds.push(WFeed {
            spec: FeedSpec {
                id: list.to_string(),
                format: FeedFormat::Adblock,
                aggregate: false,
            },
            revs: vec![Some(r0), Some(r1), Some(r2)],
            lines: BufReader::new(std::fs::File::open(&old)?).lines().count() as u64,
        });
    }
    let w = Workload {
        name: "hagezi".to_string(),
        description: format!(
            "HaGeZi ultimate.txt and tif.txt (adblock syntax) at {OLD} then {NEW}, one bundle of both, 1 000 000 keys \
             per shard"
        ),
        feeds,
        bundles: vec![BundleSpec {
            id: "hagezi".to_string(),
            feeds: vec!["ultimate".to_string(), "tif".to_string()],
            max_shard_keys: 1_000_000,
        }],
        revisions: vec![
            format!("the upstream change {OLD} → {NEW}"),
            "small edit: 500 lines removed and 500 added in each list".to_string(),
        ],
        source_bytes,
    };
    w.save(out)?;
    Ok(w)
}

pub fn rev_path(dir: &Path, f: &WFeed, rev: usize) -> Option<PathBuf> {
    f.revs.get(rev).and_then(|r| r.as_ref()).map(|r| dir.join(r))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_span_the_range() {
        assert_eq!(feed_size(0, 150, LARGEST), 1000);
        assert_eq!(feed_size(149, 150, LARGEST), 2_000_000);
        let total: u64 = (0..150).map(|i| feed_size(i, 150, LARGEST)).sum();
        assert!((10_000_000..15_000_000).contains(&total), "{total}");
        assert_eq!(feed_size(4, 5, 10_000_000), 10_000_000);
        assert_eq!(feed_size(0, 5, 10_000_000), 1000);
    }

    #[test]
    fn generation_is_deterministic() {
        let a = slot_line(7, 3, 99, 0, &FeedFormat::Adblock, 1000, false);
        let b = slot_line(7, 3, 99, 0, &FeedFormat::Adblock, 1000, false);
        assert_eq!(a, b);
        assert_ne!(a, slot_line(7, 3, 99, 1, &FeedFormat::Adblock, 1000, false));
    }
}
