//! AdGuard parity on the top lists: at least 99.99 % agreement with urlfilter on the real AdGuard DNS
//! filter, EasyList, HaGeZi Pro and TIF and FireHOL level 1, fetched by
//! `tools/urlfilter-oracle/fetch-top-lists.sh` as one snapshot into a cache directory
//! (`PICKET_TOP_LISTS_DIR`, default `~/.cache/picket/top-lists`, whose `current` link names the
//! snapshot; or a snapshot directory itself), never committed. Snapshot directories are immutable, so
//! the link is resolved once. The snapshot's `MANIFEST.tsv` is checked before any list is read, and
//! each list's size and SHA-256 are checked on the exact bytes compared, so a result names the bytes it
//! was measured on (decision 0013). Each list is one bundle, read as an `adblock` feed (FireHOL too:
//! this measures AdGuard parity of that reading; Picket's preset reads it as `plain`, whose indicators
//! aren't AdGuard rules), checked on names sampled from its own rules (each key, a subdomain of it, a
//! pattern's literal in a name), the corpus names, and answer addresses. Exclusions are
//! urlfilter_parity.rs's.
//!
//! Runs when `PICKET_URLFILTER_ORACLE` is set and there is a snapshot; skipped otherwise, and says so.
//! A live run (`PICKET_PARITY_LIVE=1`, `crates/picket-rules/PARITY.md` §8) fails instead. A damaged or
//! incomplete snapshot always fails.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::disallowed_methods,
    reason = "integration test code: a failed unwrap or expect is the test's report, and it may cast freely"
)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use common::{
    Case, Explained, Group, Query, Target, block_matcher, decision, evaluate, normalise_oracle, parse_rules,
    run_oracle,
};
use picket_rules::Kind;
use picket_rules::classify::{Item, Line, classify_adblock_line};

const LISTS: &[&str] = &[
    "adguard-dns.txt",
    "easylist.txt",
    "hagezi-pro.txt",
    "hagezi-tif.txt",
    "firehol-level1.netset",
];

const MANIFEST_NAME: &str = "MANIFEST.tsv";

/// Names sampled per list, at most.
const SAMPLE: usize = 6_000;

fn cache_root() -> PathBuf {
    std::env::var_os("PICKET_TOP_LISTS_DIR").map_or_else(
        || {
            std::env::var_os("XDG_CACHE_HOME")
                .map(PathBuf::from)
                .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
                .unwrap_or_else(|| PathBuf::from("."))
                .join("picket")
                .join("top-lists")
        },
        PathBuf::from,
    )
}

/// The snapshot directory: what `<root>/current` names, else `root` itself (a snapshot directory).
/// `None` when `root` holds neither. Links are resolved here, once, so a later fetch can't change what
/// a run reads.
fn snapshot_dir(root: &Path) -> Result<Option<PathBuf>, String> {
    let current = root.join("current");
    let dir = if std::fs::symlink_metadata(&current).is_ok() {
        current
    } else if root.join(MANIFEST_NAME).exists() {
        root.to_path_buf()
    } else {
        return Ok(None);
    };
    std::fs::canonicalize(&dir)
        .map(Some)
        .map_err(|e| format!("{}: {e}", dir.display()))
}

/// A snapshot's `MANIFEST.tsv`: its id, and each list's size and SHA-256 as written there.
#[derive(Debug)]
struct Manifest {
    id: String,
    lists: BTreeMap<String, (String, String)>,
}

/// Parses a `MANIFEST.tsv` (written by fetch-top-lists.sh, whose `verify` checks the rest of it):
/// every list of [`LISTS`] exactly once and nothing else, and the id of those rows in the header.
fn parse_manifest(text: &str) -> Result<Manifest, String> {
    let mut lists = BTreeMap::new();
    let mut id_input = String::new();
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let &[name, bytes, sum, _url, _rev] = line.split('\t').collect::<Vec<_>>().as_slice() else {
            return Err(format!("bad {MANIFEST_NAME} line {line:?}"));
        };
        if !LISTS.contains(&name) {
            return Err(format!("unexpected list in {MANIFEST_NAME}: {name:?}"));
        }
        if lists
            .insert(name.to_string(), (bytes.to_string(), sum.to_string()))
            .is_some()
        {
            return Err(format!("{name} is in {MANIFEST_NAME} twice"));
        }
        writeln!(id_input, "{sum}  {name}").unwrap();
    }
    if let Some(list) = LISTS.iter().find(|l| !lists.contains_key(**l)) {
        return Err(format!("{list} isn't in {MANIFEST_NAME}"));
    }
    let id = common::sha256_hex(id_input.as_bytes())[..16].to_string();
    if text.lines().next() != Some(format!("# picket top-lists snapshot {id}").as_str()) {
        return Err(format!("{MANIFEST_NAME}'s id isn't {id}, the id of its entries"));
    }
    Ok(Manifest { id, lists })
}

fn read_manifest(dir: &Path) -> Result<Manifest, String> {
    let path = dir.join(MANIFEST_NAME);
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    parse_manifest(&text)
}

/// Reads a list once and returns it only when those bytes are the ones the manifest records.
fn read_list(dir: &Path, manifest: &Manifest, list: &str) -> Result<String, String> {
    let path = dir.join(list);
    let data = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let (bytes, sum) = &manifest.lists[list];
    if data.len().to_string() != *bytes || common::sha256_hex(&data) != *sum {
        return Err(format!(
            "{} isn't the file {MANIFEST_NAME} records (run fetch-top-lists.sh verify)",
            path.display()
        ));
    }
    String::from_utf8(data).map_err(|e| format!("{}: {e}", path.display()))
}

fn dotted(n: &str) -> Vec<Vec<u8>> {
    n.split('.').map(|l| l.as_bytes().to_vec()).collect()
}

/// Names a list's own rules reach: each sampled key, a name below it, and a name around a
/// pattern's literal; plus the corpus names.
fn names_for(lines: &[String]) -> Vec<Vec<Vec<u8>>> {
    let rules = parse_rules(lines);
    let mut set: BTreeSet<String> = BTreeSet::new();
    let keyed: Vec<_> = rules.iter().filter_map(|r| r.name()).collect();
    let step = (keyed.len() / (SAMPLE / 2)).max(1);
    for n in keyed.iter().step_by(step) {
        set.insert(n.as_str().to_string());
        set.insert(format!("x.{}", n.as_str()));
    }
    let patterns: Vec<_> = rules
        .iter()
        .filter(|r| r.kind.is_pattern())
        .filter_map(|r| r.pattern_spec()?.shortcut)
        .collect();
    let step = (patterns.len() / 1_000).max(1);
    for s in patterns.iter().step_by(step) {
        let lit: String = s
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .collect();
        let lit = lit.trim_matches('.');
        if !lit.is_empty() && !lit.contains("..") && lit.len() < 200 {
            set.insert(format!("{lit}.example.com"));
            set.insert(format!("a.{lit}"));
        }
    }
    set.extend(common::ORDINARY_NAMES.iter().map(|n| n.to_string()));
    let mut out: Vec<Vec<Vec<u8>>> = set.iter().map(|n| dotted(n)).collect();
    out.extend(common::unusual_names());
    out
}

/// Addresses: the corpus's, plus each sampled IP or range start of the list.
fn ips_for(list: &str) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = common::IP_CHECKS.iter().map(|s| s.parse().unwrap()).collect();
    let found: Vec<IpAddr> = list
        .lines()
        .filter_map(|l| {
            let t = l.trim().trim_start_matches("||").trim_end_matches('^');
            let t = t.split('/').next()?;
            t.parse::<IpAddr>().ok()
        })
        .collect();
    let step = (found.len() / 2_000).max(1);
    out.extend(found.iter().step_by(step).copied());
    out
}

/// A line both sides read as an AdGuard rule. Picket reads an address by itself as that address, not
/// as text to find (PARITY.md), so it is compared written as a rule; a bare CIDR block has none, and
/// neither has a hostname with stars by itself.
fn adguard_line(line: &str) -> Option<String> {
    let bare = line.trim();
    if let Line::Items(items) = classify_adblock_line(bare, false)
        && let [Item::Rule(rule)] = &items[..]
        && matches!(rule.kind, Kind::Name | Kind::Regex)
        && !rule.spec.extension
        && rule.spec.pattern.as_ref().is_some_and(|p| !p.ends_with('^'))
        && !bare.contains(['|', ':'])
    {
        return None;
    }
    if bare.parse::<IpAddr>().is_ok() {
        return Some(format!("|{bare}^"));
    }
    let block = bare
        .split_once('/')
        .is_some_and(|(a, len)| a.parse::<IpAddr>().is_ok() && len.parse::<u8>().is_ok());
    (!block).then(|| line.to_string())
}

fn queries(names: &[Vec<Vec<u8>>], ips: &[IpAddr]) -> Vec<Query> {
    let mut out = Vec::new();
    for n in names {
        out.push(Query {
            target: Target::Name(n.clone()),
            qtype: 1,
            client_ip: None,
            client_name: None,
            tags: vec![],
        });
        out.push(Query {
            target: Target::Name(n.clone()),
            qtype: 28,
            client_ip: Some("192.168.1.5".parse().unwrap()),
            client_name: Some("kid".into()),
            tags: vec!["device_phone".into()],
        });
    }
    for ip in ips {
        out.push(Query {
            target: Target::Ip(*ip),
            qtype: if ip.is_ipv4() { 1 } else { 28 },
            client_ip: None,
            client_name: None,
            tags: vec![],
        });
    }
    out
}

fn write_report(report: &str) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort test report file write"
    )]
    let _ = std::fs::write(
        Path::new(env!("CARGO_TARGET_TMPDIR")).join("top-lists-report.txt"),
        report,
    );
}

#[test]
fn top_lists_differential() {
    let Some(bin) = common::oracle_bin("top_lists_differential") else {
        return;
    };
    let root = cache_root();
    let Some(dir) = snapshot_dir(&root).unwrap_or_else(|e| panic!("{e}")) else {
        let missing = format!(
            "no top-list snapshot in {} (run tools/urlfilter-oracle/fetch-top-lists.sh)",
            root.display()
        );
        assert!(!common::live(), "PICKET_PARITY_LIVE=1: {missing}");
        let report = format!("NO LIVE COMPARISON: {missing}");
        eprintln!("{report}");
        write_report(&report);
        return;
    };
    let manifest = read_manifest(&dir).unwrap_or_else(|e| panic!("{e}"));
    let mut report = format!("top-lists snapshot {} ({})\n", manifest.id, dir.display());
    let mut failures = Vec::new();
    for list in LISTS {
        let text = read_list(&dir, &manifest, list).unwrap_or_else(|e| panic!("{e}"));
        let ips = ips_for(&text);
        let lines: Vec<String> = text.lines().filter_map(adguard_line).collect();
        drop(text);
        let names = names_for(&lines);
        let case = Case {
            id: format!("top-{list}"),
            group: Group::Main,
            rules: lines.clone(),
            queries: queries(&names, &ips),
        };
        let cases = vec![case];
        let oracle = run_oracle(&bin, &cases);
        let case = &cases[0];
        let m = block_matcher(parse_rules(&case.rules));
        let alt = common::Alternatives::new(&case.rules);
        let mut tally: BTreeMap<&str, u64> = BTreeMap::new();
        let mut examples: Vec<String> = Vec::new();
        for (qi, q) in case.queries.iter().enumerate() {
            let ours = decision(&evaluate(&m, q).outcome);
            let theirs = normalise_oracle(&oracle[0][qi]);
            let class = if ours == theirs {
                if theirs == "none" {
                    "agree (none)"
                } else {
                    "agree (decided)"
                }
            } else {
                match alt.explain(q, &theirs) {
                    Explained::Extension => "excluded: protocol/port extension",
                    Explained::UnusualBytes => "excluded: unusual bytes",
                    Explained::PathNames => "owner decision: rules no ordinary name matches",
                    Explained::Reading => "owner decision: text read as another rule",
                    Explained::No => {
                        examples.push(format!(
                            "{} qtype={}: picket={ours} adguard={theirs}",
                            q.host_text(),
                            q.qtype
                        ));
                        "disagree"
                    }
                }
            };
            *tally.entry(class).or_default() += 1;
        }
        let agree = tally.get("agree (none)").copied().unwrap_or(0)
            + tally.get("agree (decided)").copied().unwrap_or(0);
        let total = agree + tally.get("disagree").copied().unwrap_or(0);
        let pct = agree as f64 * 100.0 / total.max(1) as f64;
        writeln!(
            report,
            "[{list}] {} rules, {} queries: {agree}/{total} agree ({pct:.4} %); {tally:?}",
            lines.len(),
            case.queries.len()
        )
        .unwrap();
        for e in examples.iter().take(20) {
            writeln!(report, "    {e}").unwrap();
        }
        if pct < 99.99 {
            failures.push(format!("{list}: {pct:.4} %"));
        }
    }
    eprintln!("{report}");
    write_report(&report);
    assert!(failures.is_empty(), "below 99.99 %: {failures:?}\n{report}");
}

/// Runs fetch-top-lists.sh against stub `curl` and `git` commands: no network.
#[cfg(target_os = "linux")]
mod snapshots {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::{Command, Output};

    /// Each list's file name upstream, in [`LISTS`] order.
    const UPSTREAM: &[&str] = &[
        "filter.txt",
        "easylist.txt",
        "pro.txt",
        "tif.txt",
        "firehol_level1.netset",
    ];

    /// Serves `$STUB/upstream/<base name of the URL>` and logs the URL. Like curl, it leaves a partial
    /// output behind when a transfer fails (here: the file is missing).
    const CURL: &str = r#"#!/bin/sh
[ "$1" = -q ] || { echo "curl would read a curlrc" >&2; exit 2; }
while [ "$1" != -o ]; do shift; done
echo "$3" >> "$STUB/urls"
echo partial > "$2"
cat "$STUB/upstream/${3##*/}" > "$2.whole" && mv "$2.whole" "$2" || { rm "$2.whole"; exit 18; }
"#;

    const GIT: &str = "#!/bin/sh\nprintf '%040d\\t%s\\n' 7 \"$3\"\n";

    /// A cache directory, the stub commands and the stub upstream files, removed on drop.
    struct Rig(PathBuf);

    impl Drop for Rig {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }

    impl Rig {
        fn new(label: &str) -> Self {
            let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
                .join(format!("top-lists-{label}-{}", std::process::id()));
            for sub in ["bin", "upstream"] {
                std::fs::create_dir_all(dir.join(sub)).unwrap();
            }
            for (name, body) in [("curl", CURL), ("git", GIT)] {
                let path = dir.join("bin").join(name);
                std::fs::write(&path, body).unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            let rig = Self(dir);
            rig.set_upstream("v1");
            rig
        }

        /// Gives every list new upstream bytes.
        fn set_upstream(&self, tag: &str) {
            for name in UPSTREAM {
                let text = format!("! Version: {tag}\n||{tag}.example^\n");
                std::fs::write(self.0.join("upstream").join(name), text).unwrap();
            }
        }

        fn cache(&self) -> PathBuf {
            self.0.join("cache")
        }

        fn run(&self, args: &[&str]) -> Output {
            let script =
                Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/urlfilter-oracle/fetch-top-lists.sh");
            let path = format!(
                "{}:{}",
                self.0.join("bin").display(),
                std::env::var("PATH").unwrap()
            );
            Command::new("sh")
                .arg(script)
                .args(args)
                .env("PATH", path)
                .env("STUB", &self.0)
                .env("PICKET_TOP_LISTS_DIR", self.cache())
                .output()
                .unwrap()
        }

        fn ok(&self, args: &[&str]) -> String {
            let out = self.run(args);
            assert!(
                out.status.success(),
                "{args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8(out.stdout).unwrap()
        }

        /// Runs a command that must fail and returns what it reported.
        fn fails(&self, args: &[&str]) -> String {
            let out = self.run(args);
            assert!(!out.status.success(), "{args:?} succeeded");
            String::from_utf8([out.stdout, out.stderr].concat()).unwrap()
        }

        /// The current snapshot's directory, resolved as the differential test does.
        fn current(&self) -> PathBuf {
            snapshot_dir(&self.cache()).unwrap().unwrap()
        }

        /// What the cache holds besides `snapshots` and `current`, and how many snapshots.
        fn leftovers(&self) -> (Vec<String>, usize) {
            let names = |dir: PathBuf| -> Vec<String> {
                std::fs::read_dir(dir)
                    .unwrap()
                    .map(|e| e.unwrap().file_name().into_string().unwrap())
                    .collect()
            };
            let mut other = names(self.cache());
            other.retain(|n| n != "snapshots" && n != "current");
            (other, names(self.cache().join("snapshots")).len())
        }
    }

    /// The manifest's rows under the header their id needs.
    fn with_id(rows: &str) -> String {
        let id_input: String = rows
            .lines()
            .map(|row| {
                let f: Vec<&str> = row.split('\t').collect();
                format!("{}  {}\n", f[2], f[0])
            })
            .collect();
        let id = &common::sha256_hex(id_input.as_bytes())[..16];
        format!("# picket top-lists snapshot {id}\n{rows}")
    }

    fn rows(manifest: &str) -> String {
        manifest
            .lines()
            .filter(|l| !l.starts_with('#'))
            .fold(String::new(), |rows, l| rows + l + "\n")
    }

    #[test]
    fn a_fetch_publishes_a_verified_snapshot_and_changes_no_other() {
        let rig = Rig::new("fetch");
        assert_eq!(snapshot_dir(&rig.cache()).unwrap(), None);
        rig.ok(&[]);
        let first = rig.current();
        let manifest = read_manifest(&first).unwrap();
        assert_eq!(first.file_name().unwrap().to_str(), Some(manifest.id.as_str()));
        for list in LISTS {
            assert_eq!(
                read_list(&first, &manifest, list).unwrap(),
                "! Version: v1\n||v1.example^\n"
            );
        }
        let text = std::fs::read_to_string(first.join(MANIFEST_NAME)).unwrap();
        let commit = format!("{:040}", 7);
        assert!(text.contains(&format!(
            "\thttps://gitlab.com/hagezi/mirror/-/raw/{commit}/dns-blocklists/adblock/pro.txt\tgit {commit}\n"
        )));
        assert!(text.contains(&format!(
            "\thttps://raw.githubusercontent.com/firehol/blocklist-ipsets/{commit}/firehol_level1.netset\tgit {commit}\n"
        )));
        assert!(text.contains("\thttps://easylist.to/easylist/easylist.txt\tversion v1\n"));
        assert!(
            rig.ok(&["verify"])
                .contains(&format!("snapshot {} verified", manifest.id))
        );
        // The link itself, named as the snapshot, is resolved too.
        assert_eq!(
            snapshot_dir(&rig.cache().join("current")).unwrap(),
            Some(first.clone())
        );

        // The same bytes are the same snapshot, whose files (the fetch time too) stay as they were.
        rig.ok(&["fetch"]);
        assert_eq!(rig.current(), first);
        assert_eq!(std::fs::read_to_string(first.join(MANIFEST_NAME)).unwrap(), text);

        rig.set_upstream("v2");
        rig.ok(&["fetch"]);
        assert_ne!(rig.current(), first);
        rig.ok(&["verify", first.to_str().unwrap()]);
        assert_eq!(rig.leftovers(), (vec![], 2));
    }

    #[test]
    fn a_failed_fetch_leaves_the_previous_snapshot_current() {
        let rig = Rig::new("failed-fetch");
        rig.ok(&["fetch"]);
        let first = rig.current();
        rig.set_upstream("v2");
        std::fs::remove_file(rig.0.join("upstream/tif.txt")).unwrap();
        assert!(rig.fails(&["fetch"]).contains("could not fetch"));
        std::fs::write(rig.0.join("upstream/tif.txt"), "").unwrap();
        assert!(rig.fails(&["fetch"]).contains("hagezi-tif.txt is empty"));
        assert_eq!(rig.current(), first);
        rig.ok(&["verify"]);
        assert_eq!(rig.leftovers(), (vec![], 1));
    }

    #[test]
    fn a_damaged_snapshot_is_refused_and_never_repaired() {
        let rig = Rig::new("damaged");
        rig.ok(&["fetch"]);
        let dir = rig.current();
        let list = dir.join("easylist.txt");
        let manifest = read_manifest(&dir).unwrap();
        // The same length, so only the digest differs.
        std::fs::write(&list, "! Version: v1\n||v9.example^\n").unwrap();
        assert!(
            rig.fails(&["verify"])
                .contains("easylist.txt: differs from the manifest")
        );
        assert!(
            read_list(&dir, &manifest, "easylist.txt")
                .unwrap_err()
                .contains("isn't the file")
        );
        assert!(rig.fails(&["fetch"]).contains("exists but is damaged"));
        assert!(std::fs::read_to_string(&list).unwrap().contains("v9"));

        std::fs::remove_file(&list).unwrap();
        assert!(rig.fails(&["verify"]).contains("easylist.txt: missing"));
        read_list(&dir, &manifest, "easylist.txt").unwrap_err();

        // Deleting it is the way out; until then a dangling `current` is an error, not "no snapshot".
        std::fs::remove_dir_all(&dir).unwrap();
        snapshot_dir(&rig.cache()).unwrap_err();
        rig.ok(&["fetch"]);
        rig.ok(&["verify"]);
    }

    #[test]
    fn reproduce_publishes_only_the_bytes_the_manifest_names() {
        let rig = Rig::new("reproduce");
        rig.ok(&["fetch"]);
        let dir = rig.current();
        let text = std::fs::read_to_string(dir.join(MANIFEST_NAME)).unwrap();
        let input = rig.0.join("recorded.tsv");
        let reproduce = ["reproduce", input.to_str().unwrap()];
        std::fs::write(&input, &text).unwrap();
        std::fs::remove_dir_all(rig.cache()).unwrap();

        assert!(
            rig.ok(&reproduce)
                .contains("easylist.txt: same bytes (version v1)")
        );
        assert_eq!(rig.current(), dir);
        assert_eq!(std::fs::read_to_string(dir.join(MANIFEST_NAME)).unwrap(), text);
        std::fs::remove_dir_all(rig.cache()).unwrap();

        // The right digest with a wrong size is a wrong manifest.
        let size = std::fs::metadata(rig.0.join("upstream/filter.txt"))
            .unwrap()
            .len();
        let wrong_size = text.replacen(&format!("\t{size}\t"), &format!("\t{}\t", size + 1), 1);
        std::fs::write(&input, wrong_size).unwrap();
        assert!(
            rig.fails(&reproduce)
                .contains("adguard-dns.txt: differs from the manifest")
        );

        std::fs::write(&input, &text).unwrap();
        std::fs::write(rig.0.join("upstream/pro.txt"), "||moved.example^\n").unwrap();
        let report = rig.fails(&reproduce);
        assert!(
            report.contains("hagezi-pro.txt: upstream changed since the manifest"),
            "{report}"
        );
        assert_eq!(snapshot_dir(&rig.cache()).unwrap(), None);
        assert_eq!(rig.leftovers(), (vec![], 0));
    }

    #[test]
    fn a_bad_manifest_is_refused_before_any_list_is_read_or_fetched() {
        let rig = Rig::new("bad-manifest");
        rig.ok(&["fetch"]);
        let dir = rig.current();
        let good = rows(&std::fs::read_to_string(dir.join(MANIFEST_NAME)).unwrap());
        let first = good.lines().next().unwrap().to_string();
        let edit = |from: &str, to: &str| with_id(&good.replacen(from, to, 1));
        let manifest_file = dir.join(MANIFEST_NAME);
        let commands = [vec!["verify"], vec!["reproduce", manifest_file.to_str().unwrap()]];

        // Rows alone, without the final newline, are a whole manifest.
        std::fs::write(&manifest_file, with_id(&good).trim_end()).unwrap();
        for args in &commands {
            rig.ok(args);
        }
        read_manifest(&dir).unwrap();

        // (what is wrong, the manifest, whether the Rust reader, which uses only names, sizes and
        // digests, must refuse it too)
        let mut cases = vec![
            ("empty", String::new(), true),
            ("no rows", with_id(""), true),
            (
                "a list missing",
                with_id(&good.replacen(&format!("{first}\n"), "", 1)),
                true,
            ),
            ("a list twice", with_id(&format!("{good}{first}\n")), true),
            (
                "a path as a name",
                edit("adguard-dns.txt", "../adguard-dns.txt"),
                true,
            ),
            ("an unknown name", edit("adguard-dns.txt", "other.txt"), true),
            (
                "a column too many",
                with_id(&good.replacen(&first, &format!("{first}\tx"), 1)),
                true,
            ),
            (
                "another id",
                format!("# picket top-lists snapshot 0123456789abcdef\n{good}"),
                true,
            ),
            ("no id", good.clone(), true),
            (
                "a bad size",
                edit("adguard-dns.txt\t", "adguard-dns.txt\t0"),
                false,
            ),
            ("an http URL", edit("https://", "http://"), false),
            ("no revision", edit("\tversion v1", "\t"), false),
            (
                "a revision that isn't ASCII",
                edit("version v1", "version \u{e9}"),
                false,
            ),
        ];
        let sum = first.split('\t').nth(2).unwrap();
        cases.push(("a bad digest", edit(sum, &sum.to_uppercase()), false));
        std::fs::remove_file(rig.0.join("urls")).unwrap();
        for (label, text, rust) in cases {
            std::fs::write(&manifest_file, text).unwrap();
            for args in &commands {
                let report = rig.fails(args);
                assert!(report.contains("bad manifest"), "{label}: {args:?}: {report}");
                assert!(!report.contains(": ok"), "{label}: {args:?} read a list");
            }
            if rust {
                assert!(read_manifest(&dir).is_err(), "{label}");
            }
        }
        assert!(!rig.0.join("urls").exists(), "a list was fetched");
        std::fs::remove_file(&manifest_file).unwrap();
        for args in &commands {
            assert!(rig.fails(args).contains("no manifest"));
        }
        read_manifest(&dir).unwrap_err();
    }
}
