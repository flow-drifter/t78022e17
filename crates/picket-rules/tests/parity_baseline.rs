//! The AdGuard parity baseline (decision 0013, PARITY.md §8): `fixtures/rules/parity-baseline.txt`
//! names the AdGuard Home release, Go release and oracle modules the recorded tables were produced
//! with, and each table's SHA-256. Without Go, this checks the file against the oracle's sources
//! (go.mod, main.go) and the tables against their digests, so a module update or a regenerated table
//! can't land without a new baseline. With `PICKET_URLFILTER_ORACLE` set it also compares the oracle's
//! `-version` lines, which a live run (`PICKET_PARITY_LIVE=1`) requires.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    reason = "integration test code: a failed unwrap or expect is the test's report"
)]

mod common;

use std::collections::BTreeMap;

use common::{ROOT, baseline, check_oracle_baseline, live, sha256_hex};

fn read(path: &str) -> String {
    std::fs::read_to_string(format!("{ROOT}{path}")).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// go.mod's required modules (both require blocks) with their versions, and its direct ones.
fn go_mod() -> (BTreeMap<String, String>, Vec<String>) {
    let text = read("tools/urlfilter-oracle/go.mod");
    let mut all = BTreeMap::new();
    let mut direct = Vec::new();
    let mut in_block = false;
    for line in text.lines().map(str::trim) {
        let req = if in_block {
            if line == ")" {
                in_block = false;
                continue;
            }
            line
        } else if line == "require (" {
            in_block = true;
            continue;
        } else if let Some(r) = line.strip_prefix("require ") {
            r
        } else {
            continue;
        };
        let mut f = req.split_whitespace();
        let (Some(path), Some(version)) = (f.next(), f.next()) else {
            continue;
        };
        if !req.contains("// indirect") {
            direct.push(path.to_string());
        }
        all.insert(path.to_string(), version.to_string());
    }
    (all, direct)
}

/// A release's Go version (`1.27.4`, `1.27`) as comparable numbers.
fn go_version(v: &str) -> Vec<u64> {
    let mut parts: Vec<u64> = v
        .split('.')
        .map(|p| p.parse().unwrap_or_else(|_| panic!("bad Go version {v}")))
        .collect();
    parts.resize(3, 0);
    parts
}

#[test]
fn baseline_matches_the_oracle_sources() {
    let b = baseline();
    let mut versions = BTreeMap::new();
    for v in &b.versions {
        let (what, version) = v
            .split_once(' ')
            .unwrap_or_else(|| panic!("bad baseline line {v}"));
        versions.insert(what.to_string(), version.to_string());
    }

    // The AdGuard Home release: the oracle's constant, and the one PARITY.md names.
    let agh = versions.get("adguardhome").expect("an adguardhome line");
    let main_go = read("tools/urlfilter-oracle/main.go");
    assert!(
        main_go.contains(&format!("const adGuardHome = \"{agh}\"")),
        "tools/urlfilter-oracle/main.go's adGuardHome isn't the baseline's {agh}"
    );
    assert!(
        main_go.contains(&format!("AdGuard Home {agh} calls")),
        "main.go's header names another AdGuard Home release than {agh}"
    );
    assert!(
        read("crates/picket-rules/PARITY.md").contains(&format!("AdGuard Home {agh}")),
        "PARITY.md doesn't name AdGuard Home {agh}"
    );

    // The Go release the tables were produced with; go.mod's `go` line is only the minimum, and
    // must not ask for a newer one than the baseline's.
    let go = versions.get("go").expect("a go line");
    assert!(go.starts_with("go1."), "go line {go}");
    let go_mod_text = read("tools/urlfilter-oracle/go.mod");
    let minimum = go_mod_text
        .lines()
        .find_map(|l| l.trim().strip_prefix("go "))
        .expect("tools/urlfilter-oracle/go.mod has a go line");
    assert!(
        go_version(minimum) <= go_version(go.trim_start_matches("go")),
        "tools/urlfilter-oracle/go.mod needs Go {minimum}, newer than the baseline's {go} (a new baseline is due, PARITY.md §8)"
    );
    // A `replace` would build other code than the versions listed; a `toolchain` line would pick
    // another Go than the baseline's.
    for line in go_mod_text.lines().map(str::trim) {
        assert!(
            !line.starts_with("replace") && !line.starts_with("toolchain"),
            "tools/urlfilter-oracle/go.mod has `{line}`: the baseline assumes neither replace nor toolchain directives"
        );
    }

    // Every module of the build is go.mod's, at go.mod's version, and every direct one is listed.
    let (required, direct) = go_mod();
    for (path, version) in versions.iter().filter(|(w, _)| w.contains('/')) {
        assert_eq!(
            required.get(path),
            Some(version),
            "{path}: the baseline says {version}; tools/urlfilter-oracle/go.mod differs (a new baseline is due, PARITY.md §8)"
        );
    }
    for path in direct {
        assert!(
            versions.contains_key(&path),
            "{path} (a direct oracle module) isn't in the baseline"
        );
    }
}

#[test]
fn baseline_tables_are_the_recorded_ones() {
    let b = baseline();
    assert_eq!(b.tables.len(), 3, "the three recorded tables of PARITY.md §3");
    for (path, sum) in &b.tables {
        let bytes = std::fs::read(format!("{ROOT}{path}")).unwrap_or_else(|e| panic!("{path}: {e}"));
        assert_eq!(
            &sha256_hex(&bytes),
            sum,
            "{path} changed without a new baseline: review the differences, then record its SHA-256 in fixtures/rules/parity-baseline.txt (PARITY.md §8)"
        );
    }
}

#[test]
fn oracle_reports_the_baseline() {
    match std::env::var("PICKET_URLFILTER_ORACLE") {
        Ok(bin) if !bin.is_empty() => check_oracle_baseline(&bin),
        _ => {
            assert!(
                !live(),
                "PICKET_PARITY_LIVE=1 needs PICKET_URLFILTER_ORACLE (see PARITY.md §8)"
            );
            eprintln!(
                "NO LIVE COMPARISON: PICKET_URLFILTER_ORACLE is unset; the oracle's versions weren't checked"
            );
        }
    }
}
