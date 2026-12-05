//! Reads result files, checks that the layouts gave the same answers, and prints the comparison
//! as Markdown tables (a value is the median of the repeats; the range follows when it differs).

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result};
use serde_json::Value;

use crate::LAYOUTS;

const MIB: f64 = 1024.0 * 1024.0;

fn load(files: &[String]) -> Result<Vec<Value>> {
    let mut out = Vec::new();
    for f in files {
        let v: Value = serde_json::from_slice(&std::fs::read(f).with_context(|| format!("read {f}"))?)
            .with_context(|| format!("parse {f}"))?;
        out.push(v);
    }
    Ok(out)
}

/// Median and range of a set of numbers, formatted.
fn stat(mut v: Vec<f64>, digits: usize) -> String {
    if v.is_empty() {
        return "–".to_string();
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let med = v[v.len() / 2];
    let (lo, hi) = (v[0], v[v.len() - 1]);
    let f = |x: f64| format!("{x:.digits$}");
    if v.len() > 1 && f(lo) != f(hi) {
        format!("{} ({}–{})", f(med), f(lo), f(hi))
    } else {
        f(med)
    }
}

fn phase<'a>(r: &'a Value, name: &str) -> Option<&'a Value> {
    r["phases"].as_array()?.iter().find(|p| p["name"] == name)
}

fn comp(p: &Value, field: &str, parts: &[&str]) -> f64 {
    parts
        .iter()
        .map(|k| p[field][*k].as_f64().unwrap_or(0.0))
        .sum::<f64>()
        / MIB
}

const STORE: [&str; 4] = ["db", "wal", "feed_files", "bundle_files"];

/// What must be equal between layouts, as a comparable value.
fn answers(r: &Value) -> serde_json::Map<String, Value> {
    let strip = |d: &Value| -> Value {
        let mut out = serde_json::Map::new();
        if let Some(m) = d.as_object() {
            for (k, v) in m {
                out.insert(
                    k.clone(),
                    serde_json::json!([v["open"], v["entries"], v["content"], v["raw"]]),
                );
            }
        }
        Value::Object(out)
    };
    let builds: Vec<Value> = r["builds"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|b| {
                    serde_json::json!([
                        b["bundle"],
                        b["phase"],
                        b["out"]["head_id"],
                        b["out"]["keys"],
                        b["out"]["changed"]
                    ])
                })
                .collect()
        })
        .unwrap_or_default();
    let mut obj = serde_json::Map::new();
    obj.insert("heads".into(), r["heads"].clone());
    obj.insert(
        "feeds_after_import".into(),
        strip(&r["extra"]["feeds_after_import"]),
    );
    obj.insert("feeds_final".into(), strip(&r["extra"]["feeds_final"]));
    obj.insert(
        "feeds_after_retention".into(),
        strip(&r["extra"]["feeds_after_retention"]),
    );
    let queries = &r["extra"]["queries"];
    let ordered = if queries["search_order"] == "key" {
        "answers_in_key_order"
    } else {
        "answers_in_id_order"
    };
    obj.insert(ordered.into(), queries["answers_blake3"].clone());
    if queries.get("search_order").is_some() {
        for field in [
            "non_search_answers_blake3",
            "search_counts",
            "search_complete_blake3",
        ] {
            obj.insert(field.into(), queries[field].clone());
        }
    }
    let exports: Vec<Value> = queries["exports"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|e| serde_json::json!([e["feed"], e["entries"], e["bytes"], e["blake3"]]))
        .collect();
    obj.insert("exports".into(), Value::Array(exports));
    for field in [
        "explain_head_rows",
        "explain_head_unavailable",
        "explain_history_rows",
        "explain_history_unavailable",
    ] {
        obj.insert(field.into(), queries[field].clone());
    }
    let ingests: Vec<Value> = r["ingests"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|i| serde_json::json!([i["feed"], i["out"]]))
                .collect()
        })
        .unwrap_or_default();
    obj.insert("ingests".into(), Value::Array(ingests));
    obj.insert("builds".into(), Value::Array(builds));
    obj
}

fn phase_names(run: &Value) -> BTreeSet<&str> {
    run["phases"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| p["name"].as_str())
        .collect()
}

fn missing_declared_phases_err(run: &Value, names: &BTreeSet<&str>) -> Option<String> {
    let revs = run.get("revisions").and_then(|v| {
        v.as_array()
            .map(Vec::len)
            .or_else(|| v.as_u64().and_then(|n| usize::try_from(n).ok()))
    })?;
    let Some(needed) = revs.checked_mul(2).and_then(|n| n.checked_add(6)) else {
        return Some(format!(
            "incomplete report (unreasonable declared revision count: {revs})"
        ));
    };
    if names.len() < needed {
        return Some(format!(
            "incomplete report (declared {revs} revision(s) require at least {needed} phases, found {})",
            names.len()
        ));
    }
    let mut missing = Vec::new();
    for base in [
        "import",
        "build-fresh",
        "settle",
        "build-full",
        "retain",
        "maintain",
    ] {
        if !names.contains(base) {
            missing.push(base.to_string());
        }
    }
    for rev in 1..=revs {
        for ph in [format!("update-{rev}"), format!("build-{rev}")] {
            if !names.contains(ph.as_str()) {
                missing.push(ph);
            }
        }
    }
    (!missing.is_empty()).then(|| {
        format!(
            "incomplete report (missing declared phase(s): {})",
            missing.join(", ")
        )
    })
}

fn check_single_report(run: &Value) -> Option<(String, String)> {
    if run.get("kind").and_then(Value::as_str) == Some("prod-build")
        || run.get("layout").and_then(Value::as_str).is_none()
    {
        let kind = run
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        return Some((
            kind,
            "unsupported report kind for layout compare (expected adapter run report)".to_string(),
        ));
    }
    let layout = run["layout"].as_str().unwrap_or("?").to_string();
    if let Some(st) = run.get("status").and_then(Value::as_str)
        && st != "completed"
    {
        let phase_note = run
            .get("timed_out_phase")
            .and_then(Value::as_str)
            .map(|p| format!(" (timed_out_phase={p})"))
            .unwrap_or_default();
        return Some((layout, format!("status={st}{phase_note}")));
    }
    // Every comparable report (legacy or modern) must include full-run evidence: `feeds_final`,
    // final query digests, a build phase, and the final `maintain` phase.
    let has_final = run.get("extra").and_then(|e| e.get("feeds_final")).is_some();
    let has_queries = run
        .get("extra")
        .and_then(|e| e.get("queries"))
        .and_then(Value::as_object)
        .is_some_and(|q| !q.is_empty());
    let names = phase_names(run);
    if !has_final || !has_queries || !names.contains("build-fresh") || !names.contains("maintain") {
        return Some((
            layout,
            "incomplete report (missing feeds_final, queries, build-fresh, or maintain phase)".to_string(),
        ));
    }
    if let Some(msg) = missing_declared_phases_err(run, &names) {
        return Some((layout, msg));
    }
    if let Some(bad) = run["phases"].as_array().and_then(|ps| {
        ps.iter().find(|p| {
            p.get("status")
                .and_then(Value::as_str)
                .is_some_and(|s| s != "completed")
        })
    }) {
        let pname = bad["name"].as_str().unwrap_or("?");
        let pst = bad["status"].as_str().unwrap_or("?");
        return Some((layout, format!("phase {pname} has status={pst}")));
    }
    None
}

fn missing_peer_phases(runs: &[&Value]) -> Vec<(String, String)> {
    let mut expected = BTreeSet::new();
    for &run in runs {
        expected.extend(phase_names(run));
    }
    let mut out = Vec::new();
    for &run in runs {
        let have = phase_names(run);
        let missing: Vec<&str> = expected.difference(&have).copied().collect();
        if !missing.is_empty() {
            let layout = run["layout"].as_str().unwrap_or("?").to_string();
            out.push((
                layout,
                format!(
                    "missing phase(s) present in peer report(s): {}",
                    missing.join(", ")
                ),
            ));
        }
    }
    out
}

/// Reports that are unsupported (`prod-build`), did not complete every phase (timed out, stopped
/// early, or contain a non-completed phase), are incomplete legacy reports (missing
/// `feeds_final` / `maintain`), or omit phases present in peer reports for the same workload.
fn incomplete_reports(runs: &[&Value]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut valid = Vec::new();
    for &run in runs {
        if let Some(err) = check_single_report(run) {
            out.push(err);
        } else {
            valid.push(run);
        }
    }
    out.extend(missing_peer_phases(&valid));
    out
}

/// Compare each measure with the first compatible result that supplies it.
fn mismatches<'a>(runs: &[&'a Value]) -> Vec<(String, &'a Value, &'a Value)> {
    let mut first = BTreeMap::new();
    let mut differences = Vec::new();
    for &run in runs {
        for (field, value) in answers(run) {
            let (expected, layout) = first
                .entry(field.clone())
                .or_insert_with(|| (value.clone(), &run["layout"]));
            if value != *expected {
                differences.push((field, &run["layout"], *layout));
            }
        }
    }
    differences
}

fn table(header: &[String], rows: &[Vec<String>]) {
    println!("| {} |", header.join(" | "));
    println!("|{}|", header.iter().map(|_| "---").collect::<Vec<_>>().join("|"));
    for r in rows {
        println!("| {} |", r.join(" | "));
    }
    println!();
}

pub fn compare(files: &[String]) -> Result<()> {
    let all = load(files)?;
    let (crashes, runs): (Vec<&Value>, Vec<&Value>) =
        all.iter().partition(|r| r.get("crash_points").is_some());
    let mut by_workload: BTreeMap<String, Vec<&Value>> = BTreeMap::new();
    for r in runs {
        by_workload
            .entry(r["workload"].as_str().unwrap_or("?").to_string())
            .or_default()
            .push(r);
    }
    let mut failed = false;
    for (w, rs) in &by_workload {
        println!("## Workload `{w}`\n");
        println!("{}\n", rs[0]["workload_description"].as_str().unwrap_or(""));
        let src = rs[0]["source_bytes"].as_f64().unwrap_or(0.0) / MIB;
        println!(
            "Sources of the first revision: {src:.2} MiB. Results: {}.\n",
            rs.len()
        );
        // 1. Every input report must be complete, and the layouts must agree.
        let incomplete = incomplete_reports(rs);
        for (layout, reason) in &incomplete {
            failed = true;
            println!("**INCOMPLETE** report for `{layout}`: {reason}");
        }
        let differences = mismatches(rs);
        if differences.is_empty() && incomplete.is_empty() {
            println!(
                "Verified heads, feed digests, ingest and build counts, exports and explanation counts across {} results. Ordered query digests agree within each search order. Reports with split digests also agree on explanations, unfiltered browse, search counts and complete search results.\n",
                rs.len()
            );
        } else {
            if !differences.is_empty() {
                failed = true;
                for (field, layout, first) in differences {
                    println!("**MISMATCH** in `{field}`: {layout} differs from {first}");
                }
            }
            println!();
        }
        let layouts: Vec<&str> = LAYOUTS
            .iter()
            .copied()
            .filter(|l| rs.iter().any(|r| r["layout"] == *l))
            .collect();
        let of = |l: &str| -> Vec<&Value> { rs.iter().copied().filter(|r| r["layout"] == l).collect() };
        // 2. Disk.
        println!("### Disk (MiB)\n");
        println!(
            "`store` is the layout's own data (database and WAL, or segment and compiled-set files); `sources` the \
             kept source files; `artifacts` the published bundle blobs (the same in every layout); `scratch` what \
             staging left behind. `× input` is `store` over the first revision's sources.\n"
        );
        let mut rows = Vec::new();
        for l in &layouts {
            let rs = of(l);
            let at = |ph: &str, parts: &[&str]| -> Vec<f64> {
                rs.iter()
                    .filter_map(|r| phase(r, ph))
                    .map(|p| comp(p, "disk_after", parts))
                    .collect()
            };
            let peak = |names: &[&str]| -> Vec<f64> {
                rs.iter()
                    .map(|r| {
                        r["phases"]
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .filter(|p| {
                                        names
                                            .iter()
                                            .any(|n| p["name"].as_str().is_some_and(|x| x.starts_with(n)))
                                    })
                                    .map(|p| p["disk_peak_total"].as_f64().unwrap_or(0.0) / MIB)
                                    .fold(0.0, f64::max)
                            })
                            .unwrap_or(0.0)
                    })
                    .collect()
            };
            let store = at("settle", &STORE);
            let ratio: Vec<f64> = store.iter().map(|s| s / src.max(0.001)).collect();
            rows.push(vec![
                format!("`{l}`"),
                stat(store, 1),
                stat(ratio, 2),
                stat(at("settle", &["sources"]), 1),
                stat(at("settle", &["artifacts"]), 1),
                stat(at("settle", &["scratch"]), 1),
                stat(at("maintain", &STORE), 1),
                stat(peak(&["import"]), 0),
                stat(peak(&["build-fresh"]), 0),
                stat(peak(&["update-"]), 0),
                stat(peak(&["build-1", "build-2", "build-3"]), 0),
                stat(peak(&["build-full"]), 0),
            ]);
        }
        table(
            &[
                "layout",
                "store after import + build",
                "× input",
                "sources",
                "artifacts",
                "scratch left",
                "store at the end",
                "peak: import",
                "peak: fresh build",
                "peak: updates",
                "peak: incr. builds",
                "peak: full build",
            ]
            .map(String::from),
            &rows,
        );
        // 3. Work per phase.
        let names: Vec<String> = rs[0]["phases"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|p| p["name"].as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        for (title, field, div, digits) in [
            ("Elapsed (s)", "elapsed_ms", 1000.0, 1usize),
            ("Bytes written to storage (MiB)", "written_bytes", MIB, 0),
            ("Peak resident memory (MiB)", "peak_rss_bytes", MIB, 0),
        ] {
            println!("### {title}\n");
            let mut rows = Vec::new();
            for l in &layouts {
                let rs = of(l);
                let mut row = vec![format!("`{l}`")];
                for n in &names {
                    let v: Vec<f64> = rs
                        .iter()
                        .filter_map(|r| phase(r, n))
                        .map(|p| p[field].as_f64().unwrap_or(0.0) / div)
                        .collect();
                    row.push(stat(v, digits));
                }
                rows.push(row);
            }
            let mut header = vec!["layout".to_string()];
            header.extend(names.iter().cloned());
            table(&header, &rows);
        }
        // 3b. Builds without the part every layout shares.
        println!("### Build time without the shared special-rule compile (s)\n");
        println!(
            "Every build compiles the bundles' pattern, address and rich rules again with the same code on the same \
             rules in every layout; this is the build's elapsed time less that part.\n"
        );
        let builds: Vec<&String> = names.iter().filter(|n| n.starts_with("build")).collect();
        let mut rows = Vec::new();
        for l in &layouts {
            let rs = of(l);
            let mut row = vec![format!("`{l}`")];
            for n in &builds {
                let v: Vec<f64> = rs
                    .iter()
                    .filter_map(|r| phase(r, n))
                    .map(|p| {
                        (p["elapsed_ms"].as_f64().unwrap_or(0.0)
                            - p["detail"]["special_ms"].as_f64().unwrap_or(0.0))
                            / 1000.0
                    })
                    .collect();
                row.push(stat(v, 1));
            }
            rows.push(row);
        }
        let mut header = vec!["layout".to_string()];
        header.extend(builds.iter().map(|n| n.to_string()));
        table(&header, &rows);
        // 4. What another writer of the durable database waits behind.
        println!("### Durable-database contention (ms)\n");
        println!(
            "The longest write transaction of the layout on its durable database, and the commit latency of a \
             second writer inserting one row every 20 ms into that database while the phase runs (p99 and worst).\n"
        );
        let mut rows = Vec::new();
        for l in &layouts {
            let rs = of(l);
            let over = |names: &[&str], f: &dyn Fn(&Value) -> f64| -> Vec<f64> {
                rs.iter()
                    .map(|r| {
                        r["phases"]
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .filter(|p| {
                                        names
                                            .iter()
                                            .any(|n| p["name"].as_str().is_some_and(|x| x.starts_with(n)))
                                    })
                                    .map(f)
                                    .fold(0.0, f64::max)
                            })
                            .unwrap_or(0.0)
                    })
                    .collect()
            };
            let mut row = vec![format!("`{l}`")];
            for group in [
                &["import", "update-"][..],
                &["build-fresh", "build-full"][..],
                &["build-1", "build-2", "build-3"][..],
            ] {
                row.push(stat(
                    over(group, &|p| p["txn"]["max_us"].as_f64().unwrap_or(0.0) / 1000.0),
                    0,
                ));
                row.push(stat(
                    over(group, &|p| p["probe"]["p99_us"].as_f64().unwrap_or(0.0) / 1000.0),
                    0,
                ));
                row.push(stat(
                    over(group, &|p| p["probe"]["max_us"].as_f64().unwrap_or(0.0) / 1000.0),
                    0,
                ));
            }
            rows.push(row);
        }
        table(
            &[
                "layout",
                "ingest: longest txn",
                "probe p99",
                "probe worst",
                "full builds: longest txn",
                "probe p99",
                "probe worst",
                "incr. builds: longest txn",
                "probe p99",
                "probe worst",
            ]
            .map(String::from),
            &rows,
        );
        // 5. Queries.
        println!("### Query latency (ms, median / p99 of the samples)\n");
        let mut rows = Vec::new();
        for l in &layouts {
            let rs = of(l);
            let mut row = vec![format!("`{l}`")];
            for k in [
                "explain_name_head_again",
                "explain_name_history_again",
                "explain_name_head_first",
                "explain_ip_head_again",
                "browse_page",
                "search",
                "export",
            ] {
                let p50: Vec<f64> = rs
                    .iter()
                    .filter_map(|r| r["extra"]["latency"][k]["p50_us"].as_f64())
                    .map(|v| v / 1000.0)
                    .collect();
                let p99: Vec<f64> = rs
                    .iter()
                    .filter_map(|r| r["extra"]["latency"][k]["p99_us"].as_f64())
                    .map(|v| v / 1000.0)
                    .collect();
                row.push(format!("{} / {}", stat(p50, 2), stat(p99, 2)));
            }
            rows.push(row);
        }
        table(
            &[
                "layout",
                "explain name (head)",
                "explain name (first version)",
                "explain name, first pass",
                "explain address",
                "browse page of 100",
                "search (100 hits or scan)",
                "export a feed",
            ]
            .map(String::from),
            &rows,
        );
    }
    if !crashes.is_empty() {
        println!("## Interruption\n");
        println!(
            "The process is aborted at each point of the first update and the following incremental build; a new \
             process recovers. `unfinished work invisible` is true when a reader of the store as the abort left it \
             (before any recovery) gets every feed's entry digest and every bundle's head as they were before the \
             interrupted step: what a reader sees while a run or build is under way. `restored` is the same check \
             after recovery. Disk in MiB.\n"
        );
        let mut rows = Vec::new();
        for l in LAYOUTS {
            for c in crashes.iter().filter(|c| c["layout"] == l) {
                for p in c["crash_points"].as_array().into_iter().flatten() {
                    if p.get("aborted").is_none() {
                        continue;
                    }
                    let d = |k: &str| format!("{:.1}", p[k].as_f64().unwrap_or(0.0) / MIB);
                    rows.push(vec![
                        format!("`{l}`"),
                        c["workload"].as_str().unwrap_or("").to_string(),
                        p["point"].as_str().unwrap_or("").to_string(),
                        p["aborted"].to_string(),
                        p["reads_before_recovery_same"].to_string(),
                        p["state_restored"].to_string(),
                        p["recover_ms"].to_string(),
                        d("disk_before"),
                        d("disk_after_crash"),
                        d("disk_after_recovery"),
                    ]);
                    if p["state_restored"] != true || p["aborted"] != true {
                        failed = true;
                    }
                }
            }
        }
        table(
            &[
                "layout",
                "workload",
                "aborted at",
                "aborted",
                "unfinished work invisible",
                "restored",
                "recovery ms",
                "disk before",
                "after the abort",
                "after recovery",
            ]
            .map(String::from),
            &rows,
        );
    }
    if failed {
        anyhow::bail!("the results do not agree");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn legacy_reports_preserve_every_comparable_digest() {
        let legacy = json!({"layout": "old", "extra": {"queries": {"answers_blake3": "by-id"}}});
        let make = |layout, order, digest| {
            json!({
                "layout": layout,
                "extra": {"queries": {"search_order": order, "answers_blake3": digest,
                    "non_search_answers_blake3": "browse", "search_counts": [100], "search_complete_blake3": "hits"}}
            })
        };
        let by_id = make("segments-z", "id", "by-id");
        let core = make("core", "key", "by-key");
        assert!(mismatches(&[&legacy, &core, &by_id]).is_empty());
        for field in [
            "non_search_answers_blake3",
            "search_counts",
            "search_complete_blake3",
            "answers_blake3",
        ] {
            let mut wrong = by_id.clone();
            wrong["extra"]["queries"][field] = json!("wrong");
            for runs in [[&legacy, &core, &wrong], [&wrong, &legacy, &core]] {
                assert_eq!(mismatches(&runs).len(), 1, "{field}");
            }
        }
        let mut second_core = core.clone();
        second_core["extra"]["queries"]["answers_blake3"] = json!("wrong");
        assert_eq!(mismatches(&[&legacy, &core, &by_id, &second_core]).len(), 1);
    }

    #[test]
    fn compare_rejects_partial_reports_and_strips_ingest_elapsed_ms() {
        let legacy = json!({
            "layout": "segments-z",
            "ingests": [{"feed": "f0", "out": {"run": 1, "staged": 10, "added": 10, "removed": 0, "dropped": 0, "open": 10}}],
            "phases": [{"name": "import", "elapsed_ms": 10}, {"name": "build-fresh", "elapsed_ms": 12}, {"name": "maintain", "elapsed_ms": 5}],
            "extra": {"feeds_final": {}, "queries": {"answers_blake3": "x"}}
        });
        let modern = json!({
            "layout": "core",
            "status": "completed",
            "ingests": [{"feed": "f0", "elapsed_ms": 999, "out": {"run": 1, "staged": 10, "added": 10, "removed": 0, "dropped": 0, "open": 10}}],
            "phases": [
                {"name": "import", "status": "completed", "elapsed_ms": 10},
                {"name": "build-fresh", "status": "completed", "elapsed_ms": 12},
                {"name": "maintain", "status": "completed", "elapsed_ms": 5}
            ],
            "extra": {"feeds_final": {}, "queries": {"answers_blake3": "x"}}
        });
        assert!(incomplete_reports(&[&legacy, &modern]).is_empty());
        assert!(mismatches(&[&legacy, &modern]).is_empty());

        let incomplete_modern = json!({
            "layout": "core",
            "status": "completed",
            "phases": [{"name": "import", "status": "completed", "elapsed_ms": 10}],
            "extra": {}
        });
        assert_eq!(incomplete_reports(&[&modern, &incomplete_modern]).len(), 1);

        let timed_out = json!({
            "layout": "core",
            "status": "timed_out",
            "timed_out_phase": "build-2",
            "phases": [{"name": "build-2", "status": "timed_out"}],
            "extra": {"queries": {"answers_blake3": "x"}}
        });
        assert_eq!(incomplete_reports(&[&modern, &timed_out]).len(), 1);

        let stopped = json!({
            "layout": "core",
            "status": "stopped_early",
            "phases": [{"name": "import", "status": "completed"}],
            "extra": {"queries": {"answers_blake3": "x"}}
        });
        assert_eq!(incomplete_reports(&[&modern, &stopped]).len(), 1);

        let mut phase_bad = modern.clone();
        phase_bad["phases"][1]["status"] = json!("timed_out");
        let phase_bad_errs = incomplete_reports(&[&phase_bad]);
        assert_eq!(phase_bad_errs.len(), 1);
        assert!(
            phase_bad_errs[0].1.contains("build-fresh") && phase_bad_errs[0].1.contains("timed_out"),
            "expected per-phase status error, got {:?}",
            phase_bad_errs[0]
        );

        let mut with_extra_phase = modern.clone();
        with_extra_phase["phases"].as_array_mut().unwrap().insert(
            2,
            json!({"name": "build-2", "status": "completed", "elapsed_ms": 9}),
        );
        let missing_peer = incomplete_reports(&[&with_extra_phase, &modern]);
        assert_eq!(missing_peer.len(), 1);
        assert!(
            missing_peer[0].1.contains("build-2"),
            "expected missing peer phase diagnostic, got {:?}",
            missing_peer[0]
        );

        // Even when BOTH compared reports omit a declared revision's phase, `revisions` catches it
        // (and an absurd numeric revision count is rejected without allocating).
        let mut declared_missing_a = modern.clone();
        declared_missing_a["revisions"] = json!(["rev1", "rev2"]);
        declared_missing_a["phases"] = json!([
            {"name": "import", "status": "completed", "elapsed_ms": 10},
            {"name": "build-fresh", "status": "completed", "elapsed_ms": 12},
            {"name": "settle", "status": "completed", "elapsed_ms": 5},
            {"name": "update-1", "status": "completed", "elapsed_ms": 5},
            {"name": "build-1", "status": "completed", "elapsed_ms": 5},
            {"name": "update-2", "status": "completed", "elapsed_ms": 5},
            {"name": "extra-placeholder", "status": "completed", "elapsed_ms": 5},
            {"name": "build-full", "status": "completed", "elapsed_ms": 5},
            {"name": "retain", "status": "completed", "elapsed_ms": 5},
            {"name": "maintain", "status": "completed", "elapsed_ms": 5}
        ]);
        let mut declared_missing_b = declared_missing_a.clone();
        declared_missing_b["layout"] = json!("segments-z");
        let missing_declared = incomplete_reports(&[&declared_missing_a, &declared_missing_b]);
        assert_eq!(missing_declared.len(), 2);
        assert!(
            missing_declared.iter().all(|(_, msg)| msg.contains("build-2")),
            "expected missing declared build-2 diagnostic, got {missing_declared:?}"
        );

        let mut huge_revs = modern.clone();
        huge_revs["revisions"] = json!(1_000_000_000u64);
        assert_eq!(incomplete_reports(&[&huge_revs]).len(), 1);

        // Rejects `prod-build` reports (even with conflicting digests/full_parity).
        let prod_a = json!({
            "kind": "prod-build",
            "workload": "scale-10",
            "status": "completed",
            "full_parity": { "matches": true },
            "phases": []
        });
        let prod_b = json!({
            "kind": "prod-build",
            "workload": "scale-10",
            "status": "completed",
            "full_parity": { "matches": false },
            "phases": []
        });
        assert_eq!(incomplete_reports(&[&prod_a, &prod_b]).len(), 2);

        // Rejects committed legacy first-build-only report (no `status`, stopped at `settle`).
        let legacy_partial_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("results/first-build-only/scale-150/sql-current-1.json");
        assert!(
            legacy_partial_path.is_file(),
            "expected committed legacy first-build-only fixture at {}",
            legacy_partial_path.display()
        );
        let legacy_partial: Value =
            serde_json::from_slice(&std::fs::read(&legacy_partial_path).unwrap()).unwrap();
        assert_eq!(
            incomplete_reports(&[&legacy_partial]).len(),
            1,
            "legacy first-build-only report must be rejected as incomplete"
        );
    }
}
