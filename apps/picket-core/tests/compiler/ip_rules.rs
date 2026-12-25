//! The order of a build's IP rules: sorted in memory, in files, or in more files than one merge
//! reads, they give the same versions, and a build stopped at any step leaves no file.

use std::fmt::Write as _;

use crate::common;
use common::Core;
use common::bundles::{build, manual_feed, put_entity, save};
use picket_core::compiler::BuildCx;
use picket_core::compiler::build::BuildJob;
use picket_core::compiler::keyset::SpillLimits;
use picket_core::scheduler::HeavyJob;
use serde_json::json;

use super::builds::core;

const BUNDLE: &str = "ipr";
const FEEDS: usize = 12;
const RULES: usize = 160;

fn feed(f: usize) -> String {
    format!("ip-rules-{f:02}")
}

/// The rules of feed `f`: spread over all addresses, near those of other feeds, wide ranges over
/// them, ranges every feed has, and IPv6. Most feeds are in the adblock format, with exceptions,
/// conditions, and `$badfilter` rules, some of 11 KB: so few rules make more files than one merge
/// reads (64), at the 64 KiB a sorter holds at least.
fn text(f: usize) -> String {
    let names: Vec<_> = (0..270)
        .map(|n| format!("client-{n:03}{}", "x".repeat(31)))
        .collect();
    let client = format!("client={}", names.join("|"));
    let mut out = String::new();
    for i in 0..RULES {
        let n = (i * FEEDS + f).wrapping_mul(2_654_435_761) % (1 << 32);
        let (a, b, c, d) = (n >> 24, n >> 16 & 255, n >> 8 & 255, n & 255);
        let near = format!("10.{}.{}.{}", i % 5, i % 50, f % 3);
        if f.is_multiple_of(4) {
            match i % 8 {
                0 => writeln!(out, "2001:db8:{:x}:{i:x}::/{}", f % 3, 60 + f % 8),
                1 => writeln!(out, "10.{}.{}.0/{}", i % 5, i % 50, 20 + f % 9),
                2 => writeln!(out, "198.51.{}.0/24", i % 250),
                3 => writeln!(out, "{near}"),
                _ => writeln!(out, "{a}.{b}.{c}.{d}"),
            }
        } else {
            match i % 8 {
                0 => writeln!(out, "||{near}^$important"),
                1 => writeln!(out, "@@||{near}^"),
                2 => writeln!(out, "||{near}^$ctag=device_pc"),
                3 => writeln!(out, "||{near}^$badfilter"),
                4 => writeln!(out, "||{a}.{b}.{c}.{d}^"),
                _ => writeln!(out, "||{a}.{b}.{c}.{d}^${client},badfilter"),
            }
        }
        .unwrap();
    }
    out
}

async fn define(c: &Core) {
    let feeds: Vec<_> = (0..FEEDS).map(|f| json!({"feed": feed(f)})).collect();
    put_entity(
        c,
        "bundles",
        BUNDLE,
        json!({"id": BUNDLE, "name": BUNDLE, "feeds": feeds}),
    )
    .await;
}

/// The versions of the build that takes every feed's rules, and of those after rules were added and
/// one was deleted.
async fn versions(c: &Core) -> Vec<String> {
    common::wait::park_analysis(c).await;
    let _test_builds_only = c.state.feeds.dirty().suppress_dispatch();
    for f in 0..FEEDS {
        let format = if f.is_multiple_of(4) { "plain" } else { "adblock" };
        manual_feed(c, &feed(f), json!({"format": format})).await;
    }
    define(c).await;
    build(c, BUNDLE).await;
    // A build the new definition asks for late would add a version between the saves.
    common::idle(c).await;
    for f in 0..FEEDS {
        save(c, &feed(f), &text(f)).await;
    }
    let mut out = vec![build(c, BUNDLE).await.unwrap()];
    // An address by itself, a range over it and many others, and both for IPv6.
    for added in ["10.200.6.77", "10.0.0.0/8", "2001:db8:9::1", "2001:db8::/32"] {
        save(c, &feed(4), &format!("{}{added}\n", text(4))).await;
        out.push(build(c, BUNDLE).await.unwrap());
    }
    let rules = text(8);
    save(c, &feed(8), rules.trim_end().rsplit_once('\n').unwrap().0).await;
    out.push(build(c, BUNDLE).await.unwrap());
    out
}

fn rule_files(c: &Core) -> usize {
    std::fs::read_dir(c.dir.path().join("staging"))
        .unwrap()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("keyset-scratch-rules")
        })
        .count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rules_sorted_in_files_give_the_same_versions() {
    let (c, in_memory) = (core().await, core().await);
    c.state.keys.set_spill_limits(SpillLimits {
        sort_bytes: 1,
        ..SpillLimits::default()
    });
    c.state.compiler.set_step_rows(Some(150));
    let (in_files, in_memory) = tokio::join!(versions(&c), versions(&in_memory));
    assert_eq!(in_files, in_memory);
    let distinct: std::collections::BTreeSet<_> = in_memory.iter().collect();
    assert_eq!(
        distinct.len(),
        in_memory.len(),
        "every step changes the version: {in_memory:?}"
    );

    // Wherever it is stopped, a build leaves no file.
    let _test_builds_only = c.state.feeds.dirty().suppress_dispatch();
    save(&c, &feed(4), &text(4)).await;
    common::idle(&c).await;
    let (mut most, mut stopped) = (0, std::collections::BTreeMap::new());
    for steps in (1..).step_by(5) {
        let mut job = BuildJob::new(BuildCx::of(&c.state), BUNDLE);
        for _ in 0..steps {
            job.step().await.unwrap();
            assert_ne!(job.phase_name(), "done");
            if job.phase_name() == "patterns" {
                break;
            }
        }
        let (phase, files) = (job.phase_name(), rule_files(&c));
        most = most.max(files);
        *stopped.entry(phase).or_insert(0) += usize::from(files > 0);
        drop(job);
        assert_eq!(rule_files(&c), 0, "stopped after {steps} steps, in {phase}");
        if phase == "patterns" {
            break;
        }
    }
    assert!(most > 64, "{most} files");
    assert!(stopped["ips"] > 1 && stopped["ipfold"] > 1, "{stopped:?}");
}
