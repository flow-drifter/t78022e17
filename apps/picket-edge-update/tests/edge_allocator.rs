//! The edge unit's allocator settings make glibc give replaced bundle shards back to the system.
//!
//! glibc ignores a variable it doesn't know without a word, so this checks what the settings do, not
//! only that the unit has them. The test runs itself again as a child with the unit's own
//! `Environment=` lines. The child replaces shard-sized blocks a few times and prints what it still
//! holds. `docs/benchmarks/edge-allocator.md` has the measurements on the edge itself.
#![cfg(all(target_os = "linux", target_env = "gnu"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test code: a failed unwrap or expect is the test's report"
)]

use std::process::Command;

const CHILD: &str = "PICKET_TEST_ALLOCATOR_CHILD";
const MIB: usize = 1 << 20;
/// About a name shard of a full-size bundle.
const BLOCK: usize = 7 * MIB;
const BLOCKS: usize = 8;

fn anon_mib() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with("RssAnon:")).unwrap();
    line.split_whitespace().nth(1).unwrap().parse::<usize>().unwrap() / 1024
}

/// Replaces `BLOCKS` blocks one set at a time, as an update does: the new ones are built beside the
/// old ones. Small allocations that stay are made in between, as in the edge.
fn replace_blocks() {
    let before = anon_mib();
    let mut kept = Vec::new();
    let mut serving: Vec<Vec<u8>> = Vec::new();
    for round in 0..6u8 {
        let mut next = Vec::new();
        for _ in 0..BLOCKS {
            next.push(vec![round + 1; BLOCK]);
            kept.push(vec![round + 1; 4096]);
        }
        serving = next;
    }
    assert_eq!(serving.len(), BLOCKS);
    println!("held={}", anon_mib() - before);
    drop((serving, kept));
}

/// The MiB a child with `env` holds after the replacements.
fn held(env: &[(&str, &str)]) -> usize {
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "replaced_shards_go_back_to_the_system", "--nocapture"])
        // Only the unit's settings: any other of glibc's in the environment could change the result.
        .env_clear()
        .envs(env.iter().copied())
        .env(CHILD, "1")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{text}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let at = text.find("held=").expect("the child's figure") + "held=".len();
    let digits: String = text[at..].chars().take_while(char::is_ascii_digit).collect();
    digits.parse().unwrap()
}

#[test]
fn replaced_shards_go_back_to_the_system() {
    if std::env::var_os(CHILD).is_some() {
        return replace_blocks();
    }
    let unit = include_str!("../../../packaging/edge/picket-edge.service");
    let env: Vec<(&str, &str)> = unit
        .lines()
        .filter_map(|l| l.strip_prefix("Environment=")?.split_once('='))
        .collect();
    let in_use = BLOCK * BLOCKS / MIB;

    let with = held(&env);
    assert!(with < in_use + 8, "{with} MiB held for {in_use} in use");

    // Without the threshold the child keeps far more: the replacements do reach the allocator's
    // case that the setting is for.
    let rest: Vec<_> = env
        .into_iter()
        .filter(|(k, _)| *k != "MALLOC_MMAP_THRESHOLD_")
        .collect();
    let without = held(&rest);
    assert!(without > in_use + 32, "{without} MiB held for {in_use} in use");
}
