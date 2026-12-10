# Core build time and a `store` crate

Does moving `picket-core`'s `store` module into a crate of its own make builds faster (#430)? No.
Measured at `49c2a989` with rustc 1.100.0, after the compile-time fixes of #438.

**Conclusion.** Keep `store` in `picket-core`. The crate is still the serial end of a build, with
about 50 s of frontend time, but as a crate of its own `store` took only 1.3 s there. No build showed
a clear gain from the split: for each one, the ranges with and without it overlap. Medians for edits
to `store` itself were 0.6–1.1 s higher with the split.

## Results

Seconds, as median (range):

| build | `main` | with the split |
|---|---:|---:|
| Cold `cargo build --workspace` | 124.9 (113.5–134.8) | 120.6 (116.6–133.9) |
| One-line edit in `web/events.rs`, `cargo check -p picket-core` | 4.7 (4.3–5.2) | 4.4 (4.2–4.7) |
| The same edit, `cargo build -p picket-core` | 8.5 (7.7–10.2) | 8.1 (7.8–8.4) |
| One-line edit in `store/codec.rs`, `cargo check -p picket-core` | 4.3 (4.3–7.4) | 4.9 (4.7–5.0) |
| The same edit, `cargo build -p picket-core` | 7.8 (7.6–9.1) | 8.9 (8.1–10.4) |
| `fuzz/core`, dependencies already built | 126.5 (119.4–133.7) | 132.5 (129.9–135.0) |

The crates within them, from `cargo build --timings`:

| build | crate | frontend | codegen | whole crate |
|---|---|---:|---:|---:|
| cold, `main` | `picket-core` | 53.5 (47.0–62.7) | 10.8 | 64.8 |
| cold, split | `picket-core` | 51.3 (49.1–54.7) | 11.6 | 63.5 |
| cold, split | `picket-core-store` | 1.3 (1.1–1.5) | 1.3 | 2.6 |
| fuzz, `main` | `picket-core` | 40.7 (39.3–42.1) | 64.5 | 105.2 |
| fuzz, split | `picket-core` | 43.0 (40.4–45.6) | 65.2 | 108.2 |
| fuzz, split | `picket-core-store` | 1.4 (1.3–1.5) | 4.8 | 6.2 |

## Why it doesn't help

- **The module is cheap to compile.** Of its 17,000 lines about 11,000 are not tests: 6.5% of
  core's, but under 3% of its frontend time.
- **Core still waits.** `picket-core` needs the new crate's metadata before it starts, so the two
  don't run side by side: the split adds a step in front of the long one.
- **An edit in `store` now rebuilds two crates**, the second being all of `picket-core`.

`-Ztime-passes` on one non-incremental build of the `main` library (41 s in all) puts 12.9 s in
writing the crate's metadata, 11.2 s of which is collecting the functions to generate, 9.0 s in type
checking and 6.5 s in borrow checking. With the split these were 12.6, 10.8, 8.5 and 6.0 s. A later
attempt should first find which code causes that work: line counts don't predict it.

## Method

- **The split:** `store` as `crates/picket-core-store`, re-exported by core as `picket_core::store`,
  with what core uses of it made public. It was not merged.
- **Machine:** Ryzen 7 9700X (16 threads), `CARGO_BUILD_JOBS=8`, two checkouts with a target
  directory each, alternating between builds. Other work ran on it throughout (load average 6–25).
- **Cold:** `target/debug` deleted, crates already downloaded. Six runs a side.
- **Edits:** a new private function appended to the file. Six runs a side, after one uncounted.
- **Fuzz:** the flags of `scripts/fuzz.sh build core`, after `scripts/fuzz.sh prune-cache`. Two runs
  a side.

## Limits

- Other work on the machine makes the ranges wide. A gain of a few percent on a cold build can't be
  ruled out, but the new crate's own 1.3 s of frontend time suggests there is little to save.
- With two runs a side, the fuzz build shows only that there is no large gain. CI's four-CPU runners
  were not measured.
- Test builds were not measured.
