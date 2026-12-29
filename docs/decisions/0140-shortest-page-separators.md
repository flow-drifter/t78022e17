# 0140: Shortest separators in cold and verdict page directories

> Written before the first release. Where this says that there are no installs, that nothing is migrated or
> that an upgrade starts with a fresh data directory, that no longer holds: see [0250](0250-production-upgrades.md).

Issue: #241; #153 §5.1 and §6.5, after the format-2 verdict-name rework (#234).

## Decision

Cold shards and verdict sets share the codec in `crates/picket-bundle/src/page/front.rs`.
Each directory retains a little-endian `u32` offset per record page and a single byte arena.
Page 0 has an empty entry. For every later page p, its entry s satisfies
`last(p−1) < s <= first(p)`, and entries are strictly increasing. The writer uses the prefix
of `first(p)` through the first byte after the common prefix with `last(p−1)`. This has the
shortest possible length: any shorter prefix is at or below the preceding key. A separator
may end inside a label or a UTF-8 character; it is a byte string, not a complete name.

Binary search still selects the only page that can contain a key. A separator can precede
the actual first key, so a search in that gap reads the page and returns absent. Page 0's
empty entry also sends keys below the first stored key to that page. If the page file is
missing, those lookups require refetch rather than answering absent without I/O. A one-byte
lower bound could also be correct and avoid some of these reads. Reads check
`entry <= restart_key(0)`; the writer's full verification also checks that every page ends
strictly below the next entry. `Writer::finish` refuses publication on any violation of
those bounds, row ordering, checksums or record counts. Format 2 changes in place, with
regenerated content-addressed golden fixtures; there are no deployed installs to migrate.

## Directory size

The earlier plan's 0.3–4.8 MiB per million estimate was not a bound for full first names:
191-byte random names measured 9.300 MiB for Clean and 23.246 MiB for Block with 256-byte
reasons. The production separator directory below measures 0.047–1.037 MiB per million
for the random-label and shared-parent cases, with the required random-name verdict rows
well below 4.8 MiB.

Run `cargo test -p picket-bundle --test integration directory_sizes -- --nocapture` to reproduce.
Each case has 100,000 distinct names from the same fixed xorshift seed and `[a-z0-9]`
alphabet, sorted in the file's byte order. Byte counts are exact for that sample; MiB/1M
normalizes those bytes to one million records (1 MiB = 1,048,576 bytes). This is a sample,
not a universal upper bound: separators can still be long for keys sharing long prefixes.
Page packing and record bytes are unchanged. The before column sums four bytes plus the
full first key read from each actual production record page, including page 0. The after
column is the serialized directory length, asserted equal to its loaded resident bytes.

Name shapes are two labels of lengths 12 and 13 (26 bytes); three 63-byte labels (191);
two independent 63-byte random labels under `.tunnel.example` (142); and four labels of
lengths 63, 63, 63 and 61 (253). Cold keys reverse label order, making the shared parent
a common prefix. All labels respect DNS's 63-byte limit. Blocks use 256-byte reasons.

A client can deliberately force long separators by placing the random label after three
fixed 63-byte labels: `<63 c>.<63 c>.<63 c>.<40 random>.evil.example` (245 bytes), where each
`<63 c>` is 63 copies of `c`. Those names share a 192-byte prefix and measure 3.806 MiB per
million for Clean and 17.302 MiB for Block. Limiting growth for this case is a follow-up;
shortest separators do not provide a universal directory-size bound.

| Names | Page/value | Before bytes | After bytes | Before MiB/1M | After MiB/1M |
|---|---|---:|---:|---:|---:|
| 26 B random | verdict Clean | 27780 | 7020 | 0.265 | 0.067 |
| 26 B random | verdict Block, 256 B reason | 230790 | 58520 | 2.201 | 0.558 |
| 26 B random | cold, reversed labels | 19680 | 4967 | 0.188 | 0.047 |
| 191 B random | verdict Clean | 975195 | 38023 | 9.300 | 0.363 |
| 191 B random | verdict Block, 256 B reason | 2437500 | 95133 | 23.246 | 0.907 |
| 191 B random | cold, reversed labels | 928590 | 36230 | 8.856 | 0.346 |
| 142 B shared parent | verdict Clean | 561662 | 29274 | 5.356 | 0.279 |
| 142 B shared parent | verdict Block, 256 B reason | 1622352 | 84500 | 15.472 | 0.806 |
| 142 B shared parent | cold, reversed labels | 470996 | 72910 | 4.492 | 0.695 |
| 253 B random | verdict Clean | 1713419 | 50642 | 16.340 | 0.483 |
| 253 B random | verdict Block, 256 B reason | 3671502 | 108686 | 35.014 | 1.037 |
| 253 B random | cold, reversed labels | 1606250 | 47517 | 15.318 | 0.453 |
| 245 B deliberate shared prefix | verdict Clean | 498000 | 399036 | 4.749 | 3.806 |
| 245 B deliberate shared prefix | verdict Block, 256 B reason | 2263410 | 1814212 | 21.586 | 17.302 |

## Budget and regression checks

Core charges each required verdict directory's serialized size to the edge's bundle budget.
The edge adopts that byte buffer directly. A regression loads a multi-page verdict set and
checks the manifest charge, resident `index_bytes`, and core's resolved total agree to the
byte, including the exact-fit and one-byte-over boundaries. Cold filter/directory accounting
and shared allocations retain their existing accounting.

If required verdict directories alone exceed the budget, core holds that edge's entire
configuration, including a first configuration and unrelated policy changes. Every edge
must carry every synced provider's set; omitting required verdicts to fit would change DNS
decisions. Shortest separators reduce the client-triggerable directory growth that can
cause this hold; they do not remove the budget or change that behavior.

Deterministic codec regressions cover empty bases, multiple pages, prefix-related keys,
separator/first-key gaps, non-UTF-8 separators, strictly increasing entries, both invalid
separator bounds, read-time refusal of an entry above its first key, and cross-page and
restart-group ordering. The page fuzz target builds valid multi-page directories for both
kinds, checks a present key, then mutates the directory and probes it.
