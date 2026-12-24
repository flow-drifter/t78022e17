# Recording which blobs a bundle version names

What does Core write for a small update of a bundle whose head names thousands of blobs, before and after
`bundle_version_blobs` got a row for each stretch of versions instead of each version (#2239)? "Before" is a
release build of `main` at `2906a5061`, "after" one of this change at `8e50e3047`.

**Conclusion.** Before, every version recorded all its blobs again, and one of the two indexes was in the order of
their hashes, so almost every blob of the head dirtied a page of its own. After 400 updates an update wrote 159 MiB
and committed in 1.2 s. Now it writes 7 MiB and commits in 0.04 s. The stored copies of the heads are what is left.

## Updates of 1,000 names

A bundle of 1 million generated names in 32 shards. All versions are kept, as in 72 hours of 133 updates a day
for the last row. Medians of ten updates up to the one named.

| updates | blobs in the head | | written | database pages in the log | commit | `core.db` |
|---:|---:|---|---:|---:|---:|---:|
| 100 | 3,301 | before | 38 MiB | 4,668 | 0.30 s | 73 MiB |
| | | after | 1.9 MiB | 301 | 0.03 s | 21 MiB |
| 300 | 9,701 | before | 131 MiB | 16,764 | 1.1 s | 614 MiB |
| | | after | 3.6 MiB | 502 | 0.03 s | 169 MiB |
| 400 | 11,411 | before | 159 MiB | 20,327 | 1.2 s | 1,065 MiB |
| | | after | 7.3 MiB | 547 | 0.04 s | 293 MiB |

- **Rows** at 400 updates: 2.57 million before, 13,332 after. The table and its indexes went from 770 to 2 MiB.
- **Left over:** the copy of the head in `bundle_versions.heads_json`, 288 of the 293 MiB and 329 of the 551 pages of
  the last of these updates.
- **Written** is what the process wrote for the build, without saving the feed. The same bytes reached the disk.
- **The heads are as large and name as many blobs** in both runs.

## Retention

One pass on a copy of each run, all four at the same time, with a write to Core every 20 ms or so. The expired
versions are the last ones before the published version, so they are as large as in daily use.

| versions expired | | pages of the largest transaction | longest wait of another write |
|---:|---|---:|---:|
| none | before | 413 | 5.7 s |
| | after | 383 | 0.7 s |
| 8 | before | 47,341 | 16.3 s |
| | after | 383 | 0.5 s |

The 383 and 413 pages are there with nothing expired too, so they are other work. Eight versions are what an hour
brings at about 200 updates a day.

## How long a shard's chain gets

A shard gets a new base when the overlays pass the edge's budget (`overlay_budget_mib`, 16 by default) or after 1,000
deltas. A head names every delta of its chains.

| names changed | shards | first rebuilt after | blobs in the head from then on |
|---:|---:|---:|---:|
| 10,000 | 32 | 36 deltas, by the budget | about 1,250 |
| 1,000 | 32 | 353 deltas, by the budget | about 11,400 |
| 20 | 1 | 1,000 deltas | |

With 100 names changed each time, the head named 18,544 blobs after 600 updates, and no shard had been rebuilt.

## Method

- **The machine was shared and busy,** and the runs before and after ran at different times. Compare the bytes and
  pages; the times show the scale only.
- **The 32 shards** come from `max_shard_keys` 50,000. A bundle of 20 million names has as many at the default. It was
  measured before the change, up to 186 updates: it had the same number of rows at 101 versions and wrote as much,
  apart from the rewrites of its key set (#2238).
- **Updates** replaced half of the names and changed one of 20 feeds in turn. An edge was registered but not connected.
  Builds were asked for right after the feed's run, without the 10 s that Core waits otherwise. Six updates at the
  normal pace wrote the same.
- **Pages** were counted by following the write-ahead log. A checkpoint writes most of them once more.
- **The version ids are the same:** 60 fixed updates of two bundles, with hot and cold shards, changed definitions and
  builds from scratch, gave the same 120 ids with and without the change.
