# Full-size lists on a Cloud Gateway Fiber

Memory, DNS latency, CPU and storage writes on a real gateway, for #1755. The earlier documents on
full-size lists used development machines and hosted runners.

- **Build:** the packages CI made from `0b1687d1`, installed as released, with `picket-unifi-guard`
  enforcing and UniFi's usual applications running.
- **Bundle:** 19.75 million generated names and 6,000 patterns in one block bundle, 32 shards.
- **Settings:** the defaults. 512 MiB bundle budget, 224 MiB pattern budget, `MemoryHigh` 720 MiB,
  `MemoryMax` 810 MiB, no swap for the edge.

**Two later changes make some of these figures out of date.** Everything here, the advice on budgets included, is
for `0b1687d1`. Both changes have been [measured on a gateway since](cloud-gateway-fiber-packed.md), with one bundle.

- **Restarts:** since #2044 the edge loads up to three shards at once when it starts
  ([runner results](full-size-checks.md#a-restart)).
- **Names in memory:** since #2046 they are in a packed table, which on hosted runners took less memory, CPU,
  start time and writing, and more CPU per lookup, estimated at 0.05 to 1.2% of a gateway's CPU per query
  ([results](packed-names.md)).

## Findings

- **The defaults hold.** Nothing was killed, no update stalled, and the gateway never had less than
  866 MiB available, apart from the [low-memory test](#low-memory).
- **No update lost a query.** In the update tests all of about 490,000 queries outside restarts were answered.
- **A restart stopped DNS for 14 to 16 s,** because this build loaded the name shards one after the other on one
  core. The hosted runners took 4 to 5 s. #2044 has changed that since.
- **Losing the SSD cost DNS filtering only its cold storage.** Names in memory stayed blocked and no query failed.
- **Two full-size bundles work,** also at the default 512 MiB budget. For this build 600 MiB suits two better
  than 640, where the process came within 2 MiB of the 650 MiB that #1755 allows.

## One bundle

Ten repeats of each, eleven of the pattern change. Sampled every 50 ms. MiB, worst case of all repeats.

| | Edge process | Service | Gateway available | Longest full stall, service | Longest full stall, gateway |
| --- | ---: | ---: | ---: | ---: | ---: |
| Idle | 235 | 359 | 1,190 | 0 ms | 0 ms |
| First load | 241 | 480 | 1,199 | 0 ms | 0 ms |
| Pattern change | 269 | 542 | 1,186 | 0 ms | 0 ms |
| Every shard replaced | 450 | 725 | 1,001 | 5 ms | 16 ms |
| Restart | 246 | 541 | 1,169 | 0 ms | 13 ms |

The service's own figure includes page cache, which the kernel can take back. That is why it reaches
`MemoryHigh` while every shard is replaced.

| | Time on the edge | CPU | Written to the SSD | Written to internal storage |
| --- | ---: | ---: | ---: | ---: |
| First load | 21 s | 19 s | 239 MiB | 1.4 MiB |
| Pattern change | 0.5 s | 3 s | 0.2 to 4 MiB | 0.6 MiB |
| Every shard replaced | 16 s | 21 s | 196 MiB | 1.4 MiB |
| Restart, until DNS answers | 14 s | 13 s | under 2 MiB | 2.0 MiB |

Without an SSD the same updates write to internal storage: 241 MiB for a first load, 5 MiB for a pattern
change and 185 MiB for a full replacement (one run each).

### DNS latency

p50 and p99 in ms, from a client on the LAN that sent 40 blocked, 40 cached and 10 forwarded queries a
second.

| | Blocked | Cached | Forwarded |
| --- | ---: | ---: | ---: |
| Idle | 1.9 / 5.2 | 3.3 / 6.7 | 26.6 / 45.0 |
| First load | 1.9 / 4.6 | 1.2 / 6.3 | 25.4 / 57.3 |
| Pattern change | 2.0 / 6.4 | 4.3 / 8.3 | 26.6 / 45.2 |
| Every shard replaced | 1.9 / 6.1 | 3.4 / 8.6 | 26.3 / 40.7 |

No p99 came near twice its idle value.

## Two bundles

The same lists in two bundles, so every name is held twice.

| Budget | Replacements of both | Highest process memory | Lowest available |
| ---: | --- | ---: | ---: |
| 512 MiB | 1 of 1, in several steps | 527 MiB | 953 MiB |
| 600 MiB | 2 of 2 | 610 MiB | 866 MiB |
| 640 MiB | 2 of 2 | 648 MiB | 873 MiB |

At 400 MiB they didn't fit. Core kept the configuration back, raised `bundle_over_budget`, and the edge went on
filtering with both bundles.

## SSD failure

The drive was detached from the PCI bus under load. Beside the full-size bundle, a small one had 200,000
names in memory and 200,000 in cold storage. The client asked each kind 20 times a second.

| Case | Result |
| --- | --- |
| Drive detached | No query failed; the slowest took 70 ms. After 3 s cold names were let through, logged with `cold_unchecked`, and the edge reported `ssd_unavailable` |
| First build of a second bundle with cold storage | Its names in memory were blocked 4 s after it was assigned, its cold names reported as unchecked |
| Edge restarted | DNS was out for 15 s, as with the drive, then the same state. The bundle files were already on internal storage from an earlier test |
| Gateway rebooted, drive back | Cold names were blocked again without any action |

- The other bundles were unaffected throughout.
- The dry run of the second bundle's tiers took under 2 s, so the edge got its first build only once the dry run
  had finished. A first build that arrives while one is pending was not seen.
- UniFi's Network application keeps files on the same drive and stopped until the reboot. The edge went on with
  its stored assignment.

## Low memory

With another program holding memory so that 415 MiB was available, the edge reported `memory_low`, and Core raised
and later resolved `edge_memory_low`. All 2,500 queries sent meanwhile were answered.

## CPU against the build before #1752 and #1827

`588d275d`, which has neither change, and `0b1687d1` ran side by side on the gateway, each with its own Core, the
same names and 2,360 patterns, 60 of them regexes. Six rounds of 40,000 queries at 4,000 a second for each
figure, by turns.

| CPU per query, median (range) | `588d275d` | `0b1687d1` | |
| --- | ---: | ---: | ---: |
| Blocked | 137 µs (126 to 145) | 124 µs (119 to 140) | -9.5% |
| Cached | 166 µs (151 to 204) | 161 µs (155 to 195) | -3.0% |

| Three replacements of every shard | `588d275d` | `0b1687d1` | |
| --- | ---: | ---: | ---: |
| CPU, median (range) | 14.3 s (13.8 to 17.2) | 11.2 s (10.7 to 15.3) | -22% |
| Highest process memory | 524 MiB | 440 MiB | |
| Held afterwards | 316 to 447 MiB | 230 to 235 MiB | |

Before the first replacement the old build held 288 MiB and the new one 226 MiB.

**Regexes without a shortcut are the expensive rules.** AdGuard's rules give a regex that contains `?` no
shortcut, so the edge runs it for every name. On the gateway each one costs about 2 µs per allowed query and
1 µs per blocked one, in both builds. The 6,000 generated patterns above hold 1,000 of them, which takes a
cached query from 0.2 ms of CPU to about 3 ms. 4,000 wildcard rules cost nothing measurable, and neither did
1,000 regexes with a shortcut.
