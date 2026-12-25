# 50 million names

How much memory do Core and an edge need with 50 million blocked names, and what gets slow? Measured with generated
names on `1fd7ab025`, in the services' own limits: 2 GB for Core, and for the edge a 512 MiB bundle budget,
`MemoryHigh` 720 MiB, `MemoryMax` 810 MiB and no swap.

**Conclusion.**

- **Core: 2 GB is enough.** With 50 million names its own memory reached at most 472 MiB in any step, and 377 with 75
  million, which ran without cold storage and a full replacement. The page cache fills the rest of the 2 GB, and the
  kernel takes it back when needed.
- **Edge, ordinary lists: 50 million names fit at the default settings,** with 301 MiB at rest and at most 511. 75
  million fit too.
- **Edge, long random names: 50 million do not fit in memory.** They need 698 MiB. With an SSD, every feed on the tier
  `auto` and a `hot_max_mib` of 250 they work at the default budget, with 289 MiB at rest and at most 352.
- **Without an SSD** all names have to fit in memory. The largest bundles tested that do have 75 million ordinary or
  32 million long random names. Those runs had an SSD for the files, but no cold storage. Names that would go to cold
  storage are not blocked without one.
- **What a name takes decides,** not only their number: 3.9 bytes on the edge in the cheapest mix, 14.5 in the
  costliest.

These are results from GitHub's runners, not from a Cloud Gateway Fiber.

## The edge

MiB of the process's own memory. "At rest" is after a restart. "Highest" is while every shard is replaced in one
update, the hardest step.

| Names | Mix | Bytes a name | At rest | Highest | DNS away in a restart |
|---:|---|---:|---:|---:|---:|
| 20 million | typical | 5.9 | 123 | 265 | 0.2 to 0.3 s |
| 35 million | typical | 6.0 | 211 | 416 | 0.4 to 0.6 s |
| 50 million | cheap | 3.9 | 196 | 342 | 0.3 to 0.5 s |
| 50 million | typical | 6.0 | 301 | 511 | 0.6 to 1.1 s |
| 50 million | typical, arm64 | 6.0 | 300 | 507 | 0.6 to 1.3 s |
| 75 million | typical | 6.1 | 445 | 512 | 1.0 to 2.1 s |
| 32 million | costly | 14.5 | 453 | 508 | 0.7 to 2.0 s |
| 50 million | costly | 14.5 | does not fit | | |

- **The highest value stays near the budget** because the edge splits an update into steps. That was enough in all
  these runs. A step that can't fit is refused, and the edge keeps what it has.
- **More comes on top:** 10 to 20 MiB after 40,000 different test lookups, and up to 22 MiB kept after a full update.
- **Small updates cost little.** With 50 million typical names: 5,000 names exchanged 302 MiB, 100,000 exchanged 314,
  a changed pattern 308, seven shards rebuilt at once because of their age (#2167) 353.
- **50 million costly names** are refused at the default budget: Core raises `bundle_over_budget` and, as this bundle
  was new to the edge, held back all its configuration changes. The edge itself asks for 709 MiB. **A larger budget is
  no way out:** at 720 MiB they load, but the process then sits at `MemoryHigh`. The kernel slows it down, the p99 of
  DNS rose to 327 ms, and the edge's own test query failed.
- **A gateway restarts more slowly.** With 19.75 million names it was [about 2 s](cloud-gateway-fiber-packed.md),
  against 0.2 to 0.3 s here. That suggests roughly 5 s for 50 million.

## Cold storage

`hot_max_mib` works only for feeds whose tier is `auto`. The default is `hot`, and then the limit does nothing. A name
that a `hot` feed lists too, or that has a rule with conditions, stays in memory, even past the limit.

| 50 million names | Typical | Costly |
|---|---:|---:|
| `hot_max_mib` | 150 | 250 |
| Names in memory | 25 million | 17 million |
| Names on the SSD | 26 million | 33 million |
| Edge at rest, before | 301 MiB | does not fit |
| Edge after a restart | 184, 191 MiB | 289 MiB |
| Edge at most, during the first split | 484 MiB | not loaded yet |
| Edge at most, in any change after it | 372 MiB | 352 MiB |
| Pages on the SSD | 277 to 289 MiB | 699 MiB |
| All Picket files on the SSD | 460 to 795 MiB | 983 to 1,024 MiB |
| Memory for a cold name | 1.2 bytes | 1.2 bytes |
| DNS away in a restart | 0.4 to 2.7 s | 1.3 to 2.4 s |

- **The median lookup of a listed name stays under half a millisecond** on the runners, the p99 at about 1 ms. With
  the costly mix, where two of three names are cold, the median was 0.29 and 0.35 ms with the page cache dropped and
  0.14 to 0.19 ms otherwise. With all names in memory the median was 0.04 to 0.09 ms. On a gateway, clients [saw
  hardly a difference](cloud-gateway-fiber-packed.md).
- **Without an SSD the cold names pass.** Checked with 1 million names, 380,000 of them cold: 36 % of the listed names
  were not blocked. Core shows the alert `edge_cold_unchecked`. #2337 will change this.
- **False hits:** the filter for cold names sends about 0.6 % of ordinary names to the SSD for nothing. It depends on
  the suffix, so a top-level domain can be affected as a whole.

## Core

Seconds, on runners with four CPUs. "Highest" is Core's own memory over all steps, without cold storage except with 20
million names.

| Names | Mix | Import | First build | Changed definition | Full replacement | Highest |
|---:|---|---:|---:|---:|---:|---:|
| 20 million | typical | 190 | 182 | 166 | 785 | 367 MiB |
| 35 million | typical | 331 | 449 | | 2,174 | 383 MiB |
| 50 million | cheap | 425, 445 | 422, 433 | 470, 469 | | 312 MiB |
| 50 million | typical | 477 to 531 | 486 to 653 | 626, 732 | 3,109 | 307 MiB |
| 50 million | typical, arm64 | 413, 419 | 669, 672 | 711, 716 | | 308 MiB |
| 75 million | typical | 770 | 965 | 1,022 | | 377 MiB |
| 32 million | costly | 351, 355 | 422, 425 | 444, 471 | | 290 MiB |
| 50 million | costly | 525, 655 | 730, 782 | | | 300 MiB |

- **The replacement** is the build after all 12 feeds changed completely. It leaves out 200 to 610 s in which the
  build waited for the other feeds. With 50 million names one feed came too late and took a build of its own, 296 of
  the 3,109 s.
- **The runners are not equally fast.** The same build took up to 1.6 times as long on one as on another.
- **An update of one list** with 50 million typical names, 5,000 names exchanged in a feed of 8.6 million: 70 to 90 s
  to read the list, 10 s of quiet time and 6 to 12 s to build. 100,000 names: 22 to 28 s to build. A feed that changed
  completely, with 4.0 million names out or in: 296 s.
- **One feed with all 50 million names** works once `feeds.max_download_mib` is raised, but reading it takes 10
  minutes at every change, however small.
- **Disk:** Core's files take 1.6 GB (cheap), 2.3 GB (typical) and 3.9 GB (costly) after the first build of 50
  million, and up to 5.9 GB after a full replacement, while old versions are kept. Temporary files during a build come
  on top and were not measured.
- **A restart of Core** takes 0.4 to 8 s. Edges go on blocking meanwhile. Afterwards it holds 160 to 280 MiB.

### With cold storage

Both runs of each mix.

| 50 million names | Typical | Costly |
|---|---:|---:|
| First split: the full build | 646, 766 s | 881, 947 s |
| First split: ranking and moving the names | 1,504, 2,003 s | 2,469, 2,802 s |
| Daily re-rank | 881, 1,100 s | 927, 1,165 s |
| Build after 5,000 names exchanged | 24, 16 s | 24, 26 s |
| Build after 100,000 names exchanged | 41, 61 s | 53, 59 s |
| Core's highest memory | 417, 472 MiB | 438, 449 MiB |

- **The daily re-rank compiles every `auto` name again** although few move (#2240). In these runs an update of
  the same bundle waited for it; since #2345 the update goes first.
- **Writing the shards** takes 36 to 48 % of the second build of a first split and about 40 % of a full replacement,
  mostly because every shard reads all changes again (#2310).

### A rule saved during a build

954 rules were saved to a manual list during builds of the 50 million names: changed definitions, first splits and
re-ranks. 933 were published within 11 s, 10 of which are the quiet time after a save. Three waited 12 to 23 s for a
long step of the build. Twelve waited 70 s and six 315 to 340 s, because Core panicked in a sort and tried again
later. #2303 has fixed that since.

### A higher limit for key filters showed no gain

Core keeps at most 64 MiB of filters for its stored lists. 35 million names were replaced with that limit and with 192
MiB:

| | 64 MiB | 192 MiB |
|---|---:|---:|
| First build, CPU | 459 s | 304 s |
| Replacement, CPU | 2,239 s | 1,608 s |
| Ratio | 4.9 | 5.3 |
| Read, imports included | 47.3 GB | 46.1 GB |
| Highest memory in the replacement | 383 MiB | 441 MiB |

The two runners were not equally fast: the first build needs less than 64 MiB of filters, and so shows the machine. By
the ratio, the higher limit did not help. Each ran once.

## Limits on the way

None of them stops 50 million names in several lists.

| Limit | Value | Where |
|---|---|---|
| Size of a list, downloaded or uploaded | 256 MiB, about 12 million typical names; the setting goes up to 4,096 MiB | `feeds.max_download_mib`, `apps/picket-core/src/settings.rs` |
| Time for a download | 5 min for a file | `body_deadline`, `crates/picket-download/src/client.rs` |
| Bundle budget of an edge | 512 MiB | `bundle_budget_mib`, `crates/picket-api/src/edge_config.rs` |
| Names in a shard | splits at 1 million; at most 4,194,304 in one of up to 256 shards | `max_shard_keys` in `apps/picket-core/src/config/model.rs`, `MAX_SHARD_KEYS` in `crates/picket-bundle/src/domains.rs` |
| Names in memory that start alike when reversed, such as all below one domain | at most 33.5 million, as they share 8 of the 256 places for shards with other names; fewer if they spread unevenly | `crates/picket-bundle/src/hash.rs` |
| A file the edge fetches | 30 min; what it loads into memory, no larger than the bundle budget; cold pages, 16 GiB | `apps/picket-edge/src/core_client.rs`, `bundles/store.rs` |

There is no limit on the number of names in a list or a bundle as such. The shard limits were not reached here.

## Method

- **Runs:** each case on a GitHub runner of its own, x86-64 unless stated, with four CPUs and 16 GB. The real Core and
  the real edge ran as systemd services with their units' limits and environment, the edge on a simulated network.
  Core had one more log line for each build phase. All cases with 50 million names, except the full replacement, and
  the one with 32 million were run twice.
- **Memory** is anonymous memory of the one process, sampled every 20 ms. The generator, the script that uploaded the
  lists and the DNS client were other processes. No run had an out-of-memory kill.
- **Names:** 12 lists of different sizes, a tenth of the names in two of them, and 4,300 wildcard and regex rules.
  Names below a listed parent don't count. *Cheap:* hosts numbered below 3,000 domains. *Typical:* domains, hosts
  below shared domains and some random hosts, tuned to the 4.9 bytes a name takes in the table with real lists
  ([packed names](packed-names.md)). *Costly:* random hosts of 16 to 32 characters and random domains.
- **Answers:** in every bundle up to 20,000 listed names were all blocked, and none of 20,000 unlisted ones, also
  after updates, replacements, restarts and with cold storage.
- **Not on `1fd7ab025`:** the 720 MiB budget and the check without an SSD ran on `d42c716e7`, on another machine. The
  false hits were counted with Picket's filter code outside the edge.
- **Earlier commits did not get this far.** Before #2157 no build with 50 million names finished. Before #2209 the
  ranking had read 297 GB and written 240 GB when it was stopped after 1 h 51 min.

## Limits of these results

- No gateway, no real lists and no ordinary DNS traffic. Lists of long random names, as malware hosts often have, are
  closer to the costly mix.
- Lists were uploaded, not downloaded, and no provider lookups or explain requests ran beside the builds.
- One bundle for each edge. Several share the budget.
