# Filter capacity and decisions after the parser and compiler changes

The final comparison for #1706 and the evidence for the default budgets in #1716. It repeats the
[baseline](filter-capacity-baseline.md) after #1707 to #1715, #1727 and #1730. The capacity figures and the
bundle checks ran on this pull request's commit `10fe27a2`, with its own defaults and the service limits of
#1744. The parser comparison, the smaller setups and the correction ran on `main` at `29df0748`.

**These are x86-64 results from a development machine. They are not Cloud Gateway Fiber results.** The
checks that needed a gateway have [results of their own](cloud-gateway-fiber.md).

## Findings

- **No name or address passes that a list on its own would block**, and none is blocked by the bundle
  alone, in the full mix. Checked on 399,198 names and more, at the old settings and at the new defaults.
- **A correction decides alike** in an incremental and a fresh build.
- **Core builds the full mix in about four minutes.** The baseline did not finish in two hours.
- **The bundle is slightly smaller:** 249.7 MiB at the new defaults, against 262.3 MiB.
- **At the old 32 MiB pattern budget, 17 of 59,475 names were not blocked** although a list blocks them.
  At 224 MiB there were none.

## Defaults

| Default | Before | Now |
| --- | ---: | ---: |
| Bundle budget per edge | 384 MiB | 512 MiB |
| Pattern budget per bundle | 32 MiB | 224 MiB |
| Overlay budget, the edge's own fallback | 4 MiB | 16 MiB, as Core sends |

Budgets that are set explicitly are kept. The shared library fallback stays at 32 MiB. The other limits
are unchanged.

- **512 MiB** keeps the process at 517 MiB or less while every shard is replaced, 200 MiB below
  `MemoryHigh` ([edge memory limits](edge-memory-limits.md)). The planner refuses the mix with 5 million
  more names at 384 MiB: its first load needs 387 MiB and a pattern change 411.
- **What 512 MiB costs:** when a profile change and a full replacement arrive together, the edge uses its
  degraded mode, in which answers can briefly differ during the switch. Three runs on `cd45e38e` completed
  with the process at up to 508 MiB. One run at 576 MiB used the normal mode.
- **224 MiB** holds the mix with room to grow. It admits 168 MiB of pattern cost. The mix needs a budget
  of 97 MiB to stay below the 80% warning, by Core's own estimate. A budget is a limit: only the patterns
  a bundle has take memory.
- **Core** reached up to 670 MiB with explain requests run eight at a time, inside its 2 GiB limit.

## Capacity

The 114-list mix in one block bundle, 224 MiB pattern budget unless stated.

| | Baseline | Old settings | New defaults |
| --- | ---: | ---: | ---: |
| Name keys | 19,733,392 | 19,731,715 | 19,546,850 |
| Patterns | 5,106 | 4,828 | 4,601 |
| Bundle | 262.3 MiB | 260.7 MiB | 249.7 MiB |
| Bundle at a 32 MiB pattern budget | 245.2 MiB | | 235.4 MiB |
| Patterns left out at 32 MiB | 3,203 | | 2,523 |
| Edge process, first load | 265 MiB | 263 MiB | 252 MiB |
| Edge process, pattern replacement | 293 MiB | 288 MiB | 275 MiB |
| Edge process, every shard replaced | 503 MiB | 517 MiB | 501 MiB |
| Core, highest RSS in a fresh build | 306 MiB | 334 MiB | 310 MiB |
| Core, explains eight at a time | 788 MiB | 670 MiB | 640 MiB |
| Import | 198 s | 158 s | 160 s |
| Fresh build | Over 2 hours, or 365 s with a local change | 242 s | 225 s |
| One wildcard added | 4 s | 3.3 s | 3.1 s |
| 50,000 names added | 24 s | 3.8 s | 3.9 s |
| Every name rebuilt, bundle in use | Unfinished after 89 minutes | 282 s | 268 s |

- **Old settings** read names exactly and keep bare addresses, as the baseline did. **New defaults** are
  what a new import gets: the detected format, subdomains covered for Plain lists, and bare addresses
  ignored in lists of names.
- Every list was downloaded from a local HTTPS server and imported as a downloaded feed. The baseline used
  manual feeds with a downloaded feed's rule policy. Its parser read both kinds alike.
- The new runs add one small feed with a single wildcard, used for the pattern changes. It is left out of
  the pattern counts, except that 2,523 is out of 4,602.
- A second bundle of the same size was refused at 512 MiB, because the change would peak at 554 MiB. The
  first kept working.
- Core ran its explain requests inside a 2 GiB service limit. The builds had no limit.
- Edge figures are process memory, sampled every 100 ms. Times are approximate, because other work was
  running on the machine.

## Old parser against new

Per list, before anything is compiled, on the baseline's 59,475 names. The counts add up the decisions of
all lists.

| Settings | Lists that decide differently | Blocks gained | Blocks lost |
| --- | ---: | ---: | ---: |
| Old settings | 5 | 2 | 54 |
| New defaults | 78 | 66,413 | 56 |

- **Lost, both:** 51 in one list whose globs now stay within one label (#1715), and `localhost` in three
  hosts lists (#1714).
- **Lost, new defaults only:** two single-label names in a list now read as Adblock (#1713).
- **Gained, old settings:** two names under a regex that is now recognised (#1715).
- **Gained, new defaults:** 66,397 are below a name the old parser read too, so they come from covering
  subdomains. 14 come from the list now read as Adblock, and two from globs and regexes now read as names.
- #1742 reported 66,202 gained. The other 211 come from #1732, which merged separately: 210 in a list now
  detected as Plain, and one name covered by a glob.

## The bundle against each list on its own

Each list was matched alone, with its exceptions as plain allows. That uses none of the code that turns
exceptions into exclusions. The bundle is the one Core published and an edge stored. A name should be
blocked by the bundle exactly when some list alone blocks it.

| Lists | Checked | Blocked by a list only | Blocked by the bundle only |
| --- | --- | ---: | ---: |
| All 114, both settings | 399,198 names from the lists | 0 | 0 |
| All 114, both settings | 4,948 names built from exceptions | 0 | 0 |
| All 114, both settings | 403 names and 2,790 addresses, see below | 0 | 0 |
| The seven with exceptions | 62,259 names | 0 | 3 |
| AdGuard DNS filter alone | 4,948 names built from exceptions | 0 | 256 |

- **Names from the lists:** up to 2,500 of each list, and a name below each.
- **Names from exceptions:** each exception's own name, fillings of each `*`, and names below, above and
  beside it. They cover 311 of the 334 exceptions. The other 23 need characters that a hostname cannot
  have, such as `?`, `&` or `/`. The seven lists were checked with the baseline's names and an earlier set
  for 274 exceptions. Their correction test below uses the full set.
- **Addresses and answers:** addresses in and next to every address rule, and every alias and address in the
  recorded answers described below. A final answer blocks when any of its targets does, so these decide
  whole answers too.
- **Control:** comparing the bundle with lists read at other settings found 6,550 differences.
- **Limits of the check:** both sides use the same parser and the same rule matching, so a mistake shared by
  both would not show. Rules limited to a client or record type were not exercised.
- **No unintended pass.** Every extra block has an exception that Core reports as not applied.

### Exceptions that are not applied

Core lists **all 334 exceptions** of the mix as not applied to some block of their list.

| Cause | Exceptions |
| --- | ---: |
| The block is a wildcard or regex, which carries no exclusions | 270 |
| The exception is a wildcard with no fixed name | 62 |
| The exception is a regex | 2 |

For almost all of them this only concerns invented names. AdGuard's `||direct-specific.com` has no end
marker, so it also blocks `direct-specific.com.` in front of any exempted name. That accounts for 242 of
the 256 extra blocks with AdGuard alone.

**Three leave a name blocked that they name themselves:** `@@||proto2ad.durasite.net^|`,
`@@||sax.sina.com.cn^|` and `@@||smartpixel.tv`. In the full mix other lists block these names anyway.
Core does not mark the third as meeting a block at its own name (#1754).

### Three effects, counted apart

| Effect | Full mix, new defaults | AdGuard alone |
| --- | ---: | ---: |
| Exceptions not applied: extra blocks | 0 of 4,948 names from exceptions | 256 of 4,948 names from exceptions |
| Pattern budget at 32 MiB: blocks lost | 17 of 59,475 names | Not measured |
| Checking the whole answer: extra blocks | 0 of 239 names | 40 of 239 names |

**Checking the whole answer** is a policy choice (#1708), not an error. An exception for the query no longer
stops the list from checking the aliases and addresses in the answer. Real answers for the 239 names the
exceptions name were recorded over Cloudflare DoH. With AdGuard alone, 38 of the 40 extra blocks come from
the first alias, one from the second and one from an address. With the seven lists it adds five, and with
all 114 at the old settings two. These names were chosen because an exception names them, so the counts say
nothing about ordinary traffic.

## A correction, incremental and fresh

Several rounds of edits were made, each from the original lists. In each, AdGuard's list lost 60 exceptions
and gained 60 cancellations, 60 exceptions and 20 blocks, and another list changed near the same names. The
next round therefore also took back the edits before it. Core took both lists in one incremental build. A
new bundle was then built fresh from the same lists.

| Lists | Names compared | Around the edits, including those taken back | Different decisions |
| --- | ---: | ---: | ---: |
| The seven with exceptions | 409,053 | 6,392 | 0 |
| All 114 | 418,286 | 14,768 | 0 |

Both bundles also agreed with each edited list on its own. The only extra blocks were at `smartpixel.tv` in
the smaller setup.

## Cold storage

Two bundles shared one list, and one of them asked for cold storage. That bundle's 1,759 names were cold.
The other had no cold shards and kept all of them in memory. Both blocked as expected.

## Not covered

- A temporary exception layer over its own 32 MiB limit at this scale. A block bundle no longer needs a
  layer for its exceptions. An edge test covers the limit
  (`gateway_uses_the_published_pattern_budget_without_raising_the_layer_limit`).
- A first build with cold storage while its dry run is pending. A restart with cold storage and drive failure
  were measured later ([results](cloud-gateway-fiber.md#ssd-failure)).
- Rollback, Core's safety checks, regex recompilation, lookup scopes and historical attribution at this scale.
  They were measured later, with generated names ([results](full-size-checks.md)).
- Everything else that needs a gateway. It was measured later ([results](cloud-gateway-fiber.md)).
- Two full-size bundles. They are measured with the edge's [allocator setting](edge-allocator.md) (#1752).
