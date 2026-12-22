# Filter capacity and decisions after the parser and compiler changes

The final comparison for #1706 and the evidence for the default budgets in #1716. It repeats the
[baseline](filter-capacity-baseline.md) on `main` at `29df0748b41eb52058ab06c76c7e72aed719b8d5`, after #1707 to #1715, #1727 and
#1730.

**These are x86-64 results from a development machine. They are not Cloud Gateway Fiber results.** The
checks that need a gateway are in #1755.

## Findings

- **No name passes that a list on its own would block**, and none is blocked by the bundle alone, in the
  full mix. Checked on 399,198 names at the old settings and at the new defaults.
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

- **512 MiB** keeps the process at 524 MiB or less while every shard is replaced, almost 200 MiB below
  `MemoryHigh` ([edge memory limits](edge-memory-limits.md)). 384 MiB is too small for the mix with
  5 million more names. 600 MiB and more is not safe.
- **What 512 MiB costs:** when a profile change and a full replacement arrive together, the edge uses its
  degraded mode, in which answers can briefly differ during the switch. Three runs completed with the
  process at up to 508 MiB (`cd45e38e`). At 576 MiB the same change ran normally.
- **224 MiB** holds the mix with room to grow. It admits 168 MiB of pattern cost. The mix needs a budget of
  97 MiB to stay below the 80% warning, by Core's own estimate. A budget is a limit: only the patterns a
  bundle has take memory.
- **Core** reached 737 MiB with explain requests run eight at a time, inside a 2 GiB limit.

## Capacity

The 114-list mix in one block bundle, 224 MiB pattern budget unless stated.

| | Baseline | Old settings | New defaults |
| --- | ---: | ---: | ---: |
| Name keys | 19,733,392 | 19,731,715 | 19,546,850 |
| Patterns | 5,106 | 4,828 | 4,601 |
| Bundle | 262.3 MiB | 260.7 MiB | 249.7 MiB |
| Bundle at a 32 MiB pattern budget | 245.2 MiB | | 235.4 MiB |
| Patterns left out at 32 MiB | 3,203 | | 2,523 |
| Edge process, first load | 265 MiB | 263 MiB | 251 MiB |
| Edge process, pattern replacement | 293 MiB | 288 MiB | 281 MiB |
| Core, highest RSS in a fresh build | 306 MiB | 323 MiB | 301 MiB |
| Import | 198 s | 161 s | 164 s |
| Fresh build | Over 2 hours, or 365 s with a local change | 248 s | 235 s |
| One wildcard added | 4 s | 3.4 s | 3.2 s |
| 50,000 names added | 24 s | 4.1 s | 4.1 s |
| Every name rebuilt, bundle in use | Unfinished after 89 minutes | 293 s | 277 s |

- **Old settings** read names exactly and keep bare addresses, as the baseline did. **New defaults** are
  what a new import gets: the detected format, subdomains covered for Plain lists, and bare addresses
  ignored in lists of names.
- Every list was downloaded from a local HTTPS server and imported as a downloaded feed. The baseline
  used manual feeds with a downloaded feed's rule policy. Its parser read both kinds alike.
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

| Lists | Names | Blocked by a list only | Blocked by the bundle only |
| --- | ---: | ---: | ---: |
| All 114, old settings | 399,198 | 0 | 0 |
| All 114, new defaults | 399,198 | 0 | 0 |
| The seven with exceptions | 62,259 | 0 | 3 |
| AdGuard DNS filter alone | 62,259 | 0 | 246 |

- The names include up to 2,500 from each list with a name below each, and names built from every
  exception. As a control, comparing the bundle with lists read at other settings found 6,550 differences.
- **No unintended pass.** Every extra block has an exception that Core reports as not applied.

### Exceptions that are not applied

Core lists **all 334 exceptions** of the mix as not applied to some block of their list.

| Cause | Exceptions |
| --- | ---: |
| The block is a wildcard or regex, which carries no exclusions | 270 |
| The exception is a wildcard with no fixed name | 62 |
| The exception is a regex | 2 |

For almost all of them this only concerns invented names. AdGuard's `||direct-specific.com` has no end
marker, so it also blocks `direct-specific.com.` in front of any exempted name. That accounts for 232 of
the 246 extra blocks with AdGuard alone.

**Three leave a name blocked that they name themselves:** `@@||proto2ad.durasite.net^|`,
`@@||sax.sina.com.cn^|` and `@@||smartpixel.tv`. In the full mix other lists block these names anyway.
Core does not mark the third as meeting a block at its own name (#1754).

### Three effects, counted apart

| Effect | Full mix, new defaults | AdGuard alone |
| --- | ---: | ---: |
| Exceptions not applied: extra blocks | 0 of 407,179 names | 246 of 62,259 names |
| Pattern budget at 32 MiB: blocks lost | 17 of 59,475 names | Not measured |
| Checking the whole answer: extra blocks | 0 of 239 names | 40 of 239 names |

**Checking the whole answer** is a policy choice (#1708), not an error. An exception for the query no longer
stops the list from checking the aliases and addresses in the answer. Real answers for the 239 names the
exceptions name were recorded over Cloudflare DoH. With AdGuard alone, 38 of the 40 extra blocks come from
the first alias, one from the second and one from an address. With the seven lists it adds five, and with
all 114 at the old settings two. These names were chosen because an exception names them, so the counts say
nothing about ordinary traffic.

## A correction, incremental and fresh

In AdGuard's list, 60 exceptions were removed, and 60 cancellations, 60 exceptions and 20 blocks added.
Another list changed too, near the same names. Core took both in one incremental build. A new bundle was
then built fresh from the same lists.

| Lists | Names compared | Around the edits | Different decisions |
| --- | ---: | ---: | ---: |
| The seven with exceptions | 403,737 | 2,149 | 0 |
| All 114 | 407,179 | 5,356 | 0 |

Both bundles also agreed with each edited list on its own, apart from the three known names in the smaller
setup.

## Cold storage

Two bundles shared one list, and one of them asked for cold storage. That bundle's 1,759 names were cold.
The other had no cold shards and kept all of them in memory. Both blocked as expected.

## Not covered

- Rollback at this scale. The activation gates in CI cover it with small bundles.
- Lookup scopes and historical attribution in Core at this scale.
- Drive failure, and everything else that needs a gateway (#1755).
- Two full-size bundles do not fit reliably in the edge's memory (#1752).
