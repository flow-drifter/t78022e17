# Feed-local exceptions on real lists

Measured for issue [#1709](https://github.com/flow-drifter/t78022e17/issues/1709) with the bundle
format of [decision 0310](../decisions/0310-feed-local-exceptions.md): what the exclusions a block
carries cost, and whether the bundle decides as each list does alone.

## Conclusion

Exclusions cost next to nothing. In the 114-list mix the exceptions add nine keys to 19,731,652 and no
measurable memory. A lookup below a block with exclusions costs up to 0.2 µs more; others cost the
same. No exception lets a name through that its own list blocks, and three leave a block in place that
their list exempts. Each of the three is reported.

## Setup

- 114 public block lists fetched on 2026-12-22 (28.6 million rules), the corpus of the
  [capacity baseline](filter-capacity-baseline.md). Seven hold DNS exceptions: 447,128 rules, 334
  exceptions, of which 206 end in `^|` (names, some with a `*`).
- x86-64 development machine, release builds.
- "Without" is the same rules with the exceptions left out.

## Full mix

One bundle of all lists, built by Core and loaded by a test edge as in the baseline, with commit
`15982532` and the fix for #1727. The baseline is commit `b98c7209`.

| Pattern budget | | Bundle | Name keys | Patterns left out | Rules with exclusions |
|---:|---|---:|---:|---:|---:|
| 32 MiB | Baseline | 245.2 MiB | 19,733,392 | 3,203 of 5,106 | |
| 32 MiB | Feed-local exceptions | 245.6 MiB | 19,731,661 | 2,815 of 4,838 | 8 |
| 32 MiB | Without exceptions | 245.6 MiB | 19,731,652 | 2,815 of 4,838 | 0 |
| 224 MiB | Baseline | 262.3 MiB | 19,733,392 | 0 | |
| 224 MiB | Feed-local exceptions | 261.3 MiB | 19,731,661 | 0 | 8 |

- **Siblings kept:** the nine extra keys are names that a block with exclusions no longer prunes.
- **Memory:** the bundle with exceptions is 7 kB smaller than the one without, which is packing noise.
- **Against the baseline:** 268 exception patterns no longer take up the pattern budget, so at 32 MiB
  120 more block patterns fit, which is the 0.4 MiB. The 1 MiB `overrides.bin` is gone.

A manual feed can't hold an exception its block bundle can't apply, so the harness blanked 33 lines in
five lists. Those exceptions change nothing in the compiled bundle.

## Lookups and cold storage

The seven lists that hold exceptions, compiled, encoded and matched by the production code. Lookup
times are medians of 15 rounds of 18,000 lookups.

| Tier | Hot memory, without → with | Hot keys, without → with | Keys with exclusions |
|---|---:|---:|---:|
| Hot | 15,735,265 → 15,737,649 B (+2,384) | 241,576 → 241,585 | 20 |
| Cold | 12,673,368 → 12,674,895 B (+1,527) | 3 → 23 | 20 |

With cold storage the extra hot keys are the narrowed blocks themselves, which stay hot. In the full mix
another list blocks 12 of the 20 keys outright, so those need no exclusion. The largest set on a real
block has two exclusions.

| Lookup | Without | With |
|---|---:|---:|
| Unrelated name | 811 ns | 813 ns |
| Below a block with exclusions | 1,090 ns | 1,274 ns |

Exclusions are compared one by one. One block alone takes 0.25 µs with one, 0.58 µs with 16,
3.2 µs with 128 and 24 µs with 1,024, the most a block carries.

## Decisions

Each list was compiled with feed-local exceptions and again as one list that keeps its exceptions
as allows, which is how AdGuard reads it. Both were asked about names built from every exception:
the name itself, five fillings of each `*`, ordinary and unusual labels before it, text after it,
and every byte value in four positions, 358,778 lookups in all.

- **No unintended pass.**
- **658 extra blocks, all from three exceptions**: `@@||proto2ad.durasite.net^|` under
  `*ad.durasite.net^`, `@@||sax.sina.com.cn^|` under `||sax*.sina.`, and `@@||smartpixel.tv` under
  `/smartpixel.`. The blocks are wildcards, which carry no exclusions.
- All other `@@||name^|` and `@@|name^|` exceptions decide exactly as before, unusual labels
  included.

The scan finds 281 exceptions that some name could escape, 195 of them in AdGuard's list, nearly all
at names like `direct-specific.com.ad.10010.com`. The three above are the only ones that meet a
block at a name either rule names, so the alert leads with them and is informational for lists that
have only the others. A scan takes up to 1.0 s for a list.

Saving a list by hand runs the same scan. For AdGuard's 208,616 rules it raises Core's memory by
138 MiB while it runs, about 690 bytes a rule. A file with more than 500,000 rules and any exception is
refused before the scan.

## Updates of a list

For #1765 and #1754. After an update, core looks for the exceptions the bundle can't apply. Before, an
incremental build looked at all of the bundle's exceptions, but met those it can't look up by name
(regexes, wildcards) only with the keys that had changed. Now it looks only at the lists that changed,
against all of their rules.

The 114 lists in one bundle, built by commit `29df0748` (before) and by the change. Each row is one
incremental build, in milliseconds. The runs overlapped with other work on the machine, so only the
direction counts.

| Update | Before | Now | Of which the scan |
|---|---:|---:|---:|
| AdGuard's list (208,624 lines) loses 200 lines | 4,893 | 2,848 | 1,401 |
| A list of 467,196 lines loses 200 | 4,991 | 2,126 | 1,144 |
| A list of 144,115 lines loses 100 | 4,103 | 1,733 | 688 |
| A list of 40,025 lines loses 10 | 2,939 | 1,602 | 53 |
| A list without exceptions gains 5,000 names | 5,050 | 2,180 | 1 |

- **Counts stay right.** Before, `@@||smartpixel.tv` went from 97,600 cancelled blocks to 3 when its list
  lost 200 other lines.
- **The first build** scanned in 4.0 s of about 380 s and stopped at its work limit, so counts were lower
  bounds. The next section ends that.
- **Own names.** Three exceptions are marked as blocked at their own name, before two: the third is
  `@@||smartpixel.tv`, which a scan that stopped early missed. 43 are left undecided, before 53.

## Finishing the scan

The scan never finished on these lists. A step may spend 50 million work units, and preparing the block
patterns takes several times that, however few exceptions there are. The exceptions now meet the block
patterns a page of patterns per step, and the whole scan may spend 2 billion units instead of 500 million.

The 114 lists in one bundle, on `916b140b` (before) and with the change. Each is one run on a machine with
other work, so the times only show that neither got worse.

| | Before | Now |
|---|---:|---:|
| Exceptions reported | 334 | 291 |
| ... of them with an exact count | 0 | 291 |
| ... of them undecided | 43 | 0 |
| Fresh build | 414 s | 299 s |
| Core's peak memory in it (RSS) | 302 MiB | 280 MiB |
| AdGuard's list loses 200 lines: build | 4.1 s | 3.4 s |
| A list without exceptions gains 5,000 names: build | 3.2 s | 3.0 s |

- **Work.** The whole scan takes 0.79 billion units in 65 steps, the longest 0.2 s: 0.39 billion for 334
  exceptions against 1,850 block patterns, and 0.40 billion for the 54 that no key stands for against the
  444,000 keys of the lists that have them. In one step the first part would need about 340 million.
- **What each list needs alone:** AdGuard's 234 million, the others at most 39 million. The check of a
  manual feed's save may spend 500 million, before 200 million.
