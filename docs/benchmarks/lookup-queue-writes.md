# What the lookup queue writes

Issue #3011. What a queued lookup writes to `core.db`, counted from the commits and pages in its write-ahead log (WAL), and what
names cost that wait for a provider without a route.

Debug build of Core in a test on a shared x86-64 machine. 200 new names, 50 lookups per second, re-checks on, a module in memory that
answers after 30 ms. One run for each version. The numbers are KiB of log per name, without checkpoints.

| Commit | Clean, before | Clean, after | Blocked, before | Blocked, after |
|---|---|---|---|---|
| Admission, shared by a batch of the query log | 2 | 1 | 2 | 1 |
| Claim: the dispatcher takes the row | 12 | 8 | 12 | 8 |
| Verdict and the end of the row's work, in one transaction | 40 | 32 | 66 | 56 |
| Claim of the Block, about 10 at a time | | | 1 | 1 |
| Alert, one for each Block | | | 84 | 85 |
| Evidence copied to the alert | | | 33 | 33 |
| Sum | 54 | 41 | 198 | 185 |

- A clean lookup takes two commits of its own, a blocked one about four. `metrics.db` adds about 1.5 commits and 11 KiB. The DNSSEC
  audit, if it is on, adds about 33 KiB for the same query.
- The saving is one index. `lookup_queue_next(next_at)` was the beginning of `lookup_queue_order(next_at, class)`, and every query that
  used it takes the other one with the same search. That one is needed: the dispatcher reads it at each pass, and rows wait for days for their re-checks.

**No route to the provider**, 600 names waiting:

| | Before | After |
|---|---|---|
| Time watched | 62 s | 64 s |
| Lookups tried | 1,233 | 3 |
| Commits to `lookup_queue` after the names were admitted | 1,795 | 4 |

## What stays as it is

- **The claim's commit.** It clears what was asked since the last claim, so that work admitted during the call keeps its own due time.
  Without the write, that would have to be kept in memory beside the table.
- **One commit for each verdict.** At 50 per second they come 20 ms apart, so sharing one needs a delay, and a kill in that time would lose
  answers that had come already.
- **One commit for each alert.** Sharing one helps only when many Blocks come at once, and a failure would hit all of them.
