# What patterns cost a lookup

A bundle's pattern budget bounds memory, not time. This is what patterns cost one lookup on the edge
(`PatternSegment`), and why a bundle also limits what an ordinary name can make it run
(`crates/picket-rules/src/admission.rs`). Medians on GitHub's runners, arm64 / x86-64, one thread, with the
default budget of 224 MiB, of which 168 MiB admit patterns.

**Before the limits**

| Patterns | Kept | Of the 168 MiB | Ordinary name | Name of 240 bytes | Name of escaped bytes |
| --- | --- | --- | --- | --- | --- |
| 114 public lists: 2,396 | all | 1.7 % | 0.3 / 0.3 µs | 6 / 8 µs | 15 / 20 µs |
| A Pi-hole user's list (pi-hole/pi-hole#2281): 20,620 regexes | 10,040 / 10,006 | 100 % | 0.3 / 0.3 µs | 1.7 / 1.9 µs | 2.2 / 2.5 µs |
| 60,000 short texts that nothing filters (`a*b*c*d^`) | all | 9 % | 2.7 / 2.5 ms | 18 / 18 ms | 50 / 51 ms |
| 10,000 texts of 60 separators that start alike | all | 5 % | < 0.1 µs | 0.1 µs | 248 / 129 ms |

**With them**

| Patterns | Kept | Ordinary name | Name of 240 bytes | Name of escaped bytes |
| --- | --- | --- | --- | --- |
| 114 public lists | as before | as before | as before | as before |
| The Pi-hole list, now that a regex which is only a text is read as one | all, 7 % of the 168 MiB | 0.1 / 0.1 µs | 0.8 / 0.8 µs | 1.4 / 1.5 µs |
| 60,000 short texts that nothing filters | 1,000 | 43 / 53 µs | 0.3 / 0.4 ms | 0.8 / 1.2 ms |
| 10,000 texts of 60 separators | none | | | |
| 10,000 texts of 8 separators that start alike | 1,000 | < 0.1 µs | 0.1 µs | 6.3 / 4.7 ms |
| 61,000 texts with every piece of `http://www.` and `.com` | 4,000 | 40 / 41 µs, under `.com` 105 / 117 µs | 1.3 / 1.2 ms | 3.4 / 2.3 ms |

**The limits, and the most in the two real sets**

| Limit | Value | 114 lists | Pi-hole list |
| --- | --- | --- | --- |
| Patterns that nearly every name runs: no text of 3 bytes to search for first, or a piece of `http://www.` | 1,000 | 5 | 3 |
| Patterns whose text to search for starts with the same 8 bytes | 1,000 | 62 | 34 |
| Separators in one text | 8 | 1 | 0 |

- Rules for every name (`*$denyallow=…`) count among the first. They take nothing of the budget.
- Only the blocks of a block bundle are limited. An exception, or a rule of an allow bundle, is never left out for
  these limits, since without it an allowed name would be blocked. Nor is a rule of a lookup scope, whose name could
  be sent to a provider that mustn't have it. In a block bundle the only
  ones that lookups run are those with `$dnsrewrite`, and Core refuses the update of a feed with too many of them
  (`docs/benchmarks/feed-update-limits.md`). What the rules of an allow bundle or a
  scope cost a lookup isn't limited.
- A bundle holds 65,536 patterns in all, exceptions first and then in its order. What is past that has no effect, and
  a critical alert says so, with the feed that lost most to it. An allow bundle or a lookup scope with more isn't
  built, and keeps its last version. So does a lookup scope, or a block bundle that is a lookup exclusion, whichever
  limit leaves out a rule. An allow bundle goes on without a pattern that is past the budget: the names stay blocked,
  and an alert says so. If it is a lookup exclusion too, these names can be sent to the lookup provider.
- Core reads at most 200,000 patterns for a bundle, and doesn't build it with more. The build of 198,000 from three
  feeds took the whole test process to 0.75 GiB, replay after it to 0.9 and explain to 1.1 (x86-64, development
  profile, one run).
- The limits are for each start of a text. A list made for one name can hold 1,000 patterns for each of the
  many starts in it, and other names cost nothing more. See below.
- The times are for stand-ins of the two real sets, with the same forms and similar lengths and other letters. The
  real ones lose nothing by the limits either.
- A smaller budget bounds no time. With 16 MiB, 46,260 of the short texts still fit.
- All regexes of the Pi-hole list are a text with at most one anchor (`name\.com$`, `^name\.`). Each is matched and
  charged like that text, under 1 KiB. Until then it had an automaton and was charged about 17 KiB, so half of the
  list was over the budget. A regex with more in it, `(^|\.)name\.com$` too, still is.
- Not limited: regexes that the edge has to compile itself. 241 made to be slow fill the budget, cost an
  ordinary name 0.1 ms and one of 240 bytes 1.6 s. The 114 lists have one or two such regexes.

**How long a start**

`||www.name` without `^`, `name^` and `||*.name^` are patterns, so a list of names written like that has many that start
alike. No list is today. If the 45 of the 114 lists with 1,000 to 65,536 names were, this many would lose rules:

| Start | `\|\|name` and `name^` | `\|\|*.name^` | `www.google.com`, a list made for it | `connectivitycheck.gstatic.com`, the same |
| --- | --- | --- | --- | --- |
| 5 bytes | 4 lists, 11,569 rules | 12 lists, 33,740 | 0.82 / 0.85 ms, 31,000 patterns run | 3.0 / 3.3 ms, 64,536 |
| 6 | 3 lists, 4,443 | 4 lists, 11,569 | 1.06 / 1.09 ms, 40,000 | the same |
| 7 | 2 lists, 2,556 | 3 lists, 4,443 | 1.27 / 1.27 ms, 48,000 | the same |
| **8** | 2 lists, 1,575 | 2 lists, 2,556 | 1.46 / 1.50 ms, 55,000 | the same |

- About 3 ms is the most for a name with these patterns (`text*a*b*c^`), whatever the start: a longer name has room for
  more starts, but a bundle holds at most 65,536 patterns. Texts that nearly match for long can cost more each.
- For other names the length hardly matters. A list with the best starts makes an average one of 47,746 public names
  run about 7,600 patterns with 8 bytes and 7,200 with 5, which is about 0.2 ms (worked out, not timed).
