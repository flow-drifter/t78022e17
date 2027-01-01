# Alternatives for a bundle's patterns

What else was tried for wildcards, text rules and regexes, and why it was not done. Measured on 22 December
2026 for #1706 with offline prototypes on the 114 public lists of the
[capacity baseline](filter-capacity-baseline.md): the first two sections on `078a2101`, the browser text on
`f155b755`, the rest on `3a38404d`.

**These are x86-64 results from a development machine, not from a Cloud Gateway Fiber.** Every pattern had
an automaton then. Text and wildcard rules no longer do ([text patterns](text-patterns.md)), so the times and
sizes below are larger than today's. The conclusions still hold, except where noted.

## Splitting `patterns.bin`

**Keep one file for each bundle.** Names are split into shards by a hash, and a lookup reads one of them. A
pattern can match any name, so each lookup has to search every group of patterns.

5,104 patterns, split by a hash of their text. Medians of 15 rounds for the patterns alone:

| Groups | Mean file | Loaded, all | Name that no list has | Name from a list | Name made for a pattern |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 20.53 MiB | 28.44 MiB | 3.97 µs | 4.13 µs | 5.70 µs |
| 4 | 5.13 MiB | 28.82 MiB | 4.79 µs | 4.92 µs | 6.41 µs |
| 8 | 2.57 MiB | 28.98 MiB | 5.57 µs | 5.70 µs | 7.40 µs |

The gain would be smaller updates, since a changed pattern replaces the whole file. Little of it is left: for the
114 lists the file had 906,092 bytes when last measured ([hostname globs](hostname-globs.md)).

## Exclusions on wildcard blocks

A wildcard block carries no exclusions ([decision 0310](../decisions/0310-feed-local-exceptions.md),
`pattern_block`). Giving them to AdGuard's `*ad.durasite.net^` and `||sax*.sina.` would unblock the two names that
its own exceptions name. The cost was in updates: with this list alone, an edit of one such exception made
3,863,037 to 3,863,315 bytes of new data instead of 5,349 to 5,584, because it replaced the patterns.

**The size speaks less against it now,** since the file of all 114 lists is under 1 MB. But few rules would gain,
and in the full mix other lists block both names.

## Text that is meant for browsers

Lists made for browsers hold text such as `_486x60.`, which finds ad sizes in the path of a URL. DNS sees only
the name. Of one list (Ultimate Ad Filter), 230 such texts were compared with 20,528,339 names from all lists:

| | Texts | That match at least one name |
| --- | ---: | ---: |
| All | 230 | 13 |
| Of these, in EasyList's file of ad sizes | 190 | 1 |

- The one match is `/160x600.` on `160x600.exad.me`, which another list names itself.
- **They stay DNS rules where a name can match them.** 214 of the 230 match a made-up name of letters, digits,
  hyphens and underscores. Text that no hostname or address can hold is a browser rule since
  (`docs/hostname-policy.md`, "Which rules go where", rows 1 and 8).
- **Rules that start with `://` are of use in DNS.** All lists had 62 that were patterns, 44 of them different. These
  had 6,344 matches with the names above. Row 11 covers their form now.

## A name without its end, or with a dot at its end

- **`||example.com`:** 149 rules name 97 complete hosts. They matched 178 of the names above, and `||example.com^`
  matches the same 178. It no longer matches `example.company`. Row 10 reads them so.
- **`||adservice.google.` stays text.** It matches 242 names, such as `adservice.google.com.br`. With the
  dot taken off, 148 such rules (132 different ones) lost 2,905 names and matched 151 others.

## A smaller cache for slow regexes

A cache of 16 KiB for regexes that the edge builds itself saved 1.52 MiB. Names made for regexes then took
2.18 µs instead of 1.23. The limit is 256 KiB (`LAZY_CACHE`). The 114 lists now have one or two such regexes
([what patterns cost](pattern-work.md)), so there is little left to save.
