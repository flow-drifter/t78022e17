# Hostname globs: decisions, pattern admission and memory

What reading hostname globs, `*.name` and domain regexes as hostnames (#1715) changes on the 114-feed
mix of `filter-capacity-baseline.md`: same files, formats and settings (names `exact`, addresses
kept). It changes no defaults.

## Patterns

| | Baseline `b98c7209` | With #1713's parser | With this change |
| --- | ---: | ---: | ---: |
| Patterns, each feed's own | 5,106 | 5,101 | 5,099 |
| Cost of all of them | 64.4 MiB | 64.28 MiB | 63.81 MiB |
| Left out at the default 32 MiB budget | 3,203 | 3,199 | 3,179 |
| Left out at 224 MiB | 0 | 0 | 0 |
| Unreadable lines | 600 | 600 | 600 |

- 128 globs move from text patterns to anchored regexes, and two domain regexes become keys.
- Patterns left out are counted when a bundle is built. They are no parse errors.
- Read as Plain, the list with 126 globs had 127 unreadable lines of 8,950 (1.42%, over the 1% gate).
  One is left (0.01%): `cms-clickmap-prod-*.*.`.

## Decisions

Each feed by itself, on the baseline's 59,475 names. #1713's parser changes none of them.

| Finding | Blocks gained | Blocks lost | Why |
| --- | ---: | ---: | --- |
| F08 globs | 0 | 51 | 43 names are below a match, which a mixed list covers only with `subdomains`. 8 need a star to cross a dot |
| F16 `*.name` | 0 | 0 | The only such line is in a Plain list, which read it so before |
| F18 regexes | 2 | 0 | Names below `gameforge.com`, whose regex matched nothing |

All 51 are in one feed. Other feeds of the mix still block 40. The other 11 are generated names
(`probe-x.mkt9338.com`).

Those names hardly meet globs, so the changed lines were also compared on every hostname in the files
(30.3 million, with repeats). With `exact`, 594 names stop matching:

| Why | Line and name pairs |
| --- | ---: |
| The text started inside a label: `affclick.online` for `click*.online` | 244 |
| A star would cross a dot: `ads.eu.msn.com` for `ads*.msn.com` | 214 |
| Below a match: `data.mistat.intl.xiaomi.com` for `mistat.*.xiaomi.com` | 89 |
| The name goes on after the ending: `click.onlineinsuranceusa.com` | 47 |

**One line loses names it was meant for.** `tags.*.greylabeldelivery.com` accounts for 170 of the 214:
its real names hold whole domains (`tags.seek.com.greylabeldelivery.com`), and a star that is a whole
label was one label. Another feed of the mix lists them all by name.

## A whole-label star as several labels

Since #1757 a star that is a whole label stands for one label or more. Measured on 114 public lists
of 2026-12-23 against 250.6 million Common Crawl hostnames, six top lists, the hostnames in the lists
themselves and about 1.2 million passive DNS names (at most 50,000 for one domain), with `exact`:

| | Names |
| --- | ---: |
| New matches | 356 |
| Of those, `tags.*.greylabeldelivery.com` | 315 |
| Of those, blocked by no other rule of the 114 lists | 24 |
| More, if a star inside a label crossed dots too | 221 |

- 45 lines have such a star, all in one list. Their pattern cost rises from 367,776 to 407,010 bytes.
- Stars inside a label stay there: `mkt*3.com` would match `mkt.163.com`, and `a*.api.bbc.co.uk` 95 more
  hosts.
- With `subdomains`, `reklama.*.ru` and `top100.*.ru` no longer cover what is below their matches,
  since a longer match may be a public suffix (`*.hosting.myjino.ru`). That loses 41 of the names
  (`www.reklama.tomsk.ru`). With `exact`, as that list is read by default, none.

## Looking for a glob's longest text

Since #2017 a glob's regex runs only on names that hold the longest text between its stars
(`.qualtrics.com` for `homedepot.*.qualtrics.com`), and no longer on all that hold what AdGuard's rule finds
in the regex (`qualtrics`). The 2,363 patterns of 114 public lists, 127 of them globs, against 403,490 names of
the Umbrella list and 16,510 made up to look like the globs, on an x86-64 development machine:

| | Before | Now |
| --- | ---: | ---: |
| Time a name, median of nine passes, in two runs | 775 and 815 ns | 577 and 416 ns |
| The fastest pass | 755 ns | 408 ns |
| `patterns.bin` | 896,024 bytes | 906,092 bytes |

- Every name matches the same patterns.
- The machine was busy, so read the times as "about half".
- The file grows by the wider length fields and the longer texts.

## Not measured

A full Core build and the edge process with this mix. The pattern cost differs by 0.5 MiB, below the
20 MiB such measurements vary by. #1716 repeats those once all parser changes are in.
