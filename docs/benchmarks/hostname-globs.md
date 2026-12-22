# Hostname globs: pattern admission and memory

What reading hostname globs, `*.name` and domain regexes as hostnames (#1715) costs the pattern
engine. It changes no defaults.

## Findings

- **It costs no more than before.** The mix's patterns need 39.6 MiB instead of 40.1 MiB. At the
  default 32 MiB pattern budget 1,108 patterns are left out instead of 1,144.
- **Only 131 lines change** in 115 lists: 128 globs, one `*.name` and two domain regexes. The regexes
  become keys and leave the pattern engine.
- **A Plain list of such names is no longer refused.** The one with 126 globs had 127 unreadable lines
  of 8,950 (1.42%, over the 1% gate). One is left (0.01%): `cms-clickmap-prod-*.*.`.

## Measurements

115 public lists downloaded on 22 December 2026 (one is a repeat), each read whole in its detected
format with address rules on. The patterns of all lists, without duplicates, are admitted as one block
bundle does it (`picket_rules::matcher::pattern_admission`).

| | Parser version 2 | Parser version 3 |
| --- | ---: | ---: |
| Detected as Adblock / Plain / Hosts | 35 / 71 / 9 | 34 / 72 / 9 |
| Unreadable lines | 596 | 596 |
| Different pattern rules | 3,296 | 3,294 |
| Cost of all of them | 40.10 MiB | 39.61 MiB |
| Left out at a 32 MiB budget | 1,144 | 1,108 |
| Left out at 108 MiB or more | 0 | 0 |
| Patterns too large to build | 0 | 0 |

Patterns left out are counted when a bundle is built. They are no parse errors.

The cost of the list with 126 globs, read as Plain: 2.05 MiB with `subdomains`, about 17 KiB each.
`[^.]` for a star costs up to 15% more than a class of ASCII bytes. It is kept because it is what a
label can hold.

The admission order is the lists' order here and the build's order in a bundle, so which patterns are
left out differs from a real build. The totals do not.

## Not measured

A full Core build and the edge process with this mix: only 0.5 MiB of patterns differ, less than the
20 MiB such measurements vary by. #1716 repeats those once all parser changes are in.
