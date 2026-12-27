# The limits on a feed's update

Core refuses an update that would leave a feed with more than it can hold for one feed (gate `too_large`). Are the
limits far from real lists, does Core stay within its memory at them, and what does the check cost?

**Conclusion.** Real lists are far below every limit, and host names aren't limited in number, also those in hosts format
(`0.0.0.0 example.com`). At the limits the largest runs stay within the 2 GiB of Core's service.

## Real lists

The most in one of 114 public DNS lists (29 million DNS and IP address rules together, equal rules of a list counted
once), and in the Emerging Threats Open rules as one feed:

| | Most in one list | Limit |
|---|---:|---:|
| Rules at one name, address or pattern | 5 | 1,000 |
| IP address rules (addresses and ranges) | 629 | 2,000,000 |
| Bytes of patterns and regular expressions with their options | 31,669 | 8,388,608 |
| Bytes of what conditions list (`$denyallow`, `$client`, `$ctag`, `$dnstype`), at least 8 for each rule | 0 | 8,388,608 |
| Suricata signatures, with the disabled ones | 72,818 | 500,000 |
| Names, record types, clients and tags in the conditions of rules for one name or address, or for patterns that run together | 1 | 10,000 |
| Conditions that `$badfilter` rules can add to other rules | 0 | 25,000 |
| Exceptions with `$dnsrewrite` for patterns that nearly every name runs | 0 | 1,000 |
| Exceptions with `$dnsrewrite` for patterns whose text to search for starts alike | 0 | 1,000 |

The last four rows also cover 21 public allow lists and browser lists. Other exceptions aren't limited: a list made
from others can have many thousand such as `@@www.example.com`, which are patterns that start alike.

None of the 114 lists has a DNS rule with a condition. Their 98 lines with `$denyallow` are for browsers and have 43 KB together.

## Many host names

One feed of 5,000,000 different names in hosts format, on `main` and with the check, in turns on one runner, twice each:

| | `main` | With the check |
|---|---:|---:|
| Time to apply | 45.3 s, 45.5 s | 45.3 s, 46.6 s |
| Peak memory | 400 MiB | 400 MiB |

As `||name^`, three times each: 50.0 s, 50.0 s and 50.1 s on `main`, 50.1 s, 50.1 s and 50.4 s with the check, all with
a peak of about 350 MiB.

## At the limits

Peak of the whole process, with the test server that holds the file.

| Update | Result | File | Peak | Time |
|---|---|---:|---:|---:|
| Emerging Threats Open | applied | 46 MiB | 244 MiB | 3 s |
| 1,900,000 IP addresses | applied | | 192 MiB | 9 s |
| 2,000,000 IP addresses | applied | | 202 MiB | 8 s |
| 2,000,001 IP addresses | refused | | 203 MiB | 8 s |
| 500,000 signatures of 200 bytes, compared with as many of a held update | held | 99 MiB | 884 MiB | 5 s |
| The same with signatures of 500 bytes, near the download limit | held | 242 MiB | 1,595 MiB | 8 s |

The server holds the file once, and twice while it sends it: up to 200 MiB of the row with 884 MiB and up to 480 MiB of the
one with 1,595 MiB are the test's.

A build with a feed at the limit of conditions, 690 rules of 2,010 names each:

| The rules are | Peak | Build |
|---|---:|---:|
| patterns | 599 MiB | 2.4 s |
| all at one name | 251 MiB | 1.7 s |
| each at a name of its own | 134 MiB | 0.5 s |

Many short conditions, peak of the whole process, unoptimised and on another x86-64 machine:

| Feed | Update | Build |
|---|---:|---:|
| 250,000 names with `$client=kids` | 214 MiB | 263 MiB |
| 2,000,000 names with `$client=kids`, now refused | 283 MiB | 525 MiB |
| 2,000,000 names without a condition | 247 MiB | 281 MiB |
| 139 patterns with answers of 60 KB, near the limit of patterns | 218 MiB | 297 MiB |

Names with the same condition share one rule in the bundle, which holds at most 131,072 different ones, or fewer if they
need more than 96 MiB. A build also keeps an entry for each name with a condition, which is most of the difference in the
third column. By default a downloaded feed drops rules with `$client` or `$ctag`, and rewrites that answer with an address or
a record; it keeps `$dnstype` and `$denyallow`.

These entries add up over the feeds of a bundle, so each rule with conditions counts at least 8 bytes: a feed can have about
1,000,000 of them. A build of two feeds with 1,048,000 names with `$dnstype=A` each, on a GitHub runner, peaks at
414 MiB and takes 38 s.

## Method

The development profile at optimisation level 2 with `MALLOC_ARENA_MAX=2`, on GitHub runners (x86-64), unless a
table says otherwise. Core ran without its service's limit, which counts page cache too. One run each, but for the host names.
