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
| IP address rules (addresses and ranges) | 629 | 5,000,000 |
| Those for IPv6, and those for IPv4 in one network like 10.0.0.0/8 | | 1,000,000 each |
| Bytes of patterns and regular expressions with their options | 31,669 | 8,388,608 |
| Rules for patterns, `$badfilter` rules included, of exceptions only those with `$dnsrewrite` | 1,420 | 100,000 |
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
| 2,000,000 IP addresses | applied | 27 MiB | 228 MiB | 14 s |
| 5,000,000 IP addresses | applied | 68 MiB | 309 MiB | 35 s |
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

Rewrites such as `||name^$dnsrewrite=NXDOMAIN;;` have such an entry too, and count towards no limit of a feed. A build with
5,000,000 of them in each feed, on a GitHub runner, two rounds in turns, when each entry had room for a list of rules and
since a name's single rule is held without one:

| Feeds | Peak with lists | Peak now | Build with lists | Build now |
|---|---:|---:|---:|---:|
| 2 | 1,146 and 1,128 MiB | 757 and 698 MiB | 154 s, 156 s | 149 s, 151 s |
| 3 | 1,929 and 1,943 MiB | 1,164 and 1,120 MiB | 238 s, 241 s | 228 s, 234 s |
| 2 with the same names | 1,157 and 962 MiB | 1,146 and 949 MiB | 157 s, 157 s | 152 s, 152 s |

The bundle holds the first 57,344 of these rewrites, and a warning tells how many of which feeds are left out.

## Many IP addresses

A bundle takes 10,000,000 IP address rules of all its feeds, counted as they list them: of those at most 2,000,000
for IPv6, and as many for IPv4 in one network like 10.0.0.0/8. Past that its build is refused, and the message names a
feed that has the most.

**Why so many.** Of 12 public address lists the two largest have 3.04 million addresses each, at most 98,000 of them in
one such network. The 12 together have 7.3 million lines.

Different single addresses, spread over all of IPv4 or in one part of IPv6. One run each, while a build still held the
runs of all networks at once:

| Addresses | Feeds | Build | Peak | On the edge |
|---|---:|---:|---:|---:|
| 3,100,000 IPv4 | 1 | 17 s | 556 MiB | 7 MB |
| 10,000,000 IPv4 | 2 | 59 s | 907 MiB | 21 MB |
| 20,000,000 IPv4, now refused | 4 | 124 s | 1,493 MiB | 41 MB |
| 2,000,000 IPv6 | 1 | 12 s | 782 MiB | 96 MB |
| 5,000,000 IPv6, now refused | 1 | 29 s | 1,544 MiB | 240 MB |

These are plain blocks. An IPv4 address with an exception or another value takes 16 bytes on the edge instead of about 2.

With 5,000,000 names in the same bundle, and at the most that one network can have. The peak has up to 0.3 GiB of the
test's server in it, and in the last row more:

| Build | All networks at once | One at a time | Time |
|---|---:|---:|---:|
| 10,000,000 addresses and 5,000,000 names | 990 and 1,097 MiB | 794 and 826 MiB | 106 s |
| The same while another bundle with 5,000,000 addresses and 2,000,000 names is to be built | 1,092 and 1,129 MiB | 794 and 812 MiB | 150 s |
| After an update that changes a tenth of 5,000,000 addresses, everywhere | | 835 MiB | 71 s |
| 2,000,000 rules in one network that make 4,000,000 ranges, after an update that changes all | | 1,669 MiB | 210 s |

The last row is why one network and IPv6 have a limit of their own: a build compares all ranges of one with those of
the version before. The check of an allow or reference bundle against the block bundles stops at 2,000,000 addresses and
says that it was skipped.

## Method

The development profile at optimisation level 2 with `MALLOC_ARENA_MAX=2`, on GitHub runners (x86-64), unless a
table says otherwise. Core ran without its service's limit, which counts page cache too. One run each, but for the host names.
