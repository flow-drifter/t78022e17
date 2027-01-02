# Feed hostname and split-DNS policy

Feed ingestion applies UTS 46 to Unicode names and already encoded A-labels. To require
IDNA2008, enable **Strict hostnames** in the feed settings, or set
`format_options.strict_hostnames` to `true` in the feed definition. Changing it re-reads the
last accepted manual file or provider download. Provider imports are incremental merges. If a provider feed has only accepted imports (or a
settings replay was rejected), editing `format`, `format_options.domains_as`,
`format_options.bare_ips`, `format_options.literal_punycode`, `format_options.all_as_dns`,
`format_options.important_all_as_dns`, or `format_options.strict_hostnames` leaves existing entries
active, including after a restart.
Future downloads use the saved setting, and so do imports into a feed that has only imports. A
feed with an accepted download takes no import until that file is read with the saved setting
or the edit is taken back. If imports span both hostname policies,
an export uses compatible mode so it can carry every active rule. If imports span multiple
formats or `domains_as` settings, an export remains available for backup and marks
`mixed_format_settings: true` (refused on direct re-import so rules are not silently widened
or misread under one setting). The next accepted full source update replaces any mixed set,
including for an aggregate feed (closing older rules and earlier imports missing from that
source update, and counting those removals toward the change and drop limits once a source
run exists).

An accepted settings replay also replaces an aggregate feed's entries with those from its
last source file. This removes older rules missing from the file, even valid ones. Export
the active feed from **Overview** before changing the setting if you need those entries.
To restore them, switch back to the export's settings and merge it, or import it as a new
manual feed and add that feed to the same bundles. Check **Updates** for the replay result.
A rejected replay leaves the previous entries active. Compilation uses the active entries.

Core keeps the last full replacement file so a rebuild can identify rules that replacement removed.
A rebuild restores accepted rules using the hostname policy that accepted each file. Pending
settings changes go through the usual ingestion checks after recovery. Once a provider has
an accepted source file for the feed, a download that replaces aggregate entries counts its
removals toward the change and large-drop limits.

To check a file before import, run
`picket-core check-feed --format plain --strict-hostnames names.txt`. The default format is Adblock.
`--domains-as subdomains`, `--bare-ips ignore`, `--literal-punycode`, `--all-as-dns` and
`--important-all-as-dns` read it with those settings, and `--downloaded` reads hosts rows as those of
a provider's list.

## Names and addresses by themselves

A line that is only a name does not say whether its subdomains are meant, and one that is only an
address may be noise in a list of names. Two format options decide, for each feed:

| Option | Formats | Values |
|---|---|---|
| `domains_as` | Plain, Adblock, and the blocked names of Hosts lines | `exact`: the name itself. `subdomains`: everything below it too. |
| `bare_ips` | Plain, Adblock | `keep`: an IP rule for exactly those addresses. `ignore`: no rule; each run counts the lines as `BareIp`. |

- `subdomains` never widens a single label or a public suffix. `com`, `co.uk` and `github.io` stay
  exact, since a list that names one does not mean every site below it. The bundled Public Suffix
  List decides, private suffixes included. A name that the list has only as an ICANN wildcard, as
  `*.sch.uk` for `sch.uk`, stays exact too.
- A rule that says what it covers keeps that with either setting: `||example.com^`, `*.example.com^`,
  `.example.com`, a hosts line that maps a name to another address, and hosts lines in an Adblock
  list. `||192.0.2.1^` and sinkhole lines are no bare addresses. `modes.ip: drop` still drops every
  IP rule.
- `*.example.com` by itself covers everything below the name. With `subdomains` it covers the name
  too, unless a bare one would stay exact (`*.github.io`, `*.sch.uk`). It ends with the name:
  `a.example.com.evil.net` does not match. In an Adblock list this takes a name that ends in a known
  public suffix, since `*.min.js` is part of a URL.
- `192.0.2.1$badfilter` and `192.0.2.0/24$badfilter` cancel the line without `$badfilter`, and
  `192.0.2.1$dnstype=A,badfilter` the pattern with that option, as with hostnames with stars.
- `@@[2001:db8::1]` and `@@192.0.2.1` exempt that address, with either value of `bare_ips`. An exception of a
  range (`@@192.0.2.0/24`) exempts none, as in AdGuard Home: it is a rule for browsers. The feed's run counts it
  as `RangeException`, and the console says so at the entry. Write one exception per address, or put the range in
  an allow bundle.
- A feed that sets neither option reads as `exact` and `keep`. A new feed stores what it starts
  with. A manual feed starts with those two. A downloaded one starts with `subdomains` if it is
  Plain or Adblock, and with `exact` if it is Hosts, where a row means its one name. It ignores bare
  addresses unless they are at least 80 % of its rule lines. Where the format was given and nothing has
  read the file yet, its first download decides that. The MISP provider writes indicators only, so its
  feeds keep `exact` and `keep`.
- A feed that reads names with their subdomains asks before it joins an allow bundle or a lookup
  exclusion, where a wider match lets something through. An edit of such a feed's settings there
  waits for approval if it lets more through (`docs/decisions/0300-parser-replay.md`, Settings and
  attachments).
- In an Adblock list a dotted name with an underscore or an outer hyphen
  (`-access-logs-1.net.daraz.com`) is a name too, not text to find in other names. Text that is
  part of a URL (`_ad.png`, `-ads.js`) stays text: a name must end in a known public suffix and be
  registrable below it.

## Hostnames with stars, and regexes without slashes

Plain and Adblock lists hold two more kinds of lines that name hosts. Both are read as one rule each
and are no parse errors, however many there are.

**A hostname with stars** (`ad*.bigmir.net`) matches whole names:

| Star | Stands for | Example |
|---|---|---|
| Inside a label | any text of that label, or none | `ad*.bigmir.net` matches `ad.bigmir.net` and `ad1.bigmir.net`, not `bad1.bigmir.net` or `ad.x.bigmir.net` |
| A whole label | one label or more | `ad.*.tbn.ru` matches `ad.x.tbn.ru` and `ad.x.y.tbn.ru`, not `ad.tbn.ru` |

- `domains_as` applies as to a bare name: `www.ad1.bigmir.net` matches only with `subdomains`. A glob
  that may match a public suffix itself (`c*.uk` matches `co.uk`, `pvt.*.us` matches `pvt.k12.ma.us`)
  or a name like `sch.uk` never covers what is below.
- It must be a hostname from end to end, start with text, and have a fixed ending in a known public
  suffix. Other text with a star keeps its Adblock meaning in an Adblock list and is an unreadable
  line in a Plain one: `*-ad.sm.cn*`, `*-ad.sm.cn`, `*norgeskosalg.`, `.histats.*.js`, `lurkmore.*`,
  `10.10.34.*`, `cam*.home.lan`.
- Adblock syntax says something else, and keeps it: `||ad*.bigmir.net^`, `ad*.bigmir.net^` and
  `ad*.bigmir.net$important` are the patterns they were. `ad*.bigmir.net$badfilter` cancels
  `ad*.bigmir.net`, and one with other options the pattern with those options.
- Such a rule is stored and matched as an anchored regex, so it counts against a bundle's pattern
  budget. Rules past the budget are reported there, not as parse errors. The regex runs only on names that
  hold the longest text between the stars (`.bigmir.net`). A regex written in a list keeps AdGuard's shortcut.
- `@@ad*.bigmir.net` is an exception of that wildcard. It lifts `ad*.bigmir.net` of the same list, also with
  options such as `$dnstype=A`. For browsers it stays AdGuard's wildcard.

**A regex for a domain** (`(^|\.)gvgmall\.com$`) is that name and everything below it, like
`||gvgmall.com^`, and `@@(^|\.)gvgmall\.com$` is its exception. Either is cancelled by the same line with
`$badfilter` after it. `(?:^|\.)`, `(\.|^)`, `^(.*\.)?` and `^(.+\.)?` at the start mean the same. Every dot
of the name must be escaped, or the regex would match other names too. Other regexes need slashes in
an Adblock list (`/^ad[0-9]+\./`). Without them they are no rule: an Adblock list counts them as
`BareRegex` warnings, a Plain one as unreadable lines.

**The longest pattern** has 4,096 bytes, in every format: text with stars or a regex for DNS, with a
regex's slashes and without the rule's options. A longer one is skipped, and each run counts it as
`PatternTooLong`, with the line and the length of the first few. The longest in 114 public lists has 81 bytes. Split
a longer list of alternatives into several rules. Rules for browsers and lists of names in options, as in
`$denyallow`, are not limited so.

**An address with further columns** in a Plain list is that address: one followed by a number, such as
how often it was seen (`192.0.2.1 10`), or the first and last address of a block and its prefix length
(`192.0.2.0 192.0.2.255 24`), which is the block. Any other second column is an unreadable line.

**A malformed address** in a Plain list is an unreadable line, not a name: a value whose last label is a
number (`198.51.100`, `203.0.113.256`), or a range (`192.0.2.1-192.0.2.9`). Write a range as CIDR blocks.

## Hosts rows

A row `address name…` blocks its names or answers them with the address. `0.0.0.0`, `0`, `127.0.0.1`
and `::` always block. In a list from a provider the other addresses that lead nowhere do too:
`0.0.0.1`, the rest of `127.0.0.0/8`, and `::1`. A manual feed keeps those as answers, since a person
who writes `127.0.0.2 printer.lan` means it. Any other address is an answer in both, and
`rule_policy.redirects` says whether the feed keeps it.

A list from a provider also skips the names a hosts file gives its own computer, whatever their
address: `local`, `localhost`, `localhost.localdomain`, `ip6-localhost`, `ip6-loopback`,
`ip6-localnet`, `ip6-mcastprefix`, `ip6-allnodes`, `ip6-allrouters` and `ip6-allhosts`, and the row
`0.0.0.0 0.0.0.0`. Each run counts them as `LocalName`. Other names of the same row stay, and so do
names that only contain one of these, such as `localhost8000.fun`.

An export writes a row that blocks with one of the other addresses as `0.0.0.0 name`, so it blocks in
a manual feed too.

One slash after a name says nothing more than the name: `0.0.0.0 millida.net/`, `millida.net/` in a
Plain or Hosts list, and `||millida.net/` block `millida.net`, and `*.millida.net/` in a Plain list is
`*.millida.net`. `@@||millida.net/` exempts it, in DNS and
in browsers. `||host/ads` and URLs keep their meaning.

## Names that are not valid Punycode

Some lists have names such as `xn--2022kirazhesapavantajlari-1p5o.ml`, whose `xn--` label no
internationalized name encodes to, often for an invisible character in it. DNS carries them all the
same. With `format_options.literal_punycode` a block of such a name matches it as written. Without it
they are skipped, and each run counts them as `InvalidPunycode`. A new downloaded feed starts with the
option on, a manual one with it off. This covers ASCII names that fit DNS lengths.

An exception of such a name (`@@||name^`) matches it as written whatever the option says: it lifts what
is blocked under that very name and below it, and nothing else, so the console's Allow works in a manual
feed as it is. One that longer names can match too (`@@name^`, `@@||name`) is refused, as text such as
`xn--` would let every internationalized name through. Redirects and their targets, `$denyallow` and Unicode names are checked as before, and
`strict_hostnames` refuses every invalid name, also in an exception.

## Which rules go where

A line of an Adblock list is a DNS rule, a browser rule, both or neither, by what its text can match. A
hostname has the bytes `a-z 0-9 - _ .`, and an address the digits and `.`, or hex digits and `:`. The
rows are those of the cases in `fixtures/rules/rule-reading-cases.tsv`, which are tests.

| Row | Line | Read as |
|---|---|---|
| 1 | Text that no hostname and no address can hold: `&ad=`, `\|\|example.com^*?ad`, `\|\|10.10.34.^` | browser rule |
| 3, 4 | A regex, or options, that hold a `$` themselves: `/^x\.js$/$script,header=etag:/^W/` | split where all options are known ones |
| 5 | A regex that no hostname and no address matches: `/^https:\/\/x\.com\/ads/` | browser rule |
| 6 | A regex that starts with `^http://`, `^https://` or `^https?://` and names particular hosts | DNS rule without the scheme |
| 7 | An option of underscores only (`$script,_____`) | says nothing |
| 8 | Text without an anchor, a final `^` or `\|`, or a `:`: `_728x60.`, `.ads.` | DNS rule and browser rule |
| 9 | `\|\|name^` with `$all`, `$document` or `$popup` | browser rule, and a DNS rule where the feed asks for it (next section) |
| 10 | A complete name without its end: `\|\|example.com`, `\|\|example.com^\|` | `\|\|example.com^` |
| 11 | `://text` with an open end: `://ads.` | `\|\|ads.`, at every label |
| 13 | `192.0.2.1$network`, with or without a port | IP rule |
| 14 | `[2001:db8::1]` alone, `\|\|[2001:db8::1]^` | bare address, IP rule |
| 15 | `\|http://example.com` with nothing, `^`, `/` or `/*` after it, `http://example.com/`, and the scheme in capitals | that name or address exactly, as with `https` |
| 16 | Whitespace, quotes, other scripts, or a comma before any `^` in text that is no URL | no rule: each run counts it as `Unusable` |
| 17 | `## Heading`, `### note` | comment |

- **The text decides, not the options.** A rule, its exception and its `$badfilter` are read alike, and a
  `$badfilter` still has to be written as its rule. Rows 13 and 15 don't apply to exceptions, and of row 9
  only `$all` alone does.
- **`$dnsrewrite` keeps the text as written**, since an answer must not reach more names.
- A rule with `$dnstype`, `$denyallow`, `$client` or `$ctag` is for DNS alone. One of rows 1 and 5 with such
  an option is `Unusable`.
- Row 6 keeps the regex as written when it has an alternative outside its groups, or when without the
  scheme it matches a well-known name, a made-up one or a documentation address: `/^https?:\/\/a/` would
  block every name with an `a` in front.
- Row 10 takes names of two labels or more under a known public suffix, and no suffix itself: `||co.uk`
  stays text. `||google.co` no longer matches `google.com`. An exception changes with it: `@@||name^|` covers
  every name below.
- Row 11 leaves text that an ICANN public suffix begins with: `://com` finds names that start with `com`,
  and `||com` would block all of `.com`.
- Rows 9 and 11 block more than AdGuard does. An allow bundle lifts a wrong block.
- A name can hold other bytes (`x&ad=1.example.com`), and rules of rows 1 and 5 no longer block such names.
- Bare hostnames with stars and hosts rows keep their own rules, above.

## `$all`, `$document` and `$popup` rules

`||example.com^$all` blocks a whole site in browsers, pop-ups and the page itself included.
`||example.com^$document` blocks the page and `||example.com^$popup` a window that opens it. Each is a
browser rule, so by itself it adds nothing to DNS. Two options make it a DNS block as well; the browser
rule stays:

| Option | Rules | A new downloaded Adblock feed | A manual feed |
|---|---|---|---|
| `format_options.all_as_dns` | `\|\|name^` with `$all`, `$document` or `$popup` | on | off |
| `format_options.important_all_as_dns` | the same with `$important` | off | off |

An update of Picket or a parser replay never changes them for a feed that exists.

In DNS each such rule blocks:

- the name and everything below it;
- every site whose CNAME leads there, which can be many for a CDN;
- with `$important`, also what an exception of the list without `$important` would let through.

Rules with `$important` start off because one public list has them for `cloudflare.com`,
`cloudflare.net` and `cloudflare.org`, which would stop a large part of the web. Before turning them on,
look at the names: the preview of a provider's file and the feed's settings have the number of rules of
each kind, with examples.

`$document` may be written `$doc`, the options count in any case and order, and several of them may stand
together. Beside `$document` or `$popup`, uBlock Origin's `reason=` and filler are allowed, and the name may
lack its end (`||name$popup`). An ICANN public suffix never counts: `||com^$all` would block all of `.com`.
Nor does a name with only such suffixes below it, as the list's `*.np` and `*.sch.uk` make `np` and `sch.uk`.
With `$document` or `$popup` a private one (`github.io`) doesn't either.

A rule with a path, a wildcard, a
port or any other option (`$all,domain=…`, `$third-party`, `$xhr`), and a rule between `!#if` and
`!#endif` stay in browsers. `||name^$all,badfilter` takes back the rule with the same of these options.
An exception with `$document` or `$popup` turns blocking off on that page and says nothing about DNS. An exception
`@@||name^$all` counts with `all_as_dns` as well: it exempts the name in DNS too, and in an allow bundle
it allows it. `@@||name^$important,all` undoes blocks of both kinds, so either option turns it on.

## Which format a list has

A provider file without a `format`, such as a list added by its URL, is read whole before its feed
is added. Names, hostnames with stars and addresses alone are Plain, address and name rows are Hosts, and one Adblock rule
anywhere makes the list Adblock, which reads the others as well. A header (`# Format: domains;
version=1`) decides only between formats the lines allow. A file whose lines do not agree on a
format is shown as ambiguous and waits for a choice. The file's page has what each format makes of
it: the rule counts, how many bare names and addresses there are, and examples.

A format that was chosen stays. A later download whose first 500 rules no longer read in it is
rejected and the accepted entries stay.

Lines that start with `!`, `#` or `;` are comments in Plain and Hosts lists. In an Adblock list `!` starts one, and
`#` where no cosmetic rule does.

Lines that start with `//` are comments in Adblock, Plain and Hosts lists, a commented-out name or URL
included. A network rule or a regex that starts so (`//t100.ru^$third-party`,
`//cdn.example.com/ads.js`) is not. It is a rule of an Adblock list. In the others it counts as an
unreadable line, so the parse-error gate still refuses a list in the wrong format. `//#if` is a comment
too: only `!#if` starts a condition.

In an Adblock list a rule for a whole name may end with a note after `!--`:
`||example.com^ !-- not sure about this one` is `||example.com^`. So may `@@||example.com^`, and either
with `$important`. A value as Plain lists have it may have a note there too, after `;` or `!`: `ads.example ; note`,
`192.0.2.1 ! note`. So one Adblock rule in a list of names doesn't drop those with a note. Other rules
take only `#` comments, with a space before the `#`.

Strict mode checks the original Unicode spelling for NFC and the RFC 5892 character and
context rules, using the Unicode 17 IDNA2008 derived properties. It accepts ordinary ASCII
case variation in both spellings of a name, including `Bücher.com` and `XN--BCHER-KVA.COM`.
The strict option also checks ASCII labels. For example, `ab--cd.example.com` has a reserved
double hyphen in positions three and four. Feeds containing those names can use the default
mode. DNS owner fields accept leading-underscore service labels such as `_sip._tcp`. Queries use
wire labels.

The edge answers IN queries for `.invalid` and `.onion` with NXDOMAIN. For `.localhost` it
returns 127.0.0.1 for A, ::1 for AAAA, and NODATA for other types. These defaults cover the
apex and its descendants. `resolver.arpa` and the names below it, with which clients ask for the
resolver's own encrypted DNS (RFC 9462), get NODATA and are never forwarded. Unconfigured `.test` names receive NXDOMAIN. To resolve `lab.test`
or `.something` privately, create a forward zone with that suffix and the upstream group
for your DNS server. Attach it to the profile and select `fallback: none` (the default).
A zone at or below `.test` uses only its selected group, even if default fallback is requested.
The edge selects these local answers and forwards before it evaluates feed rules, including
hosts entries and DNS rewrites. Define private records on the DNS server for the zone.
Configured zones for `.local`, `home.arpa` and locally protected private reverse names also keep failures private.
The same routing applies when following CNAME rewrite targets. A CNAME or ANY question returns
the alias directly. Ordinary forward zones retain their configured fallback,
which sends a name to the profile's upstream group only while every upstream of the zone's group is
down. An upstream counts as down after three failures in a row without an answer in between, until it
answers again. A query that fails before that gets SERVFAIL. The names themselves can cause such failures,
when their own servers are silent, so while the zone's group is down it is still asked first: a name goes to
the profile's group when no answer comes within 250 ms and the cache has none. A device that already waits
for many answers doesn't wait for this one.

An undelegated final label in a feed produces an advisory from the bundled IANA root list.
For example, `printer.lan` remains usable. Public suffix boundaries, including private suffixes
such as `github.io`, come from the separately bundled Public Suffix List. A delegated TLD
with no explicit matching PSL rule gets a separate notice. Both datasets work
offline. During release preparation run `python3 scripts/refresh-dns-snapshots.py` and review
the data changes. The script validates both downloads before replacing the existing files.

The Unicode character table can be reproduced with
`python3 scripts/generate-idna-pvalid.py < Idna2008.txt` using the pinned [Unicode data file](https://www.unicode.org/Public/17.0.0/idna/Idna2008.txt).
