# AdGuard parity harness

`dns` and `ip` rules must decide as AdGuard Home v1.0.3 decides with urlfilter v0.23.x
(rules.md §3; README §2 "AdGuard parity"). This crate checks that in these layers.

Picket reads an adblock network rule that ends with a comment (whitespace, `#`, then the rest of
the line) as the rule without it: `||x.example^$badfilter  # note` is `||x.example^$badfilter`, as
uBlock Origin reads it. urlfilter strips `#` comments only from hosts lines and drops such a network
rule (`unknown filter modifier`), so Picket keeps rules AdGuard drops there. That includes a comment that
starts with `##` after a tab, which urlfilter reads as a cosmetic rule. A `#` with no
whitespace before it stays rule text (`||x.example^#y`, `example.org##.ad`), and so does one
before a regex rule's closing `/` (the first unescaped `/` outside `[…]`:
`/[ #a-z]+\.example/`). The corpus group "a network rule may end with a comment (picket)" checks
it.

A `!--` note after a hostname rule is no part of it either: `||x.example^ !-- note` is `||x.example^`.
This holds for `||host^` and `@@||host^` only, with `$important` or not, where the host is a dotted
ASCII name. The marker needs a space or tab before it, and a space, a tab or the end of the line after
it. urlfilter reads the note as part of the pattern, which then matches no name, and so does Picket
where the line is no such rule or the marker another (`||ads*.example^ !-- note`,
`||x.example^!-- note`, `||x.example^ !--- note`).

A name or an address by itself, with the stars or the dot that Plain lists write before one, loses a note after
whitespace and `;` or `!` as well: `x.example ; note` is `x.example`. urlfilter reads it as text that no name
holds, and `192.0.2.1 ; note` as a hosts row for the names `;` and `note`.

Picket deliberately validates literal A-labels with the same UTS 46 policy as Unicode feed text.
Urlfilter’s eight-byte minimum misclassifies short valid labels such as `xn--9ca` (é). Picket
classifies valid short literals as names. A block of an ASCII name with an invalid encoding is skipped
and counted (`InvalidPunycode`), or blocks the name as written with
`format_options.literal_punycode`, which new downloaded lists start with. An exception of the
whole name (`@@||name^`) takes it as written with either setting, one that longer names can match
(`@@name^`, `@@||name`) never. In any other place, also with an option only
browsers know, an invalid literal is a line error.
The per-feed strict hostname option adds RFC 5891–5893 validation. Both choices apply at ingestion.

urlfilter reads a line that is neither a rule nor a host name as text to find anywhere in a name or
an address. Picket reads four kinds of such lines as what they name, since the text form blocks
others (the corpus groups marked `(picket)` check them):

- An address or a CIDR block by itself (`77.83.39.188`, `198.51.100.0/24`) is an IP rule for exactly
  those addresses, as in a Plain list: not `177.83.39.188`, nor a name that has the text. With
  `format_options.bare_ips: ignore`, the setting new downloaded lists start with, it is no rule and is counted. `||1.2.3.4^`,
  `|1.2.3.4^`, `1.2.3.4^`, `10.10.34.*` and hosts lines are read as before. `198.51.100.0/24$badfilter`
  cancels `198.51.100.0/24`, and `77.83.39.188$badfilter` the address alone, where urlfilter also cancels
  `77.83.39.188$dnstype=A`. `@@[2001:db8::1]` exempts that address. `@@77.83.39.188` stays
  text, and `@@198.51.100.0/24` a browser rule.
- A DNS name that only an underscore or an outer hyphen keeps from being a host name
  (`-access-logs-1.net.daraz.com`, `ad_server.example.com`) is that name. It has to end in a known
  public suffix below which its registrable domain is a host name, so parts of URLs (`_ad.png`,
  `-ads.js`, `-728x90-`) stay text.
- A hostname with stars by itself (`ad*.bigmir.net`, `ad.*.tbn.ru`) is that hostname: both ends are
  anchored, a star inside a label stays in it, and a label that is only a star is one label or more. It has
  to start with text and have a fixed ending in a known public suffix, so `*-ad.sm.cn*`,
  `*norgeskosalg.`, `.histats.*.js`, `lurkmore.*` and `10.10.34.*` stay patterns, as do all lines with
  Adblock syntax (`ad*.bigmir.net^`, `||ad*.bigmir.net^`, options other than `$badfilter`).
  `*.exaapi.com` by itself is every name below `exaapi.com`, as `*.exaapi.com^` is.
- A regex for a domain without its slashes (`(^|\.)gvgmall\.com$`) is that name and everything below
  it, and so is its exception. urlfilter finds its text in no name. Other regexes without slashes are dropped and counted
  (`BareRegex`).

Picket reads three more lines as rules where urlfilter finds nothing to match in a DNS name:

- `||host/`, with or without DNS options, is `||host^`: every URL of a site starts with that slash.
  `0.0.0.0 host/` is `0.0.0.0 host`. `@@||host/` is `@@||host^` likewise, besides the browser
  rule it was, so an exception undoes a block written as it is; it undoes `||host^` too, which
  urlfilter still blocks. A rewrite, a path, or `host/` by itself in an Adblock list is read as before.
  A `$badfilter` still has to have the same text, slash included.
- `0 name` is `0.0.0.0 name`.
- With `format_options.all_as_dns`, which new downloaded lists start with, `||name^` with `$all`,
  `$document` or `$popup` is a DNS rule besides the browser rule it always is, and so is `@@||name^$all`. `format_options.important_all_as_dns`,
  off until someone turns it on, does the same for `||name^$important,all`. An exception
  `@@||name^$important,all` undoes blocks of both kinds, so either option turns it on.
  `||name^$badfilter` cancels neither block, `||name^$all,badfilter` the first.

Picket reads the text of other rules by what it can match (`docs/hostname-policy.md`, "Which rules go
where"). urlfilter reads each as a pattern over the name's text:

- Text and regexes that no hostname and no address can hold (`&ad=`, `/^https:\/\/x\.com\/ads/`) are browser
  rules. urlfilter blocks names with other bytes by them (`x&ad=1.example.com`), as by path rules.
  Text that is no rule for either (`a.example,b.example`) is dropped and counted as `Unusable`.
- The start of an address with a dot at its end (`||10.10.34.^`) is a browser rule too. Other names lose that
  dot (`||example.com.^` is `||example.com^`). urlfilter matches neither.
- `@@ads*.example.com` is an exception of the hostname with a star, whose star stays inside its label.
  urlfilter finds the text anywhere in a name.
- `||name` and `||name^|` with a complete name are `||name^`. urlfilter also blocks `example.com.evil.net` by
  `||example.com`, and by `||example.com^|` no name below with other bytes.
- `://ads.` is `||ads.`, found at every label. urlfilter finds it where a name starts.
- `/^https?:\/\/ads\d+\.com$/` is `/^ads\d+\.com$/` when that names particular hosts. urlfilter runs a regex on
  the name without a scheme, so the regex as written matches none.
- `|http://name`, with nothing, `^`, `/` or `/*` after it, and `http://name/` block the name, as the forms with
  `https` do. So do these forms with an address, and with the scheme in capitals. `||[2001:db8::1]^` and
  `[2001:db8::1]` are that address, and `@@||[::ffff:192.0.2.1]^` is `@@|192.0.2.1^`.
  `192.0.2.1$network` is an IP rule; urlfilter's DNS engine leaves such rules out.

Rules that urlfilter files in the order of rewrites keep their place: a line that Picket reads as a DNS and
a browser rule is filed once, by its text as written (`src/order.rs`).

The comparisons below name these decisions "text read as another rule" (`as_written` in
`tests/common/mod.rs`) and "rules no ordinary name matches" (`path_rule_as_pattern`), and count them apart.

A downloaded list differs from what a person writes in its hosts rows. The rest of `127.0.0.0/8`,
`0.0.0.1` and `::1` block there too, and names a hosts file gives its own computer (`localhost`,
`ip6-loopback`, …) are skipped and counted as `LocalName`. The comparisons below read every list as
one a person wrote, which is AdGuard's reading.

`format_options.domains_as: subdomains` makes a bare name or hostname with stars of an Adblock or
Plain list, or a blocked name of a Hosts list, cover its subdomains too, and `*.name` its name, where
urlfilter reads the name alone. It never does that for a single label or a public suffix (`com`,
`github.io`). Rules that give their own coverage keep it. New downloaded Plain and Adblock lists start
with it. `exact`, what a feed that sets nothing reads as, is AdGuard's reading, and the comparisons below
use it.

A line that starts with `//` and is no rule by its form is a comment, where urlfilter reads text to find
in a URL: `//Format: AdGuard DNS blocklist`, `//tracker.example.com`. Rules hold a separator, an anchor, a
wildcard path, an option or a path after a dotted host (`//t100.ru^$third-party`, `//b.*/iframe/*`). Of
the 13 Adblock lists looked at (EasyList, EasyPrivacy, uBlock Origin's and AdGuard's among them), six
lines start with `//`. All six are rules and stay rules.

## 1. The differential test (`tests/urlfilter_parity.rs`)

build-and-test.md §4–§5 "AdGuard parity": at least **99.99 %** decision agreement with urlfilter on
a rules × names corpus, every `rule_policy` option at `keep`.

**The oracle** is `tools/urlfilter-oracle`, a small Go program pinned to
`github.com/AdguardTeam/urlfilter v0.23.4` (go.mod / go.sum). It reads cases on stdin (a rule list
and queries), builds one `DNSEngine` per case as AdGuard Home does (one filter list,
`IgnoreCosmetic`), and prints AdGuard Home's decision per query by porting `matchHost`,
`processDNSResultRewrites` and `processDNSRewrites` (internal/filtering): rewrites first (the first
CNAME or rcode rewrite answers alone, values otherwise merge, a CNAME to the name itself is
ignored), then the basic network rule (`block` / `allow`), then hosts rules with their addresses.
It also has a response mode (§5) and a Go-regex mode (§6). The protocol is documented at the top of
`main.go`.

**Go versions.** `go.mod`'s `go 1.27.5` is the minimum: golibs v0.35.22 needs 1.27.4, whose standard
library has known vulnerabilities that 1.27.5 fixes. Any Go from 1.27.5 builds the oracle, and an
older `go` command with `GOTOOLCHAIN=auto` (Go's default) fetches 1.27.5 itself. The recommended
toolchain is the one the recorded tables and the latest results below were produced with, currently
also Go 1.27.5: the oracle's Go-regex mode (§6) reports what the building Go's `regexp` accepts, so
a different Go release can disagree on that mode's edge cases. The two are allowed to differ; raise
the `go` line only when a dependency needs it or a vulnerability is fixed, and record the Go release
in the results when the tables are regenerated with a new one.

**Maintenance.** Dependabot proposes updates to the oracle's Go modules (`gomod`,
`/tools/urlfilter-oracle`, weekly, grouped). `github.com/AdguardTeam/urlfilter` and `golibs` are
the behaviour under comparison: an update to either is merged together with a parity run against
the new oracle (and regenerated tables, §3), never on its own. Every module update renews the
baseline (§8), which `tests/parity_baseline.rs` enforces.

Build and run:

```sh
# Go 1.27.5 (the minimum and the recommended toolchain), user-locally (no root): the official tarball, checked against go.dev's SHA-256
curl -sSLO https://go.dev/dl/go1.27.5.linux-amd64.tar.gz
tar -C ~/.local/opt -xzf go1.27.5.linux-amd64.tar.gz
export PATH=$HOME/.local/opt/go/bin:$PATH

(cd tools/urlfilter-oracle && go build -o /tmp/urlfilter-oracle .)
PICKET_URLFILTER_ORACLE=/tmp/urlfilter-oracle cargo test --release -p picket-rules \
  --test urlfilter_parity --test response_parity --test goregex_parity --test top_lists -- --nocapture
```

Without `PICKET_URLFILTER_ORACLE` the oracle tests check their recorded tables (§3) or skip, and
print "NO LIVE COMPARISON" (shown with `--nocapture`): such a run is not a parity result. A run meant
to establish parity uses `tools/urlfilter-oracle/live-parity.sh`, which fails when a comparison can't
run (§8). The name report is written to `$CARGO_TARGET_TMPDIR/urlfilter-parity-report.txt`.

**The corpus** (`tests/common/mod.rs`) is generated deterministically:

- *single rules*: ~190 rule texts covering every form and modifier the crate supports × 73 names
  (ordinary names, names that are IP text, and 13 names with unusual bytes: `!`, a `.` byte inside a
  label, space, `\000`, `\255`, uppercase, `/`) × 6 query contexts + 10 answer addresses;
- *pairs*: every ordered pair of 31 interacting rules on one domain family × 10 names × 2 contexts;
- the three AdGuard parity examples of build-and-test.md §5;
- *rewrite order*: rewrites whose answer depends on urlfilter's matched-rule order (`src/order.rs`):
  shortcut slices, unindexed rules, browser rules taking slots, urlfilter's exception skipping;
- *`$denyallow` entities* (`tracker.*`) with the bundled public suffix list, on names under ICANN,
  private and wildcard suffixes, no suffix, and urlfilter's text quirk (`a.tracker.xtracker.com`);
- *fixtures*: the AdGuard-readable files in `fixtures/rules/` as whole lists × all names × 2 contexts;
- *the hand-written corpus*: every group of `fixtures/rules/parity-corpus.txt` (§2). The test also
  fails if a written expectation there isn't urlfilter's decision (groups marked `(picket)` excepted).

**The metric** counts every decision except those rules.md §3's deliberate exceptions make, decided
per decision by re-running the case:

1. *protocol/port extension*: the case without its extension rules agrees with AdGuard (the extension covers
   plain block rules only: an exception in a protocol/port form (`@@https://d^`) and one with
   `$dnsrewrite` stay browser rules, so DNS answers nothing for them, as in AdGuard; the corpus group
   "the protocol/port extension doesn't carry a rewrite" checks the rewrite case against the oracle,
   #151. `$important` on a block form is kept: `https://d^$important` is an important block of `d`,
   over exceptions for `d`);
2. *names with unusual bytes*: the name has a label holding a byte other than `a-z0-9-_`, and the
   case with its keyed rules read as AdGuard's text patterns agrees (keyed rules match whole labels);
3. *response-check differences*: don't arise for single names (§5 measures them);
4. *`rule_policy`*: every option is `keep`.

Three deviations wait for an owner decision. Each is its own reported group, asserted against an
explicit list of expected deviations (`EXPECTED_DEVIATIONS` in the test; a new deviation, or a listed
one that no longer occurs, fails the test):

- **normalisation** (rules.md §1): rule names are normalised (ASCII lowercase, IDN → A-labels,
  trailing dot stripped; `$denyallow` names and entity prefixes too). AdGuard compares host rules,
  hosts lines and `$denyallow` text as written and keeps a key's trailing dot.
- **several `$badfilter` rules on one request**: urlfilter keeps a rule unless *every* `$badfilter`
  matching the request negates it (`filterNegatedRules`), so `||example.com^` + `||example.com^$badfilter`
  + `||www.example.com^$badfilter` still blocks `www.example.com` in AdGuard; Picket resolves each
  `$badfilter` on its own (rules.md §4) and blocks nothing there.
- **browser path rules × names with `/` bytes** (review round 1, R10): rules.md §2 sends network
  rules with a URL path to browser lists, but AdGuard's DNS engine still matches them against a
  name's text, which can hold `/` (`/ads/banner` blocks `x/ads/banner.example`). Picket keeps them
  browser-only: shipping every path rule (tens of thousands in EasyList) as an edge pattern to match
  names no resolver sees would cost edge RAM for nothing. The same goes for other text and regexes that
  no hostname and no address can hold (`/[!]/`). The expected list is every decision such a rule changes
  on a name with unusual bytes.

A hosts-line answer compares as Picket reads hosts lines: any block address (`0.0.0.0`,
`127.0.0.1`, `::`) among the matched lines is a block (feeds.md §4), otherwise the set of mapped
addresses.

## 2. The hand-written corpus (`tests/parity_corpus.rs`)

`fixtures/rules/parity-corpus.txt` holds ~120 rule groups (one bundle each) with the decision for
each name or answer address, written from urlfilter's DNS engine tests and rule docs, and from the
oracle for the review-round-1 groups (bare `^`, Go regex acceptance, `$denyallow` entities, rewrite
order, text compared as written, IPv6 hosts lines, IPv4-mapped `$client`). `decisive=` pins the
rule attribution must name. The file documents its syntax. The test checks Picket against every
line on every `cargo test`; the differential test (§1) runs the same groups through the oracle.
Groups marked `(picket)` check a deviation the spec names instead.

## 3. The recorded tables (CI has no Go)

- `fixtures/rules/urlfilter-expectations.tsv` (`tests/parity_table.rs`): ~3,450 rule × name rows
  (the single-rule cases, parity examples, rewrite-order and entity cases).
- `fixtures/rules/response-expectations.tsv` (`tests/response_parity.rs`): ~1,070 response-phase rows.
- `fixtures/rules/go-regex-expectations.tsv` (`tests/goregex_parity.rs`): 4,000 Go regexes with Go's
  verdict and matches on 38 subjects.

Regenerate after changing a corpus:

```sh
PICKET_URLFILTER_ORACLE=/tmp/urlfilter-oracle PICKET_WRITE_PARITY_TABLE=1 \
  cargo test -p picket-rules --test parity_table
PICKET_URLFILTER_ORACLE=/tmp/urlfilter-oracle PICKET_WRITE_RESPONSE_TABLE=1 \
  cargo test -p picket-rules --test response_parity
PICKET_URLFILTER_ORACLE=/tmp/urlfilter-oracle PICKET_WRITE_GOREGEX_TABLE=1 \
  cargo test --release -p picket-rules --test goregex_parity
```

## 4. The top lists (`tests/top_lists.rs`)

rules.md §3 "≥ 99.99 % agreement on the top lists". `tools/urlfilter-oracle/fetch-top-lists.sh`
fetches the AdGuard DNS filter, EasyList, HaGeZi Pro and TIF (adblock syntax) and FireHOL level 1 as
one complete snapshot under `$PICKET_TOP_LISTS_DIR` (default `~/.cache/picket/top-lists`), never into
the repository:

- each snapshot is an immutable directory, `snapshots/<id>/`. It is built and verified in a work
  directory, moved into place only when every list arrived, and never changed, repaired or deleted
  by the script afterwards. The `current` link then names it, so a failed fetch leaves the previous
  one current. Delete old or damaged snapshot directories by hand;
- its `MANIFEST.tsv` records per list the size, SHA-256, source URL and upstream revision (the
  lists on GitHub and GitLab are fetched from a pinned commit; the others carry their `! Version:` or
  `! Last modified:` header), and the snapshot id is derived from the SHA-256s;
- `fetch-top-lists.sh verify` checks a snapshot against its manifest, and
  `fetch-top-lists.sh reproduce <MANIFEST.tsv>` fetches the same sources again and fails if any
  bytes differ (the pinned lists come back while the host keeps the commit; the others only until
  upstream moves on). HaGeZi's GitHub account has answered 404 since 2026-12-31: a manifest that names it
  can't be reproduced, and the lists come from the author's mirror, `https://gitlab.com/hagezi/mirror`.
  The mirror replaces its history with every update, and its commits were gone within three weeks:
  keep the snapshot directory to compare the same bytes later.

The test resolves `current` once (`PICKET_TOP_LISTS_DIR` may also name a snapshot directory itself),
checks the manifest before it reads a list, and checks each list's size and SHA-256 on the very bytes
it compares. It reports the snapshot id with its results; a damaged or incomplete snapshot fails the
test. It runs each list as one bundle against names sampled from its own rules (each key and a name
below it, names around pattern literals), the corpus names and answer addresses, with §1's
exclusions; skipped without the oracle or a snapshot. FireHOL is read as an `adblock` list there
(AdGuard parity of that reading); Picket's preset reads it as `plain`, whose indicators aren't
AdGuard rules.

## 5. Response phase (`tests/response_parity.rs`)

build-and-test.md §5: response-phase decisions replayed on recorded upstream answers
(`fixtures/rules/recorded-answers.txt`: CNAME chains, A/AAAA, HTTPS/SVCB with hints and target names,
MX, unusual target names), compared with AdGuard Home v1.0.3's `filterDNSResponse`, which the
oracle ports: only when the query has no result; CNAME targets as type CNAME, answer IPs as A/AAAA,
HTTPS hints as HTTPS; a rewrite on an item is ignored, an exception passes it, a block or any hosts
line blocks the response. Picket's side applies rules.md §5 step 5 and §6 with the reference matcher;
a host-IP mapping matched there counts as a block, as in AdGuard Home. rules.md §6's differences
(SVCB hints, HTTPS/SVCB target names) are excluded per decision, as are §1's exceptions.

## 6. Go regex acceptance (`tests/goregex_parity.rs`)

`src/goregex.rs` ports Go's `regexp/syntax` parser (tree, factoring, limits) and writes Rust syntax
from the tree. 40,000 deterministic random regexes (urlfilter rule syntax and Go's corner cases) must
be accepted exactly when Go's `regexp.Compile` accepts them and match exactly the subjects Go
matches; a regex Go accepts that is over the shared NFA limit counts as dropped (rules.md §3).

## 7. Unit tests

`src/*` unit tests pin each piece to urlfilter's source: `adguard.rs` (rule splitting, pattern →
regex, match target, the shortcut and its quirks), `goregex.rs` (Go acceptance, folding, limits),
`order.rs` (urlfilter's slice filing), `psl.rs` (`x/net/publicsuffix`), `entity.rs` (`matchWildcard`,
expansion = full list on every rule of the bundled list, the shared `rich.json` entity table),
`rewrite.rs`, `badfilter.rs` (`negatesBadfilter` identity; the cross-feed scan: sound over ordinary
names, aggregated per canceller, within its work cap), `matcher.rs` (the regex resident set).

## 8. The baseline and live runs (decision 0013)

`fixtures/rules/parity-baseline.txt` names what the recorded tables and the results below stand
for: the AdGuard Home release the oracle ports (`adGuardHome` in `main.go`), the Go release that
built the oracle, every module of its build, and each recorded table's SHA-256. The oracle prints
the same version lines with `urlfilter-oracle -version`.

- `tests/parity_baseline.rs` runs on every `cargo test`, without Go: the baseline must match
  `go.mod` and `main.go`, and the tables their digests. A Dependabot update of the oracle's modules
  or a regenerated table therefore fails until the baseline is renewed in the same change.
- **A live run**, `tools/urlfilter-oracle/live-parity.sh`, sets `PICKET_PARITY_LIVE=1`. Every
  oracle test then fails instead of falling back or skipping when the oracle is missing or prints
  other versions than the baseline, and the top-list test fails when there is no snapshot. The
  script verifies the snapshot first and hands that one directory to the test. It fetches nothing:
  fetch or reproduce a snapshot first. Pull requests and `main` pushes stay offline, on the recorded
  tables and the corpus.
- **The daily live run**, `.github/workflows/live-parity.yml`, fetches a fresh snapshot and runs
  `live-parity.sh` on it, so a top list that starts to decide differently shows within a day. A
  failed comparison opens an issue, or comments on the open one; a failure before it (a list host
  that stays down, a failed build) only fails the run. The log prints the snapshot's manifest, for
  `fetch-top-lists.sh reproduce`. Start it by hand with `gh workflow run live-parity.yml`.
- **A new baseline** (oracle modules, Go release, or AdGuard Home release):
  1. build the new oracle and run the live run against it, with the old tables, on a fixed snapshot;
  2. review every difference it reports, and every row the regenerated tables change (§3), as a
     behaviour change of AdGuard or of Go;
  3. commit the regenerated tables, the new `parity-baseline.txt` and the results (with the snapshot
     id) together.
- **An AdGuard Home release** without a urlfilter update can change the ported glue. Review the diff
  of `internal/filtering/filtering.go` (matchHost), `internal/filtering/dnsrewrite.go`
  (processDNSRewrites) and `internal/dnsforward/filter.go` (filterDNSResponse) between the baseline's
  release and the new one. Port any change and raise `adGuardHome` in a new baseline. The baseline
  moved from v0.107.80 to v1.0.0 on 2026-11-29: those three files are unchanged apart from one
  comment, and urlfilter is still v0.23.4, so no code changed; the live run below was repeated with
  the rebuilt oracle. The oracle's own modules stay as Dependabot keeps them (golibs v0.35.20 where
  v1.0.0 pins v0.35.18): urlfilter is the behaviour compared, and golibs only supplies helpers.
  It moved to v1.0.3 on 2026-12-24 for the same reasons: again only one comment differs in those
  files.

## Results (2026-11-21, urlfilter v0.23.4, Go 1.27.4; review round 2)

On 2026-12-11, `live-parity.sh` with golibs v0.35.22 (Dependabot #578, Go 1.27.5) matched all 92,213
decisions in the main metric. The response phase all agreed (106,344), and the 40,000 Go regexes
produced zero mismatches. All 55,701 queries across the five lists in snapshot `892c7774a55fe214`
agreed (AdGuard DNS filter 15,400 · EasyList 13,434 · HaGeZi Pro 12,206 · HaGeZi TIF 12,190 ·
FireHOL level 1 2,471). Regenerating all three expectation tables produced the same SHA-256 digests.

On 2026-12-11, `live-parity.sh` with Go 1.27.5 and x/net v0.64.0 (vulnerability fixes, #590) matched
all 92,213 decisions in the main metric. The response phase all agreed (106,344), and the 40,000 Go
regexes produced zero mismatches. All 55,677 queries across the five lists in snapshot
`0d4f399d40ff5f82` agreed (AdGuard DNS filter 15,400 · EasyList 13,434 · HaGeZi Pro 12,190 · HaGeZi
TIF 12,182 · FireHOL level 1 2,471). Regenerating all three expectation tables produced the same
SHA-256 digests.

On 2026-12-06, `live-parity.sh` with miekg/dns v1.1.74 and x/net v0.63.0 (Dependabot #187, Go
1.27.4) matched all 92,213 decisions in the main metric. The response phase all agreed (106,344), and
the 40,000 Go regexes produced zero mismatches. All 56,175 queries across the five lists in snapshot
`fdac4b9684bb946d` agreed (AdGuard DNS filter 15,408 · EasyList 13,830 · HaGeZi Pro 12,278 · HaGeZi
TIF 12,186 · FireHOL level 1 2,473). Regenerating all three expectation tables produced the same
SHA-256 digests.

On 2026-12-04, `live-parity.sh` with golibs v0.35.21 matched all 92,213 decisions in the main
metric. The response comparison passed and the 40,000 Go regexes produced zero mismatches.
All 55,852 queries across the five lists in snapshot `d4f2d526833303df` agreed. Regenerating
all three expectation tables produced the same SHA-256 digests.

Live run on 2026-12-24 (parser version 10, baseline AdGuard Home v1.0.3 with x/net v0.65.0 and x/text
v0.45.0, top-lists snapshot `03d87149439caf3c`): main 92,131 / 92,131, normalisation 91 of 153 with
exactly the listed deviations, the response phase and the Go regexes without a mismatch, and every top
list at 100.0000 % (55,202 queries). The regenerated tables did not change, except for the release named
in the response table's header.

Run of `urlfilter_parity` and `response_parity` with the oracle on 2026-12-23 (parser version 5): main
92,220 / 92,220, normalisation 84 of 141 with exactly the listed deviations, and the response phase
without a mismatch. The top lists were not compared.

Live run on 2026-12-22 (parser version 4, top-lists snapshot `ce2b5ca20e5f705a`): main 92,220 /
92,220, normalisation 81 of 135 with exactly the listed deviations, the response phase and the Go
regexes without a mismatch, and every top list at 100.0000 % (56,051 queries). The recorded tables did
not change.

Live run on 2026-12-22 (parser version 3, top-lists snapshot `ce2b5ca20e5f705a`): main 92,220 /
92,220, normalisation 76 of 123 with exactly the listed deviations, the response phase and the Go
regexes without a mismatch, and every top list at 100.0000 % (56,051 queries). The AdGuard DNS filter
has one hostname with stars by itself (`analytics-*.aasaam.com`), which is left out of the
comparison. The recorded tables did not change.

Live run on 2026-12-22 (parser version 2, top-lists snapshot `ce2b5ca20e5f705a`): main 92,215 /
92,215, normalisation 69 of 108 with exactly the listed deviations, the response phase and the Go
regexes without a mismatch, and every top list at 100.0000 % (56,055 queries; FireHOL's addresses
compared written as `|1.2.3.4^`). Both rule tables were regenerated: a bare address left the corpus
they record.

Live run on 2026-11-29 (`live-parity.sh`, baseline AdGuard Home v1.0.0 as recorded in
`parity-baseline.txt`, top-lists snapshot `a646c1db2926ce4c`): main 92,213 / 92,213 (100.0000 %; the
five more decisions are the #151 rewrite group), response phase all agree, Go regexes 0 mismatches,
top lists all at 100.0000 % (AdGuard DNS filter 15,344 · EasyList 13,434 · HaGeZi Pro 12,290 · HaGeZi
TIF 12,174 · FireHOL level 1 2,458 queries). The same run against the v0.107.80 baseline (snapshot
`13055bbb82e5f92c`) gave the same results; the regenerated response table differs only in its header.

Re-run on 2026-11-28 with golibs v0.35.20 and miekg/dns v1.1.73 (Dependabot #101): every group
below unchanged, the regenerated tables identical, and the top lists (fetched that day) all at
100.0000 % (AdGuard DNS filter 15,320 · EasyList 13,322 · HaGeZi Pro 12,270 · HaGeZi TIF 12,182 ·
FireHOL level 1 2,465 queries).

| Group | Agreement |
|---|---|
| main (the metric) | **92,208 / 92,208 (100.0000 %)**; excluded: 95 extension-rule decisions, 1,786 unusual-name decisions (12,012 unusual-name queries, 10,202 agree) |
| response phase | **106,256 / 106,256 (100.0000 %)**, 2,585 of them response blocks; excluded: 706 rules.md §6, 976 unusual bytes, 36 extension |
| top lists | AdGuard DNS filter 15,448/15,448 · HaGeZi Pro 12,198/12,198 (re-run in round 2, 100.0000 %); round 1: EasyList 13,902/13,902 · HaGeZi TIF (1.22 M rules) 12,166/12,166 · FireHOL level 1 2,473/2,473 |
| Go regexes | 40,000: 13,104 accepted, 26,613 refused, 283 over the NFA limit; 0 differ from Go |
| owner: normalisation | 62/83 agree; the 21 others are exactly the listed deviations |
| owner: several `$badfilter` | 2/12 agree; the 10 others are exactly the listed deviations |
| owner: path rules × `/` names | 0/12 agree; exactly the decisions path rules change |

## Which rule is named

Where several rules of the deciding level match, one is logged as the reason. That never changes the
answer. The edge (`picket_bundle::Bundle`) and core's reference (`BundleMatcher`) use one order:

1. the rule with the most conditions (`$dnstype`, `$ctag`, `$client`, `$denyallow`);
2. an address or range, then a pattern, then a name;
3. of two names the longer, and of two patterns the first in the bundle.

- **A pattern goes before a name** because the edge reads the cold part only when the hot part didn't
  decide. Patterns are always hot, so a pattern decides before a cold name is looked for. With names
  first, core would name the cold one, or the edge would have to read a page from disk for a name that is
  already blocked.
- **An address goes before a pattern** because the edge's IPv4 fast path blocks a listed address
  without running the patterns. One difference remains: where a block pattern with conditions or
  `$important` matches a listed address too, core names the pattern and the fast path the address. The
  self-check knows that case. The same goes for a name rule that matches the address's text, such as `||100.21^$important`.
- **A shorter name can stand for a longer one** on the edge: the compiled bundle leaves out a name that
  one above it already blocks, and a name in memory decides before a cold one is looked for. Core then
  names the longer one, and the self-check takes the shorter for the same decision.
- AdGuard asks host rules last. The compiled bundle doesn't hold which names came from a plain or hosts
  list, so core puts them last only among rules for the same name, which are one key on the edge.

`tests/parity.rs` of picket-bundle compares the rule named for each name, but not for addresses, with
the reference's.

## Semantics followed where urlfilter is quirky

- Inline `#` in host rules: urlfilter cuts the line one byte *before* the `#`
  (`0.0.0.0 example.com#x` blocks `example.co`); Picket does the same.
- A hosts line takes any token as its name (`0.0.0.0 2001:db8::1` blocks that answer address); a
  token keys can't hold becomes the exact-text pattern `|token|`, still a host rule. A mapping to
  another address (`192.0.2.1 2001:db8::1`) is that pattern with the address: the text name answers
  with it, and an answer address it matches is blocked (review round 2).
- The shortcut is a hard requirement: `/ads|tracker/` needs `tracker`, `/\bads\b/` needs `bads`.
  Suricata `pcre` and MISP `regex` rules aren't AdGuard's: unless the shortcut is a literal
  every match holds, their `/re/` starts `(?:)`, which leaves it none (`suricata::regex_pattern`).
- A MISP `regex` value is a PHP regex: in `/re/flags` the first `/` without a backslash ends it. A value
  that doesn't start with `/` is the regex itself. The flags `i`, `m`, `s`, `u`, `n`, `D`, `J`, `S`, `U`
  and `X` change nothing for a name, since case never counts and a name has no line breaks.
  - A value PHP reads and Picket can't express is skipped with a warning (`UnsupportedValue`), unlike in
    MISP, where it matches: the flags `x`, `r` and `A`, an empty regex, and syntax Go doesn't have, such as a
    lookahead. It doesn't count towards the feed's parse-error limit.
  - Syntax that Go reads another way than PHP is read as Go does: `a{01}` is that text, and `\10` an octal
    escape also after ten groups.
  - A broken value is a parse error: another flag, a value that starts with `/` and has no end, an
    unclosed bracket.
- In a DNS rule's options `\$` is `$`, as in urlfilter. A browser rule keeps both as written, since `$` ends
  the text in a regex and `\$` is a dollar sign: `domain=/^x\.com\$/` doesn't cancel `domain=/^x\.com$/`.
- A DNS pattern or regex of more than 4,096 bytes is skipped with a warning (`PatternTooLong`), where
  urlfilter takes any length. What such a line can cost grows faster than its length.
- A block bundle holds at most 1,000 blocking patterns that nearly every name runs, 1,000 whose text to search for
  starts alike, and none with more than 8 separators. It holds 65,536 patterns together, exceptions first. The rest is
  left out and reported (`src/admission.rs`, `docs/benchmarks/pattern-work.md`). An allow bundle and a lookup scope have
  none of the first limits, and aren't built with more than 65,536 patterns. urlfilter runs them all.
- A bare `^` pattern matches nothing, whatever its modifiers; `/*` (normalised to `^`) matches all.
- Parity is with one list. Each feed of a block bundle is read as AdGuard reads that list alone, so
  an exception cancels no other feed's block. An exception the compiled bundle can't carry leaves its
  block in place and is reported (`docs/decisions/0310-feed-local-exceptions.md`).
- `$badfilter` and `@@…$dnsrewrite` compare text as written: `||Example.org^$badfilter` doesn't
  remove `||example.org^`, and a rewrite's CNAME keeps its case (`Self.EXAMPLE` isn't the name).
- Among a block bundle's compiled `dns` and `ip` rules a `$badfilter` cancels rules of its own feed
  only, where AdGuard applies it to every list at once: a provider corrects its own list, not
  another provider's. The feeds of other bundles act as one list, as a browser list does.
- `$badfilter` never touches `$dnsrewrite` rules, and a `$dnsrewrite,badfilter` rule rewrites.
- `$badfilter` doesn't compare `$dnstype`, `$denyallow` or `$dnsrewrite`; one with its own
  `$dnstype`/`$denyallow` removes its target only for queries it matches.
- Rewrites and `@@…$dnsrewrite` follow urlfilter's matched-rule order, including the exception it
  skips after one that removed an earlier rule (that one then merges as a value).
- That order depends on every rule AdGuard files before the rewrites, also a browser rule without
  browser-only options. Picket counts only rules the bundle takes. Not counted are browser rules between
  `!#if` and `!#endif` or dropped by a feed's settings, and rules of a type that the feed or the bundle
  leaves out (`@@||name/` counts as a DNS rule). So with `@@||abc.company/ads` inside an `!#if`, then
  `||abc.com^$dnsrewrite=NXDOMAIN;;` and `||abc.com^$dnsrewrite=REFUSED;;`, Picket answers `abc.com` with
  the first and AdGuard with the second. It takes two different answers for one name, and such a rule
  whose text begins like theirs.
- Core keeps the order of a feed's rewrites as its file has it now, but the other rules keep the lines they were
  first read on. A rule that moved from below two rewrites to above them still counts as below. It matters
  only where rules have taken every five-byte slice of a name's text, so mostly for short names: with
  `||nas.lan^$dnsrewrite=NXDOMAIN;;`, `||nas.lan^$dnsrewrite=REFUSED;;` and then `||nas.lan^$ctag=user_child`,
  the first answers `nas.lan`. With the last rule on top AdGuard answers with the second. Core does too in
  a new feed, but not in one where the rule was moved there. Knowing the current order of every rule would
  take a write for each line that moved.
- `@@…$dnsrewrite=…` with an MX, SRV or HTTPS/SVCB value cancels nothing (Go compares pointers).
- An HTTPS or SVCB `$dnsrewrite` with a parameter Picket can't encode (an unknown key, a port that is no
  number) is refused when the list is read, as an invalid modifier value. AdGuard Home takes the rule and
  leaves that parameter out of its answer.
- `$denyallow` rules never match IP text; entities follow `matchWildcard` (public suffix from
  `x/net/publicsuffix`, ICANN only, and its text test); `||1.2.3.4^` also decides the name `1.2.3.4`
  and its subdomains; `||10.0.0^` matches the address text's last labels (`1.10.0.0`, not `10.0.0.7`).
- `$client` with an IPv4-mapped address never matches an IPv4 client.
- Unlike urlfilter, which compares client names as written, `$client` reads a MAC in any usual spelling
  (`AA-BB-CC-DD-EE-FF`) as `aa:bb:cc:dd:ee:ff`, the one name an edge gives a client.
- Go regex syntax as Go 1.27 reads it: `\C` refused, numeric and repeated capture names accepted,
  nested repeats over 1000 copies refused, loose Unicode names (`\pl`, `\p{Letter}`, `\p{greek}`),
  scripts as Script (not Script_Extensions), factoring quirks kept.
- A host rule is a token that passes AdGuard's host-name check on its A-label, lowercase form; a
  trailing dot fails it, so `example.com.` and `ads.` stay patterns (and `https://ads.` isn't the
  protocol/port extension of `ads`).
