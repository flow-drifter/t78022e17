# 0310: Feed-local exceptions in a block bundle

## Context

An exception (`@@`) in a block bundle used to reach the edge as an allow, which overrode every
feed's blocks. One provider's exception for its own list so unblocked names that other lists block
on purpose. `$badfilter` already cancels rules of its own feed only; exceptions now do too.

Matching each feed on its own at the edge would give this exactly, at the cost of one lookup per
feed. The edge keeps one index, and core works out what each exception does to its own feed's
blocks.

## Decision

Core resolves a block bundle's exceptions while it compiles, feed by feed, after that feed's
`$badfilter` rules and before it merges feeds, prunes keys or picks a tier. The published bundle
holds no exception. A block that an exception

- cancels whole is left out;
- cancels in part keeps only its remaining forms (the name, or the names below it);
- cancels for names below it carries those names as **exclusions**.

`crates/picket-rules/src/exclusion.rs` is the one implementation. Core's compiler, the test
compiler in `picket-bundle`, the reference matcher and the edge all use it.

### Representation

A rule in `rich.json` has a typed field, `except`, with five lists. It came with bundle
`FORMAT` 7 and `COMPILER_VERSION` 7.

| List | Written | Exempts |
| --- | --- | --- |
| `exact` | `@@\|name^`, `@@\|name^\|` | the name |
| `below` | `@@.name^` | every name below it |
| `subtree` | `@@\|\|name^` | the name and every name below it |
| `ordinary` | `@@\|\|name^\|` | the name, and names below it whose further labels hold only letters, digits, `-` and `_` |
| `globs` | `@@\|\|api-v*.example.com^\|` | the names the wildcard matches |

- An Adblock list's `@@||name^|` and `@@||name` are `@@||name^` when the name is complete: two labels or more
  under a known public suffix, and no suffix itself (`docs/hostname-policy.md`, "Which rules go where").
  They are then in `subtree`, and exempt every name below. `ordinary` holds those left: a suffix
  (`@@||co.uk^|`) and names without a known suffix (`@@||printer.lan^|`).
- Names compare by whole labels. They are never read as address text, as `$denyallow` reads
  `::1%x.other.example.com`, so exclusions are not `$denyallow` entries.
- **Priority is not in the format.** Core compares levels per block: `@@` exempts from ordinary
  blocks, `@@…$important` from both kinds. An important block carries only important exceptions.
- A block with exclusions is a rich rule, so its key stays hot, isn't pruned and doesn't prune the
  keys below it. If another feed blocks the same key outright, the narrowed block is dropped and the
  key is plain again.
- **A block at or below the name of an `ordinary` exception still blocks the names with other bytes
  below it.** `||n1.com^` with `@@||com^|` passes `n1.com` and `www.n1.com` and blocks `x!.n1.com`, as
  the list does alone; dropping the block would pass that name too. The block carries the
  exception's name (`com`), not its own, so the plain blocks below one such exception share one rule
  in `rich.json`, however many there are. A key has only ordinary labels, so both names exempt the
  same names below it. Those keys stay hot.
- **IP blocks need no format.** The exempt addresses are cut out of the range as runs are folded. An
  exception names an address with any anchors or none (`@@||2001:db8::1^`, `@@192.0.2.1`), in the
  form Go writes it. It exempts that address only. As text it would match others too:
  `@@192.0.2.1` also `192.0.2.10`, and `@@||2001:db8::1^` also `2001:db8::1:2`, since `^` takes the
  `:`. Those stay blocked, as a bare address blocks no other either. An IP rule left so isn't reported;
  a key or a pattern is, as an odd overlap.
- **A wildcard or regex block goes when an exception of its feed has the same text**, as one matches
  whatever the other does. `||2001:db8::1^` is such a block: an IPv6 address has no key. A hostname glob
  (`ads*.example.com`) goes with `@@ads*.example.com`, which is read as an exception of the same glob.
- Host mappings are narrowed like blocks. `$dnsrewrite` rules and `@@…$dnsrewrite` keep acting
  across the bundle, and so do all exceptions in bundles that don't block.

### Wildcard exceptions over indexed blocks

A wildcard is supported when it is `||…*….name^` or `||…*….name^|` with a fixed `name` of at least
two labels. Its matches all lie under `name`, so it concerns the keys at, above or below that name
and no others. The edge compares it only after such a key matched, with a linear scan over the
text: no regex, no compile step and nothing counted against the pattern budget, nor against the 65,536
patterns a bundle may have. Replay does read them as patterns. It keeps at most 64 MiB of one feed's, some
60,000, and past that its answers are incomplete.

The name must also be at or below the fixed ending by whole labels, so a dot inside a label isn't
taken for a boundary. `||…^` without the final `|` also matches a name that holds a separator byte
inside a label after the fixed ending. Those names stay blocked.

### What is not supported

The block stays whole and core reports the exception, its feed and the cause:

- `conditional`: the exception has `$dnstype`, `$client`, `$ctag` or `$denyallow`, or a conditional
  `$badfilter` cancels it;
- `regex`, `wildcard`: no fixed name bounds the keys it concerns;
- `pattern_block`: the block is a wildcard or regex of another text. Attaching an exclusion there works, but
  replaces the whole pattern segment for each edit: several MiB when this was decided, less since
  (`docs/benchmarks/pattern-alternatives.md`). Two AdGuard rules are affected today;
- `address_text`: the exception matches part of an IP rule's address by its text (`@@||3.4^` against
  `||1.2.3.4^`);
- `too_many`: past 1,024 exclusions on one block it keeps those whose reversed names sort first. On a
  block of one name (`|b.example.com^`), no more than 1,024 wildcard exceptions at the names above it are
  tried. With more, those at the name where the count is passed and below it don't apply, and the block
  stays. Any other exception for its name still applies. The public lists have at most two at a name and
  those above it.

A block that carries exclusions also counts for the bundle's limit on rules with conditions (below).
Past it the block keeps whole, as with `too_many`.

Each of these can only add a block. Whether a pair is supported depends on the two rules alone, so a
matcher over one value's candidate rules agrees with the compiled bundle. Only `too_many` depends
on the rest of the feed. The matcher takes that cut from the same index the compiler uses.

The scan looks at names of ordinary bytes. An exception that only a name with a separator byte inside
a label escapes (`ok.example.com!`) keeps the block and isn't reported.

Most of what the scan finds are odd overlaps: `@@||ok.example^` can't exempt `ads.ok.example` from
`/^ads\./`, and AdGuard's list has 195 such exceptions. The report therefore tells whether the two
rules meet at a name one of them names (`own_name`). Those lead the list and raise a warning; a feed
with only the others raises an informational alert.

The scan has a work limit, 3.5 billion units for a build: over ten times what the 114 public lists need together.
A manual file is checked alone and has 700 million; the largest public list needs 163 million. The scan takes
the exceptions to the block patterns a page of patterns at a time, since preparing a pattern costs most of the
work. Whatever it stops before, it still checks each exception's own name. Only what it does there for blocks
with a wildcard or a regular expression, and for address ranges, has a limit: 40 million steps in one scan.
Which names a pattern matches can't be known without trying, so a list made to be slow could hold up a build
for hours.

Both count what a regular expression can cost, not how many there are. A step is 35 units of work, or part of
them:

- **Building one** costs 17,500 units and one for each three bytes of it. One too large to build costs as
  much as the largest, since it takes as long to find that out.
- **Reading its text** costs 100 units a byte, since a long one can come to a small automaton.
- **Running one** on a name costs the bytes of its automaton times the name's characters, divided by 25.
  Few need a hundredth of that, but nothing tells which.
- **Looking at a pattern** that the matcher's index gives for a name costs 20 units in the scan, and for a
  wildcard its length times the name's, divided by 64. The lookup itself costs two for each character.
- **Comparing two** costs two units each time a pair of an exception and a block is looked at, also where their
  levels, clients or query types rule it out. Where they don't, it costs one for each step of the proof, and
  half their states more where the step was not worked out before.

The look at own names also counts one step for each pair of an exception and a block with a wildcard or a
regular expression, but for those that the matcher's index or the rules' levels and query types already rule
out, and a few for each lookup, rule and address range.

The 114 public lists need at most 59,000 steps together for their own names. The slowest lists found so far
reach the 40 million in some 15 seconds, in a release build on a busy machine. The check of a manual file does
both parts, and would take up to about 25 seconds there. A change of a feed or bundle can hold the
configuration's lock for as long while it checks a manual file. A build does its part in short steps, about
40 seconds in all.

A list made for it can still take longer than its charge says. Known cases, on a busy machine:

- Many exceptions beside blocks that match every name (`*$denyallow=…`): some 50 seconds for a manual file.
- Many different blocks below a name with as many wildcard exceptions as a block carries: some 40 seconds
  for 400,000 blocks, and several minutes if the names or the wildcards are very long.
- Exceptions at a hundred names one below the other, all with too many wildcards above them, and many blocks
  below the last: a build reads these blocks once for each of the names.
- Rewrites and rewrite exceptions of different feeds whose long values differ only at the end. The size of the
  lists bounds these.

The checks that look at one pattern alone, once each, count the same way: whether it can match an address,
and whether it is broad, which counts only the running. One that passes its limit there is taken to match.

A build past the limit goes on, lists the exceptions it did not get to as unchecked and warns that the
scan is incomplete. A manual save past it is refused, with how many exceptions and such blocks the file
has. So an exception that stays blocked at its own name is marked or listed as unchecked, and a manual
save with one is always refused. Two kinds of exceptions are only listed, and a manual save accepts them:

- An address written as a pattern (`@@|192.0.2.1|$dnstype=A`, `@@||2001:db8::1^$dnstype=A`) in a blocked
  range, which no scan decides.
- A pattern that meets a block only at the block's name (`@@/^ads\./` and `||ads.example.com^`), if the scan
  stopped before it. Finding it takes the work the limit is there to bound.

An exception depends on the rules of its own feed alone. An incremental build therefore scans all of
the exceptions of the feeds that changed, against all of those feeds' rules, and replaces their rows:
the report equals that of a fresh bundle, unless one of the scan's limits, which the feeds share,
cuts it: its work, or the rules it reads for the exceptions. The rows of the other feeds stand.
`bundle_cancellers.scan_cut` marks a row whose scan stopped early, so the warning on an incomplete
scan stays until every such feed has been scanned in full.

A manual feed is held to the same rules. A save, or a change to the feed or a bundle, is refused
when it would leave out an exception

- of a kind no block can carry (`conditional`, `regex`, `wildcard`) that meets a block,
- whose own name a wildcard or regex still blocks, or
- past what its block carries.

Rules for different query types meet nowhere, nor do rules for different single clients, both given by address
or both by name. Any two clients count as meeting in a scan that stopped. So do any two clients and query
types where an exception pattern may match an address in a blocked range.

A file is also refused when it has more exceptions than a feed applies (100,000), or has exceptions and more
rules than are checked (500,000).

A bundle with any exception left out can't be a lookup exclusion: it would keep names from lookups
that its feeds don't block. One with more exceptions than the scan takes (20,000) counts as such.
So does one with an exception pattern that no block can carry and that may match an address, if its feed blocks
a range of the same family (IPv4 or IPv6) with a lower priority, whatever the range, and the clients and
query types of the two.
A bundle that leaves out other rules for one of its limits (on patterns, rules with conditions or
`$denyallow` entities) can't be a lookup exclusion either: names that its feeds block could then be sent to
the lookup provider.
A build that would make an exclusion one is refused. The refusal names the first few of what is left out. No
feed's changes reach the bundle until a build passes again.

Core's own scope checks read a block bundle as its **published version**, its definition and feed
runs, never as the feeds' latest runs. A name left out of lookups for being in the bundle is then
one that version blocks, also while a build is refused, failed or still to run.

| The bundle | A name is in it when |
| --- | --- |
| Block, with a published version | that version blocks it |
| Block, with none yet | undecided until its first build: no call is made |
| Block, with a version core can't read (its feed runs are gone, or another compiler built it) | undecided until the next build: no call is made |
| Any other purpose | its current definition matches it at the feeds' latest runs |

The last row is on purpose. These bundles block nothing, so no name goes without both checks, and an
edit of a scope counts at once.

A bundle without a build held no name here at first, as on an edge without the bundle. The provider was
then sent the names the bundle is to keep from it, for as long as its first build failed. An edge no
longer does that (#2496), and core doesn't either (#2546). A name answered meanwhile isn't looked up
after its answer.

### The limit on rules with conditions

`rich.json` holds each distinct rule with conditions, an answer or exclusions once. The builder keeps
it within 96 MiB: 57,344 small rules, or about 11,000 blocks with 20 exceptions each. A bundle past it
still builds. Its rules are taken in bundle order while they fit
(`picket_bundle::rich::RichAdmission`). From the first that doesn't, every rule with conditions is left
out, in later feeds too, and every block that would carry exclusions keeps whole. Plain blocks stay.
An alert gives the number for each feed.

Two more things count:

- **Combinations.** `rich.json` keeps each different combination of rules at a name, and has room for
  262,144 with the rules. Only when they don't all fit is every rule of such a name counted as one more,
  since any of them may be the last one left. Blocks that are rules only for their exclusions
  make combinations too, with rules with conditions or alone. Finding those means reading the blocks, so
  it is done only when a bound on their number leaves them no room. They leave out rules only where
  nothing else is left out and `rich.json` can't be written with them.
- **Rules that name a `$denyallow` entity**, at most 100,000.

The place depends on the bundle's rules alone, so the build, replay, explain, previews, warning checks
and lookup scopes each find the same one (`compiler/rich_cut.rs`). When it moves, the next build
compares every key. Rules that go keep their places in `rich.json` until others take them. A build that
leaves too many such places starts again as a fresh one.

### Broad blocks

A block of a top-level name or a public suffix that its feed's exceptions cancel whole is out of
force, as if a `$badfilter` cancelled it. It raises no `broad_block` alert and is no blocked public
suffix. An edit that ends the last such cancellation, by dropping the exception or by adding a
`$badfilter` on it, gets the `review_broad` review, and the build that applies it raises the alert.
An exception that leaves any of the block changes none of this, nor does one with the text of a
wildcard or regex block: a broad one is reviewed and raises its alert when it is added, exempt or not.

### What a published version keeps

- **The compiler version, in its own column** (`bundle_versions.compiler`). A later compiler may
  read the same rows differently, so replay under another policy is `unavailable`, not a guess.
- **Nothing else about exceptions.** The version's member feeds, rule types and feed runs name the
  exact source rows, and exclusions, cuts and unsupported pairs all follow from those rows. The
  reference matcher reports `exception` with the deciding rule and the blocks it cancelled, so
  core can explain a pass the edge logged without a reason.

### Which keys an exception edit changes

Every supported exception has one **anchor**, the name all its matches end with
(`exclusion::anchor`). Adding, removing or cancelling one can change the feed's blocks at the
anchor, above it and below it, and no other key. An incremental build therefore adds to the keys
its changed entries name:

- the anchor of each changed exception, or of the exception a changed `$badfilter` rule names, with
  every listed name below it;
- each name above it with a block that carries exclusions, before or after, a point lookup. Where
  the block no longer covers the names below it as it did, as when a plain block gets its first
  exclusion, those names follow.

An exception for an address also reruns the IP pass. Every build reads all patterns, with the
exceptions that cancel one.

Two cases compare every key. A feed with more than 100,000 exceptions applies none, so passing that
number, or dropping back below it, changes blocks the edit doesn't name. And past 200,000 names above
the changed exceptions, looking at each costs more than it saves.

### Versions side by side

A block carries the exclusions of the version its part was built at, and each part reads that
version's `rich.json`. So while an edge swaps parts, the blocks it holds are blocks of the old or
the new version, and a name both leave open stays open. No activation layer is needed.

A name both versions block through different keys stays blocked too, for example when B drops its
block of a name as A drops the exception for it: the edge keeps the old version's blocks until the
config swap ([0370](0370-the-version-a-block-list-keeps.md)).

Replay follows the parts. In a record made between two versions, a feed's exceptions apply to that
feed's blocks of the same version, and a key is read at a version only for a part that version could
place it in. Two limits remain, because replay reads the feeds' rules and not the published keys:

- With the `auto` tier it can't tell which part a key was in. If the versions give the key different
  values, the result is incomplete, not a guess.
- It can report a block that a parent made redundant in the version the key is read at. The edge
  held no such key, and passes the name while the parent is at the other version.

### How long a version can be explained

A bundle version pins the feed runs it records, so the entries it was built from stay readable while
the version is kept. Two things end that: retention removes the version, or a member's damaged store
is rebuilt, which ends what its older runs held. Either way replay answers `unavailable` and names
the feed; it never reads today's entries instead.

## Work split

| Issue | Owns |
| --- | --- |
| #1709 | The rules above, the format, both compilers, the reference and edge matchers, tier and attribution's view of a key, reports, refusals in manual feeds and lookup exclusions, the console, and the version column |
| #1710 | Bounded discovery of changed keys, parity of incremental and fresh builds, handovers between parts and versions, rollback, and replay across versions and policies |

They merge together: a partly updated bundle must decide as a fresh one.

## Alternatives

- **Generate `$denyallow`.** It skips names that look like addresses, exempts unusual names below
  `@@||name^|`, and mixes generated names with authored ones.
- **Store the exclusions in the domain index.** A second kind of value there needs its own deltas
  and activation rules. `rich.json` already has both.
- **Subtract regexes.** Unbounded in size and hard to check. The supported forms cover every
  exception seen to meet an indexed block.
- **Keep exceptions on the edge, tagged by feed.** Each match would have to name its feed, for hot,
  cold and pattern parts alike.
