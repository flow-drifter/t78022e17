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

A rule in `rich.json` has a typed field, `except`, with five lists. Bundle `FORMAT` is 7 and
`COMPILER_VERSION` is 5.

| List | Written | Exempts |
| --- | --- | --- |
| `exact` | `@@\|name^`, `@@\|name^\|` | the name |
| `below` | `@@.name^` | every name below it |
| `subtree` | `@@\|\|name^` | the name and every name below it |
| `ordinary` | `@@\|\|name^\|` | the name, and names below it whose further labels hold only letters, digits, `-` and `_` |
| `globs` | `@@\|\|api-v*.example.com^\|` | the names the wildcard matches |

- Names compare by whole labels. They are never read as address text, as `$denyallow` reads
  `::1%x.other.example.com`, so exclusions are not `$denyallow` entries.
- **Priority is not in the format.** Core compares levels per block: `@@` exempts from ordinary
  blocks, `@@…$important` from both kinds. An important block carries only important exceptions.
- A block with exclusions is a rich rule, so its key stays hot, isn't pruned and doesn't prune the
  keys below it. If another feed blocks the same key outright, the narrowed block is dropped and the
  key is plain again.
- **IP blocks need no format.** The exempt addresses are cut out of the range before runs are
  folded.
- Host mappings are narrowed like blocks. `$dnsrewrite` rules and `@@…$dnsrewrite` keep acting
  across the bundle, and so do all exceptions in bundles that don't block.

### Wildcard exceptions over indexed blocks

A wildcard is supported when it is `||…*….name^` or `||…*….name^|` with a fixed `name` of at least
two labels. Its matches all lie under `name`, so it concerns the keys at, above or below that name
and no others. The edge compares it only after such a key matched, with a linear scan over the
text: no regex, no compile step and nothing counted against the pattern budget.

The name must also be at or below the fixed ending by whole labels, so a dot inside a label isn't
taken for a boundary. `||…^` without the final `|` also matches a name that holds a separator byte
inside a label after the fixed ending. Those names stay blocked.

### What is not supported

The block stays whole and core reports the exception, its feed and the cause:

- `conditional`: the exception has `$dnstype`, `$client`, `$ctag` or `$denyallow`, or a conditional
  `$badfilter` cancels it;
- `regex`, `wildcard`: no fixed name bounds the keys it concerns;
- `pattern_block`: the block is a wildcard or regex. Attaching an exclusion there works, but
  changes the pattern segment (several MiB) for each edit. Two AdGuard rules are affected today;
- `address_text`: the exception matches part of an IP rule's address by its text (`@@||3.4^` against
  `||1.2.3.4^`);
- `too_many`: past 1,024 exclusions on one block it keeps those whose reversed names sort first.

Each of these can only add a block. Whether a pair is supported depends on the two rules alone, so a
matcher over one value's candidate rules agrees with the compiled bundle. Only `too_many` depends
on the rest of the feed. The matcher takes that cut from the same index the compiler uses.

The scan looks at names of ordinary bytes. An exception that only a name with a separator byte inside
a label escapes (`ok.example.com!`) keeps the block and isn't reported.

Most of what the scan finds are odd overlaps: `@@||ok.example^` can't exempt `ads.ok.example` from
`/^ads\./`, and AdGuard's list has 195 such exceptions. The report therefore tells whether the two
rules meet at a name one of them names (`own_name`). Those lead the list and raise a warning; a feed
with only the others raises an informational alert.

A manual feed is held to the same rules. A save, or a change to the feed or a bundle, is refused
when it would leave out an exception

- of a kind no block can carry (`conditional`, `regex`, `wildcard`) that meets a block,
- whose own name a wildcard or regex still blocks, or
- past what its block carries,

or when the file has more exceptions than a feed applies (100,000), or has exceptions and more rules
than are checked (500,000).

A bundle with any exception left out can't be a lookup exclusion: it would keep names from lookups
that its feeds don't block. One with more exceptions than the scan takes (20,000) counts as such.

### What a published version keeps

- **The compiler version, in its own column** (`bundle_versions.compiler`). A later compiler may
  read the same rows differently, so replay under another policy is `unavailable`, not a guess.
- **Nothing else about exceptions.** The version's member feeds, rule types and feed runs name the
  exact source rows, and exclusions, cuts and unsupported pairs all follow from those rows. The
  reference matcher reports `exception` with the deciding rule and the blocks it cancelled, so
  core can explain a pass the edge logged without a reason.

### Which keys an exception edit changes

Every supported exception has one **anchor**, the name all its matches end with. Adding, removing
or cancelling one can change the feed's blocks at the anchor, at its ancestors and below it, and
nothing else among the keys. Ancestors are point lookups. A changed ancestor alone need not expand
to all its descendants: only those a changed pruning state reaches. An address exception changes
the IP pass, and no exception changes the pattern segment.

Until bounded discovery exists, a changed exception in an incremental build makes that build
compare every key. It still publishes only the keys that differ.

## Work split

| Issue | Owns |
| --- | --- |
| #1709 | The rules above, the format, both compilers, the reference and edge matchers, tier and attribution's view of a key, reports, refusals in manual feeds and lookup exclusions, the console, the version column, and the full comparison as a fallback |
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
