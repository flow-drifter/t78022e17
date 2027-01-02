# 0460: Ignored rules

Status: accepted.

## Context

A provider's list can have a bad rule. An allow rule for the name also overrides every other block of it and of the
names below it. A `$badfilter` rule cancels rules of its own feed only
([0310](0310-feed-local-exceptions.md)), and never plain names or hosts lines. So an admin had no way to take
one rule out.

## Decision

**An ignored rule is as if its list didn't have it**, in everything that is built from the bundle: the names,
addresses and firewall ranges that edges get, and the browser lists.

- A bundle of purpose `ignore` holds the entries. Core makes one, `ignore-common` ("Common ignores"), with the
  manual feed `manual-ignore`, both empty at first.
- A block bundle names one ignore bundle (`BundleDef::ignore`): Picket's default, another one, or none.
- An entry takes the rules written for exactly its name, address or range, in any form and with any options:
  `||name^`, `name`, `0.0.0.0 name`, `||name^$important`, and the browser rule `||name^$third-party`. The root of a
  site is the name too, in DNS and browser rules: `||name/` and `||name/*`. An address is the same as a hosts row
  (`0.0.0.0 192.0.2.1`) and as a pattern (`||2001:db8::1^`), and so is an entry in one of these forms.
  `*.name^` is written for the names below only, and takes only rules like itself. A browser rule without the
  closing `^` (`||name$script`) is read as DNS rules are: as the name, though a browser matches longer names too.
- A rule for another name still blocks, above and below. An entry doesn't touch other wildcards, regexes, exceptions,
  rewrites, host mappings, rules for a path (`||name/ads/`), rules that hide or change parts of a page, and IDS
  signatures.
- It takes rules of feeds that come from a provider. Manual feeds and Picket's own lists always count: an admin
  edits the one and switches off rules of the other.
- An entry with conditions (`$dnstype`, `$client`, …) takes nothing, as it would take more than it says.
- An ignore bundle holds manual feeds only, as a provider's feed there could let names through, and only feeds that
  are in no bundle of another purpose: a line there would block or allow the name as well.

## How

**One place.** `compiler::source::View` turns stored entries into rules (`Row`), and leaves the ignored ones out
there, feed by feed: before feeds are merged, exceptions applied, keys pruned and parts chosen. Builds, replay,
explanations, previews, retro alerts and safety checks all read through it. No other module can make a `Row` from an
entry. The browser lists read their rules' text by themselves and ask `ignore::Ignored`.

**A build** compares what the ignore bundle held at the last build with what it holds
(`BuildState::ignores` and the feed runs). Each entry that came or went is looked up in the providers' feeds. The
keys it concerns are compiled again with the names below them, so that rules come back that the ignored one had
made superfluous. No list is read again. A broad block that comes back raises its alert, and one that is ignored
resolves it. The console asks first: saving an ignore list, an ignore bundle or a bundle's setting with
`review_broad` is refused with the broad blocks that would come back, unless it has to read more ignored entries
than the limit below. Since the feeds aren't in the definition hash, choosing another ignore bundle is an
incremental build too, and an update to this release builds nothing anew.

**Versions.** The stored definition names the ignore feeds and the members that come from a provider, and the feed
runs say what they held. Versions of earlier releases name none and are read as before, so the compiler version
stays. It also stays when an entry takes more rules than before, as since 1.0.8 the hosts rows of an address: a build
says how it read the entries (`BuildState::ignored_as`), and the first start after such a change looks up those that
are there once more and compiles the keys of the rules they take. An older version is then explained by the new
reading, which can differ from what it decided for a name ignored in such a form.

**Edges** get what is left, and nothing of this purpose: they refuse a config with a value they don't know.

**Limit.** The entries are held in memory, at most 100,000 for a bundle. Past that the build fails with an alert
and the bundle keeps its last version.

## Not chosen

- **In the feed or its settings.** Lists copy each other, so the next one still blocks the name; and each edit
  would read the whole list again.
- **Letting `$badfilter` of a manual feed reach other feeds.** It can't name plain and hosts lines, and lines that
  are there today would begin to let names through.
- **`manual-block` in a bundle of its own without ignores.** Every profile that has `block-common` would need the
  new one, and the order of bundles decides which rule answers.
