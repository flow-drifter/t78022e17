# 0300: Read accepted files again when the parser changes

Status: accepted.

## Context

A feed's entries are what core's parser made of a file. When a release changes the parser, the
stored entries stay as the old one made them until the source serves other bytes: an unchanged
file or an HTTP `304` starts no run. Core keeps the accepted file (0003, Raw downloads), so it can
read it again itself.

A re-ingest already reads the accepted file again after a settings edit. It is the wrong tool for
a parser change. It lists the file anew, so in a feed that aggregates, a rule the old parser made
and the new one does not is only marked dropped, and without an expiry it stays for ever. The
format-edit replacement would remove it, and with it every older entry of the feed.

## Decision

**Version.** `picket_rules::formats::PARSER_VERSION` names what core makes of a file's bytes.
Every change of parsing, classification or normalisation bumps it. A change of what a bundle
makes of stored entries bumps the compiler version instead, and one of how an edge answers bumps
neither. Each run stores the version that read all of its feed's entries
(`feed_runs.parser_version`). There is none (`NULL`) after an import into a feed another version
read, or a new download that leaves such entries behind in an aggregating feed: no version can
certify those, so a release and a rollback both read them again. A replay follows such a download
at once.

**Trigger.** At start, and when a feed's settings or gates change, a feed whose newest accepted run
has another version, older or newer, gets a run of kind `replay` on the feed's re-ingest path
(`feeds/replay.rs`). No check and no network call is involved. If the settings changed too, the
replay reads the file with the new ones.

**What a replay corrects.** The file is the listing of one run, the *observed* run, which repeated
replays carry on (`feed_runs.observed_run`).

- A `replace` type is computed again from the file.
- In an `aggregate` type the replay closes an entry the file no longer gives only if the file is
  what it stands for: not dropped, and last listed by the observed run. Entries dropped before,
  and entries an import listed later, stay.
- New entries are last seen at the observed run and first seen when the source gave the file, or
  at the first-seen date of the entry their line had before. The listing runs, last-seen runs and
  dropped marks stay, so no hot-tier rank, omission or expiry moves. `replayed_at` has the
  replay's own time; the run's other times and version are the source run's.
- A corrected rule that the file or the store has already is one entry with it, last seen when the
  later of them was.
- An entry outside the file is checked by the line it keeps. It is replaced, with its history,
  only if the line is whole, is one rule by itself (not a DNS and a browser rule), names the entry's key, was the entry's line
  when it was last listed, and the feed has no entries of other format settings. Otherwise it
  stays and is counted in `feed_state.unreprocessed_*`. While there are such entries, every run
  checks the lines of what it leaves again, so the count and its examples follow the entries.

**Judgement.** The replay passes the integrity and format checks and the parse-error, entry-count,
drop and size gates. The change ratio does not judge it: rewriting the flags of every rule is 100 %
removed and 100 % added. Nor does a replay become what the next download is judged against, since it
counts imports too. The publishing transaction checks again that the accepted run, the source
generation and the settings are the ones it was set up for.

**Approval.** A changed parser can let more through: a rule more in an allow bundle allows, one more
in a lookup exclusion (a scope or block bundle) skips a check, also an address rule of a block bundle
that matches names too (`||192.0.2.1^`), and one more exception (`@@`) in a
block bundle unblocks. So does one cancellation (`$badfilter`) less of such a rule, one more of a
block rule and, in an exclusion, one exception less. A DNS or IP rule more in an ignore bundle ends the blocks
of what it names, so it counts as in an allow bundle. Browser rules count too, since the exported lists carry them. A run that reads the
feed with another parser than its entries is reviewed for that (`feeds/review.rs`), given the
bundles that hold the feed. A changed rule does not count if the same rule with at least its
coverage goes in the same run, so an exact rule made of a wider one passes. Other rules that may
cover it already are not looked for: a needless hold costs a click.

A lookup inclusion is not held. A provider, or a profile's attachment of one, that names
`include_bundles` is sent only the names those bundles match, so a rule more sends more names to a
third party. But it adds a check and skips none, and the list was attached to say what to send. An
exception more, or a rule less, takes names from that check. That is not held either: an inclusion
picks what to ask about, and leaves every other name unasked already.
What a feed reaches, inclusions among it, is shown where the feed is edited instead (`feeds/uses.rs`).
A new parser version can widen an inclusion without an edit; the run in the feed's history shows what
changed.

- A replay with such a change is stored as a held run (gate `parser_scope`) and the feed keeps its
  entries. `POST /feeds/{id}/parser-replay` with the run approves it. The file is then read again,
  through every other gate, and the settings, source, accepted run and bundles are checked again
  as it is published. It is judged anew when what the feed's bundles do with its rules changes,
  and ends when no replay is needed any more, as after a rollback.
- Only what was reviewed is approved. If an import or the expiry sweep changes the entries, the
  replay is judged again. A download held for this moves to a new run id, so an accept sent for it
  before does not reach it.
- A new download or settings edit gets the same review while the feed still has another version's
  entries, since the change cannot be told from the parser's. An admin accepts one held for this
  like any other, but waiting does not confirm it. Once the replay is approved, a download
  that waited, or a save of a manual list, is judged again by itself, by the usual gates. Accepting
  one held for another reason is no approval: it is held again, now with the changes shown.
- Other feeds, and bundles without the feed, go on. A bundle with it builds from the entries the
  feed has; `BundleStatus.earlier_parser_feeds` names it.

A replay that is not applied raises `feed_parser_replay`, apart from `feed_held`. Its run has the
counts per rule type and examples of the DNS and IP rules it would add and remove.

**Failure.** A replay that is refused or fails leaves the accepted entries and is stored as a
rejected run. A missing or damaged file is one: no older file, waiting download or import stands in
for it. The same file, settings, gates and version are not tried again, at a start either, until
one of them changes, the store is rebuilt, a check restores the file, or an admin asks. A waiting download is not
touched. A run that a stop interrupts has stored nothing, and the next start runs it.

A settings edit that no replay is needed for (below) is read by a `reingest` run. If an internal
error stops that run, it is stored as a rejected run too and raises the same alert, but it is tried
again by itself: the edit is what an admin asked for, and nothing else reads the file. The waits
double from a minute to an hour, and further failures of the edit only update that run. A file that
cannot be read is a rejection with the same alert, which does not start again by itself.

**Damaged stores.** The rebuild (0060 §5) runs first. It reads only files the current parser has read
in a run of the feed before, so no unjudged parse is published; a replay after it reads the newest
file. If a rebuild loses
records, the entries whose lines say something else now are counted as unreprocessed, since a
salvaged record may be an older state.

**Bundles.** A bundle's builds wait while a replay of a member is queued or running, and start when
the last one ends, however it ends. A compiler change in the same release is part of that one
build. Other bundles are not held up.

## Consequences

- Records that damage destroyed do not come back from older downloads or imports another parser
  version read. The rebuild counts the files it left out.
- An aggregate entry that was listed more than once and then dropped is not corrected by its line:
  the entry keeps the line that added it, and a later listing may have had another. The same
  entry can keep a line that a later parser reads as something else while another line of the file
  still gives it; the check that the line names the entry's key leaves few such cases.
- Original Suricata signatures are stored as written. A replay adds the ones the parser now takes
  and, in aggregate mode, changes no stored one.
- Replays are not new at the source, so retro-match and the provider's activity leave them out.

## Settings and attachments

What a feed's bundles let through changes in two more ways. Both use the review above.

**A settings edit.** A feed whose accepted file reads differently with its new settings is read again
at once, as before, unless an allow bundle or a lookup exclusion holds it. Then the run is a replay
under the rules above: it is held if it lets more through, a start does not repeat it, a download
made meanwhile is held too, and `POST /feeds/{id}/parser-replay` approves it.
`FeedStatus.parser.settings` tells it from a parser change. Three things differ:

- Exceptions a block bundle gains are not held. They are what the edit asks for.
- The drop gate does not judge it, as it never judged a settings edit.
- Once applied it is a run of kind `reingest`, so retro-match and activity count it as before.

The hold ends when the edit is taken back, or when no such bundle holds the feed any more; then the
settings apply.

An edit that no such bundle holds up can still fail, as when the file has too many errors in the new
format. The feed then keeps its entries as the old settings read them, and `FeedStatus.parser` names
the failed `reingest` run as it names a rejected replay, whatever bundles hold the feed by then,
until the edit is applied or taken back. The same request tries it again, and so does a check that
restores a missing file.

**An import meanwhile.** While a provider feed's accepted file has not been read with its current format and
format options, an import into the feed is refused with `409 edit_waits`: while the edit waits for
approval, before its run, and after that run was rejected. The import would be read with the new
settings and leave entries of both, which the file replaces whatever becomes of the edit. Taking
an edit back that was never applied would then lose entries.

- Reading the import with the old settings does not help: approving the edit replaces it.
- Keeping it would need the settings that each entry was read with, in the store and in every
  join, or the import kept aside until the edit ends. An admin who can import can also approve the
  edit or take it back, so the refusal costs little.
- A feed that has only imports has no file to read again, so it still takes imports after an edit.
  If its entries are then of several settings, its first accepted download replaces them all, also
  when the edit was taken back.

**An attachment.** A feed that reads bare names with their subdomains (`domains_as: subdomains`), or
`||name^` with `$all`, `$document` or `$popup` in DNS too (`all_as_dns`, `important_all_as_dns`), covers names its list never gave DNS. A
save that puts one with DNS rules in an allow bundle, or in a bundle that a lookup provider leaves out
(in its own scope or in a profile's attachment), is refused
with `409 subdomains_review`. The answer names the feeds, their new places and some of the names.
The same save goes through with `accept_subdomains` set to the answer's `accept`, or the feed can do
without the option (`feeds/attach.rs`).

- `accept` stands for the feeds, places and options the answer named. When the save opens others by
  then, because another feed of it was set to cover subdomains meanwhile, it is refused again with
  the new list.
- The check compares every feed's places before and after the change, in the transaction that saves
  it. So it does not matter whether the feed, the bundle, the provider or the profile is edited last,
  and a place accepted before is not asked for again.
- A request that changes several bundles is reviewed as a whole, so its answer names every place that
  accepting it opens.
- The review of a provider's new feeds saves each feed on its own. It answers `200`, the refused
  feeds' results carry the `subdomains_review`, and `accept_subdomains` there gives each feed its own
  `accept`. The console asks about all of them at once.
- A feed counts by its settings and by those its entries were read with, so one that was just set to
  exact names is asked about until its file has been read again.
- An edit of the feed itself is held instead, since its run can show the changes. Only a feed that
  has accepted no file yet is refused at the save.
- What nobody is there to accept is refused: a preset install that waits for its provider's listing
  stops and says why.
- `bare_ips: keep`, `literal_punycode` and `strict_hostnames: false` are not asked about: they add the
  addresses and names that lines give, and nothing below them. Turning one on for an attached feed
  is an edit that adds rules, and is held.
- Rules that give their own coverage are not asked about. What a list says explicitly is what the
  operator adds by attaching it.
