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
neither. Each run stores the version its feed's entries were read with
(`feed_runs.parser_version`). An import or a rebuild reads only some of the entries, so it carries
the version of the run before it: neither can certify the feed. Nor can a new download that
leaves aggregate entries of the other version behind, so a replay of that download follows it.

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
- An entry outside the file is checked by the line it keeps. It is replaced, with its history,
  only if the line is whole, is one rule by itself, names the entry's key, was the entry's line
  when it was last listed, and the feed has no entries of other format settings. Otherwise it
  stays and is counted in `feed_state.unreprocessed_*`. The count falls as entries go or are
  listed again.

**Judgement.** The replay passes the integrity and format checks and the parse-error, entry-count
and drop gates. The change ratio does not judge it: rewriting the flags of every rule is 100 %
removed and 100 % added. The publishing transaction checks again that the accepted run, the source
generation and the settings are the ones it was set up for.

**Failure.** A replay that is refused or fails leaves the accepted entries and is stored as a
rejected run. A missing or damaged file is one: no older file, waiting download or import stands in
for it. The same file, settings, gates and version are not tried again, at a start either, until
one of them changes, the store is rebuilt, or a check restores the file. A waiting download is not
touched. A run that a stop interrupts has stored nothing, and the next start runs it.

**Damaged stores.** The rebuild (0060 §5) runs first. While the version differs it reads no file as
the feed's listing, so an unjudged new parse never replaces what it salvaged; the replay after it
does. If the rebuild lost records, aggregate entries the listing does not hold are counted as
unreprocessed, since a salvaged record may be an older state.

**Bundles.** A bundle's builds wait while a replay of a member is queued or running, and start when
the last one ends, however it ends. A compiler change in the same release is part of that one
build. Other bundles are not held up.

## Consequences

- An aggregate entry that was listed more than once and then dropped is not corrected by its line:
  the entry keeps the line that added it, and a later listing may have had another. The same
  entry can keep a line that a later parser reads as something else while another line of the file
  still gives it; the check that the line names the entry's key leaves few such cases.
- Original Suricata signatures are stored as written. A replay adds the ones the parser now takes
  and, in aggregate mode, changes no stored one.
- Replays are not new at the source, so retro-match and the provider's activity leave them out.
