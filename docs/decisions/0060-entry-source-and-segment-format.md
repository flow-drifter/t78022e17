# 0060: The entry source, and the segment format as built

> Written before the first release. Where this says that there are no installs, that nothing is migrated or
> that an upgrade starts with a fresh data directory, that no longer holds: see [0250](0250-production-upgrades.md).

Issues: #161, #149.

## Context

Record 0003 decides that feed entries and compiled key sets move from SQLite tables to
immutable segment files, and that the compiler first gets a boundary (#161): an entry source and
a key set, with today's statements behind both, so the storage can change behind them.

Two things had to be settled before code: the shape of that boundary, and the on-disk format in
enough detail to write a reader. Each was written down and reviewed independently before it was
built. This record holds what the reviews changed and the decisions 0003 left open. Where it
differs from 0003, this record is the one the code follows.

## Decision

### 1. The entry source (#161)

`entries::EntrySource` is the only way code outside the feeds module reads feed entries. Its
contract, as reviewed:

- **Addressing.** Every read names a feed and the run to read it at. `entries::HEAD` reads the
  open entries. A read yields only entries of the feeds it names that are live at that run; the
  two reads by run range (`changed_page`, `added_by`) say so. Two implementations can therefore
  be compared read by read, and the differential test does.
- **Run resolution is inside the boundary.** `Entries::snapshot` gives each feed's run to read
  at and a pin that keeps those runs readable. It replaces the nine callers of
  `compiler::spec::snapshot`. Over SQL the pin holds nothing. Over segments it holds the feeds'
  floors, so a fold cannot drop what a build in progress still reads.
- **Errors are typed and never read as "absent".** `entries::Error::Unavailable { feed, run }`
  is a run the store no longer answers for; everything else is `Store`. `identity_at` returns
  `Result<Option<..>>`, and its callers propagate the error. Before the boundary, the guard's
  `entry_present` took `.is_ok()` and `psl_rule` took `unwrap_or_default()`, so a failed read
  looked like a missing entry, which resolves alerts and deletes PSL hits.
- **Paging.** A page is full or it is the last: the cursor is `None` exactly when the page is
  short. Cursors are plain values that can be cloned and read again, and a smaller limit gives a
  prefix of a larger one. The guard sweep relies on both.
- **Streaming.** `special` and `added_by` hand entries to a closure that can stop the read; no
  read returns an unbounded `Vec`.
- **Orders that callers may rely on.** `feed_keys` yields a feed's entries of one rule type in
  (key, id) order for the entries without an address. The address rules of an `ip` feed follow
  them in (first address, last address, key, id) order: a segment keeps address rules in address
  order, and both callers that scan `ip` entries (the guard sweep, the key pass of a full build)
  only enumerate. The cursor is the place of the last entry in full (address range, key, id), so
  no source looks an entry up to resume. `order_page` is line order, or a moved rewrite's place (§3),
  with a seven-column cursor;
  over segments each page is one pass with a bounded heap, as SQLite sorts the feed per page
  today. `ip_scan` and `changed_page` are in the source's own order with an opaque cursor.
- **Lookups by key yield `dns` and `ip` entries only.** No caller asks for browser rules by key,
  and a segment's key filter does not hold their keys.
- **The handle.** `Entries` is `Clone + Send + 'static`, lives on the application state, and is
  passed into the database closures that read entries. A source is opened per closure.

One difference in behaviour is accepted. A stored row whose rule type, kind or flags are not
ones an ingest writes is skipped by the source with a debug log. Callers that counted such rows
as unreadable (the guard sweep's `unreadable_rows`) no longer see them, so that count can be
lower by the number of such rows. An ingest never writes one; the count stays for rows that
parse as a type and kind and still do not make a rule.

Moving the call sites behind the boundary changed what some bounded steps count, and nothing a
build compiles:

- The expand step's bound (`DESCENDANT_ROWS_PER_STEP`) counts the descendant keys a step finds,
  not the rows it scans: the source yields distinct live keys below a key, as the warning
  re-check's descendant scan already read them.
- The warning matcher's load and its pattern re-check page through a feed's live `dns` entries;
  their bounds counted every stored row of the feed, closed ones included.
- Retro-match keeps the block patterns a run added with the lowest entry ids up to its cap, as
  before, and counts as left out the ones past it that make a rule (it counted stored rows).
- A read of an entry's line for an alert sample or a warning now fails the step when the read
  fails; it left the line out before. Replay's display reads the line at the head of its feed.

**The commit path reads at the build's pinned run.** The guard and `psl_rule` look identities up
while a build commits. In Merge A they read at the run the build's snapshot pinned for that
feed, not at the head: the head may have moved since the build read it, and the commit must
judge what the build compiled.

### 2. The key set (#161)

The review re-cut the single key-set trait of the first design into three parts:

- `KeySet`: the head's compiled keys, addressed by key. `get(key)`, `any_below(key, mask)`,
  `scan(after, limit, filter)` in key order, `ip_runs(shard)`, `ip_rich_values()`.
- `BuildKeys`: the head plus this build's operations. It lives with the build's work
  connection, because its reads join the head with the build's work tables: unchanged hashes
  per part and shard, unchanged rich values, the seed of changed keys, the hit joins, the
  staging reads and the counts.
- Writes are two-phase: `prepare(&CommitPlan) -> Prepared`, then `Prepared::commit(tx)` inside
  the build's commit transaction. Over SQL `prepare` does nothing and `commit` runs today's
  statements. Over files `prepare` writes and syncs the files, and `commit` writes the row that
  names them.

As built (`compiler/keyset.rs`), with today's statements behind all three:

- A `Keys` handle on `AppState` (`state.keys`), like `Entries`: `head(c, bundle)` gives the
  `KeySet`, `build(c, bundle, fresh)` the `BuildKeys`, `prepare(plan)` the `Prepared`, and
  `retire(tx, bundle)` drops a deleted bundle's key set.
- `KeySet` also carries `cold_hit_after`, `scan` (each key with its rank) and `hashes` (each key with its
  hash). The first two join the head with `bundle_key_hits`. All run outside a build's work (the check for
  pending promotions, the re-rank, the dry run), so they are not `BuildKeys`'. `scan` and `hashes` take no
  filter: their callers, the re-rank and the dry run, read every key. `has(key)` answers retention's question about a hit's
  key. `ip_rich_values()` gives each value with its shard, so a build leaves out the shards it
  replaces.
- `BuildKeys` has the changed keys (`add_changed`, `seed`, `changed_after`, `is_changed`), the
  ops (`write`, `kept`, `changed_values`), what the shard plan, the bases and the deltas read
  (`staged_counts`, `renumber_staged`, `op_counts`, `touched`, `shard_hashes`, `shard_keys`,
  `shard_changes`, `rich_values`) and the new address runs (`stage_ip_runs`, `new_ip_runs`,
  `new_ip_rich_values`). A seed is one `INSERT … SELECT` over SQL; over files it is a scan of
  the head into the changed keys.
- `CommitPlan` names the bundle, whether the build is fresh, and what follows from the
  assembled head: per part its new directory and the old shards whose keys are renumbered,
  whether the cold part goes, and the address shards whose runs are replaced.
- Outside the seam, still in `core.db`: `bundle_build_rank` (the re-rank's sort) and
  `bundle_build_ip_rules` (the address pass's staging), each private to its module,
  `bundle_key_hits`, and the emptying of the work tables (`store::clear_work`). Merge B
  replaces the first two with the store's sorter and the merge of the members' address
  sections. (As built, Merge B moved both to a SQLite work file per build instead. Both now go through
  the store's sorter: the re-rank's sort since #2209, the address rules since #2237. §8.)

### 3. The segment file as built (`PKSEG001`)

What the format review changed against 0003:

1. **Address rules are found by key.** 0003's draft said address entries are never looked up by
   key. They are: `key_rules` looks an IP literal up by its text, `warn`'s `listed` and the
   guard's identity lookups do the same. An address rule's address is what its key parses to
   (`IpRange::parse`), so a lookup by key parses the key, probes the address section at that
   first address, and compares the key text. The plain and other sections are probed by key as
   before.
2. **The key filter also holds the first addresses of the address section.** An explanation
   probes up to 33 or 129 first addresses per segment; the filter answers most of them without
   a block read.
3. **A block is a unit that describes itself**: its stored length (u32), then a framed part
   whose payload starts with its section, its record count and its feature bits. The run table
   is a unit too, marked as such, and is written twice (after the blocks, and after the index
   block). With lengths only in the index, one bad sector in the index block or the run table
   lost every id and first-seen time of the file. `store::segment::Salvage` reads a file from
   the front by the units' own lengths, finds its place again after a damaged stretch, and
   needs one intact run table.
4. **Per-block feature bits** (allow flag, `badfilter`, rewrite, entity, pattern, host mapping,
   `ip`, `dns`) are in the block and in the block index. A scan for exceptions, rewrites or
   entity rules reads no block of an address section that has none.
5. **Open checks the layout**, not only the checksums: the file's length equals the row's
   `bytes` and the footer's end plus the trailer; the magic; the parts tile the file from the
   magic to the footer in the writer's order; the per-section and open/closed counts add up and
   equal the row's. The trailer's BLAKE3 is compared with `feed_segments.blake3` at open, and
   the scrub compares the file's content with the row's hash, so a whole valid file under the
   wrong name is caught. `bundle_store.files_json` carries bytes and hash per file for the same
   checks.
6. **`StoreError::Unsupported`** is an unknown format version (in the magic or the footer). It
   is not damage: nothing is rebuilt over such a file.
7. Smaller points: rule type and kind share a byte as 2 + 6 bits; the last-address byte is 0
   (same address), 1 to 128 (that many host bits set) or 255 (the address in full), pinned by a
   test vector; the writer refuses a part over 64 MiB, which no reader accepts.

**The format depends on `picket-rules`** for the reversed spelling of a name in the raw
templates, for the section a rule belongs to, and for the address a key parses to. A golden
segment file in the tests pins all three. A change that makes the golden file read differently
is a new format: it takes a new schema version and a way from the stores of supported releases, never a
change to the golden bytes.

**The order of a section** is (key, rule type, kind, flags, value, id), and the address section
orders by first and last address before that. Rule type and kind compare by their store codes,
not their storage text. `order_page` is the one read whose order uses the storage text, and it
sorts on that text itself, after the entry's place.

**A rewrite's place.** An entry that stays in a feed keeps the line number of the run that added it.
For `$dnsrewrite` rules that isn't enough: the first that matches in the file answers, so a swap of
two lines has to change the answer (#2003). A record therefore has an optional *place*, the
entry's order among the feed's rules where that isn't its line's (`store/place.rs`):

- A run of the feed's file, or a parser replay of it, compares the order of the file's rewrites with
  their stored places, and moves the fewest that put them right. Any two rewrites count, whether or
  not they can match one name: patterns and parent names overlap in ways that are costly to tell.
  Of a longer file, its first 100,000 rewrites are compared: no build reads more.
- A moved entry is closed and added again under a new id, with its first-seen time. So the run
  counts as a change and starts a build, and a reader of an earlier run, as Explain of an older
  version is, still finds the earlier order. The gates and the alert for new redirects don't count it.
- Places have room between two lines. Once a spot is full, after some thirty insertions there, every
  rewrite takes its current line.
- An entry the file doesn't list (an `aggregate` feed keeps it, or an import added it) keeps its place.
- Only the order of rewrites uses the place: `order_page`, `order_stream` and the ranks in `rich.json`.
  The line number stays as it was, so which patterns fit a budget and where rules with conditions
  are cut don't change.
- An export has the rewrites in the order of their places, as an import reads their order from the lines.
  They share the positions they have by first-seen time and line, so no other rule moves.

Other designs, for one line inserted at the top of a list of 5 million names:

| Design | Entries written |
|---|---|
| A new line number for every line that moved | 5 million, on every such run |
| Order keys with gaps for every entry | the new one, but each run sorts the whole list once more, and lines of blocks that change places are written although no answer depends on them |
| A new line number on moved rewrites | the new one, but a bundle past its pattern budget could block other names |
| Places for rewrites (chosen) | the new one, and two records for each rewrite that has to move |

`docs/benchmarks/rewrite-places.md` has the measurement. What this leaves out is in
`crates/picket-rules/PARITY.md`, under the order of rewrites.

### 4. Last seen, per rule type

A record's last-seen run is one of: the run that added it (`First`), a named run (`Run`), or
"every listing so far" (`Every`), which reads as the feed's newest listing run for that
record's rule type. `Every` is what keeps an aggregate feed's run from rewriting every record
it lists again.

Modes are per rule type and can change without a format edit, so the listing run is kept **per
rule type** in the feed's store row, with its time:

- It advances only when an applied full listing (a download, a re-ingest, a confirmed or
  re-gated run) is published and that type is in `aggregate` mode. An import and an expiry
  sweep do not advance it.
- In `aggregate` mode a listed entry becomes `Every` and loses its dropped mark. An entry no
  longer listed keeps the previous listing run as a named run and gets its dropped mark.
- In `replace` mode a listed entry is not touched, as today: it keeps its last-seen run and its
  dropped mark. A type that goes from `aggregate` to `replace` therefore keeps its `Every`
  records with the listing run frozen, and nothing is rewritten.
- A type that goes from `replace` to `aggregate` has its listed records rewritten from `First`
  to `Every` by its first run in the new mode. That delta is as large as the listing; the fold
  thresholds then fold it into the base.
- An import lists entries without being a full listing. An entry it adds is `First`. An
  existing entry it lists gets the import's run as a named run and loses its dropped mark, as
  the import's `UPDATE` does today.
- Closing a record that is `Every` writes the listing run of that moment as a named run, so a
  later listing cannot move the last-seen time of a closed entry.

Only open entries at the head expose last-seen (the entries API and the export).

### 5. Rebuilding a damaged feed

0003 says a rebuild parses the head run's download again and keeps ids and first-seen times
from the intact blocks. It does not say what happens to an entry of an `aggregate` type that
the head download no longer lists; such an entry exists only in the segments.

Decision: a rebuild keeps everything it can still read, then replays what downloads it has
(`feeds/rebuild.rs`, a heavy job of the feed at P1, kind `feed_rebuild`).

1. **Salvage.** Every segment of the feed is read with `Salvage`, the newest record of each
   entry wins, and the entries open in what was read are the starting state. An `aggregate`
   entry the head download no longer lists survives when its block is intact, with its id,
   first-seen time, last-seen run and dropped mark.
2. **Replay.** The downloads and imports the feed's applied runs still keep since the last full
   replacement are applied to that state in run order, each once per effective parse, mode, and
   rule-policy configuration, without gates. Every replay writes under the rebuild's own run.
   - The newest accepted source run (`download`, `save`, or `reingest`) is the feed's **listing**
     when its blob is still retained (`Listing::Full`, as a re-ingest reads it: for a `replace`
     type it decides what is open, as 0003 says). If the newest source run's blob is missing,
     older retained source blobs replay only as `Listing::Recover` so salvaged state stays
     authoritative. A file no run of the feed has read with the current parser is left out:
     a parser replay follows the rebuild and judges the new parse (0300).
   - Accepted imports recorded after the newest accepted source run—or all accepted imports on
     an import-only feed—replay as `Listing::RecoverImport` with their original run reference
     and timestamp, preserving both their undropped state and their `first_seen_at` /
     `last_seen_*` timestamps across partial and full segment loss.
   - Every other retained file replays as a **recovery** (`Listing::Recover`): an entry of an
     `aggregate` type that the state lacks comes back using that file's recorded run timestamp
     as default `first_seen_at`; nothing the state already holds is changed, and a `replace`
     type takes nothing from it. The first design applied each one as a full listing. That would
     close the `replace` entries of a newer run the intact files still hold and open them again
     one replay later, with new ids.
   - A kept download that is gone, damaged, or not a document of its format is passed over
     with a warning. A replay that fails for any other reason (its rules cannot be staged, a
     read fails for a reason of the moment) fails the rebuild, which is tried again: going on
     without the download would publish the feed without what it lists.

   The listing is read again here; its source did not list it again. So the store keeps the
   listing runs it had (§4): an `aggregate` entry the listing holds is last seen at the run
   that read the file from its source, as before the damage, and not at the rebuild. An entry
   the listing gives back is first seen at that run's time, so it was never last seen before
   it was first seen.

   An entry a damaged block lost comes back if a retained download or import lists it, with a
   new id and its recorded date (or the replayed run's timestamp when no explicit date is set).
3. **What is lost is named.** The rebuild's run (kind `rebuild`, status `applied`, no download
   of its own, the version of the feed's latest change) records why the store was damaged, how
   many records the segment rows promised and how many were read, how many entries were open
   before and how many the files still gave, and how many downloads were replayed
   (`parse.rebuild`). The `feed_rebuilt` alert carries those numbers and stays until it is
   acknowledged. An `aggregate` entry that was only in a damaged block and that no kept download
   lists is gone; it returns if its source lists it again.
4. The result is a new base holding the open entries only. The store's floor moves to the
   rebuild run, as 0003 says, so closed history before it is not kept. A bundle whose last
   build read an older run of the feed gets a full build (`Entries::replayable`), and the
   rebuild marks every bundle of the feed for one. Retro attribution passes a rebuild run by:
   it changed no entry of the source.

A stale state is possible and accepted: an entry whose newest record (its closure, say) was in
a damaged block is taken in its older state. For a `replace` type the listing corrects it. For
an `aggregate` type the next run or the expiry sweep does.

**What starts a rebuild.** A reader that meets damage marks the store in memory
(`Registry::found_damage`), and so does a store whose files did not load at start. The mark
wakes a task (`rebuild::spawn_watch`) that asks the feed for its rebuild: it starts at once
when the feed is free, and before anything else of the feed when the job in progress ends. The
rebuild writes the mark to the store's row first, so a stop does not lose it. Until the rebuild
has published, reads of the feed's entries fail, its runs fail, and a merge or fold of the store
publishes nothing. A rebuild that fails has published nothing and starts again after ten
minutes.

When the rebuild has published, the feed's source is asked again as the feed is freed
(`Feeds::after_rebuild`): a manual feed's saved file runs if no run has read it, and a provider
feed's provider is due at once. The run that met the damage published nothing, and the rebuild
read only the downloads of applied runs, so without this a file saved into a damaged feed would
wait for the next save.

**What is damage** (`StoreError::is_damage`). Bytes that are lost: a checksum or a structure
that does not hold, a file that is gone or shorter than its row says, and a read the device
answers with an I/O error (`EIO`). At start, a file a row names that claims another format
version is damage too: no row ever named a file of another version, so its first bytes changed
on disk. Every other failed read (too many open files, no memory, no permission) is a failure
of the moment. The job that met it fails and is tried again, and nothing is marked: such a
read fails a start, a run, a merge or a fold, and a rebuild that meets one while it salvages
fails without publishing, so a whole file is never taken for a lost one and removed.

**Who marks.** The feeds module's reads, the entry source of builds and lookups, the join of a
run, a merge or a fold, the scrub, and the start. The join reads every block of the feed's
files, so a run is usually the first to meet damage: it fails, and the rebuild starts when its
job ends. A run's final transaction also refuses a store that was marked meanwhile, whose row
may not say so yet. A reader marks only while every file it reads is still one of the store's
(`Registry::found_damage`, `found_damage_in`): a reader of an older view met its damage in
files a rebuild or a fold has replaced since, and a second rebuild would move the floor again
for nothing. Damage that is still there is met again by the next reader of the current files.

**The store of a deleted feed is not rebuilt.** Nothing reads its head, and a rebuild would
end what its recorded versions can still be asked about. A read that needs its damaged files
answers that the entries are unavailable, as it does for a run retention has let go, and a
bundle that would replay such a run gets a full build.

**The scrub** (`feeds/maintain.rs`). 0003 asks for every segment to be read through once a
week. Each segment row carries the time of its last check (`feed_segments.checked_at`). It is
0 from the file's publication until the scrub first sees the row and writes its own time
there, so every time the scrub compares is core's clock. The hourly maintenance pass, when no
merge or fold is due, reads the segment checked longest ago through, 8 MiB a step, and
compares it with the hash its row records; a segment is due seven days after its last check,
a new one seven days after the scrub first saw it. A file that fails, or that the device cannot
read, marks its store damaged. A read that fails for a reason of the moment is logged and the
segment is due again an hour later, behind the segments that wait, so one file never holds the
scrub up. The job a run queues after it leaves many deltas only merges and folds.

### 6. Feeds on segments as built (Merge A)

What the switch of the feeds to the segment store settled, and where it differs from 0003.

**A direct switch.** `feed_entries` and `feed_entry_undo` left the schema in the commit that
moved the ingest, the feed reads, the purge and retention onto the store. There was no period
of writing both. The SQL entry source stays as test code: it reads a `feed_entries` table the
differential test creates for itself (`entries::sql::TABLE`), and the test compares it with the
segment source read by read.

**A run** (`feeds/ingest.rs`). The phases are setup, parse, collapse, gates, join, the
comparison with a held run when one waits, the delta write and the final transaction; every
store step runs on a blocking thread, bounded by a number of entries. So does what starts
one, in a run, a rebuild, a merge and a fold: the join, the delta writer and a rewrite create
and open files as they start, and a rebuild opens the pieces it wrote.

- The run register stays (`feed_run_ids`, `feed_runs_open`), without the undo: a run that
  fails, is dropped or is cut short has published nothing, so only its registration is forgotten
  (`feeds::store::forget_run`, and `forget_open_runs` at start). `feeds/undo.rs` is gone.
- The feed's store row is created in the setup transaction. The view is taken when the join
  starts. Entry ids and the file number are reserved in one short transaction before the delta
  is written; a run that fails afterwards leaves a gap in both.
- The delta is placed in the feed's directory and opened before the final transaction, which
  records it (`control::publish_run`, with the head run the join read) next to the `feed_runs`
  row. The new view is installed on the writer right after the commit, so views change in the
  order their transactions committed.
- Policy drops are kept in memory by the parser, each line once, up to the per-run cap, and
  written in the final transaction. A run creates no temporary table.

**Reads of the feeds module** (`feeds/browse.rs`). The entry list and the export read the open
entries of the feed's current view: an unfinished, failed, held or rejected run shows nothing
(0022's rule, now by construction).

- The entry list without a filter pages by id through the segments' id indexes; its cursor is
  the last id, as before.
- With a rule type or a search text it is one pass in the store's order (section, then key)
  that stops when the page is full. Its cursor is the place of the page's last entry, so a
  filtered list is ordered by key and not by id. The text match is a substring of the line,
  ASCII letters without case, as `LIKE` compared them.
- The export sorts the open entries by (first seen, line, id) with the store's external sorter
  into a spool under `staging/`, which the MISP form reads twice. Its settings are those of the
  run behind the view (`feed_runs` at the view's head run).
- While a deleted feed's purge waits, both show nothing for the id.

**Deleting a feed.** The deleting transaction closes the store row (`closed_run`, the tombstone
id), as 0003 says. The store's view follows when the feeds runtime reloads after the deletion
(`feeds::purge::close_views`, on the writer), so builds and lookups stop reading the deleted
feed's entries then; before, they read them until the purge had run, which 0022 left open. A
store that never published (its feed went before its first run ended) gets an empty view
there, so retention removes its row like any other closed store's. The
purge job no longer closes rows. It still moves the feed's runs to the tombstone id and removes
its check history, and the feed id stays busy until it has.

**The floor and retention** (`feeds/maintain.rs`, `feeds/retention.rs`).

- The floor of a store is the oldest of: the runs retained bundle versions record, the runs
  each bundle's last build recorded, the runs jobs in progress read at, and the run before the
  first run inside `retention.feed_entries`. 0003 names the first run inside the window. One
  run earlier keeps what 0021 promised: an entry stays for the window after the run that closed
  it, and every moment inside the window can be replayed, also the time before the window's
  first run. With no run inside the window the floor is the head.
- The runs inside the window are read from the segments' run tables: an entry carries the time
  of the run that closed it. Retention therefore no longer keeps a `feed_runs` row because an
  entry it closed is kept. This replaces the rule of 0021.
- A deleted feed's store goes, rows and files, when no recorded run is one of its runs and no
  job reads it. The window does not keep it: nothing can ask about a run nothing recorded.

**Merges and folds.** One merge or fold is in progress at a time. Its steps belong to the
hourly retention job (the feeds hook steps it until no store is due), and a run that leaves a
store with more than eight deltas queues the same work as a job of its own, so the merge does
not wait for the hour. The thresholds are 0003's (`store::maintain::due`). Publication is the
compare-and-swap 0003 describes, on the writer; it is also dropped when a job that reads at a
run below the fold's floor started meanwhile. A fold that dropped nothing does not raise the
store's floor. The commit stands whatever follows it: when the new view cannot be made from the
one before (the view did not hold the files its rows did), it is read from the rows again
(`control::reload`), so rows and view do not disagree until the next start.

A step of the stores' work that fails is logged inside the feeds hook, and that hourly pass
leaves the stores alone from there (ten minutes, less than the time to the next pass). The
feeds' own retention is stepped to its end whatever the stores do: it is what frees space when
a fold fails for the lack of it. A merge or fold that failed starts from its beginning at the
next pass.

**The start** (`control::load`). A file a row names that is lost, damaged or of another format
version marks its store; a read that fails for a reason of the moment fails the start. The
sweep removes the files no row names. What it cannot remove like a file, or what is not a
store's under `feeds/` (a stray file, a directory inside a store's), is removed if it can be
and logged if not; none of it stops the start.

**A config restore** deletes every store's rows (`feed_store`, `feed_segments`); the views go
right after its commit, and the files with their last reader. The counters (`store_seq`,
`entry_ids`) are kept, so no file name or entry id is used twice. A merge in flight then places
its file in a directory the restore removed; its publication fails, and the directory it made
again goes with the file (`control::Placed`).

**Tests.** `feeds::testkit` (the `testkit` feature) reads a feed's stored entries as rows with
the columns `feed_entries` had, ages them and seeds a store from records. The endpoint tests
that read or wrote `feed_entries` use it. Two tests left with the table: the unique index on
open rows, and the undo job's place in a full heavy queue.

The crash matrix of 0003 has two layers. `store/crash.rs` interrupts the store's protocol
itself, the merge of a store's deltas among them. `tests/storage/store_crash.rs` interrupts core's own
publishers, in a core whose feed stores are on the fault-injecting file system
(`StartOptions::feed_stores`): a feed run, a fold, a rebuild, and a feed's deletion with the
removal of its store, each at every call that creates, writes, syncs, renames or removes, once
as an error the job sees and once as a power cut. It also fails every read of a rebuild in
turn: such a rebuild publishes nothing, and the one after it gives every entry back.

The head-id oracle compares the feeds' entries too. A head id names a version's artifacts by
their content and records the runs of its feeds; it does not hold their entries or the entries'
ids. So the oracle's test also digests every entry its feeds have stored at the end (key, kind,
flags, value, line, the adding, closing and last-seen runs, the dropped mark) and compares the
digest with the one `feed_entries` gave on the commit before the move: they are the same.

**Entry ids differ from the table store's inside a run.** 0003 numbers a run's new entries by
rule type and first occurrence, "as core assigns them today". The store does that. The table
store did not: its insert read the staging table in chunks without an order of its own, and
SQLite read each chunk by key. Nothing stored carries over (there are no installs), an id
still names one entry for good, and a run's new entries get one range of ids. What
changes is the order inside a run: the unfiltered entry list, which pages by id, shows a run's
entries by rule type and then in the order of their lines, and retro-match's cap keeps the
patterns that come first in the file. The oracle's test pins the ids as the store gives them
now, so a later change of them fails it.

### 7. Feed files in the blob store as built (Merge A)

0003 stores `download` and `manual_file` blobs gzip and keeps fewer of them. As built:

**The stored form** (`blobs.rs`). A feed file is `blobs/<aa>/<blake3>.gz`. The id is the hash of
its text and `blobs.size` the text's length, so ids, versions and sizes mean what they did. A
reader takes the text through one reader (`blobs::open_text`): the parser of a run or a
rebuild, the file endpoint, an append, an import's merge, the config export. When the same
bytes are in the store under another kind (a bundle's file, an edge release), there is the
plain file only, and the reader takes that; when a feed file later becomes another kind's
blob, that kind's writer adds the plain file next to the gzip one. The edge API serves plain
files only, as before. A collector of feed files removes both names, and the sweep at start
knows both.

**Written gzip before the commit, not as it arrives.** 0003 says a download is written gzip as
it arrives. A provider module reads the staged file by its path (its first bytes, its hash in
git's form, a CSV it converts), and an unchanged download is thrown away without ever being
stored, so the staged file stays plain. Its gzip form is written on a blocking
thread right before the transaction that registers the blob, and that transaction only renames
it into place (`StagedFile::compress`, `StagedFile::store`).

**Which downloads are kept** (`feeds/retention.rs`). The hourly pass takes the download away
from the runs that no longer keep theirs (`feed_runs.blob` becomes `NULL`; the run stays for
`retention.short_term`, formerly `retention.feed_runs`), and then removes the feed files nothing names, whatever their age. A run
keeps its download when it is

- the feed's head download: the latest applied source run's, which a re-ingest and a rebuild
  read, or any run naming the same bytes;
- the feed's newest download, applied or not (the next check is compared with it);
- a held run's;
- one of the `retention.raw_downloads_previous` (default 2, 0 to 64) newest other downloads,
  while its run is inside `retention.short_term` (formerly `retention.raw_downloads`) or is recorded by a retained bundle version
  or a bundle's last build.

A deleted feed's runs keep none: its store is not rebuilt. A manual feed's file, a pending
import, a restored blob waiting for its run and the file a feed's last check stored are named by
their own rows, as before.

### 8. Key sets on files as built (Merge B)

What moving the key sets, the address runs and the work tables out of `core.db` settled, and
where it differs from 0003. The design was reviewed by the lead, not Fable, for budget reasons;
the six notes of that review are at the end of this section with what was done about each.

**The files** (`store/kv.rs`, `store/keys.rs`). A bundle's key set is a directory
`bundles/<dir>/` on the same file system and under the same root as the feed stores, holding a
base `<seq>-b.kv`, up to eight deltas `<seq>-d.kv` and the address runs `<seq>-i.kv`. All three
are format `PKKV0001`: the magic, the self-describing block units of the segment codec (keys
front-coded, a tag for a value or a tombstone), a block index, the key filter, a footer with
the kind and the counts, and the trailer with the BLAKE3 of the content. Open checks the layout
as a segment's does (§3, point 5), and the row's bytes, records and hash. A view is the base and
the deltas, newest wins; each open file keeps its last eight decoded blocks. A golden file in
the tests pins the format, and a fuzz target (`fuzz/core`, `key_set_reader`) reads damaged
files.

- **A key's record** is its compiled value and the placement beside it. A head varint (bit 0
  cold, bits 1 and 2 the tier's code, bit 3 the tier as text, bit 4 a rank time, bit 5 the rank
  time as text; bits 6 and up reserved, and a record with any of them set is damage), the value
  varint, then the tier's text when it has no code, then the rank time as zigzag microseconds,
  or as its text when the text does not come back from the microseconds exactly.
- **An address run** is keyed by its shard's name, a zero byte and its first address (16 bytes,
  big-endian), and holds its last address and its value.
- **The shard is not stored**, as 0003 says, but the directories it follows from are copied
  from the assembled head into the row (`bundle_store.dirs_json`) rather than read from
  `bundle_shards`: a view derives a key's shard from its hash without a query, and the row and
  its files change in one statement. Without a cold directory a bundle has no cold keys (the
  commit drops the cold part only together with its directory).
- **The counts are kept exact in the row** (`counts_json`: hot and cold keys, the keys per rich
  value, the rich values per address shard), so the reads of counts and rich values (§2) are
  arithmetic on the row and the build's ops, never a pass.

**The row** (`bundle_store`): the bundle, its directory, `files_json` (per file: name, kind,
bytes, records, BLAKE3 and when the scrub last read it whole), `dirs_json`, `counts_json` and
`damaged`. It is written in the build's commit transaction, so it names the files of the head
the version records. `bundle_key_hits`, `bundle_shards`, the versions and the builds stay in
`core.db` as they were.

**A commit** (`compiler/keyset/files.rs`). `Keys::prepare` runs before the commit's transaction:
it takes the directory and three file numbers in a short transaction of their own, then, on a
blocking thread, writes and syncs the files and places them (renamed into the directory,
directory synced). A fresh build writes a base from its staged keys. Another writes a delta of
its ops. It merges the view and the delta into a new base when the deltas reach a quarter of the
base's bytes or the build drops the cold part, and only the deltas, into one that keeps their
deletions, when they would be more than eight. A build whose ops are at least half as many as the
head's keys writes the new base without a delta. The run file is written again, its unchanged
shards copied from the old one, when the build is fresh or changed an address shard; otherwise it
is kept. It is written as it is read, one run at
a time: the changed shards' names are in key order, so the old file's cursor and one query of
the build's new runs per changed shard, in name order, are merged as they go. What the commit holds for
it is the writer's (its filter hashes up to 8 MiB, spilled past that, and the filter, 10 bits a run: 5
MiB when 2,000,000 address rules, once the most a build took, overlap so that they make 4,000,000 runs) and
one decoded block of the old file, beside the new runs the build holds in memory (at most 65,536): about
16 MiB at that size, and nearly all of it fixed. Before the code review of this step it held every new
run of every changed shard at once, which a fresh build makes every shard (110 to 160 MB per million
runs, by the review's count).
`Prepared::commit` writes the row in the transaction, and the publication (§9) keeps the files
and installs the view once it committed. Replaced files are unlinked when their last reader
lets them go; a file the old row named that no view holds (the rest of a set a start found
damaged) is unlinked right after the swap.

**The work tables** moved to files of the build (`compiler/keyset/work.rs`, `scratch.rs`): the changed
keys, the ops or a fresh build's staged keys, the head keys of the shards the build rebuilds as bases,
and the new address runs. The staged keys and the head keys are in files, the others in memory up to a
limit each and past it in files. The files are `staging/keyset-scratch-<what>-<pid>-<n>.tmp` and are
removed when the build ends (committed, failed, ended by a restore, its bundle retired); every one a stop
left is removed at start. Two builds never share one. The address rules and a re-rank's order come from
the store's sorter (`store/sort.rs`), which holds 8 MiB of records and writes sorted runs to files of the
same names; they go with the address pass or the re-rank. A SQLite work file per build held all of this
at first, and the address rules last: many feeds' rules came to a table sorted by address out of order, a
page write for almost every rule (#2237). Only `bundle_build_blobs` stays in `core.db`, because retention
reads it. The reserve of free pages retention keeps in `core.db` (#149) therefore no longer grows with a
large build: a build of 30,000 keys releases next to nothing there. A step that writes only these files
holds a reader of `core.db` (for the hits), never its writer, so a full build's seed, a pass over the
whole head, holds up no publication.

**Reads** (`KvHead`, `KvBuild`). A point read goes through the filter and the block cache, a
range through a seek. A pass over the head serves the reads that are not in key order: the
fixed-hot and auto keys, the seed of a full build, the cold keys hit since a
time (by the hits' keys, with one pass for hits recorded before keys were stored with them;
the hits are read as they come, and a seed takes the keys they name in batches). The re-rank's
order comes from the store's external sorter.

**Differences from 0003.**

- 0003 replaces the work tables with external sorts and a merge of the members' address
  sections. As built, the address rules go through the store's sorter, a page of one feed at a
  time, rather than a merge that keeps every feed open. The SQL key set
  (`compiler/keyset/sql.rs`) stays as the test oracle: `compiler/keyset/tests.rs` drives it
  and the files with the same random builds (fresh, incremental, full, dropping the cold part,
  splits) and compares every read and the counts after each, and `tests/compiler/builds.rs` keeps the
  head ids the table store gave.
- The seam gained `BuildKeys::prefetch_bases` (the keys, after the ops, of every shard the build rebuilds
  as a base, staged in one pass), `shard_hashes` takes a set of shards and makes one pass for
  all of them, and `KeySet::rank_of` takes the key rather than its hash.
- There is no shared block cache with a budget: each open file keeps eight decoded blocks, and
  its key filter once a point read loaded it (10 bits a key, at most 16 MiB a file: 12.5 MB for
  a base of 10,000,000 keys). The 64 MiB cap of 0003 is the feed stores' segments'; the key
  sets' filters are outside it.
- A block's size follows from its bytes before anything is allocated for it: its record count
  must fit its bytes (three at least each), and its keys decode to at most 1 MiB and one key, at
  which a writer cuts a block besides its 8 KiB of bytes (a block's first key is whole, so only
  keys of more than a few hundred bytes reach it; compiled keys have at most 253). A file opened
  without its row (`read_all`, the fuzz target) is held to the same.
- A build after damage is fresh, and it numbers its shards and versions on from the previous
  head, so edges take it as a new version of the same bundle.

**The lead's review**, and what was done:

1. *Rank times as integer microseconds, the head's spare bits reserved.* Done: zigzag varint
   microseconds, text only for a time whose text does not come back from them; bits 6 and up of
   the head must be zero.
2. *The size of the run file and what a routine build writes, from a test with a large address
   feed; per-shard run files if a routine build writes tens of MB.*
   `tests/compiler/bundles.rs::a_routine_build_of_a_large_address_feed_writes_a_bounded_amount`: 100,000
   addresses (no two adjacent, so 100,000 runs) make a run file of 499,723 bytes, 5.0 bytes per
   run. A routine run that replaced 50 of them wrote 499,692 bytes: the run file again, and no
   key file, since only address rules changed. With a million addresses
   (`PICKET_TEST_ADDRESSES=1000000`) the run file is 4,994,935 bytes and the routine build
   wrote 4,994,861. A routine build of an address feed writes about 5 bytes per run of the
   bundle, a few MB at the largest feeds, so the run file stays one file rather than one per
   shard.
3. *One pass for a set of shards everywhere, and a test that counts passes.* Done: the
   registry counts passes over a head in test builds. A routine incremental build makes none
   (`compiler/keyset/tests.rs::a_routine_build_walks_the_head_a_bounded_number_of_times`: none
   but for the build whose delta is merged, which makes one), and the large
   address feed's routine build made none.
4. *A damaged key set makes the next build fresh; edges get an ordinary new version with full
   bases; a log line says why; a damaged bundle blocks no other.* Done. A read or the scrub
   that finds damage, and a start that finds a file missing, short, of the wrong length or not
   the file its hash names, mark the bundle (in memory and in the row), log an error that says
   why (once: the damaged files stay the view until the full build, and later reads meet the
   damage again), and request a forced build whose reason is "key set damaged: …"; the build
   logs a warning and runs fresh, its commit clears the mark. A start never fails over a damaged
   key set, nor over a sync of its sweep of `bundles/` (logged; the next start sweeps again).
   `tests/storage/store_crash.rs::a_damaged_key_set_builds_in_full_and_holds_up_no_other_bundle`
   checks each of the three cases: the keys as they were, a new version whose shards are all
   bases, the mark gone, another bundle of the same feed untouched.

   **Damage found while core runs** (the code review of this step). Such a set keeps its
   damaged files as its view until the full build commits, so nothing on that build's way reads
   them: it does not ask whether a cold key was hit since the last build (a fresh build places
   every key again), and a re-rank asked of it waits for a build after it (the commit asks for
   one when the hot part is past `hot_max_mib`, and the daily one comes anyway). Before this, a
   damaged filter, or a damaged block holding a key hit since the last build, failed that
   build's setup at every retry, and the bundle built again only after a restart. The readers
   that would take a damaged set for an empty one do not: key-hit retention keeps the hits of a
   bundle whose set is damaged until the set is whole again, and a profile's pruned browser list
   prunes nothing while one of its bundles' sets is damaged or a read of one fails (what the
   bundle holds is unknown; the full build's commit rebuilds the list). The key scrub skips a set
   marked in memory whose row does not say so yet. `tests/storage/store_crash.rs` reaches damage in a
   cold-capable bundle through a read (a byte of the key filter, and of the block of a key hit
   since the last build) and through the scrub (a block, after a read the scrub retries an hour
   later), each ending in the full build without a restart; `tests/storage/retention.rs` and
   `tests/compiler/browser_lists.rs` check the readers. Unit tests check that damage in a replaced view's file
   marks nobody, that a failure of the moment marks nothing, and that the first reason found
   stays the mark's, in memory as in the row.
5. *`publish()` swaps the view before subscribers hear of it; a subscriber cannot undo or hold
   up a publication; the dropped publication stays in the crash matrix.* Done: §9.
6. *A build's work files are its own, emptied at start, removed at the build's end or cancel; two builds of
   different bundles never share one.* Done, as above (`scratch.rs` has the test).

**The storage benchmark's `core` layout** (0003, Measured again after the build) was not part of
this step. It was built later (#213); its results are in
[storage-bench.md](../benchmarks/storage-bench.md#cores-shipped-storage).

### 9. One publication as built

`store::publish::publish(c, files, body)` is the one publication of 0003, used by a feed run
(`feeds/ingest.rs`), a merge and a fold (`feeds/maintain.rs`), the removal of a deleted feed's
store, a rebuild (`feeds/rebuild.rs`), a bundle build's commit (`compiler/commit.rs`) and a
bundle's retirement. On the writer:

1. the caller has placed its files (`control::place`, durable before anything names them);
2. one transaction runs the body, which writes the rows and decides `Publish` or `Drop`, and
   registers its view swaps (`Swaps::then`) and further files (`Swaps::keep`);
3. right after the commit, still on the writer, a published job's files are kept and its swaps
   run, in commit order; a dropped job's transaction commits whatever its body wrote, its files
   go and nothing is swapped. A failure before the commit rolls back and removes the files;
4. the subscribers (the alerts' changes, the coalesced feed-run events, the compiler's build
   events that edges and browser lists follow) hear of it after `publish` returns, from the
   caller, and return nothing to it: they can neither undo nor hold up the publication;
5. replaced files are unlinked when their last reader lets go of them.

The crash matrices interrupt it for most kinds: `store::crash` (a run, a merge, a fold, and a
merge dropped because a fold replaced what it read) and `tests/storage/store_crash.rs` (a feed run, a
fold, a rebuild, a deletion with its store's removal, a routine bundle build, and the full build
of a damaged key set). Each call on the stores' file system that creates, writes, syncs, renames
or unlinks fails once as an error the job sees and once as a power cut; readers see the state
before or after, a failed job leaves no file, and a start finds nothing damaged and no file the
rows do not name. Two things are outside them. No matrix interrupts a bundle's retirement
(`compiler::retire`), whose publication only deletes rows and lets the files go after the
commit, as a replaced file does. And the matrix's builds are too small for the
files a build writes once it passes its limits in memory (changed keys, ops, address runs and the sorter's
runs), so no write of those is interrupted: nothing in them is durable or read after a restart, and a start
removes them. A test of its own fills the disk while a build writes changed keys and ops.

Three things do not go through it. A feed's deletion commits in the configuration's
transaction; the store's view closes at the next reload, on the writer
(`feeds::purge::close_views`), and the store's removal later is a publication. The purge of the
deleted feed's rows names no file and swaps no view: it is a plain transaction. A configuration
restore replaces every store at once and drops every view (`forget_stores`, `forget_all`).

## Consequences

- The boundary is wider than the first design (run resolution, pins, typed errors, streaming)
  and its SQL implementation filters rows in Rust to meet the exact contract. That is the price
  of a differential test that compares two sources read by read.
- A segment is about 0.1% larger for the unit lengths and the second run table, and a feed of
  address rules has a larger filter.
- `at_key` over segments parses every key it is asked for as an address. It is one parse per
  lookup, and a key that is not an address costs nothing more.
- A rebuild reads every download the feed still keeps instead of one, and can return entries
  the feed's source no longer lists (those of the earlier kept downloads) to an `aggregate`
  type. The replay of the listing marks them as no longer listed, so they expire as usual.
- A run older than the feed's kept downloads has no `blob` in the run history. Nothing reads
  an older download: explanations and builds read the store.
- Reading a feed file inflates it. The file endpoint and the export stream it; nothing seeks.
- A scrub reads every segment once a week, at most one segment at a time and only when the
  hourly pass has no merge or fold to do.
- A failed read of the moment (too many open files, say) costs a retry and never a rebuild. A
  device that answers `EIO` once for a block it can read again costs a rebuild: the two cannot
  be told apart at the read, and a rebuild keeps everything the files still give.
- Damage a reader of an older view meets is not acted on. If the same damage is in a file the
  store still has, the next read of it, or the scrub, starts the rebuild.
- A filtered entry list is in key order and an unfiltered one in id order. A client that pages
  one keeps its cursor for that list only.
- With `retention.feed_runs` shorter than `retention.feed_entries`, the run that closed a kept
  entry can be gone from the run history while the entry is still replayable.
- Closed entries leave a store with a fold, not at the moment their window ends: they stay
  until they are a quarter of the base's records or the deltas a quarter of its bytes.
- A build that changes one address writes the bundle's whole run file again (§8, note 2).
- A key-set delta below a quarter of a small base's bytes is rare (the file's fixed parts
  count), so a small bundle's set is mostly a base and its run file.
- A build's work files are outside `core.db`, so a large build's work no longer shows in the
  database's size or its reserve, and they are under `staging/`, which the disk watch counts.
- The SQL key set and the head-id oracle are test code; a change to how keys compile changes
  both or fails the differential test.
