# 0031: Cold reads under a failing drive

Issue: #120.

## Context

A bundle's cold part and the verdict sets live in page files on the SSD and are read one page at
a time, in a blocking thread, for the queries that need them. Before this change:

- a read had no time limit and no bound on how many ran at once, so a drive that stalled held
  queries for as long as the kernel took and started a thread per waiting query;
- a page file that was missing or cut short was an I/O error like any other, so it was never
  fetched again while the head stayed the same: the cold part stayed unenforced until the next
  bundle update;
- a refetch could create directories and download up to 16 GiB wherever the file's path pointed,
  including the internal flash under an SSD's mount point after the drive went away;
- nothing but a per-query log field said that part of a bundle wasn't being enforced.

## The contract: refused, visibly, within bounds

This record first said that a lookup that can't be made passes ("fail open, visibly"). #2337 changed
that: **a name that can't be checked is refused.** Without protection the default is closed, as a
name that gets through can't be called back. There is no setting for it. It holds on every network,
also where `destination` isn't `enforce`.

- *Refused* means SERVFAIL with EDE 14 and `cause=unchecked`, before anything is sent upstream. It is
  neither a block nor an answer, so nothing is kept for the name, and the client asks again.
- *Only what nothing else decides:* another bundle's block or rewrite, an allow bundle, a temporary
  allow, and the names the edge answers itself or forwards to a local zone come out as ever.
- *An answer's aliases and addresses* are checked too, by the same rule. A name that an allow rule let
  through is the exception: it is answered and logged as unchecked, as the allow is the
  administrator's own decision.
- *Which bundles count:* the block bundles of the client's profile whose cold part or page can't be
  read, or that a start from disk couldn't load. One without a cold part never causes a refusal, nor
  does a block bundle core hasn't built yet: it protects nobody so far.
- *How many names:* with a cold part loaded, its filter in memory tells which names need a page. Those
  on the list are refused, and a few that hit the filter by chance. Without the filter every
  undecided name of the profiles that use the bundle is. That is a restart without the bundle's files
  from anywhere, and lasts until one of its sources is back.
- *Public suffixes* are safe from chance hits. A hit belongs to the suffix that is asked about, not to
  the query: one on `com` would take out every name below it. Core keeps public suffixes and names of
  one label in memory, and the edge goes on when it can't read a page for one.
- *A popular site's own domain* can be hit, about 1 in 256 for each bundle with a cold part, and is then
  refused until the page can be read. That is minutes, until the copy on internal storage is there. It
  lasts longer without room for the copy, or without core. An allow for the site helps then, because
  allows decide first. Picking out popular sites when a filter is built was left out: more code for a
  few minutes after a hardware failure.
- *A lookup provider without its verdict set* is asked about the query types in its scope and no others,
  with no types chosen about none. The same goes for a page of the set that can't be read. First it was
  asked about every type then, because nothing else on the edge knows the names in the set. #2891 changed
  that: the scope is the administrator's choice of what goes to an outside service, and an edge without an
  SSD never has the set. So a name that the set would block is answered for the other types, with
  `fail_mode: closed` too, or such an edge would refuse all of them. A Block that the edge knows without a
  call, from its cache or a set it can read, counts for every type. The root and names with other
  characters than a provider takes are in no set, so `fail_mode: closed` blocks them only for types in its
  scope.
- *A bundle in a lookup's scope* that can't tell whether it holds a name keeps the name from the
  provider, which could else see one that the scope keeps back. That is every name while the bundle can't
  be loaded or core hasn't built it yet, and those that need a page that can't be read. For `exclude_bundles` the lookup counts as out
  of scope. For `include_bundles`, unless another bundle of the list holds the name, a lookup with
  `fail_mode: closed` makes the name unchecked for the query types in its scope; for other types, and with
  `fail_mode: open`, the name is answered without the lookup (#2475, #2478). It was unchecked whatever its
  type before #2891, but a type that is never looked up isn't refused for want of a lookup. The bundle is reported as `cold_unchecked` in every case.
  Core refuses scopes with cold-capable bundles, so a cold part is met only while the edge still runs a
  version from before the bundle was made hot.
- *A scope with a bundle that core hasn't built yet* (#2496) isn't sent to an edge that runs a
  configuration: that one goes on, other changes wait, and the edge's status names the bundle. Else a
  first build that never comes would refuse every name of a profile with a `fail_mode: closed` lookup.
  - A new edge gets its first configuration all the same. Without one it answers no name of any profile.
    With one, the edge treats the bundle as above, so only profiles with such a lookup are refused.
    Later changes go out too, its other bundles' first builds among them. That includes one by which
    another profile's `fail_mode: closed` lookup includes the bundle: that profile is refused then.
- *A verdict set before the clock is synchronised* can't tell either, as no record's expiry can be judged:
  the provider is asked, about the query types in its scope only.
- *In the logs*, a listed name that was refused is `refused_listed` in core's own check, not a missed
  block.

| What happens | The query | Repair | Reported as |
|---|---|---|---|
| Cold part not loaded (the edge started without its files) | refused at once, no read | the follower loads it once bundle files have a place | `cold_unchecked` `storage_unavailable`, `versions.not_loaded.cold` |
| Page file missing or cut short | refused | fetched again, under the same head | `cold_unchecked` `page_file_bad`, `page_file_refetched {missing: true}` |
| Page fails its checksum or is malformed, and the file on disk isn't the one core names | refused | deleted and fetched again | `cold_unchecked` `page_file_bad`, `page_file_refetched` |
| A read fails, and the file on disk is the one core names (its BLAKE3) | refused | never deleted or fetched again while it is unchanged (looked at again after a backoff, doubling) | `cold_unchecked` `page_file_bad`; `page_file_refetched {still_bad: true}` once, if reads go on failing |
| The drive returns an error (EIO) | refused | none: the file may be fine | `cold_unchecked` `read_error` |
| The read doesn't finish in time | refused after at most 1.5 s of waiting | none | `cold_unchecked` `slow` |
| Every read slot is taken | refused after waiting its budget for a slot; without waiting once a read has gone on for 1 s after its query left | none | `cold_unchecked` `busy` |
| The file's storage fails the checks | refused | not fetched until the storage is usable again | `cold_unchecked` `page_file_bad` |
| The file's directory is gone from storage that passes the checks | refused | the cold part is unloaded and placed again by the follower | `cold_unchecked` `storage_unavailable` until it is loaded again |

## Decisions

**One wait per query: 1.5 s.** A query runs the ladder for its name, then for each CNAME and
address of the answer, each over every block bundle. A limit per lookup would multiply. Each
query has one budget of 1.5 s of waiting on cold reads over all of that; once it is spent the
query makes no more cold reads. The budget counts time spent waiting on reads, not wall time
from the first read: the upstream's own time between the passes must not use it up, or every
slow upstream would leave the answer's addresses unchecked.

It was 250 ms while a late name passed. Refusing one that a healthy drive would have answered is
worse than waiting. Measured on a virtual machine with other builds on it, 4 KiB reads at random
places of a 300 MB file with an empty page cache: none of 2,967 took over 250 ms on a quiet disk, 1 of
1,248 did beside two programs that write and sync, and 9 of 692 (1.3 %) beside eight. The slowest took
822 ms, and the same page again 1.3 ms at most. A drive that needs over 1.5 s is spinning up (5 to
15 s) or failing. Only names that hit the filter wait. Waits over 250 ms are counted (`cold.slow`), so a
drive that gets slower shows before names are refused.

**16 reads at once; a stalled read keeps its slot.** A blocking read can't be cancelled. A read
that outlives its query keeps one of the 16 slots until the kernel returns. While such reads
hold every slot, and one of them has gone on for a second since its query left, a new query is
turned away at once instead of waiting its 1.5 s behind a drive that isn't answering. The
second is there so that one read that only just ran over its query's time doesn't turn every
other query away: until then a query waits its own budget for a slot. So a stalled drive costs
at most 16 threads and, after the first second, no latency. A read that panics gives its slot
back like one that returns. Verdict-set reads have 8 slots of their own and a 250 ms limit, so
lookups and
bundles can't starve each other; a verdict-set read that fails or is late is a set miss, and the
lookup goes on to the provider if the query type is in its scope.

**The filter is asked before a slot is (#2337).** A cold part keeps its filter in memory. A name it
clears is decided there, without a thread or a read slot, so a drive that holds every slot leaves
only the names unchecked that need a page: the listed ones, and a few that hit the filter by chance.
A rule in memory still blocks when a page it was looked up beside can't be read.

**One place for all bundle files (#2337).** Hot and cold files are kept together: on the SSD, or on
internal storage while the SSD is down for long and on an edge without one. Internal storage is for a
failure only, because the lists change often, every write wears its flash, and UniFi OS writes there
too. Rejected: keeping all bundle files there always.

- *Down* means failing for 5 minutes without a break. Until then nothing is written, and filtering
  goes on from memory. A drive that comes and goes costs no write, and a gateway mounts its drive
  within a minute of its start, before the edge runs.
- *Back* means passing for 10 minutes without a break. The files the SSD lacks are copied to it first,
  then it is their place again, then the copy is deleted. So the place never lacks a file for good.
- *What is copied:* what a restart of the running configuration needs, from files that can still be
  read, else from core. Afterwards activations write there as they do on the SSD.
- *A full or read-only drive can still be read*: a start, the copy and a change take list files from it, each checked
  by its BLAKE3 as always. Nothing is written or deleted there. The newest lists still come from core once that is
  reached. A drive that fails its checks otherwise isn't read.
- *A loaded cold part stays* throughout, with its filter in memory. Only the names the filter passes
  need a page, and go unchecked until the copy has it.
- *A configuration that needs other cold files* waits while there is no place for them, and the
  running one goes on. The old part can't answer for a name that moved from memory to disk.
- *Room and wear:* before each file, 2 GiB or a tenth of the file system must stay free beside it, and
  at most 2 GiB is written in 24 hours. The count starts again with the edge; files that are there are
  never written again. A configuration that doesn't fit waits as a whole, and one without the bundle
  gets through. An edge that runs nothing yet starts from memory instead.
- *Reported* as `bundles_off_ssd`: key `copy` while the edge runs from the copy, or a file is missing there or on an
  SSD that passes its checks,
  key `update` while a configuration waits. Core raises `edge_bundles_off_ssd` after 10 minutes.
- Verdict sets stay on the SSD: without them a lookup asks the provider.

**A check that doesn't end is a failure (#2337).** A drive that stops answering holds the check's
thread in the kernel. After 20 s the SSD fails as `stalled`; one that wakes up takes 15 s at most. No second check starts until the first
returns, so such a drive holds one thread. The late result is not used; a new check follows it.

**Work on a drive that hangs is given up (#2722).** Reading, checking, copying and downloading list
files on the SSD happens in a thread that the kernel holds for as long as the drive hangs. Nobody waits for
it without a limit:

- *When:* once the drive is `stalled` or fails its checks otherwise, or when the work got no further for 2
  minutes. Work that takes over 5 s asks for a check. Each block or page that is read, hashed or copied
  counts as getting on, and a copy is synced every 64 MiB, so a slow drive with a page file of 16 GiB, the
  largest there can be, isn't given up. Waiting for a free thread doesn't count. The 2 minutes are for file
  systems that answer the checks from memory.
- *What the caller gets* is an I/O error, as from a drive that fails: it takes the next copy, asks core, keeps
  the file in memory or tries the attempt again. An activation isn't cancelled, so its undo is the usual one.
- *Until the thread ends* the SSD doesn't pass its checks again. So nothing new is written there while an old
  write is still due.
- *A late thread does no harm.* It only returns what it found, and its caller changes memory and internal
  storage. Or it writes or deletes on the SSD: a list file named by its content, the record of the active lists,
  a clean-up. Nothing new comes there until it has ended. Then the files a restart needs are checked again,
  missing ones are fetched, and the record is saved from memory.
- *The activation lock* is held until such work ends, also when its caller is cancelled, as before. New is that
  work which is given up lets go of it, together with the error its caller gets.
- *Internal storage* is waited for without a limit. The clean-up sweeps each storage on its own, since a late
  delete on internal storage could hit a file that came meanwhile.
- *What it read or built in memory* counts against the bundle budget until it ends.
- *A download's work on disk* is all done by one such thread, which removes its temporary file if the download
  ends early.
- A task of its own keeps the time, so a caller that was cancelled changes nothing.

*The log shipper* gives each step of its file work on the SSD to such a thread too: listing the segments, making
one, an append with its sync, a read, a delete, the free space. The index of the segments and what core has of them
stay with the shipper. Records of an append that is given up go to internal storage or core. If the late thread
still writes them, they are sent twice, and core drops them by edge, boot and number, for as long as it keeps that
hour; it takes none that are older. Nothing is appended to a segment after an append there was given up, so what a
power cut leaves of it hides no other record. A segment that a late delete takes to make room isn't counted as
dropped. Records wait in memory meanwhile, 10,000 at most. A Semgrep rule keeps the shipper's file work in such
steps.

*The edge's own log lines* are appended by such a thread too. A line whose write is given up goes to stderr, as do
all later ones until the drive passes again. It may be in the file as well.

*A log segment that can't be read* 5 times over at least 3 minutes is stepped over, so that the later ones go on.
Its records count as dropped (`unreadable`), which is an estimate: one if their number isn't known, and they may
still arrive. It stays until its time is over or its room is needed, is tried again after 10 minutes once nothing
else waits, and is sent once it can be read. While the drive fails its checks, all of its segments wait.

*When the edge stops*, the shipper uses the SSD for 3 s more. What isn't written by then goes to internal storage,
or is lost if that has no room either. A process with a thread that the drive holds can't be killed, and systemd
waits `TimeoutStopSec` in each of five steps before it starts the next one, without DNS meanwhile. So the unit sets
30 s instead of the usual 90.

*Moving back to the SSD:* first the record is saved there, then the copy's goes, then the copy. At each point a
start finds one complete record, and it prefers the copy's.

*A file whose reading as a whole was given up twice* is taken from core while that is connected: the drive answers
for the rest, but fails this file only after minutes. The new copy replaces it. If core can't give it, the next try
reads the file on the drive again. This is the one case where a file that can't be read is fetched again. The count
is lost at a restart. A page file that was checked since the edge started, and is only read in parts, isn't covered.

*A verdict set* that couldn't be checked against the entries in memory isn't attached, and
counts as not loaded: the provider is asked until the follower has loaded and attached it.

**The saved record only names files that are on disk (#2756).** While a list file is only in memory, because its
write failed or there was no place for it, the record before stays. The clean-up leaves the files a start would run
from it. A new configuration waits with it in `state.json`, and so does a UniFi assignment that is paired with it,
as a start couldn't run one without the others. The follower tries at once after a change went live, then every
minute, up to 16 minutes apart while writes fail. It saves the record when the last file is there. That includes the
files for names on disk, which a start could do without. An edge that has saved no complete record since it started,
as one without room for its lists, saves at once: there may be nothing older to run.

*Known limits:* a restart without core before that runs the lists before. A permanent allow that was removed
meanwhile then works again until core is reached. The start says so in the log: `state.json` has the configuration
and lists that core named last (`wanted`). While a drive is away, `ssd_unavailable` and `bundles_off_ssd` report it;
if a file can't be written to a drive that works, `bundles_off_ssd` does. While a new configuration waits, no UniFi
assignment is stored for it: each one that core names meanwhile, as after a change to a device or group, still ends
the one before (decision 0340), and a renewal isn't stored either. A restart without core then refuses queries until
core is reached: at once if the assignment changed, else once the stored lease has ended.

Applying an update to a cold part only reads it, so that goes on with a drive that is full or read-only.
Installing a file is locked by its path, so a repair that hangs on the SSD doesn't hold up the same file on
internal storage. The heartbeat's figures for the drive's room come from the last check.

**A missing file is fetched again; an I/O error is not.** The reader reports `NotFound` and
`UnexpectedEof` only for a registered file that is gone or short on disk. A file that isn't
registered, or is held back during its own refetch, fails with another kind, so nothing is
fetched for those. An EIO says nothing about the file's content; fetching the same bytes again
would not help and would wear the drive.

**A file that is the one core names is never deleted.** Before anything is deleted, the file on
disk is hashed (unless it is absent or shorter than its manifest says: that one is fetched
whatever it holds, and isn't hashed first). A file with core's BLAKE3 is left alone on the first
look as on every later one: fetching it again would bring the same bytes. This is what a drive
that went away for a moment leaves behind (a read failed as "not there", and by the time the
edge looks the file is back and whole), and a file that is bad as core serves it. If reads keep
failing against it, the second look logs `still_bad` once; the condition holds meanwhile. That goes for a file
just fetched again too: the first look may be for a read that failed before the new copy was there. With
core out of reach, a good file is therefore never thrown away.

**A refetch writes only where the file was, on storage that passes now.** Right before writing,
the storage checks run again and the file's path must be under the root cold files live in now.
The refetch creates no directory: a drive that went away leaves its mount point on the internal
flash, and nothing may be written there. The download is capped at the file's length as its
manifest gives it (for a verdict set, whose head gives none, its length when it was hashed).

**A directory gone from storage that passes its checks is placed again.** If the storage is
usable and the file's directory isn't there (the drive was wiped or replaced), the refetch
still makes no directory. The bundle's cold part (or the provider's verdict set) is unloaded
instead, and the follower loads it again at once through the placement that made the directory
in the first place: on storage it has checked, fetching what is missing. Until it is loaded the
part is listed as not loaded.

**Collection unregisters before it deletes.** When files no head uses are collected, they are
taken out of the reader's registry first. A query still holding a replaced bundle then gets
"not held" for its read, which asks for nothing; before, it could find the file deleted and ask
for it to be fetched again.

**One refetch per file at a time.** Requests for a file already queued or being fetched are
dropped. Before, each failing read queued one, and a request handled after the refetch found an
intact file and reported it as bad as served.

**The condition.** `cold_unchecked`, key the bundle, detail `{"reason": …}`. It appears with a
bundle's first unchecked lookup, or when its cold part isn't loaded; it clears when the part is
loaded again, 2 minutes after the last unchecked lookup, or when the bundle is no longer active
(a query that began before the bundle left starts no new one). Within one episode the reason only moves towards the more telling one (`storage_unavailable`,
`page_file_bad`, `read_error`, `slow`, `busy`, in that order), so the detail doesn't flap; each
change of a condition is a spooled record, and this bounds them to a handful per episode. Core
raises `edge_cold_unchecked` (warning) once it has held 5 minutes.

## Consequences

- Worst-case added latency per query from cold reads is 1.5 s, and only while the drive is
  slow but not yet stalled.
- Memory: at most 16 + 8 blocking threads for page reads, whatever the query rate.
- `PageError::Missing` is new in `picket-bundle`; `needs_refetch()` is true for it.
- A drive that can't be read is not silent: the edge's status and an alert name the bundle.
- The ladder runs for every query, cached answer or not, so lookups are checked again from the
  first query after the drive recovers; nothing needs flushing.
