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

## The contract: fail open, visibly, within bounds

A cold lookup that can't be made **passes** (edge.md §9). That stays. A strict profile has the
firewall confirmation (#133) to enforce what DNS filtering missed; there is no strict cold option
in this pass. What changes is that failing open is now bounded in time and threads, repaired
where it can be, and reported.

| What happens | The query | Repair | Reported as |
|---|---|---|---|
| Cold part not loaded (the edge started without its files) | passes at once, no read | the follower loads it once bundle files have a place | `cold_unchecked` `storage_unavailable`, `versions.not_loaded.cold` |
| Page file missing or cut short | passes | fetched again, under the same head | `cold_unchecked` `page_file_bad`, `page_file_refetched {missing: true}` |
| Page fails its checksum or is malformed, and the file on disk isn't the one core names | passes | deleted and fetched again | `cold_unchecked` `page_file_bad`, `page_file_refetched` |
| A read fails, and the file on disk is the one core names (its BLAKE3) | passes | never deleted or fetched again while it is unchanged (looked at again after a backoff, doubling) | `cold_unchecked` `page_file_bad`; `page_file_refetched {still_bad: true}` once, if reads go on failing |
| The drive returns an error (EIO) | passes | none: the file may be fine | `cold_unchecked` `read_error` |
| The read doesn't finish in time | passes after at most 250 ms of waiting | none | `cold_unchecked` `slow` |
| Every read slot is taken | passes after waiting its budget for a slot; without waiting once a read has gone on for 1 s after its query left | none | `cold_unchecked` `busy` |
| The file's storage fails the checks | passes | not fetched until the storage is usable again | `cold_unchecked` `page_file_bad` |
| The file's directory is gone from storage that passes the checks | passes | the cold part is unloaded and placed again by the follower | `cold_unchecked` `storage_unavailable` until it is loaded again |

## Decisions

**One wait per query: 250 ms.** A query runs the ladder for its name, then for each CNAME and
address of the answer, each over every block bundle. A limit per lookup would multiply. Each
query has one budget of 250 ms of waiting on cold reads over all of that; once it is spent the
query makes no more cold reads. The budget counts time spent waiting on reads, not wall time
from the first read: the upstream's own time between the passes must not use it up, or every
slow upstream would leave the answer's addresses unchecked. 250 ms and not 1 s: a healthy SSD
answers in milliseconds; a drive that needs longer is spinning up (5 to 15 s) or failing, and a
second of waiting buys nothing but latency and client retries.

**16 reads at once; a stalled read keeps its slot.** A blocking read can't be cancelled. A read
that outlives its query keeps one of the 16 slots until the kernel returns. While such reads
hold every slot, and one of them has gone on for a second since its query left, a new query is
turned away at once instead of waiting its 250 ms behind a drive that isn't answering. The
second is there so that one read that only just ran over its query's time doesn't turn every
other query away: until then a query waits its own budget for a slot. So a stalled drive costs
at most 16 threads and, after the first second, no latency. A read that panics gives its slot
back like one that returns. Verdict-set reads have 8 slots of their own and a 250 ms limit, so
lookups and
bundles can't starve each other; a verdict-set read that fails or is late is a set miss, and the
lookup goes on to the provider.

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
- *A loaded cold part stays* throughout, with its filter in memory. Only the names the filter passes
  need a page, and go unchecked until the copy has it.
- *A configuration that needs other cold files* waits while there is no place for them, and the
  running one goes on. The old part can't answer for a name that moved from memory to disk.
- *Room and wear:* before each file, 2 GiB or a tenth of the file system must stay free beside it, and
  at most 2 GiB is written in 24 hours. The count starts again with the edge; files that are there are
  never written again. A configuration that doesn't fit waits as a whole, and one without the bundle
  gets through. An edge that runs nothing yet starts from memory instead.
- *Reported* as `bundles_off_ssd`: key `copy` while the edge runs from the copy or it isn't complete,
  key `update` while a configuration waits. Core raises `edge_bundles_off_ssd` after 10 minutes.
- Verdict sets stay on the SSD: without them a lookup asks the provider.

**A check that doesn't end is a failure (#2337).** A drive that stops answering holds the check's
thread in the kernel. After 10 s the SSD fails as `stalled`. No second check starts until the first
returns, so such a drive holds one thread. The late result is not used; a new check follows it.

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
failing against it, the second look logs `still_bad` once; the condition holds meanwhile. With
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

- Worst-case added latency per query from cold reads is 250 ms, and only while the drive is
  slow but not yet stalled.
- Memory: at most 16 + 8 blocking threads for page reads, whatever the query rate.
- `PageError::Missing` is new in `picket-bundle`; `needs_refetch()` is true for it.
- A drive that fails open is no longer silent: the edge's status and an alert name the bundle.
- The ladder runs for every query, cached answer or not, so lookups are checked again from the
  first query after the drive recovers; nothing needs flushing.
