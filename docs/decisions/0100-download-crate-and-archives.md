# 0100. Linked provider catalogues and HTTP archives

Core composes download modules through `picket-download` and lookup modules through
`picket-lookup`. Edge links only the lookup contract. The normal binaries select the
bundled catalogues. A consumer can add a module with `Registry::register` before handing
its catalogue to the CLI or service entry point. Registration rejects a duplicate ID.
Catalogue ownership follows the running instance, including its configuration model.

Provider libraries supply configuration schemas, module-specific validation and execution.
Core owns scheduling, persistence, credential resolution and ingestion. The host supplies
the HTTP transport, including resolver and proxy routing. Its standard client retains the
redirect policy, host-scoped credentials, decoded transfer limits and the SQS redirect
budget. alphaMountain ships in its own crate. See the [download contract](../../crates/picket-download/README.md)
and the [consumer workspace](../../fixtures/provider-workspace/README.md).

## Availability

Core validates stored download and lookup provider configurations before starting workers.
Missing implementations or invalid module configurations identify the provider at startup.
Restarting with the required catalogue makes the stored configuration usable again. A
restore validates against the receiving catalogue before replacing the active configuration.
An asynchronous lookup requires its module on core. A synchronous attachment additionally
requires it on each receiving edge. Every hello lists the IDs the edge can run
(`lookup_modules`; a hello without the list lists none). Core infers nothing: until an edge
has reported, no module is authorized on it, the built-in `dns` and `http_json` included.
Core binds the report to the registered key that sent it. A new or restored edge can be
registered before it reports. Its first authenticated hello must name a module before core
renders or serves a configuration with a synchronous provider of that module.

An in-place restore checks the backup against reports from matching registered keys. If an
edge reports that it lacks a required synchronous module, the restore is refused before any
policy is replaced. The operator can install the module or revise the synchronous attachment.

Core checks capabilities on save, restore, rendering and serving. If a capability disappears,
core retains the previous publication and continues rendering other edges. Policy changes on
the affected edge resume once the full configuration is compatible. Edge also checks
each effective synchronous attachment before replacing active DNS or bundle state. This
covers old cores and activation from local storage.

## HTTP representations

The default `archive: auto` examines up to 512 bytes after HTTP content decoding.
Gzip is recognised by its magic bytes and compression method, ZIP by its signatures and
tar only by a first header with a valid checksum. A `ustar` marker or leading zero bytes
alone leave the file a single response. Only an explicit `tar` setting reads an archive
that starts with end-of-archive blocks, which is an empty archive.
`none` keeps the single-file probe, range, conditional and full-download behaviour. There too,
a 304 from a different redirect target requires a new unconditional request.
A standalone gzip stream yields the decompressed `response`. Tar and gzip-wrapped tar
yield a complete listing of their regular files. A new auto provider starts with its
historic `response` selection. Once core discovers an archive the Files tab can select
members and globs. Choosing `tar` enables this at creation.

The first archive GET supplies both the listing and the selected contents. A check that lists
new files matching `files` takes their contents too, up to the provider's feed limit, and gives
them to the feeds it adds. One that is itself an archive or is over the download limit is left
out, so that it can't fail the other files. Subsequent
checks use one GET and skip range probes. Core reuses the ETag or Last-Modified validator
when the selected feeds still have the versions confirmed for that representation. A 304
from a different redirect target requires a new unconditional request. New
selections and sources without validators receive a full download. SHA-256 of each
decompressed file decides whether its ingestion runs. A removed member returns Missing.
Core splits the transfer cost among the selected members it read. It commits the validator,
listing and newly selected feeds together, including membership in a waiting preset bundle. When an auto source
returns to a single response, the same successful check clears its old member listing.

ZIP is recognized and returns an unsupported-format error, including for explicit `zip`.
We assessed the maintained Rust `zip` crate at version 9.9.0 with default features disabled
and a pure-Rust deflate backend. Its library unconditionally compiles `mod zipcrypto` and
its reader contains the legacy ZipCrypto decryption path. Disabling AES and extra codecs
therefore still compiles encryption support. This change adds no ZIP dependency.

## Extraction and limits

The reader accepts a single gzip stream and tar archives whose headers pass their
checksum. A second gzip member counts as trailing data. Regular files, including POSIX
name prefixes, become members. Directory entries, including pre-POSIX files whose name
ends in `/`, are checked like file paths and then skipped. They count toward `members`,
except the top directory `./`. PAX extended and global headers and GNU long-name records
are read. A PAX `path` or GNU long name replaces the next entry's name, a PAX `size`
replaces its size, and the result is checked as usual. A global header may not set
`path` or `size`. Other PAX keys, such as times, owners, extended attributes and
comments, are ignored. An extension record is at most 1 MiB. Links, devices, FIFOs,
sparse files (including PAX sparse keys), volume labels and other entry types fail the
archive, as do malformed headers and trailing non-padding data.

A selected member that is itself a gzip, tar or ZIP archive fails the check. A member
that is not selected is skipped, so an archive can ship `domains.txt` and
`domains.txt.gz` side by side. Names must be UTF-8 relative paths. Empty and dot
segments are normalized. Parent segments, absolute paths, control bytes, backslashes
and drive prefixes fail the check. Duplicate normalized file names and file/directory
conflicts in either order fail the archive. A directory may repeat.

| `archive_limits` field | Default | Maximum |
| --- | ---: | ---: |
| `compressed_bytes` | 256 MiB | 1 GiB |
| `expanded_bytes` | 256 MiB | 4 GiB |
| `member_bytes` | 64 MiB | 1 GiB |
| `members` | 1,024 | 4,096 |
| `path_bytes` | 512 | 1,024 |
| `seconds` | 60 | 300 |

The highest values are enough for each other: 4 GiB were unpacked in [less than 20 seconds](../benchmarks/2987-large-downloads.md).

Each bound accepts positive integers. Byte settings use bytes. They alone limit the archive.
The host's download limit (`feeds.max_download_mib`) applies to each selected list in it, and to an
`http` answer that is no archive. Tar metadata, padding and skipped members count toward the stream budget.
The blocking extraction task checks its monotonic deadline and cancellation between bounded
reads. Selected contents go to host-generated staging names. All handles stay provisional
until the entire stream, end records and gzip checksum pass. Failure drops them together,
so ingestion receives no partial result. The tar and gzip fuzz targets use small configured
limits. Their seeds include decompression bombs past the expanded limit, nested archives,
links, devices, FIFOs, directories, PAX and GNU extension records, sparse files, truncated
streams, malformed headers and traversal paths.

## Slow downloads and source files

A check starts in slots of the light lane: at most two for a module, unless it says otherwise, and four for
all modules. A download that takes longer than 10 seconds takes one of eight download slots as soon as one
is free, and the check gives its own slots to others. After the download it frees the download slot, then
waits for its own again. So slow servers don't hold up other lists, and unpacking and converting stay
limited. The shared code does this in `Ctx::stage` and `Ctx::download`, and every built-in module downloads
its files with them. `misp` keeps its module's slot while it downloads, because its checks need too much memory to
run side by side.

A download may take an hour, and 30 seconds without data end it. An answer that is read into memory has
five minutes. Downloads, and the wait for slots after them, don't count towards the check's deadline, but
the whole check ends after three hours. Changing a provider's source, disabling or deleting it ends its
check and records nothing.

`feeds.max_download_mib` limits one list. A *source file*, from which a module makes its lists, has the
limit that the module gives (`Ctx::download`), at most 4 GiB. It goes into the check's scratch folder in
`staging/`, where the module can also unpack it, and which is removed when the check ends. The type of
a source file is not that of a list, so Core can't take one for the other. Archives are source files. An
error about this limit doesn't name the setting, and raising the setting doesn't start such a check again.

A check stops before less than 512 MiB of the disk are free. Below that Core takes no logs either. A file whose
size the server gives needs room for all of it from the start. The writers ask again every 16 MiB and
look up to 256 MiB ahead, since other checks write too. A file of unknown size counts as small until it is
larger than 16 MiB. The compressed copy of a list asks in the same way.
Core looks once a second at what a module writes into its scratch folder itself, so a module that writes
more than 256 MiB in a second can go below.

A refusal is an `ArchiveError`: a stable `ArchiveRefusal` value and a message that names
the member and, where one applies, the limit. The message is what the check stores. The
check history in the UI API adds `archive_refusal`, read back from the message's fixed
opening words, and the UI shows the refusal's label from `ui/src/lib/terms.ts` beside the
message.
