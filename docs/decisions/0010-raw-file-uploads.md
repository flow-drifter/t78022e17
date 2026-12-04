# 0010: Feed files travel as they are, not inside JSON strings

Issue: #144.

## Context

A manual feed's file was saved as `{"content": "…", "base_version": …}` and a file was imported
as `{"file": "…"}`. The browser decoded the chosen file, JSON-escaped it chunk by chunk into a
second Blob, and sent that. Core spooled the body, then ran a pull parser over it to unescape
the string into the staged file. A save's body could be twice the download size cap, to leave
room for escapes, and a file import's 32 times it, the allowance meant for exports. The
protection layer required `Content-Type: application/json` on every mutation, next to
`X-Picket-UI: 1`.

Imports also take a feed's JSON export. Its body may be 32 times the download size cap, because
each entry carries its rule type, match kind and dates beside its line. That allowance is about
the export format, not about string escaping, and it stays.

## Options

How an upload says what it is:

1. Keep the JSON wrappers.
2. Look at the bytes: JSON that starts with `picket_feed_export` is an export, anything else a
   file.
3. The media type alone: `application/json` is a feed export; `text/plain` or
   `application/octet-stream` is a file.

Where `base_version` goes in a save:

1. A header.
2. The query string, as imports already do.

## Decision

Option 3 for the media type, and the query string for `base_version`. A MISP warninglist is
itself JSON, so its bytes can't tell it from an export; its media type can. The query string
keeps one convention for saves and imports.

### The contract

- `PUT feeds/{id}/file?base_version=…` takes the file itself, as `text/plain` or
  `application/octet-stream`. `base_version` is the version `GET feeds/{id}/file` gave. It is left
  out only for the first save, while the feed has no file. A missing or stale one is `409`, as
  before, and saves to one feed still run one at a time. It is checked before the body is read,
  so a stale save spools nothing, and again under the feed's lock, where it counts.
- `POST feeds/import` and `POST feeds/{id}/import` take a feed export as `application/json`, or
  a file as `text/plain` or `application/octet-stream`: a file export, a MISP list or MISP export,
  or a plain list, told apart afterwards as before (feeds.md §4). A JSON body that isn't an
  export (a MISP list, the old `{"file": …}`) is `422` and says to send it as a file. A feed
  export sent as a file is `422` and says to send it as JSON.
- `POST feeds/{id}/file/lines` stays JSON. Appends are small structured edits.
- `PUT config/export` (restore) stays JSON.
- A `charset` other than UTF-8 (or US-ASCII) is `415`. So is any other media type, or a missing
  one, on an endpoint that reads a body.

### Validation at the boundary (`feeds/body.rs` `copy_text`, `manual::stage_text`)

- A leading UTF-8 BOM is dropped. Every other byte is kept as sent, CRLF included.
- The rest must be UTF-8. The check runs as the body streams, a character split across reads
  included. Otherwise the request is `422` naming the first line that isn't UTF-8. Before, the
  browser silently replaced such bytes with U+FFFD; now nothing is changed without saying so.
- A file whose first 4 KiB start like a feed export (`{` then the key `picket_feed_export`) is
  refused with `422`.
- Everything else is as before: the body is spooled to `staging/` with idle and total deadlines
  (`408`), decompressed (gzip) and checked as it is read, staged and BLAKE3-hashed, and only
  published when it is valid. A refusal changes nothing, and the spool and staged files are
  dropped.

### Limits

| Body | On the wire (spooled) | Decompressed | Resulting file |
|---|---|---|---|
| A file (save or import) | the cap plus gzip framing (cap/64 + 64 KiB) | the cap, plus 3 bytes for a BOM | the cap |
| Appended lines (JSON) | 2 × the cap, plus framing | 2 × the cap | the cap |
| A feed export (JSON) | 32 × the cap, plus framing | 32 × the cap | the cap |

The cap is `feeds.max_download_mib`. At most 4 uploads run at once, and their spools share
2 × one upload's spool cap (`503` past either), as before. A file's spool cap is now about half
of what a save's was, and a thirty-second of what a file import's was (it had the export's
allowance), so the shared spool budget for those uploads shrinks with it.

### The guard (`web::protect`, `web::media`)

Mutations still need `X-Picket-UI: 1`. No cross-site form can send it, and a cross-origin script
can't send it without a CORS preflight, which core refuses. The `Origin` rule and the `Host`
allowlist stay. The guard no longer requires a JSON media type. Each endpoint that reads a body
checks its own media type (`web::media::require_json` and `require_file`, and the `ApiJson`
extractor), and answers `415 unsupported_media_type` for anything else. An operation's OpenAPI
`requestBody` lists the types it takes.

### The UI

- The editor's save sends its text as a `text/plain;charset=utf-8` Blob, with `base_version` in
  the query.
- An import sends the chosen File as it is, re-typed as `application/octet-stream` through a
  slice, so nothing is copied. Pasted text goes as `text/plain`. A JSON export goes as
  `application/json`, without its BOM. When the head of a large file didn't settle what it is,
  the file is still read through once to find out, so the query never sends a setting the file
  declares, but nothing is built from it.
- `protectRequest` sets `X-Picket-UI: 1` and leaves an explicit `Content-Type` alone. `request()`
  types a Blob by its own type and a JSON value as JSON.
- The test mocks parse a body as JSON only when its type says JSON, and the contract check
  refuses a media type the operation's `requestBody` doesn't list, the way core would.

## Measurements

128 MiB adblock list (3.9 M lines), managed TLS, one upload at a time on a fresh instance, sent
with curl. Release builds without LTO, before and after this change, three runs each, taken in
alternation. The machine was shared, so times are indicative. Every run made the same file (the
same version).

| | Before (JSON string) | After (the file) |
|---|---|---|
| Import into a new feed: wire bytes | 138,254,383 | 134,217,748 |
| Import: elapsed | 1.85–2.07 s | 0.95–1.12 s |
| Import: core's peak RSS | 74–81 MiB | 80–87 MiB |
| Save over a feed's file: wire bytes | 138,254,420 | 134,217,748 |
| Save: elapsed | 2.03–2.27 s | 1.02–1.36 s |
| Save: core's peak RSS | 80–92 MiB | 81–88 MiB |
| Peak `staging/` (spool and staged file), both | 259.9 MiB | 256.0 MiB |

- Time roughly halves: the byte-by-byte unescaping is gone, and the UTF-8 check that replaces it
  is cheap.
- RSS doesn't change beyond noise. Neither version held the body in RAM; what is measured is
  core itself.
- Peak disk use falls only by the escapes, since the spool and the staged file are both on disk
  until the save ends. This list needs about 3% (one `\n` per line). A list full of quotes and
  backslashes, such as regex rules, needed up to twice its size.

The bounds changed more than the measured use. With the default cap of 256 MiB, these are the
largest bodies core would spool before refusing one:

| Body | Before | After |
|---|---|---|
| A file import | 32 × the cap: about 8.1 GiB (as for an export) | about 260 MiB |
| A save | 2 × the cap: about 520 MiB | about 260 MiB |

Browser side: the old body builder (`fileJsonBody`, copied into a Node 22 script) took about
0.5 s for 128 MiB and raised the process's RSS by about 177 MiB, because the escaped copy is held
as Blob parts. Browsers may keep large Blobs on disk instead, but the copy is made either way.
The new body is the File itself: no preparation, no copy.

## Consequences

- Scripts upload with `curl --data-binary @file -H 'Content-Type: text/plain'` (README). curl's
  `-d` drops line breaks and must not be used.
- A file that isn't UTF-8 is refused with the line to fix, instead of being saved with U+FFFD in
  it.
- The JSON string-unescaping path for files is gone (`parse_save` and the `{"file"}` branch of
  the import parser). The JSON pull parser remains for appended lines and exports.
- Mutations that read no body no longer need any `Content-Type`.
