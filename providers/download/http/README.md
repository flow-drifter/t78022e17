# `http` download provider

An HTTPS URL can serve one list or an archive of lists.

- **Config:** `{url, headers?, date_line_regex?, archive?, archive_limits?}`. Headers other than `Accept`,
  `Accept-Language`, `Cache-Control`, `Content-Type`, `Pragma` and `User-Agent` take only
  `${secret:name}` references and go to the URL's host only, never across a redirect.
- **File:** one, `response` (what the URL answers): a provider is one URL, its one feed has the
  provider's id and, by default, its name. Editing `url` points the feed elsewhere.
- **First check** probes: a plain GET, the same GET with `If-None-Match` / `If-Modified-Since`
  (does the server answer `304`?), and `Range: bytes=0-4095` (does it answer `206`?). The result
  is `state.method`: `conditional`, `range` or `full`.
- **Checks** use that rung: a conditional GET; or the first 4 KiB compared by total size, date
  line and hash, then a full GET when any differ (and at least once a day); or a full GET
  compared by SHA-256. A body identical to the last run's is `Unchanged`.
- **Change time:** `Last-Modified`, else a header date line (`! Last modified: …`,
  `# Updated : …`, or `date_line_regex`'s first group), else an interval.
- `version`: the ETag, else the body's SHA-256. Sibling group: the host.
- **Server cooldowns:** a `429` or `503` with a valid `Retry-After` (seconds or an HTTP date)
  pauses every `http` provider on the same origin (scheme, host, port) until then, kept whole
  past an hour (held to a week against a bad header) and across a restart. No request goes out
  meanwhile: not a scheduled check, not "Check now", not a probe or the `range` rung's full GET.
  Lists on other hosts carry on. Without a valid `Retry-After` the answer is an ordinary failure
  (error backoff, `min_interval`). A probe cut short by a cooldown keeps its download and probes
  again on the next check.

`src/tests/` runs the provider against a local HTTPS server: each rung, 304s, ETags, redirects,
oversized, slow, gzip and HTML bodies, and server cooldowns.

The single-file behaviour above applies to plain HTTP representations. The default
`archive: auto` detects gzip, tar and tar.gz after transport decoding. Choose `none`
to always use the single response or `tar` to configure file patterns before discovery.
Standalone gzip supplies a decompressed `response`. A tar supplies a listing and a
SHA-256 version for each regular member. See the [archive decision](../../../docs/decisions/0100-download-crate-and-archives.md)
for format support, refusal reasons, check semantics and the configurable limits.
`archive_limits` apply to the archive, `feeds.max_download_mib` to each list in it and to a plain list.
