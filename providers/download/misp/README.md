# `misp` download provider

The events of a [MISP](https://www.misp-project.org/) server, one file per event. Each file is a
`plain` list of the event's network attributes, and each value keeps its attribute's date.

- **Config:** `{url, headers?, types?, to_ids_only: true, published_only: false}`.
  - `url`: the server's `https://` base URL, such as `https://misp.example.org` (a path prefix is
    kept).
  - `headers`: MISP's API key goes in `Authorization`, written as `${secret:name}`. As with
    `http`, any header but `Accept-Language`, `Cache-Control`, `Pragma` and `User-Agent` holds
    only secret references and goes to the server's host only. The module sets `Accept` and
    `Content-Type` itself.
  - `types`: the attribute types to keep. Leave it out for all the module reads: `domain`,
    `domain|ip`, `hostname`, `hostname|port`, `ip-dst`, `ip-dst|port`, `ip-src`, `ip-src|port`.
  - `to_ids_only`: keep only attributes with the IDS flag, the ones MISP marks fit for detection.
  - `published_only`: list only published events. Off by default, so an event with changes not
    yet published (MISP shows their dates in red with `*`) is listed too. Names are given over
    every event first, so publishing or unpublishing one never renames another.
- **Files:** one per event the key can see, named by the event's title. White space and control
  characters become single spaces, `/` becomes `-`, and the name is cut to 128 characters (a
  feed takes its file's name). Events that share a title are ordered by id: the first keeps it,
  each later one gets ` [<uuid>]` after it, as does a title that already ends in another event's
  UUID. `files` selects which events become feeds; none do by default.
- **Renamed events:** a feed stays with its event. The listing has the event under the name that the
  feed knows, not under its new title, and `files` selects by that name, so a pattern adds no second
  feed for it. Another event with the same title gets ` [<uuid>]` after it, also when the first event
  is gone and its feed reports it missing. The event also keeps the name when the feed is deleted, so
  the exclusion that Picket adds then still fits it.
  - The state of a feed holds its event's UUID. The provider's state holds those of all feeds, because
    a check is only given the feeds that are due. A new feed is in it from the listing that added it,
    and the names of deleted feeds stay.
  - An edit of the provider's settings, proxy or trust store clears the states of the feeds, so that
    each event is read again, but not the provider's. Another server or path in `url` clears that too: a
    feed then takes the event whose title is its file's name, and reports the file missing if there is
    none.
- **Check:** one `GET /events/index` lists the events with their `timestamp`, the time the event
  or any of its attributes last changed. An event whose timestamp and filter are the ones its
  file was converted with is unchanged without another request. Any other is fetched
  (`GET /events/view/<uuid>`) and converted. MISP stamps an edit when it starts and commits it
  later, so a timestamp less than a minute before the server's answer (its `Date`) isn't kept:
  the next check reads the event again. The converted values are those of the kept types,
  not deleted, in the event and its objects. A `domain` is written twice, as the name and as
  `*.name` (name and subdomains, as MISP's RPZ export reads it). A `hostname` is written as the
  name, and an `ip-*` value as an address or CIDR; a composite type gives its name or address
  without the port. Values are lowercased and duplicates removed.
- **Dates:** each value is written under a `picket-first-seen` line with its attribute's
  `first_seen`, else its `timestamp` (the date MISP shows beside it). A value that several
  attributes give takes the earliest. Core never moves an entry's first-seen date later.
- **Limits:** a server's index may list 200,000 events, and one event may have 1,000,000
  attributes with those of its objects. Past either the check fails and says how many there are;
  the feeds keep what they have. The index holds every event the API key's user can see, whatever
  `files` and `published_only` select. The setting for lists (`feeds.max_download_mib`) also limits
  each answer, because a higher one raises the memory that reading an answer can need. For the same reason
  MISP checks run one at a time, also while an answer downloads slowly.
- `version`: the SHA-256 of the converted list. An event change that leaves the values and
  their dates alone (a comment, a skipped type) is `Unchanged`; editing a kept attribute moves
  its `timestamp`, and so its date when it has no `first_seen`. `updated_at`: the event's
  timestamp.
- The file's state keeps the counts of the last conversion: attributes read, kept and skipped
  (deleted, other types, not for IDS, unreadable). The feed's `plain` parser checks every value.
- In `picket-provider-run` and its Docker image, `check --module misp` without `files` lists the
  event titles to choose from, and `collect` keeps each value's date.

`src/tests/` holds a recorded index and event (`index.json`, `event-2.json`), the list the event
converts to (`event-2.txt`), and runs the provider against a local HTTPS server.
