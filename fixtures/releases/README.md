# What earlier releases left behind

One folder for each release that an upgrade can start from: those listed in `packaging/upgrade.json` from
`upgrade_floor` on, without the one `main` is becoming. `.github/workflows/release.yml` records it from the
release's own source and programs (`scripts/record-release-data.sh`), and nothing else does: no data of a real
instance belongs here, as the repository is public. All of it is made up, the keys and passwords too.

| File | What | Used by |
|---|---|---|
| `core.tar.gz` | Core's data directory after an ordinary stop | `apps/picket-core/tests/storage/earlier_releases.rs` |
| `backup.tar.zst` | an instance backup of it | the same |
| `answers.json` | what Core's API said about its configuration, entries, logs and alerts, without what moves by itself | the same |
| `core-schema.sql`, `metrics-schema.sql` | the statements that make their tables | copied into `apps/picket-core/src/db/upgrades/` by the first change of that schema after the release |
| `about.json` | the release, the versions of these schemas and the time, which Core's tests set their clock to | the same |
| `edge.tar.gz` | a gateway's files after the handoff of an update, and in `complete` the policy they stand for | `apps/picket-edge/tests/update/offline.rs` |

**When one of these tests fails, fix the change, not the data.** These files stand for an instance that
exists. A database needs an upgrade step (`apps/picket-core/src/db/upgrade.rs`). Other files and messages need
a reader for the old form. If a value differs on purpose, such as a new default, add it to `EXPECTED` in
`earlier_releases.rs` with the reason.

**The data has to work for as long as its release is supported**, so no test may use it with the time of the
day. Core's tests start at `recorded_at`. The edge has no clock to set, so its test moves the times of the
recorded UniFi assignment, which counts for a day, to the present.

A folder goes when the floor passes its release.
