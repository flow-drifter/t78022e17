# 0250 Production upgrades and the first release baseline

Issue #686. [Instance recovery](0240-instance-backup-and-restart-recovery.md) provides the
journal and rollback steps. [Edge updates](../edge-release.md) remain local to core and its edges.

## Which releases can update

Each release follows the previous release in one ordered sequence. `releases` in
[the release config](../../packaging/upgrade.json) lists them, and ends with the one that `main` becomes.
`upgrade_floor` is set to a release the whole fleet has reached successfully.
An operator can hold that value while investigating an incident or an offline site. The
72-hour rollout target has no effect on admission. Changing the floor requires a new build.

A build can also have a [SemVer 2.0.0](https://semver.org/) pre-release version of the `X.Y.Z` that the list
ends with: `1.0.3-rc.1` for a candidate, or `1.0.2-build.3` for a release built again with a patch or other
packaging. `scripts/set-release-version.py 1.0.2-build.3` sets it and leaves the list as it is. The list and the
release tags hold plain versions only.

- `crates/picket-version` decides for every program what a version is. The part after `-` has identifiers of
  `[0-9A-Za-z-]` with dots between them. Numbers have no leading zeros, the whole has at most 64 bytes, and there
  is no `+…`: SemVer ignores that when it compares, so an edge would never see the newer build.
- Builds are ordered as SemVer says: `1.0.2` < `1.0.3-build.4` < `1.0.3-build.10` < `1.0.3`. An edge takes a
  later one as an update and goes back only on request. Give the number an identifier of its own: SemVer puts
  `rc10` before `rc9`, and apt after it.
- The floor is about `X.Y.Z` alone. With a floor of `1.0.2`, `1.0.2-build.3` is supported and `1.0.1-build.9` is
  not.
- Two builds of the same `X.Y.Z` are two releases to Core: going from one to the other takes a snapshot and is
  tried, as below.
- Debian has `~` for the first `-` (`1.0.2~build.3-1`), so that apt puts such a build before the release too.

From the first production release, each published release from the floor through the
candidate must have a direct upgrade path. Intervening releases can be skipped. Core
checks the last confirmed release in `.picket-core-instance` before cleaning the data
directory or opening its databases. The SQLite schema numbers still govern which data
the binary can read. An older release's schema is upgraded by the steps in
`apps/picket-core/src/db/upgrade.rs`, after the snapshot and within the trial start: a failure
restores the snapshot. Values in it that the other release can't read fail the trial too, rather
than turn into defaults. `recover` upgrades a backup of an older release the same way. A restore
that the older release accepted has to be finished with that release. The same checks protect an intentional package switch
back to a build that reads the same schemas.

Core rechecks an accepted backup against the running binary's floor before carrying
over local data or moving the live instance. If the backup is below the floor,
core exits 78 and leaves the restore pending for a release that supports both
instances. If the switch was already underway, core rolls back to the supported
original instance. During rollback the floor applies to the parked instance,
even when the trial's marker has already replaced the live one.

While installation, trial startup or rollback is unfinished, offline commands
that open the database must wait for a compatible core to finish recovery.
An interrupted placement can leave only part of the candidate under
`recovery/failed/<id>`. Core omits the instance marker from these partial
files so they cannot be mistaken for a complete instance.

Core shows a hold for an edge reporting a version below the floor. It withdraws offers,
refuses install requests and leaves the working policy in place. The withdrawal still
carries pending temporary allow revocations. The edge applies and acknowledges them
without accepting grants or replacing its policy. Install a supported release on that
device. A supported hello resumes normal publication.

## Operating a deployment

1. Keep the previous binary, package or image available. Save an independent backup with
   the source release. Finish any pending recovery before changing releases.
2. Stop core and replace its executable using the deployment system. A package installation
   may start the service itself. Allow enough disk space for another copy of the stopped
   databases, logs, lists, feed and bundle data and key files. An earlier parked instance
   may coexist until confirmation. Immutable blobs share disk blocks via hard links, and
   mutable files use a copy-on-write clone where available. Keep the state on one filesystem.
3. Core locks the directory. On a release change it saves the previous instance, including
   SQLite side files and progress rows, in `recovery/previous/<id>`. An interruption while
   copying leaves the live state untouched. So does a failed read or a full disk: core exits 1,
   and the next start tries again. It copies nothing unless there is room for all of it. After
   the snapshot is durable core records `starting` and opens the live data. The dataset ID
   remains unchanged.
4. Wait for HTTP 200 from `/healthz` on the new process. After both listeners bind, core
   gives the database writer two seconds to answer. Only then does it persist the release
   marker and complete the recovery journal. Until confirmation the UI cannot change
   configuration and edge requests, including requests for releases, get 503. Each
   `/healthz` request checks the writer again after confirmation.
5. On a failed or interrupted trial, let core start once more. It restores the parked
   data before opening a database. An ordinary startup failure returns 1 to trigger that
   restart. If the writer probe times out, core cancels background work and gives runtime
   shutdown up to ten seconds before exiting. The failed target exits 78 after rollback.
   Stop retrying and deploy the previous binary or a corrected release. A below-floor
   refusal also exits 78. Inspect the diagnostic to distinguish these cases.
   The systemd unit stops on 78. For `run` (the container default), the entry point
   logs the refusal and exits 0 to stop Docker's on-failure restarts. Offline commands
   such as `retry-upgrade` and `recover` return 78 to the caller on a configuration refusal.
6. To retry the same release after fixing a transient problem, such as a busy port,
   stop core and run `picket-core retry-upgrade --data-dir DIR` with the failed release's
   binary as the service user. Start core normally. The command requires a completed
   rollback and preserves its history. Each failed release stays blocked independently,
   even after a backup restore or another rollback. A blocked release exits 78 before
   accepting or installing a backup. If another release already accepted a backup,
   finish the restore with that release first. A failed retry blocks the release again.
   Keep this command out of the service's automatic restart sequence.
   A trial that stops without an error, as in a power cut or when core is stopped while it
   upgrades a database, is rolled back and tried once more. The second time blocks the release.

The deployment system owns all binary and image changes. After a successful upgrade,
retention removes the previous snapshot after 72 hours, counted while core's clock is
synchronised, or core does when the next replacement confirms.

During rollback, core moves the failed trial to `recovery/failed/<id>` while it
restores the original files. Once the restored state and journal are durable, core
removes the failed upgrade copy before another attempt needs space for a snapshot.
If cleanup fails, core tries again on the next start. The diagnostic and retry block
survive cleanup. Archive restores retain their separate [seven-day
window](0240-instance-backup-and-restart-recovery.md) for failed and replaced instances.

## After confirmation

Prefer fixing forward. Restoring an earlier snapshot loses changes accepted since that
snapshot. An archive restore starts logs and metrics empty. Across incompatible schemas
the current password and edge requests cannot be carried forward and a previously revoked
temporary allow could return. Review accounts, requests and allows before reconnecting.

For an archive this release cannot read, restore it on an isolated instance with the
archived release that wrote it. Start that instance and confirm recovery. If it predates
the current floor, first use an archived release whose floor admits it and which reaches
the current floor. Then upgrade to the target. Keep old packages available for this purpose.

## Making a release

`main` always has the version that is released next, and `releases` ends with it. Start
**Actions → release** (`gh workflow run release.yml`). It takes nothing but, if wanted, the version that
comes after this one. It refuses a version that has a tag. Then it

1. runs all of `ci.yml` for its own commit, unless that has passed for it on `main` already, and
   `packages.yml` with stage E3, which updates every supported earlier release to this commit with that
   release's own packages;
2. builds both edges and core with profiles, signs them with the key in the environment `release`, which
   only `main` can use, and checks the whole set with `archive_release`;
3. records what the release leaves behind (`fixtures/releases/README.md`);
4. makes the tag `vX.Y.Z`, only when all of this has passed. Until then the branch `releasing/vX.Y.Z` keeps
   the commit: GitHub refuses a workflow the tag if the commit's workflow files are on no branch any more;
5. opens the pull request that gives `main` the next version, with the recorded data. Its checks need
   **Approve workflows to run**, or the pull request closed and opened again.

A release is a point in time and keeps no other change from `main`. The run tests its commit itself and
waits for none of `main`'s runs. Changes can be merged before the pull request of step 5, whose tests run
with the new release's data: a change that broke updates from the release turns it red, or `main`'s own
`ci` if the change came after those tests. The next release is refused until the pull request is merged,
and its checks find what is still broken.

Nothing is offered for download. The signed packages of x86-64 stay in the Actions cache for step 1 of the
next runs, and are built again from the tag if they are lost. An installation is built from the tag:
`scripts/local-release.sh vX.Y.Z` builds everything on one machine and signs it with that machine's own
key. Such a build trusts only this key, so an edge takes updates of that machine's builds alone.

`archive_release` verifies every signature, runs `picket-core release-info` of the packaged core to compare
its version and floor with the release list, checks the bundled programs and the standalone installers
against the same signed manifests, and compares the list with the earlier releases in the store. It puts
the version into the store by a rename and never replaces one.

**Actions → raise the floor** ends the support for older releases. Start it once every installation runs
the new floor or a later release. It opens a pull request too, which removes their recorded data and lists
the code marked `until-floor:` that nothing needs any more. The next release has the new floor.

## Cutting v1

Development builds are disposable. At the cutover set both the first list entry and the
floor to the actual v1 release and remove the development entry. Update the pre-release
sections of AGENTS.md, the README and decision 0008 at that point. Do not import any
pre-release data. For the first production schema change, preserve the exact schema of a
fresh database, opaque IDs and sequences, then verify backup and restore after upgrading
(`fixtures/releases/README.md`).

Use a fresh production store at v1. Package CI uses disposable signing keys and synthetic
versions. Its artifacts expire and cannot serve as this baseline. Starting with the next
release, #681 covers exercising the published artifacts across the supported sequence.
