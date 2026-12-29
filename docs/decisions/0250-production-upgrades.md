# 0250 Production upgrades and the first release baseline

Issue #686. [Instance recovery](0240-instance-backup-and-restart-recovery.md) provides the
journal and rollback steps. [Edge updates](../edge-release.md) remain local to core and its edges.

## Which releases can update

Each release follows the previous release in one ordered sequence. The release job appends
the new workspace version to `releases` in [the release config](../../packaging/upgrade.json).
An external system sets `upgrade_floor` to a release the whole fleet has reached successfully.
An operator can hold that value while investigating an incident or an offline site. The
72-hour rollout target has no effect on admission. Changing the floor requires a new build.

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

## Cutting v1

Development builds are disposable. At the cutover set both the first list entry and the
floor to the actual v1 release and remove the development entry. Update the pre-release
sections of AGENTS.md, the README and decision 0008 at that point. Do not import any
pre-release data. For the first production schema change, preserve the exact schema of a
fresh database, opaque IDs and sequences, then verify backup and restore after upgrading
(`fixtures/releases/README.md`).

Run the following from the release commit after signing, before publishing. Use a
persistent release store with protected, backed-up version directories. Supply the
trusted public key independently. Sign the final core package with the minisign trusted
comment `picket-core <version>` and put the detached signature beside it with a
`.minisig` suffix. Both standalone installers and both manifests in the package must
be signed as specified in the [release format](../edge-release.md).

```sh
cargo run --locked -p picket-edge --example archive_release -- \
  --deb "$deb" --edge "$installers" --public-key "$release_pub" --store "$release_store"
```

A failed archive step blocks publication. It verifies the signatures, version and
preceding release history. Use a runner that can execute the packaged core. After
verifying the package signature, the job runs `picket-core release-info` without an
instance and compares its version and compiled floor with the release config.
For each architecture it checks both the bundled executables
and the standalone installer contents against the same signed manifest. It publishes
the version directory by rename and refuses to replace one. It needs `dpkg-deb`, `tar`
and `sha256sum`. The store contains the exact packages and signatures, public key,
`SHA256SUMS`, release config, per-architecture offers and signed manifests, both
platforms' default unit output, readiness and handoff examples, and the updater's
format-2 snapshot. The stored `package-transitions.py` provides the enrolment and
policy setup, local upstream and known allowed and blocked DNS answers for rebuilding
test instances without retaining live keys or passwords.

Use a fresh production store at v1. Package CI uses disposable signing keys and synthetic
versions. Its artifacts expire and cannot serve as this baseline. Starting with the next
release, #681 covers exercising the published artifacts across the supported sequence.
