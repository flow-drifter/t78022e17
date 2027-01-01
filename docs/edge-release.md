# Signed edge release manifest

A signed manifest binds the four stripped executables together. A release directory
`picket-edge-<version>-<arch>/` contains those files, `manifest.json` and
`manifest.json.minisig`. The standalone installer archive and its signature sit beside
the directory. Live updates transfer only the manifest, signature and requested executable files.

## Format 1

The signed bytes are the exact UTF-8 JSON emitted by `picket-release create`. Their
lowercase BLAKE3 digest identifies the offer. Re-signing those bytes preserves the ID.
The manifest contains the following fields.

| Field | Meaning |
|---|---|
| `format` | Integer `1` |
| `version` | A version as `crates/picket-version` reads it, such as `1.0.2` or `1.0.2-build.3`, of at most 64 bytes |
| `arch` | `x86_64` or `aarch64` |
| `binaries` | Exactly four entries in order, for `picket-edge`, `picket-edge-helper`, `picket-edge-update`, then `suricata` ([packaging/suricata](../packaging/suricata/README.md)) |

Each entry contains `name`, `size` (1 byte through 256 MiB) and `blake3` (64 lowercase hex
digits). Both size and digest refer to the uncompressed, stripped executable. An example
is tracked in the [updater fuzz corpus](../fuzz/update/corpus/manifest/complete.json).

The minisign trusted comment is `picket-edge-manifest <version> <arch>`. The standalone
archive uses the distinct comment `picket-edge <version> <arch>`.

## UniFi guard manifest (`picket-unifi-guard`)

Core can also bundle a signed `picket-unifi-guard` release for automated AP deployment under
`picket-unifi-guard-<version>-aarch64/`, containing the stripped `picket-unifi-guard` binary
(compiled against glibc 2.31 for Debian 11+ UniFi OS APs), `manifest.json`, and
`manifest.json.minisig`.

It uses Format 1 JSON with `format: 1`, `version`, `arch` set to `aarch64`, and a single
`binary` object (`name: "picket-unifi-guard"`, `size`, `blake3`). The minisign trusted comment is
`picket-unifi-guard-manifest <version> aarch64`, keeping guard manifests domain-separated from
edge release manifests even when signed by the same release key.

`scripts/check-packages.sh` runs `picket-release create-guard VERSION aarch64 DIR`, signs
`manifest.json` with minisign, and checks it with
`picket-release verify-guard VERSION aarch64 DIR PUBLIC_KEY...`. `scripts/bundle-edge-releases.sh`
verifies and bundles `picket-unifi-guard-<version>-aarch64/` alongside both edge architectures
under `/usr/share/picket-core/edge/<version>/`. Core serves the verified files over
`/objects/guard-releases/<version>/aarch64/{manifest.json,manifest.json.minisig,picket-unifi-guard}`
and advertises them via `guard_release` in the edge's config manifest.

## Packaging and verification

`scripts/build-release.sh` and `scripts/check-packages.sh` run `picket-release create VERSION ARCH DIR`. The
latter signs the result with minisign, then runs `picket-release verify VERSION ARCH DIR PUBLIC_KEY...`.
A public key is the base64 key line; one of them must have signed. Package CI creates a temporary key for
each architecture's edge in each run.
The private key stays with the signing program. Unsigned builds leave the manifest ready
for a separate signing step.

The verifier reads at most 16 KiB of manifest and 64 KiB of signature plus one byte
each to detect oversized inputs. It verifies the signature before decoding JSON.
It checks the version and architecture against the requested release and local host.
It rejects unknown fields, duplicate fields and any change to the four names or their
order. Only fixed names from the verifier are passed to the caller to open.

## Core packages

`scripts/build-release.sh` builds a whole release in steps, and says what to sign between them. It
never sees the secret key. `scripts/local-release.sh vX.Y.Z` runs these steps for a release tag on one
machine, with a signing key that it makes and keeps there. The step `finish` does the following.

Before checksumming the core package, run the following from the repository root.
The signing key's public line must be trusted by core and both edge builds. Give every key when the two
architectures' releases were signed with different ones.

```sh
scripts/bundle-edge-releases.sh "$version" "$deb" "$releases" "$public_key"...
```

The release directory must contain a signed set for each architecture. Packaging
verifies the copied files and replaces the package only after both pass. The
result installs them under `/usr/share/picket-core/edge/<version>/`. The Docker
image installs this same package. A bare cargo-deb build is an intermediate
artifact. Unsigned development builds can run without offering an update.

Package CI builds and signs each architecture's edge once, on a runner of that
architecture. The core packages of both architectures are built after them and
hold both. E2 checks the release
rows from a real installation on x86_64, including the aarch64 offer. It
disconnects core when the helper restarts, after the transfer and before the
edge restarts, then checks DNS answers that require both block and allow rules.

## Installed permissions

Fresh installs and updates publish the version directory and its four binaries
as `root:picket` with mode `0755`. Only root can change the installation. The edge
runs with group `picket` and the helper unit includes it as a supplementary group.
This group grants access to the admin socket, so the reader of connection names
(`picket-edge-names.service`) runs outside it. That is why others may read the files.

## Live transfer

1. The edge fetches `manifest.json` and `manifest.json.minisig` under
   `/objects/releases/<version>/<arch>/` over its existing mTLS connection.
   It checks the offer digest and signature, then atomically writes
   `releases/pending.json` with the signed strings, digest, version, a fresh
   random 64-bit `transfer_id`, optional request ID and optional `downgrade_from`.
   This wakes the updater. The rollback snapshot records the transfer ID so
   recovery can distinguish the original file from a new automatic attempt
   at the same version. Only an explicit core request has a request ID.
2. The updater checks the request against `bin/current` and verifies the
   manifest independently against its own keys and host architecture. Unless the
   link is `<version>` or `/data/picket/bin/<version>`, as Picket writes it, the
   request fails at `stage`: there would be nothing to go back to.
   `picket-edge-update install` repairs the link. The updater then opens
   `bin/.update.sock` for one edge connection (root and group picket only).
   The edge checks the 32 raw digest bytes sent by the updater.
3. The updater rechecks completed files, removes partial or mismatched ones and
   checks free space for the missing bytes plus 1 MiB for metadata. It requests
   missing files in order by zero-based one-byte index. The edge streams exactly
   the signed number of bytes and echoes the index after checking EOF and BLAKE3.
   The updater limits each stall to 30 seconds and the payload transfer to four
   minutes. It holds the installation lock throughout the bounded transfer.
4. Only the updater writes `bin/.incoming/`. It verifies the files on disk before
   enabling execution and syncs them and their directory. It sends `0xff` to
   request the serving edge's offline policy fingerprint. The edge holds its
   activation lock while checking the startup order in `state.json` and the
   bundle and verdict-set targets in `active.json`. A working fallback head
   must still be available. A bundle already absent can stay absent. If the
   saved selection has changed or a working filter exists only in memory, the
   edge closes the socket and keeps serving. The updater leaves completed files
   in staging for a retry.
5. The edge sends 32 bytes of BLAKE3 over the JSON tuple of config hash,
   sorted bundle names with full head IDs and cold-part presence, and sorted
   verdict set names with full head IDs. All zeros indicate an edge with no
   active or stored policy. The edge follows the digest with an eight-byte
   little-endian mask of bound listeners (plain DNS, DoT and DoH). Bit zero names the first in
   the stored config. If the listener status still describes a different config,
   the edge defers the handoff. The updater publishes the version directory by
   rename and saves the fingerprint, listener mask, version and run ID in
   `bin/.update-handoff.json`. The source holds activation steady until
   restart or socket closure.
6. The updater runs the unit generator and saves the old units and link.
   Only then does it send a second `0xff` to acknowledge durable handoff.
   If the snapshot or acknowledgement fails, the updater leaves the running
   installation alone and the edge retries with backoff. On success the updater
   switches `bin/current` atomically and restarts the helper and edge. A pending retry
   after interruption restores the old units and link if needed and rechecks
   all local files. The source may have changed policy since the socket closed.
   Each attempt needs a fresh run ID and a live handoff, even if all files are
   already present. A missing sender causes a retryable staging failure.

## Offline startup during a switch

While the rollback snapshot exists, the target clears any earlier readiness
report on each start and loads its stored config and filters before binding DNS.
A shared `rich.json` can be read from another recorded bundle after verifying
its digest, regardless of load order. With a stored policy the target waits for the first SSD
check within the updater's readiness window. The bundle follower cannot
supply missing files during this check. The target must reproduce the
fingerprint using the objects it actually loaded. A mismatch leaves DNS
closed and the updater rolls back locally. Ordinary starts retain the
existing degraded startup rules.

The candidate must bind every listener that was bound at handoff. A listener
that was already unavailable may remain down or recover. If none were bound,
the candidate
needs a bound admin socket to confirm the update. A recovered DNS port can
serve the verified policy while the admin socket retries. The admin task
accepts commands during the offline policy load and the readiness write.
All candidates must reproduce the policy and have no known helper
incompatibility before writing the version and run ID to `data_dir/.update-ready.json`.
The updater requires this run's report within 120 seconds. It checks that
systemd reports the service active, then reads the report again. This excludes
a dead process's report during the restart delay.

Until the updater records success, the candidate holds state changes in memory
and defers config updates, bundle record replacement and garbage collection.
A failed start leaves the prior policy and files available for rollback, without
copying the bundle store. If the updater cannot switch back to the previous
release or restart either required service (helper or edge), it keeps
`pending.json` and exits unsuccessfully. Masked services are skipped.
Systemd retries recovery from the snapshot without replacing the rollback
result, and the path unit sees the request again after a reboot.
If recovery keeps failing, an operator must repair the
local installation. `install` deletes the snapshot and restarts the helper and the
edge, which ends the trial. A running trial can still serve its verified offline policy
but cannot change that policy until confirmed. Success retains the previous
version in place for a later verified downgrade, and deletes every other folder in
`bin` that is named as a version, a copy such as `1.0.2-old` too. Both releases must support
offline trials.

See [decision 0030](decisions/0030-release-mismatch-and-staging-failures.md)
for failure handling and request retirement.

## The guard on the gateway itself

An edge that runs and has passed its trial keeps the gateway's own `picket-unifi-guard` at its release
([decision 0360](decisions/0360-the-gateways-own-guard-updates-itself.md)):

1. If the installed guard reports an older version and Core offers the guard of the edge's own release, the edge
   downloads it as for an access point, to `ap-guards/bin/<manifest digest>/`. It then writes
   `releases/guard.json`, in the form of `pending.json` with `version`, `blake3`, `manifest` and `minisig`.
   It asks for the first time about ten minutes after its start, then less and less often.
2. `picket-edge-update.path` starts the updater. It checks that updates are enabled, that the version is its
   own, the signature and the digests, and that the installed guard is older. It copies the guard into `bin/`,
   runs `update --no-wait` of that copy, and deletes the copy and the request, whatever comes of it.
3. The guard does the rest and writes the result to `/data/picket-unifi-guard/guard-update.json`: `version`, `state`
   (`trial`, `ok`, `interrupted` or `failed`) and `reason`. The edge doesn't ask again for a version that
   `failed`, or that somebody has replaced by an older one since. If the guard stays older for an hour, or its update failed, the condition
   `external_health_failed` with the key `picket-unifi-guard-update` says why.

## Changing the format

The installed updater must understand the target's manifest. To change the format or
add a required file, first ship a reader that understands the change while still publishing
the existing format. Switch the writer once every updater at or above the configured
floor can install the new set. `packages.yml` tests direct upgrades from those releases (stage E3).

The guard that is already on a gateway judges the new one, and runs it. These stay as they are, for every guard
at or above the floor:

- the commands `--version`, `apply`, `apply --dry-run`, `install --dir <dir>`, the same with `--no-enable`, and
  `update --from <file> --no-wait`, with an exit code that tells whether they worked;
- the names of the guard's units, of `guard-update/` and of `guard-update.json` with its fields;
- the guard's unit is ordered before UniFi's `udapi-server.service`;
- the names of the chains. A guard that renames one must take the old one out itself, after its own is loaded.

`guard-update/trial.json` belongs to the judge alone and may change, but for one value: while its `phase` is
`untested`, the `check` of the guard on trial starts `picket-unifi-guard-update.service` once it passes with a result
of its self-test, or finds a leak.
