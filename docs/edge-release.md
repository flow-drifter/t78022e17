# Signed edge release manifest

A signed manifest binds the three stripped executables together. A release directory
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
| `version` | Three decimal components that fit in unsigned 64-bit integers, separated by dots, at most 64 bytes in total |
| `arch` | `x86_64` or `aarch64` |
| `binaries` | Exactly three entries in order, for `picket-edge`, `picket-edge-helper`, then `picket-edge-update` |

Each entry contains `name`, `size` (1 byte through 256 MiB) and `blake3` (64 lowercase hex
digits). Both size and digest refer to the uncompressed, stripped executable. An example
is tracked in the [updater fuzz corpus](../fuzz/update/corpus/manifest/complete.json).

The minisign trusted comment is `picket-edge-manifest <version> <arch>`. The standalone
archive uses the distinct comment `picket-edge <version> <arch>`.

## Packaging and verification

`scripts/check-packages.sh` runs `picket-release create VERSION ARCH DIR`, signs the
result with minisign, then runs `picket-release verify VERSION ARCH DIR PUBLIC_KEY`.
The public key is the base64 key line. Package CI creates a temporary key for each run.
The private key stays with the signing program. Unsigned builds leave the manifest ready
for a separate signing step.

The verifier reads at most 16 KiB of manifest and 64 KiB of signature plus one byte
each to detect oversized inputs. It verifies the signature before decoding JSON.
It checks the version and architecture against the requested release and local host.
It rejects unknown fields, duplicate fields and any change to the three names or their
order. Only fixed names from the verifier are passed to the caller to open.

## Core packages

Before checksumming the core package, run the following from the repository root.
The signing key's public line must be trusted by core and both edge builds.

```sh
scripts/bundle-edge-releases.sh "$version" "$deb" "$releases" "$public_key"
```

The release directory must contain a signed set for each architecture. Packaging
verifies the copied files and replaces the package only after both pass. The
result installs them under `/usr/share/picket-core/edge/<version>/`. The Docker
image installs this same package. A bare cargo-deb build is an intermediate
artifact. Unsigned development builds can run without offering an update.

Package CI cross-compiles the second architecture on each native runner using
the corresponding Rust target, GNU cross compiler, libc headers and binutils.
Each runner uses one temporary key for all its artifacts. E2 checks the release
rows from a real installation on x86_64, including the aarch64 offer.

## Installed permissions

Fresh installs and updates publish the version directory and its three binaries
as `root:picket` with mode `0750`. Only root can change the installation. The edge
runs with group `picket` and the helper unit includes it as a supplementary group.
Run the installed CLI as root or an existing member of `picket`. This group also
grants access to the admin socket.

## Live transfer

1. The edge fetches `manifest.json` and `manifest.json.minisig` under
   `/objects/releases/<version>/<arch>/` over its existing mTLS connection.
   It checks the offer digest and signature, then atomically writes
   `releases/pending.json` with the signed strings, digest, version, optional
   request ID and optional `downgrade_from`. This wakes the updater.
2. The updater checks the request against `bin/current` and verifies the
   manifest independently against its own keys and host architecture. It opens
   `bin/.update.sock` for one edge connection (root and group picket only).
   The edge checks the 32 raw digest bytes sent by the updater.
3. The updater rechecks completed files, removes partial or mismatched ones and
   checks free space for the missing bytes plus 1 MiB for metadata. It requests
   missing files in order by zero-based one-byte index. The edge streams exactly
   the signed number of bytes and echoes the index after checking EOF and BLAKE3.
   The updater limits each stall to 30 seconds and the payload transfer to four
   minutes. It holds the installation lock throughout the bounded transfer.
4. Only the updater writes `bin/.incoming/`. It checks every file on disk before
   enabling execution, syncs files and directories, and publishes the complete
   directory by rename. Byte `0xff` acknowledges durable handoff. The updater
   can now run the new unit generator, save the old units and link, atomically
   switch `bin/current` and restart. Success retains the prior version in place.
   A later requested downgrade can reuse those files after verification.
5. When restarting an interrupted update, the updater restores the previous
   units and link if needed. For a pending retry it renames a directory created
   by the interrupted switch back to private staging, leaving retained versions
   in place. It rechecks the pending manifest and every local file.
   If all files match, a 30-second wait for the sender can expire without
   preventing activation. An incomplete release still requires a sender.

See [decision 0030](decisions/0030-release-mismatch-and-staging-failures.md)
for failure handling and request retirement.

## After v1

The installed updater must understand the target's manifest. To change the format or
add a required file, first ship a reader that understands the change while still publishing
the existing format. Switch the writer once every updater at or above the configured
floor can install the new set. Test direct upgrades from those published releases (#681).
