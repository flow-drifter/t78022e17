# Signed edge release manifest

Signed packages bind the three stripped executables together. A release directory
`picket-edge-<version>-<arch>/` contains those files, `manifest.json` and
`manifest.json.minisig`. The standalone installer archive and its signature sit beside
the directory. Live edge updates still use the archive until the delivery change in #683.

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

The installer must retain exclusive write access to the incoming directory. It must
check all three files through EOF before running any of them, including the updater's
unit generator. A transfer failure can be retried without accepting the incomplete set.

## After v1

The installed updater must understand the target's manifest. To change the format or
add a required file, first ship a reader that understands the change while still publishing
the existing format. Switch the writer once every updater at or above the configured
floor can install the new set. Test direct upgrades from those published releases (#681).
