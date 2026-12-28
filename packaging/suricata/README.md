# Suricata for the reader on the gateway

`picket-edge-helper read-names` runs Suricata on the gateway to read the names in the first packets of
each connection ([0330](../../docs/decisions/0330-names-seen-by-a-sensor.md)). It is a separate program,
built here and shipped as a file of the edge's signed release. The helper only starts it and reads
what it prints.

| File | What it is |
|---|---|
| `sources.txt` | Suricata and the libraries built into it, with checksums |
| `gateway.patch` | Picket's changes to Suricata |
| `suricata.yaml`, `names.rules` | How it runs. The helper has both built in |

`scripts/build-suricata.sh` builds one static program for each architecture, with zig's C compiler and
musl. Nothing on the gateway is used or replaced, UniFi's own Suricata included.

## The changes

- It locks its memory, so that nothing it reads can reach a swap device. UniFi OS has swap on the SSD
  of some models.
- It doesn't make itself the kernel's default netfilter logger. Receiving copied packets doesn't
  need that, and it would have to be put back after each start and stop.
- A SYN with another sequence number begins a new connection even if Suricata hasn't seen the last one
  on the same ports end. Only the first packets of a connection are copied, so it never does.

## An update

Suricata's releases mostly fix vulnerabilities, and the details are published about two weeks later.
The daily dependency check (`.github/workflows/dependency-health.yml`) reports a new release the day after.

1. Put the new version and checksum into `sources.txt`. Check the archive's signature: the OISF key's
   fingerprint is in that file.
2. Run `scripts/build-suricata.sh x86_64 DIR`. If the patch doesn't apply, look at what changed there.
3. Read the release notes for changed defaults and new protocols: a protocol that `suricata.yaml` doesn't
   name is switched on. The helper needs the counters `decoder.pkts`,
   `flow.mgr.full_hash_pass` and `flow.mgr.flows_checked`.
4. The packages workflow builds both architectures and checks on each that the installed reader reports a
   name (`scripts/package-names-reader.py`).

A new Suricata reaches gateways as an edge update.

## Licence

Suricata is under the GNU General Public License, version 2 only. Whoever gets the program must get its
licence and can get its complete source:

- `suricata-licenses.txt` has the licences of Suricata and all that is built into it. It is in the edge's
  installation archive and in Core's package (`/usr/share/picket-core/`).
- `scripts/build-suricata.sh source DIR` packs the source: all archives, the patch and the build script.
  **Publish it wherever the packages are published.** The packages workflow keeps it as the artifact
  `suricata-source`.

Picket's own programs share no code with it.
