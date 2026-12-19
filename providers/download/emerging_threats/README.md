# `emerging_threats` download provider

Downloads Proofpoint's [Emerging Threats Open](https://rules.emergingthreats.net/OPEN_download_instructions.html)
Suricata ruleset archive (`open/suricata-<version>/emerging.rules.tar.gz`) using the shared archive
reader in `picket-provider-sdk`.

- **Config:** `{suricata_version: "8.0.7", base_url?, archive_limits?}`.
  - `suricata_version` defaults to `"8.0.7"` (matching Picket's minimum supported Suricata version).
  - `base_url` defaults to `"https://rules.emergingthreats.net"`.
- **Files:** lists every regular file inside `emerging.rules.tar.gz` (e.g. `rules/emerging-malware.rules`,
  `rules/compromised-ips.txt`). Allowed feed formats are `suricata` (default) and `plain`.
- **Check:**
  1. Sends a conditional GET (`If-None-Match` / `If-Modified-Since`) to
     `<base>/open/suricata-<version>/version.txt`. When all selected feeds are already confirmed
     and the version is unchanged (`304`, or `200` with the same version string), the check stops
     without touching the rules archive. If a custom mirror has no `version.txt` (`404`/`410`),
     the check falls back to conditional GET on `emerging.rules.tar.gz`.
  2. When the version changes or a newly selected feed needs content, downloads
     `<base>/open/suricata-<version>/emerging.rules.tar.gz`, verifies its MD5 against
     `emerging.rules.tar.gz.md5`, extracts selected members under `archive_limits`, and compares
     each member's SHA-256 against its previous run.
- **Rate limiting:** honours valid future `Retry-After` headers on `429` / `503` and applies
  Emerging Threats' documented 30-minute cooldown when `429` arrives without a valid future
  `Retry-After`, sharing the origin pause scope (`http:<origin>`).

Run `cargo nextest run --locked -p picket-download-emerging-threats`.
