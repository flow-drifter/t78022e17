# Picket

> **The live web console is in active rollout.** Core embeds the console and serves its data. See the [live parity audit](ui/console/LIVE-PARITY.md) for the original findings and follow-up work. The [offline demo](ui/README.md) uses simulated data.

A self-hosted DNS filtering system. **picket-edge** is a *network edge*: it provides DNS
filtering for the devices on a network. It does not have to route their traffic, and its optional
destination firewall does not have to be on. Today it runs on the UniFi Cloud Gateway Fiber, with
**picket-edge-helper** and **picket-edge-update** beside it. **picket-core** is the management
app that configures the edges, and **picket-browser-extension** is the browser companion.

"Edge" is the general name for a managed enforcement node; "network" says what this kind of edge
protects (see `docs/decisions/0002-product-terminology.md`).

## Bundle updates

Core publishes format 6 bundle heads. Each head identifies the shard bases, delta chains and
segments the edge needs, with resident (`ram`) and build (`scratch`) costs. Block and
lookup-scope heads also name the allow-only `overrides` file used to protect exceptions during
a partial update. Core can reuse a previous head with the current format, matching hash seed
and usable build state, carrying unchanged parts forward and updating the affected shards.
See [edge activation](docs/edge-activation.md) for staged updates, recovery and status.

## Layout

| Path | What |
|---|---|
| `crates/picket-wire` | DNS on hickory-proto: query checks, answer scrub and facts, cache-hit serving, reply and query writers |
| `crates/picket-rules` | Normalisation, format parsers, rule classifier, AdGuard semantics |
| `crates/picket-bundle` | Bundle format writer (core) and reader/matcher (edge) |
| `crates/picket-provider-sdk` | The module contract: download and lookup module traits, their contexts, helpers and `testkit` |
| `crates/picket-download` | Download modules' HTTP transport and registry |
| `crates/picket-lookup` | Lookup module registry, `LookupClient`, self-tests, cron |
| `providers/download/<id>`, `providers/lookup/<id>` | The built-in modules, one crate each, depending on the SDK (`dns` also on `picket-wire`) |
| `crates/picket-api` | Serde types for every interface |
| `crates/picket-release` | [Signed edge release manifest](docs/edge-release.md), packaging tool and file verifier |
| `crates/picket-unifi` | The UniFi controller's API: client, endpoints, device icons and the tests' fake controller; no other `picket-*` crate (edge, UniFi guard) |
| `crates/picket-schedule` | The `dynamic` feed scheduler's learner and its backtests (core re-exports them) |
| `crates/picket-version` | The versions a build can have and their order |
| `apps/picket-edge` | The edge service and CLI |
| `apps/picket-edge-helper` | The ipset/iptables helper |
| `apps/picket-edge-update` | The root installer and updater |
| `apps/picket-core` | The management app (embeds `ui/dist`) |
| `ui/` | React + Vite web UI |
| `browser-extension/` | Browser extension (Brave, Firefox) |
| `packaging/` | Packaging inputs: systemd units, Debian maintainer scripts, firmware minimums, Docker file |
| `fixtures/` | Recorded feeds, upstream answers, golden bundles |
| `build-support/` | Code the build scripts share (firmware minimums, release public keys) |

## Commands on Core's host

Only Core's own user can read its data directory, so run its commands as that user. Most need Core to be
stopped. With the Debian package, for example to set a new administrator password:

```sh
sudo -u picket-core picket-core passwd --data-dir /var/lib/picket-core
```

In a container, with the data folder and the version of your Core:

```sh
docker run --rm -it --network host -v <data-dir>:/var/lib/picket-core picket-core:<version> \
    passwd --data-dir /var/lib/picket-core
```

For another command below, put its name and options in place of `passwd`, and keep `--data-dir`. For example,
with Core stopped, this writes a backup with the date and time in its name:

```sh
sudo -u picket-core picket-core backup --data-dir /var/lib/picket-core \
    --output /var/lib/picket-core/backup-$(date +%Y%m%d-%H%M%S).tar.zst
# in a container:
docker run --rm --network host -v <data-dir>:/var/lib/picket-core picket-core:<version> \
    backup --data-dir /var/lib/picket-core --output /var/lib/picket-core/backup-$(date +%Y%m%d-%H%M%S).tar.zst
```

## Plugins

A plugin is a module that Picket doesn't have, for feeds or for lookups: a program that you or somebody else wrote
([how](crates/picket-provider-sdk/README.md#a-module-as-a-plugin)). It can do everything that Picket can, so upload only what
you trust. Upload the file in the console under Plugins.

**Everybody who is signed in to the console can upload one.** Picket doesn't ask for the password again and raises no alert.
Core's log and its journal of changes (`GET /api/ui/v1/config-changes`) say what was installed and removed. A backup doesn't
hold the programs: after a restore, upload them again.

A plugin can be switched off and on again without removing it. While it is off, its file and the settings of its providers stay.
Picket's own module of that name runs instead, or the providers wait: lists keep their last version and go on blocking.

A plugin can also take the place of a download module that Picket has itself, such as `github`, to repair it before the next
release. An update of Picket to a version as high as the plugin's goes back to Picket's own module and says so.

## Reaching core through NAT or a port forward (containers, WSL)

Core's `Host` allowlist accepts its names (`web.names`, or `picket.home.arpa` while none is set:
`picket.` and the first LAN CA zone) and the addresses of core's own interfaces. When
clients reach core at an address that belongs to another machine — a container port published on
the host's `192.168.1.50`, or a Windows port forward to core inside WSL — declare that address in
`web.addresses`, or core answers `403 forbidden: unknown Host`. A fresh instance can declare it
at init, before the UI is reachable:

```sh
picket-core init --data-dir /path/to/data --web-addresses 192.168.1.50,fd00::50
# in the container (packaging/docker/Dockerfile):
docker run --rm -v <dir>:/var/lib/picket-core picket-core:<version> \
    init --data-dir /var/lib/picket-core --web-addresses 192.168.1.50
```

The Debian package has already run `init`: use `reset-listeners` below instead.

On an existing instance, set it under Administration → HTTPS and DNS. If the console can't be reached,
stop core and run this ("Commands on Core's host" has the form for a container). It also resets the
listeners (see "Isolating Core services"):

```sh
sudo -u picket-core picket-core reset-listeners --data-dir /var/lib/picket-core --web-addresses 192.168.1.50
```

Forward the host port to core's
`web.port` (8443 by default); the external port may differ. Entries are exact IPv4 or IPv6
literals: no names, brackets, ports or CIDR prefixes, and no unspecified, multicast or broadcast
addresses. `::ffff:192.168.1.50` and `192.168.1.50` are the same entry. Unknown DNS names stay
refused even when they resolve to a declared address. Set service bind addresses separately. Restrict inbound connections with
the network or host firewall.

Edges answer core's names with the addresses in `web.addresses`, or with core's own private
addresses when none is set. In a container those are the container's, so declare the host's.

With managed TLS (the default), the certificate covers core's names and no addresses: the LAN CA
can't sign any. Fetch the root from the downloads port (`/lanca/ca.pem` or `/lanca/ca.crt`, port
8444 by default, or the plain-HTTP downloads port if enabled), or copy `<data-dir>/lanca/ca.crt`
from core's host over SSH. Before installing the root on any client, verify its DER SHA-256
fingerprint through a trusted channel to the running core — on core's host with
`sudo openssl x509 -in /var/lib/picket-core/lanca/ca.crt -outform DER | sha256sum`, or under
Manage → LAN CA in the live console from a browser that already trusts core's certificate (never
after clicking through an unverified TLS warning, and never from the offline demo). Compare that
digest against the downloaded file (`sha256sum picket-lan-ca.crt` for DER, or
`openssl x509 -in picket-lan-ca.pem -outform DER | sha256sum` for PEM), then install the root
and open `https://picket.home.arpa:8443/`. A client that doesn't use an edge for DNS needs a DNS
record for that name. Opening core by address still works, with a certificate warning;
verified HTTPS by address needs `web.tls = file` with a certificate that covers it. Core reads
those files again every minute, so a renewed certificate needs no restart; until both files belong
together it keeps serving the one before.

For downloads behind a reverse proxy, set `downloads.public_url` to the public HTTPS origin
through the settings API. This changes advertised links only. Configure the proxy to send a
`Host` header (or HTTP/2 `:authority`) naming a host Core accepts, such as one of its web names.
Preserving an unrecognized public hostname causes Core to return HTTP 403.

## Isolating Core services

Place Core on a dedicated VLAN and allow only the required traffic to each port.
Use the network firewall for routed traffic. Peers on the same VLAN can reach
Core directly without crossing that firewall. Isolate them or apply host firewall
rules, including for IPv6. Check every published port if using a container.

| Audience | Permit access to |
| --- | --- |
| Administrators (8443) | UI, authenticated UI API and status-only health check |
| Download clients (8444) | Lists, LAN CA root and browser extension builds |
| Bootstrap clients, if enabled | Plain HTTP lists and LAN CA root only |
| Monitoring collectors (9464, disabled by default) | Metrics only |
| Picket edges (7443) | Mutually authenticated edge API |

These are the default ports. Set bind addresses and ports in Administration → Core ports and binds (and metrics under Settings → Metrics endpoint),
then restart Core. Give each service a distinct port and update client URLs
when changing a port. With a certificate from files, check that it covers the
host in the generated download or metrics URL. In a container with host
networking, a port below 1024 needs a host setting first, or Core doesn't start
(`packaging/docker/Dockerfile`).

Core also needs outbound DoT (TCP 853 by default) and DoH (TCP 443 by default) to the members of
the upstream groups it queries directly, such as its resolver (unless it is `system`), DNSSEC
validation, the cross-check and lookup providers. Behind a UniFi gateway running a Picket edge, the
edge blocks that traffic as soon as it connects to the controller. Create Core's `ALLOW` rule in
UniFi first (`docs/unifi-controller.md`, "First connection"); `docs/unifi-dns-redirection.md`,
"Administrator DoH/DoT bypass rules", lists the groups and ports exactly.

For local recovery, check the host firewall before broadening the bind
addresses. Stop Core and run
`sudo -u picket-core picket-core reset-listeners --data-dir /var/lib/picket-core`
("Commands on Core's host" has the form for a container).
It restores managed TLS, disables metrics and plain HTTP downloads, and
binds administration, downloads and the edge API on all addresses. The
edge API keeps its port. If it already uses 8443 or 8444, the conflicting
service moves to 8445. It also clears `web.names` and `web.addresses`: pass
`--web-addresses` if clients reach Core at another machine's address. Check
the printed ports before restarting Core.
Sign in locally and restore any narrower bind addresses.

`picket-core recover` warns when the backup names a listener address or a TLS
file that this host doesn't have. Core can't start with that backup. Run
`reset-listeners` after `recover` and before starting Core: it then resets the
listeners in the accepted backup.

Downloads and metrics require no administration session. Keep metrics disabled
unless a collector needs them. Verify the LAN CA fingerprint over a trusted
channel before installing a root obtained through plain HTTP.

See [Connecting UniFi Network](docs/unifi-controller.md) for setup and
[Network assignments and device evidence](docs/decisions/0260-network-assignments.md)
for DNS selection and the effect of UniFi firewall exceptions. Before changing
a block, check [how to edit UniFi rules on an Enforce network](docs/unifi-firewall-changes.md).

## Signing in to the administration API

Core has one account, `admin`. `picket-core init` prints its first password and leaves it in
`<data-dir>/initial-password` until the password is first changed.
Lost it? Stop core and run `sudo -u picket-core picket-core passwd --data-dir /var/lib/picket-core`; with
`--generate` it makes a password for you. "Commands on Core's host" has the form for a container.

The API authenticates with a session cookie that the page's scripts can't read: `__Host-picket-session`
over HTTPS, or `picket-session` with `web.tls = off` (marked `Secure` when the page itself is
HTTPS, behind a proxy that ends TLS). A session ends:

- `web.session_idle` (1 h by default) after the last request from any open tab. A tab that keeps
  reading keeps its session: there is no separate inactivity timer;
- `web.session_lifetime` (12 h by default) after signing in, however active;
- at sign-out, at a password change (every browser but the one that made it), and when core
  restarts (sessions live only in memory). The offline `passwd` needs core stopped, so its new
  password applies when core starts.

Browsers share cookies across ports on a host. Give Core a dedicated hostname in
`web.names`. Scripts sign in with
`POST /api/ui/v1/session` and send the cookie with `X-Picket-UI: 1`. The design is in
[0009](docs/decisions/0009-local-sessions.md).

## Feeding a Suricata sensor

Core serves the rules of its Suricata feeds as their publishers wrote them, for `suricata-update`:
see [Giving a Suricata sensor Picket's rules](docs/suricata-sensor.md).
The gateway can also alert when a device reaches a blocked name by its address: see
[Alerts for blocked names reached by address](docs/connection-names.md).

## Uploading a feed file from a script

A manual feed's file and a file import are sent as they are, with no JSON around them:
`Content-Type: text/plain` or `application/octet-stream`. The file must be UTF-8; a leading BOM
is dropped. It must fit `feeds.max_download_mib`, as sent and decompressed, and it may be
gzip-compressed (`Content-Encoding: gzip`). A feed export (`<id>.json`) is imported as
`application/json`. Use `--data-binary`: curl's `-d` drops line breaks.

```sh
B=https://picket.home.arpa:8443/api/ui/v1
# sign-in.json: {"user": "admin", "password": "…"}; the jar keeps the session cookie
curl -c jar -H 'X-Picket-UI: 1' -H 'Content-Type: application/json' --data-binary @sign-in.json "$B/session"
# replace a manual feed's file: base_version is the version GET $B/feeds/<id>/file gives
# (leave it out only for the feed's first file)
curl -b jar -X PUT -H 'X-Picket-UI: 1' -H 'Content-Type: text/plain' \
    --data-binary @list.txt "$B/feeds/<id>/file?base_version=<version>"
# import a file into a new manual feed
curl -b jar -H 'X-Picket-UI: 1' -H 'Content-Type: application/octet-stream' \
    --data-binary @list.txt "$B/feeds/import?id=<new id>&format=adblock"
```

Another media type is `415`. The design is in [0010](docs/decisions/0010-raw-file-uploads.md).

While core rebuilds a large bundle, a rule you add to a manual list in that bundle waits for the
rebuild to end, but a rule in a manual list of up to 16 MiB that has a bundle of its own doesn't.

## Enrolling an edge

An edge and core pin each other's keys (mutual TLS, no CA). A fingerprint on a screen proves only
which key answered there, not whose it is. Compare it with one read over a console or connection
you already trust:

- **Core's key**, as the edge pins it: on core's host,
  `sudo -u picket-core picket-core identity --data-dir /var/lib/picket-core` prints it offline (see "Commands
  on Core's host" for a container); `picket-core init` printed it too. On the gateway, interactive
  `/data/picket/bin/current/picket-edge setup --core https://<core IP>:7443` shows the key that answered
  at that address and asks before pinning it: accept it only if it matches. It doesn't ask when that key
  is the pinned one, as after Core's address changed.
- **Unattended provisioning**:
  `/data/picket/bin/current/picket-edge setup --core <url> --core-key SHA256:…` pins the fingerprint you
  pass without connecting first. The edge then refuses any core that presents another key.
- **`setup --yes`** pins whatever key answers at `--core` without asking. That trusts the network
  path at that moment: anyone who can answer at that address becomes the edge's core. Use it only
  on a path you already trust, and prefer `--core-key`.
- **`setup --ssd-dir`** sets the edge's SSD directory, or turns the SSD off. On UniFi the edge finds
  the gateway's drive without it ([docs/edge-storage.md](docs/edge-storage.md)).
- **The edge's key**, as core pins it: `/data/picket/bin/current/picket-edge key` on the edge (its own
  console or SSH session) prints it, and `setup` prints it at the end. Register it through
  `POST /api/ui/v1/edges`. A waiting entry's name and address are what the connecting device claims, so approve by fingerprint, never by name.

[Moving Core, or linking an edge to another Core](docs/moving-core.md) says what to do when Core gets
another address or machine, and how to change to another Core. Linking a gateway to another Core stops
its DNS filtering, and may stop DNS, until that Core has its UniFi controller and profiles.

## Secrets

Provider settings name a secret as `${secret:name}` and never hold its value. Use the authenticated API to set values. A value can be
replaced but never read back.

- **Storage.** Core stores values in `core.db`, encrypted under its `secrets.key`. Other sources
  can be added next to core's own store, and a source may be read-only.
- **Delivery.** Each edge gets only the values its own lookup providers need. Core seals them to
  the edge's own key (`identity/secrets.key`, made at first start).
- **Rotation.** The Secrets page shows a new value as in use on an edge only once that edge
  reports using it.
- **Another service.** Store its key as a new secret and choose that one: a value goes to whatever
  address its provider or proxy has at the time, so under the old name the old service can receive
  the new key, or the new service the old one. When a lookup provider or proxy moves to another
  address with a secret, Core saves that and says so in a warning.
- **The edge's key.** `/data/picket/bin/current/picket-edge secrets-key rotate`, run as root on the gateway,
  makes a new key, and is also the way out of an unreadable one. If the key is lost, the edge makes a new one, and core seals the secrets to
  it as soon as the edge reports it.

The sealing protects values in copies: exported or stored configs, backups of an edge without its
`identity/` directory, and support bundles. It does not protect values from a compromised running
edge or core, from anyone who has the matching key, or from a device that passes as an approved
edge. [Decision record 0131](docs/decisions/0131-delivery-channels-and-secrets.md) has the
details.

## Building

Core serves the live console from `ui/dist`. Without an embedded build it serves a placeholder page.
The UI needs Node.js 26.15.0 or later. See [ui/README.md](ui/README.md) for the available commands.

```sh
(cd ui && npm ci && npm run build)  # writes ui/dist; Node.js >= 26.15.0
cargo build --workspace          # toolchain pinned in rust-toolchain.toml
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Build the UI before compiling Core so the binary embeds the current assets.
If you already compiled Core without `ui/dist`, run `touch apps/picket-core/build.rs`
after the UI build and before rebuilding Core, as the embedded UI job does.
Cargo otherwise keeps the placeholder on that first rebuild.

No `unsafe` code: `unsafe_code = "forbid"` applies workspace-wide.

### Release public keys

`packaging/release.pub` is the public key of the builds that `release.yml` signs. A build trusts it only if it is
told to: programs have no key by default. Supply the keys at build time (`scripts/build-release.sh`):

- `PICKET_RELEASE_PUB`: one or more minisign public keys (base64 key lines, comma/whitespace
  separated, or `.pub` file text); in CI, set from the `RELEASE_PUB` Actions variable.
- `PICKET_RELEASE_PUB_FILE`: path to a minisign `.pub` file (absolute or relative to the workspace
  root).
- `PICKET_REQUIRE_RELEASE_KEYS=1`: fail the build if no keys were supplied (use in release jobs).

When unset, binaries compile with no default release keys and fail closed unless keys are provided
at runtime (`release_keys` in `edge.json` on edges).

## Clocks and the LAN CA

[Clocks, initialization and the LAN CA](docs/clocks-and-lan-ca.md) states the clock rule, the two
things `init` creates before the clock is synchronised (the LAN CA's bootstrap root and the
bootstrap web certificate), and the rule for rotating the LAN CA root.

## Running an edge without a UniFi gateway

An edge runs only on a UniFi gateway. For tests, `picket-test-edge` is the same edge on a simulated
UniFi LAN, on any x86_64 or arm64 host: only the kernel's interface and neighbour tables are stood
in for, and there is no firewall helper. It takes every `picket-edge` command, and its clients are
`127.0.0.1` to `127.0.1.255`. A second command serves the UniFi controller core connects it to:

```sh
cargo build -p picket-edge --features testkit --bin picket-test-edge
target/debug/picket-test-edge controller    # prints the URL, API key, certificate pin and network id
target/debug/picket-test-edge run --config edge.json --data-dir edge --runtime-dir run
```

Connect the edge to that controller and assign its network a profile, as on a gateway
([Connecting UniFi Network](docs/unifi-controller.md)). Set `PICKET_CLOCK_SYNCED=1` where the host
can't say that its clock is synchronised. `tools/workload` and `scripts/check-packages.sh` use it.

## Releases and upgrades

Supported releases are those in [`packaging/upgrade.json`](packaging/upgrade.json) from `upgrade_floor` on. Each
updates directly to the next ones and keeps its data. Data of releases below the floor is refused: update them to a
supported release first. Data of development builds isn't supported. Core upgrades `core.db` and `metrics.db` at the
first start of a new release, after a snapshot that it goes back to if the start fails. It refuses a file of any other
schema version (exit 78). A change to a schema, a stored value, a file or a message needs an upgrade step or a reader
for the old form ([`AGENTS.md`](AGENTS.md)).

[Decision 0250](docs/decisions/0250-production-upgrades.md) covers the floor, upgrades and recovery, and how a
release is made.

## CI

`ci` runs its full suite on pushes to `main`, including docs-only pushes. It finishes the active run and
keeps only the newest pending push. `packages` and `codeql` run every night.
A new push to a PR cancels that PR's older run.
The **Lint** job runs typos, zizmor and the scripts' tests beside the first builds. On a PR its failure cancels the run.
Weekly runs also select every build.
Manual runs (**Actions → ci → Run workflow**) run what the branch's changes reach, as a PR does. They can also
pick every job or a single group such as `rust`,
`edge`, `deny`, `fuzz`, `workload`, `ui`, `browser-extension` or `container`.
CodeQL also runs on demand (**Actions → codeql → Run workflow**).

Draft PRs run spelling, shell and workflow lint. Changes to the main Rust workspace also get a
formatting check, and dependency changes get a vulnerability review. Marking a PR ready for
review starts the full set of checks selected by its diff, including affected package tests.

| Job | Selection when filtering by path | What |
|---|---|---|
| Rust (x86_64) | Rust sources, manifests, fixtures, toolchain | rustfmt (including the generated lookup modules), Clippy, and rustdoc with broken-link checks. The schedule tests, doctests and downstream provider checks are jobs of their own, for the crates that need them. |
| Rust tests (x86_64) | `picket-core` or a crate it is built from (`scripts/ci-rust-scope.py` reads the manifests) | Eight cargo-nextest shards share one build of the non-edge tests. |
| Rust tests (x86_64, affected) | the edge, or a crate that core doesn't use | The tests of that crate and its users, and core's tests that run a real edge (those that name `picket_edge` or `common::real_edge`). |
| Edge tests (arm64) | the edge apps or the crates they link | Three native `ubuntu-24.04-arm` shards share one build of the edge packages that `scripts/ci-rust-tests.sh` lists. The first shard also runs the waterfall allocation measurement and uses `scripts/helper-kernel-tests.sh` to verify real-kernel completion under both legacy and nft iptables. |
| Edge aarch64 cross-build | same | `scripts/check-edge-aarch64.sh` (zig, glibc floor 2.41); on PRs, a warning (never a failure) when an edge binary grows more than 2 % against `main` |
| Go oracle parity (arm64) | oracle inputs or `crates/picket-rules/PARITY.md` change | runs the `picket-rules` parity baseline test. The full edge suite covers it when both are selected |
| cargo deny | manifests, `Cargo.lock`, `deny.toml`, `apps/picket-edge-update/deny.toml` | advisories, licences, bans, sources; the updater dependency allowlist (`scripts/check-updater-deps.sh`: cargo-deny's bans check scoped to picket-edge-update) |
| Fuzz workspaces | `fuzz/`, or code a fuzz workspace builds (`crates/`, `apps/`, the root manifest) | Each affected workspace gets an instrumented build. Every target replays its committed and nightly corpora and runs 5,000 mutations from seed 1. A PR that reaches `fuzz/core` only through the code it builds just compiles it. PRs and warm main runs check core, edge and the other workspaces in parallel. Each runner exercising targets must find the canary’s planted crash. Summaries list every target run and unaffected workspace, and a lockfile comparison warns about version differences ([0011](docs/decisions/0011-fuzz-execution.md)). |
| Workload harness | `tools/workload/` (except `results/`), root Rust toolchain/lint settings, or inputs to the core API smoke test | runs rustfmt, Clippy, unit tests and the release build for harness changes, and builds the workload test executable when smoke-test inputs change |
| Workload Core API smoke | core web/feeds/CLI sources, `tools/workload/src/api.rs`, manifests/lockfiles, `scripts/check-workload-smoke.sh`, or toolchain settings | runs `scripts/check-workload-smoke.sh` (live HTTP smoke test) against the compiled `picket-core` binary and workload test executable |
| UI | `ui/` | lint, typecheck, build, tests |
| Browser extension | `browser-extension/` | build, lint, tests, reproducible packages, Chromium and Firefox tests in the Playwright image |
| Core container smoke test | Docker packaging or its smoke script | installs a small probe package in the image and checks the runtime user, default arguments, writable data directory and exit codes, and that no Debian package has a known vulnerability with a fix available (`scripts/check-image.sh`) |
| Review dependency changes | PRs changing manifests, lockfiles or workflows | rejects new high/critical vulnerabilities, and any OSV advisory or malware report for a lockfile the PR changes (`scripts/check-osv.sh`) |
| CodeQL (rust, javascript-typescript, python) | `codeql` every night, or manually on `main` | `security-and-quality` for application code outside `fuzz/` (`.github/codeql/codeql-config.yml`) |
| CodeQL (rust, fuzz workspaces) | `codeql` every night, or manually on `main` | `security-and-quality` for the harness code in `fuzz/`, under its own category (`.github/codeql/codeql-fuzz-config.yml`) |
| CI | always | the one check to require: fails if change selection failed or a picked job didn't pass |

In Picket CI, `ubuntu-latest` uses hybrid runners and
`ubuntu-26.04` uses cloud runners only. Draft PR change selection, the `CI` gate, dependency review
and the SonarQube sync use `ubuntu-slim` (1 CPU, 15-minute job cap, no Rust toolchain).
Ready-PR change selection uses `ubuntu-26.04`, and native edge tests use `ubuntu-24.04-arm`. The cross-build stays alongside the
arm64 tests so the edge checks still work where only x86_64 runners exist.

To run the Rust checks locally:

```sh
cargo clippy --profile ci --workspace --all-targets --locked -- -D warnings
RUSTDOCFLAGS="-D warnings -A rustdoc::private_intra_doc_links" cargo doc --profile ci --workspace --no-deps --locked
cargo nextest run --profile ci --cargo-profile ci --workspace --locked
cargo test --profile ci --workspace --doc --locked
```

`picket-core`'s integration tests build as one test binary, in a folder per feature
(`tests/feeds/`, `tests/logs/`, ...: `tests/main.rs` declares the folders, each `mod.rs` its files);
nextest runs each test in its own process and kills one still running after 5 minutes
(`.config/nextest.toml`). The `ci` profile optimises the rules, bundle and wire crates, and
`picket-schedule` is built at opt-level 3 in every dev build (its backtests are CPU-bound);
application crates keep dev settings, and debug assertions and overflow checks stay on.
`Swatinem/rust-cache` restores dependencies' build output from `main`'s last run (only `main`
saves). Tool binaries are downloaded at pinned versions and checked against pinned SHA-256 sums
(`scripts/install-ci-tool.sh`).

The arm64 job covers the golden-bundle reads on aarch64 natively (the `binfmt` runner would run
them under QEMU). VM integration, UniFi userland smoke test, Valgrind budget, release, signing,
image-rebuild and firmware-canary pipelines are not wired up here yet.

`.github/workflows/fuzz.yml` fuzzes every target nightly (and by hand): one shard per fuzz
workspace, 900 s per shard split across its targets, corpora kept minimised from night to night
in one cache, failing inputs kept 30 days with what reproduces them, and an issue opened when a
target fails or never runs. Locally, with the pinned stable toolchain (no nightly, no
cargo-fuzz): `scripts/fuzz.sh build rules`, then `scripts/fuzz.sh check rules` or
`scripts/fuzz.sh campaign rules 300`. Promote a failing input as
[0011](docs/decisions/0011-fuzz-execution.md) describes.

`.github/workflows/coverage.yml` measures line coverage of `main` daily (and by hand) for
**Security → Code quality**: the Rust workspace, sharded and split between x86_64 and arm64 as in
`ci`, the UI and the browser extension. It leaves out doctests, the fuzz targets, the browser
tests, the edge helper's real-kernel tests and the longest feed-scheduling backtests. Locally, `npm
test -- --coverage` in `ui/` or `browser-extension/` prints a summary.

`.github/workflows/packages.yml` checks the assembled packages (#166) with
`scripts/check-packages.sh`. It runs every night, on ready PRs that change the
packaging itself (the path list in the workflow), and by hand. Other changes to what the
packages contain, such as the UI or the edge, are tested in them at night on `main`.
The package workflow runs the following stages.

- **A (edge)** (one job for each architecture): `assemble-edge` builds the edge release on a runner of
  its own architecture, with a copy as a pre-release of the next patch version, and signs both. The arm64 job also makes the
  guard's releases.
- **A, B** (one job for each architecture): the UI, the extension packages and core's `.deb` are built
  from the same commit, with a manifest of SHA-256s. The `.deb` gets both edges, which `assemble` takes
  from `PICKET_PACKAGES_EDGES`. A also packages core as that version (`next/`): the adjacent
  release pair E2 needs. Then the `.deb`'s control data, files, modes, units and maintainer scripts are checked. The
  packaged binary must be stripped, carry the build's code, and have its debug symbols in the
  `-dbgsym` `.ddeb` (kept 30 days as an artifact). It must serve `ui/dist`'s `index.html` and a
  hashed asset, not the placeholder, and accept a sign-in with the first password
  (`POST /api/ui/v1/session`). The edge release's binaries are stripped too, with their symbols in
  `edge-dbgsym/` (the `picket-edge-dbgsym` artifact, kept 30 days). The signing step also checks
  the [release manifest](docs/edge-release.md) against all four stripped files using the job's public key.
- **C** (its own runner, systemd): core is installed, init runs once, the password stays out of
  the journal, both units are restarted, and the package is reinstalled, removed and purged. The
  data, identity and password must survive. Then `core-reboot` runs a real reboot (on both `amd64`
  and `arm64`) inside a booted Debian 13 (`trixie`) `systemd-nspawn` container from
  `https://deb.debian.org/debian` with `/var/lib/picket-core` and `/data/picket/var` on separate
  ext4 mounts triggered solely by `RequiresMountsFor=`, verifying `picket-edge-accounts` recreation before
  the edge services, `picket-core-init`'s skip condition on second boot, accounts and permissions,
  core's API and UI, edge DNS filtering after the reboot, and host-to-guest diagnostic tooling
  (`systemctl -M`, `systemd-run -M`, and `journalctl --directory`). Note that `systemd-nspawn` runs
  a Debian 13 userspace on the host's Ubuntu kernel, which matters when reading the DNS and
  netfilter results. Stage B's static glibc floor check (`libc6 <= 2.41`) and this runtime check
  answer different questions: Stage B checks the .deb's declared dependency floor
  (`Depends: libc6 (>= X)` against 2.41), whereas `core-reboot`
  exercises real Debian 13 userspace (`adduser`, systemd 257, `systemd-sysusers`, and
  `RequiresMountsFor`) across a reboot.
- **D, E1** (x86_64 and arm64 runners): the edge release is installed on a host set up as a UniFi gateway, and a
  second install must change nothing. On `ubuntu-24.04-arm`, the aarch64 release is also verified for readiness (`ready_version`)
  and known allowed/blocked DNS answers, followed by E1 updates and `core-reboot` on Debian 13
  (`trixie`) arm64 against the workflow-built arm64 `.deb`. Then come releases signed with a key
  made for the run: a bad signature, a readiness failure that rolls back, an update killed mid-run
  that a later run recovers, and an absent SSD. Last, `edge-uninstall` removes the edge
  ([docs/edge-uninstall.md](docs/edge-uninstall.md)): files, units, accounts, firewall and ipsets must be as they were before the
  install, and a second run must change nothing.
- **E2** (a third runner): core and an edge of the same version, the edge enrolled and approved,
  with a policy whose answers are known: a local resolver answers an allowed name, and a blocked
  name is in the manual block list. Both answers are checked at the edge before and after each
  step. `core-offline`: the edge loses core, core is stopped and updated to the next version (a pre-release),
  and shows the edge's last reported version with an update offered. The edge reconnects, takes
  core's new configuration and keeps its own release until the operator's update. At the moment
  the updater reports that update's success, the edge must already filter. `core-rollback`:
  core goes back to the first version while the edge runs the newer one. Core offers the older
  release only as a downgrade on request, and the edge is neither reinstalled nor restarted.
  The blocked name must never reach the resolver.

Core offers an edge only a release it verifies with a compiled-in key. So each `assemble-edge` makes a
minisign key, compiles its public half into its edge, signs its releases with the secret half and deletes
that. No secret passes from job to job: core is built after both edges and trusts both keys. The `packages`
artifacts are therefore test builds: their binaries trust only keys nobody holds, and they are never
release artifacts. `BUILD-INFO.tsv` says so (`release_key_kind` `test-run-only`). The x86_64 test edge trusts
only its own key, so it refuses the guard release, which the arm64 job signs. Both stages refuse to run when
`PICKET_RELEASE_PUB`, `PICKET_RELEASE_PUB_FILE` or `PICKET_REQUIRE_RELEASE_KEYS` is set, rather
than replace a release key.

Weekly runs and runs by hand set `PICKET_PACKAGES_PGO=1`: `picket-edge` and `picket-core` are built, run under
`tools/workload`'s load and built again, optimised with the profiles that recorded
([the edge](docs/benchmarks/edge-build-settings.md), [Core](docs/benchmarks/core-build-settings.md)). That takes
each build job about half an hour more, so the nightly run and PRs do without it. `BUILD-INFO.tsv` says what has a profile
(`core_pgo`, `edge_pgo_x86_64`, `edge_pgo_aarch64`). A build with `PICKET_REQUIRE_RELEASE_KEYS` is refused
without it, except with `PICKET_CONSUMER_MANIFEST`, which takes both from another workspace.

Every job after A checks the artifacts against A's manifest, and a failed root stage keeps its
journals, unit status, file modes and the updater's result as an artifact. Locally,
`scripts/check-packages.sh assemble` then `contents` runs without root and builds this machine's edge only. The root stages refuse
to run outside CI unless `PICKET_PACKAGES_DISPOSABLE=1` says the machine is disposable.

SonarQube Cloud findings (vulnerabilities, bugs, and code smells) are synced into GitHub Code
Scanning via `.github/workflows/sonar-sarif.yml`. `.github/workflows/rustsec-advisories.yml`
checks advisories daily (RustSec for every `Cargo.lock`, OSV for every lockfile) and
opens an issue (or comments on the open one) when one fails. Dependabot checks for version updates weekly, at
staggered times on Mondays, for Cargo (including the separate workspaces, except `fixtures/provider-workspace`), npm, Actions and the Docker
base images, waits 3 days after a release before proposing it, and opens at most two
version-update PRs per ecosystem. Minor/patch and major groups are separate; security updates
remain alert-driven and skip the schedule and the wait.
See [CI security](docs/ci-security.md) for coverage and the
repository settings needed for Dependabot alerts and security updates.
