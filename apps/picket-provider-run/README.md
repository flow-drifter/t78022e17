# picket-provider-run

Runs one download or lookup module on its own, outside Picket: once from the command line, or
on a schedule in a container. For a download module it keeps every line the provider ever listed,
with the date it was first seen, in a SQLite file. That history can later be imported into a
Picket feed.

Use it to develop a module against the real provider, or to start collecting a provider's
history before Picket runs (Picket's `aggregate` mode keeps first-seen dates only from the day a
feed is added, and Picket drops removed entries and old downloads after a few days).

A module runs here as it runs in core, on core's own code: its config is checked and normalized
as core does on save, its secrets are resolved and redacted as core does, its requests go through
core's HTTP client (and a lookup module's DNS queries through core's DNS server client) on the
route core would build for the configured proxy, checked against the same trust stores, with the
same staging and size cap.

## Your own module

If your module is a [plugin](../../crates/picket-provider-sdk/README.md#a-module-as-a-plugin), there is nothing
to build here: give each command the program's path as `--module` (with a slash, `./my-plugin`).
It then runs as Core runs it, in a process of its own.

Otherwise the module is linked into a runner of your own.

Your module crate depends only on `picket-provider-sdk` ([its README](../../crates/picket-provider-sdk/README.md)).
To run it, add a binary crate that registers it, as a core build does, and calls
`picket_provider_run::main_with_modules`:

```rust
use std::sync::Arc;
fn main() -> Result<std::process::ExitCode, String> {
    let mut modules = picket_core::modules::Catalogues::default();
    Arc::make_mut(&mut modules.downloads).register(Arc::new(my_module::MyList))?;
    Ok(picket_provider_run::main_with_modules(modules))
}
```

with `picket-core` and `picket-provider-run` as dependencies from your Picket checkout (a Git
submodule) or by Git at a pinned revision. `fixtures/provider-workspace/runner` is a complete
example, with a lookup module too. The built-in modules stay registered.

`picket-provider-run` alone (`cargo run -p picket-provider-run`) has the built-in modules.

### An image with your module

[`packaging/docker/provider-run/Dockerfile`](../../packaging/docker/provider-run/Dockerfile)
builds the runner and puts it in a Debian image that runs as a non-root user (`picket`, UID 7444)
with its data on the `/data` volume. From a Picket checkout:

```sh
docker build -f packaging/docker/provider-run/Dockerfile -t picket-provider-run .
```

For your runner, build from your repository's root (with Picket checked out in it) and name its
manifest and binary:

```sh
docker build -f picket/packaging/docker/provider-run/Dockerfile \
    --build-arg MANIFEST=runner/Cargo.toml --build-arg BIN=my-runner -t my-runner .
```

CI (`packages.yml`) builds the default image and keeps it as a workflow artifact
(`docker load < picket-provider-run.tar.gz`). No image is pushed to a registry.

## Commands

| Command | What it does |
|---|---|
| `check --module <id or ./plugin> --config cfg.json [--stage-dir <dir>]` | One download check. Prints the route, each file's outcome and version, and a changed file's staged path (left in `--stage-dir`, default the temporary directory), size and line count. Fails when a file's check failed. For a module that lists its files and has no default ones (`github`, `gitlab`, `emerging_threats`, `misp`), a config without `files` prints the files the provider lists instead, to choose from. |
| `collect --module <id or ./plugin> --config cfg.json --db x.sqlite [--files-dir <dir>] [--every 1h]` | Runs download checks and the provider's maintenance tasks as they fall due, recording every line in SQLite and printing each run. With `--every` (`90s`, `30m`, `1h`, `1d`), runs now and then each `--every` (a server's cooldown or rate limit waits longer). With `sqs` in `cfg.json` (cannot be combined with `--every`), polls the queue with Core's SQS poller and runs checks on matching messages (subject to `min_interval`) and on `backstop` when idle. Without either, runs one check and any tasks due once it is done. A server's cooldown holds across restarts: with `--every` or `sqs` the first check waits for its end, without either the run sends no check. With `--files-dir`, the current content of each file is kept there too, under its own name; a file missing from it is downloaded again. Give it a directory of its own, and at every run of a database: a run without it leaves the files there as they were. |
| `import --db x.sqlite --file <name> --format <fmt> [--first-seen <date>] <path>` | Loads an existing list into the database. |
| `export --db x.sqlite --file <name> [--since <date>] [--until <date>] [--seen-since <date>]` | Writes a file Picket's feed import takes, to standard output. |
| `lookup --module <id or ./plugin> --config cfg.json [--timeout 10s] <name>...` | Looks each name up and prints its verdict, its detail and how long it took. Fails when a lookup failed. |
| `selftest --module <id or ./plugin> --config cfg.json [--timeout 10s]` | Runs the module's self-test once. Fails on a wrong verdict or a failed call. |

Dates are a day (`2021-06-01`, midnight UTC) or RFC 3339. Errors go to standard error and the
exit status isn't zero. `collect` records a failed check in the `runs` table and carries on: its
exit status says only whether it could run (the config, the secrets, the database), so a script
reads the outcome from its output or the `runs` table. `PICKET_PROVIDER_RUN_LOG` sets the log filter (default `warn`).

`SIGINT` and `SIGTERM` stop a check under way and `collect`'s schedule.

## cfg.json

```json
{
  "provider": "example",
  "config": {"url": "https://lists.example/domains.txt", "headers": {"Authorization": "${secret:api_key}"}},
  "files": [{"file": "response", "format": "plain"}],
  "trust_store": "corp",
  "proxy": {"id": "corp-proxy", "name": "Corp proxy", "protocol": "socks5", "address": "192.0.2.10:1080",
            "authentication": {"username": "picket", "password_secret": "${secret:proxy_password}"}},
  "trust_stores": [{"id": "corp", "name": "Corp CA", "pem": "-----BEGIN CERTIFICATE-----\n…", "mozilla_roots": true}],
  "max_download_mib": 256
}
```

- `config`: the module's config, as a provider's `config` in core.
- `provider`: the provider's id; it names staged files. Default: the module's id.
- `files` (download modules): the files to check, each with the feed format it is read as
  (`adblock`, `hosts`, `plain`, `suricata`; default the module's default). For a module that lists
  its files, `{"match": "*.txt"}` in place of `file` selects those that match, as a provider's
  `files` in core; `collect` also takes one listed later. Default: the module's one file
  (`http`'s `response`), or its default files.
- `trust_store`: a trust store the provider's servers are checked against, by id, as a provider's
  `trust_store` in core. Default: Mozilla's roots.
- `proxy`: a proxy as in core's configuration (`id`, `name`, `protocol`, a numeric `address`,
  `tls_server_name`, `authentication`, and `trust_store` for an HTTPS proxy's own certificate).
- `trust_stores`: trust stores as in core's configuration.
- `max_download_mib`: the most MiB of one list, as core's `feeds.max_download_mib`. A source file that a module
  makes its lists from has the limit the module gives it.
- `sqs` (optional, used by `collect` only): SQS trigger configuration:
  - `queue_url`: `https://sqs.<region>.amazonaws.com/<12-digit account>/<queue name>` (standard or `.fifo`).
  - `access_key_id`: IAM access key id (`16`–`128` letters and digits) or `${secret:name}`.
  - `secret_access_key`: `${secret:name}` (never a literal value).
  - `match` (optional): list of `{path, is}` JSONPath conditions (up to 16), all of which must hold for a message to trigger a check. An SNS notification's `Message` string is parsed and matched in place of its envelope. Omit or leave empty to trigger on every message.
  - `backstop` (optional): fallback check interval when the queue is idle (`1m`–`7d`, default `1h`).
  - `min_interval` (optional): minimum interval between two checks (`1m`–`7d`, or `0s`–`7d` for modules opting into `DownloadModule::receives_sqs_messages()`; default `2m`).
  - `proxy` (optional): proxy for SQS requests (no direct fallback). Omit for direct HTTPS. SQS always uses the public Mozilla roots.

## SQS trigger

Add an `sqs` block to `cfg.json` to test SQS-triggered downloads without running Picket Core. The runner reuses Core's SQS client, long-poll loop, JSON/SNS matching, and receive/delete retry logic; existing download modules need no changes.

- **Use a dedicated test queue.** Every message received from the queue is deleted (unmatched messages included), so never point the runner at a queue Picket Core is reading.
- **Durable pending triggers and payloads.** New message IDs (`sqs_recent_ids`, up to 1,000 per queue URL), any pending trigger (`provider.nudged_at`), and (for modules whose `DownloadModule::receives_sqs_messages()` returns `true`) the matched message payloads (`body`, `SentTimestamp`, `MessageGroupId`, and `MessageAttributes`) are committed to SQLite *before* messages are deleted from SQS. A restart between receiving a message and running its check keeps the pending trigger and payloads, and redelivered message IDs do not re-trigger.
- **Payload delivery.** Modules opting into `receives_sqs_messages()` read the accumulated messages via `ctx.sqs()` / `ctx.sqs_messages()` (including both SQS transport and SNS envelope `MessageAttributes` via `msg.attribute(name)` / `msg.all_attributes()`). Initial checks, backstop checks, truncated bursts, and checks after an edit of the patterns or with a file that has no download yet pass `None` from `ctx.sqs_messages()` to trigger a full check. Payloads are consumed only when a check completes cleanly; failures retain them and retry with backoff.
- **Tests without AWS.** `picket-download`'s `testkit` has [a fake queue](../../crates/picket-download/README.md#a-fake-sqs-queue) that a test points the runner at.
- **Idle queues.** Backstop checks (`backstop`) and provider maintenance tasks continue on schedule when no messages arrive or while SQS requests are backing off.

Example `cfg.json` with an SQS trigger:

```json
{
  "provider": "example",
  "config": {"url": "https://lists.example/domains.txt"},
  "files": [{"file": "response", "format": "plain"}],
  "sqs": {
    "queue_url": "https://sqs.us-east-1.amazonaws.com/123456789012/picket-provider-test",
    "access_key_id": "${secret:aws_access_key_id}",
    "secret_access_key": "${secret:aws_secret_access_key}",
    "match": [{"path": "$.list", "is": "== \"domains\""}],
    "min_interval": "2m",
    "backstop": "1h"
  }
}
```

### Docker Compose example (SQS)

[`packaging/docker/provider-run/compose.sqs-example.yml`](../../packaging/docker/provider-run/compose.sqs-example.yml) runs `collect` against a dedicated SQS test queue with Docker secrets for the AWS credentials:

```sh
# Put cfg.json, aws_access_key_id.txt and aws_secret_access_key.txt in a directory outside
# this checkout (so credentials never enter the Docker build context) and pass its absolute path:
CONFIG_DIR="$HOME/picket-sqs-test" MODULE=http \
  docker compose -f packaging/docker/provider-run/compose.sqs-example.yml up --build

# Send a matching test message to trigger a check (subject to min_interval):
aws sqs send-message \
  --queue-url https://sqs.us-east-1.amazonaws.com/123456789012/picket-provider-test \
  --message-body '{"list":"domains"}'
```

`check` does not poll SQS or resolve `sqs` secrets, so you can keep one `cfg.json` and still run one-off checks without AWS credentials set.

## Proxies

With a `proxy`, the module's requests go through it (SOCKS5, HTTP CONNECT, HTTPS or an mTLS
relay) and nothing goes direct. A lookup module's DNS queries go through it too: `dot` and `doh`
servers are reached through a tunnel to their address, and a plain `udp` or `tcp` server fails.

A SOCKS5 or plain HTTP proxy gets its username and password in clear, before any TLS: use one
with credentials only over a link you trust, or an `https` proxy (its own certificate checked
against the proxy's `trust_store`), as in core (decision record 0210).

`check`, `lookup` and `selftest` print the route first, and each `collect` run names it (the
`runs` table keeps it too):

```text
route: direct
route: socks5 192.0.2.10:1080 (proxy corp-proxy)
```

So a deployment behind a proxy can be checked from the output.

### The Compose proxy test

[`packaging/docker/provider-run/compose.proxy-test.yml`](../../packaging/docker/provider-run/compose.proxy-test.yml)
puts the runner on a network with no way out but an HTTP CONNECT proxy and a SOCKS5 proxy, in
front of an HTTPS list server. `proxy-test.sh <image>` runs `check` through each proxy, and once
without one, which must fail; CI runs it on the image it builds.

To try the image behind a real proxy, point a `cfg.json`'s `proxy` at it and run `check` where
the runner can reach the proxy, then read the route in the output. The Compose file's `runner`
is on the internal `inside` network only, so outside the test use a plain `docker run` on a
network that reaches the proxy:

```sh
docker run --rm --network <proxy-network> -v "$PWD/cfg.json:/data/cfg.json:ro" \
  picket-provider-run check --module http --config /data/cfg.json
```

## Secrets

`cfg.json` holds only `${secret:name}` references, in the module's config, the proxy's
`authentication`, and `sqs` (`secret_access_key`, optional `access_key_id`, and optional `sqs.proxy.authentication`). The runner reads each value from the environment variable
`PICKET_SECRET_<NAME>` (the name upper-cased, every character but a letter or a digit as `_`:
`${secret:api_key}` is `PICKET_SECRET_API_KEY`), or from the file `PICKET_SECRET_<NAME>_FILE`
names (one trailing line break dropped), for Docker or Compose secrets under `/run/secrets/`:

```yaml
services:
  collect:
    image: picket-provider-run
    command: [collect, --module, http, --config, /data/cfg.json, --db, /data/example.sqlite, --every, 1h]
    environment:
      PICKET_SECRET_API_KEY_FILE: /run/secrets/api_key
    secrets: [api_key]
    volumes:
      - provider-data:/data
      - ./cfg.json:/data/cfg.json:ro
secrets:
  api_key:
    file: ./api_key.txt
volumes:
  provider-data: {}
```

A reference without a value stops the runner at start-up with an error naming the reference,
never a value. Values stay in memory: they are redacted from every message as core redacts them,
and never written to the SQLite file, the output or an export.

## The SQLite file

Times are UTC, `YYYY-MM-DDTHH:MM:SS.ffffffZ`. The file is for one module (another is refused).

- `records`: one row per distinct line per file: `file`, `line` (as listed, trimmed; blank and
  comment lines aren't kept, but for a Suricata rule its publisher ships commented out, nor an adblock list's rules inside `!#if` … `!#endif`, which
  would lose their condition), `gives` (what a Suricata line gives, `rules`, `signature` or
  `both`: a Picket export says so with a `# picket-gives:` directive, and `export` writes it again),
  `first_seen_at`, `last_seen_at`. A line keeps its first date across
  restarts and across runs where it is missing and then comes back. A downloaded line under a
  `picket-first-seen` directive (a `misp` event's values, a list that dates its lines) is first
  seen at the directive's date, as core reads it: clamped to the check's time, and never later
  than a date the line already has.
- `runs`: one row per file per check: `started_at`, `finished_at`, `route`, `outcome`
  (`changed`, `unchanged`, `missing`, `rate-limited`, `route-unavailable` (no route or allowed
  proxy reaches the source), `failed`), the source's `version`, `bytes`, `lines` and the `error`
  text.
- `files`: each file's `format`, the module's last run of it (`updated_at`, `version`, `state`),
  so conditional requests carry on after a restart, `seen_at`, when its current list was last
  confirmed (its lines carry that `last_seen_at`; an import dates history and never changes it), and
  whether it is of the provider's present `location` (`current`): a pattern selects no others.
- `provider`: the `module`, its `location`, its `state`, `last_ok_at`, `last_check_at`, `cooldown_until`, `failures`, and any pending SQS trigger (`nudged_at`, `nudge_seq`, `sqs_overflow_seq`). When the config points elsewhere (a
  new location, as core starts a new epoch), the module's state, last check, cooldown, failure count, pending nudge, pending SQS payloads and the files' last runs start
  afresh; the records stay.
- `sqs_recent_ids`: the last 1,000 SQS message IDs seen per `queue_url`, used to ignore redeliveries across restarts. Receipt handles and unmatched message bodies are never stored.
- `feed_provider_sqs_messages`, `feed_provider_sqs_message_attributes`: matched SQS payloads persisted before deletion (same schema as core) for modules opting into `DownloadModule::receives_sqs_messages()`, cleared on clean check completion.

- `provider_secrets`, `provider_tasks`: the provider's own secrets and maintenance tasks
  ([the SDK's README](../../crates/picket-provider-sdk/README.md#provider-secrets-and-maintenance-tasks)),
  as core keeps them. Values are sealed with `secrets.key` beside the database (created on
  first use, readable by its owner only, and shared by the databases in that directory): keep it
  with the database, which can't be read without it. `collect` runs each task as core does and
  prints its outcome (`maintenance renew: ok`); `check` has no database, so a module that needs
  the store fails there.

Lines are kept raw: the runner doesn't parse rule types. Picket parses them when the export is
imported, so there is one parser. A file's format only says which lines are comments, as Picket
reads them (`!` for adblock; `#` for hosts and Suricata; `!`, `#` and `;` for plain).

MISP warninglists aren't line-based: the runner refuses to collect, import or export them.

## `import`

Reads a plain list, a hosts file, an adblock list, or a Picket file export
(`GET feeds/{id}/export?as=file`). A line takes the date of the `picket-first-seen` directive
before it; a line without one takes `--first-seen`. There is no default date: a list with an
undated line and no `--first-seen` is refused, and nothing is written, so history is never
silently replaced with "today". The earliest date wins, so old snapshots load in any order.
Future dates are clamped to now.

## Importing the export into Picket

`export` writes the lines in order of first sighting, each run of lines that share a date under a
`<comment> picket-first-seen: <date>` directive, and `<comment> picket-first-seen: none` at the
end. Send it to the feed's import (`POST feeds/{id}/import?mode=merge`, as `text/plain`). On a
provider feed an import inserts or refreshes only the entries of the rule types the feed keeps
in `aggregate` mode, the earliest first-seen date wins, and the other types are skipped and
counted.

- An import must fit the feed's download size cap: split a long history with `--since` and
  `--until` (order doesn't matter, the earliest date wins).
- An import closes nothing: an imported entry the feed's next download doesn't list stays open
  for the feed's `expire_after`, counted from that download. `--seen-since` leaves out lines the
  provider stopped listing long ago.
