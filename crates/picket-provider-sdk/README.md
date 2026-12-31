# picket-provider-sdk

Write, build and test a Picket download or lookup module in its own repository. This crate is
the only Picket crate a module depends on: it has the traits, every type in their signatures,
the helpers modules share and a `testkit` to test a module alone. It depends on no other
Picket crate, and the built-in modules (`providers/` in the Picket repository) use what an
outside module gets (the `dns` module also uses `picket-wire` for its answer checks).

The SDK isn't published to a registry. Depend on it by path, from a Picket checkout pinned at the
revision your build uses (a Git submodule, as `fixtures/provider-workspace` shows), or from the
`.crate` that CI packages (`packages.yml`) unpacked into your repository:

```toml
[dependencies]
picket-provider-sdk = { path = "picket/crates/picket-provider-sdk" }
# `CheckError::Failed` and `LookupError::Failed` carry an `anyhow::Error`
anyhow = "1"
serde_json = "1"

[dev-dependencies]
picket-provider-sdk = { path = "picket/crates/picket-provider-sdk", features = ["testkit"] }
tokio = { version = "1", features = ["macros", "rt"] }
```

## Download modules

Implement `download::DownloadModule`. Supply a stable ID of 1 to 64 characters from `a-z`, `0-9`
and `_` (the host refuses others), a name for people (`display_name`, such as `Example list`; the console
shows the ID without one), a configuration JSON Schema (`schema_of`), the normalized
configuration and the source location. Configure file identity, supported formats and default
files in the trait when needed. Several providers can share one module at once: keep
per-provider state in the returned `ProviderCheck` and per-file state in the file outcome.

A check gets a `download::Ctx`: `ctx.send` (one request through the host's HTTP client,
`ctx.http`; it stops the check's requests and reports `CheckError::RateLimited` when the server
asks for a pause, and `ctx.send_with` takes a server's own rate-limit rules), the staging directory
(`ctx.stage`, `ctx.stage_file`, `ctx.stage_sync`: streamed, hashed and bounded by the size
cap of a list), a scratch folder for larger source files (below), the check's time, its cancellation
token, the provider's cooldowns (`ctx.cooldown`, `ctx.note_cooldown`) and `ctx.waiting` for joining
another check's request without holding a scheduler slot. Read small answers with
`ctx.bytes_limited(resp, max)`, which has five minutes: like `ctx.stage`, it ends as soon as the check is
cancelled, which `Resp::bytes_limited` doesn't. `download::http` has the
conditional-request helpers (`etag_of`, `last_modified_of`, `bad_status`, `check_url`),
`download::dates` the HTTP-date, `Retry-After` and date-line readers, and `download::glob` the
language of a provider's `files` patterns.

The client follows redirects within its limits (`download::http` has them). For a request whose
redirect the module needs to see, such as a login that answers with a token and a `Location`, turn that
off:

```rust
let resp = ctx.send(Req::get(url).on_redirect(OnRedirect::Return)).await?;
```

It is sent once, and a redirect comes back like any other response, with its status, headers and body.
The client doesn't check its `Location`, so the module must before it sends another request: join it to
`resp.url`, pass the result to `check_url`, and send credentials or a body only to an origin they are meant
for. Limit the redirects you follow this way. A `Location` may hold a token: keep it out of logs, error
texts and state.

Return `Listing { whole: true, .. }` only after verifying a complete listing. For a file with
nothing new, return `CheckOutcome::unchanged(bytes, method)`: what finding out cost, and how it was
done (`full` for a whole download). Write out
`CheckOutcome::Unchanged` only when the file's state moved on or change times were seen. A removed
file is `CheckError::Missing`.
Write changed contents to a staged file and hand the finished `StagedFile` back in the result;
dropping one removes it, and the host adopts a file only when it accepts the outcome. For a file
downloaded whole, return `CheckOutcome::downloaded`: the host compares it with the one it has, so a
module needs no comparison of its own.
A module whose listing comes with the contents, such as an archive, also returns the files
`ctx.new_files()` asks for (`archive::extract_staged` and `archive::build_outcomes` do), so that a
feed the host adds for one doesn't download it again.

End a `ProviderCheck` with `..Default::default()`. Two fields are for a module that lists files:
`forget_listing` when the source turned out to be one file now, and `state_after_edit`, the state to go
on with once somebody edits the provider's `files`, if a wait in `state` should end then.

The methods that aren't `async` only look at the module and the configuration they are given: no network,
files, clock or waiting. Core may ask them once and keep the answers (`ModuleDescription`,
`ConfigDescription`).

Some sources offer only the files that changed lately, and drop each after a while. For those,
`ProviderCheck::of_changed` makes the check, and every file that isn't offered is unchanged:

```rust
let offered = self.list(ctx).await?; // an error fails the check: nothing counts as unchanged
let (mut check, changed) = ProviderCheck::of_changed(feeds, offered);
for f in changed {
    check.files.push((f.file.clone(), self.download(ctx, f).await)); // an error fails this file alone
}
Ok(check)
```

- The feed's own `modes` setting says what a file does to the entries there: `replace` them, or, with
  `aggregate`, add to them. Files that hold only the new records need `aggregate`, and a high
  `update_gates.min_change_allowance`: the change gate would hold a large batch for confirmation, and the
  next file would take its place. The module can suggest both in its `default_files`:
  `{"modes": {"dns": {"mode": "aggregate"}}, "update_gates": {"min_change_allowance": 1000000}}`.
  An edit of such a feed's format settings leaves only the entries of its last file
  (`docs/hostname-policy.md`).
- A file whose download failed is asked for again while the source offers it. A change that didn't get
  into the feed in that time is missed, and nothing can tell: the checks were too far apart, the feed was
  disabled, a cron trigger waited for the list's `! Expires:`, or core stopped before it had stored it.
- When the source offers one archive of the changed files, extract it first: the members' names are what it
  offers, and their staged files the results (`archive::extract_staged` reads tar and gzip, not ZIP). Add
  one for each staged file: those that `feeds` doesn't name are the new files the host takes.
  Make that request conditional only when each file's `last` has the version that the state noted for that
  archive: a file that a feed missed isn't sent again otherwise.
- A new file gets a feed when the provider's `files` selects it. A removed one just stays as it was. A
  feed whose file wasn't offered yet fails until it is, which holds up no other feed.

### Large source files and slow downloads

`feeds.max_download_mib` limits a list. If a module makes a small list from a large file, such as an archive
with a database in it, it downloads that with `ctx.download(resp, max)`, under a limit of its own (4 GiB at
most). The `SourceFile` lies in the check's scratch folder, and `ctx.scratch()` gives the folder for what the
module makes of it, such as the unpacked database, beside which SQLite writes files of its own:

```rust
let archive = ctx.download(ctx.send(Req::get(url)).await?, 1 << 30).await?;
let scratch = ctx.scratch().await?;
let mut list = ctx.stage_sync().map_err(anyhow::Error::from)?;
let cancel = ctx.cancel.clone();
let list = tokio::task::spawn_blocking(move || -> anyhow::Result<StagedFile> {
    let db = scratch.path().join("names.db");
    unpack(archive.path(), &db, &cancel)?; // stops when `cancel` is cancelled
    drop(archive); // removes the archive: there is room for more
    write_names(&db, &mut list)?;
    Ok(list.finish()?)
})
.await
.map_err(anyhow::Error::from)??;
```

- The folder is removed with all that is in it when the check has ended, however it ended, and no clone of
  the `Scratch` is left. Move one into work on a blocking thread, as above.
- Such work goes on after the check was cancelled or took too long, until it looks at `ctx.cancel`. Look at it
  between blocks. Writing a list (`ctx.stage_sync`) fails then by itself.
- The host ends the check when the disk runs short, and looks at it once a second. Unpack as a stream, under
  a limit of your own: an archive can say it is smaller than it is.
- When the file turns out to be the list itself, `SourceFile::into_list` makes it one, if it is within the
  limit of a list.

A download may take an hour, and fails after 30 seconds without data. It doesn't count towards the check's
deadline (8 minutes, and one more for each further file), but the whole check ends after three hours.

When a download takes longer than about 10 seconds, the check gives its scheduler slots to other checks, and
waits for new ones after it. This changes what `max_concurrent` means: it limits the checks that do
anything else, and more of them can be downloading. Return true from `keeps_slot_while_downloading` if that must
not be, because of memory or the server; checks of other modules can still run meanwhile. If a check does
several things at once, its slots come back when the last of its slow downloads and waits is done. Until then,
what has finished downloading goes on without slots. The same goes for a check that gives up a slow download
itself, with a timeout of its own: leave that to the host, which ends one without data after 30 seconds.

Each check of a linked module runs as its own task. A panic unwinds that task, releasing its slots and temporary
files, and other providers and DNS carry on. This relies on cooperative code: yield during I/O,
honour `ctx.cancel`, put deadlines on waits, bound work, and run CPU-bound or blocking work on
a blocking thread that checks cancellation too.

## A module as a plugin

A download module can also be a program of its own, a plugin. Picket runs it beside Core, so you can write,
change and add a module without building Core. The module's code is the same; only a `main` is added:

```toml
[dependencies]
picket-provider-sdk = { path = "picket/crates/picket-provider-sdk", features = ["plugin"] }
```

```rust
fn main() -> std::process::ExitCode {
    picket_provider_sdk::plugin::main(my_module::MyList, env!("CARGO_PKG_VERSION"))
}
```

`fixtures/provider-workspace/reference-download` is a complete example: a module with its tests, and the
`main` in `src/main.rs`.

**A plugin is trusted like a built-in module. There is no sandbox.** It runs as Core's user and can read and
write what Core can, its database and its key for secrets included. It can also open connections by itself.
Only requests through `ctx` use the provider's proxy, certificates and limits, so send all of them that way.
Install only plugins whose author you trust.

### Settings

Picket's console makes the form for a provider's settings from the module's `config_schema`: texts, numbers,
switches, choices, lists of texts and maps of texts. A property's `title` (or its name) is the label, its `description` the
help. Any other type is a field for JSON.

Mark a setting that takes a secret with `"format": "password"`. The console then offers the secrets that Picket
keeps, and Core takes nothing but one `${secret:name}` there. The module gets the value in a check, and the
reference in `normalize_config`:

```rust
#[derive(serde::Deserialize, schemars::JsonSchema)]
struct Config {
    /// The key that the list's server asks for, if any.
    #[serde(default)]
    #[schemars(extend("format" = "password"))]
    key: Option<String>,
}
```

### Build

Build on a system with the oldest glibc that the plugin has to run on. A program needs at least the version
that it was built with, and doesn't start on an older one ("version `GLIBC_2.38' not found" in its log).
Debian 12 has 2.36, Debian 13 (Picket's container) 2.41, Ubuntu 24.04 2.39. The image `rust:1-bookworm` is
Debian 12 and builds for all of them:

```sh
docker run --rm -v "$PWD:/src" -w /src rust:1-bookworm cargo build --release --locked
```

This makes a program for the processor it runs on. For arm64, run it on an arm64 machine or with
`--platform linux/arm64`, or build across:

```sh
rustup target add aarch64-unknown-linux-gnu
sudo apt-get install gcc-aarch64-linux-gnu
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
    cargo build --release --locked --target aarch64-unknown-linux-gnu
```

Leave `panic` at its default or set it to `abort`; both end the plugin and fail the check. `strip = true` makes the
file smaller.

Picket and its plugins speak one version of a protocol, which changes with the SDK. Picket refuses a plugin
with another one and says so. Build it again then with the SDK of that Picket release.

### Test

The module's own tests with the `testkit` (below) cover its logic. To run the finished plugin against the
real provider, give its path to [`picket-provider-run`](../../apps/picket-provider-run/README.md) in place of a
module's ID. The path needs a slash:

```sh
picket-provider-run check --module ./target/release/my-plugin --config cfg.json
```

### Upload

Upload the file in the console under Plugins. Every signed-in administrator can. Picket starts it to
ask what it is, and asks it about each provider that uses the module, before anything is installed. If you upload another build, it has to take the
settings of all these providers; new defaults apply to those that don't set a value of their own. Give each build that you hand out
another version, so that people can tell them apart.

### In the place of a built-in module

A plugin with the ID of a download module that Picket has built in, such as `github`, takes its place, for example to
repair it before the next release. Its providers stay. Two things matter for such a plugin:

- **Version.** Give it a higher version than the Picket release that it is for. It then keeps its place when Picket is updated,
  until Picket's version is as high. One with a lower version runs only until the next update.
- **State.** With a higher version than what ran before, it gets what the built-in module stored of each provider and file.
  With any other version, or where its defaults change a provider's settings, it begins without a state. A module that
  can't read a state has to take it for none and check in full, never fail.

Built-in lookup modules can't be replaced.

### How it runs

- Picket starts the program once for each check, history, maintenance task or description of a
  configuration, and ends it afterwards. What must last goes into the returned state or the provider's
  store; a `static` doesn't last.
- The working directory and `TMPDIR` are the check's scratch folder. It is removed with all that is in it.
- The program gets no environment variables or open files of Core.
- It may use 512 MiB of private memory. Files mapped into memory don't count. When memory runs out, a plugin ends
  first. Only if Core itself is near its memory limit (`MemoryMax=2G` in its service) at that moment can it be ended
  too. systemd then starts it again with its data intact, and the check waits longer before each new try.
- Each blocking thread takes 2 MiB of that, and there are at most 32 of them.
- A panic, a crash, a hang (at the check's deadline) or too much memory fails that check, with the last lines
  of the plugin's log in the error. The feed keeps its last version, and other providers carry on.
- A cancelled check ends the program at once, with the processes it started. `ctx.cancel` never fires in a
  plugin. A process that starts a session of its own (`setsid`) isn't ended.
- What the module prints or logs with `tracing` goes to Picket's log (Diagnostics, filtered by the plugin), at most 100 lines per run, with the
  values of secrets removed. A longer line is cut at 500 characters.
- A cancelled or failed check has one result for all files, as the program is gone.

## Provider secrets and maintenance tasks

A download provider can keep secrets of its own and run tasks between checks, through
`ctx.store()` (`download::store::Store`), for credentials it renews itself: a long-lived refresh
token it trades for a short-lived access token before the next check, say, where the upstream
rotates the refresh token at each use.

- **Secrets.** `secret`, `secret_names`, `put_secret` and `delete_secret` by name (1 to 64
  characters of `a-z`, `0-9`, `_`, `-`, `.`; at most 64 secrets of 16 KiB each). The host keeps
  them encrypted at rest, across restarts, apart for each provider (two providers of one module
  can use the same names) and apart from the administrator's `${secret:…}` secrets, which a
  module can't overwrite. Each write gets a new version, compared for equality only. Write with
  `Expect::Version(v)` of the value you read, so a rotation is atomic and a check holding an
  older token can't overwrite the one a task saved meanwhile (`StoreError::Conflict`);
  `Expect::Absent` to seed a secret once. The host redacts every value read or written from
  errors, logs and check records; never put one in a provider's or a file's state.
- **Tasks.** `schedule(name, Schedule::once(at))` or `Schedule::repeating(at, every)` (at least a
  minute) creates a task or gives it a new schedule; `cancel` ends it; `tasks` lists them (at most
  64). When one is due the host calls `DownloadModule::maintain(ctx, cfg, task)` with a check's
  context: the provider's HTTP client with its proxy and trust store, its config with secrets
  resolved, and its store. `Ok` ends a one-time task and makes a repeating one due `every` after
  the run started; `Err` (or a panic, or a stop) runs it again after `store::retry_delay` (a
  minute, doubling to an hour). A task may reschedule itself while it runs (renew five minutes
  before the new token expires): its outcome then leaves the new schedule alone. A task runs
  between checks, possibly beside one, and changes neither the feeds' history nor when checks
  run.
- **Lifecycle.** The host cancels a provider's tasks when it is disabled, or its module, config
  or route changes, and refuses to schedule from a check or task that started before (`StoreError::Gone`):
  schedule them again from the next check. It removes the provider's secrets when the provider is
  deleted.

## SQS notification payloads

By default, an SQS trigger only wakes a provider for a normal check and discards message bodies
after evaluating `sqs.match` conditions. When a provider needs the notification payload itself (for
example, to know which folder, group, or revision changed and avoid redownloading untouched files),
override `DownloadModule::receives_sqs_messages(&self) -> bool` to return `true`.

- **Reading payloads.** In `check()`, call `ctx.sqs_messages()` (returns `Option<&[SqsMessage]>`)
  or `ctx.sqs()` (returns `Option<&SqsDelivery>`, including the `truncated` flag). Each
  `SqsMessage` carries `id`, raw `body`, `sent_at`, FIFO `message_group_id`, `received_at`, and
  SQS transport `attributes` (`MessageAttributes`), plus helpers `json()` (same SNS-unwrapping JSON
  rule as `sqs.match`), `raw_json()`, `sns_message()`, `sns_attributes()`, `all_attributes()`, and
  `attribute(name)` (reading both SQS transport and SNS envelope `MessageAttributes`).
- **Full-check fallback.** `ctx.sqs_messages()` returns `None` on initial checks, backstop checks,
  manual "Check now", config edits, non-SQS runs, or if the pending message buffer truncated. In
  those cases, perform a full check. On an incremental check, every file in `feeds` still needs an
  entry in `ProviderCheck::files`: return `CheckOutcome::unchanged(0, …)` for untouched files.
- **Durability and privacy.** Hosts persist matched payloads in SQLite before deleting them from
  SQS and consume them only when the check completes cleanly. Messages arriving during a check are
  kept for the next check. Producers must not place secrets in SQS payloads, and modules must not
  echo raw SQS payloads into errors, versions, or provider state.
- **Testing.** A module's own tests pass the messages in:
  `Ctx::with_sqs(SqsDelivery::new(vec![SqsMessage::new(...)]))`. To run the module through
  `picket-provider-run` against a fake SQS queue, use `testkit::SqsTestQueue` of
  [`picket-download`](../picket-download/README.md#a-fake-sqs-queue). That test goes into a crate of its
  own, beside your runner build: a module crate depends on no Picket crate but this one, its tests
  included.

## Lookup modules

Implement `lookup::LookupModule`. A lookup gets a `lookup::LookupCtx`: an HTTP client (no
redirects followed, bounded bodies), a DNS server client (`ctx.dns()`: one query to a server
the provider names, by IP), per-provider state (`ctx.state`, `ctx.parsed`), the wall clock, the
call's deadline and cancellation. The host caches, limits, single-flights and times out calls;
the module answers one name. `validate` checks a stored config, with placeholders in place of its
secrets. For a module that implements `Default`, one call registers it, under its own `id()`:

```rust
lookups.register_module::<MyLookup>()?;
```

A lookup sends an `HttpRequest`: a `Request` and the bounds of the exchange. The answer is an
`HttpResponse`: a `Head` and the whole body.

```rust
let failed = |e: HttpError| match e {
    HttpError::RouteUnavailable(why) => LookupError::RouteUnavailable(why),
    // Nothing went out: that says nothing about the provider's health.
    e @ HttpError::Refused(_) => LookupError::Other(e.into()),
    e => LookupError::Failed(e.into()),
};
let request = Request::new(Method::GET, url)
    .credential("x-api-key", &cfg.key)
    .map_err(failed)?;
let resp = ctx
    .http()
    .send(HttpRequest { request, timeout, max_body })
    .await
    .map_err(failed)?;
if resp.status != 200 { /* … */ }
```

The body is as the server sent it when `resp.is_encoded()` says so: the client decodes only what it asked
for. Look at the status first, as an error answer means the same with any body.

### A lookup module as a plugin

A lookup module can be a plugin too, with `lookup_main` in its `src/main.rs`:

```rust,ignore
fn main() -> std::process::ExitCode {
    picket_provider_sdk::plugin::lookup_main(MyLookup::default(), env!("CARGO_PKG_VERSION"))
}
```

`fixtures/provider-workspace/reference-lookup` is a complete example. Build, trust, settings, upload, memory limit and protocol are
as [above](#a-module-as-a-plugin). To try the finished program: `picket-provider-run lookup --module ./my-plugin --config
cfg.json bad.example`. The rest differs, because a
lookup has to be quick:

- **It is asked after the answer only.** The gateway doesn't run plugins, so a profile can't attach its providers
  `before_answer`. It has no presets either.
- **One process answers all lookups** of all lookup providers with the module, up to 64 at once. It starts with the first
  one and ends after 10 minutes without any. While it waits it takes about 1 MB of
  memory, besides what the module keeps. `ctx.state` and a `static` last as long as the process, so use them
  only as a cache.
- **Don't block a thread.** The module's lookups share 4 threads. Wait with `async` functions, and move long
  computation or blocking calls to `tokio::task::spawn_blocking`. When a lookup runs out of time, the
  plugin has 5 seconds to show that it still works. With all its threads blocked it can't, and Picket
  ends it.
- It may have 4,096 requests and DNS queries open at once, one for each name of 64 full batches. With more, Picket ends it.
- **A crash fails all open lookups**, also those of other names. Picket starts the plugin again with the next lookup, after
  a pause of 1 second that doubles with each further crash, up to 5 minutes. A panic in a lookup fails that one
  alone, if `panic` is at its default.
- **A lookup that fails has no answer.** It never counts as "not listed". A name whose lookups keep failing is given up after
  the attempts that the provider allows. Names that couldn't be asked, because the plugin was missing or in its pause, wait.
- **Three processes in a row that end without an answer** raise the alert that the provider is down.
- What the module prints or logs can hold the names that people looked up. So it doesn't go to Picket's log, unless
  that is set to `debug`.

## HTTP types

`picket_provider_sdk::http` holds what both kinds of module share: `Request` (method, URL, headers,
body), `Header`, `Head` (status and headers of an answer) and `HttpError`. A header added with
`credential` never crosses a redirect, and no `Debug` output shows a header's value. A download's `Req` and `Resp` and a
lookup's `HttpRequest` and `HttpResponse` contain them and read like them (`resp.status`). A download can also fail
in ways of its own, so `download::HttpError` wraps the shared one in its `Http` variant.

## Testing with the testkit

The `testkit` feature has a scripted HTTPS server with request capture
(`testkit::TestServer`) and a download client that reaches it under real host names and follows
redirects, or returns them, as the host's client does (`TestServer::client`), a way to cancel a check
in the middle of a body that the server never finishes (`testkit::cancel_while_reading`), a temporary staging directory
(`testkit::Staging`, with a check's context on it: `Staging::ctx`), what the host keeps of a changed
file (`testkit::checked`), a manual clock (`testkit::ManualClock`), and lookup HTTP and DNS server
clients answering from a closure (`testkit::MockHttp`, `testkit::MockDns`), and the providers'
own secrets and tasks as the host keeps them (`testkit::MemoryStore`: give a context
`store.provider(id)`, and run due tasks with `store.run_due(&module, &ctx, &cfg, now)`; it outlives
the module and its contexts, so a test of a restart builds new ones on the same store).

```rust
use picket_provider_sdk::download::{DownloadModule, FileCheck};
use picket_provider_sdk::testkit::{Reply, Staging, TestServer, checked};

#[tokio::test]
async fn stages_the_list() {
    let srv = TestServer::start(&["lists.example"], |_| Reply::ok("example.test\n")).await;
    let staging = Staging::new();
    let ctx = staging.ctx(&srv);
    let cfg = serde_json::json!({"url": "https://lists.example/domains.txt"});
    let feeds = [FileCheck { file: "domains.txt".into(), last: None }];
    let mut check = MyModule.check(&ctx, &cfg, None, &feeds, &[]).await.unwrap();
    let (_last, text) = checked(check.files.remove(0).1);
    assert_eq!(text, "example.test\n");
    assert_eq!(srv.seen()[0].path, "/domains.txt");
}
```

The reference modules in `fixtures/provider-workspace` and the built-in modules under
`providers/` are complete examples. To run a module on its own against the real provider, and
keep what a download module collects, see [`picket-provider-run`](../../apps/picket-provider-run/README.md).

## What the host does for the module

**Proxies.** A provider may be configured to reach its source through a proxy group (SOCKS5,
HTTP CONNECT, HTTPS or an mTLS tunnel, with the group's route checks). The module never sees it:
it sends requests through `ctx.http` (and DNS queries through `ctx.dns()`), and the host's
client applies the provider's proxy, trust store and resolver. A module's code is the same with
or without a proxy, so the testkit has none; proxy behaviour is tested in the host.

**Secrets.** Credentials are written in a config as `${secret:name}` references.

- On save the module sees the references, never values: `parse_config` replaces them with
  placeholders before deserialising, and `secrets::is_secret_ref` checks a field that must hold
  only a reference. Keep references as they are when normalizing a config.
- When it runs, the module gets the config with the values filled in. Send a credential header
  with `Req::credential` (never sent across a redirect the client follows; the host also scopes
  credentials to their origin), not in a URL's user info, which the client refuses. A secret in a
  body stays on its origin: a redirect that would send the body to another one fails the request.
  A module that follows redirects itself has to keep both rules.
- The host redacts every resolved value from errors and logs, and `Req`'s `Debug` leaves header
  values and the query out. Still: never put a secret value in a provider's or a file's state,
  an error message or a log line, and never quote the field that held one.
