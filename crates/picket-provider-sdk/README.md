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
and `_` (the host refuses others), a configuration JSON Schema (`schema_of`), the normalized
configuration and the source location. Configure file identity, supported formats and default
files in the trait when needed. Several providers can share one module at once: keep
per-provider state in the returned `ProviderCheck` and per-file state in the file outcome.

A check gets a `download::Ctx`: the host's HTTP client (`ctx.http`), the staging directory
(`ctx.stage`, `ctx.stage_file`, `ctx.stage_sync`: streamed, hashed and bounded by the size
cap), the check's time, its cancellation token, the provider's cooldowns (`ctx.cooldown`,
`ctx.note_cooldown`) and `ctx.waiting` for joining another check's request without holding a
scheduler slot. Read small answers with `Resp::bytes_limited`; `download::http` has the
conditional-request helpers (`etag_of`, `last_modified_of`, `bad_status`, `check_url`),
`download::dates` the HTTP-date, `Retry-After` and date-line readers, and `download::glob` the
language of a provider's `files` patterns.

Return `Listing { whole: true, .. }` only after verifying a complete listing. Use
`CheckOutcome::Unchanged` to avoid ingestion and `CheckError::Missing` for a removed file.
Write changed contents to a staged file and hand the finished `StagedFile` back in the result;
dropping one removes it, and the host adopts a file only when it accepts the outcome.

Each check runs as its own task. A panic unwinds that task, releasing its slots and temporary
files, and other providers and DNS carry on. This relies on cooperative code: yield during I/O,
honour `ctx.cancel`, put deadlines on waits, bound work, and run CPU-bound or blocking work on
a blocking thread that checks cancellation too.

## Lookup modules

Implement `lookup::LookupModule`. A lookup gets a `lookup::LookupCtx`: an HTTP client (no
redirects followed, bounded bodies), a DNS server client (`ctx.dns()`: one query to a server
the provider names, by IP), per-provider state (`ctx.state`, `ctx.parsed`), the wall clock, the
call's deadline and cancellation. The host caches, limits, single-flights and times out calls;
the module answers one name.

## Testing with the testkit

The `testkit` feature has a scripted HTTPS server with request capture
(`testkit::TestServer`) and a download client that reaches it under real host names and follows
redirects as the host's client does (`TestServer::client`), a temporary staging directory
(`testkit::Staging`), a manual clock (`testkit::ManualClock`), and lookup HTTP and DNS server
clients answering from a closure (`testkit::MockHttp`, `testkit::MockDns`).

```rust
use picket_provider_sdk::download::{CheckOutcome, Ctx, DownloadModule, FileCheck};
use picket_provider_sdk::testkit::{Reply, Staging, TestServer};

#[tokio::test]
async fn stages_the_list() {
    let srv = TestServer::start(&["lists.example"], |_| Reply::ok("example.test\n")).await;
    let staging = Staging::new();
    let ctx = Ctx::new(srv.client(), "my-provider", staging.path(), 1 << 20, Default::default());
    let cfg = serde_json::json!({"url": "https://lists.example/domains.txt"});
    let feeds = [FileCheck { file: "domains.txt".into(), last: None }];
    let check = MyModule.check(&ctx, &cfg, None, &feeds, &[]).await.unwrap();
    let Ok(CheckOutcome::Changed { file, .. }) = &check.files[0].1 else { panic!() };
    assert_eq!(std::fs::read(file.path()).unwrap(), b"example.test\n");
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
  with `Req::credential` (never sent across a redirect; the host also scopes credentials to
  their origin), not in a URL's user info, which the client refuses.
- The host redacts every resolved value from errors and logs, and `Req`'s `Debug` leaves header
  values and the query out. Still: never put a secret value in a provider's or a file's state,
  an error message or a log line, and never quote the field that held one.
