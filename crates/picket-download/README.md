# Writing a download provider

Implement `DownloadModule` in a crate depending on `picket-download` from the host's
pinned checkout. Supply a stable ID of 1 to 64 characters from `a-z`, `0-9` and `_`
(`Registry::register` refuses others), configuration JSON Schema, normalized configuration
and source location. Configure file identity, supported formats and presets in the trait
when needed. Multiple providers can share one module concurrently. Keep per-provider state
in the returned `ProviderCheck` and per-feed state in the file outcome.

A save sees secret references in the form `${secret:name}`. Preserve references during
normalization, validate their syntax and keep credentials out of diagnostics, URLs and
state. Use the host's `Ctx.http` and its bounded response readers. The client scopes
credential headers to their origin as it follows redirects. Supply an alternate resolver
or proxy through `Http::with_route` and the host transport factory.

A check receives previous state, enabled files and selection patterns. Return
`Listing { whole: true, .. }` only after verifying a complete listing. Use
`CheckOutcome::Unchanged` to avoid ingestion and `CheckError::Missing` for a removed
file. Write changed contents through `ctx.stage_file()` and transfer the finished handle
in the result. Dropping a staging handle cleans it up. Core adopts a file only when it
accepts the outcome. Keep partial results private until the operation succeeds.

Each check runs as an independent scheduled task. A panic unwinds that task, releasing
its permits and temporary files. Other providers and DNS can continue during a stalled
or cancelled check. This relies on cooperative Rust code. Yield during I/O, honour
`ctx.cancel`, impose deadlines on waits, bound work and use `ctx.waiting` when joining
another check's request. Put bounded CPU or blocking I/O on a blocking worker and check
cancellation there too. Linked modules share the process. Process aborts and blocking all
runtime threads exceed this failure boundary.

Run `cargo nextest run --locked -p picket-download -p picket-download-alphamountain`.
The `testkit` feature exposes an in-process HTTPS server with scripted replies, request
capture and gated response bodies. The [HTTP tests](src/http/tests/mod.rs) cover the
transport and archive checks. The [alphaMountain provider](../picket-download-alphamountain/src/lib.rs)
uses the contract from a separate crate. The [consumer fixture](../../fixtures/provider-workspace/README.md)
shows module registration, isolated tests and packaging.
