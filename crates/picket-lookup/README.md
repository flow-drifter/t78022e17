# Writing a lookup provider

Implement `LookupModule` and `Default`, and add the module with
`Registry::register_module::<MyLookup>()`. Its `id()` has 1 to 64 characters from `a-z`, `0-9`
and `_`. Core checks secret-reference syntax and puts placeholders in place of secrets before it
calls `validate`. Check the shape and allowed values there, without network calls. `default()` has
to be cheap: it also runs once to register the module and once for each check. The instance that
answers lookups is built on first use and shared while clients hold it. Schema and preset
discovery can request it too.

Use the caller's `LookupCtx` for connections, clock, deadline and cancellation. The
host owns cache, concurrency, circuit breaking and verdict publication. Link the same
module ID into core and every edge running it synchronously. Asynchronous lookups run
on core. The [reference lookup](../../fixtures/provider-workspace/reference-lookup/src/lib.rs)
tests registration, placeholder validation, lazy creation and a call with mock connections.
Run `cargo nextest run --locked -p picket-lookup` or use the
[standalone consumer](../../fixtures/provider-workspace/README.md).

## Batching in a custom module

Implement `LookupModule::batch_settings` and `lookup_batch` to opt in. For example, a service
that accepts 20 names in a GET could return `Some(BatchSettings { max_size: 20, max_wait_ms: 2 })`
from `batch_settings`. This method runs when the host loads the resolved configuration.
Return `None` to disable batching. The host caps sizes at 64 names and waits at 10 ms.
Sizes below two disable batching. The built-in modules use single-name requests.

- The edge collects distinct cache misses for the same provider configuration until it
  reaches the size limit or the window expires, whichever comes first. Zero means immediate
  dispatch. The window uses part of each query's existing DNS budget. A caller that times
  out applies its own failure policy. Other callers and late answers still work independently.
- Core groups ready queue rows without a timer, checking scope, cached entries and daily
  recheck allowances per name. Core groups adjacent rows of the same priority and reserves
  at most 32 of its 64 row slots per batching provider to leave room for other providers.
  Each request uses one rate token and one concurrency slot.
  A single name, including a self-test, uses `lookup`.
- Use the supplied `LookupCtx` for one request. Return a `BTreeMap<String, Answer>` keyed
  by the canonical names supplied by the host. Match by name even if the service reorders
  results. Missing names fail individually and count as one failed request for provider
  health. Extra names are ignored. Return `Err(LookupError)` for a request-wide failure.

The [example test provider](src/client/tests/batch.rs) sends a comma-separated query to a
mock HTTP service. Each module chooses its own request encoding and response format.
