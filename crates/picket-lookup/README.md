# Writing a lookup provider

Implement `LookupModule` and register a stable ID, an inexpensive factory and a
configuration validator using `Registry::register`. The ID has 1 to 64 characters from
`a-z`, `0-9` and `_`. Core checks secret-reference syntax
and substitutes placeholders before calling the validator. Validate the shape and allowed
values without making network calls or building a client. The factory builds on first
use and shares its instance while clients hold it. Schema and preset discovery can also
request an instance.

Use the caller's `LookupCtx` for connections, clock, deadline and cancellation. The
host owns cache, concurrency, circuit breaking and verdict publication. Link the same
module ID into core and every edge running it synchronously. Asynchronous lookups run
on core. The [reference lookup](../../fixtures/provider-workspace/reference-lookup/src/lib.rs)
tests registration, placeholder validation, lazy creation and a call with mock connections.
Run `cargo nextest run --locked -p picket-lookup` or use the
[standalone consumer](../../fixtures/provider-workspace/README.md).
