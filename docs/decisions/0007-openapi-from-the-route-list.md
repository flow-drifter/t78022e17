# 0007: The OpenAPI document is built from the route list the router serves

Issue: #145.

## Context

The UI's client types (`ui/src/api/schema.d.ts`) are generated from core's OpenAPI document,
committed as `ui/src/api/openapi.json`. Core kept the document in `web/openapi.rs` by hand: a
list of operations (path, summary, parameter names and descriptions, body and response
component names) beside the routers in each API module, a table of parameter types keyed by
path and name, a list of component types to register, and a list of page and list names. Only
the component schemas came from the Rust types (schemars). Nothing tied the operation list to
the routers, and it had drifted: `PUT feed-providers/{id}` didn't declare `delete_unselected`,
`GET alerts` didn't declare `bundle`, the edge update and revoke operations didn't declare the
JSON body their handlers read, and the WebSocket endpoint wasn't listed.

`ui/scripts/update-openapi.sh` produced the UI's copy by initialising a throwaway instance on
high ports, running it, fetching the document with the initial admin password over a
certificate it couldn't verify, and stopping it. One unit test compared only the `MetricSeries`
component with the committed copy.

## Options

1. Keep the hand-written list, and add a test that compares the router's paths with it.
2. Derive the document with utoipa's path macros on each handler (`#[utoipa::path]`).
3. Register each route once, together with its operation, in a list that both the router and the
   document are built from. Schemas come from the Rust types the handler reads and answers.

## Decision

Option 3. Option 1 still has two definitions, and a path test can't see a parameter, body or
status that differs. Option 2 repeats the method, path and types in an attribute beside the
handler signature, so they can still disagree. It also brings utoipa's own schema model, while
the provider config forms already use schemars.

- **One list.** `web::openapi::Routes` holds `(Op, MethodRouter)` pairs. `Op` names the method,
  path, operation id, summary, tag, request body (`.body::<T>()`), success response
  (`.ok::<T>()`, `openapi::page::<T>`, `openapi::list::<T>`), success status, query struct
  (`.query::<Q>()`) and documented errors (`.err(status, text)`). Each API module has one
  `routes() -> Routes`. `web::api::routes()` merges them. `web::api::router()` turns the list
  into the axum router, and `openapi::document()` describes the same list. A route can't be
  served undocumented or documented unserved. axum panics on an overlapping (path, method) when
  the router is built, and a unit test builds it and checks that each operation id appears once.
- **Query parameters from the query struct.** The parameters are the properties of the struct
  the handler deserialises (`ApiQuery<Q>`, flattened structs included). The field's doc comment
  is the description. An `Option` field is optional. A Rust enum's variants, or
  `#[schemars(extend("enum" = ...))]` on a string field, give the closed set. The
  `#[schemars(range(...))]` bounds use the same constants the handler checks (`MAX_LIMIT`,
  `TOP_MAX`, `BACKTEST_DAYS`, ...). The old path-keyed type table is gone.
- **Hand-written schemas stay next to their handlers.** A body the handler reads as raw bytes
  (`FeedImport`, `FileSave`, `LinesAppend`), a response it streams (`FeedExport`, `FeedFile`)
  and the WebSocket frame union (`UiEventFrame`) are `Components::define` functions in their
  modules. The operation references them the way it references a derived type.
- **Component names are kept.** Pages are `<T>Page` and lists `<T>List`, so the UI's
  `S["..."]` references didn't change. Query parameters are listed in key order, since
  serde_json's map is sorted, rather than in field order.
- **The protections are part of each operation.** The shared operation renderer gives every
  mutating operation (POST, PUT, DELETE, signing in and out included) the `ui` security scheme:
  the header `X-Picket-UI: 1`, which `web::protect` checks before the session. An operation
  that needs a session requires both schemes together. A header security scheme rather than a
  required header parameter, so the UI's generated types (which ignore security) don't make
  every call pass a header its middleware already sets. The unit test
  `mutations_require_the_ui_header_as_the_guard_does` compares the schemes with the guard's
  `is_mutating` and `signs_in_or_out`, and the `web` suite sends every operation the served
  document marks without the header and expects 403.
- **Export without an instance.** `picket-core openapi` prints the document as pretty JSON with
  sorted keys and a final newline. `ui/scripts/update-openapi.sh` writes it to
  `ui/src/api/openapi.json` (through `cargo run`, or a given binary) and runs `npm run gen:api`.
  No data directory, network or password is involved.
- **Drift check.** The unit test `web::openapi::tests::the_uis_document_is_the_codes` compares
  the committed `openapi.json` with the code's document, byte for byte, and names the first line
  that differs. The Rust job's path filter already includes that file. The UI job regenerates
  `schema.d.ts` and fails if it differs from the committed file.
- **utoipa removed.** It was used only to assemble the old document.

## Consequences

- To add a route, call `.route(Op::..., handler)` in the module's `routes()`. The document,
  router and drift test pick it up. Changing a request or response type, a doc comment or a
  query struct changes the document, so the drift test fails until
  `ui/scripts/update-openapi.sh` is run and both generated files are committed.
- The document gained the operations and parameters that had drifted: `GET events` (101, the
  frame union), `GET openapi.json`, `bundle` on `GET alerts`, `delete_unselected` and its `409`
  on `PUT feed-providers/{id}`, and the `Empty` JSON body on the edge update and revoke
  operations. Each entity `PUT` now reads only its own query struct: the lookup provider's
  `clear_cached_verdicts`, the feed provider's `delete_unselected`, or none. The UI's edge update call
  now passes `body: {}` explicitly; it already sent `{}`.
- The query parameter descriptions shared by both import operations (one flattened struct) now
  cover both cases in one text.
