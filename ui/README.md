# Picket web console

The normal build and offline demo use the same React screens in [console](console/README.md).
They currently run with sample data. Changes stay in memory and reset on reload.
Do not use real credentials. Core's API still operates independently.
[Live access](https://github.com/flow-drifter/t78022e17/issues/993) and
[test restoration](https://github.com/flow-drifter/t78022e17/issues/994) are tracked under
[the redesign checklist](https://github.com/flow-drifter/t78022e17/issues/932).

## Commands

Use the Node version pinned in the repository's `.node-version`. Run these commands in `ui`.

```sh
npm ci
npm run dev           # Local demo, also available as npm run demo
npm run build         # Type-check and build ui/dist for Core
npm run build:console # Self-contained target/console/Picket.html in the repository root
npm run lint
npm test -- --maxWorkers=8
./node_modules/.bin/playwright-core install --only-shell chromium
npm run test:layout   # Check the built ui/dist under the Core content security policy
node console/verify-consistency.mjs
node console/verify-links.mjs
node console/verify-volume.mjs
```

The embedded build uses external scripts, styles and fonts. Keep the standalone HTML for offline review.
The API client, event handling, simulator and shared models retain independent tests.
See [the console guide](console/README.md) for the remaining browser checks.

## The API types

`src/api/openapi.json` is core's OpenAPI document (`/api/ui/v1/openapi.json`) and
`src/api/schema.d.ts` the types generated from it. Core builds the document from the same route
list its router serves, and `picket-core openapi` prints it without an instance. Regenerate both
files after a core API change:

```sh
ui/scripts/update-openapi.sh                      # cargo run -p picket-core -- openapi
ui/scripts/update-openapi.sh path/to/picket-core  # or use an existing binary
```

CI fails on drift: core's unit test `the_uis_document_is_the_codes` fails while
`src/api/openapi.json` differs from the code's document, and the UI job fails while
`src/api/schema.d.ts` differs from `npm run gen:api`'s output.

The version-scoped npm overrides keep Hey API’s generator on patched releases of
`js-yaml`, `cross-spawn` and `semver`. Remove them when the upstream pins are updated.
