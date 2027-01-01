# Picket web console

The live embedded build (`ui/dist`, built from `src/main.tsx`) talks directly to `picket-core`
using the generated UI API contract (`src/api/`). `npm run demo` serves the same console in front of a
[simulated Core](simulator/README.md) that runs in the browser. Build-time isolation checks keep the simulator and its
sample data out of `ui/dist`.

The demo's former pages in `console/` are about to be deleted. Until then `npm run demo:old` serves them, and
`npm run build:console` makes a single offline file of them, with the simulator in `demo/`.

See the [live parity audit](console/LIVE-PARITY.md) for the status of each former screen and its tests.

## Commands

Use the Node version pinned in the repository's `.node-version`. Run these commands in `ui`.

```sh
npm ci
npm run dev           # Live dev server proxying /api to PICKET_CORE_DEV_URL (default https://127.0.0.1:8443)
npm run demo          # The live console with sample data (never asks a Core)
npm run build         # Type-check and build live ui/dist for Core
npm run build:console # Self-contained offline target/console/Picket.html in the repository root
npm run lint
npm run unused        # Files, exports and types nothing uses (knip.jsonc)
npm test -- --maxWorkers=8
# To check coverage as in CI, run this instead of the preceding command.
npm test -- --coverage --maxWorkers=8 && node scripts/check-coverage.mjs
./node_modules/.bin/playwright-core install --only-shell chromium
npm run test:layout   # Check the built live ui/dist under Core's content security policy
npm run test:demo     # Every page of the demo, in every sample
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
