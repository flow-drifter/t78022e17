# Picket web console

There is one set of pages, in `src/live`. It talks to `picket-core` by the generated UI API contract (`src/api/`), and
three builds show it:

- `npm run build` makes `ui/dist`, which Core embeds.
- `npm run demo` serves it in front of a [simulated Core](simulator/README.md) that runs in the browser.
- `npm run build:console` makes one HTML file of the demo that works from disk.

Checks at build time keep the simulator and its sample data out of `ui/dist`.

| Folder | What it has |
| --- | --- |
| `src/live` | The pages |
| `src/shared` | The parts that the pages share: shell, tables, charts, fields, addresses (`routes.ts`) and the style sheet |
| `src/features`, `src/lib` | Rules and texts without markup |
| `simulator` | The demo's Core and its sample data |
| `src/test` | Mock Core, contract checks and fixtures of the unit tests |

[DESIGN.md](DESIGN.md) has the design. Section 13 lists what was left out on purpose.

## Commands

Use the Node version pinned in the repository's `.node-version`. Run these commands in `ui`.

```sh
npm ci
npm run dev           # Live dev server proxying /api to PICKET_CORE_DEV_URL (default https://127.0.0.1:8443)
npm run demo          # The console with sample data (never asks a Core)
npm run build         # Type-check and build live ui/dist for Core
npm run build:console # The demo as one file, target/console/Picket.html in the repository root
npm run lint
npm run unused        # Files, exports and types nothing uses (knip.jsonc)
npm test -- --maxWorkers=8
# To check coverage as in CI, run this instead of the preceding command.
npm test -- --coverage --maxWorkers=8 && node scripts/check-coverage.mjs
./node_modules/.bin/playwright-core install --only-shell chromium
npm run test:layout   # Check the built live ui/dist under Core's content security policy
npm run test:demo     # Every page of the demo, in every sample, and the offline file
```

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
