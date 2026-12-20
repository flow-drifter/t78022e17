# Live console bundle without the whole OpenAPI document

The live console read field defaults (profile creation, inherited values, Reset and the lookup
provider category) through `schemaDefault`, which imported all of `ui/src/api/openapi.json`. The
build now serves `virtual:schema-defaults` instead
([`ui/build/schema-defaults.ts`](../../ui/build/schema-defaults.ts)): `ProfileDef`,
`LookupProviderDef` and the 17 components they reference, keeping only the keywords defaults are
read from. That is 5,419 bytes of JSON in place of 717,824 bytes for the minified document.
`src/lib/provenance.test.ts` checks the default of every field of every component it includes
against the whole document, and the live build fails if `openapi.json` enters its module graph.

## Production assets

`vite build` (Vite 8.4.4, Node 22, the repository's `vite.config.ts`) on `origin/main` at
`ac35c879` and on the change, the same `node_modules`. Gzip at level 9 and Brotli at quality 11,
from Node's `zlib`. Bytes:

| Asset | Before raw | After raw | Before gzip | After gzip | Before Brotli | After Brotli |
|---|---:|---:|---:|---:|---:|---:|
| `assets/index-*.js` | 2,908,738 | 2,193,261 | 766,688 | 630,471 | 596,309 | 496,905 |
| All of `dist/` | 3,043,432 | 2,327,955 | 834,905 | 698,688 | 661,698 | 562,296 |

The script is 715,477 bytes (24.6%) smaller, 136,217 bytes (17.8%) gzipped and 99,404 bytes
(16.7%) with Brotli. CSS, fonts and other assets are unchanged.

## Offline console

`npm run build:console` already replaced the document with the `ProfileDef` and `Settings`
schemas for its simulated screens; those stay, and the profile model now also brings the defaults
module. `Picket.html` grows from 1,539,911 to 1,544,795 bytes (gzip 496,765 to 497,963, Brotli
409,590 to 410,239). The live build also succeeds with no network (`unshare -rn`): the defaults
come from the committed document.
