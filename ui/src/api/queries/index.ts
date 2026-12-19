// TanStack Query hooks over the UI API, one module per area (DESIGN §10). Shared: `keys` (every
// query key), `paged` (paged lists), `entities` (config entities and their serialised writes),
// `metrics`. Per area: `core` (System), `edges` (Network), `alerts` (Investigate), `lists` (Lists).
// An area adds its hooks to its own module, or a new one exported here.
export * from "./keys";
export * from "./paged";
export * from "./entities";
export * from "./core";
export * from "./edges";
export * from "./alerts";
export * from "./metrics";
export * from "./lists";
export * from "./network";
export * from "./lookups";
export * from "./unifi";
export * from "./telemetry";
