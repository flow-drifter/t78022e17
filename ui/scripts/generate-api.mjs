// Keep generated code type-only. The UI sends requests through the same fetch
// helper for typed calls, downloads and file uploads.
import { createClient } from "@hey-api/openapi-ts";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

const spec = JSON.parse(await readFile("src/api/openapi.json", "utf8"));
// JSON Schema true and {} both allow any value. Hey API skips true properties.
for (const schema of Object.values(spec.components.schemas)) {
  for (const [key, value] of Object.entries(schema.properties ?? {})) {
    if (value === true) schema.properties[key] = {};
  }
}
const dir = await mkdtemp(join(tmpdir(), "picket-types-"));
try {
  await createClient({ input: spec, output: dir, plugins: ["@hey-api/typescript"] });
  const types = await readFile(join(dir, "types.gen.ts"), "utf8");
  // Preserve the document's exact names and HTTP methods for indexed access.
  const schemas = Object.keys(spec.components.schemas).map((key) => `    ${key}: ${key};`);
  const names = new Set(Array.from(types.matchAll(/^export type (\w+) =/gm), (m) => m[1]));
  const operations = [];
  for (const item of Object.values(spec.paths)) {
    for (const [method, { operationId }] of Object.entries(item)) {
      const name = operationId[0].toUpperCase() + operationId.slice(1);
      if (!names.has(name + "Data") || !names.has(name + "Response")) {
        throw new Error(`Missing generated operation: ${operationId}`);
      }
      operations.push(`  ${operationId}: { method: "${method.toUpperCase()}"; data: ${name}Data; response: ${name}Response };`);
    }
  }
  for (const key of Object.keys(spec.components.schemas)) {
    if (!names.has(key)) throw new Error(`Missing generated schema: ${key}`);
  }
  await writeFile("src/api/schema.d.ts", [
    types.trimEnd(), "", "export interface components {", "  schemas: {", ...schemas,
    "  };", "}", "", "export interface operations {", ...operations, "}", "",
  ].join("\n"));
} finally {
  await rm(dir, { recursive: true, force: true });
}
