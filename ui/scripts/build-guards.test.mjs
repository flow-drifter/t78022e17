import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { build } from "vite";

function buildLive(input) {
  return build({ logLevel: "silent", build: { write: false, rolldownOptions: { input } } });
}

test("the live graph accepts shared components and rejects the simulator, test and development helpers and the whole OpenAPI document", async () => {
  await buildLive("src/shared/primitives.tsx");
  for (const input of ["simulator/areas/lists/glob.ts", "src/test/events.ts", "dev/core-proxy.ts"]) {
    await assert.rejects(buildLive(input), (error) =>
      error.message.includes("Non-production module leaked") && error.message.includes(input),
    );
  }
  // The whole OpenAPI document is for generation and tests; the console reads defaults from virtual:schema-defaults.
  await buildLive("src/lib/provenance.ts");
  for (const input of ["src/lib/openapi.ts", "src/api/openapi.json?raw"]) {
    await assert.rejects(buildLive(input), (error) =>
      error.message.includes("Non-production module leaked") && error.message.includes("src/api/openapi.json"),
    );
  }
});

test("coverage must include the console, live entry point, shared modules and screens", (t) => {
  const cwd = mkdtempSync(path.join(tmpdir(), "ui-coverage-"));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const required = ["src/shared/primitives.tsx", "src/main.tsx", "src/api/http.ts", "src/live/app.tsx"];
  const excluded = ["src/live/app.test.tsx", "src/live/types.d.ts", "src/test/events.ts", "src/api/testing.ts"];
  mkdirSync(path.join(cwd, "coverage"));
  for (const file of [...required, ...excluded]) {
    mkdirSync(path.dirname(path.join(cwd, file)), { recursive: true });
    writeFileSync(path.join(cwd, file), "");
  }
  function check(files) {
    const classes = files.map((file) => `<class filename="ui/${file}"/>`).join("");
    writeFileSync(path.join(cwd, "coverage/cobertura-coverage.xml"), `<coverage>${classes}</coverage>`);
    return spawnSync(process.execPath, [path.join(import.meta.dirname, "check-coverage.mjs")], { cwd, encoding: "utf8" });
  }
  for (const missing of required) {
    const omitted = check(required.filter((file) => file !== missing));
    assert.notEqual(omitted.status, 0);
    assert.ok(omitted.stderr.includes("Missing UI files in Cobertura report:\nui/" + missing), omitted.stderr);
  }
  const complete = check(required);
  assert.equal(complete.status, 0, complete.stderr);
});
