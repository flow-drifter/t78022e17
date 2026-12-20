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

test("the live graph accepts shared components and rejects test and development helpers", async () => {
  await buildLive("console/primitives.tsx");
  for (const input of ["src/test/events.ts", "dev/core-proxy.ts"]) {
    await assert.rejects(buildLive(input), (error) =>
      error.message.includes("Non-production module leaked") && error.message.includes(input),
    );
  }
});

test("a console-only report cannot hide omitted live sources", (t) => {
  const cwd = mkdtempSync(path.join(tmpdir(), "ui-coverage-"));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  for (const dir of ["console", "src/live", "coverage"]) mkdirSync(path.join(cwd, dir), { recursive: true });
  for (const file of ["console/app.tsx", "src/live/app.tsx", "src/live/app.test.tsx", "src/live/types.d.ts"]) {
    writeFileSync(path.join(cwd, file), "");
  }
  function check(files) {
    const classes = files.map((file) => `<class filename="ui/${file}"/>`).join("");
    writeFileSync(path.join(cwd, "coverage/cobertura-coverage.xml"), `<coverage>${classes}</coverage>`);
    return spawnSync(process.execPath, [path.join(import.meta.dirname, "check-coverage.mjs")], { cwd, encoding: "utf8" });
  }
  const omitted = check(["console/app.tsx"]);
  assert.notEqual(omitted.status, 0);
  assert.match(omitted.stderr, /Missing UI files in Cobertura report:\nui\/src\/live\/app\.tsx/);
  const complete = check(["console/app.tsx", "src/live/app.tsx"]);
  assert.equal(complete.status, 0, complete.stderr);
});
