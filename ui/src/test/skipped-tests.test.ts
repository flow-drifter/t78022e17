// No test of the UI is switched off: a skipped test protects nothing, and nobody notices.
import { globSync, readFileSync } from "node:fs";
import path from "node:path";
import { expect, it } from "vitest";

const UI_ROOT = path.resolve(import.meta.dirname, "../..");

it("contains no skipped, todo, or focused tests across UI test suites", () => {
  const testFiles = globSync("{src,console,simulator,dev,scripts}/**/*.test.{ts,tsx,mjs}", { cwd: UI_ROOT }).filter(
    (file) => path.basename(file) !== path.basename(import.meta.filename),
  );
  expect(testFiles.length).toBeGreaterThan(20);
  // Match Vitest and node:test skip/todo/only/conditional-skip markers (including chained `.each`) without prose hits.
  const skipPattern =
    /\b(?:describe|it|test)\.(?:skip|todo|only|skipIf|runIf)\b|\bx(?:describe|it|test)\b|\b(?:describe|it|test)\s*\((?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)\s*,\s*\{[^}]*\b(?:skip|todo|only)\s*:|\b(?:t|ctx)\.skip\s*\(/;
  expect(testFiles.filter((file) => skipPattern.test(readFileSync(path.join(UI_ROOT, file), "utf8")))).toEqual([]);
});
