// Every live paged list holds its Load more button while any read of its list is in flight,
// not only while its own next-page fetch is running, so a click cannot overtake an event refresh.
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

function collectTsxFiles(root: string, relBase = ""): [string, string][] {
  const out: [string, string][] = [];
  for (const entry of readdirSync(root, { withFileTypes: true })) {
    const full = path.join(root, entry.name);
    const rel = relBase ? `${relBase}/${entry.name}` : entry.name;
    if (entry.isDirectory()) {
      out.push(...collectTsxFiles(full, rel));
    } else if (entry.name.endsWith(".tsx") && !entry.name.endsWith(".test.tsx")) {
      out.push([rel, readFileSync(full, "utf8")]);
    }
  }
  return out;
}

describe("every paged list guards Load more against in-flight refreshes", () => {
  it("each Load more control disables on isFetching rather than only isFetchingNextPage", () => {
    const srcRoot = path.resolve(import.meta.dirname, "..");
    const sources: [string, string][] = [];
    for (const sub of ["api", "features", "live"]) {
      sources.push(...collectTsxFiles(path.join(srcRoot, sub), sub));
    }

    const checked: string[] = [];
    for (const [file, src] of sources) {
      const calls = [...src.matchAll(/(\w+)\.fetchNextPage\(\)/g)];
      if (calls.length === 0) continue;

      for (const match of calls) {
        const queryVar = match[1]!;
        const idx = match.index;
        const context = src.slice(Math.max(0, idx - 260), Math.min(src.length, idx + 260));
        // `retrying` disables the Retry of a ReadErrorNote.
        const inlineGuarded = new RegExp(`(?:disabled|retrying)=\\{${queryVar}\\.isFetching\\}`).test(context);
        const propGuarded =
          new RegExp(`isFetching=\\{${queryVar}\\.isFetching\\}`).test(context) &&
          /disabled=\{isFetching\}/.test(src);
        const loadingPropGuarded = new RegExp(`loading:\\s*${queryVar}\\.isFetching`).test(context);
        // A retry can share one handler for multiple reads. Each busy query must be skipped.
        const guardedRetry = new RegExp(
          `if \\(${queryVar}\\.isFetching\\) (?:continue|return); if \\(${queryVar}\\.isFetchNextPageError\\) void$`,
        ).test(src.slice(Math.max(0, idx - 260), idx).trimEnd().replace(/\s+/g, " "));

        expect(
          inlineGuarded || propGuarded || loadingPropGuarded || guardedRetry,
          `${file}: ${queryVar}.fetchNextPage() must disable its Load more button on ${queryVar}.isFetching`,
        ).toBe(true);
        checked.push(`${file}:${queryVar}`);
      }
    }

    expect(checked.length).toBeGreaterThanOrEqual(2);
    expect(checked.some((entry) => entry.startsWith("live/alerts.tsx:"))).toBe(true);
    expect(checked.some((entry) => entry.startsWith("live/diagnostics.tsx:"))).toBe(true);
  });
});
