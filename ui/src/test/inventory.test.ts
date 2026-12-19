// Verifies that ui/console/TEST-INVENTORY.md stays consistent with the repository and that no
// blanket skipped tests slip into the UI test suites.
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

const UI_ROOT = path.resolve(import.meta.dirname, "../..");
const REPO_ROOT = path.resolve(UI_ROOT, "..");
const INVENTORY_PATH = path.join(UI_ROOT, "console/TEST-INVENTORY.md");

function walkFiles(dir: string, out: string[] = []): string[] {
  for (const entry of readdirSync(dir)) {
    const full = path.join(dir, entry);
    const stat = statSync(full);
    if (stat.isDirectory()) walkFiles(full, out);
    else out.push(full);
  }
  return out;
}

describe("retired UI test inventory and skip guard", () => {
  const inventory = readFileSync(INVENTORY_PATH, "utf8");

  it("accounts for all 133 baseline files (130 removed, 3 modified) with matching subtest blocks", () => {
    const tableStart = inventory.indexOf("## 3. Complete File and Subtest Mapping");
    const indexStart = inventory.indexOf("## 4. Subtest-by-Subtest Baseline Index");
    expect(tableStart).toBeGreaterThan(0);
    expect(indexStart).toBeGreaterThan(tableStart);

    const tableSection = inventory.slice(tableStart, indexStart);
    const rows = [...tableSection.matchAll(/^\| `(D|M)` \| `([^`]+)` \| (\d+) \| ([^|]+) \| ([^|]+) \| ([^|]+) \|$/gm)];
    expect(rows).toHaveLength(133);
    expect(new Set(rows.map((r) => r[2]!)).size).toBe(133);
    expect(rows.filter((r) => r[1] === "D")).toHaveLength(130);
    expect(rows.filter((r) => r[1] === "M")).toHaveLength(3);

    const indexSection = inventory.slice(indexStart);
    const blocks = [...indexSection.matchAll(/<details>\n<summary><code>([^<]+)<\/code> \((\d+) tests —[^<]+\)<\/summary>\n\n([\s\S]*?)\n<\/details>/g)];
    expect(blocks).toHaveLength(133);
    expect(new Set(blocks.map((b) => b[1]!)).size).toBe(133);

    // Every parameterized or dynamic baseline test must be expanded rather than left as raw `%s` or `description`.
    expect(indexSection).not.toMatch(/^- L\d+: (?:%s|description)(?:\s+—|\s*$)/m);

    const byFile = new Map(blocks.map((b) => [b[1]!, { declared: Number(b[2]!), lines: b[3]!.split("\n").filter((l) => l.startsWith("- L")).length }]));
    let total = 0;
    for (const row of rows) {
      const file = row[2]!;
      const count = Number(row[3]!);
      const disposition = row[4]!.trim();
      const notes = row[6]!.trim();
      expect(disposition.length, `empty disposition for ${file}`).toBeGreaterThan(0);
      expect(notes.length, `empty notes for ${file}`).toBeGreaterThan(0);
      const block = byFile.get(file);
      expect(block, `missing <details> block for ${file}`).toBeDefined();
      expect(block!.declared, `declared count mismatch for ${file}`).toBe(count);
      expect(block!.lines, `subtest line count mismatch for ${file}`).toBe(count);
      total += count;
    }
    expect(total).toBe(1441);
  });

  it("references only replacement files that exist in the repository", () => {
    const missing: string[] = [];
    // Check replacement cells in §1, §2, §3 tables and the summary suite table.
    const sectionsBeforeIndex = inventory.slice(0, inventory.indexOf("## 4. Subtest-by-Subtest Baseline Index"));
    for (const line of sectionsBeforeIndex.split("\n")) {
      if (!line.startsWith("|")) continue;
      const cells = line.split("|").map((c) => c.trim());
      // Skip the Baseline file column (cells[2]) in §3 (where cells[1] is `D` or `M`).
      const skipCol = cells[1] === "`D`" || cells[1] === "`M`" ? 2 : -1;
      for (let i = 1; i < cells.length - 1; i++) {
        if (i === skipCol) continue;
        for (const m of cells[i]!.matchAll(/`(ui\/[^`*]+?\.(?:ts|tsx|mjs|md))`/g)) {
          const rel = m[1]!;
          if (!existsSync(path.join(REPO_ROOT, rel))) missing.push(rel);
        }
      }
    }
    expect([...new Set(missing)]).toEqual([]);
  });

  it("contains no skipped, todo, or focused tests across UI test suites", () => {
    const roots = ["src", "console", "demo", "dev", "scripts"].map((d) => path.join(UI_ROOT, d));
    const testFiles = roots
      .flatMap((dir) => (existsSync(dir) ? walkFiles(dir) : []))
      .filter((f) => /\.(?:test|spec)\.(?:ts|tsx|js|mjs)$/.test(f) && !f.endsWith("inventory.test.ts"));

    expect(testFiles.length).toBeGreaterThan(20);
    // Match Vitest and node:test skip/todo/only/conditional-skip markers (including chained `.each`) without prose hits.
    const skipPattern =
      /\b(?:describe|it|test)\.(?:skip|todo|only|skipIf|runIf)\b|\bx(?:describe|it|test)\b|\b(?:describe|it|test)\s*\((?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)\s*,\s*\{[^}]*\b(?:skip|todo|only)\s*:|\b(?:t|ctx)\.skip\s*\(/;
    const offending: string[] = [];
    for (const file of testFiles) {
      const content = readFileSync(file, "utf8");
      if (skipPattern.test(content)) offending.push(path.relative(REPO_ROOT, file));
    }
    expect(offending).toEqual([]);
  });
});
