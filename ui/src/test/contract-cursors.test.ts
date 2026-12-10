// The contract models core refusing a temp-allows cursor it didn't give.
import { describe, expect, it } from "vitest";
import { W5 } from "@/test/core-w5";
import { contractViolations } from "@/test/contract";

// Z6 (the trial graph charted every edge's would-blocks with a note) is replaced: core 720be97
// counts them per edge, so the graph follows the edge selector (ui-cf2.test.tsx, P6).

describe("temp-allows cursors", () => {
  it("models core refusing a temp-allows cursor it didn't give", () => {
    const q = (s = "") => new URLSearchParams(s);
    const cursor = (W5["/temp-allows?limit=1"] as { next_cursor: string }).next_cursor;
    expect(contractViolations("GET", "/temp-allows", q(`state=active&cursor=${cursor}`), undefined)).toEqual([]);
    // "YQ" is "a"; "YR" decodes to "a" too where trailing bits are allowed (Node), not in core.
    expect(contractViolations("GET", "/temp-allows", q("cursor=YQ"), undefined)).toEqual([]);
    for (const bad of ["x", "next-1", "a+b/", "YQ==", "_w", "YR", "YWJ"]) expect(contractViolations("GET", "/temp-allows", q(`cursor=${encodeURIComponent(bad)}`), undefined), bad).toEqual([expect.stringMatching(/400 bad cursor/)]);
  });
});

describe("empty cursors (#413)", () => {
  it("models core refusing an empty cursor on every paged list, as the document's minLength says", async () => {
    const doc = (await import("@/api/openapi.json")).default as { paths: Record<string, { get?: { parameters?: { name: string; in: string; schema?: { minLength?: number } }[] } }> };
    const lists = Object.entries(doc.paths).filter(([, item]) => item.get?.parameters?.some((p) => p.in === "query" && p.name === "cursor"));
    expect(lists.length).toBeGreaterThanOrEqual(20);
    for (const [path, item] of lists) {
      expect(item.get?.parameters?.find((p) => p.name === "cursor")?.schema?.minLength, path).toBe(1);
      const template = path.replace(/^\/api\/ui\/v1/, "");
      expect(contractViolations("GET", template.replace("{id}", "x"), new URLSearchParams("cursor="), undefined).some((v) => v.includes("400")), path).toBe(true);
    }
  });
});
