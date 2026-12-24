import { describe, expect, it } from "vitest";

import { nextRuns } from "@/lib/cron";

describe("nextRuns", () => {
  it("finds 29 February from any year, also across 2100", () => {
    for (const [from, next] of [
      ["2026-12-24T00:00:00Z", "2028-02-29T00:00:00.000Z"],
      ["2028-03-01T00:00:00Z", "2032-02-29T00:00:00.000Z"],
      ["2096-03-01T00:00:00Z", "2104-02-29T00:00:00.000Z"],
    ] as const) {
      expect(nextRuns("0 0 29 2 *", 1, new Date(from))?.[0]?.toISOString()).toBe(next);
    }
  });

  it("finds no time for a date that never occurs", () => {
    expect(nextRuns("0 0 30 2 *", 1, new Date("2026-12-24T00:00:00Z"))).toEqual([]);
  });
});
