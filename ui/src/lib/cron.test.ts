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

  it("shows the dates core runs on, or none for a form it doesn't know", () => {
    const from = new Date("2026-12-26T09:17:00Z");
    const days = (expr: string) => nextRuns(expr, 3, from)?.map((d) => d.toISOString().slice(0, 10)) ?? null;
    expect(days("0 0 * * MON")).toEqual(["2026-12-28", "2027-01-04", "2027-01-11"]);
    expect(days("0 0 1 * MON")).toEqual(["2026-12-28", "2027-01-01", "2027-01-04"]);
    expect(days("0 0 ? * SUN")).toEqual(["2026-12-27", "2027-01-03", "2027-01-10"]);
    for (const expr of [
      "0 0 *,1 * MON",
      "0 0 1 * *,1",
      "0 0 * * 0-SUN",
      "0 0 * * 0-SUN/3",
      "0/10 * * * *",
      "0 ? * * *",
    ]) {
      expect(days(expr), expr).toBeNull();
    }
  });

  it("reads Sunday as 0 or 7, short names for schedules, and lists, ranges and steps", () => {
    const from = new Date("2026-12-26T09:17:30Z");
    const runs = (expr: string) => nextRuns(expr, 3, from)?.map((d) => d.toISOString().slice(0, 16)) ?? null;
    const sundays = ["2026-12-27T00:00", "2027-01-03T00:00", "2027-01-10T00:00"];
    for (const expr of ["0 0 * * 0", "0 0 * * 7", "@weekly", " @Weekly "]) expect(runs(expr), expr).toEqual(sundays);
    expect(runs("0 0 * * 6-7")).toEqual(["2026-12-27T00:00", "2027-01-02T00:00", "2027-01-03T00:00"]);
    // The minute that has begun is over.
    expect(runs("17-19 9 * * *")).toEqual(["2026-12-26T09:18", "2026-12-26T09:19", "2026-12-27T09:17"]);
    expect(runs("18,19 9 * * *")).toEqual(["2026-12-26T09:18", "2026-12-26T09:19", "2026-12-27T09:18"]);
    expect(runs("*/20  *  * * *")).toEqual(["2026-12-26T09:20", "2026-12-26T09:40", "2026-12-26T10:00"]);
    expect(runs("59 23 31 12 ?")).toEqual(["2026-12-31T23:59", "2027-12-31T23:59", "2028-12-31T23:59"]);
    for (const expr of ["60 * * * *", "* 24 * * *", "0 0 0 * *", "0 0 32 * *", "0 0 * 13 *", "0 0 * * 8", "5-1 * * * *", "*/0 * * * *", "*/x * * * *", "1x * * * *", "x-5 * * * *", "* * * *"]) {
      expect(runs(expr), expr).toBeNull();
    }
  });

  it("finds no time for a date that never occurs", () => {
    expect(nextRuns("0 0 30 2 *", 1, new Date("2026-12-24T00:00:00Z"))).toEqual([]);
  });
});
