// Every `limit`, backtest `days`, and `k` parameter stays within Core's OpenAPI bounds.
import { describe, expect, it } from "vitest";
import { W5 } from "@/test/core-w5";
import { contractViolations } from "@/test/contract";
import { queryRange, rangeProblem, rangeText } from "@/lib/openapi";

describe("query parameter limits within Core's OpenAPI bounds", () => {
  const limits = W5.limits as Record<string, { status: number; body: unknown }>;

  it("contract validator rejects every captured 400 and accepts every captured 200", () => {
    expect(Object.keys(limits).length).toBeGreaterThan(15);
    for (const [url, got] of Object.entries(limits)) {
      const u = new URL(url, "https://core");
      const found = contractViolations("GET", u.pathname, u.searchParams, undefined);
      if (got.status === 200) expect(found, url).toEqual([]);
      else {
        expect(got.status, url).toBe(400);
        const name = [...u.searchParams.keys()].find((k) => ["limit", "days", "k"].includes(k))!;
        const r = queryRange(
          `/api/ui/v1${u.pathname
            .replace(/^\/feed-providers\/[^/]+/, "/feed-providers/{id}")
            .replace(/^\/alerts\/\d+/, "/alerts/{id}")
            .replace(/^\/feeds\/[^/]+/, "/feeds/{id}")
            .replace(/^\/bundles\/[^/]+/, "/bundles/{id}")}`,
          name,
        );
        expect(found, url).toEqual([expect.stringMatching(new RegExp(`: 400 ${name}: ${rangeText(r).replace(/\./g, "\\.")}$`))]);
        expect((got.body as { error: { message: string } }).error.message, url).toBe(`${name}: ${rangeText(r)}`);
      }
    }
    expect(contractViolations("GET", "/feed-providers/x/backtest", new URLSearchParams("k=0x10"), undefined)).toEqual([
      expect.stringMatching(/400 k: a number/),
    ]);
    expect(contractViolations("GET", "/feed-providers/x/backtest", new URLSearchParams("days=7.5"), undefined)).toEqual([
      expect.stringMatching(/400 days: a whole number/),
    ]);
  });

  it("reads Core parameter bounds from openapi.json and formats validation errors", () => {
    expect(queryRange("/api/ui/v1/top", "limit")).toEqual({ min: 1, max: 100, integer: true });
    expect(queryRange("/api/ui/v1/logs", "limit")).toEqual({ min: 1, max: 500, integer: true });
    expect(queryRange("/api/ui/v1/alerts", "limit")).toEqual({ min: 1, max: 500, integer: true });
    expect(queryRange("/api/ui/v1/alerts/{id}/evidence", "limit")).toEqual({ min: 1, max: 500, integer: true });
    const days = queryRange("/api/ui/v1/feed-providers/{id}/backtest", "days");
    const k = queryRange("/api/ui/v1/feed-providers/{id}/backtest", "k");
    expect(days).toEqual({ min: 1, max: 60, integer: true });
    expect(k).toEqual({ min: 0.1, max: 50, integer: false });
    expect(() => queryRange("/api/ui/v1/logs", "nope")).toThrow(/no bounds/);

    expect(rangeProblem("61", days)).toBe("A whole number from 1 to 60.");
    expect(rangeProblem("7.5", days)).toBe("A whole number from 1 to 60.");
    expect(rangeProblem("", days)).toBe("Enter a whole number from 1 to 60.");
    expect(rangeProblem("60", days)).toBeNull();
    expect(rangeProblem("1", days)).toBeNull();
    expect(rangeProblem("0", days)).toBe("A whole number from 1 to 60.");
    expect(rangeProblem("", k, true)).toBeNull();
    expect(rangeProblem("0.05", k, true)).toBe("A number from 0.1 to 50.");
    expect(rangeProblem("50.5", k, true)).toBe("A number from 0.1 to 50.");
    expect(rangeProblem("0.1", k, true)).toBeNull();
    expect(rangeProblem("abc", k, true)).toBe("A number from 0.1 to 50.");
  });
});
