// The time a trial's numbers cover, and the filters that show the same queries.
import { describe, expect, it } from "vitest";
import type { TrialResults } from "@/api/types";
import { presetRange, type TimeSpan } from "../../console/time-span";
import { effectiveTrialWindow, formatTrialDistinctCount, trialMatchFilters, trialRangeForSpan } from "./trials";

const at = (h: number) => new Date(Date.parse("2026-12-26T00:00:00Z") + h * 3_600_000).toISOString();
const results = (since: string | null, range: object = {}) =>
  ({ range: { from: at(0), to: at(24), ...range }, observing_since: since }) as unknown as TrialResults;

describe("a trial's window", () => {
  it("starts when the trial did, if that was within it", () => {
    const window = (r: TrialResults | undefined) => {
      const w = effectiveTrialWindow(r);
      return w && [w.from, w.straddlesStart, w.beforeStart];
    };
    expect(window(results(null))).toEqual([at(0), false, false]);
    expect(window(results(at(-5)))).toEqual([at(0), false, false]);
    expect(window(results(at(0)))).toEqual([at(0), false, false]);
    expect(window(results(at(5)))).toEqual([at(5), true, false]);
    expect(window(results(at(24)))).toEqual([at(0), false, true]);
    expect(window(undefined)).toBeNull();
  });

  it("is kept as a preset only when the numbers cover all of it", () => {
    const filters = (since: string | null, range: object = {}) => trialMatchFilters("p", "b", "24h", results(since, range));
    const base = { profile: "p", would_block: "b", from: at(0), to: at(24) };
    expect(filters(at(-5))).toEqual({ ...base, window: "24h" });
    expect(filters(at(5))).toEqual({ ...base, from: at(5) });
    expect(filters(at(24))).toEqual(base);
    // Core no longer holds the start of the 48 hours asked for.
    const twoDays = (range: object) => trialMatchFilters("p", "b", presetRange(48, Date.parse(at(24))), results(null, range));
    expect(twoDays({ from: at(-24) })).toEqual({ ...base, from: at(-24), window: "48h" });
    expect(twoDays({ from: at(-20), clipped: true })).toEqual({ ...base, from: at(-20) });
    expect(trialMatchFilters("p", "b", "24h", undefined)).toEqual({ profile: "p", would_block: "b", window: "24h" });
    const span: TimeSpan = { from: Date.parse(at(1)), to: Date.parse(at(2)) };
    expect(trialMatchFilters("p", "b", span, undefined)).toEqual({ profile: "p", would_block: "b", from: at(1), to: at(2) });
  });

  it("is asked for as a preset, a number of hours or two times", () => {
    const preset = (hours: number) => trialRangeForSpan(presetRange(hours, Date.parse(at(24))));
    for (const h of [1, 6, 24, 72]) expect(preset(h)).toBe(`${h}h`);
    expect(preset(48)).toEqual({ hours: 48 });
    expect(trialRangeForSpan({ from: Date.parse(at(1)), to: Date.parse(at(2)) })).toEqual({ from: at(1), to: at(2) });
  });

  it("says when a count is only a lower bound", () => {
    expect(formatTrialDistinctCount(0, 0)).toBe("0");
    expect(formatTrialDistinctCount(101, 100)).toBe("101");
    expect(formatTrialDistinctCount(null, 3)).toBe("3+");
    expect(formatTrialDistinctCount(null, 0)).toBe("Unknown");
  });
});
