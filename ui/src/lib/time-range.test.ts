import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  contextSearch,
  coverage,
  describeRange,
  fromInputValue,
  legacyWindow,
  parseInvestigationSearch,
  parseRange,
  pinRange,
  presetAvailable,
  rangeSearch,
  resolveRange,
  spanText,
  toInputValue,
  zoneLabel,
  type TimeRange,
} from "./time-range";

// Europe/Berlin: UTC+1, UTC+2 from the last Sunday of March to the last Sunday of October.
const TZ = process.env.TZ;
beforeAll(() => {
  process.env.TZ = "Europe/Berlin";
});
afterAll(() => {
  process.env.TZ = TZ;
});

const NOW = Date.parse("2026-11-29T10:30:00Z");

describe("the URL", () => {
  it("reads a relative range, an absolute one, and the old pages' window", () => {
    expect(parseRange({ range: "1h" })).toEqual({ kind: "relative", preset: "1h" });
    expect(parseRange({ window: "72h" })).toEqual({ kind: "relative", preset: "72h" });
    expect(parseRange({ from: "2026-11-29T06:36:52Z", to: "2026-11-29T06:41:10Z" })).toEqual({
      kind: "absolute",
      from: "2026-11-29T06:36:52Z",
      to: "2026-11-29T06:41:10Z",
    });
  });

  it("carries absolute bounds as UTC instants whatever offset they were written with", () => {
    expect(parseRange({ from: "2026-11-29T07:36:52+01:00", to: "2026-11-29T07:41:10+01:00" })).toEqual({
      kind: "absolute",
      from: "2026-11-29T06:36:52Z",
      to: "2026-11-29T06:41:10Z",
    });
  });

  it("falls back on bounds that are no interval: one missing, reversed, without a zone, not a time", () => {
    const fallback: TimeRange = { kind: "relative", preset: "6h" };
    for (const s of [
      { from: "2026-11-29T06:36:52Z" },
      { from: "2026-11-29T06:41:10Z", to: "2026-11-29T06:36:52Z" },
      { from: "2026-11-29T06:36:52", to: "2026-11-29T06:41:10" },
      { from: "yesterday", to: "now" },
      { range: "5y" },
      { range: 3600 },
    ])
      expect(parseRange(s, fallback)).toEqual(fallback);
  });

  it("writes one form and clears the other, so a relative link stays relative and a pinned one pinned", () => {
    expect(rangeSearch({ kind: "relative", preset: "15m" })).toEqual({ range: "15m", from: undefined, to: undefined });
    expect(rangeSearch({ kind: "absolute", from: "2026-11-29T06:36:52Z", to: "2026-11-29T06:41:10Z" })).toEqual({
      range: undefined,
      from: "2026-11-29T06:36:52Z",
      to: "2026-11-29T06:41:10Z",
    });
  });

  it("keeps the scope beside the range in a drill-down link", () => {
    expect(contextSearch({ kind: "relative", preset: "1h" }, { edge: "e-1", device: "tablet" })).toEqual({
      range: "1h",
      from: undefined,
      to: undefined,
      edge: "e-1",
      device: "tablet",
      profile: undefined,
    });
  });

  it("says in a link that it was made in UTC, so calendar days and typed times mean the same to its reader", () => {
    expect(contextSearch({ kind: "relative", preset: "today" }, {}, "utc")).toMatchObject({ range: "today", tz: "utc" });
    // The reader's own zone is the default: nothing is added for it.
    expect(contextSearch({ kind: "relative", preset: "today" }, {}, "local").tz).toBeUndefined();
    expect(contextSearch({ kind: "relative", preset: "today" }).tz).toBeUndefined();
  });

  it("one parser reads the range, zone and edge every investigation page keeps", () => {
    expect(parseInvestigationSearch({ range: "6h", tz: "utc", edge: "e-1", other: "x" })).toEqual({ range: "6h", from: undefined, to: undefined, tz: "utc", edge: "e-1" });
    expect(parseInvestigationSearch({ from: "2026-11-29T06:36:52Z", to: "2026-11-29T06:41:10Z" })).toMatchObject({ from: "2026-11-29T06:36:52Z", to: "2026-11-29T06:41:10Z", range: undefined });
    // The old pages' window is read as a range.
    expect(parseInvestigationSearch({ window: "72h" })).toMatchObject({ range: "72h" });
    // No range in the URL: none is written, so the page's default applies and the URL stays short.
    expect(parseInvestigationSearch({})).toEqual({ tz: undefined, edge: undefined });
    expect(parseInvestigationSearch({ edge: "all", tz: "Mars/Olympus" })).toEqual({ tz: undefined, edge: undefined });
  });
});

describe("resolution", () => {
  it("a rolling preset ends now; an absolute range never moves", () => {
    const r = resolveRange({ kind: "relative", preset: "15m" }, NOW);
    expect(r.to.getTime()).toBe(NOW);
    expect(r.from.getTime()).toBe(NOW - 900_000);
    const abs: TimeRange = { kind: "absolute", from: "2026-11-29T06:36:52Z", to: "2026-11-29T06:41:10Z" };
    expect(resolveRange(abs, NOW)).toEqual(resolveRange(abs, NOW + 3_600_000));
  });

  it("today and yesterday are midnight to midnight in the display zone", () => {
    // 10:30 UTC is 11:30 in Berlin; its midnight is 23:00 UTC the day before.
    expect(resolveRange({ kind: "relative", preset: "today" }, NOW, "local").from.toISOString()).toBe("2026-11-28T23:00:00.000Z");
    expect(resolveRange({ kind: "relative", preset: "today" }, NOW, "utc").from.toISOString()).toBe("2026-11-29T00:00:00.000Z");
    const y = resolveRange({ kind: "relative", preset: "yesterday" }, NOW, "local");
    expect([y.from.toISOString(), y.to.toISOString()]).toEqual(["2026-11-27T23:00:00.000Z", "2026-11-28T23:00:00.000Z"]);
  });

  it("a daylight-saving day is 23 or 25 hours long, and the instants agree with the display", () => {
    // Clocks went back on 2026-10-25 in Berlin: that day lasted 25 hours.
    const monday = Date.parse("2026-10-26T12:00:00Z");
    const y = resolveRange({ kind: "relative", preset: "yesterday" }, monday, "local");
    expect((y.to.getTime() - y.from.getTime()) / 3_600_000).toBe(25);
    expect(toInputValue(y.from, "local")).toBe("2026-10-25T00:00:00");
    expect(toInputValue(y.to, "local")).toBe("2026-10-26T00:00:00");
    // Clocks went forward on 2026-03-29: 23 hours.
    const spring = resolveRange({ kind: "relative", preset: "yesterday" }, Date.parse("2026-03-30T12:00:00Z"), "local");
    expect((spring.to.getTime() - spring.from.getTime()) / 3_600_000).toBe(23);
    // In UTC every day is 24 hours.
    const utc = resolveRange({ kind: "relative", preset: "yesterday" }, monday, "utc");
    expect((utc.to.getTime() - utc.from.getTime()) / 3_600_000).toBe(24);
  });

  it("pins a moving window to the interval it means now", () => {
    expect(pinRange({ kind: "relative", preset: "1h" }, NOW)).toEqual({ kind: "absolute", from: "2026-11-29T09:30:00Z", to: "2026-11-29T10:30:00Z" });
  });

  it("names the preset window core's reads take, and none for the ranges they cannot take yet", () => {
    expect(legacyWindow({ kind: "relative", preset: "6h" })).toBe("6h");
    expect(legacyWindow({ kind: "relative", preset: "15m" })).toBeNull();
    expect(legacyWindow({ kind: "relative", preset: "today" })).toBeNull();
    expect(legacyWindow({ kind: "absolute", from: "2026-11-29T06:36:52Z", to: "2026-11-29T06:41:10Z" })).toBeNull();
  });
});

describe("typed times", () => {
  it("round-trips seconds in the browser's zone and in UTC", () => {
    const local = fromInputValue("2026-11-29T07:36:52", "local");
    expect(local?.date.toISOString()).toBe("2026-11-29T06:36:52.000Z");
    expect(local?.adjusted).toBe(false);
    expect(fromInputValue("2026-11-29T06:36:52", "utc")?.date.toISOString()).toBe("2026-11-29T06:36:52.000Z");
    expect(toInputValue(new Date("2026-11-29T06:36:52Z"), "local")).toBe("2026-11-29T07:36:52");
    expect(toInputValue(new Date("2026-11-29T06:36:52Z"), "utc")).toBe("2026-11-29T06:36:52");
  });

  it("takes a time without seconds as :00", () => {
    expect(fromInputValue("2026-11-29T07:36", "utc")?.date.toISOString()).toBe("2026-11-29T07:36:00.000Z");
  });

  it("says when a typed time was skipped by the clock change instead of moving it silently", () => {
    // 02:30 on 2026-03-29 does not exist in Berlin.
    const t = fromInputValue("2026-03-29T02:30:00", "local");
    expect(t?.adjusted).toBe(true);
    expect(fromInputValue("2026-03-29T02:30:00", "utc")?.adjusted).toBe(false);
  });

  it("says when a typed time happened twice, instead of silently taking one of the two", () => {
    // 02:30 on 2026-10-25 happens twice in Berlin: at 00:30Z (summer time) and at 01:30Z.
    const t = fromInputValue("2026-10-25T02:30:00", "local");
    expect(t?.ambiguous).toBe(true);
    expect(t?.adjusted).toBe(false);
    expect(fromInputValue("2026-10-25T03:30:00", "local")?.ambiguous).toBe(false);
    expect(fromInputValue("2026-10-25T01:30:00", "local")?.ambiguous).toBe(false);
    // UTC has no repeated hour: it is how the other occurrence is chosen.
    expect(fromInputValue("2026-10-25T01:30:00", "utc")?.ambiguous).toBe(false);
  });

  it("refuses what is no time", () => {
    for (const v of ["", "2026-11-29", "2026-02-31T10:00:00", "2026-13-01T10:00:00", "2026-11-29T25:00:00", "nonsense"]) expect(fromInputValue(v, "local")).toBeNull();
  });
});

describe("words", () => {
  it("describes a range, with the date once when both bounds share it", () => {
    expect(describeRange({ kind: "relative", preset: "1h" }, "local")).toBe("Last hour");
    expect(describeRange({ kind: "absolute", from: "2026-11-29T06:36:52Z", to: "2026-11-29T06:41:10Z" }, "utc")).toBe("2026-11-29 06:36:52 – 06:41:10");
    expect(describeRange({ kind: "absolute", from: "2026-11-28T22:00:00Z", to: "2026-11-29T06:41:10Z" }, "utc")).toBe("2026-11-28 22:00:00 – 2026-11-29 06:41:10");
  });

  it("names the zone with its offset at that time", () => {
    expect(zoneLabel("utc")).toBe("UTC");
    expect(zoneLabel("local", new Date("2026-11-29T10:00:00Z"))).toBe("Europe/Berlin (UTC+1)");
    expect(zoneLabel("local", new Date("2026-07-01T10:00:00Z"))).toBe("Europe/Berlin (UTC+2)");
  });

  it("writes durations for range lengths and bucket sizes", () => {
    expect([spanText(258), spanText(300), spanText(45), spanText(7200), spanText(5400), spanText(86_400)]).toEqual(["4 min 18 s", "5 min", "45 s", "2 h", "1 h 30 min", "1 d"]);
  });

  it("carries rounded minutes and hours into the next unit and omits zero trailing units", () => {
    expect([
      spanText(3601),
      spanText(3629),
      spanText(3630),
      spanText(7169),
      spanText(7170),
      spanText(86_369),
      spanText(86_370),
      spanText(86_401),
      spanText(88_199),
      spanText(88_200),
      spanText(170_999),
      spanText(171_000),
    ]).toEqual(["1 h", "1 h", "1 h 1 min", "1 h 59 min", "2 h", "23 h 59 min", "1 d", "1 d", "1 d", "1 d 1 h", "1 d 23 h", "2 d"]);
  });
});

describe("retention", () => {
  const r = (from: string, to: string) => ({ from: new Date(from), to: new Date(to) });

  it("tells a fully retained interval from a partly retained one and from one that is gone", () => {
    const day = 86_400;
    expect(coverage(r("2026-11-29T06:00:00Z", "2026-11-29T07:00:00Z"), 3 * day, NOW)).toEqual({ state: "full" });
    expect(coverage(r("2026-11-25T06:00:00Z", "2026-11-29T07:00:00Z"), 3 * day, NOW)).toEqual({ state: "partial", retainedFrom: new Date(NOW - 3 * day * 1000) });
    expect(coverage(r("2026-11-20T06:00:00Z", "2026-11-21T07:00:00Z"), 3 * day, NOW).state).toBe("none");
    expect(coverage(r("2020-01-01T00:00:00Z", "2020-01-02T00:00:00Z"), null, NOW)).toEqual({ state: "full" });
  });

  it("offers a rolling preset only when retention covers it; calendar presets always", () => {
    expect(presetAvailable("72h", 86_400)).toBe(false);
    expect(presetAvailable("24h", 86_400)).toBe(true);
    expect(presetAvailable("today", 3600)).toBe(true);
    expect(presetAvailable("7d", null)).toBe(true);
  });
});
