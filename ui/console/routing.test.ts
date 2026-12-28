// Console navigation registry, static link validation, retained time windows, and global setting search index.
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { icons } from "./icons";
import { pages, preset, session } from "./model";
import { readQueryWindow, writeQueryWindow } from "./period";
import {
  CREATE_ID,
  LIVE_CREATE_PAGES,
  TIME_SCOPED_PAGES,
  decodeSegment,
  diagEdgeRouteId,
  livePathOf,
  parseDiagSourceId,
  readLiveRoute,
  routeModes,
} from "./routes";
import { parseRangeSearchOptional, presetRange } from "./time-span";
import { fieldPath, settingIndex } from "./setting-search";
import { settingsSections } from "./settings";

describe("console routes, links, and icon registry", () => {
  it("registers a unique title and icon for every page", () => {
    const keys = Object.keys(pages);
    expect(keys.length).toBeGreaterThanOrEqual(20);
    expect(new Set(Object.values(pages)).size).toBe(keys.length);
    for (const key of keys) {
      expect(icons[key as keyof typeof icons], key).toBeDefined();
    }
  });

  it("every literal go/go.link navigation target in console and live sources and settingIndex targets a known page", () => {
    const dirs = [import.meta.dirname, path.resolve(import.meta.dirname, "../src/live")];
    const unknown: string[] = [];
    const literalNewSentinel: string[] = [];
    let checked = 0;
    let liveChecked = 0;
    for (const dir of dirs) {
      const files = readdirSync(dir).filter(
        (f) => /\.(ts|tsx)$/.test(f) && !f.endsWith(".test.ts") && !f.endsWith(".test.tsx"),
      );
      for (const file of files) {
        const src = readFileSync(path.join(dir, file), "utf8");
        for (const m of src.matchAll(/\bgo(?:\.link)?\s*\(\s*["']([^"']+)["']/g)) {
          checked += 1;
          if (dir.endsWith("/live")) liveChecked += 1;
          const target = m[1]!;
          if (!Object.hasOwn(pages, target)) unknown.push(`${path.basename(dir)}/${file}: ${target}`);
        }
        if (dir.endsWith("/live")) {
          for (const m of src.matchAll(/\bgo(?:\.link)?\s*\(\s*["']([^"']+)["']\s*,\s*["']new["']/g)) {
            literalNewSentinel.push(`${path.basename(dir)}/${file}: ${m[1]!}`);
          }
        }
      }
    }
    expect(checked).toBeGreaterThanOrEqual(40);
    expect(liveChecked).toBeGreaterThanOrEqual(10);
    expect(unknown).toEqual([]);
    expect(literalNewSentinel).toEqual([]);

    const data = session().read();
    const index = settingIndex(data);
    expect(index.length).toBeGreaterThan(20);
    for (const entry of index) {
      expect(Object.hasOwn(pages, entry.page), `settingIndex page ${entry.page}`).toBe(true);
    }
  });

  it("distinguishes implicit, closed and selected evidence copies and prefers the path", () => {
    const pathname = "/alerts/42/evidence";
    const search = "?copy=none";
    expect(readLiveRoute({ pathname, search: "" })).not.toHaveProperty("copy");
    const closed = readLiveRoute({ pathname, search });
    expect(closed.copy).toBeNull();
    expect(livePathOf(closed)).toBe(pathname + search);
    expect(readLiveRoute({ pathname: pathname + "/record-1", search }).copy).toBe("record-1");
    expect(readLiveRoute({ pathname: "/alerts/42", search })).not.toHaveProperty("copy");
  });

  it("round-trips live routes across all pages, tabs, encoded IDs, and search, and rejects unknown or Object.prototype keys", () => {
    expect(readLiveRoute({ pathname: "/", search: "" })).toEqual({ page: "overview", search: "" });
    expect(readLiveRoute({ pathname: "/alerts///", search: "?q=edge+offline" })).toEqual({
      page: "alerts",
      id: undefined,
      tab: undefined,
      search: "edge offline",
    });

    // An address has the page's own name, not the short one in code.
    for (const [page, path] of [
      ["providers", "/feed-providers"],
      ["lookups", "/lookup-providers"],
      ["groups", "/upstream-groups"],
      ["zones", "/forward-zones"],
      ["stores", "/trust-stores"],
      ["queues", "/sqs-queues"],
      ["ca", "/lan-ca"],
      ["health", "/status"],
    ] as const) {
      expect(livePathOf({ page, search: "" })).toBe(path);
      expect(readLiveRoute({ pathname: path, search: "" }).page).toBe(page);
      expect(readLiveRoute({ pathname: `/${page}`, search: "" }).notFound).toBe(`/${page}`);
    }
    for (const key of Object.keys(pages) as (keyof typeof pages)[]) {
      const standaloneField = key === "admin" || key === "ca";
      const built = livePathOf(
        standaloneField
          ? { page: key, field: "item/a b", search: "filter term" }
          : { page: key, id: "item/a b", search: "filter term" },
      );
      const url = new URL(built, "https://picket.test");
      expect(readLiveRoute({ pathname: url.pathname, search: url.search }), key).toEqual(
        standaloneField
          ? { page: key, id: undefined, tab: undefined, field: "item/a b", search: "filter term" }
          : { page: key, id: "item/a b", tab: undefined, search: "filter term" },
      );
    }

    // Setting field deep links round-trip for global settings, standalone admin/CA pages, and resource settings tabs.
    for (const route of [
      { page: "settings" as const, id: "retention", field: "long-term-storage", search: "" },
      { page: "admin" as const, field: "administration-port", search: "" },
      { page: "ca" as const, field: "permitted-zones", search: "" },
      { page: "feeds" as const, id: "hagezi-pro", tab: "Settings", field: "change-limit", search: "" },
    ]) {
      const built = livePathOf(route);
      const url = new URL(built, "https://picket.test");
      expect(readLiveRoute({ pathname: url.pathname, search: url.search }), built).toEqual({
        id: undefined,
        tab: undefined,
        ...route,
      });
    }

    for (const [slug, label] of routeModes.entries()) {
      const built = livePathOf({ page: "alerts", id: "42", tab: label, search: "" });
      expect(built).toBe(`/alerts/42/${slug}`);
      expect(readLiveRoute({ pathname: built, search: "" })).toEqual({
        page: "alerts",
        id: "42",
        tab: label,
        search: "",
      });
    }

    for (const badPage of ["/no-such-page", "/__proto__", "/constructor", "/toString", "/hasOwnProperty"]) {
      const parsed = readLiveRoute({ pathname: badPage, search: "" });
      expect(parsed.notFound, badPage).toBe(badPage);
      expect(parsed.page, badPage).toBe("overview");
    }

    for (const badTab of ["__proto__", "constructor", "toString", "nonexistent-tab"]) {
      const parsed = readLiveRoute({ pathname: `/alerts/42/${badTab}`, search: "" });
      expect(parsed, badTab).toEqual({ page: "alerts", id: "42", tab: undefined, search: "" });
    }

    // Malformed percent-encoding falls back without throwing.
    expect(() => readLiveRoute({ pathname: "/alerts/%E0%A4%A", search: "" })).not.toThrow();
    expect(readLiveRoute({ pathname: "/alerts/%E0%A4%A", search: "" }).id).toBe("%E0%A4%A");

    // Every live creation page uses /new/<page> and stays distinct from the legal slug/profile ID "new".
    expect(LIVE_CREATE_PAGES.has("profiles")).toBe(true);
    expect(LIVE_CREATE_PAGES.has("unifi")).toBe(true);
    for (const page of LIVE_CREATE_PAGES) {
      const list = livePathOf({ page, search: "" });
      const create = page === "unifi" ? "/new/gateway" : `/new${list}`;
      expect(livePathOf({ page, id: CREATE_ID, search: "" }), page).toBe(create);
      expect(readLiveRoute({ pathname: create, search: "" }), page).toEqual({
        page,
        id: CREATE_ID,
        tab: undefined,
        search: "",
      });
      expect(livePathOf({ page, id: "new", search: "" }), page).toBe(`${list}/new`);
      expect(readLiveRoute({ pathname: `${list}/new`, search: "" }), page).toEqual({
        page,
        id: "new",
        tab: undefined,
        search: "",
      });
      expect(readLiveRoute({ pathname: `${list}/new/settings`, search: "" }), page).toEqual({
        page,
        id: "new",
        tab: "Settings",
        search: "",
      });
      if (TIME_SCOPED_PAGES.has(page)) {
        const range = presetRange(6, Date.parse("2026-12-19T12:00:00.000Z"));
        const builtCreate = livePathOf({ page, id: CREATE_ID, search: "", range });
        expect(builtCreate, page).toBe(`${create}?window=6h`);
        const createUrl = new URL(builtCreate, "https://picket.test");
        const parsedCreate = readLiveRoute({ pathname: createUrl.pathname, search: createUrl.search });
        expect(parsedCreate.page, page).toBe(page);
        expect(parsedCreate.id, page).toBe(CREATE_ID);
        expect(parsedCreate.range?.hours, page).toBe(6);
      }
    }

    // Diagnostics routes distinguish Core from gateways with legal IDs "core" or "edges" while keeping legacy /diagnostics/<edge> working.
    expect(livePathOf({ page: "diagnostics", id: "core", search: "" })).toBe("/diagnostics/core");
    expect(parseDiagSourceId(readLiveRoute({ pathname: "/diagnostics/core", search: "" }).id)).toEqual({
      kind: "core",
      id: "core",
    });
    for (const edgeId of ["core", "edges", "e-home"]) {
      const built = livePathOf({ page: "diagnostics", id: diagEdgeRouteId(edgeId), search: "" });
      expect(built).toBe(`/diagnostics/gateways/${edgeId}`);
      const parsed = readLiveRoute({ pathname: built, search: "" });
      expect(parsed.page).toBe("diagnostics");
      expect(parsed.id).toBe(diagEdgeRouteId(edgeId));
      expect(parseDiagSourceId(parsed.id)).toEqual({ kind: "edge", id: edgeId });
    }
    expect(parseDiagSourceId(readLiveRoute({ pathname: "/diagnostics/e-home", search: "" }).id)).toEqual({
      kind: "edge",
      id: "e-home",
    });
    expect(decodeSegment("%E0")).toBe("%E0");
    expect(readLiveRoute({ pathname: "/diagnostics/gateways/%E0", search: "" }).id).toBe(diagEdgeRouteId("%E0"));

    for (const badCreate of ["/new/profiles/extra", "/new/profiles//extra", "/new/alerts", "/new"]) {
      const parsed = readLiveRoute({ pathname: badCreate, search: "" });
      expect(parsed.notFound, badCreate).toBe(badCreate);
      expect(parsed.page, badCreate).toBe("overview");
    }

    // Live Queries zoom bounds, multi-decision, lookup_provider, and exclude_device round-trip in URL params.
    const queryRoute = {
      page: "queries" as const,
      search: "",
      filters: {
        window: "6h",
        from: "2026-11-24T01:00:00Z",
        to: "2026-11-24T01:30:00Z",
        parentFrom: "2026-11-23T20:00:00Z",
        parentTo: "2026-11-24T02:00:00Z",
        decision: "block,servfail",
        lookup_provider: "q9",
        exclude_device: "dev-gw",
      },
    };
    const queryPath = livePathOf(queryRoute);
    const queryUrl = new URL(queryPath, "https://picket.test");
    expect(readLiveRoute({ pathname: queryUrl.pathname, search: queryUrl.search })).toEqual({
      ...queryRoute,
      id: undefined,
      tab: undefined,
    });
  });
});

describe("retained time windows in URL hash", () => {
  afterEach(() => {
    vi.useRealTimers();
    window.location.hash = "";
  });

  it("reads bounds written with an offset as the instants they are", () => {
    const params = new URLSearchParams({ from: "2026-11-29T07:36:52+01:00", to: "2026-11-29T01:41:10-05:00" });
    expect(parseRangeSearchOptional(params, Date.parse("2026-11-29T10:00:00Z"))).toEqual({
      from: Date.parse("2026-11-29T06:36:52Z"),
      to: Date.parse("2026-11-29T06:41:10Z"),
    });
  });

  it("round-trips preset windows, custom ranges, and zoomed parent intervals", () => {
    const now = Date.now();
    const period = preset(6, now);
    const params = new URLSearchParams();
    writeQueryWindow(params, period);
    window.location.hash = "#queries?" + params.toString();
    const read = readQueryWindow();
    expect(read.zoom).toBeUndefined();
    expect("hours" in read.period ? read.period.hours : undefined).toBe(6);

    // Custom non-preset range (2.5 hours ending 30 minutes ago) round-trips without collapsing to a preset.
    const custom = { from: now - 3 * 3600_000, to: now - 30 * 60_000 };
    const customParams = new URLSearchParams();
    writeQueryWindow(customParams, custom);
    window.location.hash = "#queries?" + customParams.toString();
    const readCustom = readQueryWindow();
    expect(readCustom.zoom).toBeUndefined();
    expect(readCustom.period).toEqual(custom);
    expect("hours" in readCustom.period ? readCustom.period.hours : undefined).toBeUndefined();

    const zoom = { from: period.from + 60_000, to: period.to - 60_000 };
    const zoomParams = new URLSearchParams();
    writeQueryWindow(zoomParams, period, zoom);
    window.location.hash = "#queries?" + zoomParams.toString();
    const readZoom = readQueryWindow();
    expect(readZoom.zoom).toEqual(zoom);
    expect("hours" in readZoom.period ? readZoom.period.hours : undefined).toBe(6);
  });

  it("restores explicit preset vs custom mode past one minute, including zoomed parents and custom 1-hour spans", () => {
    vi.useFakeTimers();
    const t0 = Date.parse("2026-12-19T12:00:00.000Z");
    vi.setSystemTime(t0);

    // A Last hour link opened 5 minutes later must still restore preset 1h mode.
    const lastHour = preset(1, t0);
    const lastHourParams = new URLSearchParams();
    writeQueryWindow(lastHourParams, lastHour);
    expect(lastHourParams.get("window")).toBe("1h");

    // A zoomed Last hour link opened 5 minutes later must restore the 1h preset on its parent.
    const zoomedFromPreset = { from: t0 - 30 * 60_000, to: t0 - 10 * 60_000 };
    const zoomedPresetParams = new URLSearchParams();
    writeQueryWindow(zoomedPresetParams, lastHour, zoomedFromPreset);
    expect(zoomedPresetParams.get("window")).toBe("1h");

    // Advance well past 1 minute.
    vi.setSystemTime(t0 + 5 * 60_000);

    window.location.hash = "#queries?" + lastHourParams.toString();
    const restoredLastHour = readQueryWindow();
    expect(restoredLastHour.zoom).toBeUndefined();
    expect(restoredLastHour.period).toEqual(lastHour);
    expect(restoredLastHour.period.hours).toBe(1);

    window.location.hash = "#queries?" + zoomedPresetParams.toString();
    const restoredZoomedPreset = readQueryWindow();
    expect(restoredZoomedPreset.zoom).toEqual(zoomedFromPreset);
    expect(restoredZoomedPreset.period).toEqual(lastHour);
    expect(restoredZoomedPreset.period.hours).toBe(1);

    // An explicit custom interval of exactly 1 hour (even ending right now) must remain custom.
    const now = Date.now();
    const customOneHour = { from: now - 3600_000, to: now };
    const customOneHourParams = new URLSearchParams();
    writeQueryWindow(customOneHourParams, customOneHour);
    expect(customOneHourParams.has("window")).toBe(false);
    window.location.hash = "#queries?" + customOneHourParams.toString();
    const restoredCustom = readQueryWindow();
    expect(restoredCustom.zoom).toBeUndefined();
    expect(restoredCustom.period).toEqual(customOneHour);
    expect(restoredCustom.period.hours).toBeUndefined();

    // A zoomed view whose parent is an explicit 1-hour custom range keeps its parent custom too.
    const zoomInsideCustom = { from: customOneHour.from + 60_000, to: customOneHour.to - 60_000 };
    const zoomedCustomParams = new URLSearchParams();
    writeQueryWindow(zoomedCustomParams, customOneHour, zoomInsideCustom);
    expect(zoomedCustomParams.has("window")).toBe(false);
    window.location.hash = "#queries?" + zoomedCustomParams.toString();
    const restoredZoomedCustom = readQueryWindow();
    expect(restoredZoomedCustom.zoom).toEqual(zoomInsideCustom);
    expect(restoredZoomedCustom.period).toEqual(customOneHour);
    expect(restoredZoomedCustom.period.hours).toBeUndefined();

    // Mismatched or invalid preset markers are rejected instead of corrupting custom bounds.
    const mismatched = new URLSearchParams({
      from: new Date(now - 2 * 3600_000).toISOString(),
      to: new Date(now).toISOString(),
      window: "6h",
    });
    window.location.hash = "#queries?" + mismatched.toString();
    const readMismatched = readQueryWindow();
    expect(readMismatched.period.hours).toBeUndefined();

    const mismatchedZoom = new URLSearchParams({
      from: new Date(now - 30 * 60_000).toISOString(),
      to: new Date(now - 10 * 60_000).toISOString(),
      parentFrom: new Date(now - 2 * 3600_000).toISOString(),
      parentTo: new Date(now).toISOString(),
      window: "1h",
    });
    window.location.hash = "#queries?" + mismatchedZoom.toString();
    const readMismatchedZoom = readQueryWindow();
    expect(readMismatchedZoom.zoom).toBeDefined();
    expect(readMismatchedZoom.period.hours).toBeUndefined();

    // Invalid parent bounds must not let a parent's window= marker reclassify the zoom range as a preset.
    const invalidParent = new URLSearchParams({
      from: new Date(now - 3600_000).toISOString(),
      to: new Date(now).toISOString(),
      parentFrom: "invalid",
      parentTo: "invalid",
      window: "1h",
    });
    window.location.hash = "#queries?" + invalidParent.toString();
    const readInvalidParent = readQueryWindow();
    expect(readInvalidParent.zoom).toBeUndefined();
    expect(readInvalidParent.period.hours).toBeUndefined();
  });

  it("falls back to 24h on invalid, future, sub-minute, or over-72h URL windows", () => {
    const now = Date.now();
    const badQueries = [
      "from=not-a-date&to=nope",
      `from=${new Date(now - 30_000).toISOString()}&to=${new Date(now).toISOString()}`,
      `from=${new Date(now - 96 * 3600_000).toISOString()}&to=${new Date(now).toISOString()}`,
      `from=${new Date(now + 10_000).toISOString()}&to=${new Date(now + 120_000).toISOString()}`,
    ];
    for (const q of badQueries) {
      window.location.hash = "#queries?" + q;
      const got = readQueryWindow();
      expect("hours" in got.period ? got.period.hours : undefined, q).toBe(24);
      expect(got.zoom, q).toBeUndefined();
    }
  });
});

describe("global setting search index", () => {
  it("indexes global settings sections, administration, LAN CA, and applicable resource settings", () => {
    const data = session().read();
    const index = settingIndex(data);

    for (const section of settingsSections) {
      for (const field of section.fields) {
        const hit = index.find((h) => h.page === "settings" && h.id === section.id && fieldPath(h.name) === fieldPath(field.label.replace(/\s*\([^)]+\)$/, "")));
        expect(hit, `settings/${section.id}/${field.label}`).toBeDefined();
      }
    }

    expect(index.find((h) => h.page === "ca" && h.name === "Permitted zones")).toBeDefined();
    expect(index.find((h) => h.page === "admin" && h.name === "New password")).toBeDefined();

    // Download-only feed gates exclude manual feeds so search only lists downloaded feeds.
    const changeLimit = index.find((h) => h.page === "feeds" && h.name === "Change limit");
    expect(changeLimit?.targets?.length).toBeGreaterThan(0);
    const manualIds = new Set(data.feeds.filter((f) => !f.provider).map((f) => f.id));
    for (const target of changeLimit?.targets ?? []) {
      expect(manualIds.has(target.id), `manual feed ${target.id} should not appear for Change limit`).toBe(false);
    }

    // When independent cross-checks are off, keep the group's URL slug stable and target the enable toggle for focus.
    const ccGroup = index.find((h) => h.page === "settings" && h.id === "crosscheck" && h.name === "Independent upstream group");
    expect(ccGroup?.field).toBe("Independent upstream group");
    expect(fieldPath(ccGroup!.field)).toBe("independent-upstream-group");
    expect(ccGroup?.focus).toBe("Cross-check unsigned answers");

    // Once independent cross-checks are enabled, the URL slug stays identical and the toggle fallback remains available if hidden in a draft.
    const enabledData = {
      ...data,
      settings: {
        ...data.settings,
        settings: {
          ...data.settings.settings,
          crosscheck: { ...data.settings.settings.crosscheck, enabled: true },
        },
      },
    };
    const enabledGroup = settingIndex(enabledData).find(
      (h) => h.page === "settings" && h.id === "crosscheck" && h.name === "Independent upstream group",
    );
    expect(enabledGroup?.field).toBe("Independent upstream group");
    expect(fieldPath(enabledGroup!.field)).toBe("independent-upstream-group");
    expect(enabledGroup?.focus).toBe("Cross-check unsigned answers");
  });
});
