// Console navigation registry, static link validation, retained time windows, and global setting search index.
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { icons } from "./icons";
import { pages, preset, session } from "./model";
import { readQueryWindow, writeQueryWindow } from "./period";
import {
  SEARCH_PAGES,
  CREATE_ID,
  LIVE_CREATE_PAGES,
  TIME_SCOPED_PAGES,
  currentAddress,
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

/** What is left of a search in the address of a page. */
const keptSearch = (page: keyof typeof pages) => (SEARCH_PAGES.has(page) ? "filter term" : "");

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

  it("has an address for the copy of each record that can be duplicated", () => {
    for (const [path, page] of [
      ["profiles", "profiles"],
      ["upstream-groups", "groups"],
      ["upstreams", "upstreams"],
      ["bundles", "bundles"],
      ["lookup-providers", "lookups"],
      ["feed-providers", "providers"],
      ["forward-zones", "zones"],
      ["proxies", "proxies"],
    ] as const) {
      const address = `/${path}/kids/duplicate`;
      const copy = readLiveRoute({ pathname: address, search: "" });
      expect(copy).toMatchObject({ page, id: "kids", tab: "Duplicate" });
      expect(livePathOf(copy)).toBe(address);
    }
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
      ["clients", "/client-devices"],
      ["unifi", "/unifi-devices"],
      ["browser", "/browser-integration"],
      ["ids", "/ids-integration"],
      ["admin", "/administration"],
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
    }
    for (const key of Object.keys(pages) as (keyof typeof pages)[]) {
      const standaloneField = key === "admin" || key === "ca";
      // They have what they show in the query.
      if (key === "diagnostics" || key === "ids") continue;
      const built = livePathOf(
        standaloneField
          ? { page: key, field: "item/a b", search: "filter term" }
          : { page: key, id: "item/a b", search: "filter term" },
      );
      const url = new URL(built, "https://picket.test");
      expect(readLiveRoute({ pathname: url.pathname, search: url.search }), key).toEqual(
        standaloneField
          ? { page: key, id: undefined, tab: undefined, field: "item/a b", search: "" }
          : { page: key, id: "item/a b", tab: undefined, search: keptSearch(key) },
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
      if (label === "Duplicate") continue;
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

    // Every list adds a record at /<list>/new. One of 1.0.5 that has the id "new" has its own pages below that.
    expect(LIVE_CREATE_PAGES.has("profiles")).toBe(true);
    expect(LIVE_CREATE_PAGES.has("unifi")).toBe(true);
    for (const page of LIVE_CREATE_PAGES) {
      const create = `${livePathOf({ page, search: "" })}/new`;
      for (const [id, tab, address] of [
        [CREATE_ID, undefined, create],
        ["new", undefined, `${create}/overview`],
        ["new", "Settings", `${create}/settings`],
      ] as const) {
        expect(livePathOf({ page, id, tab, search: "" }), page).toBe(address);
        expect(readLiveRoute({ pathname: address, search: "" }), page).toEqual({ page, id, tab, search: "" });
      }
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

    expect(livePathOf({ page: "feeds", id: CREATE_ID, tab: "Import", search: "" })).toBe("/feeds/import");
    expect(readLiveRoute({ pathname: "/feeds/import", search: "" })).toMatchObject({ page: "feeds", id: CREATE_ID, tab: "Import" });

    // Diagnostics distinguishes Core from a gateway with the legal ID "core".
    expect(livePathOf({ page: "diagnostics", id: "core", search: "" })).toBe("/diagnostics");
    expect(parseDiagSourceId(readLiveRoute({ pathname: "/diagnostics", search: "" }).id)).toEqual({ kind: "core", id: "core" });
    for (const edgeId of ["core", "e-home", "%E0"]) {
      const built = livePathOf({ page: "diagnostics", id: diagEdgeRouteId(edgeId), search: "" });
      expect(built).toBe(`/diagnostics?gateway=${encodeURIComponent(edgeId)}`);
      const { pathname, search } = new URL(built, "https://picket.test");
      expect(readLiveRoute({ pathname, search })).toEqual({ page: "diagnostics", id: diagEdgeRouteId(edgeId), search: "" });
    }
    expect(livePathOf({ page: "ids", id: "b1", search: "" })).toBe("/ids-integration?bundle=b1");
    expect(readLiveRoute({ pathname: "/ids-integration", search: "?bundle=b1" })).toEqual({ page: "ids", id: "b1", search: "" });
    expect(decodeSegment("%E0")).toBe("%E0");

    // Only a list that adds records has the address for it, and only some records can be duplicated.
    for (const bad of ["/new/profiles/extra", "/new/profiles//extra", "/new/alerts", "/new", "/diagnostics/other", "/feeds/f1/duplicate"]) {
      const parsed = readLiveRoute({ pathname: bad, search: "" });
      expect(parsed.notFound, bad).toBe(bad);
      expect(parsed.page, bad).toBe("overview");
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

describe("addresses of 1.0.5", () => {
  const at = (address: string) => {
    const url = new URL(address, "https://picket.test");
    const { pathname, search } = currentAddress({ pathname: url.pathname, search: url.search });
    return pathname + search;
  };

  it.each([
    ["/new/gateway", "/unifi-devices/new"],
    ["/new/feed-providers", "/feed-providers/new"],
    ["/new/plugins?window=1h", "/plugins/new?window=1h"],
    ["/new/feeds/import", "/feeds/import"],
    ["/clients", "/client-devices"],
    ["/clients/e1%7Cc1/activity?decision=block", "/client-devices/e1%7Cc1/activity?decision=block"],
    ["/unifi/gw-1/settings/gateway-name", "/unifi-devices/gw-1/settings/gateway-name"],
    ["/browser?profile=kids", "/browser-integration?profile=kids"],
    ["/ids", "/ids-integration"],
    ["/ids/b1", "/ids-integration?bundle=b1"],
    ["/admin/administration-port", "/administration/administration-port"],
    ["/diagnostics/core?q=a,b", "/diagnostics?q=a,b"],
    ["/diagnostics/gateways/e-home?process=helper", "/diagnostics?process=helper&gateway=e-home"],
    ["/alerts?state=open&edge=e1", "/alerts?state=open&gateway=e1"],
    ["/upstreams/u1?source=e1", "/upstreams/u1?gateway=e1"],
    ["/queries/r1?from=a&parentFrom=b&parentTo=c", "/queries/r1?from=a&parent_from=b&parent_to=c"],
  ])("%s is now %s", (old, now) => {
    expect(at(old)).toBe(now);
    expect(at(now)).toBe(now);
  });

  it("leaves every other address as it is", () => {
    for (const address of ["/", "/profiles/new", "/new/alerts", "/queries?q=%20a%3Ab", "/constructor", "/diagnostics/"]) expect(at(address)).toBe(address);
  });
});

describe("the paths that Core keeps for itself", () => {
  it("has no page under one of them", () => {
    const source = readFileSync(path.resolve(import.meta.dirname, "../../apps/picket-core/src/web/protect.rs"), "utf8");
    const classify = /\npub fn classify\(.*?\n\}/s.exec(source)?.[0] ?? "";
    const api = /const API: &str = "([^"]+)"/.exec(source)?.[1];
    const kept = [api ?? "", ...Array.from(classify.matchAll(/"(\/[^"]+)"/g), (m) => m[1]!)];
    expect(kept).toEqual(expect.arrayContaining(["/api/ui/v1", "/browser-extension/", "/lists", "/lists/", "/lanca/"]));
    for (const page of Object.keys(pages) as (keyof typeof pages)[]) {
      const address = new URL(livePathOf({ page, search: "" }), "https://picket.test").pathname;
      // Core serves a path of the top level that looks like a file's from its own build.
      expect(address).not.toContain(".");
      for (const prefix of ["/assets", ...kept]) expect(address === prefix || `${address}/`.startsWith(prefix.replace(/\/?$/, "/")), `${address} ${prefix}`).toBe(false);
    }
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
      parent_from: new Date(now - 2 * 3600_000).toISOString(),
      parent_to: new Date(now).toISOString(),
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
      parent_from: "invalid",
      parent_to: "invalid",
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
