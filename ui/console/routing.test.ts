// The console's pages and addresses, and the links between them.
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { icons } from "./icons";
import {
  SEARCH_PAGES,
  CREATE_ID,
  LIVE_CREATE_PAGES,
  TIME_SCOPED_PAGES,
  age,
  currentAddress,
  decodeSegment,
  diagEdgeRouteId,
  livePathOf,
  pages,
  parseDiagSourceId,
  readLiveRoute,
  routeModes,
} from "./routes";
import { parseRangeSearchOptional, presetRange } from "./time-span";

/** What is left of a search in the address of a page. */
const keptSearch = (page: keyof typeof pages) => (SEARCH_PAGES.has(page) ? "filter term" : "");

describe("console routes, links, and icon registry", () => {
  it("registers a title and an icon of its own for every page", () => {
    const keys = Object.keys(pages);
    expect(keys.length).toBeGreaterThanOrEqual(20);
    expect(new Set(Object.values(pages)).size).toBe(keys.length);
    for (const key of keys) {
      expect(icons[key as keyof typeof icons], key).toBeDefined();
    }
    expect(new Set(keys.map((key) => icons[key as keyof typeof icons])).size).toBe(keys.length);
  });

  it("every literal go/go.link navigation target in console and live sources targets a known page", () => {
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

describe("the time window of an address", () => {
  it("reads bounds written with an offset as the instants they are", () => {
    const params = new URLSearchParams({ from: "2026-11-29T07:36:52+01:00", to: "2026-11-29T01:41:10-05:00" });
    expect(parseRangeSearchOptional(params, Date.parse("2026-11-29T10:00:00Z"))).toEqual({
      from: Date.parse("2026-11-29T06:36:52Z"),
      to: Date.parse("2026-11-29T06:41:10Z"),
    });
  });
});

describe("ages", () => {
  it("has one unit for each, ahead too", () => {
    const now = Date.parse("2026-12-19T12:00:00Z");
    expect(age(null, now)).toBe("—");
    expect(age(now / 1000 - 15, now)).toBe("Just now");
    expect(age(now / 1000 - 300, now)).toBe("5m ago");
    expect(age(now / 1000 - 7200, now)).toBe("2h ago");
    expect(age(now / 1000 - 172800, now)).toBe("2d ago");

    // A time ahead, as Unix seconds and as ISO text; one less than a minute away has no unit to show.
    for (const at of [(s: number) => now / 1000 + s, (s: number) => new Date(now + s * 1000).toISOString()]) {
      expect(age(at(59), now)).toBe("Just now");
      expect(age(at(60), now)).toBe("in 1m");
      expect(age(at(600), now)).toBe("in 10m");
      expect(age(at(7200), now)).toBe("in 2h");
      expect(age(at(259_200), now)).toBe("in 3d");
      expect(age(at(-59), now)).toBe("Just now");
      expect(age(at(-60), now)).toBe("1m ago");
      expect(age(at(-7200), now)).toBe("2h ago");
    }
  });
});
