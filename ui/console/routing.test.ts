// Console navigation registry, static link validation, retained time windows, and global setting search index.
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { icons } from "./icons";
import { pages, preset, session } from "./model";
import { readQueryWindow, writeQueryWindow } from "./period";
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

  it("every literal go/go.link navigation target in console sources and settingIndex targets a known page", () => {
    const dir = import.meta.dirname;
    const files = readdirSync(dir).filter((f) => /\.(ts|tsx)$/.test(f) && !f.endsWith(".test.ts") && !f.endsWith(".test.tsx"));
    const unknown: string[] = [];
    let checked = 0;
    for (const file of files) {
      const src = readFileSync(path.join(dir, file), "utf8");
      for (const m of src.matchAll(/\bgo(?:\.link)?\s*\(\s*["']([^"']+)["']/g)) {
        checked += 1;
        const target = m[1]!;
        if (!Object.hasOwn(pages, target)) unknown.push(`${file}: ${target}`);
      }
    }
    expect(checked).toBeGreaterThanOrEqual(40);
    expect(unknown).toEqual([]);

    const data = session().read();
    const index = settingIndex(data);
    expect(index.length).toBeGreaterThan(20);
    for (const entry of index) {
      expect(Object.hasOwn(pages, entry.page), `settingIndex page ${entry.page}`).toBe(true);
    }
  });
});

describe("retained time windows in URL hash", () => {
  afterEach(() => {
    window.location.hash = "";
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

    // When independent cross-checks are off, searching its group routes to the toggle switch.
    const ccGroup = index.find((h) => h.page === "settings" && h.id === "crosscheck" && h.name === "Independent upstream group");
    expect(ccGroup?.field).toBe("Cross-check unsigned answers");
  });
});
