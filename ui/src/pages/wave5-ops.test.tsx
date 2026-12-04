// The other wave-5 screens against core 826b4d6's captured answers (test/core-w5.ts): lookup
// modules, presets, provider status, Test now and flush; temporary allows (paging, state filter,
// revoke); the DNSSEC queue and results; extension builds; the Web and access form without the
// LAN CA's zones (a change is a rotation: ui-cf2.test.tsx);
// config export and restore with core's refusals; the bundle page's dry run and layout; and the
// contract the mocks check (test/contract.ts).
import { describe, expect, it } from "vitest";
import { screen, within } from "@testing-library/react";
import { mockApi } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { W5 } from "@/test/core-w5";
import { contractViolations } from "@/test/contract";
import { exportRefusal, scanExportText } from "@/features/settings/export-file";
import { safePath } from "./browser-extension";
import { ApiError } from "@/api/errors";

const T = { timeout: 8000 };
type Rec = Record<string, unknown>;

// Lookup providers (status, Test now, flush, presets, charts): features/lookup-providers/pages.test.tsx.


describe("browser extension builds (GET browser-extension)", () => {
  it("lists each build with its size and SHA-256, linking only core's own download path", async () => {
    const build = { browser: "firefox", version: "0.1.0", file: "picket-browser-extension-0.1.0-firefox.xpi", path: "/browser-extension/picket-browser-extension-0.1.0-firefox.xpi", size: 51234, sha256: "ab".repeat(32) };
    const odd = { ...build, browser: "brave", file: "picket-browser-extension-0.1.0-brave.zip", path: "https://elsewhere.example/x.zip" };
    mockApi([{ method: "GET", path: "/browser-extension", body: { items: [build, odd] } }]);
    renderApp("/browser-extension");
    expect(await screen.findAllByText("Version 0.1.0, 50.0 KiB", undefined, T)).toHaveLength(2);
    const links = screen.getAllByRole("link", { name: /Download/ });
    expect(links).toHaveLength(1);
    expect(links[0]).toHaveAttribute("href", build.path);
    expect(safePath("/browser-extension/a.zip", "a.zip")).toBe("/browser-extension/a.zip");
    expect(safePath("/browser-extension/../a.zip", "../a.zip")).toBeNull();
    expect(safePath("/browser-extension/b.zip", "a.zip")).toBeNull();
  });

  it("says when the package carries no builds (captured: none installed)", async () => {
    mockApi();
    renderApp("/browser-extension");
    expect(await screen.findByText("No builds in this core package.", undefined, T)).toBeInTheDocument();
  });
});

describe("config export and restore (GET/PUT config/export)", () => {
  const doc = W5["GET /config/export"];

  it("reads a document's top level and words refusals (unit)", () => {
    expect(scanExportText(JSON.stringify(doc))).toMatchObject({ kind: "export", format: 1, coreVersion: "0.1.0" });
    expect(scanExportText('﻿{"format_version": 1}')).toMatchObject({ kind: "export", format: 1 });
    expect(scanExportText('{"picket_feed_export": 1}').kind).toBe("feed-export");
    expect(scanExportText("||ads.example^").kind).toBe("not-object");
    expect(scanExportText('{"settings": {}}').kind).toBe("no-format");
    expect(scanExportText(JSON.stringify(doc).slice(0, 4096)).kind).toBe("export");
    expect(exportRefusal(new ApiError(409, "busy", "x"), "export")).toMatch(/Another export/);
    expect(exportRefusal(new ApiError(409, "busy", "x"), "restore")).toMatch(/Another restore.*Nothing was changed/);
    expect(exportRefusal(new ApiError(422, "invalid", "core's words"), "restore")).toBe("core's words");
  });
});

describe("bundle detail: the tiering dry run and the stats layout", () => {
  it("shows the dry run's count of blocks that would have come from cold, and puts long stats on their own row", async () => {
    const status = structuredClone(W5["/bundles/b1/status"]) as Rec;
    status.dry_run = {
      status: "done",
      definition_hash: "d1",
      started_at: "2026-11-24T02:00:00.000000Z",
      finished_at: "2026-11-24T02:01:00.000000Z",
      window_from: "2026-11-21T02:00:00.000000Z",
      window_to: "2026-11-24T02:00:00.000000Z",
      blocks: 200,
      cold_blocks: 50,
      proposed: { hot_max_mib: 64, tiers: { "f-sec": "cold" } },
      detail: { hot: 150, cold: 50, top_cold_keys: [["ads.example", 30]] },
      error: null,
    };
    mockApi([
      { method: "GET", path: "/bundles/b1", body: W5["/bundles/b1"] },
      { method: "GET", path: "/bundles/b1/status", body: status },
      { method: "GET", path: "/bundles/b1/versions", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/bundles/b1/safety-findings", body: { items: [], next_cursor: null } },
    ]);
    renderApp("/bundles/b1?tab=advanced");
    const run = await screen.findByTestId("dry-run", undefined, T);
    expect(within(run).getByText("50 (25.0 %)")).toBeInTheDocument();
    expect(within(run).getByText("Complete")).toBeInTheDocument();
    const stats = screen.getByTestId("bundle-stats");
    const digest = within(stats).getByText("wide_digest").parentElement!;
    expect(digest.className).toMatch(/col-span-3/);
    expect(within(digest).getByText(String((status.stats as Rec).wide_digest)).className).toMatch(/break-all/);
    const keys = within(stats).getByText("hot_keys").parentElement!;
    expect(keys.className).not.toMatch(/col-span/);
    expect(screen.getByText("The last build's counts and sizes")).toBeInTheDocument();
  });
});

describe("the contract the mocks check for the wave-5 endpoints (test/contract.ts)", () => {
  const q = (s = "") => new URLSearchParams(s);
  const settings = (queryLogs: string) => (p: string) => (p === "/settings" ? { settings: { retention: { query_logs: queryLogs } } } : undefined);

  it("models the query parameters core takes and refuses", () => {
    expect(contractViolations("GET", "/logs", q("qname=a.example&match=exact&decision=block&limit=100"), undefined)).toEqual([]);
    expect(contractViolations("GET", "/logs", q("match=fuzzy"), undefined)).toEqual([expect.stringMatching(/match=fuzzy/)]);
    expect(contractViolations("GET", "/logs", q("decision=blocked"), undefined)).toEqual([expect.stringMatching(/decision=blocked/)]);
    expect(contractViolations("GET", "/logs", q("from=yesterday"), undefined)).toEqual([expect.stringMatching(/400 from: an RFC 3339 time/)]);
    expect(contractViolations("GET", "/logs", q("from=2026-11-24T02:00:00.000Z"), undefined)).toEqual([]);
    expect(contractViolations("GET", "/logs", q("limit=ten"), undefined)).toEqual([expect.stringMatching(/limit: a whole number/)]);
    expect(contractViolations("GET", "/logs", q("window=24h"), undefined)).toEqual([expect.stringMatching(/ignores the query parameter window/)]);
    expect(contractViolations("GET", "/top", q("window=24h"), undefined)).toEqual([expect.stringMatching(/400 kind is required/)]);
    expect(contractViolations("GET", "/top", q("kind=blocked&limit=101"), undefined)).toEqual([expect.stringMatching(/limit: 1 to 100/)]);
    expect(contractViolations("GET", "/top", q("kind=domains"), undefined)).toEqual([expect.stringMatching(/kind=domains/)]);
    expect(contractViolations("GET", "/top", q("kind=blocked&window=72h"), undefined, settings("1d"))).toEqual([expect.stringMatching(/422 the window is longer than the query-log retention/)]);
    expect(contractViolations("GET", "/top", q("kind=blocked&window=24h"), undefined, settings("1d"))).toEqual([]);
    expect(contractViolations("GET", "/query-summary", q("device=tablet&profile=p1"), undefined)).toEqual([expect.stringMatching(/name one device or one profile/)]);
    expect(contractViolations("GET", "/query-summary", q("window=24h"), undefined)).toEqual([expect.stringMatching(/name one device or one profile/)]);
    expect(contractViolations("GET", "/query-summary", q("profile=p1&window=6h"), undefined)).toEqual([]);
    expect(contractViolations("GET", "/trial-results", q("profile=p1"), undefined)).toEqual([expect.stringMatching(/400 bundle is required/)]);
    expect(contractViolations("GET", "/trial-results", q("profile=&bundle=b"), undefined)).toEqual([expect.stringMatching(/profile and bundle: ids/)]);
    expect(contractViolations("GET", "/trial-results", q("profile=p1&bundle=trial-b&window=1h"), undefined)).toEqual([]);
    expect(contractViolations("GET", "/temp-allows", q("state=ended"), undefined)).toEqual([expect.stringMatching(/state=ended/)]);
    expect(contractViolations("GET", "/temp-allows", q(`state=active&limit=100&cursor=${(W5["/temp-allows?limit=1"] as { next_cursor: string }).next_cursor}`), undefined)).toEqual([]);
    expect(contractViolations("GET", "/temp-allows", q("state=active&cursor=x"), undefined)).toEqual([expect.stringMatching(/400 bad cursor/)]);
    expect(contractViolations("GET", "/dnssec/results", q("outcome=bogus&cursor=41"), undefined)).toEqual([]);
    expect(contractViolations("GET", "/dnssec/results", q("outcome=failed"), undefined)).toEqual([expect.stringMatching(/outcome=failed/)]);
    expect(contractViolations("GET", "/dnssec/results", q("cursor=next"), undefined)).toEqual([expect.stringMatching(/cursor isn't one this API gave/)]);
    expect(contractViolations("GET", "/dnssec/queue", q("limit=5"), undefined)).toEqual([]);
  });

  it("models the bodies and refusals of the wave-5 writes", () => {
    expect(contractViolations("POST", "/lookup-providers/q9/flush", q(), {})).toEqual([]);
    expect(contractViolations("POST", "/lookup-providers/q9/test", q(), {})).toEqual([]);
    expect(contractViolations("POST", "/lookup-providers/q9/flush", q(), [])).toEqual([expect.stringMatching(/is array, not object/)]);
    expect(contractViolations("POST", "/lookup-modules/dns/presets/quad9", q(), { transport: "dot" })).toEqual([]);
    expect(contractViolations("POST", "/lookup-modules/dns/presets/quad9", q(), { x: "a".repeat(70_000) })).toEqual([expect.stringMatching(/64 KiB/)]);
    const identity = (p: string) => (p === "/identity" ? { lanca_zones: ["home.arpa"] } : undefined);
    const doc = W5["GET /config/export"] as { configuration: { settings: Rec } };
    expect(contractViolations("PUT", "/config/export", q(), doc, identity)).toEqual([]);
    expect(contractViolations("PUT", "/config/export", q(), { ...doc, format_version: 2 }, identity)).toEqual([]);
    expect(contractViolations("PUT", "/config/export", q(), { ...doc, format_version: 3 }, identity)).toEqual([expect.stringMatching(/422 the document is from a newer release/)]);
    expect(contractViolations("PUT", "/config/export", q(), { ...doc, configuration: { ...doc.configuration, settings: { ...doc.configuration.settings, "lanca.zones": ["example.arpa"] } } }, identity)).toEqual([
      expect.stringMatching(/422 the document's lanca\.zones differ/),
    ]);
    expect(contractViolations("PUT", "/config/export", q(), { configuration: {} }, identity)).toEqual([expect.stringMatching(/format_version: required/), expect.stringMatching(/format_version: required/)]);
  });
});
