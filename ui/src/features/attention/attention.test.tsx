// What needs a person, for the top bar and Overview alike: what waits without being an alert,
// and how the list says it is incomplete (a source that failed, or more open alerts than one
// read returns).
import { describe, expect, it } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { qk } from "@/api/queries";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { areaOfKind } from "@/test/alerts";
import { renderApp } from "@/test/render";
import type { Alert } from "@/api/types";
import { ATTENTION_POLL_MS, OPEN_ALERTS_READ, attentionFromAlerts, attentionFromState } from "./attention";

const T = { timeout: 15_000 };
const issue = (severity: "error" | "warning", id: string) => ({ severity, entity: "listener", id, field: null, code: "x", message: "m" }) as never;
const pending = (first_seen: string) => ({ key: "SHA256:x", key_path: "x", first_seen, last_seen: first_seen }) as never;

describe("what waits for a person without being an alert", () => {
  it("is nothing when the configuration is clean, no edge waits, every secret has a value and the clock is synchronised", () => {
    expect(attentionFromState({ issues: [], pending: [], secrets: [{ name: "a", has_value: true }], clockSynced: true })).toEqual([]);
    // Nothing read yet is not an item either: the list's state says it is incomplete.
    expect(attentionFromState({})).toEqual([]);
  });

  it("is one item per cause, each with its effect and where to act", () => {
    const items = attentionFromState({
      issues: [issue("error", "a"), issue("error", "b"), issue("warning", "c")],
      pending: [pending("2026-11-24T03:00:00Z"), pending("2026-11-24T01:00:00Z")],
      secrets: [
        { name: "a", has_value: false },
        { name: "b", has_value: true },
      ],
      clockSynced: false,
    });
    expect(items.map((i) => [i.id, i.tone, i.title])).toEqual([
      ["core:clock", "attention", "Core's clock is not synchronised"],
      ["config:errors", "critical", "2 configuration errors"],
      ["config:warnings", "attention", "1 configuration warning"],
      ["edges:pending", "attention", "2 edges are waiting for approval"],
      ["secrets:empty", "attention", "1 secret has no value"],
    ]);
    // Waiting since the first key was seen.
    expect(items.find((i) => i.id === "edges:pending")!.since).toBe("2026-11-24T01:00:00Z");
    for (const i of items) {
      expect(i.effect, i.id).toMatch(/\.$/);
      expect(i.action, i.id).toBeDefined();
    }
  });
});

describe("what a feed provider found", () => {
  // Core raises `feed_added` once per new feed (naming the feed) and once per provider whose
  // selected files got no feed past its cap (naming no feed, holding the files).
  const found = (over: Partial<Alert>): Alert => ({
      id: 1,
      type: "operational",
      severity: "info",
      state: "open",
      kind: "feed_added",
      area: areaOfKind(over.kind ?? "feed_added"),
      dedupe_key: "k",
      title: "New feed: review it for bundles",
      count: 1,
      first_seen: "2026-11-24T02:00:00Z",
      last_seen: "2026-11-24T02:00:00Z",
      details: {},
      feed: null,
      feed_provider: "hagezi",
      bundle: null,
      edge: null,
      ...over,
    });
  const skippedTitle = "Feed provider hagezi: files not added past its feed cap";
  const alerts = [
    found({ id: 1, feed: "hagezi-ultimate" }),
    found({ id: 2, feed: "hagezi-fake", first_seen: "2026-11-24T01:00:00Z" }),
    found({ id: 3, title: skippedTitle, details: { skipped: ["adblock/a.txt", "adblock/b.txt"], count: 7 } }),
    found({ id: 4, feed: "oisd-big", feed_provider: "oisd-big" }),
  ];

  it("counts as new feeds only the alerts that name a feed; a provider's files that got no feed are an item of their own", () => {
    const items = attentionFromAlerts(alerts);
    const byId = new Map(items.map((i) => [i.id, i]));
    expect(Object.fromEntries(items.map((i) => [i.id, i.title]))).toEqual({
      "feed_added:provider:hagezi": "2 new feeds to review from hagezi",
      "feed_added:provider-files:hagezi": "7 selected files of hagezi got no feed",
      "feed_added:provider:oisd-big": "1 new feed to review from oisd-big",
    });
    expect(byId.get("feed_added:provider:hagezi")?.since).toBe("2026-11-24T01:00:00Z");
    const files = byId.get("feed_added:provider-files:hagezi");
    expect(files?.effect).toMatch(/as many feeds as one provider may have/);
    expect(files?.next).toMatch(/makes room/);
    // Without a count in its details, core's own title stands.
    expect(attentionFromAlerts([found({ id: 3, title: skippedTitle })])[0]!.title).toBe(skippedTitle);
  });

  it("opens the provider where its feeds are reviewed, for both", async () => {
    mockApi([{ method: "GET", path: "/alerts", body: { items: alerts, next_cursor: null } }]);
    renderApp("/");
    const needs = (await screen.findByRole("heading", { name: "Needs attention" }, T)).closest("section") as HTMLElement;
    await waitFor(() => expect(needs).toHaveTextContent("2 new feeds to review from hagezi"), T);
    expect(needs).toHaveTextContent("7 selected files of hagezi got no feed");
    const hrefs = [...needs.querySelectorAll("a")].map((a) => a.getAttribute("href"));
    expect(hrefs.filter((h) => h === "/feed-providers/hagezi?tab=files&show=review")).toHaveLength(2);
    expect(hrefs).toContain("/feed-providers/oisd-big?tab=files&show=review");
  });
});

describe("what no event announces", () => {
  it("reads edge keys waiting for approval and the configuration's problems again every minute, on any page", async () => {
    mockApi();
    // Not Overview: the top bar alone keeps them read.
    const { queryClient } = renderApp("/history");
    await screen.findByRole("button", { name: /attention|watched/ }, T);
    const interval = (key: readonly unknown[]) => (queryClient.getQueryCache().find({ queryKey: key })?.observers[0]?.options as { refetchInterval?: unknown } | undefined)?.refetchInterval;
    await waitFor(() => expect(interval(qk.pending)).toBe(ATTENTION_POLL_MS), T);
    expect(interval(qk.issues)).toBe(ATTENTION_POLL_MS);
    expect(ATTENTION_POLL_MS).toBe(60_000);
  });
});

describe("the edges as a source", () => {
  it("says the conditions on their way to an alert could not be checked when core's attention cannot be read, not that nothing needs attention", async () => {
    mockApi([
      { method: "GET", path: "/attention", refuses: true, body: () => reply(503, { error: { code: "unavailable", message: "core is busy" } }) },
      { method: "GET", path: "/alerts", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/config/issues", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/edges/pending", body: { items: [], next_cursor: null } },
      { method: "GET", path: "/secrets", body: { items: [], next_cursor: null } },
    ]);
    renderApp("/");
    const needs = (await screen.findByRole("heading", { name: "Needs attention" }, T)).closest("section") as HTMLElement;
    await waitFor(() => expect(needs).toHaveTextContent("Could not check: conditions on their way to an alert. Items from there may be missing."), T);
    expect(needs).toHaveTextContent("Nothing found in what could be checked.");
    expect(needs).not.toHaveTextContent("Nothing needs your attention");
    expect(await screen.findByRole("button", { name: "What needs attention is not known" }, T)).toBeInTheDocument();
  });
});

describe("more open alerts than one read returns", () => {
  it("says core's exact count, and that the list past the first 20,000 may be incomplete, in the top bar and on Overview (A-20)", async () => {
    const user = userEvent.setup();
    let next = 0;
    const alerts = (c: Call) => {
      const limit = Number(c.query.get("limit") ?? 500);
      const items = Array.from({ length: limit }, () => ({ id: ++next, type: "operational", severity: "warning", state: "open", kind: "feed_down", area: areaOfKind("feed_down"), feed: "hagezi-tif", title: "Feed hagezi-tif cannot be downloaded", count: 1, first_seen: "2026-11-24T02:00:00.000000Z", last_seen: "2026-11-24T02:00:00.000000Z", details: {} }));
      return { items, next_cursor: `after-${next}` };
    };
    mockApi([
      { method: "GET", path: "/alerts", body: alerts },
      { method: "GET", path: "/attention", body: { alerts: [], waiting: { config_errors: 0, config_warnings: 0, edges_pending: 0, secrets_empty: 0, clock_synced: true }, watched: [], counts: { total: 25_000, by_area: {}, by_kind: {}, by_severity: {} }, state: "attention" } },
    ]);
    renderApp("/");
    const button = await screen.findByRole("button", { name: "What needs attention is not known" }, T);
    const needs = (await screen.findByRole("heading", { name: "Needs attention" }, T)).closest("section") as HTMLElement;
    await waitFor(() => expect(needs).toHaveTextContent(`Could not check: alerts past the first ${OPEN_ALERTS_READ.toLocaleString("en-US")}. Items from there may be missing.`), T);
    expect(needs).not.toHaveTextContent("Nothing needs your attention.");
    await user.click(button);
    expect(await screen.findByText(/25,000 open alerts, grouped by cause\./, undefined, T)).toBeInTheDocument();
  }, 30_000);
});

describe("bundle_build_failed attention and delivery sync", () => {
  it("distinguishes first-build failures from previously published and headless failures with working bundle links", async () => {
    const user = userEvent.setup();
    const base = mockApi().fixtures;
    const baseStatus = base["/bundles/block-common/status"] as Record<string, unknown>;
    const mkAlert = (id: number, bundle: string, title: string, details: Record<string, unknown>): Alert => ({
      id,
      type: "operational",
      severity: "warning",
      state: "open",
      kind: "bundle_build_failed",
      area: areaOfKind("bundle_build_failed"),
      dedupe_key: `bundle_build_failed:${bundle}`,
      title,
      count: 1,
      first_seen: "2026-12-06T01:00:00Z",
      last_seen: "2026-12-06T01:00:00Z",
      details,
      feed: null,
      feed_provider: null,
      bundle,
      edge: null,
    });
    const alerts = [
      mkAlert(101, "b-first", "Bundle b-first failed to build; there is no built version yet", {
        bundle: "b-first",
        purpose: "block",
        error: "disk full",
        has_previous_version: false,
        has_published_version: false,
      }),
      mkAlert(102, "b-prev", "Bundle b-prev failed to build; edges keep its previous version", {
        bundle: "b-prev",
        purpose: "block",
        error: "bad feed",
        has_previous_version: true,
        has_published_version: true,
      }),
      mkAlert(103, "b-ref", "Bundle b-ref failed to build; the previous version stays", {
        bundle: "b-ref",
        purpose: "reference",
        error: "ref boom",
        has_previous_version: true,
        has_published_version: false,
      }),
      mkAlert(104, "b-ref-first", "Bundle b-ref-first failed to build; there is no built version yet", {
        bundle: "b-ref-first",
        purpose: "reference",
        error: "ref first boom",
        has_previous_version: false,
        has_published_version: false,
      }),
      mkAlert(105, "b-legacy-no-purpose", "Bundle b-legacy-no-purpose failed to build; there is no built version yet", {
        bundle: "b-legacy-no-purpose",
        error: "legacy boom",
        has_previous_version: false,
        has_published_version: false,
      }),
      mkAlert(106, "b-legacy-prev", "Bundle b-legacy-prev failed to build; edges keep its previous version", {
        bundle: "b-legacy-prev",
        error: "legacy prev boom",
        has_previous_version: true,
        has_published_version: true,
      }),
    ];
    mockApi([
      { method: "GET", path: "/alerts", body: { items: alerts, next_cursor: null } },
      {
        method: "GET",
        path: "/bundles/b-first",
        pure: true,
        body: { id: "b-first", name: "First bundle", purpose: "block", feeds: [{ feed: "manual-block" }], max_shard_keys: 1_000_000, hot_max_mib: null },
      },
      {
        method: "GET",
        path: "/bundles/b-first/status",
        body: {
          ...baseStatus,
          bundle: "b-first",
          status: "failed",
          head: null,
          built_at: null,
          error: "disk full",
          building: false,
          edges: {},
        },
      },
    ]);

    const { router } = renderApp("/");
    const needs = (await screen.findByRole("heading", { name: "Needs attention" }, T)).closest("section") as HTMLElement;
    await waitFor(() => expect(needs).toHaveTextContent("Bundle b-first failed to build; there is no built version yet"), T);

    const firstRow = screen.getByText("Bundle b-first failed to build; there is no built version yet").closest("li") as HTMLElement;
    expect(firstRow).toHaveTextContent("There is no built version to deliver yet.");
    expect(firstRow).toHaveTextContent("The build is tried again when its feeds change, or with Build now.");
    expect(firstRow).not.toHaveTextContent(/previous version|last published version/i);
    const firstLink = firstRow.querySelector("a") as HTMLAnchorElement;
    expect(firstLink).toHaveAttribute("href", "/bundles/b-first");

    const prevRow = screen.getByText("Bundle b-prev failed to build; edges keep its previous version").closest("li") as HTMLElement;
    expect(prevRow).toHaveTextContent("Edges keep the last published version of this bundle. Newer feed content is not delivered.");
    expect(prevRow.querySelector("a")).toHaveAttribute("href", "/bundles/b-prev");

    const refRow = screen.getByText("Bundle b-ref failed to build; the previous version stays").closest("li") as HTMLElement;
    expect(refRow).toHaveTextContent("This bundle keeps its last built version. Newer feed content is not included yet.");
    expect(refRow).toHaveTextContent("The build is tried again when its feeds change.");
    expect(refRow).not.toHaveTextContent(/Build now/);
    expect(refRow.querySelector("a")).toHaveAttribute("href", "/bundles/b-ref");

    const refFirstRow = screen.getByText("Bundle b-ref-first failed to build; there is no built version yet").closest("li") as HTMLElement;
    expect(refFirstRow).toHaveTextContent("There is no built version yet.");
    expect(refFirstRow).toHaveTextContent("The build is tried again when its feeds change.");
    expect(refFirstRow).not.toHaveTextContent(/Build now/);
    expect(refFirstRow.querySelector("a")).toHaveAttribute("href", "/bundles/b-ref-first");

    // Pre-change stored alerts lacking `purpose` must never mention Build now.
    const legacyFirstRow = screen.getByText("Bundle b-legacy-no-purpose failed to build; there is no built version yet").closest("li") as HTMLElement;
    expect(legacyFirstRow).toHaveTextContent("There is no built version yet.");
    expect(legacyFirstRow).toHaveTextContent("The build is tried again when its feeds change.");
    expect(legacyFirstRow).not.toHaveTextContent(/Build now/);

    const legacyPrevRow = screen.getByText("Bundle b-legacy-prev failed to build; edges keep its previous version").closest("li") as HTMLElement;
    expect(legacyPrevRow).toHaveTextContent("The build is tried again when its feeds change.");
    expect(legacyPrevRow).not.toHaveTextContent(/Build now/);

    // Following Attention's action link to the first-build-failed bundle shows matching Delivery copy.
    await user.click(firstLink);
    await waitFor(() => expect(router.state.location.pathname).toBe("/bundles/b-first"), T);
    const delivery = (await screen.findByRole("heading", { name: "Delivery to edges" }, T)).closest("section") as HTMLElement;
    await waitFor(() => expect(delivery).toHaveTextContent("The last build failed"), T);
    expect(delivery).toHaveTextContent("There is no built version to deliver.");
    expect(delivery).toHaveTextContent("The build is tried again when its feeds change, or with Build now.");
    expect(delivery).not.toHaveTextContent(/previous version|last published version/i);
  });
});
