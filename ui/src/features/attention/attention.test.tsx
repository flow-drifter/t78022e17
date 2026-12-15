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
      state: "open", resolved_by_hand: false,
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

  it("opens the alert an item stands for, and a provider's review for several new feeds", async () => {
    mockApi([{ method: "GET", path: "/alerts", body: { items: alerts, next_cursor: null } }]);
    renderApp("/");
    const needs = (await screen.findByRole("heading", { name: "Needs attention" }, T)).closest("section") as HTMLElement;
    await waitFor(() => expect(needs).toHaveTextContent("2 new feeds to review from hagezi"), T);
    expect(needs).toHaveTextContent("7 selected files of hagezi got no feed");
    const hrefs = [...needs.querySelectorAll("a")].map((a) => a.getAttribute("href"));
    expect(hrefs.filter((h) => h === "/feed-providers/hagezi?tab=files&show=review")).toHaveLength(1);
    expect(hrefs).toContain("/alerts/3");
    expect(hrefs).toContain("/alerts/4");
  });
});

describe("where an alert's item leads", () => {
  it("opens the alert itself, whatever it is about; several of one cause open the list of their kind", async () => {
    const one = (id: number, kind: string, about: Partial<Alert>) =>
      ({ id, type: "operational", severity: "warning", kind, area: areaOfKind(kind), dedupe_key: `k${id}`, title: `Alert ${id}`, count: 1, first_seen: "2026-11-24T02:00:00Z", last_seen: "2026-11-24T02:00:00Z", details: {}, state: "open", resolved_by_hand: false, feed: null, feed_provider: null, bundle: null, edge: null, ...about }) as Alert;
    const items = [
      one(1, "feed_held", { feed: "hagezi-pro", feed_provider: "hagezi" }),
      one(2, "edge_offline", { edge: "cabin" }),
      one(3, "broad_block", { bundle: "block-common" }),
      one(4, "edge_listener_failed", { edge: "home" }),
      one(5, "edge_listener_failed", { edge: "home" }),
    ];
    mockApi([{ method: "GET", path: "/alerts", body: { items, next_cursor: null } }]);
    renderApp("/");
    const needs = (await screen.findByRole("heading", { name: "Needs attention" }, T)).closest("section") as HTMLElement;
    await waitFor(() => expect(needs).toHaveTextContent("Open 2 alerts"), T);
    const hrefs = [...needs.querySelectorAll("li a")].map((a) => a.getAttribute("href"));
    expect(hrefs).toEqual(expect.arrayContaining(["/alerts/1", "/alerts/2", "/alerts/3", "/alerts?tab=health&kind=edge_listener_failed&edge=home"]));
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
    const button = await screen.findByRole("button", { name: "What needs attention is not known" }, T);
    // Its icon is the "?" its text says, never the all-clear check (#149).
    expect(button.querySelector("svg")?.getAttribute("class")).toMatch(/lucide-circle-(help|question)/);
    expect(button.querySelector("svg")?.getAttribute("class")).not.toMatch(/circle-check/);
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
