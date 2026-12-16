// What an alert's page offers to do about it (fix.tsx): every kind names where its cause is
// corrected, a held update is decided in place, and a resolve by mistake is undone.
import { describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { mockApi, mutations, type Route } from "@/test/mock-api";
import { renderApp } from "@/test/render";
import { areaOfKind, CATALOGUE } from "@/test/alerts";
import type { Alert } from "@/api/types";
import { QueryClient } from "@tanstack/react-query";
import { createAppRouter } from "@/router";
import { fixOf } from "./fix";

const T = { timeout: 8000 };

const alert = (kind: string, over: Partial<Alert> = {}): Alert => ({
  id: 7,
  type: "operational",
  severity: "warning",
  kind,
  area: areaOfKind(kind),
  dedupe_key: kind,
  title: `Alert ${kind}`,
  details: {},
  edge: null,
  feed_provider: null,
  feed: null,
  bundle: null,
  first_seen: "2026-11-24T02:00:00Z",
  last_seen: "2026-11-24T02:00:00Z",
  count: 1,
  state: "open",
  resolved_by_hand: false,
  ...over,
});

/** An alert naming everything one could. */
const full = (kind: string) =>
  alert(kind, {
    edge: "e1",
    feed_provider: "p1",
    feed: "f1",
    bundle: "b1",
    details: { run: 12, by_bundle: "b2", provider: "lp", listener: "l1", key: "k1", group: "g1", trust_store: "ts", device: "tv", profile: "kids" },
  });

describe("what corrects an alert", () => {
  it("links an alert's device by its ID, else to its address's queries, else nowhere", () => {
    const first = (source_addr: string | undefined, id: string | null) => fixOf(alert("category_blocked", { details: { device: "02:00:00:00:00:01", source_addr } }), id).places[0];
    expect(first("192.0.2.1", "c-tv")).toMatchObject({ to: "/devices/$id", params: { id: "c-tv" } });
    expect(first("192.0.2.1", null)).toMatchObject({ to: "/queries", search: { source: "192.0.2.1" } });
    expect(first(undefined, null)).toBeUndefined();
  });

  it("every kind core raises says what corrects it and links to a page that exists", () => {
    const router = createAppRouter(new QueryClient());
    for (const { kind } of CATALOGUE) {
      const { how, places } = fixOf(full(kind), "c-tv");
      expect(how, kind).not.toBe("Check what it is about.");
      expect(places.length, kind).toBeGreaterThan(0);
      for (const place of places) {
        const p = "edge" in place ? { to: "/unifi-devices/$id", search: place.search } : place;
        expect(Object.keys(router.routesByPath), `${kind}: ${p.to}`).toContain(p.to);
        // A tab the page does not know is dropped from the address, so it would open another one.
        const validate = router.routesByPath[p.to as "/unifi-devices/$id"].options.validateSearch as (s: object) => Record<string, unknown>;
        if (p.search?.tab && p.to !== "/settings") expect(validate(p.search).tab, `${kind}: ${p.to}`).toBe(p.search.tab);
      }
    }
  });

  it("leaves out what the alert does not name, and gives a kind core adds later the objects it names", () => {
    expect(fixOf(alert("bundle_over_budget", { bundle: "b1" })).places).toMatchObject([{ to: "/bundles/$bundleId" }]);
    expect(fixOf(alert("toString", { edge: "e1" })).places).toMatchObject([{ edge: "e1" }]);
  });
});

const page = (a: () => Alert, more: Route[] = []) => [{ method: "GET", path: "/alerts/7", body: () => ({ alert: a(), history: [], history_dropped: 0, device_context: null }) } as Route, ...more];
const panel = async () => (await screen.findByRole("heading", { name: "What you can do" }, T)).closest("section") as HTMLElement;

describe("acting on an alert from its page", () => {
  it("accepts a held update there, and links to the update and the gates", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi(
      page(
        () => alert("feed_held", { feed: "f1", details: { run: 12 } }),
        [
          {
            method: "GET",
            path: "/feeds/f1/status",
            body: { feed: "f1", pending_update: { run: 12, status: "held", gate: "change_ratio", reason: "over the limit", blob: "abc", actions: ["accept", "discard"], next: { kind: "judged_again", ways: [] }, accept: null, last_judged: null } },
          },
          { method: "POST", path: "/feeds/f1/runs/12/accept", body: { run: 12, state: "running", accepted_as: null } },
        ],
      ),
    );
    renderApp("/alerts/7");
    const todo = await panel();
    expect(within(todo).getByRole("link", { name: "Review the update" })).toHaveAttribute("href", expect.stringMatching(/^\/feeds\/f1\/updates\?update=/));
    expect(within(todo).getByRole("link", { name: "Change the update gates" })).toHaveAttribute("href", "/feeds/f1/settings/gates#update-gates");
    await user.click(await within(todo).findByRole("button", { name: "Accept this update" }, T));
    expect(todo).toHaveTextContent("Core's reason: over the limit.");
    await user.click(within(await screen.findByRole("alertdialog", undefined, T)).getByRole("button", { name: "Accept this update" }));
    await waitFor(() => expect(mutations(calls)).toMatchObject([{ method: "POST", path: "/feeds/f1/runs/12/accept", body: { blob: "abc" } }]), T);
    expect(await screen.findByText("Accepted. The alert resolves once core has applied the update.", { selector: "[data-slot=outcome] *" }, T)).toBeInTheDocument();
  });

  it("offers no decision on a newer update than the one the alert is about", async () => {
    const { calls } = mockApi(
      page(
        () => alert("feed_held", { feed: "f1", details: { run: 12 } }),
        [{ method: "GET", path: "/feeds/f1/status", body: { feed: "f1", pending_update: { run: 14, status: "held", gate: "change_ratio", blob: "new", actions: ["accept", "discard"], next: { kind: "judged_again", ways: [] }, accept: null, last_judged: null } } }],
      ),
    );
    renderApp("/alerts/7");
    const todo = await panel();
    await waitFor(() => expect(calls.some((c) => c.path === "/feeds/f1/status")).toBe(true), T);
    expect(within(todo).getByRole("link", { name: "Review the update" })).toBeInTheDocument();
    expect(within(todo).queryByRole("button", { name: "Accept this update" })).toBeNull();
  });

  it("says what ends the alert, as core's catalogue does", async () => {
    mockApi(page(() => alert("edge_offline", { edge: "e1" })));
    renderApp("/alerts/7");
    await waitFor(async () => expect(await panel()).toHaveTextContent("Resolved when the edge is in contact again"), T);
  });

  it("reopens an alert resolved by mistake", async () => {
    const user = userEvent.setup();
    let a = alert("feed_rules_dropped", { feed: "f1" });
    mockApi(
      page(() => a, [
        { method: "POST", path: "/alerts/7/resolve", body: () => (a = { ...a, state: "resolved", resolved_by_hand: true }) },
        { method: "POST", path: "/alerts/7/reopen", body: () => (a = { ...a, state: "open", resolved_by_hand: false }) },
      ]),
    );
    renderApp("/alerts/7");
    await user.click(await screen.findByRole("button", { name: "Resolve" }, T));
    await user.click(await screen.findByRole("button", { name: "Reopen" }, T));
    expect(await screen.findByText("Reopened. It counts as open again.", undefined, T)).toBeInTheDocument();
    expect(await screen.findByRole("button", { name: "Resolve" }, T)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Reopen" })).toBeNull();
  });

  it("an alert core resolved offers neither a correction nor Reopen", async () => {
    mockApi(page(() => alert("edge_offline", { edge: "e1", state: "resolved" })));
    renderApp("/alerts/7");
    await screen.findByRole("heading", { name: "What this means" }, T);
    expect(screen.queryByRole("heading", { name: "What you can do" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Reopen" })).toBeNull();
  });
});
