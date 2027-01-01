import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Alert } from "@/api/types";
import { makeQueryClient } from "@/lib/query-client";
import { alertFrame } from "@/test/events";
import { mockApi, reply, type Call } from "@/test/mock-api";
import { openSocket, reconnect, socket, sockets } from "@/test/sockets";
import { LiveApp } from "./app";
import { chooseFilter } from "./provider-test-helpers";

afterEach(cleanup);

function renderLive(path: string) {
  window.history.replaceState(null, "", path);
  const qc = makeQueryClient({ retry: false });
  return { qc, ...render(<LiveApp queryClient={qc} />) };
}

function makeAlert(overrides: Partial<Alert> & { id: number }): Alert {
  return {
    dedupe_key: `k:${overrides.id}`,
    kind: "edge_offline",
    title: `Alert ${overrides.id}`,
    severity: "warning",
    type: "operational",
    area: "health",
    edge: null,
    bundle: null,
    feed: null,
    feed_provider: null,
    first_seen: "2026-12-19T10:00:00Z",
    last_seen: "2026-12-19T10:00:00Z",
    count: 1,
    state: "open",
    resolved_by_hand: false,
    details: {},
    ...overrides,
  };
}

describe("Alerts list controls, type filter, search, and filter-preserving delete (#1209)", () => {
  it("preserves search and filters with history replacement on delete and keeps inspector open on failure", async () => {
    let deleteFails = true;
    const securityAlert = makeAlert({
      id: 41,
      kind: "ui_auth_failures",
      type: "security",
      severity: "critical",
      title: "Repeated failed UI sign-ins from 198.51.100.7",
      details: { ip: "198.51.100.7", failures: 10, window: "10m" },
    });
    const otherSecurityAlert = makeAlert({
      id: 42,
      kind: "ui_auth_failures",
      type: "security",
      severity: "warning",
      title: "Repeated failed UI sign-ins from 198.51.100.8",
      details: { ip: "198.51.100.8", failures: 5, window: "10m" },
    });
    let items = [securityAlert, otherSecurityAlert];

    const api = mockApi([
      {
        method: "GET",
        path: "/alerts",
        body: (call: Call) => {
          const type = call.query.get("type");
          const filtered = type ? items.filter((a) => a.type === type) : items;
          return { items: filtered, next_cursor: null };
        },
      },
      {
        method: "GET",
        path: "/alerts/41",
        body: () =>
          items.some((a) => a.id === 41)
            ? { alert: securityAlert, history: [], history_dropped: 0 }
            : reply(404, { error: { code: "not_found", message: "not found" } }),
      },
      {
        method: "DELETE",
        path: "/alerts/41",
        body: () => {
          if (deleteFails) return reply(500, { error: { code: "internal", message: "database busy" } });
          items = items.filter((a) => a.id !== 41);
          return { deleted: 1 };
        },
      },
    ]);

    const historyStack: string[] = [];
    let historyCursor = -1;
    const origPush = window.history.pushState.bind(window.history);
    const origReplace = window.history.replaceState.bind(window.history);
    const pushSpy = vi.spyOn(window.history, "pushState").mockImplementation((state, title, url) => {
      origPush(state, title, url);
      historyStack.splice(historyCursor + 1);
      historyStack.push(String(url ?? ""));
      historyCursor = historyStack.length - 1;
    });
    const replaceSpy = vi.spyOn(window.history, "replaceState").mockImplementation((state, title, url) => {
      origReplace(state, title, url);
      if (historyCursor < 0) {
        historyStack.push(String(url ?? ""));
        historyCursor = 0;
      } else {
        historyStack[historyCursor] = String(url ?? "");
      }
    });

    try {
      renderLive("/alerts?type=security&q=sign-ins");

      // Type filter is forwarded to Core GET /alerts?type=security.
      await waitFor(() => {
        expect(api.calls.some((c) => c.path === "/alerts" && c.query.get("type") === "security")).toBe(true);
      });

      // Select alert 41 (pushes /alerts/41?q=sign-ins&type=security).
      fireEvent.click(await screen.findByRole("link", { name: /198\.51\.100\.7/i }));
      expect(await screen.findByText("Repeated UI sign-in failures")).toBeInTheDocument();
      expect(window.location.pathname).toBe("/alerts/41");

      // Failed delete keeps the inspector open and shows the error.
      fireEvent.click(screen.getByRole("button", { name: "Delete" }));
      fireEvent.click(await screen.findByRole("button", { name: "Delete alert" }));
      expect((await screen.findAllByText(/database busy/i)).length).toBeGreaterThan(0);
      expect(window.location.pathname).toBe("/alerts/41");
      fireEvent.click(screen.getByRole("button", { name: "Cancel" }));

      // Successful delete replaces history (removing /alerts/41) and preserves q + type filters.
      deleteFails = false;
      replaceSpy.mockClear();
      fireEvent.click(screen.getByRole("button", { name: "Delete" }));
      fireEvent.click(await screen.findByRole("button", { name: "Delete alert" }));

      await waitFor(() => {
        expect(window.location.pathname).toBe("/alerts");
      });
      const params = new URLSearchParams(window.location.search);
      expect(params.get("type")).toBe("security");
      expect(params.get("q")).toBe("sign-ins");
      expect(replaceSpy).toHaveBeenCalledWith(expect.anything(), "", expect.stringContaining("/alerts?"));
      // /alerts/41 is completely removed from browser history; Back and Forward never return to it.
      expect(historyStack.some((entry) => entry.includes("/alerts/41"))).toBe(false);
      expect(historyStack).toHaveLength(2);

      // Step Back to entry 0 and Forward to entry 1 via popstate: both keep filtered /alerts without alert 41.
      origReplace(null, "", historyStack[0]);
      act(() => {
        window.dispatchEvent(new PopStateEvent("popstate"));
      });
      expect(window.location.pathname).toBe("/alerts");
      expect(screen.queryByText("Alert details")).not.toBeInTheDocument();

      origReplace(null, "", historyStack[1]);
      act(() => {
        window.dispatchEvent(new PopStateEvent("popstate"));
      });
      expect(window.location.pathname).toBe("/alerts");
      expect(new URLSearchParams(window.location.search).get("type")).toBe("security");
      expect(new URLSearchParams(window.location.search).get("q")).toBe("sign-ins");
      expect(screen.queryByText("Alert details")).not.toBeInTheDocument();

      // Reloading at the replaced URL preserves the same filtered list without reopening the deleted alert.
      cleanup();
      renderLive(`${window.location.pathname}${window.location.search}`);
      expect(await screen.findByText(/198\.51\.100\.8/)).toBeInTheDocument();
      expect(screen.queryByText("Alert details")).not.toBeInTheDocument();
    } finally {
      pushSpy.mockRestore();
      replaceSpy.mockRestore();
    }
  });

  it("matches displayed kind title and gateway name in search, preserves raw kind search, and shows loaded-page scope", async () => {
    const page1 = [
      makeAlert({
        id: 51,
        kind: "edge_offline",
        title: "Lost heartbeat",
        edge: "e-cabin",
      }),
    ];
    const page2 = [
      makeAlert({
        id: 52,
        kind: "feed_held",
        area: "lists",
        title: "Run waiting for review",
      }),
    ];

    mockApi([
      {
        method: "GET",
        path: "/alerts",
        body: (call: Call) => {
          if (call.query.get("cursor") === "p2") return { items: page2, next_cursor: null };
          return { items: page1, next_cursor: "p2" };
        },
      },
      {
        method: "GET",
        path: "/edges",
        body: { items: [{ id: "e-cabin", name: "Cabin Router" }], next_cursor: null },
      },
    ]);

    renderLive("/alerts");
    expect(await screen.findByText("Lost heartbeat")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Filter" }));
    const searchInput = await screen.findByRole("searchbox", { name: /Filter loaded alerts/i });

    // Matches gateway display name ("Cabin Router").
    fireEvent.change(searchInput, { target: { value: "Cabin Router" } });
    expect(screen.getByText("Lost heartbeat")).toBeInTheDocument();
    expect(screen.getByText(/Showing 1 of 1 loaded alerts \(load more to search further alerts\)/i)).toBeInTheDocument();

    // Matches displayed kind title from /alert-kinds ("Edge offline") and raw kind ("edge_offline").
    fireEvent.change(searchInput, { target: { value: "Edge offline" } });
    expect(screen.getByText("Lost heartbeat")).toBeInTheDocument();
    fireEvent.change(searchInput, { target: { value: "edge_offline" } });
    expect(screen.getByText("Lost heartbeat")).toBeInTheDocument();

    // Unmatched search on page 1 explains loaded-page scope and keeps Load more reachable.
    fireEvent.change(searchInput, { target: { value: "feed_held" } });
    expect(
      screen.getByText(/No matching alerts in the 1 loaded alerts — load more to search further alerts/i),
    ).toBeInTheDocument();

    // Loading page 2 surfaces the older match.
    fireEvent.click(screen.getByRole("button", { name: "Load more" }));
    expect(await screen.findByText("Run waiting for review")).toBeInTheDocument();
    expect(screen.getByText(/Showing 1 of 2 loaded alerts$/i)).toBeInTheDocument();
  });
});

describe("Exact open-alert totals in navigation, Overview, and Alerts (#1210)", () => {
  it("uses exact /alerts/counts totals above client page limits without unbounded page fetching and updates on WS events and reconnect", async () => {
    let openTotal = 25_000;
    const previewAlert = makeAlert({
      id: 901,
      severity: "critical",
      title: "Critical gateway condition",
    });

    const api = mockApi([
      {
        method: "GET",
        path: "/alerts/counts",
        body: () => ({
          total: openTotal,
          by_area: { health: openTotal, lists: 0, traffic: 0 },
          by_severity: { critical: 500, warning: openTotal - 500, info: 0 },
          by_kind: { edge_offline: openTotal },
        }),
      },
      {
        method: "GET",
        path: "/attention",
        body: () => ({
          alerts: [
            {
              key: "health:edge_offline",
              kind: "edge_offline",
              severity: "critical",
              count: openTotal,
              since: previewAlert.first_seen,
              alert: previewAlert,
            },
          ],
          waiting: {
            config_errors: 0,
            config_warnings: 0,
            edges_pending: 0,
            edges_pending_since: null,
            secrets_empty: 0,
            clock_synced: true,
          },
          watched: [],
          counts: {
            total: openTotal,
            by_area: { health: openTotal, lists: 0, traffic: 0 },
            by_severity: { critical: 500, warning: openTotal - 500, info: 0 },
            by_kind: { edge_offline: openTotal },
          },
          state: "partial",
        }),
      },
      {
        method: "GET",
        path: "/alerts",
        body: () => ({ items: [previewAlert], next_cursor: "more-pages-exist" }),
      },
    ]);

    const socketCount = sockets().length;
    renderLive("/overview");
    await waitFor(() => expect(sockets().length).toBeGreaterThan(socketCount));
    openSocket();

    // Both nav badge and Overview show the exact 25,000 total without unbounded /alerts paging.
    expect(await screen.findByRole("link", { name: /Alerts, 25,000 open/i })).toBeInTheDocument();
    expect(await screen.findByRole("link", { name: /View all 25,000 alerts/i })).toBeInTheDocument();
    // The group is titled after its newest alert, and its age is that of the first one.
    expect(screen.getByRole("link", { name: /Critical gateway condition \(×25,000\)\s*Critical · First: \S/ })).toBeInTheDocument();
    expect(screen.getByText("Partial alert grouping")).toBeInTheDocument();

    // No unbounded /alerts page loop was triggered.
    const alertListCalls = api.calls.filter((c) => c.path === "/alerts");
    expect(alertListCalls).toHaveLength(0);

    // WS alert event refreshes exact count in place.
    openTotal = 25_003;
    act(() => {
      socket().emit(alertFrame([{ id: 902, kind: "edge_offline", state: "open", count: 1 }]));
    });
    expect(await screen.findByRole("link", { name: /Alerts, 25,003 open/i })).toBeInTheDocument();
    expect(await screen.findByRole("link", { name: /View all 25,003 alerts/i })).toBeInTheDocument();

    // Reconnect (resync) refreshes exact count cleanly.
    await reconnect(() => {
      openTotal = 24_999;
    });
    expect(await screen.findByRole("link", { name: /Alerts, 24,999 open/i })).toBeInTheDocument();
    expect(await screen.findByRole("link", { name: /View all 24,999 alerts/i })).toBeInTheDocument();
  });

  it("distinguishes failed counts and attention status from zero in navigation, Overview, and Alerts", async () => {
    const previewAlert = makeAlert({ id: 910, title: "Visible open alert" });

    mockApi([
      {
        method: "GET",
        path: "/alerts/counts",
        body: () => reply(503, { error: { code: "unavailable", message: "counts unavailable" } }),
      },
      {
        method: "GET",
        path: "/attention",
        body: () => reply(503, { error: { code: "unavailable", message: "attention unavailable" } }),
      },
      { method: "GET", path: "/alerts", body: { items: [previewAlert], next_cursor: null } },
    ]);

    renderLive("/overview");

    // Nav indicates unavailable count instead of "0 open".
    expect(await screen.findByRole("link", { name: /Alerts, open count unavailable/i })).toBeInTheDocument();
    // Overview reports unavailable status instead of "No open alerts".
    expect(await screen.findByText("Status unavailable")).toBeInTheDocument();
    expect(screen.getByText("Could not load attention summary")).toBeInTheDocument();
    expect(screen.queryByText(/No open alerts/i)).not.toBeInTheDocument();

    // Alerts page distinguishes unavailable counts from zero with Retry.
    cleanup();
    renderLive("/alerts");
    expect(await screen.findByText("Exact alert counts unavailable")).toBeInTheDocument();
  });
});

describe("Alerts list default: open alerts, the most severe first", () => {
  const critical = makeAlert({ id: 61, severity: "critical", title: "Redirect missing", last_seen: "2026-12-19T06:00:00Z" });
  const warning = makeAlert({ id: 62, title: "Lookup is slow", last_seen: "2026-12-19T09:00:00Z" });
  const info = makeAlert({ id: 63, severity: "info", title: "New feed added", last_seen: "2026-12-19T12:00:00Z" });
  const resolved = makeAlert({ id: 64, severity: "critical", title: "Cabin went offline", state: "resolved" });

  /** Core with these alerts, in its order, two to a page. */
  function mockCore(alerts: Alert[]) {
    return mockApi([
      {
        method: "GET",
        path: "/alerts",
        body: (call: Call) => {
          const state = call.query.get("state");
          const listed = alerts.filter((a) => !state || a.state === state);
          const from = Number(call.query.get("cursor") ?? 0);
          return { items: listed.slice(from, from + 2), next_cursor: from + 2 < listed.length ? String(from + 2) : null };
        },
      },
      {
        method: "GET",
        path: "/alerts/counts",
        body: (call: Call) => {
          const state = call.query.get("state");
          const counted = alerts.filter((a) => !state || a.state === state);
          const of = (severity: string) => counted.filter((a) => a.severity === severity).length;
          return {
            total: counted.length,
            by_area: { health: counted.length, lists: 0, traffic: 0 },
            by_severity: { critical: of("critical"), warning: of("warning"), info: of("info") },
            by_kind: { edge_offline: counted.length },
          };
        },
      },
      { method: "GET", path: "/alerts/64", body: { alert: resolved, history: [], history_dropped: 0 } },
    ]);
  }

  const titles = () => [...document.querySelectorAll(".grid.alerts tbody a.row-link")].map((a) => a.textContent);
  const address = () => window.location.pathname + window.location.search;

  it("opens on open alerts in Core's order, also after more are loaded", async () => {
    const api = mockCore([critical, warning, info, resolved]);
    renderLive("/alerts");

    await waitFor(() => expect(titles()).toEqual(["Redirect missing", "Lookup is slow"]));
    expect(api.calls.filter((c) => c.path === "/alerts")).toHaveLength(1);
    expect(screen.getByRole("button", { name: "Clear state filter Open" })).toBeVisible();
    expect(await screen.findByRole("status", { name: "Alert counts" })).toHaveTextContent(
      "All open alerts: 3 (1 critical · 1 warning · 1 info)",
    );
    expect(await screen.findByRole("link", { name: "Alerts, 3 open" })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Load more" }));
    await waitFor(() => expect(titles()).toEqual(["Redirect missing", "Lookup is slow", "New feed added"]));
  });

  it("keeps another state in the address, for a reload and for Back", async () => {
    mockCore([critical, resolved]);
    renderLive("/alerts");
    await waitFor(() => expect(titles()).toEqual(["Redirect missing"]));

    fireEvent.click(screen.getByRole("button", { name: "Clear state filter Open" }));
    await waitFor(() => expect(titles()).toEqual(["Redirect missing", "Cabin went offline"]));
    expect(address()).toBe("/alerts?state=all");

    cleanup();
    renderLive(address());
    await waitFor(() => expect(titles()).toEqual(["Redirect missing", "Cabin went offline"]));

    fireEvent.click(screen.getByRole("link", { name: "Overview" }));
    expect(await screen.findByRole("heading", { name: "Overview" })).toBeInTheDocument();
    act(() => window.history.back());
    await waitFor(() => expect(titles()).toEqual(["Redirect missing", "Cabin went offline"]));
    expect(address()).toBe("/alerts?state=all");

    await chooseFilter("Resolved");
    await waitFor(() => expect(titles()).toEqual(["Cabin went offline"]));
    expect(address()).toBe("/alerts?state=resolved");

    await chooseFilter("Open");
    await waitFor(() => expect(titles()).toEqual(["Redirect missing"]));
    expect(address()).toBe("/alerts");
  });

  it("opens a resolved alert from its link beside the list of open ones", async () => {
    mockCore([critical, resolved]);
    renderLive("/alerts/64");
    expect(await screen.findByText("Alert summary")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Cabin went offline" })).toBeInTheDocument();
    await waitFor(() => expect(titles()).toEqual(["Redirect missing"]));
  });

  it("says which alerts there are none of", async () => {
    mockCore([resolved]);
    renderLive("/alerts");
    expect(await screen.findByText("No open alerts.")).toBeInTheDocument();
    cleanup();
    mockCore([critical]);
    renderLive("/alerts?state=resolved&area=traffic");
    expect(await screen.findByText("No matching resolved alerts.")).toBeInTheDocument();
    cleanup();
    mockCore([]);
    renderLive("/alerts?state=all");
    expect(await screen.findByText("No alerts.")).toBeInTheDocument();
  });
});

it("says how many resolved alerts a search finds, leads to them, and reads on until the first one shows", async () => {
  const open = [makeAlert({ id: 1, title: "Cabin is offline" })];
  const resolved = [
    makeAlert({ id: 2, title: "Office is offline", state: "resolved" }),
    makeAlert({ id: 3, title: "Feed is stale", state: "resolved" }),
    makeAlert({ id: 4, title: "Feed is stale again", state: "resolved", severity: "critical" }),
  ];
  mockApi([
    {
      path: "/alerts",
      body: ({ query }: Call) => {
        if (query.get("state") === "open") return { items: open, next_cursor: null };
        const severity = query.get("severity");
        if (query.get("limit") === "500") {
          return { items: resolved.filter((a) => !severity || a.severity === severity), next_cursor: null };
        }
        const at = Number(query.get("cursor") ?? 0);
        return { items: resolved.slice(at, at + 1), next_cursor: at < 2 ? String(at + 1) : null };
      },
    },
  ]);
  renderLive("/alerts?q=is%20offline");
  const beside = await screen.findByRole("button", { name: "Show 1 resolved match" });
  expect(beside.closest("footer")).not.toBeNull();
  cleanup();

  renderLive("/alerts?q=stale&severity=warning");
  expect(await screen.findByRole("button", { name: "Show 1 resolved match" })).toBeInTheDocument();
  cleanup();

  renderLive("/alerts?q=stale");
  const link = await screen.findByRole("button", { name: "Show 2 resolved matches" });
  expect(link.closest("p")).toHaveTextContent("No matching alerts in the 1 loaded alerts.");
  fireEvent.click(link);
  expect(await screen.findByText("Feed is stale")).toBeInTheDocument();
  const address = new URLSearchParams(window.location.search);
  expect([address.get("state"), address.get("q")]).toEqual(["resolved", "stale"]);
  expect(screen.queryByRole("button", { name: /resolved match/ })).not.toBeInTheDocument();
});
